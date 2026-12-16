#!/usr/bin/env python3
"""
iocx.py - pull indicators of compromise out of threat reports, emails,
tickets and logs, then defang / refang / dedupe them.

Handles defanged input (hxxp://, example[.]com, 1.2.3[.]4, [@]) because that
is how most reports publish indicators.

Usage:
    iocx.py report.txt                      # table to stdout
    iocx.py report.txt alert.eml --format csv -o iocs.csv
    cat ticket.txt | iocx.py - --defang      # safe to paste into chat / tickets
    iocx.py report.txt --format wazuh-cdb --types ipv4 > /var/ossec/etc/lists/bad-ips
"""

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import OrderedDict

# common TLDs that turn up as false domain matches from file names
FILE_EXT_TLDS = {"exe", "dll", "zip", "rar", "doc", "docx", "xls", "xlsx", "pdf", "txt", "log", "js",
                 "ps1", "bat", "vbs", "py", "sh", "png", "jpg", "jpeg", "gif", "html", "htm", "php",
                 "json", "xml", "csv", "tmp", "dat", "bin", "iso", "img", "lnk", "hta", "msi", "jar"}

REFANG = [
    (re.compile(r"h[xX]{2}p(s?)", re.I), r"http\1"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*@\s*\]|\[at\]|\(at\)", re.I), "@"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\\\."), "."),
]

PATTERNS = OrderedDict([
    ("url", re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]]+", re.I)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])")),
    ("ipv6", re.compile(r"(?<![:\w])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}(?![:\w])", re.I)),
    ("domain", re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)),
    ("sha256", re.compile(r"\b[a-f0-9]{64}\b", re.I)),
    ("sha1", re.compile(r"\b[a-f0-9]{40}\b", re.I)),
    ("md5", re.compile(r"\b[a-f0-9]{32}\b", re.I)),
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("mitre", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
])


def refang(text):
    for rx, rep in REFANG:
        text = rx.sub(rep, text)
    return text


def defang(value, kind):
    if kind == "url":
        value = re.sub(r"^http", "hxxp", value, flags=re.I)
        value = re.sub(r"^ftp", "fxp", value, flags=re.I)
    if kind in ("url", "domain", "email", "ipv4"):
        # defang only the last dot of the host part so it stays readable
        if kind == "url":
            m = re.match(r"^(\w+://)([^/:]+)(.*)$", value)
            if m:
                return m.group(1) + m.group(2)[::-1].replace(".", "].[", 1)[::-1] + m.group(3)
        if kind == "email":
            user, _, host = value.partition("@")
            return f"{user}[@]{host.replace('.', '[.]')}"
        return value[::-1].replace(".", "].[", 1)[::-1]
    return value


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # Documentation ranges (RFC 5737/3849) are treated as reportable so that
    # training material and sanitised reports, which use them, still work.
    if any(a in n for n in DOC_NETS if n.version == a.version):
        return True
    return not (a.is_private or a.is_loopback or a.is_reserved or a.is_multicast or a.is_link_local or a.is_unspecified)


def extract(text, include_private=False, allow=frozenset()):
    clean = refang(text)
    found = OrderedDict((k, OrderedDict()) for k in PATTERNS)
    url_hosts, email_hosts = set(), set()

    for kind, rx in PATTERNS.items():
        for m in rx.finditer(clean):
            v = m.group(0).rstrip(".,;:")
            if kind == "url":
                host = re.sub(r"^\w+://", "", v).split("/")[0].split(":")[0].lower()
                url_hosts.add(host)
            elif kind == "email":
                email_hosts.add(v.split("@", 1)[1].lower())
            elif kind in ("ipv4", "ipv6"):
                if not include_private and not is_public_ip(v):
                    continue
            elif kind == "domain":
                v = v.lower()
                if v.rsplit(".", 1)[-1] in FILE_EXT_TLDS:
                    continue
                if re.fullmatch(r"[\d.]+", v):
                    continue
            elif kind in ("sha1", "md5"):
                # don't report the prefix of a longer hash as a separate hash
                start, end = m.start(), m.end()
                if (start > 0 and clean[start - 1].isalnum()) or (end < len(clean) and clean[end:end + 1].isalnum()):
                    continue
                v = v.lower()
            elif kind == "sha256":
                v = v.lower()
            elif kind == "cve":
                v = v.upper()
            if v.lower() in allow or any(v.lower().endswith("." + a) for a in allow):
                continue
            found[kind].setdefault(v, None)

    # domains that are only the host of a URL/email are kept (useful for blocking),
    # but skip hosts that are actually IPs
    found["domain"] = OrderedDict((d, None) for d in found["domain"] if not re.fullmatch(r"[\d.]+", d))
    return {k: list(v) for k, v in found.items() if v}


def load_allowlist(path):
    if not path:
        return frozenset()
    with open(path, encoding="utf-8") as fh:
        return frozenset(l.strip().lower() for l in fh if l.strip() and not l.startswith("#"))


def main():
    ap = argparse.ArgumentParser(description="Extract, defang and dedupe IOCs")
    ap.add_argument("inputs", nargs="+", help="files, or '-' for stdin")
    ap.add_argument("--types", help=f"comma list from: {', '.join(PATTERNS)}")
    ap.add_argument("--include-private", action="store_true", help="keep RFC1918/loopback IPs")
    ap.add_argument("--allowlist", help="file of domains/IPs to drop (your own domains, CDNs...)")
    ap.add_argument("--defang", action="store_true", help="defang output values")
    ap.add_argument("--format", choices=["table", "csv", "json", "wazuh-cdb", "plain"], default="table")
    ap.add_argument("-o", "--output")
    args = ap.parse_args()

    text = ""
    for p in args.inputs:
        if p == "-":
            text += sys.stdin.read() + "\n"
        else:
            with open(p, encoding="utf-8", errors="replace") as fh:
                text += fh.read() + "\n"

    iocs = extract(text, args.include_private, load_allowlist(args.allowlist))
    if args.types:
        wanted = {t.strip() for t in args.types.split(",")}
        iocs = {k: v for k, v in iocs.items() if k in wanted}

    out = open(args.output, "w", newline="", encoding="utf-8") if args.output else sys.stdout
    rows = [(k, defang(v, k) if args.defang else v) for k, vals in iocs.items() for v in vals]

    if args.format == "json":
        json.dump({k: [defang(v, k) if args.defang else v for v in vals] for k, vals in iocs.items()}, out, indent=2)
        out.write("\n")
    elif args.format == "csv":
        w = csv.writer(out)
        w.writerow(["type", "value"])
        w.writerows(rows)
    elif args.format == "wazuh-cdb":
        for _, v in rows:
            out.write(f"{v}:\n")
    elif args.format == "plain":
        for _, v in rows:
            out.write(v + "\n")
    else:
        for k, vals in iocs.items():
            out.write(f"{k} ({len(vals)})\n")
            for v in vals:
                out.write(f"  {defang(v, k) if args.defang else v}\n")
        if not iocs:
            out.write("no indicators found\n")


if __name__ == "__main__":
    main()
