import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))

import iocx  # noqa: E402

REPORT = open(os.path.join(HERE, "..", "samples", "report.txt")).read()


def test_refang_and_extract_sample():
    i = iocx.extract(REPORT)
    assert "https://invoice-portal.top/view/INV-2291.html" in i["url"]
    assert "http://198.51.100.77/u.bin" in i["url"]
    assert "billing@invoice-portal.top" in i["email"]
    assert "cdn-update.example-cloud.net" in i["domain"]
    assert "203.0.113.45" in i["ipv4"]
    assert i["cve"] == ["CVE-2023-23397"]
    assert i["mitre"] == ["T1566.001", "T1059.007", "T1071.001"]
    assert len(i["sha256"]) == 1 and len(i["md5"]) == 1


def test_private_ips_dropped_by_default():
    assert "10.20.0.15" not in iocx.extract(REPORT).get("ipv4", [])
    assert "10.20.0.15" in iocx.extract(REPORT, include_private=True)["ipv4"]


def test_file_names_are_not_domains():
    assert "invoice_2291.js" not in iocx.extract(REPORT).get("domain", [])
    assert not any(d.endswith(".js") for d in iocx.extract(REPORT).get("domain", []))


def test_hash_prefixes_not_double_counted():
    i = iocx.extract("hash " + "a" * 64)
    assert "sha1" not in i and "md5" not in i


def test_allowlist():
    i = iocx.extract("see https://docs.example.com and evil.top", allow=frozenset({"example.com"}))
    assert "docs.example.com" not in i.get("domain", [])
    assert "evil.top" in i["domain"]


def test_defang_round_trip():
    for kind, v in [("url", "https://evil.top/a.b/c"), ("domain", "evil.top"), ("ipv4", "203.0.113.5"),
                    ("email", "a@b.evil.top")]:
        d = iocx.defang(v, kind)
        assert d != v
        assert iocx.refang(d) == v
