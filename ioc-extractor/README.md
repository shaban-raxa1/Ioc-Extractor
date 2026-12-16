# ioc-extractor

Pulls indicators of compromise out of threat reports, phishing emails, tickets and logs. It refangs defanged input, removes the usual false positives, dedupes, and outputs in formats you can load straight into blocklists or a SIEM.

Copying IOCs out of a vendor PDF or an ISAC email by hand is slow, and it's easy to miss one or to paste a live URL into a chat. This tool does it in one step.

## Extracts

URLs, email addresses, IPv4/IPv6 (public only by default), domains, SHA-256 / SHA-1 / MD5, CVE IDs and MITRE ATT&CK technique IDs.

## Handles

- **Defanged input:** `hxxps://`, `example[.]com`, `1.2.3[.]4`, `user[@]domain`, `[dot]`
- **False positives:** file names like `invoice.js` are not reported as domains, private and reserved IPs are dropped unless you ask for them, and part of a SHA-256 isn't reported as a separate MD5
- **Allowlist:** drop your own domains, CDNs and Microsoft endpoints with `--allowlist`

## Usage

```bash
python3 iocx.py samples/report.txt
python3 iocx.py report.txt --defang                      # safe to paste into tickets / Teams / Slack
python3 iocx.py report.txt --format csv -o iocs.csv
python3 iocx.py report.txt --types ipv4 --format wazuh-cdb > bad-ips   # Wazuh/OSSEC CDB list
python3 iocx.py report.txt --types sha256 --format plain  # one per line, for EDR hash blocklists
pdftotext vendor-report.pdf - | python3 iocx.py -
```

Example output:

```
url (2)
  https://invoice-portal.top/view/INV-2291.html
  http://198.51.100.77/u.bin
email (1)
  billing@invoice-portal.top
ipv4 (2)
  198.51.100.77
  203.0.113.45
domain (2)
  invoice-portal.top
  cdn-update.example-cloud.net
...
cve (1)
  CVE-2023-23397
mitre (3)
  T1566.001
  T1059.007
  T1071.001
```

No dependencies beyond the Python 3.8+ standard library.

## Tests

```bash
python3 -m pytest tests/
```

## License

MIT
