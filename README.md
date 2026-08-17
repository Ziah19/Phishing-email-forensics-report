# Phishing Email Forensics & Threat Intel Report

Analysis of a real-world phishing email that delivered a Fareit/Pony credential-stealing Trojan disguised as a PDF invoice. This project demonstrates email header analysis, safe malware triage via VirusTotal, and MITRE ATT&CK technique mapping — core skills for a SOC analyst role.

## What's in this report
- Full email header analysis (sender spoofing, relay hops, red flags)
- Malicious attachment identification (double-extension trick)
- Static/dynamic malware analysis via VirusTotal (hashes, detection rates, sandbox behavior)
- MITRE ATT&CK tactic/technique mapping
- Remediation recommendations

## Tools used
Kali Linux, `grep`, `mpack`, `sha256sum`, VirusTotal

Full report: Phishing-threat-intel-report.md

## Sample source
Email sample from [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) (2017-12-15 Traffic Analysis Exercise), used for training/portfolio purposes.
