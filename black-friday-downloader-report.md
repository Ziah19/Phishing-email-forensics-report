# Threat Intelligence Bulletin: Downloader/Dropper Malware Delivered via Black Friday Voucher Phishing Email

Analyst: Faaiziat Akanni
Date of Analysis: August 2026
Classification: TLP:CLEAR (Training/Portfolio Sample)
Source: Malware-Traffic-Analysis.net, Traffic Analysis Exercise (2017-12-15)

---

## Executive Summary

On 14 December 2017, a phishing email impersonating a Black Friday promotional voucher was sent to a corporate target, offering a 45% discount coupon usable on Amazon and other online shops. The email used HTML/CSS styling to mimic a legitimate marketing email and carried a malicious ZIP attachment. Analysis confirms the attachment delivers a **Downloader/Dropper**-family malware (identified as `donvibs`/`dloadr`, associated with malicious Office macro documents), designed to hide its presence and check for installed security software before fetching a secondary payload.

---

## Indicators of Compromise (IOCs)

| Type | Value |
|---|---|
| Email Subject | Woosters Almost Sold Out! Black Friday Prices + Free Shipping For A Few More Hours! |
| Sender (From) | admin367847@airmail.cc |
| Return-Path | admin367847@airmail.cc (matches From) |
| Sender IP | 185.100.85.212 |
| Sending server | cock.li |
| Receiving server | smtp.castillomotorsports.com |
| Mail client (User-Agent) | Roundcube Webmail 1.3.3 |
| X-Priority | 1 (Highest) |
| Attachment filename | BlackXFriday.zip (Black+Friday.zip) |
| MD5 | f75dd471fc651508b5785569fb39e0cb |
| SHA-1 | 07c8d46f2ff4756feb68c95f5f87a62ac98dc72f |
| SHA-256 | 5fd4b1ef7a3069c8ae76b83f220e0beff5b2b7f939357656f4b198ed02cd850c |

---

## Email Analysis

The email presents itself as a limited-time Black Friday promotional voucher, urging the recipient to act before the offer expires, and explicitly suggesting the coupon can be used on "AMAZON AND OTHER ONLINE SHOPS" — a broad, generic claim inconsistent with a real retailer's voucher.

**Red flags identified:**

1. **Single-hop delivery** — unlike the invoice-themed sample analyzed separately, this email shows only one "Received" hop (sender's mail server directly to the victim's server), suggesting a simpler, less obfuscated sending setup.
2. **From/Return-Path match on a free webmail domain** — both addresses point to the same `airmail.cc` account, consistent with a single throwaway address created for this campaign rather than a distinct legitimate business.
3. **Webmail client, not a business mail system** — the `User-Agent: Roundcube Webmail` header shows this was sent through a generic browser-based webmail interface, not a corporate mail platform.
4. **Highest priority flag + urgent subject line** — the email combines `X-Priority: 1 (Highest)` with subject-line urgency ("Almost Sold Out!", "A Few More Hours!"), layering two urgency tactics to pressure quick action.
5. **Polished HTML/CSS design** — the email body uses styled tables and a hosted banner image (via Amazon S3) to visually resemble a professional marketing email, a different social-engineering approach from plain-text invoice lures.
6. **Generic discount lure with a ZIP attachment** — legitimate retail vouchers are not typically distributed as ZIP file attachments.

---

## Malware Analysis

Static analysis (VirusTotal) confirms the attachment is malicious:

- **Detection rate:** 33 out of 67 security vendors flag the file as malicious.
- **Popular threat label:** `downloader.donvibs/dloadr`
- **Threat categories:** downloader, trojan
- **Family labels:** donvibs, dloadr, w2km — the `w2km` tag indicates association with malicious Word 2000-format macro documents, a common real-world delivery mechanism for downloader malware.
- **First seen in the wild:** 2022-04-21 (notably later than the email's 2017 send date, suggesting later resubmission/reuse of the sample).

**Observed behaviors:**
- Hides its own files/directories from the user
- Checks for installed security/antivirus software (evasion reconnaissance)
- Classified as a downloader — designed to retrieve and install a secondary payload rather than act independently

This is a lighter behavioral footprint than a full credential-stealing Trojan, consistent with a downloader's role as a first-stage infection tool.

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Defense Evasion | Hide Artifacts: Hidden Files and Directories | T1564.001 |
| Discovery | Software Discovery: Security Software Discovery | T1518.001 |

---

## Recommendations

1. Block sender domain/IP indicators at the email gateway and firewall.
2. Filter or sandbox ZIP attachments containing Office documents with macros enabled.
3. Disable Office macros by default via Group Policy, allowing exceptions only for verified business documents.
4. Train users to treat unsolicited discount/voucher emails with the same scrutiny as invoice-themed phishing.
5. Deploy EDR alerting on processes that enumerate installed security software (a common pre-payload reconnaissance step).

---

## Analyst Notes

This sample was sourced from Malware-Traffic-Analysis.net (2017-12-15 exercise) for training/portfolio purposes. All analysis was performed safely via header inspection, file hashing, and VirusTotal lookups — the malicious attachment was never opened or executed locally.
