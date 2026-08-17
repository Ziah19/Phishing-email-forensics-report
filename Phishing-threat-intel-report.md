# Threat Intelligence Bulletin: Fareit/Pony Credential-Stealing Malware Delivered via Invoice-Themed Phishing Email

Analyst: Faaiziat Akanni
Date of Analysis: August 2026
Classification: TLP:CLEAR (Training/Portfolio Sample)
Source: Malware-Traffic-Analysis.net, Traffic Analysis Exercise (2017-12-15)

---

## Executive Summary

On 14 December 2017, a phishing email impersonating a business logistics contact ("EVO Logistics Pte Ltd") was sent to a corporate target, requesting confirmation of a "Proforma Invoice" payment. The email carried a malicious ZIP attachment disguised as a PDF using a double file-extension trick (`.pdf.rar.zip`). Analysis confirms the attachment delivers a Windows executable identified by security vendors as a **Fareit/Pony-family credential-stealing Trojan**, which establishes persistence, evades sandbox detection, harvests stored credentials, and communicates with attacker-controlled infrastructure.

---

## Indicators of Compromise (IOCs)

| Type | Value |
|---|---|
| Email Subject | Fw: Re: PI no. SO-P101092262891 |
| Sender (From) | LeHuong-accounts@gmail.com |
| Sender IP (origin hop) | 134.19.187.230 |
| Sender IP (relay hop) | 217.61.97.194 |
| Sending server | 31t11.com |
| Attachment filename | Proforma Invoice P101092292891 TT slip pdf.rar.zip |
| MD5 | 4132a73c448cd2b5813dc2d34868aba9 |
| SHA-1 | 52c4cc2b87bcf41c6acb800f9803bf3f26918614 |
| SHA-256 | 435bfc4c3a3c887fd39c058e8c11863d5dd1f05e0c7a86e232c93d0e979fdb28 |
| Dropped executable | Proforma Invoice P101092292891 TT slip pdf.rar.exe |
| Dropped file (2) | Dubrovna |
| C2/contacted domains | gatinhas.net, www.107hamiltonroad.com, www.ellentscm.info, www.hylexus.com, www.juhanzaitu.com, www.texowipu14.win |
| Contacted IP | 193.203.180.61 (BR) |

---

## Email Analysis

The email presents itself as a payment confirmation from a logistics company, instructing the recipient to disregard formal invoice verification and simply arrange pickup — a social-engineering tactic designed to bypass normal financial-verification processes.

**Red flags identified:**

1. **Sender/domain mismatch** — the "From" address is a personal Gmail account (`LeHuong-accounts@gmail.com`), inconsistent with a legitimate corporate accounts department.
2. **Multi-hop relay** — the email passed through two distinct IP addresses before reaching the victim's mail server, consistent with phishing infrastructure obscuring true origin.
3. **Legacy mail client headers** — headers claim origin from Microsoft Outlook Express 6 (a discontinued ~2003 mail client), unusual for a genuine 2017 business communication and suggestive of spoofed/templated headers.
4. **Urgency/false legitimacy in body text** — the email discourages the recipient from requesting the original tax invoice, reducing the chance of verification.
5. **Double file-extension attachment** — the malicious file is named ending in `.pdf.rar.zip`, designed to visually resemble a PDF while actually being a compressed archive containing an executable.

---

## Malware Analysis

Static and dynamic analysis (VirusTotal, CAPE Sandbox, Zenbox) confirms the attachment is malicious:

- **Detection rate:** 55–60 out of 68–69 security vendors flag the file/executable as malicious.
- **Popular threat label:** `trojan.noon/fareitvb`
- **Family:** Fareit / Pony (a well-documented credential-stealing Trojan family)
- **Sandbox verdicts:** Both CAPE Sandbox and Zenbox independently classified the sample as Malware/Trojan/Evader.

**Observed behaviors:**
- Persistence via autostart registry modification
- Process injection into legitimate processes
- Sandbox/virtualization evasion and anti-debugging checks
- Credential/input capture
- System and file/directory discovery
- Outbound C2 communication over HTTP/DNS to multiple attacker-registered domains
- Drops secondary files, including an additional executable and a JavaScript component

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Persistence | Boot or Logon Autostart Execution | T1547 |
| Privilege Escalation | Process Injection | T1055 |
| Defense Evasion | Virtualization/Sandbox Evasion | T1497 |
| Defense Evasion | Impair Defenses | T1562 |
| Credential Access | Input Capture | T1056 |
| Discovery | System Information Discovery | T1082 |
| Discovery | File and Directory Discovery | T1083 |
| Command and Control | Application Layer Protocol | T1071 |

---

## Recommendations

1. Block sender domain/IP indicators and known C2 domains at the email gateway and firewall.
2. Implement attachment filtering for double-extension files (e.g., `*.pdf.*.zip` patterns).
3. Enforce SPF/DKIM/DMARC validation on inbound mail to flag spoofed or mismatched sender domains.
4. User awareness training on invoice/payment-themed phishing lures.
5. Deploy EDR alerting on autostart registry modifications and unusual process injection behavior.

---

## Analyst Notes

This sample was sourced from Malware-Traffic-Analysis.net (2017-12-15 exercise) for training/portfolio purposes. All analysis was performed safely via header inspection, file hashing, and VirusTotal lookups — the malicious executable was never run or opened locally.
