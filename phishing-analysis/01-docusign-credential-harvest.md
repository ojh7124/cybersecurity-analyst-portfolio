# Phishing Analysis 01: DocuSign Impersonation – Credential Harvesting Link

| Field | Detail |
|---|---|
| **Sample** | `sample-7247.eml` ([Phishing Pot](https://github.com/rf-peixoto/phishing_pot)) |
| **Date received** | 2025-06-02 17:55 UTC |
| **Reported by** | Staff member (simulated user report) |
| **Analyst** | Oliver [Surname] |
| **Lure type** | Credential harvesting (malicious link) |
| **Verdict** | 🔴 Malicious |
| **MITRE ATT&CK** | T1566.002 – Phishing: Spearphishing Link |

> **TL;DR:** An email pretending to be a DocuSign signing request, sent through Amazon SES while spoofing an `lge.com` address. SPF and DKIM passed, but only for Amazon's domain, so DMARC failed on alignment. The "Review Document" button leads to a credential harvesting page on a free Netlify subdomain, with the recipient's email address Base64-encoded in the URL to pre-fill the fake login form. Microsoft 365 had already scored it as high-confidence spam (SCL 9) and delivered it to Junk. Verdict: malicious; the sender and URLs were blocked and the email removed from all mailboxes.

> ⚠️ All indicators in this report are **defanged** (`hxxps://`, `example[.]com`). Real recipient addresses have been **redacted**. The sample was handled as text only in an isolated VM and no links were opened.

---

## 1. Report Received

*Scenario: what came in, and how it reached the analyst.*

- A member of staff forwarded a suspicious email from their Junk folder to the security mailbox / raised a ticket via [TODO: Report Phishing button / helpdesk].
- User's concern: *"I've got a DocuSign email saying I need to sign a document today, but I'm not expecting anything. It was in my Junk folder – is it safe to move it to my inbox?"*
- Did the user click the link or enter details? **[TODO: Yes / No / Unknown]**

**Initial actions**
- Obtained the original email as an `.eml` file, so the full headers are preserved.
- Opened in a text editor inside an isolated analysis VM. The email was not opened in a mail client and no links were visited.

📸 **Screenshot placeholder:** *raw `.eml` open in the text editor in the VM*
`![Raw email in text editor](images/sample-7247-raw-eml.png)`

---

## 2. Initial Triage (First Look)

| Field | Value | Observation |
|---|---|---|
| From (display name) | `DocuSign \| Review via e-Sign` | Claims to be DocuSign |
| From (address) | `semi.kim@lge[.]com` | 🚩 An LG Electronics domain, not DocuSign. Genuine DocuSign notifications come from DocuSign's own domain |
| Reply-To | *(not set)* | – |
| Return-Path | `0101019731c8...@us-west-2.amazonses[.]com` | 🚩 Sent through Amazon SES, not LG or DocuSign |
| Subject | `TOP URGENT! Document to review and sign today 2 June 2025` | 🚩 Capitals, "URGENT" and a same-day deadline |
| Date | `Mon, 2 Jun 2025 17:55:25 +0000` | Matches the "today" in the subject |
| Attachments | None | 🚩 The body mentions "Declaration and Final Release.pdf" but nothing is attached, so the only way to the "document" is the link |
| Links | Button "REVIEW DOCUMENT" | 🚩 Goes to a `netlify[.]app` subdomain, not `docusign.com` (see Section 5) |

---

## 3. Email Header Analysis

### 3.1 Delivery Path (Received Chain)
*Read
