# Phishing Analysis 01: DocuSign Credential Harvesting

| | |
|---|---|
| **Sample** | sample-7247.eml (Phishing Pot) |
| **Date received** | 2 June 2025, 17:55 UTC |
| **Type** | Credential harvesting |
| **Impersonating** | DocuSign |
| **Verdict** | Malicious |

**Summary:** A fake DocuSign "document to sign" email sent through Amazon SES using a spoofed `lge.com` address. It uses urgency to push the recipient to click "REVIEW DOCUMENT". The button leads to a Netlify-hosted page, and the link carries the recipient's email address Base64-encoded, most likely to pre-fill a fake login form. DMARC failed, and Outlook put the email in Junk.

---

## 1. Sender Identity

| Field | Value |
|---|---|
| Display name | `DocuSign \| Review via e-Sign` |
| From address | `semi.kim[@]lge[.]com` |
| Return-Path | `0101019731c8b2a9-...@us-west-2[.]amazonses[.]com` |
| Reply-To | None |
| Message-ID domain | `us-west-2[.]amazonses[.]com` |
| Sending IP | `54.240.27[.]22` (Amazon SES, us-west-2) |

**Finding:** The display name claims DocuSign, but the address belongs to `lge.com` (LG Electronics), not a DocuSign domain such as `docusign.net`. The Return-Path and Message-ID show the email was really sent through Amazon SES. The footer says it was sent by "Cali Suderman", which matches neither the display name nor the address.

## 2. Authentication

| Check | Result | Domain | Aligned with From? |
|---|---|---|---|
| SPF | Pass | `us-west-2.amazonses.com` | ❌ No |
| DKIM | Pass | `amazonses.com` | ❌ No |
| DMARC | **Fail** (`action=none`) | `lge.com` | n/a |

**Finding:** SPF and DKIM passed, but only for Amazon SES. That proves Amazon's servers sent the email, not that `lge.com` did. Neither check matches the From domain, so DMARC failed. `action=none` means the receiving server didn't reject or quarantine the email because of the DMARC result. Even so, Outlook's spam filter scored it SCL 9 and put it in Junk.

`lge.com` DMARC policy: `[TODO: dig TXT _dmarc.lge.com or check on MXToolbox]`

## 3. Links

| Displayed text | Real destination (defanged) | VirusTotal |
|---|---|---|
| REVIEW DOCUMENT (`href`) | `hxxps://na3-2494816330289057780140[.]netlify[.]app/QFTHOgC.html#<base64>` | `[TODO]` |
| REVIEW DOCUMENT (hover `title`) | `hxxps://analytics-redirector[.]ziffmedia[.]app/v1.0/emailClick?...redirectUrl=hxxps://cuidemoselagua[.]org[.]es//donperi` | `[TODO]` |
| 1x1 tracking pixel | `hxxps://dispatcher[.]tdotperformance[.]ca/wf/open?upn=...` | `[TODO]` |

**Findings:**
- **Hover text doesn't match the link.** The button's `title` attribute shows a different URL from the one the `href` actually goes to. That URL abuses a legitimate marketing redirect service (ziffmedia) to point at a Spanish `.org.es` site.
- **Free hosting.** The real link goes to a random-looking Netlify subdomain. Free hosting like this is quick to set up and easy to abandon.
- **Encoded victim data.** The `#` fragment `cm9kcmlnby1m...` decodes from Base64 to the original recipient's email address (redacted). This is a common way to pre-fill the fake login page so it looks more convincing.
- **Tracking pixel.** A hidden 1x1 image on a third-party domain tells the attacker when the email is opened.

## 4. Attachments

| Filename | SHA-256 | VirusTotal |
|---|---|---|
| *None* | n/a | n/a |

**Finding:** There's no attachment. The email is a single `text/html` part. The body mentions "Declaration and Final Release. pdf" only as bait to get the recipient to click.

## 5. Social Engineering & Red Flags

| Red flag | Evidence |
|---|---|
| Urgency / pressure | Subject: "TOP URGENT! Document to review and sign today 2 June 2025" |
| Brand impersonation | DocuSign name and blue/yellow colours, "Powered by Docusign" line, copied "About Docusign" footer text |
| Filter evasion | Highlighted in yellow: "If you are unable to Review document file link, please move message to Inbox folder." |
| Secrecy | "Please do not share this email, link, or access code with others." |
| Spelling / grammar | "All document is pending Please DocuSign", "Review document file link", "Release. pdf" |
| Inconsistent branding | Mixes "DocuSign" and "Docusign" |
| Generic greeting | Greets the recipient by email address, not by name |
| Inconsistent sender | `semi.kim@lge.com` in the header, "Cali Suderman" in the footer |
| Broken design | The DocuSign logo `<img>` has no image source, so it doesn't display |

📸 `[TODO: screenshot of rendered email]`
![Rendered email](screenshots/01-rendered-email.png)

## 6. Verification (CyberChef / VirusTotal)

| Tool | What I checked | Result |
|---|---|---|
| CyberChef | `From Quoted Printable` on the email body | Decoded the body to readable HTML |
| CyberChef | `Extract URLs` → `Defang URL` | 3 URLs extracted (Section 3) |
| CyberChef | `From Base64` on the Netlify URL fragment | Recipient's email address (redacted) |
| VirusTotal | Netlify URL (fragment removed before submitting) | `[TODO]` |
| VirusTotal | `cuidemoselagua[.]org[.]es` | `[TODO]` |
| VirusTotal | `54.240.27[.]22` | `[TODO]` (shared Amazon SES IP, so a low score is expected) |

📸 `[TODO: CyberChef screenshots]`
![CyberChef Base64 decode](screenshots/01-cyberchef-base64.png)
![VirusTotal URL result](screenshots/01-virustotal-url.png)

## 7. IOCs

| Type | Indicator (defanged) |
|---|---|
| From | `semi.kim[@]lge[.]com` (spoofed) |
| Sending IP | `54.240.27[.]22` |
| Subject | `TOP URGENT! Document to review and sign today 2 June 2025` |
| URL | `hxxps://na3-2494816330289057780140[.]netlify[.]app/QFTHOgC.html` |
| Domain | `cuidemoselagua[.]org[.]es` |
| Domain | `dispatcher[.]tdotperformance[.]ca` |

## 8. Verdict

**Malicious: credential harvesting.** The spoofed sender, the DMARC failure, the mismatched and encoded links, the urgency language and the instruction to move the email out of Junk all point to an attempt to steal credentials.

**Recommended actions:** Block the sender address and the URLs/domains above. Search mailboxes for the same subject or URL and purge any matches. If anyone clicked, reset their credentials and revoke their active sessions.
