# CET231 Project P07: Phishing Email Forensics (Team C3-T02)

Static forensic investigation, objective 100-point risk scoring, Indicators of Compromise (IOC) extraction, and operational email-security controls for a 10-email instructor-approved synthetic `.eml` corpus (`E01`-`E10`).

- **Course:** CET231 Cyber & Information Security (Elsewedy University of Technology - SU TECH, Fall 2026)
- **Project Code:** P07 (Track C - Email, Web & Insider Threats)
- **Team / Lab:** Team `C3-T02` | Lab `C3`
- **Standards Referenced:** NIST SP 800-86, ISO/IEC 27037, IETF RFC 5322 / 7208 (SPF) / 6376 (DKIM) / 7489 (DMARC), MITRE ATT&CK (`T1566.001`, `T1566.002`, `T1656`)

---

## 1. Repository Structure

```text
P07_C3-T02_Manual/
|-- README.md
|-- samples/                                  # 10 read-only (+R) inert synthetic .eml samples (E01-E10)
|-- evidence/
|   |-- sha256_ledger.csv                     # 15 SHA-256 hashes (10 .eml + 4 attachments + E08 inner .pdf.js)
|   |-- sha256_ledger.txt                     # Raw PowerShell Get-FileHash + Kali sha256sum ledger
|   |-- headers/                              # E01_headers.txt .. E10_headers.txt (verbatim header blocks)
|   |-- received_chains/                      # E01_received.txt .. E10_received.txt (bottom-to-top hops)
|   |-- url_logs/                             # Defanged URL & CyberChef decode logs (E01, E03, E05, E07-E09)
|   |-- attachment_logs/                      # Static attachment triage logs (E06, E07, E08, E10)
|   `-- screenshots/                          # 25 cropped-only PNG screenshots (PowerShell, VS Code, CyberChef, Kali, VT)
|-- workbooks/
|   |-- P07_Master_Analysis_Workbook.xlsx     # Combined 9-tab formatted Excel workbook
|   |-- P07_Master_Analysis_Workbook.csv      # 10-email master scores, verdicts, citations, SHA-256 hashes
|   |-- Header_Auth_Workbook.csv              # SPF/DKIM/DMARC, header alignment, Received hops, scores
|   |-- URL_Analysis_Matrix.csv               # Defanged URLs, typosquatting, Base64 decodes, URL scores
|   |-- Attachment_Triage_Workbook.csv        # Magic bytes, MIME-vs-magic mismatches, ZIP entries, VT hash checks
|   |-- TC05_Repeatability_Audit.csv          # Repeatability audit sheet (Pass 1 Abdallah + Pass 2 Malak)
|   |-- Validation_Cases_TC01_TC05.csv        # Master Book p. 54 validation case verification matrix
|   `-- Contribution_Ledger.csv               # Deliverable ownership and verification ledger
|-- iocs/
|   `-- consolidated_iocs.csv                 # 27 defanged IOCs (7 IPs, 10 domains, 6 URLs, 4 SHA-256 hashes)
|-- controls/
|   |-- staff_phishing_triage_checklist.pdf   # Standalone 1-page non-technical staff handout
|   |-- 5_gateway_filter_recommendations.pdf  # 5 prioritized SEG rules + Before/After impact matrix
|   `-- phishing_triage_decision_tree.png     # Stretch: 4-gate SOC static triage decision tree
|-- sigma_rules/                              # Stretch: 5 Sigma email-gateway detection rules (.yml)
|-- scripts/                                  # Offline CLI triage wrapper & Sigma validation script
|-- gui_app/                                  # Self-contained offline Tkinter static triage GUI & pytest suite
|-- AI_DISCLOSURE_LOG.md                      # Master Book s.11 AI code/tooling disclosure log
`-- report/                                   # Phase 2 official-template report PDF & 10-minute demo slide deck
```

---

## 2. Environment & Forensic Toolchain

All analysis was performed statically with zero link clicks, zero attachment execution, and zero file uploads to third-party services:

| Tool | Version / Environment | Forensic Role |
|---|---|---|
| **Windows PowerShell** (`Get-FileHash`) | Windows 11 / PowerShell 5.1 | Read-only lock verification (`+R`) and baseline SHA-256 hashing of all 10 `.eml` samples |
| **Visual Studio Code** | Latest stable (plain text mode) | Raw `.eml` header inspection without rendering HTML or loading remote content |
| **Offline CyberChef** | v11.7.0 (local offline HTML) | URL defanging (`Defang URL`), Base64 query decoding (`From Base64`), raw attachment magic-byte inspection (`From Base64 -> To Hexdump`) |
| **Isolated Kali Linux VM** | Hypervisor network adapter disconnected (`100%` ping loss verified) | Static attachment extraction, `file`, `sha256sum`, `unzip -l`, `unzip -p`, and `cat` inspection (`TC-03`) |
| **VirusTotal (Search Tab)** | Web service (SHA-256 hash-only) | Passive reputation lookup by SHA-256 hash only; zero file uploads |

---

## 3. Summary of Investigation Results (`E01`-`E10`)

Scoring rubric: **Authentication (`/30`) + Headers (`/20`) + URLs (`/20`) + Attachments (`/20`) + Content Cues (`/10`, isolated keyword capped `<= 3` per `TC-04`) = `100`**.  
Verdict bands: `0-24` **Benign** | `25-59` **Suspicious** | `60-100` **Phishing** | Missing/malformed mandatory headers = **Inconclusive** (`TC-02`).

| ID | Filename | Scenario | Score | Verdict | Key Evidence |
|---|---|---|---:|---|---|
| **E01** | `email_01_cred_phish_it.eml` | Credential Phishing | 78 | **Phishing** | `SPF=Fail`, `DMARC=Fail`, Hop-1 `203[.]0[.]113[.]45`, typosquat `sutech-m0ck[.]invalid`, Base64 victim email |
| **E02** | `email_02_bec_wire_change.eml` | BEC (Wire Fraud) | 60 | **Phishing** | `SPF/DKIM/DMARC=Fail`, spoofed CFO `From`, hijacked `Reply-To` (`mail-drop[.]invalid`), urgent IBAN change |
| **E03** | `email_03_benign_password_reset.eml` | Benign IT Notice (`TC-04`) | 3 | **Benign** | `SPF/DKIM/DMARC=Pass`, internal relay `10.10.5.12`, official link, `"password"` keyword capped at `3/100` |
| **E04** | `email_04_malformed_headers.eml` | Malformed Transfer (`TC-02`) | N/A | **Inconclusive** | Missing `From`, `0` `Received` hops, missing `Authentication-Results`, invalid `Date`, truncated MIME boundary |
| **E05** | `email_05_suspicious_bec_lookalike.eml` | Lookalike Vendor BEC | 38 | **Suspicious** | Lookalike `sutech-billing-portal[.]test` passes own SPF/DKIM with `DMARC=None` + external `Reply-To` |
| **E06** | `email_06_malware_macro_docm.eml` | Malware Macro `.docm` | 72 | **Phishing** | `SPF/DMARC=Fail`, `Invoice_2026_Q4.docm` (`50 4B 03 04`) with mock `AutoOpen` / `WScript.Shell` strings |
| **E07** | `email_07_malware_double_ext_html.eml` | MIME-Spoof HTML Harvester | 90 | **Phishing** | `Payment_Receipt.pdf.html` claims `application/pdf` over `<!DOCTYPE html>` POST form to `pay-verify[.]invalid` |
| **E08** | `email_08_malware_zip_js_dropper.eml` | ZIP-JS Dropper | 79 | **Phishing** | `SPF/DMARC=Fail`, `Shipping_Label.zip` wraps `Shipping_Label.pdf.js` with `WScript.Shell` + stage-2 URL |
| **E09** | `email_09_suspicious_newsletter_redirect.eml` | Redirect Graymail | 50 | **Suspicious** | Bulk relay `SPF=Pass`, `DKIM/DMARC=None`, Base64 redirect decoded to `hxxps[://]events-portal[.]test/signup` |
| **E10** | `email_10_benign_quarterly_report.eml` | Benign Bulletin + PDF | 0 | **Benign** | `SPF/DKIM/DMARC=Pass`, internal relay `10.10.5.15`, genuine `%PDF-1.4` matching `application/pdf` |

---

## 4. Reproducing Hash & Integrity Verification

Run the following read-only PowerShell command from the repository root to verify all 10 `.eml` files against `evidence/sha256_ledger.csv`:

```powershell
Get-ChildItem .\samples\*.eml | Sort-Object Name | Get-FileHash -Algorithm SHA256 |
  Select-Object @{Name='Filename';Expression={Split-Path $_.Path -Leaf}}, Algorithm, Hash |
  Format-Table -AutoSize
```

To confirm zero live (undefanged) URLs exist across all evidence logs, workbooks, and IOC files:

```powershell
Select-String -Path .\evidence\*\*.txt, .\workbooks\*.csv, .\iocs\*.csv -Pattern "https?://"
```

Expected output: **0 matches**.

---

## 5. Defensive Deliverables & Validation

- **Consolidated IOCs (`iocs/consolidated_iocs.csv`):** 27 defanged indicators (7 external IPs, 10 domains, 6 URLs, 4 attachment SHA-256 hashes) mapped to MITRE ATT&CK (`T1566.001`, `T1566.002`, `T1656`).
- **Gateway Controls (`controls/5_gateway_filter_recommendations.pdf`):** Five prioritized SEG rules (DMARC `p=reject`, deep attachment/magic-byte inspection, lookalike/Reply-To detection, click-time URL rewriting, RFC 5322 header gate) achieving **5/5 Phishing blocked (100%)**, **2/2 Suspicious flagged**, **1/1 Malformed quarantined**, and **0/2 Benign false positives**.
- **Staff Handout (`controls/staff_phishing_triage_checklist.pdf`):** Standalone 1-page, plain-English checklist with zero technical jargon for non-technical employees.
- **Validation Cases (`workbooks/Validation_Cases_TC01_TC05.csv`):** All five checks (`TC-01` through `TC-05`) passed (`3/3` exact agreement between Pass 1 and Pass 2 in `workbooks/TC05_Repeatability_Audit.csv`).
- **Stretch Bonus (`sigma_rules/`, `scripts/validate_sigma_rules.py`):** 5 Sigma email-gateway rules validated (`5/5 PASS`, `0` benign false positives across `E03` and `E10`) plus `controls/phishing_triage_decision_tree.png`.

---

## 6. Safety, Ethics & Legal Compliance

- **100% Synthetic Inert Data:** All 10 `.eml` samples use exclusively RFC 2606 reserved domains (`.example`, `.test`, `.invalid`), RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), RFC 1918 internal relay IPs (`10.10.5.x`), and inert mock attachments with zero executable malware.
- **Handling Policy:** Never open `.eml` files in a mail client, never click links, never execute attachments, and never upload files to public sandboxes.
- **Legal Compliance:** No real mailboxes or personal data were collected or processed, complying with Egyptian Anti-Cybercrime Law No. 175 of 2018 and Personal Data Protection Law No. 151 of 2020.

---

## 7. Interactive Offline Static Triage GUI (`gui_app/`)

A self-contained Python `tkinter`/`ttk` desktop workbench is included in `gui_app/` (zero external runtime dependencies; 100% read-only and offline per `TC-03`). It reads `samples/` (`E01`-`E10`) and verifies hashes against `evidence/sha256_ledger.csv` without modifying any repository files, while also supporting live triage of unseen `.eml` test samples during the demo and viva:

```powershell
# Launch the desktop forensic GUI (auto-loads samples/ E01-E10 read-only)
python .\gui_app\main.py

# Optional headless CLI verification summary across E01-E10
python .\gui_app\main.py --cli

# Run the automated pytest validation suite (TC-01..TC-05 & workbook parity)
pytest .\gui_app\tests -v
```
