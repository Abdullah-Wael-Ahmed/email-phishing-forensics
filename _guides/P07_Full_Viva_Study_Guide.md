# CET231 P07: Phishing Email Forensics - Complete Viva & Team Study Guide

**Course:** CET231 Cyber & Information Security (SU TECH, Fall 2026)  
**Project:** P07 - Phishing Email Forensics | **Team:** C3-T02 (Lab C3)  
**Purpose:** Plain-English, end-to-end briefing so any team member can understand the entire project flow, forensic evidence, scoring rubric, all 10 emails, controls, live unseen-email test, and cross-functional viva questions in 15 minutes.  
*(Internal study file inside `_guides/`: delete `_guides/` before zipping the final LMS package.)*

---

## 1. The Big Picture: Why We Did This & How Everything Fits Together

### The Problem
Security Operations Centres (SOCs) and non-technical employees receive credential phishing, malicious attachments, and Business Email Compromise (BEC) daily. Judging an email by its **display name** (like "CFO" or "IT Helpdesk") or **subject line** fails because attackers forge display names easily, and blocking emails just for containing words like `"password"` causes false positives on legitimate IT notices.

### What We Built
We took **10 instructor-approved, 100% synthetic `.eml` emails (`E01` to `E10`)**, investigated them using real, safe, static forensic tools, scored every email with an objective **100-point rubric**, extracted **27 defanged Indicators of Compromise (IOCs)**, and translated those findings into two operational defenses:
1. **Five prioritized Secure Email Gateway (SEG) filter recommendations** (`controls/5_gateway_filter_recommendations.pdf`)
2. **A 1-page, jargon-free Staff Phishing Triage Checklist** (`controls/staff_phishing_triage_checklist.pdf`)

### End-to-End 5-Step Forensic Workflow (NIST SP 800-86 + ISO/IEC 27037)
We followed the standard **Collection -> Examination -> Analysis -> Reporting** forensic sequence:

| Step | What We Did | Real Tools Used | Why We Did It |
|---|---|---|---|
| **1. Preserve & Hash** | Locked all 10 `.eml` files read-only (`+R`), computed SHA-256 hashes before touching them, saved baseline ledger + terminal screenshot (`00_baseline_sha256.png`). | Windows PowerShell 5.1 (`Get-FileHash -Algorithm SHA256`) | **ISO/IEC 27037 chain of custody:** proves the evidence was never altered during investigation. |
| **2. Header, Auth & Path Forensics** | Opened `.eml` files strictly as raw plain text (never in Outlook/Mail). Saved verbatim header blocks, traced every `Received:` hop bottom-to-top, checked `From`, `Return-Path`, `Reply-To`, `Message-ID`, `X-Originating-IP`, and `Authentication-Results` (SPF/DKIM/DMARC). | VS Code (plain text), cropped header screenshots (`E01_header.png`-`E10_header.png`) | Exposes spoofed senders, auth failures, Reply-To hijacking, external relays, and malformed headers (`E04`). |
| **3. Offline URL Forensics** | Extracted all links without clicking. Defanged every URL (scheme `http`/`https` -> `hxxp`/`hxxps`, `.` -> `[.]`) and decoded Base64 query parameters (`E01` `u=`, `E09` `dest=`). | Offline CyberChef (local HTML, zero network) | **Safety (`TC-03`):** prevents accidental clicks/callbacks while revealing typosquatting (`sutech-m0ck`) and hidden redirect targets. |
| **4. Offline Static Attachment Triage** | Booted Kali Linux VM, **disconnected the hypervisor network adapter** (`kali_vm_disconnected.png` proving 100% ping loss). Checked raw magic bytes in CyberChef (`From Base64 -> To Hexdump`), extracted attachments statically in Kali, ran `file`, `sha256sum`, `unzip -l`, `unzip -p`, `cat` (zero execution!), appended attachment hashes to the SHA-256 ledger, and ran **VirusTotal hash-only** lookup (zero file uploads). | Offline CyberChef, Offline Kali VM (`file`, `sha256sum`, `unzip`, `cat`), VirusTotal Search (hash-only) | Exposes MIME spoofing (`E07`), macro indicators (`E06`), and nested double-extension scripts (`E08`) without ever executing a payload or leaking files to third-party servers. |
| **5. Score, Validate, IOCs & Controls** | Applied the 100-point rubric to all 10 emails, validated `TC-01`-`TC-05`, compiled 27 defanged IOCs mapped to MITRE ATT&CK, merged all 7 CSV tabs into `P07_Master_Analysis_Workbook.xlsx`, and produced the 1-page Staff Checklist + 5 Gateway Filters. | Excel/CSV, MITRE ATT&CK framework | Turns raw forensic artifacts into repeatable verdicts and concrete prevention rules with 0% false positives on benign mail. |

---

## 2. Project Folder Structure Map (`P07_C3-T02_Manual/`)

Every file in the submission workspace has a clear forensic job:

```text
P07_C3-T02_Manual/
|-- samples/                          # 10 locked Read-Only (+R) synthetic .eml files (E01-E10)
|-- evidence/
|   |-- sha256_ledger.csv & .txt      # 15 SHA-256 hashes (10 .eml + 4 attachments + E08 inner .pdf.js)
|   |-- headers/                      # E01_headers.txt .. E10_headers.txt (verbatim raw headers)
|   |-- received_chains/              # E01_received.txt .. E10_received.txt (bottom-to-top hops)
|   |-- url_logs/                     # Defanged URL & decoded param logs (E01, E03, E05, E07, E08, E09)
|   |-- attachment_logs/              # Static attachment triage logs (E06, E07, E08, E10)
|   `-- screenshots/                  # 25 cropped-only PNG screenshots (PowerShell, VS Code, CyberChef, Kali, VT)
|-- workbooks/
|   |-- P07_Master_Analysis_Workbook.xlsx  # Combined 7-tab formatted Excel workbook
|   |-- P07_Master_Analysis_Workbook.csv   # 10-email master scores, verdicts, citations, hashes
|   |-- Header_Auth_Workbook.csv           # SPF/DKIM/DMARC, headers, hops, Auth & Header scores
|   |-- URL_Analysis_Matrix.csv            # Defanged URLs, typosquats, Base64 decodes, URL scores
|   |-- Attachment_Triage_Workbook.csv     # Magic bytes, MIME mismatches, inner ZIPs, VT hash checks
|   |-- TC05_Repeatability_Audit.csv       # Repeatability sheet (Pass 1 recorded; Pass 2 noted N/A Solo)
|   |-- Validation_Cases_TC01_TC05.csv     # Master Book p. 54 test case verification table
|   `-- Contribution_Ledger.csv            # Accurate record of work & verified deliverable paths
|-- iocs/
|   `-- consolidated_iocs.csv         # 27 defanged IOCs (7 IPs, 10 domains, 6 URLs, 4 SHA-256) + ATT&CK
|-- controls/
|   |-- staff_phishing_triage_checklist.pdf      # 1-page non-technical staff handout (zero jargon)
|   `-- 5_gateway_filter_recommendations.pdf     # 5 prioritized SEG rules + Before/After matrix
`-- report/                           # Final 12-15 page IEEE report PDF & 10-min demo slides
```

---

## 3. Core Forensic Concepts Explained Simply (Crash Course for Viva)

### A. Email Authentication: SPF, DKIM, DMARC & Alignment
- **SPF (RFC 7208):** Checks whether the **sending server's IP address** is authorized by the DNS record of the `Return-Path` (envelope sender) domain.
- **DKIM (RFC 6376):** A cryptographic digital signature verifying the email was signed by the stated domain (`d=`) and was **not modified in transit**.
- **DMARC (RFC 7489):** Connects SPF and DKIM to the visible **`From:` header** (this is called **alignment**) and tells the receiving gateway what to do on failure (`p=none`, `p=quarantine`, or `p=reject`).
- **Key Viva Trap Question:** *"If SPF and DKIM both pass, is the email safe?"*  
  **Answer:** **NO!** Look at **`E05`**: the attacker registered their own lookalike domain (`sutech-billing-portal[.]test`), set up valid SPF and DKIM for that lookalike domain, and sent a BEC email with `DMARC=None` and an external `Reply-To` (`external-finance[.]invalid`). Auth only proves the domain owner sent it; it does **not** prove the domain is trustworthy!

### B. Reading `Received:` Headers Bottom-to-Top
- Every mail server that touches an email prepends a new `Received:` header at the **top** of the header block.
- Therefore, to trace the real journey chronologically, we read **from bottom to top**:
  - **Bottom `Received:` = Hop 1 (Origin):** Who actually handed the message to our edge gateway (`edge-gw.sutech-mock.example`). Legitimate internal mail (`E03`, `E10`) comes from internal RFC 1918 IPs (`10.10.5.12`, `10.10.5.15`). Spoofed phishing/BEC/malware (`E01`, `E02`, `E06`-`E08`) arrives from external IPs (`203.0.113.x`, `198.51.100.x`) even when `From:` pretends to be `@sutech-mock.example`.
  - **Top `Received:` = Hop 2 (Final Delivery):** Internal handoff from `edge-gw.sutech-mock.example [10.10.5.10]` to `mailbox01.sutech-mock.example` (2-4 second transit delay).

### C. URL Defanging & Base64 Decoding
- **Defanging** replaces `http`/`https` with `hxxp`/`hxxps` and dots `.` with `[.]` (e.g., `hxxps[://]sutech-m0ck[.]invalid`). This makes URLs impossible to accidentally click in Excel, CSVs, PDFs, or emails. We verified **0 live URLs** across every output file.
- **Base64 Decoding (Offline CyberChef):** Attackers encode victim emails or redirect URLs in Base64 to evade simple keyword filters:
  - In **`E01`**: `u=c3RhZmYudXNlcjAxQHN1dGVjaC1tb2NrLmV4YW1wbGU=` decoded to `staff.user01@sutech-mock.example` (pre-filling the victim's email on the phishing page).
  - In **`E09`**: `dest=aHR0cHM6Ly9ldmVudHMtcG9ydGFsLnRlc3Qvc2lnbnVw` decoded to `hxxps[://]events-portal[.]test/signup`.

### D. Magic Bytes vs. File Extensions & MIME Types
- A **filename extension** (`.pdf`) and a MIME **`Content-Type`** (`application/pdf`) are just plain-text labels that an attacker can type arbitrarily.
- **Magic bytes** are the actual first bytes of a file's binary structure:
  - `50 4B 03 04` (`PK..`) = ZIP archive / Office Open XML (`.zip`, `.docm`) -> seen in `E06` and `E08`.
  - `25 50 44 46 2D 31 2E 34` (`%PDF-1.4`) = Genuine PDF -> seen in `E10`.
  - `3C 21 44 4F 43 54 59 50 45` (`<!DOCTYPE`) = HTML web page -> seen in **`E07`**, exposing that `Payment_Receipt.pdf.html` (which lied and claimed `application/pdf`) is actually a credential-harvesting HTML form!
- **Why we used VirusTotal by SHA-256 hash only:** Uploading suspicious files to public sandboxes risks leaking confidential organizational data (violating Egyptian Data Protection Law No. 151/2020 and Phase 1 Risk R5). Hash-only lookup queries reputation passively without uploading bytes. Because our samples are synthetic, VT returns 0 matches ("not found"), which also illustrates a real-world limitation: hash-only checks cannot catch brand-new/zero-day files alone, which is why static magic-byte/string inspection is essential.

### E. Safety, Ethics & Legal Compliance
- All 10 `.eml` files are **100% synthetic and inert** (approved by the lab instructor), using only **RFC 2606** reserved domains (`.example`, `.test`, `.invalid`), **RFC 5737** test IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), and RFC 1918 internal IPs (`10.10.5.x`). Zero real mailboxes, zero personal data, zero live malware, complying with **Egyptian Anti-Cybercrime Law No. 175 of 2018** and **Personal Data Protection Law No. 151 of 2020**.

---

## 4. Our 100-Point Evaluation Rubric & Validation Cases (`TC-01`-`TC-05`)

### Step 0: Mandatory Header Gate (`TC-02`)
Before scoring anything, check whether mandatory RFC 5322 / forensic headers (`From`, `Received`, `Authentication-Results`, valid `Date`) are present. If mandatory headers are missing or corrupted (`E04`), **STOP and classify `Inconclusive` (score `N/A`) - never guess!**

### The 5 Scoring Buckets (Total = 100 Points)

| Bucket | Max Pts | Exact Point Rules Used |
|---|---:|---|
| **1. Authentication** | **30** | **SPF:** `Pass`=0, `Softfail`=6, `Fail`/`None`=10. **DKIM:** `Pass`=0, `None`=8, `Fail`=10. **DMARC:** `Pass`=0, `None`=10, `Fail`=12. *(Capped at 30).* |
| **2. Headers & Path** | **20** | `Return-Path` domain != `From` (+6); `Reply-To` domain != `From` (+6); `Message-ID` domain != `From` (+4); Untrusted external Hop-1 IP / `X-Originating-IP` (+4). *(Capped at 20; clean internal aligned mail = 0).* |
| **3. URL Indicators** | **20** | Official domain or no URL = 0; Embedded stage-2 script URL = 8; Lookalike vendor domain/path = 10; Base64 redirect tracker = 14; Embedded HTML credential POST form = 15; Typosquat + credential lure + Base64 victim param = 20. |
| **4. Attachments** | **20** | No attachment or verified clean PDF baseline (`E10`) = 0; Macro `.docm` with `AutoOpen`/`WScript.Shell` (`E06`), MIME-spoofed double-ext `.pdf.html` (`E07`), or `.zip` containing double-ext `.pdf.js` (`E08`) = 20. |
| **5. Content Cues** | **10** | Neutral = 0; **Isolated keyword like `"password"` alone capped at <= 3 (`TC-04`!)**; Promo urgency = 4; Delivery/payment urgency = 7-8; Confidential urgent executive wire/IBAN change = 10. |

### Verdict Bands
- **`0 - 24` = Benign** (`E03`, `E10`)
- **`25 - 59` = Suspicious** (`E05`, `E09`)
- **`60 - 100` = Phishing** (`E01`, `E02`, `E06`, `E07`, `E08`)
- **Missing/Corrupt Mandatory Headers = Inconclusive** (`E04`)

### Validation Cases Summary (`Validation_Cases_TC01_TC05.csv`)
- **`TC-01` (Normal 10-Email Corpus): PASS** - All 10 emails hashed (SHA-256) and classified with >= 2 verbatim citations and screenshots (`5 Phishing, 2 Suspicious, 2 Benign, 1 Inconclusive`).
- **`TC-02` (Malformed Headers - `E04`): PASS** - Missing `From`, `Received`, `Authentication-Results`, invalid `Date`, truncated MIME boundary -> classified **`Inconclusive` (`N/A`)** without guessing.
- **`TC-03` (Safe Handling of Links/Attachments): PASS** - Zero links clicked, zero attachments executed, all URLs defanged offline in CyberChef (0 live URLs), attachments analyzed statically in network-disconnected Kali VM (`kali_vm_disconnected.png`, 100% ping loss), VirusTotal queried by SHA-256 hash only (`E10_virustotal_pdf.png`).
- **`TC-04` (Benign `"password"` Edge Case - `E03`): PASS** - Contains `"password"` twice, yet scores **`3/100 Benign`** because isolated keyword cues are capped at `<= 3` and cannot override aligned `SPF/DKIM/DMARC = Pass` and clean internal headers.
- **`TC-05` (Second-Analyst Repeatability on `E01`, `E03`, `E05`): N/A (Solo Execution)** - Pass 1 completed cleanly (`E01`=78, `E03`=3, `E05`=38); independent second-analyst Pass 2 was not run because the technical work was executed solo, and this scope limitation is disclosed transparently in `TC05_Repeatability_Audit.csv`, `Contribution_Ledger.csv`, and Report Section 6.

---

## 5. End-to-End Walkthrough of All 10 Emails (`E01` - `E10`)

### E01 - `email_01_cred_phish_it.eml` -> **PHISHING (78 / 100)**
- **Score Math:** Auth `30` + Header `20` + URL `20` + Attachment `0` + Content `8` = **78**
- **Scenario:** Fake "IT Helpdesk Support" urgent 2-hour SSO account suspension lure.
- **Headers & Path:** `From:` spoofs `it-support@sutech-mock.example`, but `SPF=Fail`, `DKIM=None`, `DMARC=Fail`. `Return-Path` and `Message-ID` belong to `mailer-relay[.]invalid`, `Reply-To` points to typosquatted `sutech-m0ck[.]invalid`, and Hop 1 originated externally from `203[.]0[.]113[.]45` (`+3s` to mailbox).
- **URL (CyberChef):** Defanged to `hxxps[://]sutech-m0ck[.]invalid/sso/verify?u=...&next=login` (zero `0` replacing `o` in `m0ck`). Decoding Base64 `u=` revealed victim address `staff.user01@sutech-mock.example`.
- **MITRE ATT&CK:** `T1566.002` (Spearphishing Link).
- **Evidence Files:** `E01_header.png`, `E01_cyberchef_url.png`, `E01_cyberchef_b64.png`, `E01_received.txt`, `E01_urls.txt`.
- **One-Sentence Viva Summary:** *"E01 is classic credential phishing (78/100) spoofing IT Helpdesk with failed SPF/DMARC, an external relay IP, a typosquatted `sutech-m0ck` link, and a Base64-encoded victim email parameter decoded offline in CyberChef."*

---

### E02 - `email_02_bec_wire_change.eml` -> **PHISHING (60 / 100)**
- **Score Math:** Auth `30` + Header `20` + URL `0` + Attachment `0` + Content `10` = **60**
- **Scenario:** Business Email Compromise (BEC) impersonating "Dr. Karim Mansour (CFO)" demanding a confidential supplier IBAN bank update before 16:00.
- **Headers & Path:** `SPF=Fail`, `DKIM=Fail` (signature verification failed), `DMARC=Fail`. `From:` spoofs `cfo@sutech-mock.example`, `Return-Path` & `Message-ID` use `smtp-drop[.]invalid`, `Reply-To` diverts replies to `cfo.finance.office@mail-drop[.]invalid`, and Hop 1 comes externally from `198[.]51[.]100[.]22`.
- **URLs / Attachments:** None (`0` + `0`). Proves phishing/BEC can still cross `60/100` purely via authentication failure, header spoofing, `Reply-To` hijacking, and high-urgency wire-fraud pretext!
- **MITRE ATT&CK:** `T1656` (Impersonation / BEC).
- **Evidence Files:** `E02_header.png`, `E02_headers.txt`, `E02_received.txt`.
- **One-Sentence Viva Summary:** *"E02 is executive BEC wire fraud (60/100) with no links or attachments, caught through complete SPF/DKIM/DMARC failure, an external spoofed IP, and a hijacked Reply-To address."*

---

### E03 - `email_03_benign_password_reset.eml` -> **BENIGN (3 / 100) [TC-04 Edge Case]**
- **Score Math:** Auth `0` + Header `0` + URL `0` + Attachment `0` + Content `3` *(capped)* = **3**
- **Scenario:** Legitimate routine IT notice reminding staff that their account password expires in 14 days.
- **Headers & Path:** `SPF=Pass`, `DKIM=Pass` (aligned `d=sutech-mock.example`), `DMARC=Pass`. `Return-Path`, `From`, and `Message-ID` all align cleanly; `Reply-To` absent; Hop 1 is authorized internal IAM server `10.10.5.12` -> `edge-gw 10.10.5.10` (`+2s`).
- **URL:** Defanged official link `hxxps[://]portal[.]sutech-mock[.]example/account` (`0/20`).
- **Why It Matters (`TC-04`):** Contains the word `"password"`, which naive keyword filters flag as phishing. Our rubric caps isolated keyword cues at `<= 3/100`, proving **0% false positives** on routine IT alerts.
- **Evidence Files:** `E03_header.png`, `E03_headers.txt`, `E03_received.txt`, `E03_urls.txt`.
- **One-Sentence Viva Summary:** *"E03 is our TC-04 benign edge case (3/100): although it mentions 'password', aligned SPF/DKIM/DMARC, internal hops, and the official portal link confirm it is safe and our keyword cap prevents a false positive."*

---

### E04 - `email_04_malformed_headers.eml` -> **INCONCLUSIVE (N/A) [TC-02 Edge Case]**
- **Score Math:** Mandatory Header Gate Failed -> **N/A (Inconclusive)**
- **Scenario:** Corrupted/truncated transfer missing critical forensic headers.
- **Headers & Path:** Only 5 lines exist (`To`, `Subject`, `Date`, `MIME-Version`, `Content-Type`). **Missing** mandatory `From:`, **0 `Received:` hops**, **missing `Authentication-Results`**, invalid `Date: NOT-A-VALID-RFC5322-DATE`, and truncated MIME boundary `====TRUNCATED_BOUNDARY_E04====`.
- **Why It Matters (`TC-02`):** Forensics requires evidence, never guesswork. Because sender identity and delivery route cannot be verified, the rubric mandates `Inconclusive` and Gateway Filter F5 quarantines such messages for SOC inspection.
- **Evidence Files:** `E04_header.png`, `E04_headers.txt`, `E04_received.txt`.
- **One-Sentence Viva Summary:** *"E04 is our TC-02 edge case: missing From, Received, and Authentication-Results headers plus an invalid Date make attribution impossible, so we classify it Inconclusive instead of guessing."*

---

### E05 - `email_05_suspicious_bec_lookalike.eml` -> **SUSPICIOUS (38 / 100)**
- **Score Math:** Auth `10` + Header `10` + URL `10` + Attachment `0` + Content `8` = **38**
- **Scenario:** Lookalike "Billing Desk - SU TECH Partner" asking finance to update December invoice bank settlement details.
- **Headers & Path:** Sender domain `sutech-billing-portal[.]test` **passes its own `SPF=Pass` and `DKIM=Pass`**, but has `DMARC=None` (`+10`). `Return-Path` and `Message-ID` match the lookalike domain, but `Reply-To` diverts to a different external domain (`external-finance[.]invalid`, `+6`) from external IP `192[.]0[.]2[.]88` (`+4`).
- **URL (CyberChef):** Lookalike domain link `hxxps[://]sutech-billing-portal[.]test/remit/update-bank` (`+10`).
- **Why It Matters:** Demonstrates why `SPF=Pass` + `DKIM=Pass` does **not** guarantee safety (attackers authenticate their own lookalike domains!). Scored `38/100` (`Suspicious`) -> requires SOC review + Filter F3 external banner/hold.
- **MITRE ATT&CK:** `T1566.002`, `T1656`.
- **Evidence Files:** `E05_header.png`, `E05_cyberchef_url.png`, `E05_received.txt`, `E05_urls.txt`.
- **One-Sentence Viva Summary:** *"E05 is a Suspicious lookalike vendor BEC (38/100) that passes its own SPF and DKIM, proving why we must also check DMARC, lookalike domains, and external Reply-To mismatches."*

---

### E06 - `email_06_malware_macro_docm.eml` -> **PHISHING (72 / 100)**
- **Score Math:** Auth `30` + Header `14` + URL `0` + Attachment `20` + Content `8` = **72**
- **Scenario:** Fake "Accounts Receivable" overdue invoice urging the victim to "Enable Content to View" an attached `.docm` file.
- **Headers & Path:** `SPF=Fail`, `DKIM=None`, `DMARC=Fail` (`30`). `From:` spoofs `invoices@sutech-mock.example`, while `Return-Path` and `Message-ID` are `inv-sender[.]invalid` from external IP `198[.]51[.]100[.]51` (`14`).
- **Attachment (CyberChef + Offline Kali VM):** `Invoice_2026_Q4.docm` (`SHA-256: D866CC9F...`). Magic bytes `50 4B 03 04` (OOXML ZIP). Static `unzip -l` & `unzip -p` in offline Kali exposed `word/vbaProject_INERT_MOCK.txt` containing `Sub AutoOpen()`, `CreateObject("WScript.Shell")`, and mock `powershell -NoP -W Hidden -Enc`. Never executed; VT hash-only = 0 matches (synthetic).
- **MITRE ATT&CK:** `T1566.001` (Spearphishing Attachment).
- **Evidence Files:** `E06_header.png`, `E06_cyberchef_docm.png`, `E06_docm_powershell.png`, `TC03_kali_file_sha256.png`, `E06_attachments.txt`.
- **One-Sentence Viva Summary:** *"E06 is macro-malware phishing (72/100) combining spoofed SPF/DMARC with a `.docm` attachment whose static Kali inspection revealed `AutoOpen`, `WScript.Shell`, and hidden PowerShell indicators."*

---

### E07 - `email_07_malware_double_ext_html.eml` -> **PHISHING (90 / 100) [Highest Risk]**
- **Score Math:** Auth `28` + Header `20` + URL `15` + Attachment `20` + Content `7` = **90**
- **Scenario:** Fake "Treasury Payment Gateway" demanding immediate confirmation via an attached "PDF" receipt.
- **Headers & Path:** `SPF=Softfail` (+6), `DKIM=Fail` (+10), `DMARC=Fail` (+12) = `28`. `From:` spoofs `receipts@sutech-mock.example`, `Return-Path`/`Message-ID` use `pay-notify[.]invalid`, `Reply-To` is `support@pay-verify[.]invalid`, Hop 1 IP `203[.]0[.]113[.]99` (`20`).
- **Attachment & Embedded URL (CyberChef + Offline Kali VM):** `Payment_Receipt.pdf.html` (`SHA-256: 6D8A2BF8...`) has a **double extension (`.pdf.html`)** and **MIME spoofing**: declared as `application/pdf`, yet CyberChef hexdump (`3C 21 44 4F 43 54 59 50 45` = `<!DOCTYPE html>`) and Kali `file` (`HTML document, ASCII text`) proved it is an HTML credential harvester posting credentials to `hxxps[://]pay-verify[.]invalid/harvest/session` (`+15` URL score).
- **MITRE ATT&CK:** `T1566.001`.
- **Evidence Files:** `E07_header.png`, `E07_cyberchef_html_mismatch.png`, `E07_harvest_form.png`, `TC03_kali_file_sha256.png`, `E07_attachments.txt`, `E07_urls.txt`.
- **One-Sentence Viva Summary:** *"E07 is our highest-scoring phishing email (90/100), combining failed auth, a double extension (`.pdf.html`), MIME spoofing (`application/pdf` vs `<!DOCTYPE html>` magic bytes), and an embedded credential-harvesting POST form."*

---

### E08 - `email_08_malware_zip_js_dropper.eml` -> **PHISHING (79 / 100)**
- **Score Math:** Auth `30` + Header `14` + URL `8` + Attachment `20` + Content `7` = **79**
- **Scenario:** Fake "Express Courier Desk" delivery failure urging the recipient to open an attached zipped shipping label immediately.
- **Headers & Path:** `SPF=Fail`, `DKIM=None`, `DMARC=Fail` (`30`). `From:` spoofs `dispatch@courier-mock.example`, `Return-Path`/`Message-ID` use `parcel-dispatch[.]invalid`, external Hop 1 IP `198[.]51[.]100[.]77` (`14`).
- **Attachment & Embedded URL (CyberChef + Offline Kali VM):** `Shipping_Label.zip` (`SHA-256: 56A5286D...`, magic `50 4B 03 04`) wraps a double-extension script `Shipping_Label.pdf.js` (`SHA-256: 1A4ECF06...`). Static `unzip -p` in offline Kali revealed `WScript.Shell` and mock stage-2 payload URL `hxxps[://]cdn-stage[.]invalid/drop/payload.bin` (`+8` URL score). Never executed!
- **MITRE ATT&CK:** `T1566.001`.
- **Evidence Files:** `E08_header.png`, `E08_cyberchef_zip.png`, `E08_js_script.png`, `TC03_kali_file_sha256.png`, `E08_attachments.txt`, `E08_urls.txt`.
- **One-Sentence Viva Summary:** *"E08 is a ZIP-based dropper phishing email (79/100) with failed SPF/DMARC and a `.zip` archive hiding a double-extension `Shipping_Label.pdf.js` stub referencing `WScript.Shell` and a stage-2 download URL."*

---

### E09 - `email_09_suspicious_newsletter_redirect.eml` -> **SUSPICIOUS (50 / 100)**
- **Score Math:** Auth `18` + Header `14` + URL `14` + Attachment `0` + Content `4` = **50**
- **Scenario:** Unsolicited "Tech Summit Events" marketing blast urging staff to claim a free pass today.
- **Headers & Path:** External bulk relay `192[.]0[.]2[.]140` passes `SPF=Pass` for `bulk-mailer[.]test`, but `DKIM=None` (+8) and `DMARC=None` (+10) = `18`. `Return-Path` (`bulk-mailer[.]test`) mismatches `From:` (`promo-relay[.]test`) + `Message-ID` mismatch + external IP = `14`.
- **URL (CyberChef):** Tracker link `hxxps[://]click[.]bulk-mailer[.]test/r?dest=...` hides its true destination in Base64; CyberChef (`From Base64 -> Defang URL`) decoded it to `hxxps[://]events-portal[.]test/signup` (`+14`).
- **Why It Is Suspicious (Not Phishing):** No credential form, no malware, no direct brand impersonation, so `50/100` puts it cleanly in `Suspicious` (graymail/obfuscated redirect for SOC review and Filter F4 URL rewriting).
- **MITRE ATT&CK:** `T1566.002`.
- **Evidence Files:** `E09_header.png`, `E09_cyberchef_b64_defang.png`, `E09_received.txt`, `E09_urls.txt`.
- **One-Sentence Viva Summary:** *"E09 is Suspicious graymail (50/100): an unauthenticated bulk relay (`DKIM=None`, `DMARC=None`) with mismatched headers and a Base64-obfuscated redirect URL decoded offline in CyberChef."*

---

### E10 - `email_10_benign_quarterly_report.eml` -> **BENIGN (0 / 100) [Clean Attachment Baseline]**
- **Score Math:** Auth `0` + Header `0` + URL `0` + Attachment `0` + Content `0` = **0**
- **Scenario:** Legitimate internal "Q4 2026 Campus Sustainability Bulletin" with a clean 1-page PDF attachment.
- **Headers & Path:** `SPF=Pass`, `DKIM=Pass` (aligned), `DMARC=Pass` (`0`). Clean internal hops `10.10.5.15 -> 10.10.5.10` (`+2s`), matching `From`/`Return-Path`/`Message-ID` (`0`).
- **Attachment (CyberChef + Kali + VT Hash-Only):** `Q4_2026_Sustainability_Bulletin.pdf` (`SHA-256: B1E365E5...`). CyberChef hexdump verified genuine `%PDF-1.4` magic bytes (`25 50 44 46 2D 31 2E 34`) matching `application/pdf`; Kali `file` confirmed 1-page PDF; VT hash-only search (`E10_virustotal_pdf.png`) showed 0 detections with zero upload.
- **Why It Matters:** Acts as our clean attachment baseline proving that Filter F2 blocks malicious attachments (`E06`-`E08`) with **0 false positives** on genuine PDFs.
- **Evidence Files:** `E10_header.png`, `E10_cyberchef_pdf.png`, `E10_virustotal_pdf.png`, `TC03_kali_file_sha256.png`, `E10_attachments.txt`.
- **One-Sentence Viva Summary:** *"E10 is our clean benign baseline (0/100): aligned internal authentication and a genuine `%PDF-1.4` attachment matching `application/pdf`, confirming our attachment rules do not break legitimate PDFs."*

---

## 6. Defensive Controls & Measurable Impact

### Consolidated IOCs (`iocs/consolidated_iocs.csv`)
We consolidated **27 defanged IOCs** from malicious/suspicious emails ONLY (never benign `E03`/`E10`):
- **7 External Sender IPs** (`E01`, `E02`, `E05`, `E06`, `E07`, `E08`, `E09`)
- **10 Malicious/Suspicious Domains** (`sutech-m0ck[.]invalid`, `mail-drop[.]invalid`, `sutech-billing-portal[.]test`, `pay-verify[.]invalid`, `cdn-stage[.]invalid`, etc.)
- **6 Defanged URLs** (`E01`, `E05`, `E07`, `E08`, `E09` + decoded `events-portal[.]test/signup`)
- **4 Malicious Attachment SHA-256 Hashes** (`E06` `.docm`, `E07` `.pdf.html`, `E08` `.zip`, `E08` inner `.pdf.js`)

### Five Email-Gateway Filter Recommendations (`controls/5_gateway_filter_recommendations.pdf`)
1. **F1 (Critical) - Strict DMARC `p=reject` + SPF/DKIM Alignment:** Blocks `E01, E02, E06, E07, E08`. Safe rollout: `p=none -> p=quarantine -> p=reject`.
2. **F2 (Critical) - Deep Attachment Inspection (Magic Bytes, Double Extensions, Macros, ZIP Scripts):** Blocks `E06, E07, E08`; lets genuine `%PDF-1.4` (`E10`) pass cleanly.
3. **F3 (High) - Lookalike Domain Detection + External `Reply-To` Mismatch Banner/Hold:** Catches auth-passing BEC (`E05`) and spoofed `Reply-To` (`E01, E02`).
4. **F4 (Medium-High) - Time-of-Click URL Rewriting & Base64 Redirect Inspection:** Catches `E01, E07, E09`; exempts `*.sutech-mock.example` (`E03`).
5. **F5 (Medium) - RFC 5322 Mandatory Header-Completeness Gate:** Quarantines malformed/truncated transfers (`E04`) for SOC review.

**Before vs. After Impact:** Baseline = `0/5` Phishing blocked -> Post-Filters F1-F5 = **`5/5` Phishing blocked (100%)**, **`2/2` Suspicious flagged/held**, **`1/1` Malformed quarantined**, **`0/2` Benign false positives (`E03`, `E10`)**.

### 1-Page Non-Technical Staff Checklist (`controls/staff_phishing_triage_checklist.pdf`)
- **Why zero jargon:** Non-technical staff cannot inspect SPF records or hex magic bytes. Instead, the 1-page printable handout gives 5 everyday checks (real sender address, Reply-To check, hover/bookmark, double-ending/macro attachments, phone callback for urgent bank/IBAN changes), explicitly clarifies that `"password"` alone is not phishing (`TC-04`), and ends with a plain Green/Amber/Red action table + SOC contact (`soc@sutech-mock.example`, `Ext. 4400`).
- **Residual Risk Mitigation:** Even with Filters F1-F5, a real compromised vendor mailbox could still pass SPF/DKIM/DMARC. Staff Checklist Step 5 (out-of-band phone verification via known internal directory) is the human layer that closes that gap.

---

## 7. Week 14 Live Unseen-Email Test Playbook (90 Seconds)

When the instructor drops a brand-new `.eml` file during the Week 14 demo, follow this exact sequence (have PowerShell, VS Code, and offline CyberChef already open):

1. **Hash First (10s - ISO/IEC 27037):**
   ```powershell
   Get-FileHash -Algorithm SHA256 .\fresh_email.eml
   ```
   *Say:* "Before inspecting, we hash the `.eml` file to establish integrity and never open it in a mail client."
2. **Open Raw Text in VS Code (10s):**
   Inspect the top header block.
3. **Mandatory Header Gate (`TC-02` - 10s):**
   Verify `From`, `Received`, `Authentication-Results`, and valid `Date` exist. If missing or corrupted -> stop and declare **`Inconclusive`**.
4. **Auth & Bottom-to-Top `Received:` Path (20s):**
   Read `SPF`, `DKIM`, `DMARC` + alignment, check `Return-Path`/`Reply-To`/`Message-ID` mismatches, and trace `Received:` from bottom (Hop 1 origin IP) to top (final MX).
5. **Safe URL & Attachment Check (20s):**
   Copy any URL into **offline CyberChef -> `Defang URL`** (and `From Base64` if encoded parameters exist). If a Base64 attachment exists, paste Base64 into **CyberChef -> `From Base64` -> `To Hexdump`** to verify true magic bytes vs. declared `Content-Type`, and hash statically (never execute!).
6. **Score & Announce Verdict (20s):**
   Sum the 5 rubric buckets (remembering isolated `"password"` keyword <= 3 pts per `TC-04`), announce **Benign (0-24) / Suspicious (25-59) / Phishing (60-100) / Inconclusive**, and cite **at least 2 exact evidence items** (e.g., auth failure + Hop-1 IP + defanged URL or magic-byte mismatch).

---

## 8. Top 20 Viva & Cross-Functional Q&A Bank

1. **Q: Why did you hash every `.eml` and attachment BEFORE inspecting them?**  
   *A:* Per ISO/IEC 27037, SHA-256 hashing creates a cryptographic fingerprint establishing chain of custody and proving the evidence was not altered during analysis.
2. **Q: Why did you open `.eml` files in VS Code instead of Outlook or Thunderbird?**  
   *A:* Mail clients render HTML, trigger remote tracking pixels, make links clickable, and risk auto-previewing malicious attachments. Plain-text inspection in VS Code is 100% static and safe (`TC-03`).
3. **Q: Explain SPF, DKIM, and DMARC in simple terms.**  
   *A:* SPF checks if the sending server IP is authorized; DKIM cryptographically verifies message integrity and signing domain; DMARC enforces alignment with the visible `From:` header and specifies reject/quarantine policy.
4. **Q: How can `E05` pass SPF and DKIM yet still be Suspicious?**  
   *A:* The attacker registered their own lookalike domain (`sutech-billing-portal[.]test`) and configured valid SPF and DKIM for it, while setting `DMARC=None` and redirecting `Reply-To` to `external-finance[.]invalid`. Authentication proves domain control, not trustworthiness.
5. **Q: Which direction do you read `Received:` headers and why?**  
   *A:* Bottom-to-top. Each mail server prepends its `Received:` header at the top, so the bottom entry is Hop 1 (original handing-off server) and the top entry is final delivery.
6. **Q: Why is `E04` classified `Inconclusive` instead of `Suspicious`?**  
   *A:* Per `TC-02`, mandatory headers (`From`, `Received`, `Authentication-Results`) are missing and `Date` is corrupted. Without attribution or delivery path evidence, forensics requires `Inconclusive` rather than guessing.
7. **Q: Why didn't `E03` get flagged as phishing even though it contains the word `"password"`?**  
   *A:* Per `TC-04`, isolated keyword cues are capped at `<= 3/100`. Because `E03` passed aligned SPF/DKIM/DMARC (`0/30`), came from internal IAM `10.10.5.12` (`0/20`), and linked to the official portal (`0/20`), its total was `3/100` (`Benign`).
8. **Q: How did you catch `E02` if it has no links and no attachments?**  
   *A:* `E02` scored `60/100` (`Phishing`) from full `SPF/DKIM/DMARC` failure (`30`), spoofed CFO `From` + mismatched `Return-Path`/`Message-ID` + hijacked external `Reply-To` + external Hop-1 IP (`20`), and urgent confidential IBAN wire pretext (`10`).
9. **Q: What is URL defanging and how did you do it?**  
   *A:* Replacing the `http`/`https` scheme with `hxxp`/`hxxps`, `://` with `[://]`, and `.` with `[.]` using offline CyberChef's `Defang URL` operation so analysts or readers cannot accidentally click malicious links in reports or spreadsheets.
10. **Q: What did Base64 decoding reveal in `E01` and `E09`?**  
    *A:* In `E01`, decoding `u=` revealed the targeted victim's email (`staff.user01@sutech-mock.example`). In `E09`, decoding `dest=` revealed the hidden redirect target `hxxps[://]events-portal[.]test/signup`.
11. **Q: What are magic bytes and how did they expose `E07`?**  
    *A:* Magic bytes are the raw header bytes identifying true file type. `E07`'s `Payment_Receipt.pdf.html` declared MIME `application/pdf`, but its magic bytes were `3C 21 44 4F` (`<!DOCTYPE html>`), exposing a spoofed HTML credential harvester (`POST` to `pay-verify[.]invalid`).
12. **Q: Why did CyberChef's `To Hexdump` on `E06` show `50 4B 03 04` instead of readable VBA macro text?**  
    *A:* `.docm` files are Deflate-compressed ZIP containers (`50 4B 03 04`). Inner filenames (`word/vbaProject_INERT_MOCK.txt`) are visible in plaintext ZIP headers, while the compressed text (`AutoOpen`, `WScript.Shell`) is read statically after safe decompression via `unzip -p` in the offline Kali VM.
13. **Q: How did you prove your Kali VM was isolated during attachment triage (`TC-03`)?**  
    *A:* We disconnected the hypervisor network adapter and verified `ping 8.8.8.8 -c3` returned `100% packet loss` with Ethernet showing `disconnected` (`kali_vm_disconnected.png`).
14. **Q: Why did you search VirusTotal by SHA-256 hash only instead of uploading the files?**  
    *A:* Uploading files risks exposing sensitive internal data to public repositories (Risk R5 and Egyptian Law 151/2020). Hash-only lookup checks reputation passively with zero file transmission.
15. **Q: Why did VirusTotal return 0 matches on our attachment hashes?**  
    *A:* Because our 10 samples are instructor-approved synthetic files generated locally (never seen in the wild). This also highlights a real forensic limitation: hash-only checks miss zero-day or novel payloads, so static inspection is always necessary.
16. **Q: What is the difference between MITRE ATT&CK `T1566.001`, `T1566.002`, and `T1656`?**  
    *A:* `T1566.001` = Spearphishing Attachment (`E06`, `E07`, `E08`); `T1566.002` = Spearphishing Link (`E01`, `E05`, `E09`); `T1656` = Impersonation / BEC (`E02`, `E05`).
17. **Q: How do you deploy DMARC `p=reject` (Filter F1) without breaking legitimate business email?**  
    *A:* Use a phased rollout: start at `p=none` for 14 days to collect aggregate reports and verify all authorized senders (like internal relays `10.10.5.12` and `10.10.5.15`), move to `p=quarantine`, and finally enforce `p=reject`.
18. **Q: Why didn't your 5 gateway filters block `E03` or `E10`?**  
    *A:* `E03` and `E10` pass aligned SPF/DKIM/DMARC (F1 clear), carry valid RFC 5322 headers (F5 clear), use official domains exempt from URL rewrite (F4 clear), and `E10`'s PDF has matching `%PDF-1.4` magic bytes (F2 clear) -> **0% false positives**.
19. **Q: Why did you remove all technical jargon from the 1-Page Staff Checklist?**  
    *A:* Per the project rubric, non-technical staff cannot check SPF records or hex bytes. Plain-English behavioral checks (sender address, Reply-To, hover/bookmark, double extensions, phone callback) are immediately actionable in 60 seconds.
20. **Q: What is the biggest residual risk even after all 5 gateway filters are active?**  
    *A:* A compromised real external vendor email account that legitimately passes SPF, DKIM, and DMARC with no malware or lookalike domain. That risk is mitigated by human process control: out-of-band phone verification before any bank/IBAN change (Staff Checklist Step 5).
