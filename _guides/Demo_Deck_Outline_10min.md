# Week 14 Demo Deck Script (10 Minutes) & Viva Playbook (Owner: Moustafa Ehab Abdelalim)

**Deliverable:** `CET231_P07_C3-T02_Demo_Deck.pptx` & `.pdf`  
**Strict Timing Budget:** **10 minutes total** (8 min structured presentation + **2 min live test on fresh unseen email** from instructor), followed by **3–5 min individual viva** per student + **1 cross-functional question**.

---

## Slide-by-Slide Plan (10 Slides · Strictly Timed)

| Slide | Time | Speaker | Title & Exact Visuals to Show |
|---|---|---|---|
| **1** | `0:00–0:20` | **Abdallah** | **Title Slide:** P07 Phishing Email Forensics · Team C3-T02 (Lab C3) · All 5 names & roles |
| **2** | `0:20–1:30` | **Abdallah** | **Problem, Standards & 100-Pt Rubric:** Why display-name checks fail; NIST SP 800-86 + ISO/IEC 27037 + RFC 7208/6376/7489; compact 100-pt rubric visual (`Auth 30 / Hdr 20 / URL 20 / Att 20 / Cnt 10 [kw ≤ 3]`) |
| **3** | `1:30–2:15` | **Abdallah** | **10-Email Verdict Overview & Header Forensics (E01–E05):** Summary bar/table (`5 Phishing, 2 Suspicious, 2 Benign, 1 Inconclusive`) + E01/E02 header spoofing vs E05 auth-passing lookalike BEC |
| **4** | `2:15–3:30` | **Malak** | **Static Attachment Triage, SHA-256 & TC-05 Blind Audit:** Show cropped E07 `application/pdf` vs `<!DOCTYPE html>` magic-byte mismatch, offline VM proof (`TC-03`), and TC-05 3/3 repeatability agreement on E01, E03, E05 |
| **5** | `3:30–4:45` | **Ahmed** | **Defanged URL Forensics & MITRE ATT&CK IOCs:** Cropped CyberChef Base64 decode of E01 (`sutech-m0ck[.]invalid`) & E09 redirect + 27-IOC consolidated matrix (`T1566.001`, `T1566.002`, `T1656`) |
| **6** | `4:45–5:45` | **Mohanad** | **5 Email-Gateway Filters & Before/After Impact:** Table showing `0/5` blocked baseline → `5/5` Phishing blocked, `2/2` Suspicious tagged, `1/1` Malformed quarantined, **0/2 Benign false positives** |
| **7** | `5:45–6:45` | **Mohanad** *(+ Abdallah)* | **Stretch Bonus Live Validation (5 Sigma Rules + Decision Tree):** Visual Decision Tree + live terminal run of `python scripts/validate_sigma_rules.py` (`5/5 pass, 0 FP`) |
| **8** | `6:45–8:00` | **Moustafa** | **1-Page Staff Checklist & Edge Cases (`TC-02`, `TC-04`):** Show the crisp 1-page non-technical checklist graphic + why E04 is `Inconclusive` and E03 (`"password"`) is `3/100 Benign` |
| **9** | `8:00–9:45` | **Abdallah** *(leads, all assist)* | **LIVE TEST ON INSTRUCTOR'S FRESH `.eml` FILE:** Switch to terminal + VS Code; execute the 90-second battle plan below live! |
| **10** | `9:45–10:00` | **Abdallah** | **Summary & Questions:** Direct O1–O5 achievement ticks + Ethics & AI Disclosure note → Open for Viva Q&A |

---

## 90-Second Live Unseen-Email Battle Plan (Slide 9)

Keep PowerShell + VS Code + offline CyberChef pre-opened before your slot starts!

1. **Preserve & Hash (`0:00–0:10` — Abdallah):**
   ```powershell
   Get-FileHash -Algorithm SHA256 .\instructor_fresh.eml
   ```
   Announce: *"Per ISO/IEC 27037, we hash the evidence before touching it and never render it in a mail client."*
2. **Offline Parse & Raw View (`0:10–0:25` — Abdallah):**
   ```powershell
   python .\scripts\eml_triage.py .\instructor_fresh.eml
   ```
   Open raw file in VS Code side-by-side to visually confirm headers.
3. **Mandatory Header Gate (`0:25–0:35` — Abdallah / Moustafa):**
   Check `From`, `Received`, `Authentication-Results`. If any are missing/corrupt → declare **`Inconclusive` (`TC-02`)** immediately!
4. **Auth & Received Path (`0:35–0:55` — Abdallah):**
   Read SPF/DKIM/DMARC alignment, `Return-Path`/`Reply-To` mismatch, and `Received` hops bottom-to-top.
5. **Safe URL & Attachment Check (`0:55–1:15` — Ahmed & Malak):**
   Read defanged URLs (typosquatting / Base64 decode in CyberChef) and static attachment magic bytes / MIME match / SHA-256 (ZERO execution!).
6. **Rubric Score & Cited Verdict (`1:15–1:30` — Abdallah):**
   Sum the 5 buckets (noting `TC-04` keyword cap ≤ 3 if `"password"` appears), state final verdict (**Benign / Suspicious / Phishing / Inconclusive**), and cite **at least 2 exact header/URL/hash evidence lines**.

---

## Individual & Cross-Functional Viva Prep Bank (Practice on Day 6!)

- **Abdallah (Leader / Headers):**
  - *Own:* Explain SPF (`RFC 7208`), DKIM (`RFC 6376`), and DMARC (`RFC 7489`) alignment — why can an email pass SPF & DKIM yet still be suspicious (`E05`)? How do you read `Received:` headers bottom-to-top? Explain how `eml_triage.py` detects `TC-02` and enforces `TC-04`.
  - *Cross-functional:* How did Malak catch `E07`'s spoofed attachment type, and why didn't Mohanad's gateway rules block `E03`?
- **Malak (Attachments / QA):**
  - *Own:* What are magic bytes, and what exact bytes exposed `E07` (`3C 21 44 4F` vs `%PDF-`)? Why did you use VirusTotal by SHA-256 hash only instead of uploading files? How was `TC-05` kept strictly blind?
  - *Cross-functional:* What does `Return-Path` mismatch mean in `E01`, and how do you defang a URL?
- **Ahmed (URLs / IOCs):**
  - *Own:* Why do SOC analysts defang URLs? Walk through how you decoded the Base64 parameters in `E01` and `E09` using offline CyberChef. Explain MITRE ATT&CK `T1566.001` vs `T1566.002` vs `T1656`.
  - *Cross-functional:* Why is `E04` marked `Inconclusive` instead of `Suspicious`?
- **Mohanad (Gateway Rules / Stretch):**
  - *Own:* Walk through the `detection:` and `condition:` logic of your 5 Sigma rules; why do `E03` and `E10` trigger 0 false positives? How do you roll out DMARC `p=reject` safely without breaking legitimate mail?
  - *Cross-functional:* How does the 100-point rubric prevent a benign `"password"` email from becoming a false positive?
- **Moustafa (SOC Ops / Staff Checklist):**
  - *Own:* Why did you omit SPF/DKIM/DMARC jargon from the 1-page staff checklist? Defend the `TC-02` (`E04`) and `TC-04` (`E03`) decisions. What is the biggest residual risk even after deploying all 5 gateway rules (answer: compromised real vendor mailbox passing SPF/DKIM/DMARC)?
  - *Cross-functional:* How do you verify an `.eml` file's integrity before analyzing it?
