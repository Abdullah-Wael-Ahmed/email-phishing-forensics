# Phase 2 IEEE Report Outline & Writing Guide (12–15 Pages Excluding Appendices)

> **CRITICAL ACADEMIC INTEGRITY REMINDER (Master Book §11, p. 14):**  
> **DO NOT use AI to write the report narrative.** This file is strictly a **structural blueprint, page budget, evidence checklist, and citation bank**. Every team member MUST write their assigned paragraphs in their own words.

**Target Output File:** `CET231_P07_C3-T02_Phase2_Report.pdf`  
**Length Rule:** **12–15 pages** *excluding* Cover Page, Table of Contents, and Appendices (Target: **14 pages** body).  
**Formatting:** IEEE citation style (`[1]`, `[2]`), numbered pages, Cover Page, Auto Table of Contents, captioned figures/tables, cropped-only screenshots, **ZERO undefanged malicious URLs**.

---

## Section-by-Section Blueprint & Author Map

### Front Matter *(Excluded from 12–15 page count — Compiler: Malak)*
- **Cover Page:** SU TECH logo/header, Course `CET231 Cyber & Information Security`, Project `P07 — Phishing Email Forensics`, Team `C3-T02`, Lab Group `Lab C3`, all 5 Student Names & IDs, Submission Date (`19 December 2026`), Instructor/TA name.
- **Table of Contents** + List of Tables + List of Figures (auto-generated with page numbers).

### Executive Summary — **1.0 Page** *(Author: Abdallah)*
- Concise non-technical summary of the SOC problem, NIST SP 800-86 methodology across 10 synthetic emails, headline verdicts (`5 Phishing, 2 Suspicious, 2 Benign, 1 Inconclusive`), top 5 gateway filter recommendations, 1-page staff checklist, key limitations, and stretch Sigma validation summary (`0%` false positives).

### 1. Introduction — **1.5 Pages** *(Author: Abdallah)*
- **1.1 Organizational & SOC Context:** Why display-name / subject-line triage causes false negatives (credential phishing, malware droppers, BEC) and false positives (`"password"` alerts).
- **1.2 Measurable Objectives (O1–O5):** Copy and map directly to Phase 1 objectives (`O1` Analyse 10/10, `O2` Classify with ≥ 2 cited items + SHA-256, `O3` TC-05 30% blind audit, `O4` Edge cases TC-02/03/04, `O5` Checklist + 5 gateway filters + stretch).
- **1.3 Scope & Assumptions:** In-scope static forensics vs out-of-scope live detonation/real mailboxes; explicit note documenting **instructor approval** for the deterministic 10-email synthetic inert corpus (`E01`–`E10`) using RFC 2606/5737 reserved test domains and IPs.

### 2. Methodology, Standards & Ethics — **2.5 Pages** *(Author: Abdallah)*
- **2.1 Forensic Frameworks & Standards Mapping:**
  - `NIST SP 800-86` [1] (Collection → Examination → Analysis → Reporting) — include a clean workflow figure.
  - `ISO/IEC 27037` [2] (Read-only preservation, SHA-256 chain of custody).
  - `RFC 7208` (SPF) [3], `RFC 6376` (DKIM) [4], `RFC 7489` (DMARC alignment) [5], `RFC 5322` (Email header grammar) [7], `NIST SP 800-177 Rev. 1` [8].
  - `MITRE ATT&CK` `T1566.001`, `T1566.002`, `T1656` [6], [9].
- **2.2 Tools & Isolated Lab Environment:** Table listing exact tested versions (Windows 11, PowerShell 5.1, Python 3.15.2, VS Code, offline CyberChef v10.x, offline VM with network OFF, VirusTotal hash-only).
- **2.3 100-Point Scoring Rubric:** Full table showing Authentication (30), Headers (20), URL (20), Attachment (20), Content cues (10; keyword alone capped ≤ 3), verdict thresholds (`0–24 Benign`, `25–59 Suspicious`, `≥ 60 Phishing`, missing mandatory headers → `Inconclusive`).
- **2.4 Ethics, Legal Compliance & AI Disclosure:** Synthetic inert data only, no live links/execution, Egyptian Law No. 175 of 2018 [11] & Law No. 151 of 2020 [12], summary referencing Appendix G (`AI_DISCLOSURE_LOG.md`).

### 3. Forensic Investigation Results — **3.5 Pages** *(Authors: Abdallah, Malak, Ahmed)*
- **3.1 Master 10-Email Verdict & Score Summary Table** *(Abdallah)*: All 10 rows (`E01`–`E10`) with sub-scores, total score, verdict, primary attack category, and truncated SHA-256 (referencing Appendix A for full 64-char hashes).
- **3.2 Header, Authentication & Received-Chain Results (E01–E05)** *(Abdallah)*: Key verbatim header excerpts (`E01` SPF/DMARC fail + Return-Path/Reply-To hijack; `E02` spoofed CFO BEC; `E03` aligned pass; `E04` missing mandatory headers; `E05` lookalike passing own SPF/DKIM with `DMARC=none`) + 2 cropped screenshots (VS Code raw header & PowerShell `Get-FileHash`).
- **3.3 Static Attachment Triage & SHA-256 Preservation (E06–E10)** *(Malak)*: Table comparing declared MIME vs actual hex magic bytes (`E06` `.docm` ZIP + mock VBA markers; `E07` `application/pdf` vs `<!DOCTYPE html>` mismatch + double ext; `E08` `.zip` containing `.pdf.js`; `E10` clean `%PDF-1.4`), offline VM network-OFF proof screenshot, and hash-only VT lookup note (`TC-03`).
- **3.4 URL Forensics & Consolidated IOC Summary** *(Ahmed)*: Defanged URL table (`E01` typosquat + Base64 decode; `E05` lookalike portal; `E07` embedded HTML form action; `E08` mock stage-2 string; `E09` Base64 redirect tracker), cropped CyberChef screenshot, and summary counts of `consolidated_iocs.csv` (15 IOCs).
- **3.5 Validation Cases (`TC-01`–`TC-05`) & Blind Repeatability Audit** *(Malak)*: Master Book p. 54 `TC-01`–`TC-05` results table + side-by-side comparison of Abdallah vs. Malak blind scores on `E01`, `E03`, `E05` (`TC-05`).

### 4. Critical Analysis & Discussion — **2.5 Pages** *(Authors: Moustafa, Ahmed, Mohanad)*
- **4.1 Edge-Case & Repeatability Analysis (`TC-02`, `TC-03`, `TC-04`, `TC-05`)** *(Moustafa)*: Why guessing malformed `E04` breaks forensic integrity (`TC-02`); why `"password"` alone in `E03` must stay capped ≤ 3/100 to prevent alert fatigue (`TC-04`); safe handling limits (`TC-03`); interpretation of `TC-05` agreement/variance.
- **4.2 Attack Pattern Comparison & MITRE ATT&CK Mapping** *(Ahmed)*: Contrast Credential Phishing (`T1566.002`), Attachment Malware (`T1566.001`), and BEC (`T1656`); explain why display-name or keyword heuristics fail while multi-signal forensics catches all three.
- **4.3 Before vs. After Control Effectiveness Analysis** *(Mohanad)*: Quantitative before/after table comparing unmanaged baseline inbox delivery (`0/5` phishing blocked) against the 5 gateway filters (`5/5` phishing blocked, `2/2` suspicious flagged, `1/1` malformed quarantined, `0/2` benign false positives).

### 5. Defensive Controls & Operational Recommendations — **2.0 Pages** *(Authors: Mohanad, Moustafa)*
- **5.1 Five Prioritised Email-Gateway Filter Recommendations** *(Mohanad)*: Concise, deployment-ready breakdown of Filters 1–5 with priority, implementation effort, false-positive guardrails, and RFC/ATT&CK mapping (plus 1 paragraph cross-referencing Stretch Appendix F).
- **5.2 Non-Technical Staff Phishing Triage Checklist & Rollout** *(Moustafa)*: Explain the plain-language design principles behind the 1-page staff handout (`Appendix E`), Green/Amber/Red escalation workflow, and quarterly phishing awareness integration.

### 6. Limitations & Residual Risk — **0.5 Page** *(Author: Moustafa)*
- Static-only analysis (no sandbox detonation of packed/encrypted payloads), synthetic corpus limitations, VirusTotal hash-only blind spots for zero-day/synthetic hashes, and residual risk of **compromised legitimate vendor accounts** (which pass SPF, DKIM, and DMARC cleanly — requiring out-of-band phone verification!).

### 7. Conclusion — **0.5 Page** *(Author: Moustafa)*
- Direct verification checklist confirming achievement of Objectives `O1`–`O5` and summarizing operational readiness for the SOC.

---

## IEEE Reference Bank (12 Credible Sources — Meets ≥ 10 Requirement)

```text
[1]  K. Kent, S. Chevalier, T. Grance, and H. Dang, "Guide to Integrating Forensic Techniques into Incident Response," Nat. Inst. Standards Technol. (NIST), Gaithersburg, MD, USA, Spec. Publ. 800-86, Aug. 2006.
[2]  Information technology — Security techniques — Guidelines for identification, collection, acquisition and preservation of digital evidence, ISO/IEC Standard 27037:2012, 2012.
[3]  S. Kitterman, "Sender Policy Framework (SPF) for Authorizing Use of Domains in Email, Version 1," IETF, RFC 7208, Apr. 2014.
[4]  D. Crocker, T. Hansen, and M. Kucherawy, Eds., "DomainKeys Identified Mail (DKIM) Signatures," IETF, RFC 6376, Sep. 2011.
[5]  M. Kucherawy and E. Zwicky, Eds., "Domain-based Message Authentication, Reporting, and Conformance (DMARC)," IETF, RFC 7489, Mar. 2015.
[6]  MITRE Corporation, "Phishing, Technique T1566 (Sub-techniques T1566.001, T1566.002) — Enterprise," MITRE ATT&CK. [Online]. Available: https://attack.mitre.org/techniques/T1566/
[7]  P. Resnick, Ed., "Internet Message Format," IETF, RFC 5322, Oct. 2008.
[8]  S. Rose, S. Nightingale, S. Garfinkel, and R. Chandramouli, "Trustworthy Email," Nat. Inst. Standards Technol. (NIST), Spec. Publ. 800-177 Rev. 1, Feb. 2019.
[9]  MITRE Corporation, "Impersonation, Technique T1656 — Enterprise," MITRE ATT&CK. [Online]. Available: https://attack.mitre.org/techniques/T1656/
[10] Cybersecurity and Infrastructure Security Agency (CISA), "Phishing Guidance: Stopping the Attack Cycle at Phase One," Oct. 2023. [Online]. Available: https://www.cisa.gov/resources-tools/resources/phishing-guidance-stopping-attack-cycle-phase-one
[11] Arab Republic of Egypt, "Law No. 175 of 2018 Regarding Anti-Cyber and Information Technology Crimes," Official Gazette, Aug. 2018.
[12] Arab Republic of Egypt, "Law No. 151 of 2020 Promulgating the Personal Data Protection Law," Official Gazette, Jul. 2020.
[13] SigmaHQ, "Sigma — Generic Signature Format for SIEM Systems: Specification," GitHub. [Online]. Available: https://github.com/SigmaHQ/sigma-specification
```

---

## Appendices *(Excluded from 12–15 Page Count — Compiler: Malak)*
- **Appendix A:** Full 18-entry SHA-256 Hash Ledger (`evidence/sha256_ledger.csv`).
- **Appendix B:** Full Verbatim Header Excerpts & Bottom-to-Top `Received` Chains (`E01`–`E10`).
- **Appendix C:** Full Consolidated Defanged IOC Table (`iocs/consolidated_iocs.csv`).
- **Appendix D:** Full `TC-05` Two-Analyst Blind Scoring Sheets Comparison (`workbooks/TC05_Repeatability_Audit.csv`).
- **Appendix E:** Standalone **1-Page Non-Technical Staff Phishing Triage Checklist** (`controls/staff_phishing_triage_checklist.pdf`).
- **Appendix F:** Standalone **1-Page Stretch Bonus Addendum** (5 Sigma Rules + Validation Results + Phishing Triage Decision Tree).
- **Appendix G:** **AI Assistance Disclosure Log** (`AI_DISCLOSURE_LOG.md`).
