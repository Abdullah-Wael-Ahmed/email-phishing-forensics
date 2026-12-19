# AI Assistance & Tooling Disclosure Log — CET231 Project P07 (Team C3-T02)

Per **CET231 Project Master Book §11 (Academic Integrity and AI, p. 14)**:
- No AI was used to fabricate forensic evidence, alter SHA-256 hashes, or invent test outputs; all 10 `.eml` samples, CyberChef decodes, Kali VM extractions, and cropped screenshots were verified against the deterministic files in `samples/` and `evidence/`.
- All report narrative in Sections 1–7 was preserved from the team's authored Phase 2 draft and mapped into the official LMS Phase 2 template (`CET231_Phase2_Project_Report_Template.docx`).
- AI assistance was used solely for **code scaffolding, automated validation scripts, document assembly, and debugging**, listed transparently below. Every team member has reviewed and can explain their assigned files during the Week 14 viva.

| # | Date (UTC) | Component / File | Nature of AI Assistance | Verification & Human Owner |
|---|---|---|---|---|
| 1 | 2026-12-16 | `gui_app/` (`main.py`, `parser.py`, `scoring.py`, `ioc_utils.py`, `exporter.py`, `gui.py`, `tests/`) | Code structure, tkinter UI layout, and pytest unit/parity tests | Verified via `pytest gui_app/tests -v` (17/17 passing) and 100% parity with `workbooks/P07_Master_Analysis_Workbook.csv` (Owner: Abdallah Wael Ahmed) |
| 2 | 2026-12-19 | `sigma_rules/rule_01..rule_05.yml`, `scripts/validate_sigma_rules.py`, `scripts/eml_triage.py` | Drafting Sigma YAML syntax, Python evaluator logic, and thin CLI wrapper | Verified via `python scripts/validate_sigma_rules.py` (5/5 PASS, 0 Benign FP) and `pytest` (Owner: Mohanad Ahmed Abdellatif / Abdallah Wael Ahmed) |
| 3 | 2026-12-19 | `controls/phishing_triage_decision_tree.png` | Programmatic Pillow diagram rendering from team's 4-gate triage flow | Visually inspected and verified against `TC-01..TC-05` thresholds (Owner: Mohanad Ahmed Abdellatif) |
| 4 | 2026-12-19 | `report/CET231_P07_C3-T02_Phase2.docx/.pdf` & `report/CET231_P07_C3-T02_Demo_Deck.pptx/.pdf` | Assembling team's authored report text, evidence tables, screenshots, and template tables into the official LMS Phase 2 DOCX/PDF and 10-slide deck | Verified page counts, IEEE references, zero undefanged URLs, and template compliance (Owner: Malak Ahmed Mostafa / Moustafa Ehab Abdelalim) |
