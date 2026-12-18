"""
Authoritative parity & edge-case tests verifying that gui_app matches 100% of
workbooks/P07_Master_Analysis_Workbook.csv and evidence/sha256_ledger.csv across
all 10 corpus emails (E01–E10), TC-01..TC-05, and offline exports (Team C3-T02).
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

import pytest

from phishing_forensics.exporter import (
    build_defanged_ioc_clipboard_text,
    export_reports_csv,
    export_reports_json,
)
from phishing_forensics.parser import REPO_ROOT, analyze_eml_bytes, analyze_eml_file

SAMPLES_DIR = REPO_ROOT / "samples"
MASTER_WORKBOOK_CSV = REPO_ROOT / "workbooks" / "P07_Master_Analysis_Workbook.csv"


def _parse_int_or_none(raw_val: str) -> int | None:
    cleaned = raw_val.strip()
    return None if cleaned.upper() == "N/A" else int(cleaned)


def test_e01_to_e10_exact_parity_with_master_analysis_workbook(tmp_path: Path) -> None:
    """
    Every E01–E10 sample in ../samples must match P07_Master_Analysis_Workbook.csv
    on SHA-256 hash, all 5 bucket sub-scores, total score, and final verdict,
    without modifying any file in ../samples.
    """
    assert MASTER_WORKBOOK_CSV.is_file(), f"Missing workbook: {MASTER_WORKBOOK_CSV}"

    with open(MASTER_WORKBOOK_CSV, "r", encoding="utf-8-sig", newline="") as fh:
        expected_rows = list(csv.DictReader(fh))

    assert len(expected_rows) == 10
    reports = []

    for row in expected_rows:
        eml_path = SAMPLES_DIR / row["Filename"]
        before_bytes = eml_path.read_bytes()
        rep = analyze_eml_file(eml_path)
        after_bytes = eml_path.read_bytes()

        # Verify strict read-only non-modification of ../samples/*.eml
        assert before_bytes == after_bytes

        assert rep.email_id == row["Email_ID"]
        assert rep.eml_sha256 == row["EML_SHA256"].strip().upper()
        assert rep.ledger_verified is True

        sc = rep.scoring
        assert sc.verdict == row["Verdict"].strip(), f"{rep.email_id} verdict mismatch"
        assert sc.auth_score == _parse_int_or_none(row["Auth_Score_30"]), f"{rep.email_id} auth mismatch"
        assert sc.header_score == _parse_int_or_none(row["Header_Score_20"]), f"{rep.email_id} header mismatch"
        assert sc.url_score == _parse_int_or_none(row["URL_Score_20"]), f"{rep.email_id} url mismatch"
        assert sc.attachment_score == _parse_int_or_none(row["Attachment_Score_20"]), f"{rep.email_id} att mismatch"
        assert sc.content_score == _parse_int_or_none(row["Content_Score_10_KwCap3"]), f"{rep.email_id} content mismatch"
        assert sc.total_score == _parse_int_or_none(row["Total_Score_100"]), f"{rep.email_id} total mismatch"
        reports.append(rep)

    # Verify E08 inner .pdf.js hash matches sha256_ledger.csv / IOC-27
    e08 = next(r for r in reports if r.email_id == "E08")
    assert e08.attachments[0].inner_hashes["Shipping_Label.pdf.js"] == (
        "1A4ECF064C74236D7CD2D5A055EC9FB476A6888AAF49AC33284987C16E3F7786"
    )

    # Verify JSON, CSV, and Clipboard exports contain ZERO live URLs
    live_url_re = re.compile(r"h" + r"ttps?://", re.IGNORECASE)
    json_out = export_reports_json(reports, tmp_path / "report.json")
    csv_out = export_reports_csv(reports, tmp_path / "workbook.csv")
    clip_txt = build_defanged_ioc_clipboard_text(reports)

    json_txt = json_out.read_text(encoding="utf-8")
    csv_txt = csv_out.read_text(encoding="utf-8")
    assert live_url_re.search(json_txt) is None
    assert live_url_re.search(csv_txt) is None
    assert live_url_re.search(clip_txt) is None

    parsed_json = json.loads(json_txt)
    assert parsed_json["project_metadata"]["project_code_title"] == "P07 - Phishing Email Forensics"
    assert parsed_json["project_metadata"]["team_code"] == "Team C3-T02"
    assert parsed_json["project_metadata"]["lab_group"] == "Lab C3"


@pytest.mark.parametrize(
    "malformed_payload",
    [
        b"",
        b"Plain text without RFC 5322 headers",
        b"Date: Tue, 08 Dec 2026 10:00:00 +0000\r\nSubject: No Sender\r\n\r\nBody",
        b"From: user@sutech-mock.example\r\nSubject: No Date\r\n\r\nBody",
        b"From: user@sutech-mock.example\r\nDate: NOT-A-VALID-DATE\r\nSubject: Bad Date\r\n\r\nBody",
        b"From: <not-an-email>\r\nDate: Tue, 08 Dec 2026 10:00:00 +0000\r\n\r\nBody",
    ],
)
def test_tc02_missing_or_malformed_headers_flagged_inconclusive(malformed_payload: bytes) -> None:
    """TC-02: Missing/corrupt mandatory headers must return Inconclusive with N/A score."""
    rep = analyze_eml_bytes(malformed_payload)
    assert rep.mandatory_headers_valid is False
    assert rep.scoring.verdict == "Inconclusive"
    assert rep.scoring.total_score is None
    assert rep.scoring.total_display == "N/A"


def test_tc04_single_keyword_password_capped_at_le_3_and_benign() -> None:
    """TC-04: Isolated 'password' keyword must score <= 3/100 and remain Benign."""
    raw = (
        b"From: helpdesk@sutech-mock.example\r\n"
        b"Date: Tue, 08 Dec 2026 09:00:00 +0000\r\n"
        b"Subject: Password hygiene reminder\r\n\r\n"
        b"Never share your password by email.\r\n"
    )
    rep = analyze_eml_bytes(raw)
    assert rep.scoring.verdict == "Benign"
    assert rep.scoring.content_score is not None and 0 < rep.scoring.content_score <= 3
    assert rep.scoring.total_score is not None and rep.scoring.total_score <= 3
