"""
Automated validation tests for the 5 Sigma email-gateway detection rules (Stretch Bonus).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VALIDATE_SCRIPT = REPO_ROOT / "scripts" / "validate_sigma_rules.py"


def _load_validator() -> Any:
    spec = importlib.util.spec_from_file_location("validate_sigma_rules", VALIDATE_SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {VALIDATE_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_five_sigma_rules_pass_with_zero_benign_false_positives() -> None:
    validator = _load_validator()
    results, n_events, total_fps = validator.validate_all(write_csv=False)
    assert n_events == 10
    assert len(results) == 5
    assert total_fps == 0
    assert all(r["Status"] == "PASS" for r in results)

    by_file = {r["Rule_File"]: r["Matched_Emails"].split("; ") for r in results}
    assert set(by_file["rule_01_dmarc_spf_spoofing.yml"]) == {"E01", "E02", "E06", "E07", "E08"}
    assert set(by_file["rule_02_attachment_mime_mismatch_double_ext.yml"]) == {"E06", "E07", "E08"}
    assert set(by_file["rule_03_lookalike_domain_reply_to_bec.yml"]) == {"E01", "E02", "E05", "E07"}
    assert set(by_file["rule_04_encoded_redirect_and_typosquat_url.yml"]) == {"E01", "E07", "E08", "E09"}
    assert set(by_file["rule_05_rfc5322_malformed_headers_gate.yml"]) == {"E04"}
