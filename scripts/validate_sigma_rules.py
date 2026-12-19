"""
Offline Sigma Rule Schema & Detection Validator for CET231 P07 (Team C3-T02).

1. Loads all 5 Sigma YAML files in ../sigma_rules/.
2. Validates mandatory SigmaHQ metadata & detection syntax.
3. Converts the 10 synthetic .eml samples (E01-E10) into structured email-gateway
   log events using the read-only offline parser in gui_app/.
4. Evaluates every rule's detection condition against E01-E10 and verifies:
   - Intended detection coverage on hostile/suspicious/malformed emails
   - Zero false positives on benign emails (E03, E10)
5. Writes workbooks/Sigma_Validation_Results.csv.
"""

from __future__ import annotations

import csv
import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = REPO_ROOT / "sigma_rules"
SAMPLES_DIR = REPO_ROOT / "samples"
OUT_CSV = REPO_ROOT / "workbooks" / "Sigma_Validation_Results.csv"

GUI_APP_DIR = REPO_ROOT / "gui_app"
if str(GUI_APP_DIR) not in sys.path:
    sys.path.insert(0, str(GUI_APP_DIR))

from phishing_forensics.ioc_utils import domains_align_relaxed  # noqa: E402
from phishing_forensics.parser import analyze_eml_file  # noqa: E402

REQUIRED_SIGMA_KEYS = ("title", "id", "status", "description", "logsource", "detection", "level")


def build_gateway_event(eml_path: Path) -> dict[str, Any]:
    """Project an EmailForensicReport into flat/nested email-gateway log fields."""
    rep = analyze_eml_file(eml_path)
    from_dom = rep.auth.from_domain
    reply_dom = rep.auth.reply_to_domain
    reply_mismatch = bool(
        from_dom and reply_dom and not domains_align_relaxed(from_dom, reply_dom)
    )
    hop1_internal = bool(rep.received_hops and not rep.received_hops[0].is_external_origin)

    inner_exts: list[str] = []
    has_macro_lure = False
    for att in rep.attachments:
        for entry in att.inner_entries:
            dot_idx = entry.rfind(".")
            if dot_idx != -1:
                inner_exts.append(entry[dot_idx:].lower())
        if any(
            k in " ".join(att.flags).lower()
            for k in ("autoopen", "wscript.shell", "powershell", "macro")
        ):
            has_macro_lure = True
        if att.extension.lower() in {".docm", ".xlsm", ".pptm"}:
            has_macro_lure = True

    return {
        "email_id": rep.email_id,
        "filename": rep.file_name,
        "verdict": rep.scoring.verdict,
        "auth.spf": rep.auth.spf_result.lower(),
        "auth.dkim": rep.auth.dkim_result.lower(),
        "auth.dmarc": rep.auth.dmarc_result.lower(),
        "headers.mandatory_valid": rep.mandatory_headers_valid,
        "headers.reply_to_mismatch": reply_mismatch,
        "headers.hop1_is_internal": hop1_internal,
        "attachments.has_mime_mismatch": any(a.mime_magic_mismatch for a in rep.attachments),
        "attachments.has_double_extension": any(a.double_extension for a in rep.attachments),
        "attachments.has_macro_or_script_indicators": has_macro_lure,
        "attachments.inner_extensions": inner_exts,
        "urls.has_lookalike_or_typosquat": any(
            u.is_lookalike or u.is_typosquat for u in rep.urls
        ),
        "urls.has_encoded_param_or_redirect": any(
            u.is_base64_redirect or u.is_base64_victim_param for u in rep.urls
        ),
        "urls.has_embedded_attachment_url": any(
            u.is_html_form_action or u.is_stage2_script_url for u in rep.urls
        ),
        "urls.all_official_domain": bool(rep.urls) and all(u.is_official_domain for u in rep.urls),
    }


def _match_field(event_val: Any, expected: Any, modifier: str | None) -> bool:
    if isinstance(expected, list):
        return any(_match_field(event_val, item, modifier) for item in expected)
    if modifier == "contains":
        if isinstance(event_val, list):
            return any(str(expected).lower() in str(x).lower() for x in event_val)
        return str(expected).lower() in str(event_val).lower()
    if isinstance(event_val, bool) or isinstance(expected, bool):
        return event_val is expected
    return str(event_val).lower() == str(expected).lower()


def _match_selection(event: dict[str, Any], selection: dict[str, Any]) -> bool:
    for raw_key, expected in selection.items():
        if "|" in raw_key:
            field_name, modifier = raw_key.split("|", 1)
        else:
            field_name, modifier = raw_key, None
        if field_name not in event:
            return False
        if not _match_field(event[field_name], expected, modifier):
            return False
    return True


def evaluate_sigma_rule(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a Sigma rule's detection block & boolean condition against an event."""
    detection = rule["detection"]
    condition = str(detection["condition"]).strip()

    # Evaluate each named selection/filter block into a boolean
    env: dict[str, bool] = {}
    for key, val in detection.items():
        if key == "condition":
            continue
        if isinstance(val, dict):
            env[key] = _match_selection(event, val)
        else:
            raise ValueError(f"Unsupported detection block format for '{key}'")

    # Safely convert Sigma condition expression (and/or/not/parentheses/identifiers)
    tokens = re.findall(r"\(|\)|\b(?:and|or|not)\b|[A-Za-z0-9_]+", condition)
    py_expr_parts: list[str] = []
    for tok in tokens:
        if tok in ("(", ")", "and", "or", "not"):
            py_expr_parts.append(tok)
        elif tok in env:
            py_expr_parts.append("True" if env[tok] else "False")
        else:
            raise ValueError(f"Unknown identifier '{tok}' in Sigma condition: {condition}")

    return bool(eval(" ".join(py_expr_parts), {"__builtins__": {}}, {}))


def validate_all(write_csv: bool = True) -> tuple[list[dict[str, Any]], int, int]:
    rule_paths = sorted(SIGMA_DIR.glob("*.yml"))
    if len(rule_paths) != 5:
        raise RuntimeError(f"Expected 5 Sigma rules in {SIGMA_DIR}, found {len(rule_paths)}")

    rules: list[tuple[Path, dict[str, Any]]] = []
    for rp in rule_paths:
        data = yaml.safe_load(rp.read_text(encoding="utf-8"))
        for k in REQUIRED_SIGMA_KEYS:
            if k not in data:
                raise ValueError(f"{rp.name} missing mandatory Sigma key '{k}'")
        if "condition" not in data["detection"]:
            raise ValueError(f"{rp.name} missing detection.condition")
        rules.append((rp, data))

    eml_paths = sorted(SAMPLES_DIR.glob("*.eml"))
    events = [build_gateway_event(p) for p in eml_paths]

    results: list[dict[str, Any]] = []
    false_positives = 0
    for rp, rule in rules:
        hits: list[str] = []
        benign_fps: list[str] = []
        for ev in events:
            matched = evaluate_sigma_rule(rule, ev)
            if matched:
                hits.append(ev["email_id"])
                if ev["verdict"] == "Benign":
                    benign_fps.append(ev["email_id"])
                    false_positives += 1
        results.append(
            {
                "Rule_File": rp.name,
                "Rule_ID": rule["id"],
                "Title": rule["title"],
                "Level": rule["level"],
                "Matched_Emails": "; ".join(hits) if hits else "None",
                "Hit_Count": len(hits),
                "Benign_False_Positives": len(benign_fps),
                "Status": "PASS" if (len(hits) > 0 and len(benign_fps) == 0) else "FAIL",
            }
        )

    if write_csv:
        with open(OUT_CSV, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(results[0].keys()))
            writer.writeheader()
            writer.writerows(results)

    return results, len(events), false_positives


def main() -> int:
    results, n_events, fps = validate_all(write_csv=True)
    print("=" * 88)
    print(f"CET231 P07 Sigma Validation (5 Rules x {n_events} Synthetic Gateway Events)")
    print("=" * 88)
    for r in results:
        print(
            f"[{r['Status']}] {r['Rule_File']:<52} | Hits: {r['Matched_Emails']:<22} | FP: {r['Benign_False_Positives']}"
        )
    print("-" * 88)
    passed = sum(1 for r in results if r["Status"] == "PASS")
    print(f"Summary: {passed}/{len(results)} rules PASS | Total Benign False Positives: {fps}")
    print(f"CSV Saved: {OUT_CSV}")
    return 0 if (passed == 5 and fps == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
