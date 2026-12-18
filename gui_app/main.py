"""
Entry Point for CET231 Project P07: Offline Static Phishing Email Forensics GUI.

Reads the authoritative E01–E10 corpus from ../samples in read-only mode by default,
or accepts any single .eml file / folder (including unseen viva test emails).

Usage (from repository root or inside gui_app/):
  1. Launch Desktop GUI:
       python gui_app/main.py

  2. Headless CLI Verification Summary / Export:
       python gui_app/main.py --cli
       python gui_app/main.py --cli ../samples --export-json out.json --export-csv out.csv
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

GUI_APP_DIR = Path(__file__).resolve().parent
if str(GUI_APP_DIR) not in sys.path:
    sys.path.insert(0, str(GUI_APP_DIR))

from phishing_forensics.exporter import export_reports_csv, export_reports_json  # noqa: E402
from phishing_forensics.gui import launch_gui  # noqa: E402
from phishing_forensics.parser import REPO_ROOT, analyze_eml_file  # noqa: E402


def _collect_eml_paths(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(target.glob("*.eml"))
    return []


def run_cli(target: Path, json_out: str | None = None, csv_out: str | None = None) -> int:
    """Run offline static triage in terminal mode (read-only, zero network/execution)."""
    eml_files = _collect_eml_paths(target)
    if not eml_files:
        print(f"[!] No .eml files found at: {target}")
        return 1

    print("=" * 94)
    print("CET231 P07 (Team C3-T02) — PHISHING EMAIL FORENSICS | OFFLINE / STATIC ANALYSIS ONLY")
    print("=" * 94)

    reports = [analyze_eml_file(p) for p in eml_files]
    for rep in reports:
        sc = rep.scoring
        ledger_mark = "✓Ledger" if rep.ledger_verified else "Custom "
        print(
            f"- [{rep.email_id:<3}] {rep.file_name:<43} | Score: {sc.total_display:>7} | "
            f"Verdict: {sc.verdict:<12} | SHA-256: {rep.eml_sha256[:16]}... ({ledger_mark})"
        )

    if json_out:
        saved_j = export_reports_json(reports, json_out)
        print(f"\n[+] Exported JSON report : {saved_j}")
    if csv_out:
        saved_c = export_reports_csv(reports, csv_out)
        print(f"[+] Exported CSV workbook: {saved_c}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CET231 P07: Offline Static Phishing Email Forensics Workbench (Team C3-T02)",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Optional .eml file or folder of .eml samples (defaults to ../samples).",
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Run static triage in terminal summary mode instead of opening the desktop GUI.",
    )
    parser.add_argument("--export-json", default=None, help="Save JSON report path (with --cli).")
    parser.add_argument("--export-csv", default=None, help="Save CSV workbook path (with --cli).")

    args = parser.parse_args()
    target_path = Path(args.path) if args.path else None

    if args.cli:
        resolved = target_path or (REPO_ROOT / "samples")
        return run_cli(resolved, json_out=args.export_json, csv_out=args.export_csv)

    launch_gui(initial_path=target_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
