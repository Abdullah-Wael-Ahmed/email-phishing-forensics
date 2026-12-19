"""
Thin CLI wrapper for CET231 P07 offline static email triage (Team C3-T02).
Delegates strictly in read-only, zero-network mode to gui_app.

Usage:
  python scripts/eml_triage.py samples/email_01_cred_phish_it.eml
  python scripts/eml_triage.py samples/
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
GUI_APP_DIR = REPO_ROOT / "gui_app"
if str(GUI_APP_DIR) not in sys.path:
    sys.path.insert(0, str(GUI_APP_DIR))


def _load_gui_main() -> Any:
    main_path = GUI_APP_DIR / "main.py"
    spec = importlib.util.spec_from_file_location("gui_app_main", main_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {main_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_parser() -> Any:
    parser_path = GUI_APP_DIR / "phishing_forensics" / "parser.py"
    spec = importlib.util.spec_from_file_location("phishing_forensics.parser", parser_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {parser_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fmt_bucket(val: int | None) -> str:
    return "N/A" if val is None else str(val)


def main() -> int:
    gui_main = _load_gui_main()
    parser_mod = _load_parser()

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else (REPO_ROOT / "samples")
    rc = int(gui_main.run_cli(target))
    if target.is_file() and rc == 0:
        rep = parser_mod.analyze_eml_file(target)
        sc = rep.scoring
        print("-" * 94)
        print(
            f"Buckets -> Auth:{_fmt_bucket(sc.auth_score)}/30 | "
            f"Header:{_fmt_bucket(sc.header_score)}/20 | "
            f"URL:{_fmt_bucket(sc.url_score)}/20 | "
            f"Att:{_fmt_bucket(sc.attachment_score)}/20 | "
            f"Cnt:{_fmt_bucket(sc.content_score)}/10"
        )
        print(
            f"Auth    -> SPF={rep.auth.spf_result} | DKIM={rep.auth.dkim_result} | "
            f"DMARC={rep.auth.dmarc_result} | From={rep.auth.from_domain or 'MISSING'}"
        )
        if rep.urls:
            print("URLs    -> " + "; ".join(u.defanged_url for u in rep.urls))
        if rep.attachments:
            print(
                "Attach  -> "
                + "; ".join(
                    f"{a.filename} ({a.declared_mime} vs {a.detected_magic_type}, SHA256={a.sha256[:12]}...)"
                    for a in rep.attachments
                )
            )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
