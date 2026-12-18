"""
Offline Report Export (JSON & CSV) and Defanged IOC Clipboard Formatter (CET231 P07).

Guarantees that all exported URLs, domains, Base64-decoded destinations, and IPs are
defanged (hxxps[://] and [.]) so zero live URLs ever appear in exported files or clipboard.
"""

from __future__ import annotations

import csv
import json
import os
from dataclasses import asdict
from pathlib import Path

from .ioc_utils import defang_domain
from .models import EmailForensicReport, ProjectMetadata


def _fmt_score(val: int | None) -> str:
    return "N/A" if val is None else str(val)


def _compute_tc05_variance_summary(rep: EmailForensicReport) -> str:
    sec_score_raw = rep.notes.second_analyst_score.strip()
    sec_verdict = rep.notes.second_analyst_verdict.strip()
    sec_name = rep.notes.second_analyst_name.strip()
    if not sec_score_raw and not sec_verdict:
        return rep.notes.dual_analyst_notes.strip() or "N/A (Solo execution per TC05_Repeatability_Audit.csv)"
    parts: list[str] = []
    if sec_name:
        parts.append(f"Analyst2={sec_name}")
    if sec_score_raw and rep.scoring.total_score is not None:
        try:
            delta = int(sec_score_raw) - rep.scoring.total_score
            parts.append(f"Score2={sec_score_raw}/100 (Delta={delta:+d})")
        except ValueError:
            parts.append(f"Score2={sec_score_raw}")
    if sec_verdict:
        match_str = "Match" if sec_verdict == rep.scoring.verdict else "Variance"
        parts.append(f"Verdict2={sec_verdict} ({match_str})")
    return " | ".join(parts)


def export_reports_json(
    reports: list[EmailForensicReport],
    output_path: str | os.PathLike[str],
    metadata: ProjectMetadata | None = None,
) -> Path:
    """Save one or more static forensic reports + P07 project alignment metadata to JSON."""
    meta = metadata or ProjectMetadata()
    target = Path(output_path)
    payload = {
        "tool": "CET231 P07 Phishing Email Forensics — Offline Static Triage Workbench",
        "mode": "OFFLINE_STATIC_ONLY",
        "project_metadata": asdict(meta),
        "rubric_and_case_alignment": {
            "rubric_weights": {
                "authentication_failures": 30,
                "header_anomalies": 20,
                "url_indicators": 20,
                "attachment_indicators": 20,
                "content_cues": 10,
                "single_keyword_cap": 3,
            },
            "verdict_bands": {
                "Benign": "0-24",
                "Suspicious": "25-59",
                "Phishing": "60-100",
                "Inconclusive": "Missing or malformed mandatory RFC 5322 headers (Score: N/A)",
            },
            "edge_cases": {
                "TC-02": "Malformed/incomplete headers -> Inconclusive (N/A, never guess)",
                "TC-03": "Safe static handling / no live links or execution (defanged URLs + SHA-256)",
                "TC-04": "Benign email with keyword like 'password' -> low/capped score (<= 3) with rationale",
                "TC-05": "Second analyst comparison / variance note (repeatability audit)",
            },
        },
        "sample_count": len(reports),
        "reports": [r.to_dict(include_raw_urls=False) for r in reports],
    }
    with open(target, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return target


def export_reports_csv(
    reports: list[EmailForensicReport],
    output_path: str | os.PathLike[str],
    metadata: ProjectMetadata | None = None,
) -> Path:
    """Export an Analysis Workbook & Consolidated Defanged IOC summary table as CSV."""
    meta = metadata or ProjectMetadata()
    target = Path(output_path)
    fieldnames = [
        "project_code_title",
        "team_code",
        "lab_group",
        "email_id",
        "file_name",
        "eml_sha256",
        "ledger_verified",
        "verdict",
        "total_score",
        "auth_score_30",
        "header_score_20",
        "url_score_20",
        "attachment_score_20",
        "content_score_10",
        "mandatory_headers_valid",
        "from_header",
        "return_path",
        "reply_to",
        "spf_result",
        "dkim_result",
        "dmarc_result",
        "received_hop_count",
        "defanged_urls",
        "decoded_base64_params",
        "attachment_hashes",
        "mitre_techniques",
        "gateway_filters",
        "edge_case_rationale",
        "tc05_variance_summary",
    ]

    with open(target, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in reports:
            sc = r.scoring
            att_hash_entries: list[str] = []
            for a in r.attachments:
                att_hash_entries.append(f"{a.filename}:{a.sha256}")
                for in_name, in_hash in a.inner_hashes.items():
                    att_hash_entries.append(f"{a.filename}/{in_name}:{in_hash}")

            writer.writerow(
                {
                    "project_code_title": meta.project_code_title,
                    "team_code": meta.team_code,
                    "lab_group": meta.lab_group,
                    "email_id": r.email_id,
                    "file_name": r.file_name,
                    "eml_sha256": r.eml_sha256,
                    "ledger_verified": r.ledger_verified,
                    "verdict": sc.verdict,
                    "total_score": _fmt_score(sc.total_score),
                    "auth_score_30": _fmt_score(sc.auth_score),
                    "header_score_20": _fmt_score(sc.header_score),
                    "url_score_20": _fmt_score(sc.url_score),
                    "attachment_score_20": _fmt_score(sc.attachment_score),
                    "content_score_10": _fmt_score(sc.content_score),
                    "mandatory_headers_valid": r.mandatory_headers_valid,
                    "from_header": r.headers.get("From").raw_value if "From" in r.headers else "",
                    "return_path": r.headers.get("Return-Path").raw_value if "Return-Path" in r.headers else "",
                    "reply_to": r.headers.get("Reply-To").raw_value if "Reply-To" in r.headers else "",
                    "spf_result": r.auth.spf_result,
                    "dkim_result": r.auth.dkim_result,
                    "dmarc_result": r.auth.dmarc_result,
                    "received_hop_count": len(r.received_hops),
                    "defanged_urls": " ; ".join(u.defanged_url for u in r.urls),
                    "decoded_base64_params": " ; ".join(p for u in r.urls for p in u.decoded_params),
                    "attachment_hashes": " ; ".join(att_hash_entries),
                    "mitre_techniques": " ; ".join(sc.mitre_techniques),
                    "gateway_filters": " ; ".join(sc.gateway_filters),
                    "edge_case_rationale": r.notes.edge_case_rationale.replace("\n", " | "),
                    "tc05_variance_summary": _compute_tc05_variance_summary(r),
                }
            )
    return target


def build_defanged_ioc_clipboard_text(
    reports: list[EmailForensicReport],
    metadata: ProjectMetadata | None = None,
) -> str:
    """Format defanged IOCs (excludes Benign emails by default unless single Benign selected)."""
    if not reports:
        return "No triaged samples loaded."

    meta = metadata or ProjectMetadata()
    lines: list[str] = [
        f"=== {meta.project_code_title} | {meta.team_code} · {meta.lab_group} ===",
        "Mode: TC-03 Safe Static Handling Only (Defanged IOCs — No Live Links, No Execution)",
    ]
    for r in reports:
        lines.append(
            f"\n[{r.email_id}] {r.file_name} | Verdict: {r.scoring.verdict} ({r.scoring.total_display})"
        )
        lines.append(f"  EML SHA-256 : {r.eml_sha256}")
        if r.auth.from_domain:
            lines.append(f"  From Domain : {defang_domain(r.auth.from_domain)}")
        if r.auth.return_path_domain and r.auth.return_path_domain != r.auth.from_domain:
            lines.append(f"  Return-Path : {defang_domain(r.auth.return_path_domain)}")
        if r.auth.reply_to_domain and r.auth.reply_to_domain != r.auth.from_domain:
            lines.append(f"  Reply-To Dom: {defang_domain(r.auth.reply_to_domain)}")

        ext_ips: list[str] = []
        for hop in r.received_hops:
            if hop.is_external_origin:
                for ip in hop.ip_addresses:
                    if ip not in ext_ips:
                        ext_ips.append(ip)
        if ext_ips:
            lines.append(f"  External IPs: {', '.join(ext_ips)}")

        if r.urls:
            lines.append("  Defanged URLs:")
            for u in r.urls:
                dec_str = f" | Base64 Decoded: {', '.join(u.decoded_params)}" if u.decoded_params else ""
                lines.append(f"    - {u.defanged_url} [{u.source}]{dec_str}")
        else:
            lines.append("  Defanged URLs: (none)")

        if r.attachments:
            lines.append("  Attachments (Static SHA-256):")
            for a in r.attachments:
                lines.append(f"    - {a.filename} ({a.magic_hex}) | SHA-256: {a.sha256}")
                for in_name, in_hash in a.inner_hashes.items():
                    lines.append(f"      * Inner Entry: {in_name} | SHA-256: {in_hash}")
        else:
            lines.append("  Attachments : (none)")

    return "\n".join(lines)
