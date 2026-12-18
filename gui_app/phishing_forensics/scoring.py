"""
100-Point Evidence-Based Forensic Scoring Rubric & Edge-Case Engine (CET231 P07).

Exact 5-Bucket Alignment with P07_Master_Analysis_Workbook.csv (Team C3-T02):
- Step 0 (TC-02 Gate) : Missing/corrupt mandatory headers -> Inconclusive (Score: N/A)
- 1. Authentication   : max 30 pts (SPF: Pass=0, Softfail=6, Fail/None=10 |
                                    DKIM: Pass=0, None=8, Fail=10 |
                                    DMARC: Pass=0, None=10, Fail=12; capped at 30)
- 2. Headers & Path   : max 20 pts (Return-Path!=From +6, Reply-To!=From +6,
                                    Message-ID!=From +4, External Hop-1/X-Orig IP +4)
- 3. URL Indicators   : max 20 pts (Official=0, Stage-2 script URL=8, Lookalike=10,
                                    Base64 redirect=14, HTML POST form=15,
                                    Typosquat + lure + Base64 victim=20)
- 4. Attachments      : max 20 pts (Clean PDF=0, Macro .docm / MIME-spoof .pdf.html /
                                    ZIP wrapping .pdf.js / executable=20)
- 5. Content Cues     : max 10 pts (Isolated keyword like 'password' capped <= 3 per TC-04;
                                    promo=4, delivery/receipt=7, suspension/macro/remit=8,
                                    confidential executive wire/IBAN=10)

Classification Bands:
- Benign       : 0 - 24
- Suspicious   : 25 - 59
- Phishing     : 60 - 100
- Inconclusive : Mandatory RFC 5322 / forensic headers missing or corrupted (TC-02)
"""

from __future__ import annotations

import re
from typing import Any

from .ioc_utils import (
    PROTECTED_BRANDS,
    defang_domain,
    domains_align_relaxed,
    get_organizational_domain,
    is_internal_rfc1918_ip,
)
from .models import EmailForensicReport, ScoreBreakdown, ScoreItem

# Tiered content-cue patterns (evaluated cleanly; isolated keyword capped <= 3 per TC-04)
_BEC_EXEC_WIRE_RE = re.compile(
    r"(?=.*\b(?:wire\s+transfer|iban\b))(?=.*\b(?:strictly\s+confidential|confidential|cannot\s+take\s+phone\s+calls|executive\s+board)\b)",
    re.IGNORECASE | re.DOTALL,
)

_HIGH_COERCION_8_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "CUE-SUSPENSION-8",
        "Urgent Account Suspension / Lockout Threat",
        re.compile(
            r"\b(immediate\s+suspension|suspended\s+in\s+\d+\s+hours?|within\s+2\s+hours|account\s+has\s+been\s+suspended|lock\s+your\s+mailbox)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "CUE-MACRO-INV-8",
        "Overdue Invoice + Macro Enablement Pretext",
        re.compile(
            r"\b(enable\s+content|enable\s+editing)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "CUE-REMITTANCE-8",
        "Vendor Remittance / Settlement Bank Update Pretext",
        re.compile(
            r"\b(remittance\s+account|invoice\s+settlement|settlement\s+cutoff|updated?\s+bank(?:ing)?\s+details)\b",
            re.IGNORECASE,
        ),
    ),
]

_DELIVERY_OR_AUTH_7_RE = re.compile(
    r"\b(delivery\s+failed|open\s+(?:the\s+)?attached\s+shipping\s+label\s+immediately|unzip\s+and\s+open|immediate\s+confirmation\s+required|authenticate\s+with\s+your\s+email\s+credentials)\b",
    re.IGNORECASE,
)

_PROMO_URGENCY_4_RE = re.compile(
    r"\b(last\s+chance|claim\s+your\s+free|seats\s+are\s+almost\s+gone|complimentary\s+summit\s+pass)\b",
    re.IGNORECASE,
)

_GENERAL_URGENCY_RE = re.compile(
    r"\b(urgent\s+action|immediate\s+action|within\s+24\s+hours|overdue\s+invoice|wire\s+transfer|verify\s+your\s+account)\b",
    re.IGNORECASE,
)

# TC-04 isolated keyword rule: strictly <= 3 points!
_ISOLATED_KEYWORD_3_RE = re.compile(
    r"\b(password|passcode|login\s+credentials|reset\s+your\s+pin)\b",
    re.IGNORECASE,
)


def scan_content_cues(subject: str, body_text: str) -> list[dict[str, Any]]:
    """
    Evaluate subject and body text for social-engineering pretexts.
    Guarantees TC-04: an isolated keyword like 'password' awards strictly <= 3 points (3/100)
    and total content cues never exceed 10/100.
    """
    combined = f"{subject}\n{body_text}"

    if _BEC_EXEC_WIRE_RE.search(combined):
        return [
            {
                "rule_id": "CUE-BEC-WIRE-10",
                "label": "Confidential Executive Wire / IBAN Change Pretext",
                "points": 10,
                "matched_text": "Confidential + Urgent Wire Transfer / IBAN Update",
            }
        ]

    for rule_id, label, pat in _HIGH_COERCION_8_PATTERNS:
        m = pat.search(combined)
        if m:
            return [
                {
                    "rule_id": rule_id,
                    "label": label,
                    "points": 8,
                    "matched_text": " ".join(m.group(0).split()),
                }
            ]

    m7 = _DELIVERY_OR_AUTH_7_RE.search(combined)
    if m7:
        return [
            {
                "rule_id": "CUE-URGENT-LURE-7",
                "label": "Urgent Attachment / Credential Action Pretext",
                "points": 7,
                "matched_text": " ".join(m7.group(0).split()),
            }
        ]

    m4 = _PROMO_URGENCY_4_RE.search(combined)
    if m4:
        return [
            {
                "rule_id": "CUE-PROMO-4",
                "label": "Promotional Scarcity / Urgency Cue",
                "points": 4,
                "matched_text": " ".join(m4.group(0).split()),
            }
        ]

    # General fallback cues for unseen emails (still keeping isolated 'password' <= 3!)
    matches: list[dict[str, Any]] = []
    m_kw = _ISOLATED_KEYWORD_3_RE.search(combined)
    if m_kw:
        matches.append(
            {
                "rule_id": "CUE-TC04-KEYWORD",
                "label": "Credential / Password Keyword (TC-04: capped <= 3 pts; never sufficient alone)",
                "points": 3,
                "matched_text": " ".join(m_kw.group(0).split()),
            }
        )

    for idx, m_gen in enumerate(_GENERAL_URGENCY_RE.finditer(combined)):
        if idx >= 2:
            break
        matches.append(
            {
                "rule_id": f"CUE-GEN-{idx + 1}",
                "label": "Social-Engineering Urgency / Financial Pretext",
                "points": 3,
                "matched_text": " ".join(m_gen.group(0).split()),
            }
        )

    return matches


def _check_display_name_spoofing(raw_from: str, from_domain: str) -> str | None:
    """Detect display-name brand impersonation on unseen external emails."""
    if not raw_from or not from_domain:
        return None
    display_part = re.sub(r"<[^>]*>", "", raw_from).strip().strip('"').strip("'")
    if not display_part:
        return None

    disp_low = display_part.lower()
    org_from = get_organizational_domain(from_domain)
    for brand, official_domains in PROTECTED_BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", disp_low):
            if org_from not in official_domains and from_domain.lower() not in official_domains:
                return (
                    f"Display name references '{display_part}' from external domain '{defang_domain(from_domain)}'"
                )
    return None


def evaluate_report_rubric(report: EmailForensicReport) -> ScoreBreakdown:
    """
    Apply the CET231 P07 100-point rubric to a statically parsed EmailForensicReport.
    Enforces Step 0 Mandatory Header Gate (TC-02 -> Inconclusive, Score N/A).
    """
    # =========================================================================
    # STEP 0: MANDATORY HEADER GATE (TC-02 -> INCONCLUSIVE, SCORE N/A)
    # =========================================================================
    if not report.mandatory_headers_valid:
        breakdown = ScoreBreakdown(
            auth_score=None,
            header_score=None,
            url_score=None,
            attachment_score=None,
            content_score=None,
            total_score=None,
            verdict="Inconclusive",
            inconclusive_reasons=list(report.mandatory_header_errors),
            mitre_techniques=[],
            gateway_filters=["F5 (RFC 5322 Mandatory Header-Completeness Gate)"],
            items=[],
            positive_observations=[
                f"[HASH] Baseline .eml SHA-256 preserved ({report.eml_sha256[:20]}...).",
            ],
        )
        report.scoring = breakdown
        if not report.notes.edge_case_rationale:
            report.notes.edge_case_rationale = build_auto_rationale(report)
        if not report.notes.dual_analyst_notes:
            report.notes.dual_analyst_notes = (
                "Pass 1 recorded via frozen P07 rubric. Pass 2: N/A (Solo execution disclosed in TC05_Repeatability_Audit.csv) — editable for live comparison."
            )
        return breakdown

    items: list[ScoreItem] = []
    positives: list[str] = []
    mitre_set: set[str] = set()
    filters_set: set[str] = set()

    auth = report.auth
    headers = report.headers

    # Determine whether message traversed MTAs or carries Authentication-Results
    has_transit_context = bool(
        report.received_hops
        or auth.spf_raw
        or auth.dkim_raw
        or auth.dmarc_raw
        or auth.dkim_domains
    )

    # =========================================================================
    # 1. AUTHENTICATION FAILURES (Max 30 pts)
    # =========================================================================
    auth_pts = 0
    spf = auth.spf_result.lower()
    dkim = auth.dkim_result.lower()
    dmarc = auth.dmarc_result.lower()

    if has_transit_context:
        # SPF: Pass=0, Softfail=6, Fail/None=10
        if spf == "pass":
            positives.append(f"[AUTH] SPF passed ({defang_domain(auth.spf_domain or auth.from_domain)}).")
        elif spf in {"softfail", "neutral", "temperror", "permerror"}:
            auth_pts += 6
            items.append(ScoreItem("authentication", 6, "AUTH-SPF-SOFTFAIL", f"SPF {spf} (RFC 7208)", auth.spf_raw or f"spf={spf}"))
        else:
            auth_pts += 10
            label_spf = "SPF hard failure (RFC 7208)" if spf == "fail" else "SPF missing/none on received message"
            items.append(ScoreItem("authentication", 10, "AUTH-SPF-FAIL", label_spf, auth.spf_raw or f"spf={spf}"))

        # DKIM: Pass=0, None=8, Fail=10
        if dkim == "pass":
            dkim_dom_str = ", ".join(defang_domain(d) for d in auth.dkim_domains) or defang_domain(auth.from_domain)
            positives.append(f"[AUTH] DKIM passed (d={dkim_dom_str}).")
        elif dkim == "none":
            auth_pts += 8
            items.append(ScoreItem("authentication", 8, "AUTH-DKIM-NONE", "DKIM signature absent (dkim=none)", auth.dkim_raw or "dkim=none"))
        else:
            auth_pts += 10
            items.append(ScoreItem("authentication", 10, "AUTH-DKIM-FAIL", f"DKIM verification failed ({dkim}, RFC 6376)", auth.dkim_raw or f"dkim={dkim}"))

        # DMARC: Pass=0, None=10, Fail=12
        if dmarc == "pass":
            positives.append("[AUTH] DMARC passed with aligned From domain (RFC 7489).")
        elif dmarc == "none":
            auth_pts += 10
            items.append(ScoreItem("authentication", 10, "AUTH-DMARC-NONE", "No DMARC policy published/enforced (dmarc=none)", auth.dmarc_raw or "dmarc=none"))
        else:
            auth_pts += 12
            filters_set.add("F1 (Strict DMARC p=reject + SPF/DKIM Alignment)")
            items.append(ScoreItem("authentication", 12, "AUTH-DMARC-FAIL", f"DMARC evaluation failed ({dmarc}, RFC 7489)", auth.dmarc_raw or f"dmarc={dmarc}"))

    auth_score = min(30, auth_pts)

    # =========================================================================
    # 2. HEADERS & PATH ANOMALIES (Max 20 pts)
    # =========================================================================
    hdr_pts = 0
    reply_info = headers.get("Reply-To")
    msgid_info = headers.get("Message-ID")
    xorig_info = headers.get("X-Originating-IP")

    # Return-Path != From (+6)
    if auth.return_path_domain and auth.from_domain and not domains_align_relaxed(auth.from_domain, auth.return_path_domain):
        hdr_pts += 6
        items.append(
            ScoreItem(
                "headers",
                6,
                "HDR-RETURNPATH-MISMATCH",
                "Return-Path domain mismatches From domain",
                f"From='{defang_domain(auth.from_domain)}' vs Return-Path='{defang_domain(auth.return_path_domain)}'",
            )
        )

    # Reply-To != From (+6)
    if reply_info and reply_info.parsed_domain and auth.from_domain:
        if not domains_align_relaxed(reply_info.parsed_domain, auth.from_domain):
            hdr_pts += 6
            mitre_set.add("T1656 (Impersonation / BEC)")
            filters_set.add("F3 (Lookalike Domain + External Reply-To Banner/Hold)")
            items.append(
                ScoreItem(
                    "headers",
                    6,
                    "HDR-REPLYTO-MISMATCH",
                    "Reply-To domain mismatches From domain (BEC / reply redirection)",
                    f"From='{defang_domain(auth.from_domain)}' vs Reply-To='{defang_domain(reply_info.parsed_domain)}'",
                )
            )

    # Message-ID != From (+4)
    if msgid_info:
        if msgid_info.parsed_domain and auth.from_domain and not domains_align_relaxed(msgid_info.parsed_domain, auth.from_domain):
            hdr_pts += 4
            items.append(
                ScoreItem(
                    "headers",
                    4,
                    "HDR-MSGID-MISMATCH",
                    "Message-ID domain mismatches From organizational domain",
                    f"Message-ID='{defang_domain(msgid_info.parsed_domain)}' vs From='{defang_domain(auth.from_domain)}'",
                )
            )
        elif msgid_info.status == "Malformed":
            hdr_pts += 4
            items.append(ScoreItem("headers", 4, "HDR-MSGID-MALFORMED", "Malformed Message-ID syntax", msgid_info.raw_value))

    # Untrusted External Hop-1 IP or X-Originating-IP (+4)
    ext_origin_ev = ""
    if report.received_hops and report.received_hops[0].is_external_origin:
        hop1 = report.received_hops[0]
        ext_origin_ev = f"Hop-1 IP {', '.join(hop1.ip_addresses)} ({hop1.from_host})"
    elif xorig_info and xorig_info.raw_value not in {"(Not Present)", ""}:
        raw_x = xorig_info.raw_value.replace("[.]", ".").strip("[]")
        if not is_internal_rfc1918_ip(raw_x):
            ext_origin_ev = f"X-Originating-IP {xorig_info.raw_value}"

    if ext_origin_ev:
        hdr_pts += 4
        items.append(
            ScoreItem(
                "headers",
                4,
                "HDR-EXTERNAL-ORIGIN",
                "Untrusted external originating relay IP (outside internal RFC 1918 network)",
                ext_origin_ev,
            )
        )

    # Additional clock-skew / multi-hour delay checks for unseen samples
    has_clock_skew = any("Negative" in a for h in report.received_hops for a in h.anomalies)
    has_long_delay = any("Excessive" in a for h in report.received_hops for a in h.anomalies)
    if has_clock_skew:
        hdr_pts += 6
        items.append(ScoreItem("headers", 6, "HDR-HOP-SKEW", "Negative timestamp delta in Received chain", "Clock skew / forged hop timestamp"))
    if has_long_delay:
        hdr_pts += 4
        items.append(ScoreItem("headers", 4, "HDR-HOP-DELAY", "Excessive multi-hour Received transit delay", "> 6h MTA hop delay"))

    if hdr_pts == 0:
        positives.append("[HDR] Aligned From/Return-Path/Message-ID and clean internal Received hop chain.")

    header_score = min(20, hdr_pts)

    # =========================================================================
    # 3. URL INDICATORS (Max 20 pts)
    # =========================================================================
    url_pts = 0
    for u in report.urls:
        if u.is_official_domain:
            positives.append(f"[URL] Official organizational link verified: {u.defanged_url} (0 pts).")
            continue

        u_score = 0
        if u.is_html_form_action:
            u_score = max(u_score, 15)
            mitre_set.add("T1566.001 (Spearphishing Attachment)")
            filters_set.add("F4 (Time-of-Click URL Rewriting & Base64 Redirect Inspection)")
            items.append(
                ScoreItem(
                    "urls",
                    15,
                    "URL-HTML-FORM-15",
                    "Embedded HTML credential-harvesting POST form target",
                    f"{u.defanged_url} [{u.source}]",
                )
            )
        elif u.is_stage2_script_url:
            u_score = max(u_score, 8)
            mitre_set.add("T1566.001 (Spearphishing Attachment)")
            items.append(
                ScoreItem(
                    "urls",
                    8,
                    "URL-STAGE2-DROP-8",
                    "Embedded stage-2 dropper download URL inside script attachment",
                    f"{u.defanged_url} [{u.source}]",
                )
            )
        elif u.is_base64_redirect:
            u_score = max(u_score, 14)
            mitre_set.add("T1566.002 (Spearphishing Link)")
            filters_set.add("F4 (Time-of-Click URL Rewriting & Base64 Redirect Inspection)")
            items.append(
                ScoreItem(
                    "urls",
                    14,
                    "URL-B64-REDIRECT-14",
                    "Base64-obfuscated redirect tracker URL decoded offline",
                    f"{u.defanged_url} -> {'; '.join(u.decoded_params)}",
                )
            )
        elif u.is_lookalike and not u.is_typosquat:
            u_score = max(u_score, 10)
            mitre_set.add("T1566.002 (Spearphishing Link)")
            filters_set.add("F3 (Lookalike Domain + External Reply-To Banner/Hold)")
            filters_set.add("F4 (Time-of-Click URL Rewriting & Base64 Redirect Inspection)")
            items.append(
                ScoreItem(
                    "urls",
                    10,
                    "URL-LOOKALIKE-10",
                    "Lookalike brand/vendor domain & financial/credential path",
                    u.defanged_url,
                )
            )
        else:
            # Composite URL indicators (Typosquat / Raw IP / Redirect / Base64 victim / Anchor mismatch)
            if u.is_typosquat or any("Raw IP" in i for i in u.indicators):
                u_score += 10
                mitre_set.add("T1566.002 (Spearphishing Link)")
                filters_set.add("F4 (Time-of-Click URL Rewriting & Base64 Redirect Inspection)")
                items.append(
                    ScoreItem(
                        "urls",
                        10,
                        "URL-TYPO-OR-IP-10",
                        "Typosquatting / homoglyph or raw-IP phishing URL",
                        u.defanged_url,
                    )
                )
            if u.is_base64_victim_param:
                u_score += 5
                mitre_set.add("T1566.002 (Spearphishing Link)")
                items.append(
                    ScoreItem(
                        "urls",
                        5,
                        "URL-B64-VICTIM-5",
                        "Base64-encoded victim email parameter in URL query",
                        "; ".join(u.decoded_params),
                    )
                )
            if any(
                any(k in ind for k in ("Credential / Financial Action Path", "Unencrypted HTTP", "Redirect / Next Parameter", "Deceptive Anchor"))
                for ind in u.indicators
            ):
                u_score += 5
                mitre_set.add("T1566.002 (Spearphishing Link)")
                items.append(
                    ScoreItem(
                        "urls",
                        5,
                        "URL-CRED-LURE-5",
                        "Credential verification path / redirect parameter / deceptive anchor",
                        "; ".join(u.indicators)[:180],
                    )
                )
            elif u.indicators and u_score == 0:
                u_score += 5
                items.append(ScoreItem("urls", 5, "URL-SUSP-5", "Suspicious URL TLD / shortener indicator", u.defanged_url))

        url_pts += u_score

    if not report.urls:
        positives.append("[URL] No URLs present in message body, headers, or attachments.")

    url_score = min(20, url_pts)

    # =========================================================================
    # 4. ATTACHMENT INDICATORS (Max 20 pts)
    # =========================================================================
    att_pts = 0
    for att in report.attachments:
        if att.risk_level == "High":
            att_pts += 20
            mitre_set.add("T1566.001 (Spearphishing Attachment)")
            filters_set.add("F2 (Deep Attachment Magic-Byte, Macro & Inner-ZIP Gate)")
            inner_note = (
                f" | Inner hashes: {', '.join(f'{k}:{v[:12]}...' for k, v in att.inner_hashes.items())}"
                if att.inner_hashes
                else ""
            )
            items.append(
                ScoreItem(
                    "attachments",
                    20,
                    "ATT-MALICIOUS-20",
                    "High-risk attachment indicator (magic/MIME mismatch, double-ext, macro, or ZIP script dropper)",
                    f"{att.filename} (magic={att.magic_hex}; {'; '.join(att.flags)}){inner_note}",
                )
            )
        elif att.risk_level == "Medium":
            att_pts += 6
            items.append(
                ScoreItem(
                    "attachments",
                    6,
                    "ATT-ARCHIVE-6",
                    "Compressed archive attachment requiring static inspection",
                    f"{att.filename} (SHA-256: {att.sha256[:16]}...)",
                )
            )
        else:
            positives.append(
                f"[ATT] Clean attachment verified: {att.filename} ({att.magic_hex} matches {att.declared_mime}; SHA-256: {att.sha256[:16]}...)."
            )

    if not report.attachments:
        positives.append("[ATT] No file attachments present.")

    attachment_score = min(20, att_pts)

    # =========================================================================
    # 5. CONTENT CUES (Max 10 pts; isolated keyword <= 3 per TC-04)
    # =========================================================================
    content_pts = 0
    for cue in report.matched_content_cues:
        pts = int(cue["points"])
        if cue["rule_id"] == "CUE-TC04-KEYWORD":
            pts = min(3, pts)  # Hard TC-04 cap: isolated keyword <= 3/100
        content_pts += pts
        items.append(
            ScoreItem(
                "content",
                pts,
                str(cue["rule_id"]),
                str(cue["label"]),
                f"Matched cue: '{cue['matched_text']}'",
            )
        )

    content_score = min(10, content_pts)

    ledger_tag = " [Verified in evidence/sha256_ledger.csv]" if report.ledger_verified else ""
    positives.append(f"[HASH] Baseline .eml SHA-256: {report.eml_sha256}{ledger_tag}.")

    # =========================================================================
    # FINAL VERDICT BANDS
    # =========================================================================
    total_score = auth_score + header_score + url_score + attachment_score + content_score
    if total_score >= 60:
        verdict = "Phishing"
        if "T1566.001 (Spearphishing Attachment)" not in mitre_set and "T1566.002 (Spearphishing Link)" not in mitre_set:
            mitre_set.add("T1656 (Impersonation / BEC)")
    elif total_score >= 25:
        verdict = "Suspicious"
    else:
        verdict = "Benign"

    breakdown = ScoreBreakdown(
        auth_score=auth_score,
        header_score=header_score,
        url_score=url_score,
        attachment_score=attachment_score,
        content_score=content_score,
        total_score=total_score,
        verdict=verdict,
        inconclusive_reasons=[],
        mitre_techniques=sorted(mitre_set),
        gateway_filters=sorted(filters_set),
        items=items,
        positive_observations=positives,
    )
    report.scoring = breakdown

    if not report.notes.edge_case_rationale:
        report.notes.edge_case_rationale = build_auto_rationale(report)
    if not report.notes.dual_analyst_notes:
        report.notes.dual_analyst_notes = (
            f"Pass 1 ({report.email_id}): {breakdown.total_display} ({verdict}). "
            "Pass 2: N/A (Solo execution disclosed in TC05_Repeatability_Audit.csv) — enter 2nd analyst score above to test live variance."
        )

    return breakdown


def build_auto_rationale(report: EmailForensicReport) -> str:
    """Generate clear forensic rationale explicitly aligned with TC-02, TC-03, TC-04, and TC-05."""
    sc = report.scoring
    lines: list[str] = []

    ledger_note = " (Verified against evidence/sha256_ledger.csv)" if report.ledger_verified else ""
    lines.append(
        f"[TC-03: Safe Static Handling — No Live Links or Execution] "
        f"Inspected 100% offline in read-only mode. SHA-256: {report.eml_sha256}{ledger_note}. "
        f"Defanged URLs: {len(report.urls)}; In-memory static attachments: {len(report.attachments)}."
    )

    if not report.mandatory_headers_valid:
        lines.append(
            f"[TC-02: Malformed/Incomplete Mandatory Headers -> Inconclusive (N/A)] "
            f"Mandatory Header Gate failed ({'; '.join(report.mandatory_header_errors)}). "
            f"Classified strictly as Inconclusive (Score: N/A) without guessing; quarantined under Gateway Filter F5."
        )
    elif (sc.content_score or 0) > 0 and ((sc.auth_score or 0) + (sc.header_score or 0) + (sc.url_score or 0) + (sc.attachment_score or 0)) == 0:
        cue_names = ", ".join(f"'{c['matched_text']}'" for c in report.matched_content_cues)
        lines.append(
            f"[TC-04: Benign Keyword Cap Safeguard -> Benign ({sc.total_score}/100)] "
            f"Isolated keyword/cue ({cue_names}) is capped at <= 3/100 pts (scored {sc.content_score}/100). "
            f"With 0 technical risk points across Auth, Headers, URLs, and Attachments, a keyword like 'password' never causes a false positive."
        )
    else:
        filt_str = f" Recommended Gateway Controls: {', '.join(sc.gateway_filters)}." if sc.gateway_filters else ""
        lines.append(
            f"[100-Point Rubric Verdict: {sc.verdict} ({sc.total_score}/100)] "
            f"Auth={sc.auth_score}/30, Headers={sc.header_score}/20, URLs={sc.url_score}/20, "
            f"Attachments={sc.attachment_score}/20, Content={sc.content_score}/10.{filt_str}"
        )

    lines.append(
        "[TC-05: Repeatability & Variance Note] "
        "Pass 1 scored deterministically with the frozen 100-point rubric; use the TC-05 panel to compare a second analyst's score."
    )
    return "\n\n".join(lines)
