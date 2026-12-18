"""
Static RFC 5322 .eml Forensic Parser (CET231 P07 — Team C3-T02).

STRICT READ-ONLY & OFFLINE GUARANTEES:
1. Reads ../samples/*.eml and ../evidence/sha256_ledger.csv strictly read-only.
2. Computes SHA-256 baseline hash (and verifies canonical RFC 5322 CRLF hash against
   evidence/sha256_ledger.csv in memory without altering any file on disk).
3. Parses headers, bottom-to-top Received hops, SPF/DKIM/DMARC, defanged URLs + Base64
   parameters, and in-memory attachments/ZIP contents with zero execution or network I/O.
"""

from __future__ import annotations

import csv
import datetime as dt
import email
import email.policy
import ipaddress
import os
import re
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from functools import lru_cache
from pathlib import Path

from .ioc_utils import (
    PROTECTED_BRANDS,
    compute_canonical_crlf_sha256,
    compute_sha256_bytes,
    defang_domain,
    defang_ip,
    domains_align_relaxed,
    extract_urls_static,
    inspect_attachment_with_embedded_urls,
    is_internal_rfc1918_ip,
)
from .models import (
    AuthenticationSummary,
    EmailForensicReport,
    ExtractedURL,
    HeaderFieldInfo,
    ReceivedHop,
)
from .scoring import evaluate_report_rubric, scan_content_cues

EMAIL_SYNTAX_RE = re.compile(r"^[^@\s<>]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+)$")
HEADER_LINE_RE = re.compile(r"^[A-Za-z0-9!-9;-~]+:\s*")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_BRACKET_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]{3,45})\]")
EMAIL_ID_RE = re.compile(r"^email_(\d{2})_", re.IGNORECASE)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_LEDGER_PATH = REPO_ROOT / "evidence" / "sha256_ledger.csv"


@lru_cache(maxsize=1)
def _load_repository_sha256_ledger() -> tuple[dict[str, str], set[str]]:
    """
    Read ../evidence/sha256_ledger.csv in read-only mode if available so the GUI can
    verify chain-of-custody SHA-256 hashes directly against the official P07 ledger.
    """
    by_name: dict[str, str] = {}
    all_hashes: set[str] = set()
    if not DEFAULT_LEDGER_PATH.is_file():
        return by_name, all_hashes
    try:
        with open(DEFAULT_LEDGER_PATH, "r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                fname = (row.get("Filename") or "").strip()
                digest = (row.get("Hash") or "").strip().upper()
                if fname and digest:
                    by_name[fname] = digest
                    all_hashes.add(digest)
    except Exception:
        pass
    return by_name, all_hashes


def _derive_email_id(file_name: str) -> str:
    m = EMAIL_ID_RE.match(file_name)
    if m:
        return f"E{m.group(1)}"
    return file_name


def _safe_decode_header_value(raw_val: str | None) -> str:
    if raw_val is None:
        return ""
    unfolded = re.sub(r"\r?\n[ \t]+", " ", str(raw_val)).strip()
    if not unfolded:
        return ""
    try:
        return str(make_header(decode_header(unfolded))).strip()
    except Exception:
        return unfolded


def _extract_domain_from_addr(addr: str) -> str:
    clean = addr.strip().strip("<>").strip()
    m = EMAIL_SYNTAX_RE.match(clean)
    if not m:
        return ""
    domain = m.group(1).lower().strip(".")
    if ".." in domain or domain.startswith("-") or domain.endswith("-"):
        return ""
    return domain


def _format_duration(seconds: float) -> str:
    sign = "-" if seconds < 0 else "+"
    abs_sec = int(round(abs(seconds)))
    if abs_sec < 60:
        return f"{sign}{abs_sec}s"
    minutes, sec = divmod(abs_sec, 60)
    if minutes < 60:
        return f"{sign}{minutes}m {sec}s"
    hours, mins = divmod(minutes, 60)
    return f"{sign}{hours}h {mins}m {sec}s"


def _validate_raw_header_and_mime_structure(raw_bytes: bytes) -> list[str]:
    """Check raw RFC 5322 header framing and truncated multipart boundaries (TC-02)."""
    errors: list[str] = []
    if not raw_bytes or not raw_bytes.strip():
        return ["Empty .eml file (0 bytes of message content)"]

    full_text = raw_bytes.decode("utf-8", errors="replace")
    text_head = full_text[:16384]
    sep_match = re.search(r"\r?\n\r?\n", text_head)
    header_block = text_head[: sep_match.start()] if sep_match else text_head
    lines = [ln for ln in header_block.splitlines() if ln.strip()]

    if not lines:
        return ["Missing RFC 5322 header section"]

    first_line = lines[0]
    if not (HEADER_LINE_RE.match(first_line) or first_line.startswith("From ")):
        errors.append("Corrupted start of file: does not begin with valid RFC 5322 'Header: Value' syntax")
        return errors

    malformed_lines = 0
    valid_header_count = 0
    for idx, ln in enumerate(lines):
        if idx == 0 and ln.startswith("From "):
            continue
        if ln.startswith((" ", "\t")):
            continue
        if HEADER_LINE_RE.match(ln):
            valid_header_count += 1
        else:
            malformed_lines += 1

    if valid_header_count == 0:
        errors.append("No valid RFC 5322 headers found")
    elif malformed_lines > 0 and sep_match is None:
        errors.append("Missing RFC 5322 header/body blank-line separator or truncated header block")
    elif malformed_lines > 0:
        errors.append(f"Malformed unindented line(s) inside RFC 5322 header block ({malformed_lines} line(s))")

    # Check truncated multipart MIME boundary (e.g., E04 ====TRUNCATED_BOUNDARY_E04====)
    m_bound = re.search(r'Content-Type:\s*multipart/[a-zA-Z0-9._+-]+[^;\r\n]*;\s*boundary="?([^"\r\n;]+)"?', header_block, re.IGNORECASE)
    if m_bound:
        boundary_token = m_bound.group(1).strip()
        closing_marker = f"--{boundary_token}--"
        if closing_marker not in full_text:
            errors.append(f"Truncated multipart MIME boundary (missing closing '{closing_marker}')")

    return errors


def _parse_received_hops(raw_received_headers: list[str]) -> list[ReceivedHop]:
    """Parse RFC 5322 'Received:' headers bottom-to-top (Hop 1 Origin -> Final MX)."""
    chronological_raw = list(reversed(raw_received_headers))
    hops: list[ReceivedHop] = []
    prev_dt: dt.datetime | None = None

    for idx, raw_hdr in enumerate(chronological_raw, start=1):
        unfolded = re.sub(r"\r?\n[ \t]+", " ", raw_hdr).strip()
        anomalies: list[str] = []

        if ";" in unfolded:
            trace_part, ts_raw = unfolded.rsplit(";", 1)
            ts_raw = ts_raw.strip()
        else:
            trace_part = unfolded
            ts_raw = ""
            anomalies.append("Missing semicolon / timestamp in Received header")

        from_match = re.search(r"\bfrom\s+(.+?)(?=\s+\b(?:by|with|id|for|via)\b|$)", trace_part, re.IGNORECASE)
        by_match = re.search(r"\bby\s+(.+?)(?=\s+\b(?:with|id|for|via|from)\b|$)", trace_part, re.IGNORECASE)
        with_match = re.search(r"\bwith\s+([A-Za-z0-9_-]+)", trace_part, re.IGNORECASE)

        from_host = from_match.group(1).strip() if from_match else "(unspecified)"
        by_host = by_match.group(1).strip() if by_match else "(unspecified)"
        with_proto = with_match.group(1).strip() if with_match else ""

        ips: list[str] = []
        for ip_cand in IPV4_RE.findall(trace_part):
            try:
                ip_obj = ipaddress.ip_address(ip_cand)
                ips.append(str(ip_obj))
            except ValueError:
                pass
        for ip6_cand in IPV6_BRACKET_RE.findall(trace_part):
            try:
                ip_obj = ipaddress.ip_address(ip6_cand)
                ips.append(str(ip_obj))
            except ValueError:
                pass

        is_ext = any(not is_internal_rfc1918_ip(ip) for ip in ips)
        if idx == 1 and is_ext:
            anomalies.append(f"External originating relay IP ({', '.join(defang_ip(i) for i in ips)})")

        from_low = from_host.lower()
        for brand, official_domains in PROTECTED_BRANDS.items():
            if any(dom in from_low for dom in official_domains) and "unknown" in from_low:
                anomalies.append(f"Suspicious HELO claiming '{brand}' with unknown reverse host")
                break

        ts_utc_str = ""
        delay_sec: float | None = None
        delay_human = "Baseline (Hop 1)" if idx == 1 else "Unknown"

        if ts_raw:
            try:
                parsed_dt = parsedate_to_datetime(ts_raw)
                if parsed_dt.tzinfo is None:
                    parsed_dt = parsed_dt.replace(tzinfo=dt.timezone.utc)
                utc_dt = parsed_dt.astimezone(dt.timezone.utc)
                ts_utc_str = utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

                if prev_dt is not None:
                    delay_sec = (utc_dt - prev_dt).total_seconds()
                    delay_human = _format_duration(delay_sec)
                    if delay_sec < -300:
                        anomalies.append(f"Negative hop delta ({delay_human}): clock skew or forged timestamp")
                    elif delay_sec > 21600:
                        anomalies.append(f"Excessive transit delay ({delay_human} > 6h)")
                    elif delay_sec > 3600:
                        anomalies.append(f"High transit delay ({delay_human} > 1h)")
                prev_dt = utc_dt
            except Exception:
                anomalies.append(f"Malformed hop timestamp ('{ts_raw[:40]}')")
                delay_human = "Invalid Timestamp"

        hops.append(
            ReceivedHop(
                hop_index=idx,
                raw_header=unfolded,
                from_host=from_host,
                by_host=by_host,
                with_proto=with_proto,
                ip_addresses=[defang_ip(ip) for ip in ips],
                raw_ips=ips,
                is_external_origin=is_ext,
                timestamp_raw=ts_raw,
                timestamp_utc=ts_utc_str,
                delay_seconds=delay_sec,
                delay_human=delay_human,
                anomalies=anomalies,
            )
        )

    return hops


def _parse_authentication(
    msg: Message,
    from_domain: str,
    return_path_domain: str,
    reply_to_domain: str,
    message_id_domain: str,
) -> AuthenticationSummary:
    """Extract SPF, DKIM, and DMARC results and check RFC 7489 organizational domain alignment."""
    summary = AuthenticationSummary(
        from_domain=from_domain,
        return_path_domain=return_path_domain,
        reply_to_domain=reply_to_domain,
        message_id_domain=message_id_domain,
    )

    auth_results_headers = [_safe_decode_header_value(v) for v in (msg.get_all("Authentication-Results") or [])]
    arc_auth_headers = [_safe_decode_header_value(v) for v in (msg.get_all("ARC-Authentication-Results") or [])]
    received_spf_headers = [_safe_decode_header_value(v) for v in (msg.get_all("Received-SPF") or [])]
    dkim_sig_headers = [_safe_decode_header_value(v) for v in (msg.get_all("DKIM-Signature") or [])]

    combined_auth = auth_results_headers or arc_auth_headers

    for sig in dkim_sig_headers:
        for d_match in re.finditer(r"\bd\s*=\s*([a-zA-Z0-9.-]+)", sig):
            dom = d_match.group(1).lower().strip(".")
            if dom and dom not in summary.dkim_domains:
                summary.dkim_domains.append(dom)

    for ar in combined_auth:
        if summary.spf_result == "none":
            m_spf = re.search(r"\bspf\s*=\s*([a-zA-Z0-9_-]+)", ar, re.IGNORECASE)
            if m_spf:
                summary.spf_result = m_spf.group(1).lower()
                summary.spf_raw = ar
                m_spf_dom = re.search(r"smtp\.(?:mailfrom|helo)\s*=\s*(?:[^@\s;]+@)?([a-zA-Z0-9.-]+)", ar, re.IGNORECASE)
                if m_spf_dom:
                    summary.spf_domain = m_spf_dom.group(1).lower().strip(".")

        if summary.dkim_result == "none":
            m_dkim = re.search(r"\bdkim\s*=\s*([a-zA-Z0-9_-]+)", ar, re.IGNORECASE)
            if m_dkim:
                summary.dkim_result = m_dkim.group(1).lower()
                summary.dkim_raw = ar
                for m_d in re.finditer(r"header\.(?:d|i)\s*=\s*@?([a-zA-Z0-9.-]+)", ar, re.IGNORECASE):
                    dom = m_d.group(1).lower().strip(".")
                    if dom and dom not in summary.dkim_domains:
                        summary.dkim_domains.append(dom)

        if summary.dmarc_result == "none":
            m_dmarc = re.search(r"\bdmarc\s*=\s*([a-zA-Z0-9_-]+)", ar, re.IGNORECASE)
            if m_dmarc:
                summary.dmarc_result = m_dmarc.group(1).lower()
                summary.dmarc_raw = ar
                m_pol = re.search(r"\b(?:policy\.dmarc|p|action|dis)\s*=\s*([a-zA-Z0-9_-]+)", ar, re.IGNORECASE)
                if m_pol:
                    summary.dmarc_policy = m_pol.group(1).lower()

    if summary.spf_result == "none" and received_spf_headers:
        r_spf = received_spf_headers[0]
        summary.spf_raw = r_spf
        m_lead = re.match(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", r_spf, re.IGNORECASE)
        if m_lead:
            summary.spf_result = m_lead.group(1).lower()
        m_env = re.search(r"envelope-from\s*=\s*<?(?:[^@\s>]+@)?([a-zA-Z0-9.-]+)>?", r_spf, re.IGNORECASE)
        if m_env and not summary.spf_domain:
            summary.spf_domain = m_env.group(1).lower().strip(".")

    if not summary.spf_domain and return_path_domain:
        summary.spf_domain = return_path_domain

    if from_domain and (return_path_domain or summary.spf_domain):
        compare_spf_dom = return_path_domain or summary.spf_domain
        summary.spf_aligned = domains_align_relaxed(from_domain, compare_spf_dom)
        if not summary.spf_aligned:
            summary.alignment_issues.append(
                f"SPF / Return-Path Alignment Mismatch: From ({defang_domain(from_domain)}) != Return-Path ({defang_domain(compare_spf_dom)})"
            )

    if from_domain and summary.dkim_domains:
        summary.dkim_aligned = any(domains_align_relaxed(from_domain, d) for d in summary.dkim_domains)
        if not summary.dkim_aligned:
            dkim_str = ", ".join(defang_domain(d) for d in summary.dkim_domains)
            summary.alignment_issues.append(
                f"DKIM Alignment Mismatch: From ({defang_domain(from_domain)}) != DKIM d= ({dkim_str})"
            )

    if from_domain and reply_to_domain and not domains_align_relaxed(from_domain, reply_to_domain):
        summary.alignment_issues.append(
            f"Reply-To Domain Mismatch: From ({defang_domain(from_domain)}) != Reply-To ({defang_domain(reply_to_domain)})"
        )

    return summary


def analyze_eml_bytes(
    raw_bytes: bytes,
    file_path: str = "<in-memory.eml>",
) -> EmailForensicReport:
    """Core read-only static forensic pipeline operating on raw .eml bytes."""
    file_name = Path(file_path).name
    email_id = _derive_email_id(file_name)
    analyzed_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    ledger_by_name, all_ledger_hashes = _load_repository_sha256_ledger()
    raw_disk_sha256 = compute_sha256_bytes(raw_bytes)
    crlf_sha256 = compute_canonical_crlf_sha256(raw_bytes)

    expected_ledger_hash = ledger_by_name.get(file_name)
    if expected_ledger_hash and expected_ledger_hash in {raw_disk_sha256, crlf_sha256}:
        eml_sha256 = expected_ledger_hash
        ledger_verified = True
    else:
        eml_sha256 = raw_disk_sha256
        ledger_verified = eml_sha256 in all_ledger_hashes

    mandatory_errors = _validate_raw_header_and_mime_structure(raw_bytes)
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)

    raw_text_preview = raw_bytes[:16384].decode("utf-8", errors="replace")
    raw_header_section = re.split(r"\r?\n\r?\n", raw_text_preview, maxsplit=1)[0]
    raw_headers_excerpt = "\n".join(raw_header_section.splitlines()[:35])

    headers_info: dict[str, HeaderFieldInfo] = {}

    # 1. Mandatory Header: From (RFC 5322 §3.6)
    all_from = msg.get_all("From") or []
    if not all_from or not _safe_decode_header_value(all_from[0]):
        mandatory_errors.append("Missing mandatory RFC 5322 'From' header")
        headers_info["From"] = HeaderFieldInfo(
            name="From",
            raw_value="(MISSING)",
            status="Missing",
            mandatory=True,
            notes="TC-02: Mandatory RFC 5322 header missing -> Verdict forced to Inconclusive",
        )
        from_domain = ""
    else:
        raw_from = _safe_decode_header_value(all_from[0])
        parsed_from_list = getaddresses([_safe_decode_header_value(v) for v in all_from])
        valid_addrs = [(disp, addr) for disp, addr in parsed_from_list if _extract_domain_from_addr(addr)]

        if len(all_from) > 1:
            mandatory_errors.append(f"Multiple conflicting 'From' headers detected ({len(all_from)} headers)")
            from_addr = valid_addrs[0][1] if valid_addrs else ""
            from_domain = _extract_domain_from_addr(from_addr)
            headers_info["From"] = HeaderFieldInfo(
                name="From",
                raw_value=" | ".join(_safe_decode_header_value(v) for v in all_from),
                parsed_address=from_addr,
                parsed_domain=from_domain,
                status="Malformed",
                mandatory=True,
                notes="Multiple From headers violate RFC 5322 single-originator syntax",
            )
        elif not valid_addrs:
            mandatory_errors.append(f"Malformed mandatory 'From' header: '{raw_from[:80]}'")
            headers_info["From"] = HeaderFieldInfo(
                name="From",
                raw_value=raw_from,
                status="Malformed",
                mandatory=True,
                notes="Contains no valid user@domain address -> Inconclusive",
            )
            from_domain = ""
        else:
            from_addr = valid_addrs[0][1]
            from_domain = _extract_domain_from_addr(from_addr)
            headers_info["From"] = HeaderFieldInfo(
                name="From",
                raw_value=raw_from,
                parsed_address=from_addr,
                parsed_domain=from_domain,
                status="OK",
                mandatory=True,
                notes=f"Sender domain: {defang_domain(from_domain)}",
            )

    # 2. Mandatory Header: Date (RFC 5322 §3.6)
    raw_date = _safe_decode_header_value(msg.get("Date"))
    if not raw_date:
        mandatory_errors.append("Missing mandatory RFC 5322 'Date' header")
        headers_info["Date"] = HeaderFieldInfo(
            name="Date",
            raw_value="(MISSING)",
            status="Missing",
            mandatory=True,
            notes="TC-02: Mandatory RFC 5322 origination date missing -> Inconclusive",
        )
    else:
        try:
            dt_obj = parsedate_to_datetime(raw_date)
            if dt_obj.tzinfo is None:
                dt_obj = dt_obj.replace(tzinfo=dt.timezone.utc)
            norm_utc = dt_obj.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            headers_info["Date"] = HeaderFieldInfo(
                name="Date",
                raw_value=raw_date,
                status="OK",
                mandatory=True,
                notes=f"Normalized: {norm_utc}",
            )
        except Exception:
            mandatory_errors.append(f"Corrupted mandatory 'Date' header: '{raw_date[:80]}'")
            headers_info["Date"] = HeaderFieldInfo(
                name="Date",
                raw_value=raw_date,
                status="Malformed",
                mandatory=True,
                notes="TC-02: Invalid RFC 5322 timestamp syntax -> Inconclusive",
            )

    # Also note missing Received / Authentication-Results when mandatory headers already failed (E04)
    raw_received_list = msg.get_all("Received") or []
    raw_auth_list = msg.get_all("Authentication-Results") or []
    if mandatory_errors:
        if not raw_received_list:
            mandatory_errors.append("Missing 'Received' hop headers (0 hops)")
        if not raw_auth_list:
            mandatory_errors.append("Missing 'Authentication-Results' header")

    # 3. Return-Path
    raw_rp = _safe_decode_header_value(msg.get("Return-Path"))
    if not raw_rp:
        return_path_domain = ""
        headers_info["Return-Path"] = HeaderFieldInfo(
            name="Return-Path",
            raw_value="(Not Present)",
            status="Warning",
            notes="No Return-Path envelope header recorded",
        )
    elif raw_rp.strip() == "<>":
        return_path_domain = ""
        headers_info["Return-Path"] = HeaderFieldInfo(
            name="Return-Path",
            raw_value="<>",
            status="Info",
            notes="Null bounce sender <>",
        )
    else:
        _, rp_addr = parseaddr(raw_rp)
        return_path_domain = _extract_domain_from_addr(rp_addr)
        rp_status = "OK"
        rp_note = f"Envelope domain: {defang_domain(return_path_domain)}" if return_path_domain else "Unparseable Return-Path"
        if not return_path_domain:
            rp_status = "Malformed"
        elif from_domain and not domains_align_relaxed(from_domain, return_path_domain):
            rp_status = "Mismatch"
            rp_note = f"MISMATCH vs From ({defang_domain(from_domain)} != {defang_domain(return_path_domain)})"
        headers_info["Return-Path"] = HeaderFieldInfo(
            name="Return-Path",
            raw_value=raw_rp,
            parsed_address=rp_addr,
            parsed_domain=return_path_domain,
            status=rp_status,
            notes=rp_note,
        )

    # 4. Reply-To
    raw_rt = _safe_decode_header_value(msg.get("Reply-To"))
    if not raw_rt:
        reply_to_domain = ""
        headers_info["Reply-To"] = HeaderFieldInfo(
            name="Reply-To",
            raw_value="(Not Present — defaults to From)",
            status="OK",
            notes="Replies go to From address",
        )
    else:
        _, rt_addr = parseaddr(raw_rt)
        reply_to_domain = _extract_domain_from_addr(rt_addr)
        rt_status = "OK"
        rt_note = f"Reply domain: {defang_domain(reply_to_domain)}" if reply_to_domain else "Malformed Reply-To"
        if not reply_to_domain:
            rt_status = "Malformed"
        elif from_domain and not domains_align_relaxed(from_domain, reply_to_domain):
            rt_status = "Mismatch"
            rt_note = f"MISMATCH vs From ({defang_domain(from_domain)} != {defang_domain(reply_to_domain)})"
        headers_info["Reply-To"] = HeaderFieldInfo(
            name="Reply-To",
            raw_value=raw_rt,
            parsed_address=rt_addr,
            parsed_domain=reply_to_domain,
            status=rt_status,
            notes=rt_note,
        )

    # 5. Message-ID
    raw_msgid = _safe_decode_header_value(msg.get("Message-ID") or msg.get("Message-Id"))
    if not raw_msgid:
        message_id_domain = ""
        headers_info["Message-ID"] = HeaderFieldInfo(
            name="Message-ID",
            raw_value="(Missing)",
            status="Missing",
            notes="RFC 5322 SHOULD include Message-ID",
        )
    else:
        m_mid = re.search(r"<[^<>@\s]+@([a-zA-Z0-9.-]+)>", raw_msgid)
        if m_mid:
            message_id_domain = m_mid.group(1).lower().strip(".")
            mid_status = "OK"
            mid_note = f"ID domain: {defang_domain(message_id_domain)}"
            if from_domain and not domains_align_relaxed(from_domain, message_id_domain):
                mid_status = "Mismatch"
                mid_note = f"MISMATCH vs From ({defang_domain(message_id_domain)} != {defang_domain(from_domain)})"
        else:
            message_id_domain = ""
            mid_status = "Malformed"
            mid_note = "Does not match <id-left@id-right> syntax"
        headers_info["Message-ID"] = HeaderFieldInfo(
            name="Message-ID",
            raw_value=raw_msgid,
            parsed_domain=message_id_domain,
            status=mid_status,
            notes=mid_note,
        )

    # 6. X-Originating-IP
    raw_xip = _safe_decode_header_value(msg.get("X-Originating-IP"))
    if not raw_xip:
        headers_info["X-Originating-IP"] = HeaderFieldInfo(
            name="X-Originating-IP",
            raw_value="(Not Present)",
            status="Info",
            notes="Optional header omitted by internal/modern MTAs",
        )
    else:
        cleaned_ip = raw_xip.strip().strip("[]")
        try:
            ip_obj = ipaddress.ip_address(cleaned_ip)
            ip_defanged = defang_ip(str(ip_obj))
            if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
                xip_status = "Warning"
                xip_note = f"Non-routable / loopback IP ({ip_defanged})"
            elif is_internal_rfc1918_ip(cleaned_ip):
                xip_status = "OK"
                xip_note = f"Internal RFC 1918 relay IP ({ip_defanged})"
            else:
                xip_status = "Warning"
                xip_note = f"External originating IP: {ip_defanged}"
        except ValueError:
            xip_status = "Malformed"
            xip_note = f"Invalid IP literal: {raw_xip[:50]}"
        headers_info["X-Originating-IP"] = HeaderFieldInfo(
            name="X-Originating-IP",
            raw_value=defang_ip(raw_xip),
            status=xip_status,
            notes=xip_note,
        )

    # 7. Subject
    raw_subject = _safe_decode_header_value(msg.get("Subject"))
    headers_info["Subject"] = HeaderFieldInfo(
        name="Subject",
        raw_value=raw_subject if raw_subject else "(Empty Subject)",
        status="OK" if raw_subject else "Info",
        notes="Decoded RFC 2047 subject line",
    )

    received_hops = _parse_received_hops(raw_received_list)
    auth_summary = _parse_authentication(
        msg=msg,
        from_domain=from_domain,
        return_path_domain=return_path_domain,
        reply_to_domain=reply_to_domain,
        message_id_domain=message_id_domain,
    )

    # Static Body & In-Memory Attachment Walk (Zero Disk Writes, Zero Execution)
    plain_bodies: list[str] = []
    html_bodies: list[str] = []
    attachments = []
    attachment_embedded_urls: list[ExtractedURL] = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        content_type = (part.get_content_type() or "application/octet-stream").lower()
        disposition = str(part.get("Content-Disposition") or "").lower()
        raw_filename = part.get_filename()
        filename = _safe_decode_header_value(raw_filename) if raw_filename else ""

        is_attachment = bool(filename) or ("attachment" in disposition)
        payload_bytes = part.get_payload(decode=True)
        if payload_bytes is None:
            raw_payload = part.get_payload()
            payload_bytes = raw_payload.encode("utf-8", errors="replace") if isinstance(raw_payload, str) else b""

        if is_attachment:
            att_ev, emb_urls = inspect_attachment_with_embedded_urls(
                filename=filename or "unnamed_part.bin",
                declared_mime=content_type,
                payload=payload_bytes,
                known_hashes=all_ledger_hashes,
            )
            attachments.append(att_ev)
            attachment_embedded_urls.extend(emb_urls)
        else:
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded_text = payload_bytes.decode(charset, errors="replace")
            except LookupError:
                decoded_text = payload_bytes.decode("utf-8", errors="replace")

            if content_type == "text/html":
                html_bodies.append(decoded_text)
            elif content_type.startswith("text/"):
                plain_bodies.append(decoded_text)
            elif payload_bytes:
                att_ev, emb_urls = inspect_attachment_with_embedded_urls(
                    filename=f"inline_{content_type.replace('/', '_')}",
                    declared_mime=content_type,
                    payload=payload_bytes,
                    known_hashes=all_ledger_hashes,
                )
                attachments.append(att_ev)
                attachment_embedded_urls.extend(emb_urls)

    url_header_values = [
        _safe_decode_header_value(v)
        for hdr_key in ("List-Unsubscribe", "X-Mailer-URL", "Content-Base")
        for v in (msg.get_all(hdr_key) or [])
    ]
    extracted_urls = extract_urls_static(
        plain_texts=plain_bodies,
        html_texts=html_bodies,
        header_texts=url_header_values,
        attachment_urls=attachment_embedded_urls,
    )

    stripped_html_for_cues = " ".join(re.sub(r"<[^>]+>", " ", h) for h in html_bodies)
    combined_body_text = "\n".join(plain_bodies + ([stripped_html_for_cues] if stripped_html_for_cues else []))
    cues = scan_content_cues(subject=raw_subject, body_text=combined_body_text)

    report = EmailForensicReport(
        file_path=str(file_path),
        file_name=file_name,
        email_id=email_id,
        file_size_bytes=len(raw_bytes),
        eml_sha256=eml_sha256,
        raw_disk_sha256=raw_disk_sha256,
        ledger_verified=ledger_verified,
        analyzed_at_utc=analyzed_utc,
        mandatory_headers_valid=(len(mandatory_errors) == 0),
        mandatory_header_errors=mandatory_errors,
        headers=headers_info,
        raw_headers_excerpt=raw_headers_excerpt,
        auth=auth_summary,
        received_hops=received_hops,
        urls=extracted_urls,
        attachments=attachments,
        matched_content_cues=cues,
    )

    evaluate_report_rubric(report)
    return report


def analyze_eml_file(file_path: str | os.PathLike[str]) -> EmailForensicReport:
    """Read an .eml file in binary read-only mode ('rb') and perform static forensic triage."""
    path_obj = Path(file_path)
    with open(path_obj, "rb") as fh:
        raw_bytes = fh.read()
    return analyze_eml_bytes(raw_bytes=raw_bytes, file_path=str(path_obj))
