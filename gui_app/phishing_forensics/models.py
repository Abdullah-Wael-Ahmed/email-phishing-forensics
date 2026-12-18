"""
Data models for CET231 P07 Static Phishing Email Forensics (Team C3-T02).

Aligned directly with workbooks/P07_Master_Analysis_Workbook.csv,
Header_Auth_Workbook.csv, URL_Analysis_Matrix.csv, and Attachment_Triage_Workbook.csv.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class ProjectMetadata:
    """Phase 1 & Phase 2 project metadata included in the GUI and JSON/CSV exports."""

    project_code_title: str = "P07 - Phishing Email Forensics"
    team_code: str = "Team C3-T02"
    lab_group: str = "Lab C3"
    final_submission_due: str = "Sat 19 Dec 2026 (23:59)"
    demo_and_viva_window: str = "20-26 Dec 2026"
    proposal_reference: str = "CET231_P07_C3-T02"


@dataclass
class HeaderFieldInfo:
    """Represents a parsed RFC 5322 / forensic header field and its validation state."""

    name: str
    raw_value: str
    parsed_address: str = ""
    parsed_domain: str = ""
    status: str = "OK"  # OK | Missing | Malformed | Mismatch | Warning | Info
    mandatory: bool = False
    notes: str = ""


@dataclass
class ReceivedHop:
    """Represents a single MTA hop parsed bottom-to-top from 'Received:' headers."""

    hop_index: int  # 1 = earliest (originating side), N = final receiving MX
    raw_header: str
    from_host: str = ""
    by_host: str = ""
    with_proto: str = ""
    ip_addresses: list[str] = field(default_factory=list)
    raw_ips: list[str] = field(default_factory=list)
    is_external_origin: bool = False
    timestamp_raw: str = ""
    timestamp_utc: str = ""
    delay_seconds: float | None = None
    delay_human: str = "Baseline (Hop 1)"
    anomalies: list[str] = field(default_factory=list)


@dataclass
class AuthenticationSummary:
    """Summarizes SPF, DKIM, DMARC header results and RFC 7489 domain alignment."""

    spf_result: str = "none"
    spf_domain: str = ""
    spf_raw: str = ""

    dkim_result: str = "none"
    dkim_domains: list[str] = field(default_factory=list)
    dkim_raw: str = ""

    dmarc_result: str = "none"
    dmarc_policy: str = ""
    dmarc_raw: str = ""

    from_domain: str = ""
    return_path_domain: str = ""
    reply_to_domain: str = ""
    message_id_domain: str = ""

    spf_aligned: bool | None = None
    dkim_aligned: bool | None = None
    alignment_issues: list[str] = field(default_factory=list)


@dataclass
class ExtractedURL:
    """Static-only representation of an extracted URL in defanged form."""

    raw_url: str
    defanged_url: str
    defanged_domain: str
    scheme: str
    source: str  # Body(text/plain) | Body(text/html) | Attachment (...) | Header
    anchor_text: str = ""
    decoded_params: list[str] = field(default_factory=list)
    is_official_domain: bool = False
    is_typosquat: bool = False
    is_lookalike: bool = False
    is_base64_redirect: bool = False
    is_base64_victim_param: bool = False
    is_html_form_action: bool = False
    is_stage2_script_url: bool = False
    indicators: list[str] = field(default_factory=list)
    risk_level: str = "Low"  # Low | Medium | High


@dataclass
class AttachmentEvidence:
    """Read-only, in-memory forensic metadata for an email attachment (and inner ZIP items)."""

    filename: str
    extension: str
    declared_mime: str
    size_bytes: int
    magic_hex: str
    detected_magic_type: str
    sha256: str
    ledger_verified: bool = False
    mime_magic_mismatch: bool = False
    double_extension: bool = False
    inner_entries: list[str] = field(default_factory=list)
    inner_hashes: dict[str, str] = field(default_factory=dict)
    flags: list[str] = field(default_factory=list)
    risk_level: str = "Low"  # Low | Medium | High


@dataclass
class ScoreItem:
    """Individual rule contribution inside the 100-point forensic rubric."""

    category: str  # authentication | headers | urls | attachments | content
    points: int
    rule_id: str
    description: str
    evidence: str


@dataclass
class ScoreBreakdown:
    """Transparent 100-point weighted rubric breakdown and final classification."""

    auth_score: int | None = 0        # Max 30 (None -> N/A when Inconclusive)
    header_score: int | None = 0      # Max 20
    url_score: int | None = 0         # Max 20
    attachment_score: int | None = 0  # Max 20
    content_score: int | None = 0     # Max 10 (single keyword <= 3 per TC-04)
    total_score: int | None = 0       # Max 100 (None -> N/A when Inconclusive)

    verdict: str = "Benign"           # Benign | Suspicious | Phishing | Inconclusive
    inconclusive_reasons: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    gateway_filters: list[str] = field(default_factory=list)
    items: list[ScoreItem] = field(default_factory=list)
    positive_observations: list[str] = field(default_factory=list)

    @property
    def total_display(self) -> str:
        """Return 'N/A' for Inconclusive (TC-02) or numeric total out of 100."""
        if self.verdict == "Inconclusive" or self.total_score is None:
            return "N/A"
        return f"{self.total_score}/100"


@dataclass
class AnalystNotes:
    """Holds edge-case rationale (TC-02/TC-03/TC-04) and repeatability audit notes (TC-05)."""

    edge_case_rationale: str = ""
    second_analyst_name: str = ""
    second_analyst_score: str = ""
    second_analyst_verdict: str = ""
    dual_analyst_notes: str = ""


@dataclass
class EmailForensicReport:
    """Complete static forensic report for a single .eml sample."""

    file_path: str
    file_name: str
    email_id: str
    file_size_bytes: int
    eml_sha256: str
    raw_disk_sha256: str
    ledger_verified: bool
    analyzed_at_utc: str

    mandatory_headers_valid: bool = True
    mandatory_header_errors: list[str] = field(default_factory=list)

    headers: dict[str, HeaderFieldInfo] = field(default_factory=dict)
    raw_headers_excerpt: str = ""
    auth: AuthenticationSummary = field(default_factory=AuthenticationSummary)
    received_hops: list[ReceivedHop] = field(default_factory=list)

    urls: list[ExtractedURL] = field(default_factory=list)
    attachments: list[AttachmentEvidence] = field(default_factory=list)
    matched_content_cues: list[dict[str, Any]] = field(default_factory=list)

    scoring: ScoreBreakdown = field(default_factory=ScoreBreakdown)
    notes: AnalystNotes = field(default_factory=AnalystNotes)

    def to_dict(self, include_raw_urls: bool = False) -> dict[str, Any]:
        """Serialize report to a JSON-safe dictionary (omits live raw URLs by default)."""
        data = asdict(self)
        if not include_raw_urls:
            for url_entry in data.get("urls", []):
                url_entry.pop("raw_url", None)
        for hop_entry in data.get("received_hops", []):
            hop_entry.pop("raw_ips", None)
        return data
