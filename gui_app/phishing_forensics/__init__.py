"""
CET231 Project P07: Phishing Email Forensics — Offline Static Triage GUI (Team C3-T02)
======================================================================================

Self-contained static analysis & Tkinter workbench integrated with the authoritative
P07 forensic repository (../samples, ../evidence, ../workbooks, ../iocs, ../controls).

Safety Guarantees (TC-03):
- 100% read-only inspection; never modifies ../samples or any repository evidence.
- Never opens or visits live URLs; all URLs are defanged (hxxps[://] and [.]).
- Never executes or extracts attachments to disk; ZIP/DOCM/HTML inspected in memory.
- Uses strictly Python standard library hashlib.sha256 for cryptographic digests.
"""

from .ioc_utils import (
    compute_sha256_bytes,
    compute_sha256_file,
    decode_base64_param_offline,
    defang_domain,
    defang_ip,
    defang_url,
)
from .models import (
    AnalystNotes,
    AttachmentEvidence,
    AuthenticationSummary,
    EmailForensicReport,
    ExtractedURL,
    HeaderFieldInfo,
    ProjectMetadata,
    ReceivedHop,
    ScoreBreakdown,
    ScoreItem,
)
from .parser import analyze_eml_bytes, analyze_eml_file

__version__ = "2.0.0"
__all__ = [
    "AnalystNotes",
    "AttachmentEvidence",
    "AuthenticationSummary",
    "EmailForensicReport",
    "ExtractedURL",
    "HeaderFieldInfo",
    "ProjectMetadata",
    "ReceivedHop",
    "ScoreBreakdown",
    "ScoreItem",
    "compute_sha256_bytes",
    "compute_sha256_file",
    "decode_base64_param_offline",
    "defang_domain",
    "defang_ip",
    "defang_url",
    "analyze_eml_bytes",
    "analyze_eml_file",
]
