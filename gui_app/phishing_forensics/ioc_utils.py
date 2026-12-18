"""
Pure static IOC, SHA-256 hashing, URL defanging, offline Base64 query decoding,
and bounded in-memory ZIP / attachment magic-byte inspection utilities (CET231 P07).

STRICT SAFETY CONSTRAINT (TC-03):
- NO network libraries (socket, urllib.request, http.client, requests) are imported.
- NO subprocess, os.startfile, or webbrowser modules are imported.
- Attachments and ZIP archives are inspected strictly in memory (zero disk writes).
- Uses strictly Python's standard hashlib.sha256 for cryptographic digests.
"""

from __future__ import annotations

import base64
import hashlib
import html
import io
import ipaddress
import os
import re
import zipfile
from difflib import SequenceMatcher
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .models import AttachmentEvidence, ExtractedURL

# Official campus mock domain & protected brands for offline typosquat/lookalike detection
OFFICIAL_ORG_DOMAINS: set[str] = {
    "sutech-mock.example",
    "sut.edu.eg",
}

PROTECTED_BRANDS: dict[str, set[str]] = {
    "sutech-mock": {"sutech-mock.example"},
    "sutech": {"sutech-mock.example", "sut.edu.eg"},
    "microsoft": {"microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "sharepoint.com", "aka.ms"},
    "paypal": {"paypal.com", "paypal-communication.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com", "googleapis.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amazon.co.uk"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com", "dropboxmail.com"},
    "github": {"github.com", "githubusercontent.com"},
}

SUSPICIOUS_TLDS: set[str] = {
    "invalid", "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "buzz",
    "icu", "work", "rest", "zip", "mov", "ru", "su", "cn", "quest", "cam", "cfd", "sbs",
}

URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at", "tiny.cc",
}

REDIRECT_PARAM_KEYS: set[str] = {
    "redirect", "redirect_uri", "redirect_url", "url", "next",
    "continue", "return", "returnurl", "return_to", "dest",
    "destination", "goto", "target", "rurl", "out",
}

CREDENTIAL_PATH_TOKENS: tuple[str, ...] = (
    "/login", "/signin", "/sign-in", "/verify", "/sso", "/auth",
    "/password", "/reset", "/webscr", "/secure", "/harvest", "/remit", "/update-bank",
)

TWO_PART_SLDS: set[str] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.eg", "edu.eg", "gov.eg", "org.eg",
    "com.au", "org.au", "edu.au",
    "co.jp", "co.in", "com.br", "co.za",
}

# Strict RFC 1918 private networks (10/8, 172.16/12, 192.168/16) representing internal campus relays.
# Note: RFC 5737 documentation blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are intentionally
# treated as EXTERNAL internet sender IPs in the CET231 P07 synthetic corpus.
RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

EXECUTABLE_OR_SCRIPT_EXTENSIONS: set[str] = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".lnk", ".msi", ".com", ".pif", ".jar", ".iso", ".img", ".vhd",
}

ACTIVE_WEB_LURE_EXTENSIONS: set[str] = {".html", ".htm", ".svg", ".xhtml"}

DECOY_EXTENSIONS: set[str] = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".mp4",
}

MACRO_EXTENSIONS: set[str] = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".ppsm"}
ARCHIVE_EXTENSIONS: set[str] = {".zip", ".rar", ".7z", ".cab", ".gz", ".tar", ".tgz"}

# Build scheme pattern dynamically without embedding literal bare URL prefixes in source files
_SCHEMES_PAT = r"(?:h(?:tt|xx)ps?|f(?:t|x)p)"
URL_REGEX = re.compile(
    rf"\b({_SCHEMES_PAT}(?:\[:\/\/\]|:\/\/)[^\s<>\"'\)\]\}}`]+)",
    re.IGNORECASE,
)
BASE64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{12,512}$")


def compute_sha256_bytes(data: bytes) -> str:
    """Compute standard uppercase SHA-256 hex digest over in-memory bytes."""
    return hashlib.sha256(data).hexdigest().upper()


def compute_canonical_crlf_sha256(data: bytes) -> str:
    """
    Compute uppercase SHA-256 over RFC 5322 canonical CRLF line endings in memory
    without modifying the file on disk (resolves Git text=auto LF normalization).
    """
    crlf_bytes = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return hashlib.sha256(crlf_bytes).hexdigest().upper()


def compute_sha256_file(file_path: str | os.PathLike[str], chunk_size: int = 65536) -> str:
    """Compute uppercase SHA-256 digest of a file opened strictly in read-only binary mode ('rb')."""
    digest = hashlib.sha256()
    with open(Path(file_path), "rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest().upper()


def is_internal_rfc1918_ip(ip_str: str) -> bool:
    """Return True strictly for RFC 1918 internal corporate/campus IPv4 addresses."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip().strip("[]"))
    except ValueError:
        return False
    return isinstance(ip_obj, ipaddress.IPv4Address) and any(ip_obj in net for net in RFC1918_NETWORKS)


def normalize_refang_for_parsing(url: str) -> str:
    """Normalize an already-defanged string ONLY in memory for urlsplit() structural parsing."""
    cleaned = url.strip()
    cleaned = cleaned.replace("[://]", "://")
    cleaned = re.sub(r"^hxxps://", "https" + "://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http" + "://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^fxp://", "ftp" + "://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    return cleaned


def defang_domain(domain: str) -> str:
    """Defang a domain or hostname by replacing dots with [.] idempotently."""
    if not domain:
        return ""
    normalized = domain.strip().replace("[.]", ".").replace("(.)", ".")
    return normalized.replace(".", "[.]")


def defang_ip(ip_str: str) -> str:
    """Defang an IPv4 or IPv6 literal so it cannot be clicked as a live link."""
    if not ip_str:
        return ""
    normalized = ip_str.strip().strip("[]").replace("[.]", ".")
    if ":" in normalized and "." not in normalized:
        return normalized.replace(":", "[:]", 1)
    return normalized.replace(".", "[.]")


def defang_url(raw_url: str) -> str:
    """
    Defang a URL matching the CET231 P07 repository convention:
      hxxps[://]domain[.]tld/path  or  hxxp[://]192[.]0[.]2[.]1/path
    Idempotent: calling defang_url(defang_url(u)) returns the exact same string.
    """
    if not raw_url:
        return ""
    normalized = normalize_refang_for_parsing(raw_url)
    try:
        parts = urlsplit(normalized)
    except ValueError:
        fallback = re.sub(r"^https" + "://", "hxxps[://]", normalized, flags=re.IGNORECASE)
        fallback = re.sub(r"^http" + "://", "hxxp[://]", fallback, flags=re.IGNORECASE)
        fallback = re.sub(r"^ftp" + "://", "fxp[://]", fallback, flags=re.IGNORECASE)
        return fallback.replace(".", "[.]")

    scheme_lower = parts.scheme.lower()
    if scheme_lower == "https":
        safe_scheme = "hxxps"
    elif scheme_lower == "http":
        safe_scheme = "hxxp"
    elif scheme_lower == "ftp":
        safe_scheme = "fxp"
    else:
        safe_scheme = scheme_lower or "hxxp"

    safe_netloc = parts.netloc.replace(".", "[.]")
    rebuilt = f"{safe_scheme}[://]{safe_netloc}{parts.path}"
    if parts.query:
        rebuilt += f"?{parts.query}"
    if parts.fragment:
        rebuilt += f"#{parts.fragment}"
    return rebuilt


def decode_base64_param_offline(raw_value: str) -> str | None:
    """
    Offline CyberChef-equivalent Base64 parameter decoder.
    Safely decodes Base64 URL query values (e.g., E01 'u=' victim email or E09 'dest=' redirect URL)
    and immediately defangs any decoded URL so zero live URLs are ever produced.
    """
    candidate = raw_value.strip()
    if not BASE64_CANDIDATE_RE.match(candidate):
        return None

    padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
    try:
        decoded_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        decoded_str = decoded_bytes.decode("utf-8").strip()
    except Exception:
        return None

    if not decoded_str or len(decoded_str) < 5:
        return None
    if not all(32 <= ord(ch) <= 126 for ch in decoded_str):
        return None

    # Only accept meaningful forensic payloads (URLs, email addresses, or paths)
    if re.match(r"^(?:https?|ftp)://", decoded_str, re.IGNORECASE):
        return defang_url(decoded_str)
    if re.match(r"^[^@\s]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", decoded_str):
        return decoded_str
    return None


def get_organizational_domain(domain: str) -> str:
    """Approximate RFC 7489 organizational domain offline."""
    d = domain.strip().lower().strip(".")
    if not d:
        return ""
    labels = d.split(".")
    if len(labels) <= 2:
        return d
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_SLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def domains_align_relaxed(domain_a: str, domain_b: str) -> bool:
    """RFC 7489 relaxed domain alignment check (organizational domains match)."""
    if not domain_a or not domain_b:
        return False
    return get_organizational_domain(domain_a) == get_organizational_domain(domain_b)


def _dehomoglyph(text: str) -> str:
    """Normalize common ASCII visual homoglyphs used in typosquatting (e.g., m0ck -> mock, rn -> m)."""
    converted = text.lower()
    converted = converted.replace("rn", "m").replace("vv", "w")
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "@": "a"})
    return converted.translate(table)


def classify_domain_deception(host: str) -> tuple[bool, bool, str | None]:
    """
    Offline domain classification returning:
      (is_typosquat, is_lookalike, indicator_note).
    Distinguishes direct homoglyph/edit-distance typosquats (e.g., sutech-m0ck.invalid, paypa1.com)
    from brand-Combo lookalike domains (e.g., sutech-billing-portal.test).
    """
    clean_host = host.lower().strip(".")
    if not clean_host:
        return False, False, None

    org_domain = get_organizational_domain(clean_host)

    if any(lbl.startswith("xn--") for lbl in clean_host.split(".")):
        return True, False, f"Punycode / IDN Homograph Domain ({defang_domain(clean_host)})"

    # Official domains are never flagged
    if org_domain in OFFICIAL_ORG_DOMAINS or clean_host in OFFICIAL_ORG_DOMAINS:
        return False, False, None
    for official_set in PROTECTED_BRANDS.values():
        if org_domain in official_set or clean_host in official_set:
            return False, False, None

    sld = org_domain.split(".")[0]
    dehomoglyphed_sld = _dehomoglyph(sld)

    # 1. Check direct homoglyph / edit-distance typosquat first (e.g. sutech-m0ck vs sutech-mock, paypa1 vs paypal)
    for brand in PROTECTED_BRANDS:
        if dehomoglyphed_sld == brand and sld != brand:
            return True, False, f"Typosquatting / Homoglyph Domain Targeting '{brand}' ({defang_domain(clean_host)})"
        for token in re.split(r"[_.]", clean_host):
            if len(token) < 4:
                continue
            if _dehomoglyph(token) == brand and token != brand:
                return True, False, f"Homoglyph Substitution Targeting '{brand}' ({defang_domain(clean_host)})"
            ratio = SequenceMatcher(None, token, brand).ratio()
            if len(brand) >= 5 and 0.82 <= ratio < 1.0 and abs(len(token) - len(brand)) <= 1:
                return True, False, f"Typosquatting Lookalike Targeting '{brand}' ({defang_domain(clean_host)})"
        # Check individual hyphenated tokens for digit-homoglyphs (e.g., m0ck -> mock alongside sutech)
        if any(ch.isdigit() for ch in sld) and brand in dehomoglyphed_sld and brand not in sld:
            return True, False, f"Homoglyph Substitution Targeting '{brand}' ({defang_domain(clean_host)})"

    # 2. Check brand-keyword combo lookalike domain (e.g., sutech-billing-portal.test, microsoft-verify.xyz)
    dehomoglyphed_host = _dehomoglyph(clean_host)
    for brand in PROTECTED_BRANDS:
        if brand in clean_host:
            return False, True, f"Lookalike Brand/Vendor Domain ('{brand}' in {defang_domain(clean_host)})"
        if brand in dehomoglyphed_host:
            return True, False, f"Homoglyph Brand Impersonation ('{brand}' in {defang_domain(clean_host)})"

    return False, False, None


class _SafeHTMLForensicExtractor(HTMLParser):
    """Stdlib HTMLParser extracting <a href="...">anchor</a> and <form action="..."> offline."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.form_actions: list[str] = []
        self.has_password_input: bool = False
        self._current_href: str | None = None
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_low = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_low == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self._current_href = href
                self._text_parts = []
        elif tag_low == "form":
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)
        elif tag_low == "input":
            if attr_map.get("type", "").strip().lower() == "password":
                self.has_password_input = True

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            anchor = " ".join("".join(self._text_parts).split())
            self.links.append((self._current_href, anchor))
            self._current_href = None
            self._text_parts = []


def _clean_raw_url_token(token: str) -> str:
    """Strip trailing punctuation attached to plain-text URLs."""
    cleaned = html.unescape(token.strip())
    while cleaned and cleaned[-1] in ".,;:!?'\"`>)]}":
        if cleaned[-1] == ")" and cleaned.count("(") >= cleaned.count(")"):
            break
        cleaned = cleaned[:-1]
    return cleaned


def analyze_single_url(
    raw_url: str,
    source: str = "Body(text/plain)",
    anchor_text: str = "",
    is_html_form_action: bool = False,
    is_stage2_script_url: bool = False,
) -> ExtractedURL | None:
    """Perform 100% static structural & Base64 analysis on an extracted URL and defang it."""
    cleaned = _clean_raw_url_token(raw_url)
    normalized = normalize_refang_for_parsing(cleaned)
    if not re.match(r"^(?:https?|ftp)://", normalized, re.IGNORECASE):
        return None

    try:
        parts = urlsplit(normalized)
    except ValueError:
        return ExtractedURL(
            raw_url=normalized,
            defanged_url=defang_url(cleaned),
            defanged_domain="[malformed-host]",
            scheme="unknown",
            source=source,
            anchor_text=anchor_text,
            indicators=["Malformed URL Syntax"],
            risk_level="Medium",
        )

    host = (parts.hostname or "").lower()
    if not host:
        return None

    indicators: list[str] = []
    decoded_params: list[str] = []
    scheme = parts.scheme.lower()
    org_dom = get_organizational_domain(host)
    is_official = org_dom in OFFICIAL_ORG_DOMAINS or host in OFFICIAL_ORG_DOMAINS

    is_ip_host = False
    try:
        ipaddress.ip_address(host)
        is_ip_host = True
        indicators.append(f"Raw IP Address Host ({defang_ip(host)})")
    except ValueError:
        pass

    if "@" in parts.netloc:
        indicators.append("Embedded '@' Userinfo URL Spoofing")

    is_typosquat = False
    is_lookalike = False
    if not is_ip_host and not is_official:
        is_typosquat, is_lookalike, dec_note = classify_domain_deception(host)
        if dec_note:
            indicators.append(dec_note)

        if host in URL_SHORTENERS or org_dom in URL_SHORTENERS:
            indicators.append(f"URL Shortener Service ({defang_domain(org_dom)})")

        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS:
            indicators.append(f"Suspicious / Non-Routable TLD (.{tld})")

        if len(host.split(".")) >= 5:
            indicators.append(f"Excessive Subdomain Nesting ({len(host.split('.'))} labels)")

    # Offline Base64 & Redirect query parameter inspection
    is_b64_redirect = False
    is_b64_victim = False
    if parts.query:
        query_map = parse_qs(parts.query, keep_blank_values=True)
        for q_key, q_vals in query_map.items():
            key_low = q_key.lower()
            for val in q_vals:
                decoded = decode_base64_param_offline(val)
                if decoded:
                    decoded_params.append(f"{q_key}={decoded}")
                    if "[://]" in decoded:
                        is_b64_redirect = True
                        indicators.append(f"Base64-Encoded Redirect Destination ({q_key} -> {decoded})")
                    elif "@" in decoded:
                        is_b64_victim = True
                        indicators.append(f"Base64-Encoded Victim Email Parameter ({q_key} -> {decoded})")

            joined_val = " ".join(q_vals).lower()
            if not is_b64_redirect and (
                key_low in REDIRECT_PARAM_KEYS or "://" in joined_val or "%2f%2f" in joined_val
            ):
                indicators.append(f"Redirect / Next Parameter ({q_key}=)")

    path_low = (parts.path or "").lower()
    if not is_official and any(tok in path_low for tok in CREDENTIAL_PATH_TOKENS):
        if scheme == "http":
            indicators.append("Unencrypted HTTP Credential/Login Path")
        else:
            indicators.append(f"Credential / Financial Action Path ({parts.path})")

    if is_html_form_action:
        indicators.append("Embedded HTML Credential Harvester POST Form Action")
    if is_stage2_script_url:
        indicators.append("Embedded Stage-2 Script Dropper Download URL")

    if anchor_text:
        anchor_match = URL_REGEX.search(anchor_text)
        if anchor_match:
            anchor_norm = normalize_refang_for_parsing(_clean_raw_url_token(anchor_match.group(1)))
            try:
                anchor_host = (urlsplit(anchor_norm).hostname or "").lower()
                if anchor_host and not is_ip_host and not domains_align_relaxed(anchor_host, host):
                    indicators.append(
                        f"Deceptive Anchor Mismatch (Text shows {defang_domain(anchor_host)} -> Links to {defang_domain(host)})"
                    )
                elif anchor_host and is_ip_host and anchor_host != host:
                    indicators.append(
                        f"Deceptive Anchor Mismatch (Text shows {defang_domain(anchor_host)} -> Links to IP {defang_ip(host)})"
                    )
            except ValueError:
                pass

    if is_ip_host or is_typosquat or is_html_form_action or is_stage2_script_url or any("Deceptive Anchor" in i for i in indicators):
        risk = "High"
    elif is_lookalike or is_b64_redirect or indicators:
        risk = "Medium"
    else:
        risk = "Low"

    return ExtractedURL(
        raw_url=normalized,
        defanged_url=defang_url(normalized),
        defanged_domain=defang_ip(host) if is_ip_host else defang_domain(host),
        scheme=scheme,
        source=source,
        anchor_text=anchor_text[:120],
        decoded_params=decoded_params,
        is_official_domain=is_official,
        is_typosquat=is_typosquat,
        is_lookalike=is_lookalike,
        is_base64_redirect=is_b64_redirect,
        is_base64_victim_param=is_b64_victim,
        is_html_form_action=is_html_form_action,
        is_stage2_script_url=is_stage2_script_url,
        indicators=indicators,
        risk_level=risk,
    )


def extract_urls_static(
    plain_texts: list[str],
    html_texts: list[str],
    header_texts: list[str] | None = None,
    attachment_urls: list[ExtractedURL] | None = None,
) -> list[ExtractedURL]:
    """Extract and deduplicate URLs across HTML, plain text, headers, and static attachments."""
    results: list[ExtractedURL] = []
    seen_keys: set[str] = set()

    for html_body in html_texts:
        parser = _SafeHTMLForensicExtractor()
        try:
            parser.feed(html_body)
        except Exception:
            pass
        for href, anchor in parser.links:
            item = analyze_single_url(href, source="Body(text/html)", anchor_text=anchor)
            if item and item.raw_url not in seen_keys:
                seen_keys.add(item.raw_url)
                results.append(item)
        for action_url in parser.form_actions:
            item = analyze_single_url(action_url, source="Body(HTML form)", is_html_form_action=True)
            if item and item.raw_url not in seen_keys:
                seen_keys.add(item.raw_url)
                results.append(item)

        stripped_html = re.sub(r"<[^>]+>", " ", html.unescape(html_body))
        for match in URL_REGEX.finditer(stripped_html):
            item = analyze_single_url(match.group(1), source="Body(text/html)")
            if item and item.raw_url not in seen_keys:
                seen_keys.add(item.raw_url)
                results.append(item)

    for text_body in plain_texts:
        for match in URL_REGEX.finditer(text_body):
            item = analyze_single_url(match.group(1), source="Body(text/plain)")
            if item and item.raw_url not in seen_keys:
                seen_keys.add(item.raw_url)
                results.append(item)

    for hdr_text in header_texts or []:
        for match in URL_REGEX.finditer(hdr_text):
            item = analyze_single_url(match.group(1), source="Header")
            if item and item.raw_url not in seen_keys:
                seen_keys.add(item.raw_url)
                results.append(item)

    for att_u in attachment_urls or []:
        if att_u.raw_url not in seen_keys:
            seen_keys.add(att_u.raw_url)
            results.append(att_u)

    return results


def identify_magic_bytes(payload: bytes) -> tuple[str, str, set[str]]:
    """Inspect the first bytes of an attachment in memory and return (hex_preview, label, expected_exts)."""
    if not payload:
        return "(empty)", "Empty Payload (0 bytes)", set()

    hex_preview = " ".join(f"{b:02X}" for b in payload[:8])

    if payload.startswith(b"MZ"):
        return hex_preview, "Windows PE Executable (MZ)", {".exe", ".dll", ".scr", ".sys", ".com", ".msi"}
    if payload.startswith(b"\x7fELF"):
        return hex_preview, "Linux ELF Executable", {".elf", ".bin", ".so"}
    if payload.startswith(b"%PDF"):
        return hex_preview, "PDF Document (%PDF)", {".pdf"}
    if payload.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return (
            hex_preview,
            "ZIP / OOXML Archive (PK)",
            {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".jar", ".apk"},
        )
    if payload.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return (
            hex_preview,
            "OLE2 Compound Document (Legacy Office / MSI)",
            {".doc", ".xls", ".ppt", ".msg", ".msi", ".dot", ".pps"},
        )
    if payload.startswith(b"Rar!\x1a\x07"):
        return hex_preview, "RAR Archive", {".rar"}
    if payload.startswith(b"7z\xbc\xaf\x27\x1c"):
        return hex_preview, "7-Zip Archive", {".7z"}
    if payload.startswith(b"\x1f\x8b\x08"):
        return hex_preview, "GZIP Compressed Stream", {".gz", ".tgz"}
    if payload.startswith(b"MSCF"):
        return hex_preview, "Microsoft Cabinet Archive (MSCF)", {".cab"}
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return hex_preview, "PNG Image", {".png"}
    if payload.startswith(b"\xff\xd8\xff"):
        return hex_preview, "JPEG Image", {".jpg", ".jpeg"}
    if payload.startswith((b"GIF87a", b"GIF89a")):
        return hex_preview, "GIF Image", {".gif"}
    if payload.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return hex_preview, "Windows Shell Link (.lnk)", {".lnk"}

    head_sample = payload[:512].lstrip().lower()
    if head_sample.startswith((b"<!doctype html", b"<html", b"<script", b"<svg", b"<!--")):
        if b"<html" in head_sample or head_sample.startswith(b"<!doctype html"):
            return hex_preview, "HTML Document (ASCII text)", {".html", ".htm"}
        if b"<svg" in head_sample:
            return hex_preview, "SVG Markup", {".svg"}
    if head_sample.startswith(b"#!"):
        return hex_preview, "Shebang Script (#!)", {".sh", ".py", ".pl"}

    sample = payload[:128]
    printable_count = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    if sample and printable_count / len(sample) >= 0.90:
        return (
            hex_preview,
            "Plain Text / Script",
            {".txt", ".csv", ".json", ".xml", ".html", ".htm", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".eml"},
        )

    return hex_preview, "Binary / Unknown Data", set()


EXPECTED_MIMES_BY_EXT: dict[str, set[str]] = {
    ".pdf": {"application/pdf", "application/octet-stream"},
    ".png": {"image/png", "application/octet-stream"},
    ".jpg": {"image/jpeg", "application/octet-stream"},
    ".jpeg": {"image/jpeg", "application/octet-stream"},
    ".gif": {"image/gif", "application/octet-stream"},
    ".txt": {"text/plain", "application/octet-stream"},
    ".csv": {"text/csv", "text/plain", "application/vnd.ms-excel", "application/octet-stream"},
    ".html": {"text/html", "application/xhtml+xml"},
    ".htm": {"text/html", "application/xhtml+xml"},
    ".zip": {"application/zip", "application/x-zip-compressed", "application/octet-stream"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
        "application/octet-stream",
    },
    ".docm": {
        "application/vnd.ms-word.document.macroenabled.12",
        "application/zip",
        "application/octet-stream",
    },
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
        "application/octet-stream",
    },
}

EXECUTABLE_MIMES: set[str] = {
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-msdos-program",
    "application/x-executable",
    "application/x-sh",
    "application/hta",
    "text/javascript",
    "application/javascript",
}

MACRO_OR_SHELL_MARKERS: tuple[bytes, ...] = (
    b"vbaProject",
    b"VBA/_VBA_PROJECT",
    b"AutoOpen",
    b"Document_Open",
    b"Workbook_Open",
    b"WScript.Shell",
    b"CreateObject(",
    b"powershell",
)


def _has_double_extension(filename: str) -> tuple[bool, str]:
    """Check if filename uses a decoy extension before a dangerous/active extension (e.g. .pdf.html, .pdf.js, .pdf.exe)."""
    parts = [p for p in filename.strip().split(".") if p]
    if len(parts) < 3:
        return False, ""
    prev_ext = f".{parts[-2].lower()}"
    final_ext = f".{parts[-1].lower()}"
    risky_finals = EXECUTABLE_OR_SCRIPT_EXTENSIONS | MACRO_EXTENSIONS | ARCHIVE_EXTENSIONS | ACTIVE_WEB_LURE_EXTENSIONS
    if prev_ext in DECOY_EXTENSIONS and final_ext in risky_finals:
        return True, f"{prev_ext}{final_ext}"
    return False, ""


def inspect_attachment_with_embedded_urls(
    filename: str,
    declared_mime: str,
    payload: bytes,
    known_hashes: set[str] | None = None,
) -> tuple[AttachmentEvidence, list[ExtractedURL]]:
    """
    Inspect an attachment strictly in memory (zero disk writes, zero execution).
    Performs bounded in-memory ZIP/OOXML member inspection to expose nested scripts
    (e.g., E08 Shipping_Label.pdf.js), macro streams (E06), and HTML POST forms (E07).
    """
    safe_name = (filename or "unnamed_attachment").strip()
    mime_clean = (declared_mime or "application/octet-stream").strip().lower()
    sha256_digest = compute_sha256_bytes(payload)
    magic_hex, magic_label, expected_exts = identify_magic_bytes(payload)

    name_parts = [p for p in safe_name.split(".") if p]
    ext = f".{name_parts[-1].lower()}" if len(name_parts) >= 2 else "(none)"

    flags: list[str] = []
    embedded_urls: list[ExtractedURL] = []
    inner_entries: list[str] = []
    inner_hashes: dict[str, str] = {}
    mime_magic_mismatch = False
    is_double_ext, double_ext_pair = _has_double_extension(safe_name)

    if is_double_ext:
        flags.append(f"Double Extension Masquerading ({double_ext_pair})")

    # Magic bytes vs extension mismatch
    if ext != "(none)" and expected_exts and ext not in expected_exts:
        mime_magic_mismatch = True
        flags.append(f"Extension vs Magic Bytes Mismatch ('{ext}' vs {magic_label})")

    # Declared MIME vs extension / actual magic mismatch (e.g., E07 .pdf.html declared application/pdf)
    if ext in EXPECTED_MIMES_BY_EXT and mime_clean not in EXPECTED_MIMES_BY_EXT[ext]:
        mime_magic_mismatch = True
        flags.append(f"MIME vs Extension/Magic Mismatch ('{ext}' / {magic_label} declared as {mime_clean})")
    elif mime_clean == "application/pdf" and not payload.startswith(b"%PDF"):
        mime_magic_mismatch = True
        flags.append(f"MIME Spoofing (Claimed application/pdf over {magic_label})")
    elif mime_clean in EXECUTABLE_MIMES and ext not in EXECUTABLE_OR_SCRIPT_EXTENSIONS:
        mime_magic_mismatch = True
        flags.append(f"Executable MIME Type ({mime_clean}) with Non-Executable Extension ('{ext}')")
    elif magic_label.startswith("Windows PE") and mime_clean not in EXECUTABLE_MIMES and mime_clean != "application/octet-stream":
        mime_magic_mismatch = True
        flags.append(f"PE Executable Disguised under Benign MIME ({mime_clean})")

    if ext in EXECUTABLE_OR_SCRIPT_EXTENSIONS or magic_label in {
        "Windows PE Executable (MZ)",
        "Linux ELF Executable",
        "Windows Shell Link (.lnk)",
    }:
        flags.append(f"Executable / Script Payload ({ext if ext != '(none)' else magic_label})")

    # Bounded in-memory ZIP / OOXML inspection (max 25 entries, max 2 MB read, zero disk extraction!)
    found_macro_or_shell = False
    bounded_window = payload[:2_000_000]
    if any(m.lower() in bounded_window.lower() for m in MACRO_OR_SHELL_MARKERS):
        found_macro_or_shell = True

    if payload.startswith((b"PK\x03\x04", b"PK\x05\x06")) and len(payload) <= 10_000_000:
        try:
            with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
                infos = zf.infolist()[:25]
                total_read = 0
                for zinfo in infos:
                    if zinfo.is_dir():
                        continue
                    entry_name = zinfo.filename
                    inner_entries.append(entry_name)
                    base_entry = Path(entry_name).name
                    entry_ext = f".{base_entry.rsplit('.', 1)[-1].lower()}" if "." in base_entry else ""
                    inner_double, inner_pair = _has_double_extension(base_entry)

                    if inner_double:
                        is_double_ext = True
                        flags.append(f"Inner ZIP Double-Extension Payload ({base_entry}: {inner_pair})")
                    if entry_ext in EXECUTABLE_OR_SCRIPT_EXTENSIONS:
                        flags.append(f"Inner ZIP Executable/Script ({base_entry})")

                    # Read bounded member bytes in memory only if uncompressed size <= 512 KB
                    if zinfo.file_size <= 524_288 and total_read + zinfo.file_size <= 2_000_000:
                        member_bytes = zf.read(zinfo)
                        total_read += len(member_bytes)

                        if entry_ext in EXECUTABLE_OR_SCRIPT_EXTENSIONS or "vbaProject" in entry_name:
                            inner_hashes[base_entry] = compute_sha256_bytes(member_bytes)

                        if any(m.lower() in member_bytes.lower() for m in MACRO_OR_SHELL_MARKERS):
                            found_macro_or_shell = True

                        # Extract stage-2 URLs inside script/macro entries (e.g., E08 Shipping_Label.pdf.js)
                        if entry_ext in EXECUTABLE_OR_SCRIPT_EXTENSIONS or "vbaProject" in entry_name:
                            member_text = member_bytes.decode("utf-8", errors="ignore")
                            for u_match in URL_REGEX.finditer(member_text):
                                u_obj = analyze_single_url(
                                    u_match.group(1),
                                    source=f"Attachment ({base_entry})",
                                    is_stage2_script_url=True,
                                )
                                if u_obj:
                                    embedded_urls.append(u_obj)
        except Exception:
            flags.append("Malformed or Password-Protected ZIP Container")

    if ext in MACRO_EXTENSIONS or found_macro_or_shell:
        flags.append("Macro / Shell Script Indicator (AutoOpen / WScript.Shell / PowerShell)")

    # HTML attachment credential harvester / HTML smuggling inspection (e.g., E07 Payment_Receipt.pdf.html)
    if ext in ACTIVE_WEB_LURE_EXTENSIONS or "HTML Document" in magic_label or "SVG" in magic_label:
        html_text = bounded_window.decode("utf-8", errors="replace")
        html_extractor = _SafeHTMLForensicExtractor()
        try:
            html_extractor.feed(html_text)
        except Exception:
            pass

        if html_extractor.form_actions or html_extractor.has_password_input:
            flags.append("HTML Credential-Harvesting Form Attachment")
            for act_url in html_extractor.form_actions:
                u_obj = analyze_single_url(
                    act_url,
                    source=f"Attachment ({safe_name})",
                    is_html_form_action=True,
                )
                if u_obj:
                    embedded_urls.append(u_obj)

        smuggle_markers = (b"<script", b"atob(", b"blob(", b"msSaveOrOpenBlob", b"createObjectURL", b"window.location")
        if any(m.lower() in bounded_window.lower() for m in smuggle_markers):
            flags.append("HTML Smuggling / Embedded Script Attachment")

    if ext in ARCHIVE_EXTENSIONS and not flags:
        flags.append(f"Compressed Archive Container ({ext})")

    high_keywords = ("Mismatch", "MIME Spoofing", "Double Extension", "Double-Extension", "Executable", "Macro", "Credential-Harvesting", "HTML Smuggling")
    if any(any(k in f for k in high_keywords) for f in flags):
        risk = "High"
    elif flags:
        risk = "Medium"
    else:
        risk = "Low"

    ledger_ok = bool(known_hashes and sha256_digest in known_hashes)

    evidence = AttachmentEvidence(
        filename=safe_name,
        extension=ext,
        declared_mime=mime_clean,
        size_bytes=len(payload),
        magic_hex=magic_hex,
        detected_magic_type=magic_label,
        sha256=sha256_digest,
        ledger_verified=ledger_ok,
        mime_magic_mismatch=mime_magic_mismatch,
        double_extension=is_double_ext,
        inner_entries=inner_entries,
        inner_hashes=inner_hashes,
        flags=flags,
        risk_level=risk,
    )
    return evidence, embedded_urls


def inspect_attachment_static(
    filename: str,
    declared_mime: str,
    payload: bytes,
) -> AttachmentEvidence:
    """Backward-compatible wrapper returning AttachmentEvidence directly."""
    evidence, _ = inspect_attachment_with_embedded_urls(filename, declared_mime, payload)
    return evidence
