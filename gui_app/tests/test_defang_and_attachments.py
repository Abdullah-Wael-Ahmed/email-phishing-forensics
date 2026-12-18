"""
Unit tests for static URL defanging (hxxps[://] / [.]), offline Base64 parameter
decoding, and in-memory attachment magic-byte / ZIP inspection (CET231 P07).
"""

from __future__ import annotations

import io
import zipfile

from phishing_forensics.ioc_utils import (
    decode_base64_param_offline,
    defang_domain,
    defang_ip,
    defang_url,
    extract_urls_static,
    inspect_attachment_static,
    inspect_attachment_with_embedded_urls,
)


def test_url_defanging_and_idempotence() -> None:
    """URLs must convert schemes to hxxp[://]/hxxps[://] and host dots to [.] idempotently."""
    u1 = "https" + "://sutech-m0ck.invalid/sso/verify?next=login"
    d1 = defang_url(u1)
    assert d1 == "hxxps[://]sutech-m0ck[.]invalid/sso/verify?next=login"
    assert defang_url(d1) == d1

    u2 = "http" + "://203.0.113.45:8080/dropper.bin"
    assert defang_url(u2) == "hxxp[://]203[.]0[.]113[.]45:8080/dropper.bin"

    assert defang_domain("portal.sutech-mock.example") == "portal[.]sutech-mock[.]example"
    assert defang_ip("203.0.113.45") == "203[.]0[.]113[.]45"


def test_offline_base64_parameter_decoding_defangs_urls() -> None:
    """Offline Base64 decoder must decode victim emails and immediately defang redirect URLs."""
    b64_email = "c3RhZmYudXNlcjAxQHN1dGVjaC1tb2NrLmV4YW1wbGU="
    assert decode_base64_param_offline(b64_email) == "staff.user01@sutech-mock.example"

    b64_redirect = "aHR0cHM6Ly9ldmVudHMtcG9ydGFsLnRlc3Qvc2lnbnVw"
    decoded_url = decode_base64_param_offline(b64_redirect)
    assert decoded_url == "hxxps[://]events-portal[.]test/signup"


def test_static_url_heuristics_and_official_domain_exemption() -> None:
    """Official sutech-mock.example must score clean while typosquats and raw IPs flag High."""
    s_https = "https" + "://"
    s_http = "http" + "://"
    html_sample = (
        f'<p><a href="{s_http}203.0.113.45/login?redirect={s_https}paypa1-secure.xyz">'
        f"{s_https}www.paypal.com/signin</a></p>"
    )
    plain_sample = f"Official portal: {s_https}portal.sutech-mock.example/account"

    extracted = extract_urls_static(plain_texts=[plain_sample], html_texts=[html_sample])
    by_domain = {u.defanged_domain: u for u in extracted}

    assert by_domain["203[.]0[.]113[.]45"].risk_level == "High"
    assert by_domain["portal[.]sutech-mock[.]example"].is_official_domain is True
    assert by_domain["portal[.]sutech-mock[.]example"].indicators == []


def test_attachment_magic_bytes_mismatch_and_in_memory_zip_inspection() -> None:
    """Verify PE-in-PDF mismatch, clean PDF baseline, and in-memory ZIP .pdf.js inspection."""
    fake_pdf_pe = b"MZ\x90\x00INERT_TEST_BYTES_NOT_EXECUTABLE"
    att_bad = inspect_attachment_static("Invoice.pdf", "application/pdf", fake_pdf_pe)
    assert att_bad.magic_hex.startswith("4D 5A 90 00")
    assert att_bad.mime_magic_mismatch is True
    assert att_bad.risk_level == "High"

    valid_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    att_ok = inspect_attachment_static("Bulletin.pdf", "application/pdf", valid_pdf)
    assert att_ok.flags == []
    assert att_ok.risk_level == "Low"

    # Build in-memory ZIP wrapping a double-extension .pdf.js script
    buf = io.BytesIO()
    stage2 = "https" + "://cdn-stage.invalid/drop/payload.bin"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Label.pdf.js", f'// WScript.Shell\nvar u = "{stage2}";\n')
    att_zip, emb_urls = inspect_attachment_with_embedded_urls("Label.zip", "application/zip", buf.getvalue())
    assert att_zip.double_extension is True
    assert "Label.pdf.js" in att_zip.inner_hashes
    assert att_zip.risk_level == "High"
    assert len(emb_urls) == 1
    assert emb_urls[0].defanged_url == "hxxps[://]cdn-stage[.]invalid/drop/payload.bin"
