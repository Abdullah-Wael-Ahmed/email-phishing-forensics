"""
Unit tests for read-only .eml parsing, SHA-256 hashing, Received hop tracing,
and AST offline/static safety guarantees (CET231 P07 — Team C3-T02).
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from phishing_forensics.ioc_utils import compute_sha256_bytes, compute_sha256_file
from phishing_forensics.parser import analyze_eml_bytes, analyze_eml_file

PKG_DIR = Path(__file__).resolve().parent.parent / "phishing_forensics"


def test_sha256_file_and_bytes_match_stdlib(tmp_path: Path) -> None:
    """SHA-256 must match Python stdlib hashlib.sha256 and leave source file untouched."""
    sample_bytes = (
        b"From: analyst@sutech-mock.example\r\n"
        b"Date: Mon, 07 Dec 2026 09:00:00 +0200\r\n"
        b"Subject: Integrity Check\r\n\r\n"
        b"Chain of custody baseline payload.\r\n"
    )
    eml_file = tmp_path / "integrity.eml"
    eml_file.write_bytes(sample_bytes)
    expected = hashlib.sha256(sample_bytes).hexdigest().upper()

    assert compute_sha256_bytes(sample_bytes) == expected
    assert compute_sha256_file(eml_file) == expected

    report = analyze_eml_file(eml_file)
    assert report.eml_sha256 == expected
    assert eml_file.read_bytes() == sample_bytes


def test_normal_header_and_auth_parsing() -> None:
    """Verify extraction of core headers, SPF/DKIM/DMARC, and bottom-to-top Received hops."""
    raw = (
        b"Return-Path: <sender@sutech-mock.example>\r\n"
        b"Received: from edge-gw.sutech-mock.example ([10.10.5.10])\r\n"
        b"\tby mailbox01.sutech-mock.example with ESMTPS id h2;\r\n"
        b"\tTue, 08 Dec 2026 12:00:15 +0000\r\n"
        b"Received: from app.sutech-mock.example ([10.10.5.12])\r\n"
        b"\tby edge-gw.sutech-mock.example with ESMTPS id h1;\r\n"
        b"\tTue, 08 Dec 2026 12:00:05 +0000\r\n"
        b"Authentication-Results: edge-gw.sutech-mock.example; spf=pass smtp.mailfrom=sutech-mock.example; "
        b"dkim=pass header.d=sutech-mock.example; dmarc=pass (p=reject)\r\n"
        b"From: \"Campus Operations\" <sender@sutech-mock.example>\r\n"
        b"Message-ID: <20261208120005.100@sutech-mock.example>\r\n"
        b"X-Originating-IP: [10.10.5.12]\r\n"
        b"Subject: Monthly Status Digest\r\n"
        b"Date: Tue, 08 Dec 2026 12:00:00 +0000\r\n\r\n"
        b"All systems nominal.\r\n"
    )
    report = analyze_eml_bytes(raw)

    assert report.mandatory_headers_valid is True
    assert report.headers["From"].parsed_domain == "sutech-mock.example"
    assert report.headers["Return-Path"].parsed_domain == "sutech-mock.example"
    assert report.headers["Message-ID"].parsed_domain == "sutech-mock.example"
    assert "10[.]10[.]5[.]12" in report.headers["X-Originating-IP"].raw_value
    assert report.auth.spf_result == "pass"
    assert report.auth.dkim_result == "pass"
    assert report.auth.dmarc_result == "pass"
    assert len(report.received_hops) == 2
    assert report.received_hops[1].delay_seconds == 10.0
    assert report.scoring.verdict == "Benign"
    assert report.scoring.total_score == 0


def test_received_hop_clock_skew_and_delay_detection() -> None:
    """Verify negative hop timestamps (clock skew) and >6h delays are flagged."""
    raw = (
        b"Received: from relay2.example.net ([203.0.113.2]) by mx.dest.org; Tue, 08 Dec 2026 18:00:00 +0000\r\n"
        b"Received: from relay1.example.net ([203.0.113.1]) by relay2.example.net; Tue, 08 Dec 2026 10:00:00 +0000\r\n"
        b"Received: from forged.origin ([203.0.113.9]) by relay1.example.net; Tue, 08 Dec 2026 10:30:00 +0000\r\n"
        b"From: sender@example.net\r\n"
        b"Date: Tue, 08 Dec 2026 10:00:00 +0000\r\n"
        b"Subject: Hop Delay Check\r\n\r\n"
        b"Body text.\r\n"
    )
    report = analyze_eml_bytes(raw)
    assert len(report.received_hops) == 3
    assert report.received_hops[1].delay_seconds == -1800.0
    assert any("Negative" in a for a in report.received_hops[1].anomalies)
    assert report.received_hops[2].delay_seconds == 28800.0
    assert any("Excessive" in a for a in report.received_hops[2].anomalies)


def test_no_forbidden_network_or_execution_imports_in_package() -> None:
    """TC-03 Architectural guard: ensure zero network, browser, or subprocess imports exist."""
    forbidden_modules = {
        "requests",
        "httpx",
        "aiohttp",
        "urllib.request",
        "http.client",
        "socket",
        "ftplib",
        "smtplib",
        "webbrowser",
        "subprocess",
    }
    for py_file in PKG_DIR.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden_modules, f"Forbidden import {alias.name} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in forbidden_modules, f"Forbidden import {node.module} in {py_file.name}"
