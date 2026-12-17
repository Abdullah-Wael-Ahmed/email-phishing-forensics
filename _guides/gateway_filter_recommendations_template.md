# 5 Email-Gateway Filter Recommendations (Blueprint — Owner: Mohanad Ahmed Abdellatif)

> **Instructions for Mohanad:** Expand each recommendation in your own words for Report §5.1 and export a clean standalone PDF (`controls/5_gateway_filter_recommendations.pdf`). Every recommendation MUST link directly to specific C3-T02 findings (`E01`–`E10`), specify false-positive guardrails (proving `E03` and `E10` still pass cleanly!), and map to RFCs / MITRE ATT&CK.

---

## Filter 1 (Priority: Critical) — Enforce Strict DMARC `p=reject` with SPF/DKIM Alignment
- **Addresses Findings:** `E01`, `E02`, `E06`, `E07`, `E08` (all 5 Phishing emails fail DMARC and/or SPF/DKIM alignment).
- **Technical Logic:** Configure the Secure Email Gateway (SEG) to honor published DMARC policies (`RFC 7489`), reject inbound mail claiming `@sutech-mock.example` that fails both SPF (`RFC 7208`) and DKIM (`RFC 6376`) alignment, and quarantine external domains failing DMARC with `Return-Path` mismatch.
- **False-Positive Guardrail:** Internal authorized relays (`10.10.5.12` IAM, `10.10.5.15` Comms) have valid SPF + aligned DKIM (`E03`, `E10`) → **0 false positives**. Roll out via `p=none` monitoring (2 weeks) → `p=quarantine` → `p=reject`.
- **MITRE ATT&CK Mapping:** `T1566.001`, `T1566.002`, `T1656`.

## Filter 2 (Priority: Critical) — Deep Attachment Inspection: Block Double Extensions, Macro Office Files & MIME-vs-Magic-Byte Mismatches
- **Addresses Findings:** `E06` (`.docm` macro markers), `E07` (`Payment_Receipt.pdf.html` declaring `application/pdf` over `<!DOCTYPE html>`), `E08` (`Shipping_Label.zip` holding `Shipping_Label.pdf.js`).
- **Technical Logic:** Inspect true file signatures (magic bytes) rather than trusting file extensions or MIME `Content-Type` headers. Block/quarantine: (a) MIME-vs-magic-byte mismatches, (b) double extensions (`.pdf.html`, `.pdf.js`), (c) inbound `.docm`/`.xlsm`/`.js`/`.vbs`/`.hta` attachments, and (d) ZIP archives containing script/executable extensions.
- **False-Positive Guardrail:** Clean PDF attachments with matching `application/pdf` and `%PDF-` magic bytes (`E10`) pass untouched. Allow an IT-approved exception list for authorized finance macro templates via authenticated internal share only.
- **MITRE ATT&CK Mapping:** `T1566.001` (Spearphishing Attachment).

## Filter 3 (Priority: High) — Lookalike Domain Detection & External `Reply-To` Mismatch Tagging / Quarantine
- **Addresses Findings:** `E02` (spoofed CFO + external `Reply-To`), `E05` (lookalike domain `sutech-billing-portal[.]test` that passes its *own* SPF/DKIM with `DMARC=none` + external `Reply-To`).
- **Technical Logic:** Deploy fuzzy/edit-distance brand-impersonation matching against `sutech-mock.example` (flagging substitutions like `m0ck` or `sutech-*-portal`), prepend a high-visibility `[EXTERNAL SENDER]` warning banner, and route emails with mismatched external `Reply-To` + financial/wire keywords to Finance/SOC hold queue.
- **False-Positive Guardrail:** Whitelist verified third-party partner domains in a maintained vendor register; never block solely on display name without checking domain/Reply-To discrepancy.
- **MITRE ATT&CK Mapping:** `T1656` (Impersonation / BEC).

## Filter 4 (Priority: Medium-High) — Time-of-Click URL Rewriting & Encoded/Redirect Parameter Inspection
- **Addresses Findings:** `E01` (typosquatted SSO link with Base64-encoded user email), `E09` (multi-hop marketing redirect with Base64 `dest=` parameter), `E07` (embedded HTML form action URL).
- **Technical Logic:** Rewrite external URLs through gateway click-time inspection, decode nested Base64/URL-encoded redirect targets, block lookalike credential-harvesting paths (`/sso/verify`, `/harvest`), and quarantine unauthenticated (`DKIM=none`, `DMARC=none`) redirect links.
- **False-Positive Guardrail:** Exclude official internal domains (`*.sutech-mock.example` as in `E03`) from rewriting/blocking.
- **MITRE ATT&CK Mapping:** `T1566.002` (Spearphishing Link).

## Filter 5 (Priority: Medium) — RFC 5322 Header-Completeness Gate
- **Addresses Findings:** `E04` (missing mandatory `From`, `Received`, and `Authentication-Results` headers; invalid `Date`; truncated MIME boundary).
- **Technical Logic:** Reject or hold in SOC quarantine any inbound message violating `RFC 5322` mandatory header syntax (`From` and `Date` required; valid SMTP `Received` trace required) rather than delivering corrupted/unverifiable messages to staff inboxes.
- **False-Positive Guardrail:** Properly formed internal and external mail (`E03`, `E10`) always includes compliant `RFC 5322` headers → **0 false positives**.
- **Standards Mapping:** `RFC 5322` §3.6, `NIST SP 800-86`.

---

## Before vs. After Control Effectiveness Summary (Verify & Include in Report §4.3)

| Email ID | Expected Verdict | Baseline (No Gateway Rules) | Post-Implementation (Filters 1–5 Active) | Triggered Filters | Outcome |
|---|---|---|---|---|---|
| E01 | Phishing | Delivered to Inbox | **Blocked / Rejected** | F1, F3, F4 | True Positive (Blocked) |
| E02 | Phishing | Delivered to Inbox | **Blocked / Rejected** | F1, F3 | True Positive (Blocked) |
| E03 | Benign (`"password"`) | Delivered to Inbox | **Delivered Cleanly** | None | True Negative (**0 FP**) |
| E04 | Inconclusive (Malformed) | Delivered Corrupted | **Quarantined for SOC** | F5 | Handled Safely |
| E05 | Suspicious (Lookalike BEC) | Delivered to Inbox | **Tagged External + Held** | F3 | True Positive (Flagged) |
| E06 | Phishing (`.docm`) | Delivered to Inbox | **Blocked / Stripped** | F1, F2 | True Positive (Blocked) |
| E07 | Phishing (`.pdf.html`) | Delivered to Inbox | **Blocked / Rejected** | F1, F2, F4 | True Positive (Blocked) |
| E08 | Phishing (`.zip`/`.js`) | Delivered to Inbox | **Blocked / Stripped** | F1, F2 | True Positive (Blocked) |
| E09 | Suspicious (Redirect) | Delivered to Inbox | **URL Rewritten / Tagged** | F4 | True Positive (Flagged) |
| E10 | Benign (Clean PDF) | Delivered to Inbox | **Delivered Cleanly** | None | True Negative (**0 FP**) |
