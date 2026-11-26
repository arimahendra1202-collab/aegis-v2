"""Passive, non-destructive HTTP Security Headers & Cookie Hygiene Auditor."""

from __future__ import annotations

from urllib.parse import urlparse

import httpx

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    FindingStatus,
    OperationMode,
    Severity,
)

CAPABILITY_ID = "cap.audit.passive_http_headers"


class PassiveWebAuditor:
    """Inspects HTTP response headers and Set-Cookie attributes via a single passive GET request.
    Never sends exploit payloads, fuzzing inputs, or mutating requests."""

    def __init__(self, guardian: AuthorizationScopeGuardian, timeout: float = 8.0) -> None:
        self.guardian = guardian
        self.timeout = timeout
        self.sanitizer = UntrustedDataSanitizer()

    def audit_url(
        self,
        target_url: str,
        contract: AuthorizationContract | None = None,
        *,
        sandbox_localhost_only: bool = False,
    ) -> dict[str, object]:
        decision = self.guardian.authorize(
            contract=contract,
            target=target_url,
            method="passive_http",
            capability_id=CAPABILITY_ID,
            mode=OperationMode.MODE_B_DEEP_WEBSITE,
            sandbox_localhost_only=sandbox_localhost_only,
        )
        with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
            resp = client.get(
                target_url,
                headers={"User-Agent": "AEGIS-V2-PassiveAudit/0.1 (Authorized Security Review)"},
            )

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        set_cookies = resp.headers.get_list("set-cookie")
        findings = self._evaluate_headers(target_url, resp.status_code, headers_lower, set_cookies)
        safe_headers = {
            k: self.sanitizer.sanitize(v).sanitized_text for k, v in headers_lower.items()
        }
        return {
            "target_url": target_url,
            "status_code": resp.status_code,
            "audit_entry_hash": decision.audit_entry_hash,
            "headers_observed": safe_headers,
            "findings": findings,
        }

    def _evaluate_headers(
        self,
        target_url: str,
        status_code: int,
        headers: dict[str, str],
        set_cookies: list[str],
    ) -> list[AegisFinding]:
        findings: list[AegisFinding] = []
        parsed = urlparse(target_url)
        is_https = parsed.scheme.lower() == "https"

        # 1. Missing Content-Security-Policy
        csp = headers.get("content-security-policy")
        if not csp:
            findings.append(
                AegisFinding(
                    finding_id="WEB-HDR-CSP-MISSING",
                    title="Header Content-Security-Policy (CSP) Tidak Ditemukan",
                    affected_component=target_url,
                    sanitized_evidence=f"HTTP {status_code}; header 'Content-Security-Policy' tidak ada pada respons.",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.95,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-693",
                    cvss_score=5.4,
                    asvs_ref="OWASP ASVS 5.0 V3.4.3",
                    root_cause="Server aplikasi atau reverse proxy belum mengonfigurasi kebijakan CSP pada respons HTTP.",
                    business_impact="Meningkatkan risiko dampak eksekusi skrip tidak sah (XSS) dan injeksi konten pihak ketiga di browser pengguna.",
                    remediation="Konfigurasikan header Content-Security-Policy ketat (mis. default-src 'self'; object-src 'none'; frame-ancestors 'none').",
                    retest_plan="Kirim permintaan GET pasif dan pastikan header Content-Security-Policy muncul tanpa 'unsafe-inline'/'unsafe-eval'.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 2. Missing X-Content-Type-Options
        if headers.get("x-content-type-options", "").lower() != "nosniff":
            findings.append(
                AegisFinding(
                    finding_id="WEB-HDR-XCTO-MISSING",
                    title="Header X-Content-Type-Options: nosniff Tidak Aktif",
                    affected_component=target_url,
                    sanitized_evidence=f"Nilai X-Content-Type-Options: {headers.get('x-content-type-options', '<absent>')}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.98,
                    severity=Severity.LOW,
                    cwe_id="CWE-16",
                    cvss_score=3.7,
                    asvs_ref="OWASP ASVS 5.0 V3.4.4",
                    root_cause="Respons HTTP tidak melarang browser melakukan MIME type sniffing.",
                    business_impact="Browser dapat menafsirkan konten non-eksekusi sebagai skrip/HTML aktif.",
                    remediation="Tambahkan header `X-Content-Type-Options: nosniff` pada seluruh respons HTTP.",
                    retest_plan="Verifikasi respons HTTP mengembalikan `X-Content-Type-Options: nosniff`.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 3. Missing Clickjacking Protection (X-Frame-Options or CSP frame-ancestors)
        has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
        if not headers.get("x-frame-options") and not has_frame_ancestors:
            findings.append(
                AegisFinding(
                    finding_id="WEB-HDR-CLICKJACKING",
                    title="Proteksi Anti-Clickjacking (X-Frame-Options / frame-ancestors) Tidak Ada",
                    affected_component=target_url,
                    sanitized_evidence="Header 'X-Frame-Options' dan direktif CSP 'frame-ancestors' tidak ditemukan.",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.95,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-1021",
                    cvss_score=4.7,
                    asvs_ref="OWASP ASVS 5.0 V3.4.6",
                    root_cause="Aplikasi belum membatasi siapa yang boleh menyematkan halaman dalam iframe.",
                    business_impact="Pengguna berisiko tertipu melakukan aksi sensitif melalui serangan clickjacking UI redress.",
                    remediation="Tambahkan `Content-Security-Policy: frame-ancestors 'none'` dan `X-Frame-Options: DENY` (atau `SAMEORIGIN`).",
                    retest_plan="Verifikasi header `X-Frame-Options` atau `CSP frame-ancestors` hadir di respons.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 4. Missing HSTS (on HTTPS or explicit transport warning on HTTP)
        if is_https and "strict-transport-security" not in headers:
            findings.append(
                AegisFinding(
                    finding_id="WEB-HDR-HSTS-MISSING",
                    title="Header Strict-Transport-Security (HSTS) Tidak Ditemukan",
                    affected_component=target_url,
                    sanitized_evidence="Endpoint HTTPS tidak mengembalikan header Strict-Transport-Security.",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.96,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-319",
                    cvss_score=5.3,
                    asvs_ref="OWASP ASVS 5.0 V3.4.1",
                    root_cause="Konfigurasi TLS/proxy tidak mengaktifkan kebijakan HSTS.",
                    business_impact="Koneksi awal pengguna rentan terhadap downgrade SSL stripping di jaringan tidak tepercaya.",
                    remediation="Aktifkan `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                    retest_plan="Ulangi inspeksi HTTPS dan pastikan `max-age >= 31536000`.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 5. Missing Referrer-Policy
        if "referrer-policy" not in headers:
            findings.append(
                AegisFinding(
                    finding_id="WEB-HDR-REFERRER-MISSING",
                    title="Header Referrer-Policy Tidak Dikonfigurasi",
                    affected_component=target_url,
                    sanitized_evidence="Header 'Referrer-Policy' tidak ditemukan pada respons HTTP.",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.92,
                    severity=Severity.LOW,
                    cwe_id="CWE-200",
                    cvss_score=3.1,
                    asvs_ref="OWASP ASVS 5.0 V3.4.5",
                    root_cause="Kebijakan pengiriman header Referer bergantung pada perilaku default browser.",
                    business_impact="URL atau parameter query internal berpotensi bocor ke domain pihak ketiga.",
                    remediation="Tetapkan `Referrer-Policy: strict-origin-when-cross-origin` atau `no-referrer`.",
                    retest_plan="Pastikan header `Referrer-Policy` hadir pada respons.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 6. Server / Technology Version Exposure
        server_hdr = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")
        if any(ch.isdigit() for ch in server_hdr) or powered_by:
            ev_raw = f"Server: {server_hdr!r}; X-Powered-By: {powered_by!r}"
            findings.append(
                AegisFinding(
                    finding_id="WEB-INFO-BANNER",
                    title="Eksposur Banner Versi Server / Teknologi pada Header HTTP",
                    affected_component=target_url,
                    sanitized_evidence=self.sanitizer.sanitize(ev_raw).sanitized_text,
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.90,
                    severity=Severity.LOW,
                    cwe_id="CWE-200",
                    cvss_score=2.6,
                    asvs_ref="OWASP ASVS 5.0 V13.1.1",
                    root_cause="Web server atau framework masih menyertakan informasi versi/teknologi default di header respons.",
                    business_impact="Mempermudah pemetaan versi komponen rentan oleh pihak tidak berwenang.",
                    remediation="Sembunyikan banner versi (`ServerTokens Prod`, `server_tokens off`, hapus header `X-Powered-By`).",
                    retest_plan="Verifikasi header `X-Powered-By` hilang dan header `Server` tidak menampilkan versi spesifik.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 7. Overly Permissive CORS (Passive header check)
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if acao.strip() == "*" and acac == "true":
            findings.append(
                AegisFinding(
                    finding_id="WEB-CORS-WILDCARD-CREDS",
                    title="Konfigurasi CORS Wildcard Dikombinasikan dengan Allow-Credentials",
                    affected_component=target_url,
                    sanitized_evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.95,
                    severity=Severity.HIGH,
                    cwe_id="CWE-942",
                    cvss_score=7.5,
                    asvs_ref="OWASP ASVS 5.0 V3.4.2",
                    root_cause="Kebijakan CORS tidak membatasi origin terpercaya secara eksplisit.",
                    business_impact="Berpotensi memungkinkan pembacaan respons lintas origin secara tidak sah jika origin direfleksikan.",
                    remediation="Ganti wildcard dengan allowlist origin eksplisit yang divalidasi ketat di sisi server.",
                    retest_plan="Periksa header CORS dari origin tidak sah tidak lagi mengembalikan wildcard + credentials.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 8. Cookie Security Attributes (Secure, HttpOnly, SameSite)
        for idx, raw_cookie in enumerate(set_cookies, start=1):
            lower_c = raw_cookie.lower()
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            missing_flags: list[str] = []
            if "httponly" not in lower_c:
                missing_flags.append("HttpOnly")
            if "samesite" not in lower_c:
                missing_flags.append("SameSite")
            if is_https and "secure" not in lower_c:
                missing_flags.append("Secure")
            if missing_flags:
                sanitized_cookie = self.sanitizer.sanitize(raw_cookie).sanitized_text
                findings.append(
                    AegisFinding(
                        finding_id=f"WEB-COOKIE-FLAGS-{idx}",
                        title=f"Atribut Keamanan Cookie '{cookie_name}' Tidak Lengkap ({', '.join(missing_flags)})",
                        affected_component=f"{target_url} [Cookie: {cookie_name}]",
                        sanitized_evidence=f"Set-Cookie teredaksi: {sanitized_cookie} | Atribut hilang: {', '.join(missing_flags)}",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.95,
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-614",
                        cvss_score=5.4,
                        asvs_ref="OWASP ASVS 5.0 V3.3.1",
                        root_cause="Pembentukan cookie sesi/aplikasi tidak menetapkan atribut pertahanan browser wajib.",
                        business_impact="Cookie berisiko dicuri melalui skrip lintas situs (tanpa HttpOnly), dikirim via CSRF (tanpa SameSite), atau lewat HTTP polos (tanpa Secure).",
                        remediation="Tetapkan atribut `HttpOnly; Secure; SameSite=Lax` (atau `Strict`) pada seluruh cookie sesi.",
                        retest_plan="Inspeksi header `Set-Cookie` dan verifikasi seluruh atribut keamanan aktif.",
                        source_capability=CAPABILITY_ID,
                    )
                )

        return findings
