"""AEGIS V8 Mode C — Authorized Non-Destructive Active Verification Auditor.

STRICTLY gated by AuthorizationScopeGuardian (`MODE_C_AUTHORIZED_ACTIVE`):
- NEVER executes without a valid, non-expired AuthorizationContract explicitly allowing `active_scan`
  on the target host (no wildcards, SSRF/cloud-metadata/private-IP guard & Kill Switch enforced).
- Performs strictly safe, non-destructive verification checks that passive GET cannot observe:
  1. Dynamic CORS Origin Reflection + Credentials verification (CWE-942)
  2. Unsafe HTTP Methods / OPTIONS surface verification (CWE-693)
  3. Sensitive configuration / debug file exposure (.env, .git/HEAD, actuator, openapi.json)
     with anti-soft-200 HTML catch-all guard & automatic secret redaction (CWE-200 / CWE-538)
  4. Cache-Control hygiene on sensitive/auth routes (CWE-525)
  5. Unauthenticated access verification on explicitly declared restricted routes (CWE-306)
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    FindingStatus,
    OperationMode,
    RootCauseCategory,
    Severity,
)

CAPABILITY_ID = "cap.audit.authorized_active_probe"
ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+", re.MULTILINE)


class AuthorizedActiveAuditor:
    """Executes non-destructive active security verifications ONLY under valid Mode C authorization."""

    def __init__(self, guardian: AuthorizationScopeGuardian, timeout: float = 6.0) -> None:
        self.guardian = guardian
        self.timeout = timeout
        self.sanitizer = UntrustedDataSanitizer()

    def probe_target(
        self,
        target_url: str,
        contract: AuthorizationContract | None,
        *,
        restricted_paths: list[str] | None = None,
        sandbox_localhost_only: bool = False,
    ) -> dict[str, Any]:
        # MANDATORY Execution-Layer Scope Guardian Check (fails closed without Mode C contract!)
        decision = self.guardian.authorize(
            contract=contract,
            target=target_url,
            method="active_scan",
            capability_id=CAPABILITY_ID,
            mode=OperationMode.MODE_C_AUTHORIZED_ACTIVE,
            sandbox_localhost_only=sandbox_localhost_only,
        )

        parsed = urlparse(target_url)
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        findings: list[AegisFinding] = []
        checks_run: list[str] = []

        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=False,
            headers={"User-Agent": "AEGIS-V8-Authorized-Defensive-Probe/0.8"},
        ) as client:
            # 1. Dynamic CORS Origin Reflection Probe (CWE-942)
            checks_run.append("cors_origin_reflection")
            self._check_cors_reflection(client, target_url, findings)

            # 2. HTTP OPTIONS / Dangerous Method Surface Probe (CWE-693)
            checks_run.append("http_methods_options")
            self._check_http_methods(client, target_url, findings)

            # 3. Sensitive File & Debug Exposure Verification (with strict anti-soft-200 HTML guard)
            checks_run.append("sensitive_surface_probe")
            self._check_sensitive_paths(client, base_origin, findings)

            # 4. Cache-Control on Sensitive/Auth Routes
            checks_run.append("cache_control_hygiene")
            self._check_cache_control(client, target_url, findings)

            # 5. Unauthenticated Access Verification on Declared Restricted Paths
            if restricted_paths:
                checks_run.append("unauth_restricted_routes")
                self._check_restricted_paths(client, base_origin, restricted_paths, findings)

        return {
            "target_url": target_url,
            "audit_entry_hash": decision.audit_entry_hash,
            "checks_run": checks_run,
            "findings": findings,
        }

    def _check_cors_reflection(
        self, client: httpx.Client, url: str, findings: list[AegisFinding]
    ) -> None:
        probe_origin = "https://untrusted-probe.aegis.invalid"
        try:
            resp = client.get(url, headers={"Origin": probe_origin})
        except httpx.HTTPError:
            return
        acao = (resp.headers.get("access-control-allow-origin") or "").strip()
        acac = (resp.headers.get("access-control-allow-credentials") or "").strip().lower()
        if acao == probe_origin:
            with_creds = acac == "true"
            findings.append(
                AegisFinding(
                    finding_id="ACTIVE-CORS-ORIGIN-REFLECTION",
                    title=(
                        "CORS Merefleksikan Origin Tidak Tepercaya + Allow-Credentials (Mode C Terkonfirmasi)"
                        if with_creds
                        else "CORS Merefleksikan Origin Eksternal Sembarang (Mode C Terkonfirmasi)"
                    ),
                    affected_component=url,
                    sanitized_evidence=(
                        f"Probe Origin: {probe_origin} -> Access-Control-Allow-Origin: {acao}; "
                        f"Access-Control-Allow-Credentials: {acac or '<absent>'}"
                    ),
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.97,
                    severity=Severity.HIGH if with_creds else Severity.MEDIUM,
                    cwe_id="CWE-942",
                    cvss_score=7.5 if with_creds else 5.3,
                    asvs_ref="OWASP ASVS 5.0 V3.4.2",
                    root_cause="Server menyalin nilai header `Origin` permintaan langsung ke `Access-Control-Allow-Origin` tanpa validasi allowlist ketat.",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    user_impact="Situs berbahaya dapat membaca respons terautentikasi lintas-origin dari sesi browser korban.",
                    business_impact="Risiko eksfiltrasi data akun/API sensitif lintas domain.",
                    remediation="Validasi header `Origin` terhadap allowlist domain resmi secara eksak; jangan pernah merefleksikan Origin arbitrer bersama `Access-Control-Allow-Credentials: true`.",
                    retest_plan="Ulangi Mode C CORS probe dengan Origin tak tepercaya dan pastikan header `Access-Control-Allow-Origin` tidak merefleksikannya.",
                    source_capability=CAPABILITY_ID,
                )
            )

    def _check_http_methods(
        self, client: httpx.Client, url: str, findings: list[AegisFinding]
    ) -> None:
        try:
            resp = client.options(url)
        except httpx.HTTPError:
            return
        allow_hdr = resp.headers.get("allow") or resp.headers.get("public") or ""
        methods = {m.strip().upper() for m in allow_hdr.split(",") if m.strip()}
        risky = sorted(methods & {"TRACE", "TRACK"})
        if risky:
            findings.append(
                AegisFinding(
                    finding_id="ACTIVE-HTTP-TRACE-ENABLED",
                    title=f"Metode HTTP Berisiko Aktif pada Server ({', '.join(risky)})",
                    affected_component=url,
                    sanitized_evidence=f"OPTIONS {url} -> HTTP {resp.status_code}; Allow: {allow_hdr}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.95,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-693",
                    cvss_score=4.3,
                    asvs_ref="OWASP ASVS 5.0 V13.1.1",
                    root_cause="Web server mengizinkan metode diagnostic `TRACE`/`TRACK` di lingkungan aktif.",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    user_impact="Memperluas permukaan serangan Cross-Site Tracing (XST) dan kebocoran header internal.",
                    business_impact="Risiko paparan metadata/header autentikasi pada konfigurasi proxy tertentu.",
                    remediation="Nonaktifkan metode `TRACE`/`TRACK` pada konfigurasi web server/reverse proxy (`TraceEnable Off` di Apache atau batasi `limit_except` di Nginx).",
                    retest_plan="Kirim permintaan `OPTIONS` dan pastikan `TRACE`/`TRACK` tidak tercantum serta mengembalikan HTTP 405.",
                    source_capability=CAPABILITY_ID,
                )
            )

    def _check_sensitive_paths(
        self, client: httpx.Client, base_origin: str, findings: list[AegisFinding]
    ) -> None:
        probes = [
            ("/.env", "ENV_FILE", Severity.HIGH, "CWE-200", 7.5),
            ("/.git/HEAD", "GIT_METADATA", Severity.HIGH, "CWE-538", 7.5),
            ("/actuator/health", "SPRING_ACTUATOR", Severity.MEDIUM, "CWE-200", 5.3),
            ("/openapi.json", "PUBLIC_OPENAPI", Severity.LOW, "CWE-200", 3.1),
        ]
        for path, tag, sev, cwe, cvss in probes:
            probe_url = f"{base_origin}{path}"
            try:
                resp = client.get(probe_url)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            body = resp.text[:4000]
            low = body.lower().strip()
            # Anti-soft-200 HTML catch-all guard (LL-009 discipline)
            if not low or "<!doctype html" in low or "<html" in low:
                continue

            matched = False
            if (tag == "ENV_FILE" and ENV_LINE_RE.search(body)) or (
                tag == "GIT_METADATA" and low.startswith("ref: refs/")
            ):
                matched = True
            elif tag == "SPRING_ACTUATOR":
                try:
                    parsed_json = json.loads(body)
                    matched = isinstance(parsed_json, dict) and "status" in parsed_json
                except ValueError:
                    matched = False
            elif tag == "PUBLIC_OPENAPI":
                try:
                    parsed_json = json.loads(body)
                    matched = isinstance(parsed_json, dict) and ("openapi" in parsed_json or "swagger" in parsed_json)
                except ValueError:
                    matched = False

            if matched:
                # Always redact values before recording evidence!
                redacted = self.sanitizer.sanitize(body[:240]).sanitized_text
                if tag == "ENV_FILE":
                    redacted = re.sub(r"([A-Z][A-Z0-9_]{2,}\s*=\s*)\S+", r"\1[REDACTED:ENV_VALUE]", redacted)
                findings.append(
                    AegisFinding(
                        finding_id=f"ACTIVE-SENSITIVE-EXPOSURE-{tag}",
                        title=f"Eksposur Berkas/Endpoint Sensitif Publik Terverifikasi ({path})",
                        affected_component=probe_url,
                        sanitized_evidence=f"GET {probe_url} -> HTTP 200 (teredaksi): {redacted}",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.96,
                        severity=sev,
                        cwe_id=cwe,
                        cvss_score=cvss,
                        asvs_ref="OWASP ASVS 5.0 V13.1.1",
                        root_cause=f"Endpoint/berkas internal `{path}` dapat diakses publik tanpa pembatasan akses web server.",
                        root_cause_category=RootCauseCategory.DEPLOYMENT,
                        user_impact="Konfigurasi internal, rahasia layanan, atau peta API terekspos langsung ke publik.",
                        business_impact="Risiko kompromi infrastruktur, kebocoran kredensial, atau pemetaan serangan lanjutan.",
                        remediation=f"Blokir akses HTTP ke `{path}` di reverse proxy/hosting (HTTP 403/404), pindahkan berkas rahasia keluar dari web root, dan rotasi kredensial bila `.env` sempat terekspos.",
                        retest_plan=f"Kirim GET ke `{probe_url}` dan pastikan server mengembalikan HTTP 403 atau 404.",
                        source_capability=CAPABILITY_ID,
                    )
                )

    def _check_cache_control(
        self, client: httpx.Client, url: str, findings: list[AegisFinding]
    ) -> None:
        path_low = (urlparse(url).path or "/").lower()
        if not any(tok in path_low for tok in ("login", "account", "profile", "admin", "checkout", "dashboard")):
            return
        try:
            resp = client.get(url)
        except httpx.HTTPError:
            return
        cc = (resp.headers.get("cache-control") or "").lower()
        if resp.status_code == 200 and "no-store" not in cc:
            findings.append(
                AegisFinding(
                    finding_id="ACTIVE-CACHE-SENSITIVE-ROUTE",
                    title="Halaman Sensitif Tidak Menetapkan Cache-Control: no-store",
                    affected_component=url,
                    sanitized_evidence=f"GET {url} -> HTTP 200; Cache-Control: {cc or '<absent>'}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.92,
                    severity=Severity.LOW,
                    cwe_id="CWE-525",
                    cvss_score=3.1,
                    asvs_ref="OWASP ASVS 5.0 V8.2.1",
                    root_cause="Respons pada rute sensitif/akun tidak melarang penyimpanan cache di browser atau proxy perantara.",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    user_impact="Data sesi atau profil berpotensi tertinggal pada perangkat bersama atau cache proxy.",
                    business_impact="Risiko kebocoran informasi pribadi pengguna pada perangkat bersama.",
                    remediation="Tambahkan `Cache-Control: no-store, private` pada seluruh respons autentikasi, profil, dan transaksi.",
                    retest_plan="Verifikasi respons rute sensitif memuat header `Cache-Control: no-store`.",
                    source_capability=CAPABILITY_ID,
                )
            )

    def _check_restricted_paths(
        self,
        client: httpx.Client,
        base_origin: str,
        restricted_paths: list[str],
        findings: list[AegisFinding],
    ) -> None:
        for rpath in restricted_paths[:10]:
            norm_path = rpath if rpath.startswith("/") else f"/{rpath}"
            probe_url = f"{base_origin}{norm_path}"
            try:
                resp = client.get(probe_url)
            except httpx.HTTPError:
                continue
            if resp.status_code == 200:
                ctype = (resp.headers.get("content-type") or "").lower()
                body = resp.text[:400]
                is_login_page = "password" in body.lower() and "<form" in body.lower()
                if not is_login_page and ("json" in ctype or len(body.strip()) > 20):
                    slug = re.sub(r"[^a-zA-Z0-9]+", "-", norm_path).strip("-").upper() or "ROOT"
                    findings.append(
                        AegisFinding(
                            finding_id=f"ACTIVE-UNAUTH-RESTRICTED-{slug}",
                            title=f"Endpoint Terbatas Dapat Diakses Tanpa Autentikasi ({norm_path})",
                            affected_component=probe_url,
                            sanitized_evidence=(
                                f"GET tanpa kredensial ke {probe_url} mengembalikan HTTP 200 "
                                f"(Content-Type: {ctype or 'unknown'}) alih-alih 401/403."
                            ),
                            validation_status=FindingStatus.CONFIRMED,
                            confidence=0.95,
                            severity=Severity.HIGH,
                            cwe_id="CWE-306",
                            cvss_score=7.5,
                            asvs_ref="OWASP ASVS 5.0 V4.1.1",
                            root_cause="Middleware autentikasi/otorisasi tidak diterapkan pada endpoint terbatas yang dideklarasikan.",
                            root_cause_category=RootCauseCategory.AUTHENTICATION_DESIGN,
                            user_impact="Pihak tidak terautentikasi dapat membaca atau memicu fungsi administratif/terbatas.",
                            business_impact="Risiko kebocoran data internal atau akses administratif tanpa izin.",
                            remediation="Terapkan middleware autentikasi & otorisasi berbasis peran (RBAC) dengan default-deny (HTTP 401/403) pada seluruh rute terbatas.",
                            retest_plan=f"Ulangi permintaan tanpa token ke `{probe_url}` dan pastikan respons mengembalikan HTTP 401 atau 403.",
                            source_capability=CAPABILITY_ID,
                        )
                    )
