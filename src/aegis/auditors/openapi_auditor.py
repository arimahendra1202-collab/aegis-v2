"""Passive OpenAPI 3.x / Swagger 2.0 Security Linter (OWASP API Security Top 10 & ASVS 5.0)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import AegisFinding, AuthorizationContract, FindingStatus, Severity

CAPABILITY_ID = "cap.audit.openapi_spec_lint"
HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "options", "head"})
MUTATING_METHODS = frozenset({"post", "put", "patch", "delete"})


class OpenApiSecurityAuditor:
    """Statically analyzes OpenAPI/Swagger specifications for OWASP API security weaknesses."""

    def __init__(self, guardian: AuthorizationScopeGuardian) -> None:
        self.guardian = guardian

    def audit_spec_file(
        self, spec_path: Path, contract: AuthorizationContract
    ) -> dict[str, Any]:
        resolved = spec_path.resolve()
        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved),
            method="api_spec_lint",
            capability_id=CAPABILITY_ID,
            is_local_path=True,
        )
        raw = resolved.read_text(encoding="utf-8")
        spec = (
            yaml.safe_load(raw)
            if resolved.suffix.lower() in {".yaml", ".yml"}
            else json.loads(raw)
        )
        if not isinstance(spec, dict):
            raise ValueError(f"Dokumen OpenAPI/Swagger tidak valid: {resolved}")

        findings = self._evaluate_spec(spec, str(resolved.name))
        return {
            "spec_path": str(resolved),
            "audit_entry_hash": decision.audit_entry_hash,
            "openapi_version": str(spec.get("openapi") or spec.get("swagger") or "unknown"),
            "paths_checked": len(spec.get("paths") or {}),
            "findings": findings,
        }

    def _evaluate_spec(self, spec: dict[str, Any], label: str) -> list[AegisFinding]:
        findings: list[AegisFinding] = []

        # 1. Unencrypted HTTP servers (OpenAPI 3.x & Swagger 2.0)
        servers = spec.get("servers") or []
        for idx, srv in enumerate(servers, start=1):
            url = str((srv or {}).get("url") or "")
            if url.lower().startswith("http://") and "localhost" not in url.lower() and "127.0.0.1" not in url:
                findings.append(
                    AegisFinding(
                        finding_id=f"API-SPEC-HTTP-PLAINTEXT-{idx}",
                        title="Server API Dideklarasikan Menggunakan HTTP Tanpa Enkripsi (TLS)",
                        affected_component=f"{label} [servers[{idx - 1}]: {url}]",
                        sanitized_evidence=f"Server URL non-TLS: {url}",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.96,
                        severity=Severity.HIGH,
                        cwe_id="CWE-319",
                        cvss_score=7.4,
                        asvs_ref="OWASP ASVS 5.0 V12.1.1",
                        root_cause="Spesifikasi API mengizinkan endpoint produksi diakses melalui protokol HTTP polos.",
                        business_impact="Token autentikasi dan data API sensitif rentan disadap atau dimodifikasi saat transit.",
                        remediation="Ubah seluruh URL server non-lokal menjadi `https://` dan paksakan HSTS.",
                        retest_plan="Validasi ulang spesifikasi OpenAPI dan pastikan 0 URL `http://` non-lokal.",
                        source_capability=CAPABILITY_ID,
                    )
                )
        if "http" in [str(s).lower() for s in (spec.get("schemes") or [])]:
            findings.append(
                AegisFinding(
                    finding_id="API-SPEC-SWAGGER-HTTP",
                    title="Swagger 2.0 Mengizinkan Skema Transport 'http'",
                    affected_component=f"{label} [schemes]",
                    sanitized_evidence=f"schemes={spec.get('schemes')}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.95,
                    severity=Severity.HIGH,
                    cwe_id="CWE-319",
                    cvss_score=7.4,
                    asvs_ref="OWASP ASVS 5.0 V12.1.1",
                    root_cause="Daftar `schemes` masih mencakup `http`.",
                    business_impact="Klien API dapat mengirim kredensial melalui jaringan tidak terenkripsi.",
                    remediation="Tetapkan `schemes: ['https']` saja.",
                    retest_plan="Periksa kembali field `schemes` pada spesifikasi Swagger.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # 2. Security Schemes Inspection (API Key in query string, Basic Auth)
        components = spec.get("components") or {}
        sec_schemes: dict[str, Any] = (
            components.get("securitySchemes") or spec.get("securityDefinitions") or {}
        )
        for scheme_name, scheme in sec_schemes.items():
            if not isinstance(scheme, dict):
                continue
            stype = str(scheme.get("type") or "").lower()
            loc = str(scheme.get("in") or "").lower()
            if stype == "apikey" and loc == "query":
                findings.append(
                    AegisFinding(
                        finding_id=f"API-SPEC-APIKEY-QUERY-{scheme_name}",
                        title=f"API Key Dikirim Melalui Query Parameter ('{scheme_name}')",
                        affected_component=f"{label} [securitySchemes.{scheme_name}]",
                        sanitized_evidence=f"securityScheme '{scheme_name}': type=apiKey, in=query",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.97,
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-598",
                        cvss_score=5.9,
                        asvs_ref="OWASP ASVS 5.0 V13.2.1",
                        root_cause="Kredensial API ditempatkan di URL query string alih-alih header HTTP.",
                        business_impact="API key tercatat di access log server, proxy, CDN, riwayat browser, dan Referer header.",
                        remediation="Pindahkan pengiriman API key ke header (`in: header`, mis. `Authorization: Bearer` atau `X-API-Key`).",
                        retest_plan="Verifikasi spesifikasi memakai `in: header` dan tidak ada `in: query` untuk kredensial.",
                        source_capability=CAPABILITY_ID,
                    )
                )

        # 3. Missing Authentication on Operations (OWASP API2:2023)
        global_sec = spec.get("security")
        has_global_sec = isinstance(global_sec, list) and len(global_sec) > 0
        paths = spec.get("paths") or {}
        for path_key, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            for method, op in path_item.items():
                m_low = str(method).lower()
                if m_low not in HTTP_METHODS or not isinstance(op, dict):
                    continue

                op_sec = op.get("security")
                explicitly_public = isinstance(op_sec, list) and len(op_sec) == 0

                if (explicitly_public or (op_sec is None and not has_global_sec)) and (
                    m_low in MUTATING_METHODS or any(k in str(path_key).lower() for k in ("admin", "internal", "debug", "user", "account"))
                ):
                    findings.append(
                        AegisFinding(
                            finding_id=f"API-SPEC-NO-AUTH-{m_low.upper()}-{path_key}",
                            title=f"Endpoint Sensitif/Mutasi Tanpa Deklarasi Autentikasi ({m_low.upper()} {path_key})",
                            affected_component=f"{label} [{m_low.upper()} {path_key}]",
                            sanitized_evidence=f"Operasi {m_low.upper()} {path_key} tidak memiliki `security` global maupun lokal.",
                            validation_status=FindingStatus.INDICATION,
                            confidence=0.84,
                            severity=Severity.HIGH if m_low in MUTATING_METHODS else Severity.MEDIUM,
                            cwe_id="CWE-306",
                            cvss_score=7.5 if m_low in MUTATING_METHODS else 5.3,
                            asvs_ref="OWASP ASVS 5.0 V4.1.1",
                            root_cause="Kontrak OpenAPI tidak mendefinisikan skema `security` pada endpoint sensitif/mutasi.",
                            business_impact="Jika implementasi backend mengikuti spesifikasi, pihak tanpa autentikasi dapat memodifikasi atau mengakses data sensitif.",
                            remediation="Tetapkan skema `security` global (OAuth2/Bearer/JWT) dan terapkan otorisasi sisi server di setiap handler.",
                            retest_plan="Verifikasi spesifikasi memiliki deklarasi `security` dan uji penolakan HTTP 401/403 pada staging terotorisasi.",
                            additional_info_needed="Perlu verifikasi implementasi middleware autentikasi di backend untuk mengonfirmasi apakah proteksi diterapkan di luar spec.",
                            source_capability=CAPABILITY_ID,
                        )
                    )

                # 4. Detect unbounded string/array body parameters (OWASP API4:2023 Resource Consumption)
                req_body = op.get("requestBody") or {}
                json_schema = (
                    ((req_body.get("content") or {}).get("application/json") or {}).get("schema")
                    or {}
                )
                if isinstance(json_schema, dict) and json_schema.get("additionalProperties") is True:
                    findings.append(
                        AegisFinding(
                            finding_id=f"API-SPEC-MASS-ASSIGN-{m_low.upper()}-{path_key}",
                            title=f"Schema Request Mengizinkan additionalProperties: true ({m_low.upper()} {path_key})",
                            affected_component=f"{label} [{m_low.upper()} {path_key}]",
                            sanitized_evidence="requestBody schema menetapkan `additionalProperties: true`.",
                            validation_status=FindingStatus.INDICATION,
                            confidence=0.80,
                            severity=Severity.LOW,
                            cwe_id="CWE-915",
                            cvss_score=4.3,
                            asvs_ref="OWASP ASVS 5.0 V4.1.3",
                            root_cause="Validasi input schema tidak menolak properti tak terduga pada payload JSON.",
                            business_impact="Meningkatkan risiko Mass Assignment (OWASP API3:2023) jika DTO backend langsung melakukan binding ke model database.",
                            remediation="Tetapkan `additionalProperties: false` dan gunakan DTO/allowlist field eksplisit di backend.",
                            retest_plan="Periksa kembali OpenAPI schema serta unit test validasi input menolak field tak dikenal.",
                            source_capability=CAPABILITY_ID,
                        )
                    )

        return findings
