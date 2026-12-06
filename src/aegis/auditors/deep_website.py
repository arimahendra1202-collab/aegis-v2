"""Mode B — Deep Website Analysis Engine (Normal Public Access, Zero Auth Bypass, Zero Payloads).

Reuses PassiveWebAuditor + PassiveTlsInspector and adds:
- Redirect chain & HTTP -> HTTPS enforcement check
- Transparent HTML/Header/JS technology fingerprinting (BeautifulSoup4, MIT)
- Deep Content-Security-Policy (CSP) weakness analysis ('unsafe-inline', 'unsafe-eval', wildcard)
- Subresource Integrity (SRI) & third-party client-side supply chain review
- Mixed content detection on HTTPS pages
- Observable authentication/account form posture (without submitting or bypassing auth!)
- Privacy & public hygiene checks (robots.txt, /.well-known/security.txt, public API docs links)
- Outdated client-side library version hints (explicitly labeled POTENTIAL, never assumed exploitable!)
"""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from aegis.auditors.js_surface import PublicJsSurfaceAnalyzer
from aegis.auditors.passive_tls import PassiveTlsInspector
from aegis.auditors.passive_web import PassiveWebAuditor
from aegis.auditors.url_crawler import PassiveUrlCrawler
from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian, ScopeViolationError
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    CompletenessAssessment,
    ComponentRelation,
    FindingStatus,
    OperationMode,
    RootCauseCategory,
    RootCauseCertainty,
    Severity,
    TechnologySignal,
    ToolExecutionStatus,
    UrlCoverageEntry,
    UrlCoverageStatus,
    WebsiteProfile,
)

CAPABILITY_ID = "cap.audit.deep_website_analysis"
JQUERY_VER_RE = re.compile(r"jquery[-.](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
BOOTSTRAP_VER_RE = re.compile(r"bootstrap[@/\-.](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)


class DeepWebsiteAnalyzer:
    """Performs comprehensive Mode B passive website posture & architecture analysis."""

    def __init__(self, guardian: AuthorizationScopeGuardian, timeout: float = 10.0) -> None:
        self.guardian = guardian
        self.timeout = timeout
        self.sanitizer = UntrustedDataSanitizer()
        self.web_auditor = PassiveWebAuditor(guardian, timeout=timeout)
        self.tls_inspector = PassiveTlsInspector(guardian, timeout=timeout)
        self.url_crawler = PassiveUrlCrawler(guardian, timeout=min(timeout, 6.0))
        self.js_analyzer = PublicJsSurfaceAnalyzer(guardian, timeout=min(timeout, 6.0))

    def analyze_url(
        self,
        target_url: str,
        contract: AuthorizationContract | None = None,
        *,
        sandbox_localhost_only: bool = False,
        check_aux_files: bool = True,
        deep_url_crawl: bool = True,
        max_pages: int = 30,
        max_depth: int = 3,
        max_scripts: int = 15,
    ) -> tuple[WebsiteProfile, list[AegisFinding]]:
        normalized_url = target_url if "://" in target_url else f"https://{target_url}"
        parsed = urlparse(normalized_url)
        domain = (parsed.hostname or "").strip().lower()
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

        # Execution-layer Mode B check (auto-allowed on public targets; SSRF & kill switch enforced!)
        self.guardian.authorize(
            contract=contract,
            target=normalized_url,
            method="deep_website_observe",
            capability_id=CAPABILITY_ID,
            mode=OperationMode.MODE_B_DEEP_WEBSITE,
            sandbox_localhost_only=sandbox_localhost_only,
        )

        findings: list[AegisFinding] = []
        redirect_chain: list[str] = []
        headers_lower: dict[str, str] = {}
        set_cookies: list[str] = []
        html_body = ""
        final_url = normalized_url
        status_code: int | None = None
        sources = ["Normal Public HTTP GET"]
        limitations: list[str] = []
        tool_statuses: list[ToolExecutionStatus] = []

        # 1. Single normal public page fetch (follow redirects cleanly up to 5 hops)
        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=True,
            max_redirects=5,
            headers={"User-Agent": "AEGIS-V3-DeepWebsiteAnalyzer/0.4 (Passive Security Review)"},
        ) as client:
            t_http = time.perf_counter()
            resp = client.get(normalized_url)
            http_ms = round((time.perf_counter() - t_http) * 1000, 1)
            status_code = resp.status_code
            final_url = str(resp.url)
            tool_statuses.append(
                ToolExecutionStatus(
                    tool_name="passive_http_get",
                    status="OK",
                    detail=f"HTTP {status_code} ({len(resp.content)} bytes)",
                    duration_ms=http_ms,
                )
            )
            redirect_chain = [str(r.url) for r in resp.history] + [final_url]
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = resp.headers.get_list("set-cookie")
            ctype = headers_lower.get("content-type", "").lower()
            if "html" in ctype or "text" in ctype or not ctype:
                html_body = resp.text[:200_000]

            # Guard: Never evaluate WAF/CAPTCHA anti-bot interstitial headers as origin application findings,
            # and NEVER attempt to solve or bypass anti-bot challenges.
            is_antibot_challenge = (
                headers_lower.get("cf-mitigated", "").lower() == "challenge"
                or (
                    status_code in {403, 429, 503}
                    and (
                        "challenges.cloudflare.com" in headers_lower.get("content-security-policy", "").lower()
                        or "just a moment..." in html_body[:2048].lower()
                    )
                )
            )
            if is_antibot_challenge:
                tool_statuses[-1] = ToolExecutionStatus(
                    tool_name="passive_http_get",
                    status="BLOCKED_CHALLENGE",
                    detail=f"HTTP {status_code} anti-bot/WAF challenge terdeteksi (tidak dilewati sesuai kebijakan).",
                    duration_ms=http_ms,
                )
                limitations.append(
                    f"Respons HTTP {status_code} merupakan halaman anti-bot/WAF challenge (mis. Cloudflare `cf-mitigated: challenge`). "
                    "AEGIS tidak melewati CAPTCHA/anti-bot challenge; header dan HTML halaman challenge TIDAK dinilai sebagai konfigurasi aplikasi origin."
                )
                html_body = ""
            else:
                # 2. Reuse PassiveWebAuditor header/cookie rules directly on observed response
                findings.extend(
                    self.web_auditor._evaluate_headers(final_url, status_code, headers_lower, set_cookies)
                )

                # 3. Deep CSP Quality Analysis (when CSP exists, evaluate unsafe directives)
                findings.extend(
                    self._evaluate_csp_quality(final_url, headers_lower.get("content-security-policy", ""))
                )

            # 4. Check HTTP -> HTTPS redirect enforcement (if HTTPS target & non-loopback or explicit)
            http_enforced: bool | None = None
            if parsed.scheme.lower() == "https" and domain not in {"127.0.0.1", "localhost"}:
                http_enforced = self._check_http_to_https_redirect(client, domain, findings)

            # 5. Passive public hygiene files (robots.txt, /.well-known/security.txt)
            robots_present: bool | None = None
            security_txt_present: bool | None = None
            if check_aux_files and not is_antibot_challenge:
                base_origin = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"
                robots_present = self._check_public_file(client, f"{base_origin}/robots.txt")
                security_txt_present = self._check_public_file(
                    client, f"{base_origin}/.well-known/security.txt"
                )
                if security_txt_present is False:
                    findings.append(
                        AegisFinding(
                            finding_id="WEB-HYGIENE-SECURITY-TXT-MISSING",
                            title="File /.well-known/security.txt (RFC 9116) Tidak Ditemukan",
                            affected_component=f"{base_origin}/.well-known/security.txt",
                            sanitized_evidence="Permintaan pasif ke /.well-known/security.txt tidak mengembalikan HTTP 200.",
                            validation_status=FindingStatus.INFORMATIONAL,
                            confidence=0.95,
                            severity=Severity.INFO,
                            cwe_id="CWE-1059",
                            asvs_ref="RFC 9116 / OWASP Best Practice",
                            root_cause="Organisasi belum mempublikasikan saluran pelaporan kerentanan (VDP) standar RFC 9116.",
                            root_cause_category=RootCauseCategory.CONFIGURATION,
                            user_impact="Peneliti keamanan kesulitan melaporkan celah secara bertanggung jawab.",
                            business_impact="Memperlambat waktu respons apabila pihak luar menemukan masalah keamanan.",
                            remediation="Publikasikan `/.well-known/security.txt` berisi Contact, Expires, dan kebijakan pelaporan keamanan.",
                            retest_plan="Pastikan `GET /.well-known/security.txt` mengembalikan HTTP 200 valid.",
                            source_capability=CAPABILITY_ID,
                        )
                    )

        # 6. Reuse PassiveTlsInspector automatically whenever final URL is HTTPS
        tls_summary: dict[str, Any] = {}
        final_parsed = urlparse(final_url)
        if final_parsed.scheme.lower() == "https":
            t_tls = time.perf_counter()
            try:
                tls_res = self.tls_inspector.inspect_host(
                    final_parsed.hostname or domain,
                    final_parsed.port or port,
                    contract=contract,
                    sandbox_localhost_only=sandbox_localhost_only,
                )
                tls_ms = round((time.perf_counter() - t_tls) * 1000, 1)
                tls_summary = {
                    "protocol_version": tls_res.get("protocol_version"),
                    "cipher": tls_res.get("cipher"),
                    "certificate_not_after": tls_res.get("certificate_not_after"),
                }
                findings.extend(tls_res.get("findings") or [])  # type: ignore[arg-type]
                sources.append("Passive TLS Handshake (stdlib ssl)")
                tool_statuses.append(
                    ToolExecutionStatus(
                        tool_name="passive_tls",
                        status="OK",
                        detail=f"Protocol={tls_summary.get('protocol_version')}, Expiry={tls_summary.get('certificate_not_after')}",
                        duration_ms=tls_ms,
                    )
                )
            except Exception as exc:
                tls_ms = round((time.perf_counter() - t_tls) * 1000, 1)
                limitations.append(f"Inspeksi TLS gagal diselesaikan: {type(exc).__name__}")
                tool_statuses.append(
                    ToolExecutionStatus(
                        tool_name="passive_tls",
                        status="FAILED",
                        detail=type(exc).__name__,
                        duration_ms=tls_ms,
                    )
                )
        else:
            limitations.append("Endpoint diakses melalui HTTP polos (tanpa TLS); inspeksi sertifikat TLS dilewati.")
            tool_statuses.append(
                ToolExecutionStatus(tool_name="passive_tls", status="SKIPPED", detail="Endpoint HTTP non-TLS.")
            )

        # 7. Parse public HTML with BeautifulSoup4 for tech stack, SRI, mixed content, auth & privacy
        (
            tech_stack,
            auth_mechanisms,
            privacy_signals,
            public_api_docs,
            html_findings,
        ) = self._analyze_html_and_stack(final_url, headers_lower, html_body)
        findings.extend(html_findings)

        # 8. V10 URL-First Multi-Depth BFS Crawl, Complete URL Coverage Ledger, Header Drift & JS Surface
        website_context = "Website Profil / Informasi Publik"
        crawled_urls: list[str] = [final_url]
        url_coverage_ledger: list[UrlCoverageEntry] = []
        completeness_assessment: CompletenessAssessment | None = None
        component_relations: list[ComponentRelation] = []
        route_header_drift: list[str] = []
        robots_disallowed_paths: list[str] = []
        js_bundles_inspected: list[str] = []
        exposed_sourcemaps: list[str] = []

        if deep_url_crawl and not is_antibot_challenge and html_body:
            t_crawl = time.perf_counter()
            existing_ids = {f.finding_id for f in findings}
            if any(fid.startswith("WEB-COOKIE-FLAGS-") for fid in existing_ids):
                existing_ids.add("WEB-COOKIE-FLAGS")
            crawler = PassiveUrlCrawler(
                self.guardian,
                timeout=min(self.timeout, 6.0),
                max_pages=max_pages,
                max_depth=max_depth,
            )
            crawl_res = crawler.crawl_and_inspect(
                final_url,
                html_body,
                root_headers=headers_lower,
                root_cookies_count=len(set_cookies),
                existing_findings=findings,
                existing_finding_ids=existing_ids,
                contract=contract,
                sandbox_localhost_only=sandbox_localhost_only,
                waf_or_challenge_detected=is_antibot_challenge,
            )
            website_context = str(crawl_res.get("website_context") or website_context)
            crawled_urls = list(crawl_res.get("crawled_urls") or [final_url])
            url_coverage_ledger = list(crawl_res.get("url_coverage_ledger") or [])
            completeness_assessment = crawl_res.get("completeness_assessment")
            component_relations.extend(crawl_res.get("component_relations") or [])
            route_header_drift = list(crawl_res.get("route_header_drift") or [])
            robots_disallowed_paths = list(crawl_res.get("robots_disallowed_paths") or [])

            # Propagate multi-page affected_urls back to root-level findings
            affected_by_class: dict[str, list[str]] = dict(crawl_res.get("affected_urls_by_class") or {})
            updated_root_findings: list[AegisFinding] = []
            for f in findings:
                cls_key = "WEB-COOKIE-FLAGS" if f.finding_id.startswith("WEB-COOKIE-FLAGS-") else f.finding_id
                urls_hit = affected_by_class.get(cls_key) or f.affected_urls or [final_url]
                updated_root_findings.append(f.model_copy(update={"affected_urls": urls_hit[:20]}))
            findings = updated_root_findings
            findings.extend(crawl_res.get("findings") or [])

            crawl_ms = round((time.perf_counter() - t_crawl) * 1000, 1)
            comp_lvl = completeness_assessment.completeness_level if completeness_assessment else "UNKNOWN"
            tool_statuses.append(
                ToolExecutionStatus(
                    tool_name="url_first_passive_crawler",
                    status="OK",
                    detail=(
                        f"{len(crawled_urls)} halaman same-origin dipindai (depth<={max_depth}, max={max_pages}); "
                        f"kelengkapan={comp_lvl}; konteks={website_context}"
                    ),
                    duration_ms=crawl_ms,
                )
            )
            sources.append(f"URL-First Multi-Depth BFS Crawler ({len(crawled_urls)} halaman, depth<={max_depth})")

            script_urls = list(crawl_res.get("script_urls") or [])
            if script_urls:
                t_js = time.perf_counter()
                js_analyzer = PublicJsSurfaceAnalyzer(
                    self.guardian,
                    timeout=min(self.timeout, 6.0),
                    max_scripts=max_scripts,
                )
                js_res = js_analyzer.analyze_scripts(
                    final_url,
                    script_urls,
                    contract=contract,
                    sandbox_localhost_only=sandbox_localhost_only,
                )
                js_bundles_inspected = list(js_res.get("inspected") or [])
                exposed_sourcemaps = list(js_res.get("exposed_sourcemaps") or [])
                component_relations.extend(js_res.get("component_relations") or [])
                findings.extend(js_res.get("findings") or [])
                seen_tech_names = {t.name.lower() for t in tech_stack}
                for ts in js_res.get("tech_signals") or []:
                    if ts.name.lower() not in seen_tech_names:
                        tech_stack.append(ts)
                        seen_tech_names.add(ts.name.lower())
                for route in js_res.get("api_routes") or []:
                    if route not in public_api_docs:
                        public_api_docs.append(route)
                js_ms = round((time.perf_counter() - t_js) * 1000, 1)
                tool_statuses.append(
                    ToolExecutionStatus(
                        tool_name="public_js_surface_analyzer",
                        status="OK",
                        detail=f"{len(js_bundles_inspected)} bundle JS publik diperiksa, {len(exposed_sourcemaps)} source map terbuka",
                        duration_ms=js_ms,
                    )
                )
                if js_bundles_inspected:
                    sources.append(f"Public JS & SourceMap Surface Analyzer ({len(js_bundles_inspected)} bundle)")
        elif is_antibot_challenge:
            url_coverage_ledger = [
                UrlCoverageEntry(
                    url=final_url,
                    status=UrlCoverageStatus.INACCESSIBLE_ERROR,
                    http_status=status_code,
                    depth=0,
                    discovered_from="seed_url",
                    reason=f"Tertahan anti-bot/WAF challenge (HTTP {status_code}).",
                )
            ]
            completeness_assessment = CompletenessAssessment(
                completeness_level="LIMITED_BY_BARRIER",
                coverage_ratio=0.0,
                discovered_total=1,
                inspected_count=0,
                inaccessible_count=1,
                waf_or_challenge_detected=True,
                reasons=[
                    f"Halaman utama tertahan WAF/anti-bot challenge (HTTP {status_code}); konten aplikasi origin belum dapat diamati."
                ],
                next_actions_to_increase_coverage=[
                    "Minta IP allowlist sementara dari pemilik sistem atau jalankan audit pada lingkungan staging."
                ],
            )
        else:
            url_coverage_ledger = [
                UrlCoverageEntry(
                    url=final_url,
                    status=UrlCoverageStatus.INSPECTED,
                    http_status=status_code,
                    depth=0,
                    discovered_from="seed_url",
                    reason="Hanya 1 halaman utama yang diinspeksi (multi-page crawl nonaktif atau body non-HTML).",
                )
            ]
            completeness_assessment = CompletenessAssessment(
                completeness_level="PARTIAL_PUBLIC_SURFACE",
                coverage_ratio=1.0,
                discovered_total=1,
                inspected_count=1,
                reasons=["Hanya halaman awal yang diperiksa tanpa penelusuran sub-halaman."],
                next_actions_to_increase_coverage=["Aktifkan `deep_url_crawl=True` untuk memetakan sub-halaman publik."],
            )

        limitations.append(
            "Mode B hanya mengamati halaman publik dan aset JS yang disajikan ke browser tanpa melewati autentikasi; "
            "kontrol otorisasi backend, isi basis data, dan area pasca-login berstatus NOT ASSESSED sampai akses/otorisasi Mode C/D diberikan."
        )

        safe_headers: dict[str, str] = {}
        for k, v in headers_lower.items():
            if k == "set-cookie":
                masked_cookies: list[str] = []
                for raw_ck in set_cookies:
                    parts = [p.strip() for p in raw_ck.split(";") if p.strip()]
                    if parts and "=" in parts[0]:
                        ck_name = parts[0].split("=", 1)[0].strip()
                        attrs = "; ".join(parts[1:])
                        masked_cookies.append(
                            f"{ck_name}=[REDACTED:COOKIE_VALUE]{('; ' + attrs) if attrs else ''}"
                        )
                safe_headers[k] = " | ".join(masked_cookies) or "[REDACTED:COOKIE_VALUE]"
            else:
                safe_headers[k] = self.sanitizer.sanitize(v).sanitized_text
        profile = WebsiteProfile(
            target_url=normalized_url,
            domain=domain,
            final_url=final_url,
            http_status=status_code,
            redirect_chain=redirect_chain,
            http_to_https_enforced=http_enforced,
            tech_stack=tech_stack,
            tls_summary=tls_summary,
            headers_observed=safe_headers,
            robots_txt_present=robots_present,
            security_txt_present=security_txt_present,
            observable_auth_mechanisms=auth_mechanisms,
            privacy_signals=privacy_signals,
            public_api_docs=public_api_docs,
            website_context=website_context,
            crawled_urls=crawled_urls,
            url_coverage_ledger=url_coverage_ledger,
            completeness_assessment=completeness_assessment,
            component_relations=component_relations[:120],
            route_header_drift=route_header_drift,
            robots_disallowed_paths=robots_disallowed_paths,
            js_bundles_inspected=js_bundles_inspected,
            exposed_sourcemaps=exposed_sourcemaps,
            sources_consulted=sources,
            tool_statuses=tool_statuses,
            limitations=limitations,
        )
        return profile, findings

    def probe_adaptive_followups(
        self,
        profile: WebsiteProfile,
        candidate_urls: list[str],
        *,
        contract: AuthorizationContract | None = None,
        sandbox_localhost_only: bool = False,
    ) -> tuple[WebsiteProfile, list[AegisFinding], list[str]]:
        """Round-2 Adaptive Passive Verification triggered by MasterOrchestrator based on Round-1 hypotheses."""
        import json as _json

        new_findings: list[AegisFinding] = []
        verified_urls: list[str] = []
        crawled = list(profile.crawled_urls)
        ledger = list(profile.url_coverage_ledger)
        relations = list(profile.component_relations)
        api_docs = list(profile.public_api_docs)
        tool_statuses = list(profile.tool_statuses)
        seen_fids: set[str] = set()
        t0 = time.perf_counter()

        with httpx.Client(
            timeout=min(self.timeout, 5.0),
            follow_redirects=True,
            headers={"User-Agent": "AEGIS-V11-AdaptiveRound2/0.11"},
        ) as client:
            for url in candidate_urls[:8]:
                try:
                    self.guardian.authorize(
                        contract=contract,
                        target=url,
                        method="deep_website_observe",
                        capability_id=CAPABILITY_ID,
                        mode=OperationMode.MODE_B_DEEP_WEBSITE,
                        sandbox_localhost_only=sandbox_localhost_only,
                    )
                except ScopeViolationError as exc:
                    if "rate limit" in str(exc).lower():
                        break
                    raise
                try:
                    resp = client.get(url)
                except httpx.HTTPError as exc:
                    ledger.append(
                        UrlCoverageEntry(
                            url=url,
                            status=UrlCoverageStatus.INACCESSIBLE_ERROR,
                            depth=2,
                            discovered_from="orchestrator_round2_hypothesis",
                            reason=f"Probe adaptif Round 2 gagal ({type(exc).__name__}).",
                        )
                    )
                    continue

                if resp.status_code != 200:
                    ledger.append(
                        UrlCoverageEntry(
                            url=url,
                            status=(
                                UrlCoverageStatus.INACCESSIBLE_AUTH_REQUIRED
                                if resp.status_code in {401, 403}
                                else UrlCoverageStatus.INACCESSIBLE_ERROR
                            ),
                            http_status=resp.status_code,
                            depth=2,
                            discovered_from="orchestrator_round2_hypothesis",
                            reason=f"Probe adaptif Round 2 mengembalikan HTTP {resp.status_code}.",
                        )
                    )
                    continue

                body = resp.text[:150_000].strip()
                low_head = body[:300].lower()
                if not body or low_head.startswith(("<!doctype html", "<html")):
                    continue

                try:
                    parsed_json = _json.loads(body)
                except ValueError:
                    continue
                if not isinstance(parsed_json, dict):
                    continue

                verified_urls.append(url)
                if url not in crawled:
                    crawled.append(url)
                ledger.append(
                    UrlCoverageEntry(
                        url=url,
                        status=UrlCoverageStatus.INSPECTED,
                        http_status=200,
                        depth=2,
                        discovered_from="orchestrator_round2_hypothesis",
                        reason="Diverifikasi adaptif oleh Round 2 MasterOrchestrator.",
                    )
                )

                # Inspect discovered OpenAPI/Swagger specification
                if ("openapi" in parsed_json or "swagger" in parsed_json) and "paths" in parsed_json:
                    if url not in api_docs:
                        api_docs.append(url)
                    paths_dict = parsed_json.get("paths") or {}
                    path_keys = list(paths_dict.keys())[:10] if isinstance(paths_dict, dict) else []
                    has_global_sec = bool(parsed_json.get("security"))
                    unauth_sensitive = [
                        p
                        for p in path_keys
                        if any(k in str(p).lower() for k in ("admin", "user", "order", "payment", "internal", "export"))
                        and not has_global_sec
                    ]
                    relations.append(
                        ComponentRelation(
                            source_component=profile.final_url or profile.target_url,
                            relation_type="ADAPTIVE_PROBE_DISCOVERED",
                            target_component=url,
                            security_note=f"OpenAPI spec terbuka ({len(paths_dict)} paths); unauth_sensitive={unauth_sensitive[:3]}",
                        )
                    )
                    fid = "WEB-API-PUBLIC-SPEC-EXPOSED"
                    if fid not in seen_fids:
                        seen_fids.add(fid)
                        sev = Severity.MEDIUM if unauth_sensitive else Severity.LOW
                        new_findings.append(
                            AegisFinding(
                                finding_id=fid,
                                title=f"Dokumentasi Spesifikasi OpenAPI/Swagger Dapat Diunduh Publik ({len(paths_dict)} Endpoint)",
                                affected_component=url,
                                sanitized_evidence=(
                                    f"Probe adaptif Round 2 menemukan `{url}` (HTTP 200 JSON OpenAPI/Swagger valid) "
                                    f"memuat {len(paths_dict)} rute: {', '.join(path_keys[:5])}."
                                ),
                                validation_status=FindingStatus.CONFIRMED,
                                confidence=0.95,
                                severity=sev,
                                cwe_id="CWE-200",
                                cvss_score=5.3 if sev == Severity.MEDIUM else 3.7,
                                asvs_ref="OWASP API9:2023 / ASVS 5.0 V13.1",
                                root_cause="Spesifikasi OpenAPI/Swagger aktif di lingkungan produksi tanpa pembatasan akses internal atau autentikasi dokumentasi.",
                                root_cause_category=RootCauseCategory.DEPLOYMENT,
                                root_cause_certainty=RootCauseCertainty.PROVEN_OBSERVABLE,
                                user_impact="Pihak eksternal memperoleh peta lengkap struktur endpoint API, parameter, dan skema permintaan aplikasi.",
                                business_impact="Mempercepat pemetaan endpoint sensitif/admin oleh pihak luar apabila ada kontrol otorisasi yang longgar.",
                                remediation="Nonaktifkan atau batasi akses `/openapi.json`/`/swagger-ui` hanya pada jaringan internal/staging dengan autentikasi.",
                                retest_plan=f"Kirim GET ke `{url}` di produksi dan pastikan mengembalikan HTTP 404/401/403.",
                                external_verification_boundary=(
                                    "Pemeriksaan pasif Round 2 memverifikasi spesifikasi OpenAPI terbuka secara publik; "
                                    "apakah endpoint backend di dalamnya benar-benar menegakkan auth di middleware tetap perlu uji Mode C/D."
                                ),
                                affected_urls=[url],
                                source_capability=CAPABILITY_ID,
                            )
                        )
                elif "files" in parsed_json and ("manifest" in url.lower()):
                    relations.append(
                        ComponentRelation(
                            source_component=profile.final_url or profile.target_url,
                            relation_type="ADAPTIVE_PROBE_DISCOVERED",
                            target_component=url,
                            security_note="Frontend build asset-manifest.json discovered adaptively",
                        )
                    )

        ms = round((time.perf_counter() - t0) * 1000, 1)
        tool_statuses.append(
            ToolExecutionStatus(
                tool_name="orchestrator_adaptive_round2_probe",
                status="OK",
                detail=f"Menguji {len(candidate_urls[:8])} kandidat hipotesis; {len(verified_urls)} artefak terkonfirmasi.",
                duration_ms=ms,
            )
        )
        updated_profile = profile.model_copy(
            update={
                "crawled_urls": crawled,
                "url_coverage_ledger": ledger,
                "component_relations": relations[:140],
                "public_api_docs": api_docs,
                "tool_statuses": tool_statuses,
            }
        )
        return updated_profile, new_findings, verified_urls

    def _evaluate_csp_quality(self, target_url: str, csp: str) -> list[AegisFinding]:
        if not csp:
            return []
        low = csp.lower()
        weak_directives: list[str] = []
        if "'unsafe-inline'" in low:
            weak_directives.append("'unsafe-inline'")
        if "'unsafe-eval'" in low:
            weak_directives.append("'unsafe-eval'")
        if re.search(r"(?:script-src|default-src)[^;]*\s\*(\s|;|$)", low):
            weak_directives.append("wildcard '*'")
        if not weak_directives:
            return []
        return [
            AegisFinding(
                finding_id="WEB-CSP-WEAK-DIRECTIVES",
                title=f"Kebijakan Content-Security-Policy (CSP) Mengandung Direktif Lemah ({', '.join(weak_directives)})",
                affected_component=target_url,
                sanitized_evidence=f"CSP teramati: {self.sanitizer.sanitize(csp, max_length=400).sanitized_text}",
                validation_status=FindingStatus.CONFIRMED,
                confidence=0.93,
                severity=Severity.MEDIUM,
                cwe_id="CWE-693",
                cvss_score=5.4,
                asvs_ref="OWASP ASVS 5.0 V3.4.3",
                root_cause="CSP dikonfigurasi terlalu longgar sehingga tetap mengizinkan eksekusi skrip inline/eval atau origin wildcard.",
                root_cause_category=RootCauseCategory.CONFIGURATION,
                user_impact="Efektivitas CSP dalam memitigasi dampak XSS berkurang drastis.",
                business_impact="Meningkatkan peluang eksekusi skrip tidak sah di sisi klien jika terjadi injeksi HTML/JS.",
                remediation="Hapus `'unsafe-inline'`, `'unsafe-eval'`, dan wildcard `*`; gunakan cryptographic `nonce` atau hash SHA-256 pada skrip resmi.",
                retest_plan="Periksa header CSP dan pastikan tidak mengandung `'unsafe-inline'`/`'unsafe-eval'` pada `script-src`.",
                source_capability=CAPABILITY_ID,
            )
        ]

    def _check_http_to_https_redirect(
        self, client: httpx.Client, domain: str, findings: list[AegisFinding]
    ) -> bool | None:
        try:
            r = client.get(f"http://{domain}/", follow_redirects=False, timeout=5.0)
            loc = str(r.headers.get("location") or "")
            if r.status_code in {301, 302, 307, 308} and loc.lower().startswith("https://"):
                return True
            if r.status_code == 200:
                findings.append(
                    AegisFinding(
                        finding_id="WEB-HTTP-NO-HTTPS-REDIRECT",
                        title="Akses HTTP (Port 80) Tidak Dialihkan Otomatis ke HTTPS",
                        affected_component=f"http://{domain}/",
                        sanitized_evidence=f"GET http://{domain}/ mengembalikan HTTP {r.status_code} (Location: {loc or '<none>'}).",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.95,
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-319",
                        cvss_score=5.9,
                        asvs_ref="OWASP ASVS 5.0 V12.1.1",
                        root_cause="Web server / load balancer melayani konten pada port 80 tanpa redirect permanen ke HTTPS.",
                        root_cause_category=RootCauseCategory.DEPLOYMENT,
                        user_impact="Pengguna yang mengetik alamat tanpa `https://` berisiko berkomunikasi tanpa enkripsi.",
                        business_impact="Paparan data sesi/formulir di jaringan publik tidak tepercaya.",
                        remediation="Terapkan redirect HTTP 301/308 dari seluruh port 80 menuju `https://` serta aktifkan header HSTS.",
                        retest_plan=f"Kirim GET pasif ke `http://{domain}/` dan verifikasi status 301/308 menuju `https://{domain}/`.",
                        source_capability=CAPABILITY_ID,
                    )
                )
                return False
        except httpx.HTTPError:
            return None
        return None

    @staticmethod
    def _check_public_file(client: httpx.Client, url: str) -> bool | None:
        try:
            r = client.get(url, follow_redirects=True, timeout=5.0)
            body = r.text.strip()
            if r.status_code != 200 or not body:
                return False
            low = body[:1000].lower()
            # Guard against SPA / framework soft-200 HTML catch-all pages
            if "<!doctype html" in low or "<html" in low:
                return False
            return not (url.endswith("security.txt") and "contact:" not in low)
        except httpx.HTTPError:
            return None

    def _analyze_html_and_stack(
        self, final_url: str, headers: dict[str, str], html: str
    ) -> tuple[
        list[TechnologySignal],
        list[str],
        list[str],
        list[str],
        list[AegisFinding],
    ]:
        tech: list[TechnologySignal] = []
        auth_obs: list[str] = []
        privacy_obs: list[str] = []
        api_docs: list[str] = []
        findings: list[AegisFinding] = []
        seen_tech: set[str] = set()

        def _add_tech(
            name: str,
            category: str,
            evidence: str,
            *,
            version: str | None = None,
            confidence: float = 0.85,
            outdated: bool = False,
            note: str = "",
        ) -> None:
            key = f"{name.lower()}:{version or ''}"
            if key in seen_tech:
                return
            seen_tech.add(key)
            tech.append(
                TechnologySignal(
                    name=name,
                    category=category,
                    version=version,
                    evidence=self.sanitizer.sanitize(evidence, max_length=200).sanitized_text,
                    confidence=confidence,
                    outdated_indication=outdated,
                    note=note,
                )
            )

        # Header-based technology fingerprints
        srv = headers.get("server", "")
        xpb = headers.get("x-powered-by", "")
        if "cloudflare" in srv.lower() or "cf-ray" in headers:
            _add_tech("Cloudflare", "CDN / WAF", f"Server={srv!r}, cf-ray={'cf-ray' in headers}", confidence=0.98)
        if "nginx" in srv.lower():
            _add_tech("Nginx", "Web Server", f"Server: {srv}", confidence=0.95)
        if "apache" in srv.lower():
            _add_tech("Apache HTTP Server", "Web Server", f"Server: {srv}", confidence=0.95)
        if "litespeed" in srv.lower():
            _add_tech("LiteSpeed", "Web Server", f"Server: {srv}", confidence=0.95)
        if "vercel" in srv.lower() or "x-vercel-id" in headers:
            _add_tech("Vercel", "Hosting / Edge", "x-vercel-id / Server header", confidence=0.98)
        if "caddy" in srv.lower():
            _add_tech("Caddy", "Web Server / Reverse Proxy", f"Server: {srv}", confidence=0.96)
        if "php" in xpb.lower():
            _add_tech("PHP", "Backend Runtime", f"X-Powered-By: {xpb}", confidence=0.95)
        if "express" in xpb.lower():
            _add_tech("Express.js", "Backend Framework", f"X-Powered-By: {xpb}", confidence=0.95)
        if "next.js" in xpb.lower():
            _add_tech("Next.js", "Frontend/Fullstack Framework", f"X-Powered-By: {xpb}", confidence=0.95)

        if not html:
            return tech, auth_obs, privacy_obs, api_docs, findings

        soup = BeautifulSoup(html, "html.parser")
        parsed_final = urlparse(final_url)
        final_host = (parsed_final.hostname or "").lower()
        is_https = parsed_final.scheme.lower() == "https"

        # Meta generator & framework markers
        gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
        if gen and gen.get("content"):
            gen_val = str(gen["content"]).strip()
            _add_tech(gen_val.split()[0], "CMS / Generator", f'<meta name="generator" content="{gen_val}">', confidence=0.95)

        if soup.find(id="__NEXT_DATA__") or "/_next/static/" in html:
            _add_tech("Next.js", "Frontend/Fullstack Framework", "__NEXT_DATA__ / /_next/static/", confidence=0.95)
        if "/wp-content/" in html or "/wp-includes/" in html:
            _add_tech("WordPress", "CMS", "Referensi /wp-content/ pada HTML", confidence=0.95)
        if "data-reactroot" in html or "react-dom" in html.lower():
            _add_tech("React", "Frontend Library", "Marker DOM/script React", confidence=0.80)
        if "data-v-" in html or "__NUXT__" in html:
            _add_tech("Vue / Nuxt", "Frontend Framework", "Marker DOM data-v- / __NUXT__", confidence=0.85)
        if ("laravel" in html.lower() or "csrf-token" in html.lower()) and soup.find(
            "meta", attrs={"name": "csrf-token"}
        ):
            _add_tech("CSRF Meta Token (Laravel/Rails pattern)", "Web Framework Pattern", '<meta name="csrf-token">', confidence=0.70)

        # Inspect <script> tags: external CDN SRI, mixed content, client-side library version hints, trackers
        external_scripts_no_sri: list[str] = []
        mixed_content_refs: list[str] = []
        for sc in soup.find_all("script", src=True):
            src = str(sc.get("src") or "").strip()
            if not src:
                continue
            src_low = src.lower()

            # Mixed content check on HTTPS pages
            if is_https and src_low.startswith("http://"):
                mixed_content_refs.append(src)

            # Third-party SRI check
            sc_parsed = urlparse(src)
            if (
                sc_parsed.scheme in {"http", "https"}
                and sc_parsed.hostname
                and sc_parsed.hostname.lower() != final_host
                and not sc.get("integrity")
            ):
                external_scripts_no_sri.append(src)

            # Privacy / third-party tracking signals
            if any(t in src_low for t in ("googletagmanager.com", "google-analytics.com", "fbevents.js", "tiktok", "hotjar", "clarity.ms")):
                privacy_obs.append(f"Skrip analitik/pelacak pihak ketiga terdeteksi: {sc_parsed.hostname}")

            # Client-side library version hints (strictly POTENTIAL — never claim guaranteed CVE exploitability!)
            jq_m = JQUERY_VER_RE.search(src)
            if jq_m:
                ver = jq_m.group(1)
                major = int(ver.split(".")[0])
                outdated = major < 3
                _add_tech(
                    "jQuery",
                    "Frontend JS Library",
                    src,
                    version=ver,
                    confidence=0.92,
                    outdated=outdated,
                    note="Versi jQuery < 3.x berpotensi lawas; verifikasi kontekstual diperlukan." if outdated else "",
                )
                if outdated:
                    findings.append(
                        AegisFinding(
                            finding_id=f"WEB-DEP-OUTDATED-JQUERY-{ver}",
                            title=f"Indikasi Penggunaan Library Frontend Lawas: jQuery {ver}",
                            affected_component=f"{final_url} [script: {src[:120]}]",
                            sanitized_evidence=f"Referensi skrip teramati: {src[:200]}",
                            validation_status=FindingStatus.POTENTIAL,
                            confidence=0.82,
                            severity=Severity.MEDIUM,
                            cwe_id="CWE-1104",
                            cvss_score=5.3,
                            asvs_ref="OWASP ASVS 5.0 V14.2.1",
                            root_cause="Aset frontend memuat versi jQuery lawas (< 3.x) yang telah berakhir masa dukungannya.",
                            root_cause_category=RootCauseCategory.INSECURE_DEPENDENCY,
                            root_cause_confidence=0.80,
                            user_impact="Versi jQuery lawas memiliki riwayat kelemahan DOM XSS jika menerima input HTML tidak tersanitasi.",
                            business_impact="Risiko keamanan sisi klien serta utang teknis pemeliharaan frontend.",
                            remediation="Perbarui jQuery ke versi 3.7+ (atau hapus jika tidak lagi dibutuhkan) dan uji regresi tampilan.",
                            retest_plan="Periksa referensi skrip HTML dan pastikan tidak memuat jQuery < 3.x.",
                            additional_info_needed=(
                                "Kecocokan versi library dengan riwayat CVE BUKAN bukti pasti website rentan; "
                                "diperlukan tinjauan source code frontend untuk memastikan apakah fungsi berisiko dipanggil dengan input pengguna."
                            ),
                            source_capability=CAPABILITY_ID,
                        )
                    )
            bs_m = BOOTSTRAP_VER_RE.search(src)
            if bs_m:
                _add_tech("Bootstrap", "CSS/JS Framework", src, version=bs_m.group(1), confidence=0.90)

        if external_scripts_no_sri:
            sample = ", ".join(external_scripts_no_sri[:3])
            findings.append(
                AegisFinding(
                    finding_id="WEB-SUPPLYCHAIN-SRI-MISSING",
                    title=f"Skrip Eksternal Pihak Ketiga Tanpa Subresource Integrity / SRI ({len(external_scripts_no_sri)} skrip)",
                    affected_component=final_url,
                    sanitized_evidence=f"Contoh skrip eksternal tanpa atribut `integrity`: {sample}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.92,
                    severity=Severity.LOW,
                    cwe_id="CWE-353",
                    cvss_score=3.7,
                    asvs_ref="OWASP ASVS 5.0 V3.6.1",
                    root_cause="Halaman memuat JavaScript dari domain/CDN pihak ketiga tanpa verifikasi hash integritas SRI.",
                    root_cause_category=RootCauseCategory.INSECURE_DEPENDENCY,
                    user_impact="Jika CDN pihak ketiga dikompromikan, skrip berbahaya dapat dieksekusi langsung di browser pengguna.",
                    business_impact="Paparan serangan client-side supply chain (Magecart/skimming) terutama pada halaman transaksi/login.",
                    remediation="Tambahkan atribut `integrity=\"sha384-...\"` dan `crossorigin=\"anonymous\"` pada skrip CDN statis, atau self-host aset kritis.",
                    retest_plan="Inspeksi tag `<script src=\"https://...\">` pihak ketiga dan verifikasi atribut `integrity` terpasang.",
                    source_capability=CAPABILITY_ID,
                )
            )

        if mixed_content_refs:
            findings.append(
                AegisFinding(
                    finding_id="WEB-MIXED-CONTENT-SCRIPTS",
                    title=f"Mixed Content: Skrip Dimuat Melalui HTTP Polos pada Halaman HTTPS ({len(mixed_content_refs)})",
                    affected_component=final_url,
                    sanitized_evidence=f"Contoh referensi HTTP: {', '.join(mixed_content_refs[:3])}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.96,
                    severity=Severity.HIGH,
                    cwe_id="CWE-319",
                    cvss_score=7.4,
                    asvs_ref="OWASP ASVS 5.0 V12.1.1",
                    root_cause="Template HTML mereferensikan aset JavaScript menggunakan skema `http://` di dalam halaman HTTPS.",
                    root_cause_category=RootCauseCategory.IMPLEMENTATION,
                    user_impact="Skrip dapat dicegat dan dimodifikasi di perjalanan jaringan (Man-in-the-Middle).",
                    business_impact="Merusak jaminan keamanan HTTPS dan memicu pemblokiran fitur oleh browser modern.",
                    remediation="Ubah seluruh referensi aset ke `https://` dan tambahkan direktif CSP `upgrade-insecure-requests`.",
                    retest_plan="Verifikasi 0 tag `<script>`/`<link>` menggunakan `http://` pada HTML halaman HTTPS.",
                    source_capability=CAPABILITY_ID,
                )
            )

        # Observable Auth & Account Forms (strictly passive DOM observation — zero form submission!)
        for idx, form in enumerate(soup.find_all("form"), start=1):
            action = str(form.get("action") or "").strip()
            has_pwd = form.find("input", attrs={"type": re.compile(r"^password$", re.I)}) is not None
            if has_pwd:
                auth_obs.append(f"Form autentikasi (input password) teramati pada action={action or '<self>'}")
                if (not is_https and not action.lower().startswith("https://")) or action.lower().startswith("http://"):
                    findings.append(
                        AegisFinding(
                            finding_id=f"WEB-AUTH-FORM-PLAINTEXT-{idx}",
                            title="Form Autentikasi (Password) Mengirim Data Melalui HTTP Tanpa Enkripsi",
                            affected_component=f"{final_url} [form#{idx} action={action or '<self>'}]",
                            sanitized_evidence=f"Form dengan `<input type='password'>` teramati pada halaman/action non-HTTPS ({action or final_url}).",
                            validation_status=FindingStatus.CONFIRMED,
                            confidence=0.96,
                            severity=Severity.HIGH,
                            cwe_id="CWE-319",
                            cvss_score=7.5,
                            asvs_ref="OWASP ASVS 5.0 V12.1.1",
                            root_cause="Halaman login atau target `action` formulir tidak memaksakan protokol HTTPS.",
                            root_cause_category=RootCauseCategory.AUTHENTICATION_DESIGN,
                            user_impact="Kredensial password pengguna dapat terbaca dalam bentuk teks polos di jaringan.",
                            business_impact="Risiko pengambilalihan akun massal dan pelanggaran perlindungan data pribadi.",
                            remediation="Layani seluruh halaman autentikasi dan endpoint `action` secara eksklusif melalui HTTPS + HSTS.",
                            retest_plan="Pastikan URL form login dan atribut `action` sepenuhnya menggunakan `https://`.",
                            source_capability=CAPABILITY_ID,
                        )
                    )

        # Detect genuine auth routes (ignore in-page fragment anchors like #kontak!)
        has_privacy_link = False
        auth_path_tokens = ("/login", "/signin", "/sign-in", "/auth", "/oauth", "/sso", "/register", "/signup", "/account", "/masuk", "/daftar")
        for a in soup.find_all("a", href=True):
            href = str(a.get("href") or "").strip()
            text = (a.get_text(" ", strip=True) or "").lower()
            hlow = href.lower()
            is_fragment_only = hlow.startswith("#")
            if (
                not is_fragment_only
                and len(auth_obs) < 5
                and any(tok in hlow for tok in auth_path_tokens)
            ):
                auth_obs.append(f"Tautan autentikasi/akun publik: {href[:100]}")
            if any(k in hlow or k in text for k in ("privacy", "privasi", "kebijakan privasi")):
                has_privacy_link = True
            if any(k in hlow for k in ("swagger", "openapi", "/api-docs", "graphql")):
                api_docs.append(href[:150])

        if has_privacy_link:
            privacy_obs.append("Tautan Kebijakan Privasi terdeteksi di halaman publik.")
        elif auth_obs or privacy_obs:
            privacy_obs.append("Tautan Kebijakan Privasi belum terdeteksi secara eksplisit pada halaman utama.")

        return tech, sorted(set(auth_obs)), sorted(set(privacy_obs)), sorted(set(api_docs)), findings
