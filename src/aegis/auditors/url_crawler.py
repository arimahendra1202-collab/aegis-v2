"""AEGIS V9 URL-First Same-Origin Passive Multi-Page Crawler, Site Context Profiler & A10:2025 Error Leakage Checker.

Given ONLY a URL (black-box, zero source code or credentials required):
- Respects same-origin boundaries and AuthorizationScopeGuardian rate limits
- Discovers high-value public routes via robots.txt, sitemap.xml, and internal HTML links (bounded max_pages=8)
- Infers business context of the website (E-Commerce, SaaS/Portal, Corporate Profile, API Docs, CMS/Blog)
- Audits subpage-specific headers, cookies, plaintext auth forms, mixed content, and SRI without duplicating homepage noise
- Collects all same-origin public JS bundles across crawled pages for PublicJsSurfaceAnalyzer
- Checks 1 benign non-existent path for OWASP A10:2025 Verbose Stack Trace / Debug Error Leakage
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from aegis.auditors.passive_web import PassiveWebAuditor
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

CAPABILITY_ID = "cap.audit.url_first_passive_crawler"

SKIP_PATH_TOKENS = (
    "logout",
    "signout",
    "sign-out",
    "delete",
    "remove",
    "unsubscribe",
    "mailto:",
    "tel:",
    "javascript:",
)
SKIP_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".pdf",
    ".zip",
    ".mp4",
    ".mp3",
)
PRIORITY_PATH_TOKENS = (
    "login",
    "signin",
    "sign-in",
    "masuk",
    "register",
    "daftar",
    "checkout",
    "cart",
    "payment",
    "account",
    "profile",
    "admin",
    "dashboard",
    "api",
    "docs",
    "swagger",
)

STACK_TRACE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("php_laravel_debug", re.compile(r"(?:Whoops!|Illuminate\\|Symfony\\Component|Fatal error:\s+Uncaught|Stack trace:\s+#0)")),
    ("sql_error_leak", re.compile(r"(?:SQLSTATE\[[0-9A-Z]+\]|OperationalError:|psycopg2\.|mysql_fetch|ORA-\d{5})")),
    ("node_express_stack", re.compile(r"at\s+[A-Za-z0-9_$.]+\s+\([^)]+\.(?:js|ts):\d+:\d+\)")),
    ("java_dotnet_stack", re.compile(r"(?:java\.lang\.[A-Za-z]+Exception|System\.NullReferenceException|Server Error in '/' Application)")),
]


def _infer_website_context(urls: list[str], combined_text: str) -> str:
    low = (combined_text + " " + " ".join(urls)).lower()
    tags: list[str] = []
    if any(k in low for k in ("checkout", "keranjang", "cart", "produk", "product", "beli", "harga", "toko", "shop", "order")):
        tags.append("E-Commerce / Transaksi")
    if any(k in low for k in ("login", "masuk", "daftar", "register", "dashboard", "account", "portal", "workspace")):
        tags.append("Aplikasi Berbasis Akun / Portal")
    if any(k in low for k in ("swagger", "openapi", "graphql", "/api/", "developer docs")):
        tags.append("API / Layanan Integrasi")
    if any(k in low for k in ("wp-content", "blog", "artikel", "berita", "post")):
        tags.append("CMS / Publikasi Konten")
    if not tags:
        return "Website Profil / Informasi Publik"
    return " · ".join(tags)


class PassiveUrlCrawler:
    """Same-origin passive multi-page crawler & OWASP A10:2025 error-leakage inspector."""

    def __init__(
        self,
        guardian: AuthorizationScopeGuardian,
        *,
        timeout: float = 6.0,
        max_pages: int = 8,
    ) -> None:
        self.guardian = guardian
        self.timeout = timeout
        self.max_pages = max_pages
        self.sanitizer = UntrustedDataSanitizer()
        self.header_auditor = PassiveWebAuditor(guardian)

    def crawl_and_inspect(
        self,
        root_url: str,
        root_html: str,
        *,
        existing_finding_ids: set[str],
        contract: AuthorizationContract | None = None,
        sandbox_localhost_only: bool = False,
    ) -> dict[str, Any]:
        parsed_root = urlparse(root_url)
        base_host = (parsed_root.hostname or "").lower()
        base_origin = f"{parsed_root.scheme}://{parsed_root.netloc}"

        crawled_urls: list[str] = [root_url]
        discovered_scripts: list[str] = []
        subpage_findings: list[AegisFinding] = []
        text_samples: list[str] = [root_html[:4000]]
        seen_sub_ids: set[str] = set(existing_finding_ids)

        # Extract scripts and internal links from homepage first
        candidate_links = self._extract_links_and_scripts(root_url, root_html, base_host, discovered_scripts)

        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=True,
            headers={"User-Agent": "AEGIS-V9-UrlFirst-PassiveCrawler/0.9"},
        ) as client:
            # 1. Inspect sitemap.xml passively if present (bounded to 6 URLs)
            try:
                sm = client.get(f"{base_origin}/sitemap.xml", timeout=4.0)
                if sm.status_code == 200 and "<urlset" in sm.text[:1000].lower():
                    for loc in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", sm.text, flags=re.IGNORECASE)[:8]:
                        u = loc.strip()
                        p = urlparse(u)
                        if (p.hostname or "").lower() == base_host and u not in candidate_links:
                            candidate_links.append(u)
            except httpx.HTTPError:
                pass

            # Sort candidate links so security-relevant routes (/login, /checkout, /api, /admin) come first
            def _prio(u: str) -> tuple[int, str]:
                pl = urlparse(u).path.lower()
                hit = 0 if any(tok in pl for tok in PRIORITY_PATH_TOKENS) else 1
                return (hit, pl)

            ordered_candidates = sorted(
                [u for u in dict.fromkeys(candidate_links) if u.rstrip("/") != root_url.rstrip("/")],
                key=_prio,
            )

            # 2. Passively crawl up to max_pages - 1 subpages
            for sub_url in ordered_candidates[: max(0, self.max_pages - 1)]:
                self.guardian.authorize(
                    contract=contract,
                    target=sub_url,
                    method="deep_website_observe",
                    capability_id=CAPABILITY_ID,
                    mode=OperationMode.MODE_B_DEEP_WEBSITE,
                    sandbox_localhost_only=sandbox_localhost_only,
                )
                try:
                    resp = client.get(sub_url)
                except httpx.HTTPError:
                    continue
                if resp.status_code != 200:
                    continue
                ctype = (resp.headers.get("content-type") or "").lower()
                if "html" not in ctype:
                    continue

                final_sub = str(resp.url)
                if (urlparse(final_sub).hostname or "").lower() != base_host:
                    continue
                if final_sub in crawled_urls:
                    continue
                crawled_urls.append(final_sub)
                sub_html = resp.text[:250_000]
                text_samples.append(sub_html[:2500])

                # Collect scripts on subpages too
                self._extract_links_and_scripts(final_sub, sub_html, base_host, discovered_scripts)

                # Evaluate subpage headers & cookies — emit ONLY new weakness classes not already on root!
                hdrs_low = {k.lower(): v for k, v in resp.headers.items()}
                set_cookies = resp.headers.get_list("set-cookie")
                for hf in self.header_auditor._evaluate_headers(final_sub, resp.status_code, hdrs_low, set_cookies):
                    # Normalize cookie ID prefix so we catch subpage-only weak cookies (e.g. /login)
                    base_key = "WEB-COOKIE-FLAGS" if hf.finding_id.startswith("WEB-COOKIE-FLAGS-") else hf.finding_id
                    if base_key in seen_sub_ids or hf.finding_id in seen_sub_ids:
                        continue
                    seen_sub_ids.add(base_key)
                    seen_sub_ids.add(hf.finding_id)
                    subpage_findings.append(hf)

                # Check subpage DOM for plaintext password form, mixed content, & external script without SRI
                self._inspect_subpage_dom(final_sub, sub_html, base_host, seen_sub_ids, subpage_findings)

            # 3. OWASP A10:2025 Passive Error-Page Stack Trace Leakage Check (single benign 404 probe)
            probe_404_url = f"{base_origin}/.well-known/aegis-nonexistent-error-check"
            try:
                r404 = client.get(probe_404_url, timeout=4.0)
                if r404.status_code in {400, 404, 500}:
                    body_404 = r404.text[:8000]
                    for trace_name, pat in STACK_TRACE_PATTERNS:
                        m = pat.search(body_404)
                        if m and "WEB-ERROR-STACKTRACE-LEAK" not in seen_sub_ids:
                            seen_sub_ids.add("WEB-ERROR-STACKTRACE-LEAK")
                            snippet = self.sanitizer.sanitize(
                                body_404[max(0, m.start() - 30) : min(len(body_404), m.end() + 120)],
                                max_length=220,
                            ).sanitized_text
                            subpage_findings.append(
                                AegisFinding(
                                    finding_id="WEB-ERROR-STACKTRACE-LEAK",
                                    title=f"Kebocoran Stack Trace / Informasi Debug pada Halaman Error ({trace_name})",
                                    affected_component=probe_404_url,
                                    sanitized_evidence=f"GET {probe_404_url} -> HTTP {r404.status_code}; pola `{trace_name}` teramati: {snippet}",
                                    validation_status=FindingStatus.CONFIRMED,
                                    confidence=0.95,
                                    severity=Severity.MEDIUM,
                                    cwe_id="CWE-209",
                                    cvss_score=5.3,
                                    asvs_ref="OWASP Top 10:2025 A10 / ASVS 5.0 V16.1",
                                    root_cause="Mode debug atau handler pengecualian (exception handler) menampilkan detail stack trace/framework/SQL langsung ke respons HTTP publik.",
                                    root_cause_category=RootCauseCategory.CONFIGURATION,
                                    user_impact="Memberikan informasi struktur internal, versi library, atau query ke pihak eksternal untuk mempermudah serangan lanjutan.",
                                    business_impact="Mempercepat pemetaan serangan terarah akibat terbukanya detail teknis lingkungan produksi.",
                                    remediation="Nonaktifkan mode debug di produksi (`APP_DEBUG=false`, `DEBUG=False`, `NODE_ENV=production`) dan gunakan halaman error kustom generik sambil mencatat detail error hanya ke log server internal.",
                                    retest_plan=f"Kirim GET pasif ke `{probe_404_url}` dan pastikan respons error tidak menampilkan stack trace maupun nama kelas/SQL internal.",
                                    external_verification_boundary=(
                                        "Pemeriksaan eksternal memverifikasi kebocoran pesan error pada rute tak ditemukan; "
                                        "perilaku exception pada endpoint terautentikasi/mutasi belum dapat dipastikan tanpa pengujian lanjutan."
                                    ),
                                    source_capability=CAPABILITY_ID,
                                )
                            )
                            break
            except httpx.HTTPError:
                pass

        context_label = _infer_website_context(crawled_urls, " ".join(text_samples))
        return {
            "website_context": context_label,
            "crawled_urls": crawled_urls,
            "script_urls": list(dict.fromkeys(discovered_scripts)),
            "findings": subpage_findings,
        }

    @staticmethod
    def _extract_links_and_scripts(
        page_url: str, html: str, base_host: str, scripts_acc: list[str]
    ) -> list[str]:
        if not html:
            return []
        soup = BeautifulSoup(html, "html.parser")
        links: list[str] = []
        for sc in soup.find_all("script", src=True):
            src = str(sc.get("src") or "").strip()
            if src:
                full_sc = urljoin(page_url, src)
                if full_sc not in scripts_acc:
                    scripts_acc.append(full_sc)
        for a in soup.find_all("a", href=True):
            href = str(a.get("href") or "").strip()
            if not href or href.startswith("#"):
                continue
            low = href.lower()
            if any(tok in low for tok in SKIP_PATH_TOKENS):
                continue
            full = urljoin(page_url, href).split("#", 1)[0]
            p = urlparse(full)
            if p.scheme not in {"http", "https"} or (p.hostname or "").lower() != base_host:
                continue
            if any(p.path.lower().endswith(ext) for ext in SKIP_EXTENSIONS):
                continue
            if full not in links:
                links.append(full)
        return links

    @staticmethod
    def _inspect_subpage_dom(
        page_url: str,
        html: str,
        base_host: str,
        seen_ids: set[str],
        findings: list[AegisFinding],
    ) -> None:
        soup = BeautifulSoup(html, "html.parser")
        is_https = urlparse(page_url).scheme.lower() == "https"

        # 1. Plaintext password form on subpage (e.g. /login)
        for idx, form in enumerate(soup.find_all("form"), start=1):
            action = str(form.get("action") or "").strip()
            has_pwd = form.find("input", attrs={"type": re.compile(r"^password$", re.I)}) is not None
            if has_pwd and ((not is_https and not action.lower().startswith("https://")) or action.lower().startswith("http://")):
                fid = "WEB-AUTH-FORM-PLAINTEXT-SUBPAGE"
                if fid not in seen_ids and not any(s.startswith("WEB-AUTH-FORM-PLAINTEXT-") for s in seen_ids):
                    seen_ids.add(fid)
                    findings.append(
                        AegisFinding(
                            finding_id=fid,
                            title="Form Autentikasi (Password) pada Sub-Halaman Mengirim Data via HTTP Tanpa Enkripsi",
                            affected_component=f"{page_url} [form#{idx} action={action or '<self>'}]",
                            sanitized_evidence=f"Sub-halaman {page_url} memuat `<input type='password'>` dengan target non-HTTPS ({action or page_url}).",
                            validation_status=FindingStatus.CONFIRMED,
                            confidence=0.96,
                            severity=Severity.HIGH,
                            cwe_id="CWE-319",
                            cvss_score=7.5,
                            asvs_ref="OWASP ASVS 5.0 V12.1.1",
                            root_cause="Halaman login/autentikasi pada sub-rute tidak memaksakan protokol HTTPS.",
                            root_cause_category=RootCauseCategory.AUTHENTICATION_DESIGN,
                            user_impact="Kredensial password pengguna dapat disadap dalam bentuk teks polos di jaringan publik.",
                            business_impact="Risiko pengambilalihan akun pengguna dan kebocoran data pribadi.",
                            remediation="Layani seluruh rute autentikasi melalui HTTPS murni disertai redirect 301/308 dan header HSTS.",
                            retest_plan=f"Akses `{page_url}` dan verifikasi seluruh formulir login memakai `https://`.",
                            external_verification_boundary="Pemeriksaan pasif tidak mengirimkan kredensial ke formulir; mekanisme hashing password & lockout di backend tidak dapat diverifikasi secara eksternal.",
                            source_capability=CAPABILITY_ID,
                        )
                    )

        # 2. Mixed content or external CDN scripts without SRI on subpages (e.g. /checkout)
        ext_no_sri: list[str] = []
        mixed_refs: list[str] = []
        for sc in soup.find_all("script", src=True):
            src = str(sc.get("src") or "").strip()
            if not src:
                continue
            if is_https and src.lower().startswith("http://"):
                mixed_refs.append(src)
            sp = urlparse(src)
            if sp.scheme in {"http", "https"} and sp.hostname and sp.hostname.lower() != base_host and not sc.get("integrity"):
                ext_no_sri.append(src)

        if mixed_refs and "WEB-MIXED-CONTENT-SCRIPTS" not in seen_ids:
            seen_ids.add("WEB-MIXED-CONTENT-SCRIPTS")
            findings.append(
                AegisFinding(
                    finding_id="WEB-MIXED-CONTENT-SCRIPTS",
                    title=f"Mixed Content pada Sub-Halaman: Skrip Dimuat Melalui HTTP Polos ({len(mixed_refs)})",
                    affected_component=page_url,
                    sanitized_evidence=f"Sub-halaman {page_url} memuat skrip HTTP polos: {', '.join(mixed_refs[:3])}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.96,
                    severity=Severity.HIGH,
                    cwe_id="CWE-319",
                    cvss_score=7.4,
                    asvs_ref="OWASP ASVS 5.0 V12.1.1",
                    root_cause="Sub-halaman HTTPS masih mereferensikan skrip JavaScript melalui `http://`.",
                    root_cause_category=RootCauseCategory.IMPLEMENTATION,
                    user_impact="Skrip dapat dimodifikasi dalam perjalanan jaringan (MitM) di halaman sensitif.",
                    business_impact="Melemahkan proteksi HTTPS pada halaman aplikasi.",
                    remediation="Ubah seluruh referensi aset ke `https://` dan tambahkan CSP `upgrade-insecure-requests`.",
                    retest_plan=f"Periksa HTML `{page_url}` dan pastikan 0 skrip memakai `http://`.",
                    external_verification_boundary="Pemeriksaan pasif mengamati markup HTML respons server; aset yang dimuat dinamis pasca-login belum teramati.",
                    source_capability=CAPABILITY_ID,
                )
            )
        if ext_no_sri and "WEB-SUPPLYCHAIN-SRI-MISSING" not in seen_ids:
            seen_ids.add("WEB-SUPPLYCHAIN-SRI-MISSING")
            findings.append(
                AegisFinding(
                    finding_id="WEB-SUPPLYCHAIN-SRI-MISSING",
                    title=f"Skrip Eksternal Tanpa SRI pada Sub-Halaman ({len(ext_no_sri)} skrip)",
                    affected_component=page_url,
                    sanitized_evidence=f"Skrip eksternal tanpa `integrity` pada {page_url}: {', '.join(ext_no_sri[:3])}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.92,
                    severity=Severity.LOW,
                    cwe_id="CWE-353",
                    cvss_score=3.7,
                    asvs_ref="OWASP ASVS 5.0 V3.6.1",
                    root_cause="Sub-halaman memuat JavaScript pihak ketiga tanpa atribut hash integritas SRI.",
                    root_cause_category=RootCauseCategory.INSECURE_DEPENDENCY,
                    user_impact="Jika CDN pihak ketiga dikompromikan, skrip tak sah dapat berjalan di browser pengguna.",
                    business_impact="Risiko serangan client-side supply chain pada halaman transaksi/login.",
                    remediation="Tambahkan `integrity=\"sha384-...\"` dan `crossorigin=\"anonymous\"` pada skrip pihak ketiga, atau self-host aset kritis.",
                    retest_plan=f"Periksa tag `<script>` pada `{page_url}` dan pastikan atribut `integrity` terpasang.",
                    external_verification_boundary="Pemeriksaan eksternal tidak dapat menilai kontrol keamanan internal penyedia CDN pihak ketiga.",
                    source_capability=CAPABILITY_ID,
                )
            )
