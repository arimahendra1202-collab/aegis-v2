"""AEGIS V10 URL-First Multi-Depth Priority BFS Passive Crawler, URL Coverage Ledger,
Cross-Page Header Drift Detector, SPA Shell Detector & Completeness Self-Awareness Engine.

Fixes every V9 single-hop / silent-drop limitation while strictly staying passive & lawful:
- True Multi-Depth Priority BFS crawling (default max_pages=30, max_depth=3 — configurable!)
- Parses robots.txt (Disallow & Sitemap directives) AND sitemap.xml / <sitemapindex>
- Protects crawl budget against pagination/query-param traps (?page=1..1000) via route-pattern capping
- Maintains a complete URL Coverage Ledger distinguishing:
  INSPECTED | NOT_INSPECTED_BUDGET_LIMIT | NOT_INSPECTED_DEPTH_LIMIT |
  INACCESSIBLE_AUTH_REQUIRED (401/403/login-wall) | INACCESSIBLE_ERROR (404/5xx/timeout) |
  SKIPPED_NON_HTML_OR_UNSAFE | OUT_OF_SCOPE (cross-origin)
- Tracks ALL affected subpage URLs per finding (`affected_urls`) & detects per-route Security Header Drift
- Detects thin SPA dynamic shells & produces an honest quantitative `CompletenessAssessment`
"""

from __future__ import annotations

import heapq
import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from aegis.auditors.passive_web import PassiveWebAuditor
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
    UrlCoverageEntry,
    UrlCoverageStatus,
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
    "pay",
    "billing",
    "cart",
    "payment",
    "account",
    "profile",
    "admin",
    "portal",
    "dashboard",
    "api",
    "docs",
    "swagger",
    "legacy",
)
SECURITY_HEADER_KEYS = (
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "strict-transport-security",
)

STACK_TRACE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("php_laravel_debug", re.compile(r"(?:Whoops!|Illuminate\\|Symfony\\Component|Fatal error:\s+Uncaught|Stack trace:\s+#0)")),
    ("sql_error_leak", re.compile(r"(?:SQLSTATE\[[0-9A-Z]+\]|OperationalError:|psycopg2\.|mysql_fetch|ORA-\d{5})")),
    ("node_express_stack", re.compile(r"at\s+[A-Za-z0-9_$.]+\s+\([^)]+\.(?:js|ts):\d+:\d+\)")),
    ("java_dotnet_stack", re.compile(r"(?:java\.lang\.[A-Za-z]+Exception|System\.NullReferenceException|Server Error in '/' Application)")),
]

SPA_SHELL_RE = re.compile(r"""<div[^>]+id=['"](?:root|app|__next|__nuxt)['"][^>]*>\s*</div>""", re.IGNORECASE)
TRACKING_QUERY_KEYS = frozenset({"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"})


def _normalize_url(url: str) -> str:
    p = urlparse(url)
    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    qs = parse_qs(p.query, keep_blank_values=False)
    filtered = {k: v for k, v in sorted(qs.items()) if k.lower() not in TRACKING_QUERY_KEYS}
    clean_q = urlencode(filtered, doseq=True)
    return urlunparse((p.scheme.lower(), p.netloc.lower(), path, "", clean_q, ""))


def _route_pattern_key(url: str) -> str:
    """Groups pagination / numeric-ID URLs so `?page=1..100` doesn't starve deep security routes."""
    p = urlparse(url)
    norm_path = re.sub(r"/\d+(?=/|$)", "/{id}", p.path or "/")
    q_keys = sorted(parse_qs(p.query).keys())
    return f"{norm_path}?{'&'.join(q_keys)}" if q_keys else norm_path


def _summarize_headers(headers_low: dict[str, str]) -> tuple[list[str], list[str]]:
    present = [h for h in SECURITY_HEADER_KEYS if h in headers_low and headers_low[h].strip()]
    missing = [h for h in SECURITY_HEADER_KEYS if h not in present]
    return present, missing


def _infer_website_context(urls: list[str], combined_text: str) -> str:
    low = (combined_text + " " + " ".join(urls)).lower()
    tags: list[str] = []
    if any(k in low for k in ("checkout", "keranjang", "cart", "produk", "product", "beli", "harga", "toko", "shop", "order", "billing", "pay")):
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
    """Multi-depth priority BFS passive crawler with complete URL accounting & completeness self-awareness."""

    def __init__(
        self,
        guardian: AuthorizationScopeGuardian,
        *,
        timeout: float = 6.0,
        max_pages: int = 30,
        max_depth: int = 3,
        max_per_route_pattern: int = 3,
    ) -> None:
        self.guardian = guardian
        self.timeout = timeout
        self.max_pages = max(1, max_pages)
        self.max_depth = max(0, max_depth)
        self.max_per_route_pattern = max(1, max_per_route_pattern)
        self.sanitizer = UntrustedDataSanitizer()
        self.header_auditor = PassiveWebAuditor(guardian)

    def crawl_and_inspect(
        self,
        root_url: str,
        root_html: str,
        *,
        root_headers: dict[str, str] | None = None,
        root_cookies_count: int = 0,
        existing_findings: list[AegisFinding] | None = None,
        existing_finding_ids: set[str] | None = None,
        contract: AuthorizationContract | None = None,
        sandbox_localhost_only: bool = False,
        waf_or_challenge_detected: bool = False,
    ) -> dict[str, Any]:
        norm_root = _normalize_url(root_url)
        parsed_root = urlparse(norm_root)
        base_host = (parsed_root.hostname or "").lower()
        base_origin = f"{parsed_root.scheme}://{parsed_root.netloc}"

        root_hdrs_low = {k.lower(): v for k, v in (root_headers or {}).items()}
        r_pres, r_miss = _summarize_headers(root_hdrs_low)

        # Complete URL Coverage Ledger keyed by normalized URL
        ledger: dict[str, UrlCoverageEntry] = {
            norm_root: UrlCoverageEntry(
                url=norm_root,
                status=UrlCoverageStatus.INSPECTED,
                http_status=200,
                depth=0,
                discovered_from="seed_url",
                reason="Halaman awal (root URL) berhasil diinspeksi.",
                security_headers_present=r_pres,
                security_headers_missing=r_miss,
                cookies_observed=root_cookies_count,
            )
        }
        crawled_urls: list[str] = [norm_root]
        discovered_scripts: list[str] = []
        script_page_map: dict[str, list[str]] = {}
        component_relations: list[ComponentRelation] = []
        robots_disallowed: list[str] = []
        text_samples: list[str] = [root_html[:4000]]

        # Track findings across ALL crawled pages (aggregating affected_urls instead of losing subpage coverage!)
        existing_by_class: dict[str, AegisFinding] = {}
        for ef in existing_findings or []:
            cls_key = "WEB-COOKIE-FLAGS" if ef.finding_id.startswith("WEB-COOKIE-FLAGS-") else ef.finding_id
            existing_by_class[cls_key] = ef
        seen_sub_ids: set[str] = set(existing_finding_ids or set()) | set(existing_by_class.keys())
        affected_urls_by_class: dict[str, list[str]] = {
            k: [norm_root] for k in existing_by_class
        }
        subpage_findings: list[AegisFinding] = []

        # Priority queue items: (priority_bucket, depth, seq, url, discovered_from)
        queue: list[tuple[int, int, int, str, str]] = []
        enqueued_or_settled: set[str] = {norm_root}
        pattern_counts: dict[str, int] = {_route_pattern_key(norm_root): 1}
        seq = 0

        def _enqueue(raw_u: str, depth: int, source_label: str) -> None:
            nonlocal seq
            clean_u = raw_u.split("#", 1)[0].strip()
            if not clean_u:
                return
            low = clean_u.lower()
            if any(tok in low for tok in SKIP_PATH_TOKENS):
                if clean_u not in ledger:
                    ledger[clean_u] = UrlCoverageEntry(
                        url=clean_u,
                        status=UrlCoverageStatus.SKIPPED_NON_HTML_OR_UNSAFE,
                        depth=depth,
                        discovered_from=source_label,
                        reason="Tautan dilewati demi keamanan (logout/mutasi/skema non-HTTP).",
                    )
                return

            full = _normalize_url(urljoin(norm_root, clean_u))
            p = urlparse(full)
            if p.scheme not in {"http", "https"}:
                return
            if (p.hostname or "").lower() != base_host:
                if full not in ledger:
                    ledger[full] = UrlCoverageEntry(
                        url=full,
                        status=UrlCoverageStatus.OUT_OF_SCOPE,
                        depth=depth,
                        discovered_from=source_label,
                        reason=f"Host eksternal (`{p.hostname}`) berada di luar cakupan same-origin `{base_host}`.",
                    )
                return
            if any(p.path.lower().endswith(ext) for ext in SKIP_EXTENSIONS):
                if full not in ledger:
                    ledger[full] = UrlCoverageEntry(
                        url=full,
                        status=UrlCoverageStatus.SKIPPED_NON_HTML_OR_UNSAFE,
                        depth=depth,
                        discovered_from=source_label,
                        reason="Aset statis non-HTML (gambar/CSS/font/arsip).",
                    )
                return
            if full in enqueued_or_settled:
                return
            if depth > self.max_depth:
                ledger[full] = UrlCoverageEntry(
                    url=full,
                    status=UrlCoverageStatus.NOT_INSPECTED_DEPTH_LIMIT,
                    depth=depth,
                    discovered_from=source_label,
                    reason=f"Melebihi batas kedalaman crawl (`max_depth={self.max_depth}`).",
                )
                enqueued_or_settled.add(full)
                return

            pat_key = _route_pattern_key(full)
            if pattern_counts.get(pat_key, 0) >= self.max_per_route_pattern:
                ledger[full] = UrlCoverageEntry(
                    url=full,
                    status=UrlCoverageStatus.NOT_INSPECTED_BUDGET_LIMIT,
                    depth=depth,
                    discovered_from=source_label,
                    reason=f"Pola rute berulang (`{pat_key}`) dibatasi {self.max_per_route_pattern} sampel untuk mencegah jebakan pagination.",
                )
                enqueued_or_settled.add(full)
                return

            pattern_counts[pat_key] = pattern_counts.get(pat_key, 0) + 1
            enqueued_or_settled.add(full)
            pl = p.path.lower()
            prio = 0 if any(tok in pl for tok in PRIORITY_PATH_TOKENS) else 1
            seq += 1
            heapq.heappush(queue, (prio, depth, seq, full, source_label))

        # Detect thin SPA dynamic shell on root page
        root_soup = BeautifulSoup(root_html, "html.parser") if root_html else None
        visible_root_text = root_soup.get_text(" ", strip=True) if root_soup else ""
        spa_dynamic_shell = bool(SPA_SHELL_RE.search(root_html)) or (
            len(visible_root_text) < 120 and len(root_html) > 200 and "<script" in root_html.lower()
        )

        # Seed depth-1 links & scripts from homepage
        root_links = self._extract_links_and_scripts(norm_root, root_html, discovered_scripts, script_page_map)
        for lk in root_links:
            _enqueue(lk, 1, norm_root)

        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=True,
            headers={"User-Agent": "AEGIS-V10-UrlFirst-BFS-Crawler/0.10"},
        ) as client:
            # 1. Passively parse robots.txt (Disallow paths & Sitemap URLs)
            sitemap_urls: list[str] = [f"{base_origin}/sitemap.xml"]
            try:
                rob = client.get(f"{base_origin}/robots.txt", timeout=4.0)
                if rob.status_code == 200 and "<!doctype html" not in rob.text[:400].lower():
                    for line in rob.text.splitlines():
                        clean_line = line.split("#", 1)[0].strip()
                        low_l = clean_line.lower()
                        if low_l.startswith("disallow:"):
                            dpath = clean_line.split(":", 1)[1].strip()
                            if dpath and dpath != "/" and dpath not in robots_disallowed:
                                robots_disallowed.append(dpath)
                        elif low_l.startswith("sitemap:"):
                            sm_u = clean_line.split(":", 1)[1].strip()
                            if sm_u and sm_u not in sitemap_urls:
                                sitemap_urls.append(sm_u)
            except httpx.HTTPError:
                pass

            # 2. Passively parse sitemap.xml AND <sitemapindex> (up to 3 child sitemaps, 50 URLs)
            visited_sitemaps: set[str] = set()
            sitemap_queue = list(sitemap_urls)
            while sitemap_queue and len(visited_sitemaps) < 4:
                sm_url = sitemap_queue.pop(0)
                if sm_url in visited_sitemaps:
                    continue
                visited_sitemaps.add(sm_url)
                try:
                    sm_resp = client.get(sm_url, timeout=4.0)
                    if sm_resp.status_code != 200:
                        continue
                    sm_txt = sm_resp.text[:250_000]
                    sm_low = sm_txt[:1000].lower()
                    if "<sitemapindex" in sm_low:
                        for child in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", sm_txt, flags=re.IGNORECASE)[:4]:
                            c_u = child.strip()
                            if (urlparse(c_u).hostname or "").lower() == base_host and c_u not in visited_sitemaps:
                                sitemap_queue.append(c_u)
                    elif "<urlset" in sm_low:
                        for loc in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", sm_txt, flags=re.IGNORECASE)[:50]:
                            _enqueue(loc.strip(), 1, f"sitemap:{sm_url}")
                except httpx.HTTPError:
                    continue

            # 3. True Multi-Depth Priority BFS Crawl up to max_pages
            while queue and len(crawled_urls) < self.max_pages:
                _, cur_depth, _, sub_url, src_label = heapq.heappop(queue)
                if sub_url in ledger:
                    continue
                try:
                    self.guardian.authorize(
                        contract=contract,
                        target=sub_url,
                        method="deep_website_observe",
                        capability_id=CAPABILITY_ID,
                        mode=OperationMode.MODE_B_DEEP_WEBSITE,
                        sandbox_localhost_only=sandbox_localhost_only,
                    )
                except ScopeViolationError as exc:
                    if "rate limit" in str(exc).lower():
                        ledger[sub_url] = UrlCoverageEntry(
                            url=sub_url,
                            status=UrlCoverageStatus.NOT_INSPECTED_BUDGET_LIMIT,
                            depth=cur_depth,
                            discovered_from=src_label,
                            reason="Batas rate-limit Scope Guardian tercapai; crawl dihentikan aman tanpa membuang temuan yang sudah dikumpulkan.",
                        )
                        break
                    raise
                try:
                    resp = client.get(sub_url)
                except httpx.HTTPError as exc:
                    ledger[sub_url] = UrlCoverageEntry(
                        url=sub_url,
                        status=UrlCoverageStatus.INACCESSIBLE_ERROR,
                        depth=cur_depth,
                        discovered_from=src_label,
                        reason=f"Gagal diakses ({type(exc).__name__}).",
                    )
                    continue

                if resp.status_code in {401, 403}:
                    ledger[sub_url] = UrlCoverageEntry(
                        url=sub_url,
                        status=UrlCoverageStatus.INACCESSIBLE_AUTH_REQUIRED,
                        http_status=resp.status_code,
                        depth=cur_depth,
                        discovered_from=src_label,
                        reason=f"Akses dibatasi/membutuhkan autentikasi (HTTP {resp.status_code}).",
                    )
                    component_relations.append(
                        ComponentRelation(
                            source_component=src_label,
                            relation_type="PAGE_LINKS_AUTH_SURFACE",
                            target_component=sub_url,
                            security_note=f"Mengembalikan HTTP {resp.status_code}; area pasca-login berstatus NOT ASSESSED.",
                        )
                    )
                    continue

                if resp.status_code >= 400:
                    ledger[sub_url] = UrlCoverageEntry(
                        url=sub_url,
                        status=UrlCoverageStatus.INACCESSIBLE_ERROR,
                        http_status=resp.status_code,
                        depth=cur_depth,
                        discovered_from=src_label,
                        reason=f"Server mengembalikan HTTP {resp.status_code}.",
                    )
                    # Also check 500/404 page bodies for OWASP A10:2025 stack trace leakage!
                    self._check_stack_trace(sub_url, resp.status_code, resp.text[:8000], seen_sub_ids, subpage_findings)
                    continue

                final_sub = _normalize_url(str(resp.url))
                if (urlparse(final_sub).hostname or "").lower() != base_host:
                    ledger[sub_url] = UrlCoverageEntry(
                        url=sub_url,
                        status=UrlCoverageStatus.OUT_OF_SCOPE,
                        http_status=resp.status_code,
                        depth=cur_depth,
                        discovered_from=src_label,
                        reason=f"Redirect lintas-domain ke `{final_sub}` (di luar cakupan same-origin).",
                    )
                    continue

                ctype = (resp.headers.get("content-type") or "").lower()
                if "html" not in ctype:
                    ledger[sub_url] = UrlCoverageEntry(
                        url=sub_url,
                        status=UrlCoverageStatus.SKIPPED_NON_HTML_OR_UNSAFE,
                        http_status=resp.status_code,
                        depth=cur_depth,
                        discovered_from=src_label,
                        reason=f"Konten non-HTML (`{ctype or 'unknown'}`).",
                    )
                    continue

                hdrs_low = {k.lower(): v for k, v in resp.headers.items()}
                set_cookies = resp.headers.get_list("set-cookie")
                h_pres, h_miss = _summarize_headers(hdrs_low)
                ledger[sub_url] = UrlCoverageEntry(
                    url=sub_url,
                    status=UrlCoverageStatus.INSPECTED,
                    http_status=resp.status_code,
                    depth=cur_depth,
                    discovered_from=src_label,
                    reason="Halaman HTML berhasil diinspeksi.",
                    security_headers_present=h_pres,
                    security_headers_missing=h_miss,
                    cookies_observed=len(set_cookies),
                )
                if final_sub not in crawled_urls:
                    crawled_urls.append(final_sub)

                sub_html = resp.text[:250_000]
                text_samples.append(sub_html[:2500])

                # True Multi-Depth BFS: extract AND enqueue links discovered on subpages!
                sub_links = self._extract_links_and_scripts(final_sub, sub_html, discovered_scripts, script_page_map)
                for lk in sub_links:
                    _enqueue(lk, cur_depth + 1, final_sub)

                # Evaluate subpage headers & cookies — aggregate affected_urls across ALL pages!
                for hf in self.header_auditor._evaluate_headers(final_sub, resp.status_code, hdrs_low, set_cookies):
                    base_key = "WEB-COOKIE-FLAGS" if hf.finding_id.startswith("WEB-COOKIE-FLAGS-") else hf.finding_id
                    affected_urls_by_class.setdefault(base_key, [])
                    if final_sub not in affected_urls_by_class[base_key]:
                        affected_urls_by_class[base_key].append(final_sub)
                    if base_key in seen_sub_ids or hf.finding_id in seen_sub_ids:
                        continue
                    seen_sub_ids.add(base_key)
                    seen_sub_ids.add(hf.finding_id)
                    subpage_findings.append(hf)

                # Inspect subpage DOM (plaintext password form, mixed content, external scripts without SRI)
                self._inspect_subpage_dom(final_sub, sub_html, base_host, seen_sub_ids, subpage_findings)

            # 4. Account explicitly for ALL remaining queued URLs that hit max_pages budget!
            while queue:
                _, rem_depth, _, rem_url, rem_src = heapq.heappop(queue)
                if rem_url not in ledger:
                    ledger[rem_url] = UrlCoverageEntry(
                        url=rem_url,
                        status=UrlCoverageStatus.NOT_INSPECTED_BUDGET_LIMIT,
                        depth=rem_depth,
                        discovered_from=rem_src,
                        reason=f"Belum diperiksa karena batas anggaran crawl (`max_pages={self.max_pages}`) tercapai.",
                    )

            # 5. OWASP A10:2025 Passive Error-Page Stack Trace Check (single benign 404 probe)
            probe_404_url = f"{base_origin}/.well-known/aegis-nonexistent-error-check"
            try:
                r404 = client.get(probe_404_url, timeout=4.0)
                if r404.status_code in {400, 404, 500}:
                    self._check_stack_trace(probe_404_url, r404.status_code, r404.text[:8000], seen_sub_ids, subpage_findings)
            except httpx.HTTPError:
                pass

        # 6. Cross-Page Security Header Drift Analysis (detect inconsistent hardening across routes!)
        inspected_entries = [e for e in ledger.values() if e.status == UrlCoverageStatus.INSPECTED]
        route_header_drift: list[str] = []
        if len(inspected_entries) >= 2:
            for hdr in ("content-security-policy", "x-frame-options", "x-content-type-options"):
                with_hdr = [e.url for e in inspected_entries if hdr in e.security_headers_present]
                without_hdr = [e.url for e in inspected_entries if hdr in e.security_headers_missing]
                if with_hdr and without_hdr:
                    drift_msg = (
                        f"Header `{hdr}` aktif pada {len(with_hdr)} halaman (mis. {with_hdr[0]}) "
                        f"tetapi ABSEN pada {len(without_hdr)} halaman lain (mis. {', '.join(without_hdr[:3])})."
                    )
                    route_header_drift.append(drift_msg)
                    component_relations.append(
                        ComponentRelation(
                            source_component=with_hdr[0],
                            relation_type="PAGE_CONFIG_DRIFT",
                            target_component=without_hdr[0],
                            security_note=drift_msg,
                        )
                    )
            if route_header_drift and "WEB-CONFIG-HEADER-DRIFT" not in seen_sub_ids:
                seen_sub_ids.add("WEB-CONFIG-HEADER-DRIFT")
                subpage_findings.append(
                    AegisFinding(
                        finding_id="WEB-CONFIG-HEADER-DRIFT",
                        title=f"Inkonsistensi Konfigurasi Security Header Antar-Halaman ({len(route_header_drift)} Drift Teramati)",
                        affected_component=f"{norm_root} ({len(inspected_entries)} halaman diperiksa)",
                        sanitized_evidence=" | ".join(route_header_drift),
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.95,
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-693",
                        cvss_score=5.3,
                        asvs_ref="OWASP ASVS 5.0 V3.4 / Top 10:2025 A02",
                        root_cause="Kebijakan security header diterapkan per-rute atau pada reverse proxy/edge tertentu saja sehingga sub-halaman lain (seperti login/legacy/checkout) tidak mewarisi proteksi yang sama.",
                        root_cause_category=RootCauseCategory.CONFIGURATION,
                        root_cause_certainty=RootCauseCertainty.PROVEN_OBSERVABLE,
                        user_impact="Pengguna tetap rentan terhadap XSS/clickjacking/MIME-sniffing pada rute yang kehilangan header pelindung meskipun halaman utama sudah terhardening.",
                        business_impact="Celah pada satu rute sensitif (mis. pembayaran/login) dapat meniadakan perlindungan yang sudah dipasang di halaman utama.",
                        remediation="Terapkan security headers secara terpusat di level global reverse proxy/CDN/edge middleware (`source: /**`) agar berlaku seragam pada seluruh rute, termasuk halaman error dan legacy.",
                        retest_plan="Jalankan ulang `aegis analyze` multi-halaman dan pastikan 0 drift pada seluruh rute yang diinspeksi.",
                        external_verification_boundary=(
                            "Drift terkonfirmasi pada halaman publik yang diinspeksi; konsistensi header pada rute yang belum diperiksa "
                            "atau rute pasca-login belum dapat dipastikan secara eksternal."
                        ),
                        affected_urls=[e.url for e in inspected_entries],
                        source_capability=CAPABILITY_ID,
                    )
                )

        # Build PAGE_LOADS_SCRIPT component relations
        for sc_url, pages in script_page_map.items():
            for pg in pages[:3]:
                component_relations.append(
                    ComponentRelation(
                        source_component=pg,
                        relation_type="PAGE_LOADS_SCRIPT",
                        target_component=sc_url,
                        security_note="Same-origin script bundle" if (urlparse(sc_url).hostname or "").lower() == base_host else "Third-party external script",
                    )
                )

        # Attach aggregated affected_urls to subpage findings
        enriched_subpage_findings: list[AegisFinding] = []
        for sf in subpage_findings:
            cls_key = "WEB-COOKIE-FLAGS" if sf.finding_id.startswith("WEB-COOKIE-FLAGS-") else sf.finding_id
            urls_hit = affected_urls_by_class.get(cls_key) or sf.affected_urls or [sf.affected_component]
            enriched_subpage_findings.append(sf.model_copy(update={"affected_urls": urls_hit[:20]}))

        # 7. Quantitative Completeness Self-Awareness Computation
        completeness = self._build_completeness_assessment(
            ledger=list(ledger.values()),
            spa_dynamic_shell=spa_dynamic_shell,
            waf_or_challenge=waf_or_challenge_detected,
            robots_disallowed=robots_disallowed,
        )

        context_label = _infer_website_context(crawled_urls, " ".join(text_samples))
        return {
            "website_context": context_label,
            "crawled_urls": crawled_urls,
            "url_coverage_ledger": list(ledger.values()),
            "completeness_assessment": completeness,
            "component_relations": component_relations[:80],
            "route_header_drift": route_header_drift,
            "robots_disallowed_paths": robots_disallowed[:25],
            "affected_urls_by_class": affected_urls_by_class,
            "script_urls": list(dict.fromkeys(discovered_scripts)),
            "findings": enriched_subpage_findings,
        }

    def _build_completeness_assessment(
        self,
        *,
        ledger: list[UrlCoverageEntry],
        spa_dynamic_shell: bool,
        waf_or_challenge: bool,
        robots_disallowed: list[str],
    ) -> CompletenessAssessment:
        inspected = sum(1 for e in ledger if e.status == UrlCoverageStatus.INSPECTED)
        uninsp_budget = sum(1 for e in ledger if e.status == UrlCoverageStatus.NOT_INSPECTED_BUDGET_LIMIT)
        uninsp_depth = sum(1 for e in ledger if e.status == UrlCoverageStatus.NOT_INSPECTED_DEPTH_LIMIT)
        inaccessible = sum(
            1 for e in ledger if e.status in {UrlCoverageStatus.INACCESSIBLE_AUTH_REQUIRED, UrlCoverageStatus.INACCESSIBLE_ERROR}
        )
        out_scope = sum(1 for e in ledger if e.status == UrlCoverageStatus.OUT_OF_SCOPE)
        skipped = sum(1 for e in ledger if e.status == UrlCoverageStatus.SKIPPED_NON_HTML_OR_UNSAFE)

        actionable = inspected + uninsp_budget + uninsp_depth + inaccessible
        ratio = round(inspected / actionable, 4) if actionable else 1.0

        reasons: list[str] = []
        next_actions: list[str] = []
        if waf_or_challenge:
            reasons.append("Terdeteksi WAF / anti-bot challenge yang membatasi akses halaman asli.")
            next_actions.append("Minta IP allowlist sementara dari klien atau jalankan audit pada lingkungan staging.")
        if uninsp_budget > 0:
            reasons.append(f"{uninsp_budget} URL same-origin ditemukan namun BELUM diperiksa karena batas `max_pages={self.max_pages}` atau pembatasan pagination.")
            next_actions.append(f"Naikkan `--max-pages` (saat ini {self.max_pages}) jika ingin memperluas cakupan halaman publik.")
        if uninsp_depth > 0:
            reasons.append(f"{uninsp_depth} URL berada lebih dalam dari `max_depth={self.max_depth}` sehingga belum diperiksa.")
            next_actions.append(f"Naikkan `--max-depth` (saat ini {self.max_depth}) untuk menelusuri rute lebih dalam.")
        if inaccessible > 0:
            reasons.append(f"{inaccessible} URL tidak dapat diakses (HTTP 401/403 butuh login, atau 404/5xx/error jaringan).")
            next_actions.append("Sediakan akun uji staging & kontrak Mode C untuk menilai area pasca-login (401/403).")
        if spa_dynamic_shell:
            reasons.append("Terdeteksi pola SPA thin HTML shell; rute yang hanya dibuat dinamis oleh JavaScript runtime mungkin tidak terlihat tanpa headless browser.")
            next_actions.append("Pertimbangkan tinjauan rute frontend/OpenAPI (Mode D) atau uji browser interaktif di staging.")
        if robots_disallowed:
            reasons.append(f"robots.txt mencantumkan {len(robots_disallowed)} path Disallow yang tidak dipaksa diakses tanpa otorisasi.")
        if not reasons:
            reasons.append(f"Seluruh {inspected} halaman publik same-origin yang ditemukan dari tautan/sitemap telah diperiksa; area pasca-login & backend tetap di luar jangkauan black-box pasif.")

        if waf_or_challenge or ratio < 0.50:
            level = "LIMITED_BY_BARRIER"
        elif uninsp_budget > 0 or uninsp_depth > 0 or inaccessible > 0 or spa_dynamic_shell:
            level = "PARTIAL_PUBLIC_SURFACE"
        else:
            level = "HIGH_PUBLIC_SURFACE"

        return CompletenessAssessment(
            completeness_level=level,
            coverage_ratio=ratio,
            discovered_total=len(ledger),
            inspected_count=inspected,
            uninspected_budget_count=uninsp_budget,
            uninspected_depth_count=uninsp_depth,
            inaccessible_count=inaccessible,
            out_of_scope_count=out_scope,
            skipped_count=skipped,
            spa_dynamic_shell_detected=spa_dynamic_shell,
            waf_or_challenge_detected=waf_or_challenge,
            reasons=reasons,
            next_actions_to_increase_coverage=next_actions,
        )

    def _check_stack_trace(
        self,
        url: str,
        status_code: int,
        body: str,
        seen_ids: set[str],
        findings: list[AegisFinding],
    ) -> None:
        if "WEB-ERROR-STACKTRACE-LEAK" in seen_ids or not body:
            return
        for trace_name, pat in STACK_TRACE_PATTERNS:
            m = pat.search(body)
            if m:
                seen_ids.add("WEB-ERROR-STACKTRACE-LEAK")
                snippet = self.sanitizer.sanitize(
                    body[max(0, m.start() - 30) : min(len(body), m.end() + 120)],
                    max_length=220,
                ).sanitized_text
                findings.append(
                    AegisFinding(
                        finding_id="WEB-ERROR-STACKTRACE-LEAK",
                        title=f"Kebocoran Stack Trace / Informasi Debug pada Halaman Error ({trace_name})",
                        affected_component=url,
                        sanitized_evidence=f"GET {url} -> HTTP {status_code}; pola `{trace_name}` teramati: {snippet}",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.95,
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-209",
                        cvss_score=5.3,
                        asvs_ref="OWASP Top 10:2025 A10 / ASVS 5.0 V16.1",
                        root_cause="Mode debug atau handler pengecualian (exception handler) menampilkan detail stack trace/framework/SQL langsung ke respons HTTP publik.",
                        root_cause_category=RootCauseCategory.CONFIGURATION,
                        root_cause_certainty=RootCauseCertainty.PROVEN_OBSERVABLE,
                        user_impact="Memberikan informasi struktur internal, versi library, atau query ke pihak eksternal untuk mempermudah serangan lanjutan.",
                        business_impact="Mempercepat pemetaan serangan terarah akibat terbukanya detail teknis lingkungan produksi.",
                        remediation="Nonaktifkan mode debug di produksi (`APP_DEBUG=false`, `DEBUG=False`, `NODE_ENV=production`) dan gunakan halaman error kustom generik sambil mencatat detail error hanya ke log server internal.",
                        retest_plan=f"Kirim GET pasif ke `{url}` dan pastikan respons error tidak menampilkan stack trace maupun nama kelas/SQL internal.",
                        external_verification_boundary=(
                            "Pemeriksaan eksternal memverifikasi kebocoran pesan error pada rute publik yang memicu error; "
                            "perilaku exception pada endpoint terautentikasi/mutasi belum dapat dipastikan tanpa pengujian lanjutan."
                        ),
                        affected_urls=[url],
                        source_capability=CAPABILITY_ID,
                    )
                )
                return

    @staticmethod
    def _extract_links_and_scripts(
        page_url: str,
        html: str,
        scripts_acc: list[str],
        script_page_map: dict[str, list[str]],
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
                script_page_map.setdefault(full_sc, [])
                if page_url not in script_page_map[full_sc]:
                    script_page_map[full_sc].append(page_url)
        for a in soup.find_all("a", href=True):
            href = str(a.get("href") or "").strip()
            if not href or href.startswith("#"):
                continue
            if href not in links:
                links.append(href)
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

        # 1. Plaintext password form on subpage (e.g. /login or /portal/billing/legacy-pay)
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
                            root_cause_certainty=RootCauseCertainty.PROVEN_OBSERVABLE,
                            user_impact="Kredensial password pengguna dapat disadap dalam bentuk teks polos di jaringan publik.",
                            business_impact="Risiko pengambilalihan akun pengguna dan kebocoran data pribadi.",
                            remediation="Layani seluruh rute autentikasi melalui HTTPS murni disertai redirect 301/308 dan header HSTS.",
                            retest_plan=f"Akses `{page_url}` dan verifikasi seluruh formulir login memakai `https://`.",
                            external_verification_boundary="Pemeriksaan pasif tidak mengirimkan kredensial ke formulir; mekanisme hashing password & lockout di backend tidak dapat diverifikasi secara eksternal.",
                            affected_urls=[page_url],
                            source_capability=CAPABILITY_ID,
                        )
                    )

        # 2. Mixed content or external CDN scripts without SRI on subpages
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
                    root_cause_certainty=RootCauseCertainty.PROVEN_OBSERVABLE,
                    user_impact="Skrip dapat dimodifikasi dalam perjalanan jaringan (MitM) di halaman sensitif.",
                    business_impact="Melemahkan proteksi HTTPS pada halaman aplikasi.",
                    remediation="Ubah seluruh referensi aset ke `https://` dan tambahkan CSP `upgrade-insecure-requests`.",
                    retest_plan=f"Periksa HTML `{page_url}` dan pastikan 0 skrip memakai `http://`.",
                    external_verification_boundary="Pemeriksaan pasif mengamati markup HTML respons server; aset yang dimuat dinamis pasca-login belum teramati.",
                    affected_urls=[page_url],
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
                    root_cause_certainty=RootCauseCertainty.PROVEN_OBSERVABLE,
                    user_impact="Jika CDN pihak ketiga dikompromikan, skrip tak sah dapat berjalan di browser pengguna.",
                    business_impact="Risiko serangan client-side supply chain pada halaman transaksi/login.",
                    remediation="Tambahkan `integrity=\"sha384-...\"` dan `crossorigin=\"anonymous\"` pada skrip pihak ketiga, atau self-host aset kritis.",
                    retest_plan=f"Periksa tag `<script>` pada `{page_url}` dan pastikan atribut `integrity` terpasang.",
                    external_verification_boundary="Pemeriksaan eksternal tidak dapat menilai kontrol keamanan internal penyedia CDN pihak ketiga.",
                    affected_urls=[page_url],
                    source_capability=CAPABILITY_ID,
                )
            )
