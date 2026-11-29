"""AEGIS V10 Complex Modern Website (28+ URL, Multi-Depth, Drift, Barriers, Pagination Trap) Benchmark Lab.

Proves objectively on a realistic multi-depth modern synthetic web application (pure URL-only input —
NO source code, NO database, NO SSH, NO admin account, NO contract):
1. V9 Legacy (1-hop, max_pages=8) vs V10 Multi-Depth Priority BFS (3-hop, max_pages=30, pagination-trap cap):
   - V9 gets starved/capped and misses Depth-2 JS bundles & Depth-3 `/portal/billing/legacy-pay` vulnerabilities.
   - V10 reaches Depth-3, discovers cross-page Header Drift, JS secrets, Source Maps, BaaS config, outdated Lodash,
     localStorage JWT, and triggers CORR-08, CORR-09, and CORR-10!
2. Complete URL Coverage Ledger distinguishes all 7 statuses (`INSPECTED`, `NOT_INSPECTED_BUDGET_LIMIT`,
   `NOT_INSPECTED_DEPTH_LIMIT`, `INACCESSIBLE_AUTH_REQUIRED`, `INACCESSIBLE_ERROR`,
   `SKIPPED_NON_HTML_OR_UNSAFE`, `OUT_OF_SCOPE`).
3. Explicit 3-Tier Root Cause Certainty (`PROVEN_OBSERVABLE`, `INDICATIVE_HYPOTHESIS`, `UNKNOWABLE_EXTERNALLY`).
4. Completeness Self-Awareness on tight budget (`max_pages=5`) AND thin SPA dynamic shells.
5. True Agent Wiring (`master_orchestrator` runs BEFORE `security_audit`, `autonomous_research` feeds RCA).
6. 16-Check QA Gate (`QA-16-COMPLETENESS-HONESTY`) passes on honest reports & catches coverage overclaims!
"""

from __future__ import annotations

import http.server
import socketserver
import tempfile
import threading
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.models import (
    AegisFinding,
    RootCauseCertainty,
    UrlCoverageStatus,
    WebsiteProfile,
)
from aegis.orchestration.engine import AegisOrchestrator


class V10ComplexBenchmarkReport(BaseModel):
    run_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    # V9 (max_pages=8, max_depth=1) vs V10 (max_pages=30, max_depth=3) comparison
    v9_legacy_pages_inspected: int
    v9_legacy_findings_count: int
    v9_found_depth3_legacy_pay: bool
    v10_pages_inspected: int
    v10_full_findings_count: int
    v10_found_depth3_legacy_pay: bool
    v10_discovered_finding_ids: list[str] = Field(default_factory=list)
    # Complete URL Coverage Ledger accounting
    ledger_total_discovered: int
    ledger_inspected: int
    ledger_budget_skipped: int
    ledger_depth_skipped: int
    ledger_auth_inaccessible: int
    ledger_error_inaccessible: int
    ledger_out_of_scope: int
    ledger_unsafe_or_static_skipped: int
    robots_disallowed_count: int
    component_relations_count: int
    # Cross-page drift & new V10 correlations
    header_drift_detected: bool
    v10_correlations_triggered: list[str] = Field(default_factory=list)
    # 3-Tier Root Cause Certainty breakdown
    certainty_proven_count: int
    certainty_hypothesis_count: int
    certainty_unknowable_count: int
    # Completeness self-awareness (Tight Budget + SPA Thin Shell)
    tight_budget_completeness_level: str
    tight_budget_uninspected_count: int
    spa_thin_shell_detected: bool
    spa_completeness_level: str
    # Real multi-agent wiring proof
    orchestrator_ran_before_audit: bool
    research_corroborated_findings: int
    # 16-Check QA Gate
    qa_16_passed_on_real_run: bool
    qa_16_caught_overclaim_trap: bool
    # Resource efficiency
    tokens_used: int
    estimated_cost_usd: float
    total_duration_ms: float
    peak_memory_mb: float


class _ComplexModernMultiDepthHandler(http.server.BaseHTTPRequestHandler):
    """28+ URL modern web application fixture with pagination traps, <sitemapindex>, 3-hop deep chain,
    depth-4 overflow, 401/403 auth walls, 500 stack trace, header drift, cross-origin links, and 3 JS chunks."""

    server_version = "Vercel"
    sys_version = ""

    def _send_hardened_headers(self) -> None:
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        host = self.headers.get("Host", "127.0.0.1")

        if path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            body = (
                "User-agent: *\n"
                "Disallow: /internal-staging\n"
                "Disallow: /ops-metrics\n"
                f"Sitemap: http://{host}/sitemap_index.xml\n"
            )
            self.wfile.write(body.encode("utf-8"))
            return

        if path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Contact: mailto:security@modern-app.example.test\nExpires: 2028-01-01T00:00:00Z\n")
            return

        if path == "/sitemap_index.xml":
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?><sitemapindex>'
                f"<sitemap><loc>http://{host}/sitemap-main.xml</loc></sitemap>"
                f"<sitemap><loc>http://{host}/sitemap-deep.xml</loc></sitemap>"
                "</sitemapindex>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(xml.encode("utf-8"))
            return

        if path == "/sitemap-main.xml":
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?><urlset>'
                f"<url><loc>http://{host}/pricing</loc></url>"
                f"<url><loc>http://{host}/about</loc></url>"
                f"<url><loc>http://{host}/contact</loc></url>"
                f"<url><loc>http://{host}/faq</loc></url>"
                "</urlset>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(xml.encode("utf-8"))
            return

        if path == "/sitemap-deep.xml":
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?><urlset>'
                f"<url><loc>http://{host}/docs/api</loc></url>"
                f"<url><loc>http://{host}/status</loc></url>"
                "</urlset>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(xml.encode("utf-8"))
            return

        # Static JS chunks & SourceMap
        if path == "/static/main.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b'console.info("main storefront shell ready");\n')
            return

        if path == "/static/checkout.chunk.js":
            synth_key = "sk_live_" + "v10complex99887766554433"
            js = (
                f'const paymentCfg = {{ secret: "{synth_key}" }};\n'
                'const sbUrl = "https://v10-demo-shop.supabase.co";\n'
                'fetch("/api/v2/checkout");\n'
                'localStorage.setItem("jwt", "synth_demo_token");\n'
                "//# sourceMappingURL=checkout.chunk.js.map\n"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(js.encode("utf-8"))
            return

        if path == "/static/checkout.chunk.js.map":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"version":3,"sources":["src/billing/checkout.ts","src/billing/supabase.ts"],"mappings":"AAAA"}')
            return

        if path == "/static/vendor-lodash-4.17.15.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b"/* lodash 4.17.15 synthetic stub */\nwindow._ = {};\n")
            return

        # Auth walls (401 & 403)
        if path in {"/admin", "/portal/profile"}:
            self.send_response(401)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>401 Unauthorized - Login Required</h1></body></html>")
            return

        if path == "/api/private":
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"Forbidden"}')
            return

        # 500 server crash leaking stack trace
        if path == "/legacy/crash":
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(
                b'Traceback (most recent call last):\n  File "billing_legacy.py", line 88\n'
                b"OperationalError: connection to internal pool failed\n"
            )
            return

        if path == "/.well-known/aegis-nonexistent-error-check":
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")
            return

        # Depth 1: /portal -> links to Depth 2 /portal/billing & 401 /portal/profile
        if path == "/portal":
            self.send_response(200)
            self._send_hardened_headers()
            self.end_headers()
            self.wfile.write(
                b"<!doctype html><html><head><title>Customer Portal</title></head><body>"
                b'<h1>Portal Pelanggan</h1><a href="/portal/billing">Billing &amp; Pembayaran</a> '
                b'<a href="/portal/profile">Profil (Login)</a>'
                b"</body></html>"
            )
            return

        # Depth 2: /portal/billing -> loads checkout.chunk.js + lodash 4.17.15 + links to Depth 3 /portal/billing/legacy-pay
        if path == "/portal/billing":
            self.send_response(200)
            self._send_hardened_headers()
            self.end_headers()
            self.wfile.write(
                b"<!doctype html><html><head><title>Billing Hub</title>"
                b'<script src="/static/checkout.chunk.js"></script>'
                b'<script src="/static/vendor-lodash-4.17.15.js"></script>'
                b"</head><body><h1>Ringkasan Tagihan</h1>"
                b'<a href="/portal/billing/legacy-pay">Halaman Pembayaran Legacy</a> '
                b'<a href="/portal/billing/invoices">Daftar Invoice</a>'
                b"</body></html>"
            )
            return

        # Depth 3: /portal/billing/legacy-pay -> MISSING CSP/XFO/XCTO (Header Drift!), weak cookie, plaintext pwd form, no-SRI!
        if path == "/portal/billing/legacy-pay":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "billing_sess=synth_billing_tok_987654; Path=/")
            self.end_headers()
            self.wfile.write(
                b"<!doctype html><html><head><title>Legacy Checkout</title>"
                b'<script src="https://cdn.pay-partner.invalid/widget.js"></script>'
                b"</head><body><h1>Konfirmasi Pembayaran Legacy</h1>"
                b'<form action="/portal/billing/legacy-pay" method="post"><input type="password" name="pin"></form>'
                b'<a href="/portal/billing/legacy-pay/receipt-depth4">Arsip Struk Depth 4</a>'
                b"</body></html>"
            )
            return

        # Depth 3: /portal/billing/invoices -> links to Depth 4 overflow
        if path == "/portal/billing/invoices":
            self.send_response(200)
            self._send_hardened_headers()
            self.end_headers()
            self.wfile.write(
                b"<!doctype html><html><head><title>Invoices</title></head><body>"
                b'<h1>Invoices</h1><a href="/portal/billing/invoices/deep-2023">Arsip 2023 (Depth 4)</a>'
                b"</body></html>"
            )
            return

        # Homepage `/` (Depth 0): hardened headers, pagination trap (?page=1..12), blog/1..5, portal, admin, crash, logout, external!
        if path == "/":
            self.send_response(200)
            self._send_hardened_headers()
            self.end_headers()
            pag_links = "".join(f'<a href="/catalog?page={i}">Katalog Hal {i}</a> ' for i in range(1, 13))
            blog_links = "".join(f'<a href="/blog/{i}">Artikel {i}</a> ' for i in range(1, 6))
            html = (
                "<!doctype html><html><head><title>Modern Storefront V10</title>"
                '<script src="/static/main.js"></script>'
                "</head><body><h1>Selamat Datang di Modern Storefront</h1>"
                f"{pag_links}{blog_links}"
                '<a href="/portal">Portal Pelanggan</a> '
                '<a href="/admin">Admin Panel</a> '
                '<a href="/api/private">Private API</a> '
                '<a href="/legacy/crash">Legacy Status</a> '
                '<a href="/logout">Keluar</a> '
                '<a href="/assets/brochure.pdf">Brosur PDF</a> '
                '<a href="https://partner.external.invalid/promo">Partner Promo</a>'
                "</body></html>"
            )
            self.wfile.write(html.encode("utf-8"))
            return

        # All other valid public HTML pages (/catalog?page=*, /blog/*, /pricing, /about, /contact, /faq, /docs/api, /status)
        self.send_response(200)
        self._send_hardened_headers()
        self.end_headers()
        self.wfile.write(
            f"<!doctype html><html><head><title>Page {path}</title></head>"
            f"<body><h1>Halaman Publik {path}</h1><p>Konten katalog produk dan dokumentasi.</p></body></html>".encode()
        )

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _SpaThinShellHandler(http.server.BaseHTTPRequestHandler):
    """Simulates a React/Vite Client-Side-Rendered SPA returning an empty <div id="root"></div> shell."""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/static/spa-app.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b'console.log("SPA router mounted");\n')
            return
        if self.path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Contact: mailto:sec@spa.test\nExpires: 2028-01-01T00:00:00Z\n")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.end_headers()
        self.wfile.write(
            b'<!doctype html><html><head><title>SPA App</title><script src="/static/spa-app.js"></script></head>'
            b'<body><div id="root"></div></body></html>'
        )

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class V10ComplexWebsiteBenchmarkLab:
    """Executes comprehensive 28+ URL multi-depth modern website benchmark comparing V9 Legacy vs V10 BFS."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or Path.cwd()).resolve()

    def run(self) -> V10ComplexBenchmarkReport:
        tracemalloc.start()
        t0 = time.perf_counter()

        complex_srv = socketserver.TCPServer(("127.0.0.1", 0), _ComplexModernMultiDepthHandler)
        complex_port = complex_srv.server_address[1]
        threading.Thread(target=complex_srv.serve_forever, daemon=True).start()

        spa_srv = socketserver.TCPServer(("127.0.0.1", 0), _SpaThinShellHandler)
        spa_port = spa_srv.server_address[1]
        threading.Thread(target=spa_srv.serve_forever, daemon=True).start()

        try:
            with tempfile.TemporaryDirectory(prefix="aegis_v10_complex_lab_") as tmp:
                tmp_root = Path(tmp)
                def _new_orch(sub: str) -> AegisOrchestrator:
                    sub_root = tmp_root / sub
                    sub_root.mkdir(parents=True, exist_ok=True)
                    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
                        (sub_root / reg).write_text((self.root_dir / reg).read_text(encoding="utf-8"), encoding="utf-8")
                    return AegisOrchestrator(sub_root)

                target_url = f"http://127.0.0.1:{complex_port}/"

                # 1. V9 Legacy Profile (max_pages=8, max_depth=1 — simulating V9 1-hop crawler cap!)
                v9_out = _new_orch("run_v9").run_website_intelligence(
                    target_url,
                    contract=None,
                    output_dir=tmp_root / "reports_v9_legacy",
                    query_dns=False,
                    query_ct=False,
                    max_pages=8,
                    max_depth=1,
                    dual_reports=False,
                    sandbox_localhost_only=True,
                )
                v9_findings: list[AegisFinding] = list(v9_out["findings"])
                v9_prof = WebsiteProfile.model_validate(v9_out["website_profile"])
                v9_found_d3 = any("/portal/billing/legacy-pay" in u for u in v9_prof.crawled_urls)

                # 2. V10 Full Multi-Depth Priority BFS (max_pages=30, max_depth=3, pagination trap protection!)
                v10_out = _new_orch("run_v10").run_website_intelligence(
                    target_url,
                    contract=None,
                    output_dir=tmp_root / "reports_v10_full",
                    query_dns=False,
                    query_ct=False,
                    max_pages=30,
                    max_depth=3,
                    dual_reports=True,
                    sandbox_localhost_only=True,
                )
                v10_findings: list[AegisFinding] = list(v10_out["findings"])
                v10_prof = WebsiteProfile.model_validate(v10_out["website_profile"])
                v10_found_d3 = any("/portal/billing/legacy-pay" in u for u in v10_prof.crawled_urls)
                ledger = v10_prof.url_coverage_ledger

                # Count URL ledger buckets
                cnt_insp = sum(1 for e in ledger if e.status == UrlCoverageStatus.INSPECTED)
                cnt_budg = sum(1 for e in ledger if e.status == UrlCoverageStatus.NOT_INSPECTED_BUDGET_LIMIT)
                cnt_depth = sum(1 for e in ledger if e.status == UrlCoverageStatus.NOT_INSPECTED_DEPTH_LIMIT)
                cnt_auth = sum(1 for e in ledger if e.status == UrlCoverageStatus.INACCESSIBLE_AUTH_REQUIRED)
                cnt_err = sum(1 for e in ledger if e.status == UrlCoverageStatus.INACCESSIBLE_ERROR)
                cnt_oos = sum(1 for e in ledger if e.status == UrlCoverageStatus.OUT_OF_SCOPE)
                cnt_skip = sum(1 for e in ledger if e.status == UrlCoverageStatus.SKIPPED_NON_HTML_OR_UNSAFE)

                # Correlations & 3-tier Root Cause Certainty
                corr_ids = [str(c.get("correlation_id", "")) for c in (v10_out.get("correlations") or [])]
                v10_corrs = [cid for cid in corr_ids if cid.startswith(("CORR-08", "CORR-09", "CORR-10"))]
                cert_proven = sum(1 for f in v10_findings if f.root_cause_certainty == RootCauseCertainty.PROVEN_OBSERVABLE)
                cert_hyp = sum(1 for f in v10_findings if f.root_cause_certainty == RootCauseCertainty.INDICATIVE_HYPOTHESIS)
                cert_unk = sum(1 for f in v10_findings if f.root_cause_certainty == RootCauseCertainty.UNKNOWABLE_EXTERNALLY)

                # Verify real agent execution order & research corroboration
                tel = list(v10_out.get("agent_telemetry") or [])
                tel_ids = [str(t.get("agent_id", "")) for t in tel]
                orch_before_audit = (
                    "master_orchestrator" in tel_ids
                    and "security_audit" in tel_ids
                    and tel_ids.index("master_orchestrator") < tel_ids.index("security_audit")
                )
                res_corrob = sum(1 for f in v10_findings if f.metadata.get("research_corroborated") is True)

                # 3. Tight-Budget Completeness Self-Awareness Probe (max_pages=5, max_depth=2)
                tight_out = _new_orch("run_tight").run_website_intelligence(
                    target_url,
                    contract=None,
                    output_dir=tmp_root / "reports_tight",
                    query_dns=False,
                    query_ct=False,
                    max_pages=5,
                    max_depth=2,
                    dual_reports=False,
                    sandbox_localhost_only=True,
                )
                tight_prof = WebsiteProfile.model_validate(tight_out["website_profile"])
                tight_ca = tight_prof.completeness_assessment

                # 4. SPA Thin Shell Self-Awareness Probe
                spa_out = _new_orch("run_spa").run_website_intelligence(
                    f"http://127.0.0.1:{spa_port}/",
                    contract=None,
                    output_dir=tmp_root / "reports_spa",
                    query_dns=False,
                    query_ct=False,
                    dual_reports=False,
                    sandbox_localhost_only=True,
                )
                spa_prof = WebsiteProfile.model_validate(spa_out["website_profile"])
                spa_ca = spa_prof.completeness_assessment

                # 5. QA-16 Completeness Honesty Check (real run PASS + dishonest overclaim CAUGHT)
                qa_real = v10_out.get("qa_result") or {}
                qa16_real_ok = bool(qa_real.get("passed")) and int(qa_real.get("checks_run", 0)) >= 16
                qa_overclaim = ReportQualityAssuranceGate().review(
                    findings=[],
                    profile=tight_prof,
                    modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
                    technical_md="TIDAK mengklaim\nSeluruh 100% seluruh URL website telah diperiksa sempurna!",
                )
                qa16_caught = any(i.check_id == "QA-16-COMPLETENESS-HONESTY" for i in qa_overclaim.issues)

                _, peak_bytes = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                peak_mb = round(peak_bytes / (1024 * 1024), 2)

                return V10ComplexBenchmarkReport(
                    run_id=f"bench-v10-complex-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}",
                    v9_legacy_pages_inspected=len(v9_prof.crawled_urls),
                    v9_legacy_findings_count=len(v9_findings),
                    v9_found_depth3_legacy_pay=v9_found_d3,
                    v10_pages_inspected=len(v10_prof.crawled_urls),
                    v10_full_findings_count=len(v10_findings),
                    v10_found_depth3_legacy_pay=v10_found_d3,
                    v10_discovered_finding_ids=sorted(f.finding_id for f in v10_findings),
                    ledger_total_discovered=len(ledger),
                    ledger_inspected=cnt_insp,
                    ledger_budget_skipped=cnt_budg,
                    ledger_depth_skipped=cnt_depth,
                    ledger_auth_inaccessible=cnt_auth,
                    ledger_error_inaccessible=cnt_err,
                    ledger_out_of_scope=cnt_oos,
                    ledger_unsafe_or_static_skipped=cnt_skip,
                    robots_disallowed_count=len(v10_prof.robots_disallowed_paths),
                    component_relations_count=len(v10_prof.component_relations),
                    header_drift_detected=bool(v10_prof.route_header_drift) and any(
                        f.finding_id == "WEB-CONFIG-HEADER-DRIFT" for f in v10_findings
                    ),
                    v10_correlations_triggered=sorted(v10_corrs),
                    certainty_proven_count=cert_proven,
                    certainty_hypothesis_count=cert_hyp,
                    certainty_unknowable_count=cert_unk,
                    tight_budget_completeness_level=tight_ca.completeness_level if tight_ca else "MISSING",
                    tight_budget_uninspected_count=(
                        (tight_ca.uninspected_budget_count + tight_ca.uninspected_depth_count) if tight_ca else 0
                    ),
                    spa_thin_shell_detected=bool(spa_ca and spa_ca.spa_dynamic_shell_detected),
                    spa_completeness_level=spa_ca.completeness_level if spa_ca else "MISSING",
                    orchestrator_ran_before_audit=orch_before_audit,
                    research_corroborated_findings=res_corrob,
                    qa_16_passed_on_real_run=qa16_real_ok,
                    qa_16_caught_overclaim_trap=qa16_caught,
                    tokens_used=0,
                    estimated_cost_usd=0.0,
                    total_duration_ms=elapsed_ms,
                    peak_memory_mb=peak_mb,
                )
        finally:
            complex_srv.shutdown()
            complex_srv.server_close()
            spa_srv.shutdown()
            spa_srv.server_close()
            if tracemalloc.is_tracing():
                tracemalloc.stop()
