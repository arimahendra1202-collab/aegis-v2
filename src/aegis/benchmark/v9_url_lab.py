"""AEGIS V9 URL-First Black-Box External Security Posture Benchmark Laboratory.

Strictly tests AEGIS with ONLY a URL as input (NO source code, NO database access, NO SSH, NO admin account, NO contract):
- Proves measurable gain of V9 URL-First Deep Black-Box (Multi-Page Crawl + JS Bundle Secret/SourceMap/BaaS +
  A10:2025 Stack Trace Leak + DNS SPF Lookup Depth + Dangling CNAME) over V8 Single-Page URL-Only!
- Proves 0 False Positives on a clean hardened multi-page URL target!
- Proves QA-15 Anti-Backend-Fabrication catches fabricated internal backend claims in black-box mode!
- Verifies all findings answer all 8 required deep external root-cause questions (including external uncertainty boundary)!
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

from pydantic import BaseModel, Field

from aegis.auditors.passive_intel import count_spf_mechanisms_static, evaluate_dangling_cnames
from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.models import AegisFinding, ConfidenceCalibration, FindingStatus, Severity
from aegis.orchestration.engine import AegisOrchestrator


class V9UrlFirstBenchmarkReport(BaseModel):
    run_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    # V8 Single-Page URL-Only vs V9 Deep URL-First Black-Box comparison (strictly URL input only!)
    v8_single_page_findings_count: int
    v9_url_first_findings_count: int
    additional_url_only_findings_discovered: int
    discovered_finding_ids: list[str] = Field(default_factory=list)
    crawled_pages_count: int
    js_bundles_inspected_count: int
    sourcemaps_detected_count: int
    website_context_inferred: str
    # Clean hardened URL True-Negative verification
    clean_hardened_non_info_findings: int
    # Section 4: 8-Question Deep Root Cause & QA-15 Anti-Backend-Fabrication
    all_findings_have_external_boundary: bool
    qa_15_passed_on_real_run: bool
    qa_15_caught_fabricated_backend_trap: bool
    # DNS EASM checks (SPF > 10 lookup & Dangling CNAME)
    spf_lookup_limit_detected: bool
    dangling_cname_takeover_detected: bool
    # Resource efficiency
    tokens_used: int
    estimated_cost_usd: float
    total_duration_ms: float
    peak_memory_mb: float


class _RealisticMultiPageBlackBoxHandler(http.server.BaseHTTPRequestHandler):
    """Realistic multi-page e-commerce/account website where critical weaknesses hide on subpages & JS bundles!"""

    server_version = "Vercel"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"User-agent: *\nAllow: /\nSitemap: /sitemap.xml\n")
            return
        if self.path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Contact: mailto:security@shop.example.test\nExpires: 2028-01-01T00:00:00Z\n")
            return
        if self.path == "/sitemap.xml":
            host = self.headers.get("Host", "127.0.0.1")
            xml = (
                f'<?xml version="1.0" encoding="UTF-8"?><urlset>'
                f"<url><loc>http://{host}/login</loc></url>"
                f"<url><loc>http://{host}/checkout</loc></url>"
                f"</urlset>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(xml.encode("utf-8"))
            return
        if self.path == "/static/app.bundle.js":
            # Synthetic public JS bundle with leaked Stripe live key, Firebase config, localStorage JWT, API route & sourcemap!
            synth_stripe = "sk_live_" + "synthetic9988776655443322"
            js = (
                f'const cfg = {{ apiKey: "{synth_stripe}" }};\n'
                'const firebaseConfig = { projectId: "demo-shop-99", authDomain: "demo-shop.firebaseapp.com" };\n'
                'fetch("/api/v1/orders");\n'
                'localStorage.setItem("access_token", "demo");\n'
                "//# sourceMappingURL=app.bundle.js.map\n"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(js.encode("utf-8"))
            return
        if self.path == "/static/app.bundle.js.map":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"version":3,"sources":["src/pages/checkout.tsx","src/lib/auth.ts"],"mappings":"AAAA"}')
            return
        if self.path == "/login":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "portal_session=synthetic_login_tok_445566; Path=/")
            self.end_headers()
            self.wfile.write(
                b'<!doctype html><html><head><title>Login Portal</title></head><body>'
                b'<h1>Masuk Akun</h1><form action="/login" method="post"><input type="password" name="pw"></form>'
                b"</body></html>"
            )
            return
        if self.path == "/checkout":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b'<!doctype html><html><head><title>Checkout Toko</title>'
                b'<script src="https://cdn.partner.invalid/pay-widget.js"></script>'
                b"</head><body><h1>Keranjang &amp; Checkout Produk</h1></body></html>"
            )
            return
        if self.path == "/.well-known/aegis-nonexistent-error-check":
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Traceback (most recent call last):\n  File \"app.py\", line 42\nSQLSTATE[42S02]: Base table not found\n")
            return
        # Homepage `/` is relatively hardened on headers (so V8 single-page scan misses subpage & JS flaws!)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.end_headers()
        self.wfile.write(
            b'<!doctype html><html><head><title>Toko Online Demo</title>'
            b'<script src="/static/app.bundle.js"></script>'
            b'</head><body><h1>Selamat Datang di Toko Online</h1>'
            b'<a href="/login">Masuk</a> <a href="/checkout">Checkout Produk</a>'
            b"</body></html>"
        )

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _CleanHardenedUrlHandler(http.server.BaseHTTPRequestHandler):
    """Clean hardened multi-page website serving as URL-First True Negative benchmark."""

    server_version = "Caddy"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Contact: mailto:security@clean.example.test\nExpires: 2028-01-01T00:00:00Z\n")
            return
        if self.path == "/.well-known/aegis-nonexistent-error-check":
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")
            return
        if self.path == "/static/clean.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b'console.info("clean frontend bundle");\n')
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Set-Cookie", "sid=clean_tok; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(
            b'<!doctype html><html><head><title>Clean Site</title><script src="/static/clean.js"></script></head>'
            b'<body><h1>Clean Hardened Site</h1><a href="/about">About</a></body></html>'
        )

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class V9UrlFirstBenchmarkLab:
    """Runs objective URL-Only Black-Box Benchmark comparing V8 single-page vs V9 URL-First Deep Intelligence."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or Path.cwd()).resolve()

    def run(self) -> V9UrlFirstBenchmarkReport:
        tracemalloc.start()
        t0 = time.perf_counter()

        vuln_srv = socketserver.TCPServer(("127.0.0.1", 0), _RealisticMultiPageBlackBoxHandler)
        vuln_port = vuln_srv.server_address[1]
        threading.Thread(target=vuln_srv.serve_forever, daemon=True).start()

        clean_srv = socketserver.TCPServer(("127.0.0.1", 0), _CleanHardenedUrlHandler)
        clean_port = clean_srv.server_address[1]
        threading.Thread(target=clean_srv.serve_forever, daemon=True).start()

        try:
            with tempfile.TemporaryDirectory(prefix="aegis_v9_url_lab_") as tmp:
                tmp_root = Path(tmp)
                for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
                    (tmp_root / reg).write_text((self.root_dir / reg).read_text(encoding="utf-8"), encoding="utf-8")

                orch = AegisOrchestrator(tmp_root)
                target_url = f"http://127.0.0.1:{vuln_port}/"

                # 1. Baseline V8 Single-Page URL-Only (deep_url_crawl=False) — NO source code, NO contract!
                from aegis.auditors.deep_website import DeepWebsiteAnalyzer

                _, v8_raw_findings = DeepWebsiteAnalyzer(orch.guardian).analyze_url(
                    target_url,
                    contract=None,
                    sandbox_localhost_only=True,
                    deep_url_crawl=False,
                )

                # 2. Full V9 URL-First Black-Box Pipeline (ONLY URL provided — NO source code, NO contract!)
                v9_out = orch.run_website_intelligence(
                    target_url,
                    contract=None,
                    output_dir=tmp_root / "reports_v9",
                    query_dns=False,
                    query_ct=False,
                    dual_reports=True,
                    sandbox_localhost_only=True,
                )
                v9_findings: list[AegisFinding] = list(v9_out["findings"])
                prof = v9_out.get("website_profile") or {}
                qa = v9_out.get("qa_result") or {}

                # 3. Clean Hardened Multi-Page URL (True Negative check!)
                clean_out = orch.run_website_intelligence(
                    f"http://127.0.0.1:{clean_port}/",
                    contract=None,
                    output_dir=tmp_root / "reports_clean",
                    query_dns=False,
                    query_ct=False,
                    dual_reports=False,
                    sandbox_localhost_only=True,
                )
                clean_non_info = sum(1 for f in clean_out["findings"] if f.severity != Severity.INFO)

                # 4. QA-15 Anti-Backend-Fabrication Trap Test
                fabricated = AegisFinding(
                    finding_id="TRAP-FABRICATED-BACKEND",
                    title="CSP Missing",
                    affected_component=target_url,
                    sanitized_evidence="Header CSP tidak ditemukan pada respons GET.",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.92,
                    confidence_calibration=ConfidenceCalibration(
                        evidence_type="DIRECT",
                        base_score=0.9,
                        corroboration_bonus=0.04,
                        false_positive_penalty=0.02,
                        calibrated_score=0.92,
                        rationale="ok",
                    ),
                    severity=Severity.MEDIUM,
                    cvss_score=4.2,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    root_cause="Akar penyebab berada pada /var/www/app/controllers/AuthController.php dan tabel database users tidak terenkripsi.",
                    source_capability="cap.audit.deep_website_analysis",
                )
                qa_trap = ReportQualityAssuranceGate().review(
                    findings=[fabricated],
                    modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
                    technical_md="TIDAK mengklaim\nTRAP-FABRICATED-BACKEND",
                )
                qa15_caught = any(i.check_id == "QA-15-ANTI-BACKEND-FABRICATION" for i in qa_trap.issues)

                # 5. DNS EASM checks (SPF > 10 lookup limit & Dangling CNAME)
                heavy_spf = "v=spf1 " + " ".join(f"include:mail{i}.example.test" for i in range(1, 13)) + " ~all"
                spf_cnt, _ = count_spf_mechanisms_static(heavy_spf)
                dangling_list, dangling_findings = evaluate_dangling_cnames(
                    {"promo.client.test": ("old-promo-bucket.s3.amazonaws.com", False)}
                )

                _, peak_bytes = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                peak_mb = round(peak_bytes / (1024 * 1024), 2)

                return V9UrlFirstBenchmarkReport(
                    run_id=f"bench-v9-url-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}",
                    v8_single_page_findings_count=len(v8_raw_findings),
                    v9_url_first_findings_count=len(v9_findings),
                    additional_url_only_findings_discovered=max(0, len(v9_findings) - len(v8_raw_findings)),
                    discovered_finding_ids=sorted(f.finding_id for f in v9_findings),
                    crawled_pages_count=len(prof.get("crawled_urls") or []),
                    js_bundles_inspected_count=len(prof.get("js_bundles_inspected") or []),
                    sourcemaps_detected_count=len(prof.get("exposed_sourcemaps") or []),
                    website_context_inferred=str(prof.get("website_context") or ""),
                    clean_hardened_non_info_findings=clean_non_info,
                    all_findings_have_external_boundary=all(
                        bool((f.external_verification_boundary or "").strip()) for f in v9_findings
                    ),
                    qa_15_passed_on_real_run=bool(qa.get("passed")) and int(qa.get("checks_run", 0)) == 15,
                    qa_15_caught_fabricated_backend_trap=qa15_caught,
                    spf_lookup_limit_detected=spf_cnt > 10,
                    dangling_cname_takeover_detected=bool(dangling_list) and len(dangling_findings) == 1,
                    tokens_used=0,
                    estimated_cost_usd=0.0,
                    total_duration_ms=elapsed_ms,
                    peak_memory_mb=peak_mb,
                )
        finally:
            vuln_srv.shutdown()
            vuln_srv.server_close()
            clean_srv.shutdown()
            clean_srv.server_close()
            if tracemalloc.is_tracing():
                tracemalloc.stop()
