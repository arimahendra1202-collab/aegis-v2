"""AEGIS V9 URL-First Black-Box External Security Posture Tests:
- Pure URL-only input (zero source code, zero DB/SSH/admin access, zero contract)
- Same-Origin Multi-Page Crawler + Site Context Profiler + A10:2025 Stack Trace Leakage
- Public JS Bundle Secret Redaction + Production Source Map (.js.map) + BaaS Advisory + Outdated Libs (POTENTIAL)
- DNS EASM: RFC 7208 SPF > 10 Lookup Depth & Passive Dangling CNAME Subdomain Takeover Risk
- 8-Question Deep Black-Box Root Cause & 15-Check QA Gate (QA-15 Anti-Backend-Fabrication)
"""

from __future__ import annotations

from pathlib import Path

from aegis.auditors.js_surface import PublicJsSurfaceAnalyzer
from aegis.auditors.passive_intel import (
    PassiveIntelligenceAuditor,
    count_spf_mechanisms_static,
    evaluate_dangling_cnames,
)
from aegis.benchmark.v9_url_lab import V9UrlFirstBenchmarkLab
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import FindingStatus
from aegis.registry.store import RegistryStore


def test_v9_url_first_blackbox_benchmark_discovers_subpage_js_sourcemap_and_stacktrace_from_url_only() -> None:
    rep = V9UrlFirstBenchmarkLab(Path.cwd()).run()

    # V9 MUST dramatically outperform V8 single-page when given ONLY a URL (no source code, no contract!)
    assert rep.v9_url_first_findings_count > rep.v8_single_page_findings_count
    assert rep.additional_url_only_findings_discovered >= 6
    assert rep.crawled_pages_count >= 3
    assert rep.js_bundles_inspected_count >= 1
    assert rep.sourcemaps_detected_count >= 1
    assert "E-Commerce" in rep.website_context_inferred

    fids = set(rep.discovered_finding_ids)
    assert "WEB-JS-EXPOSED-SECRET-STRIPE_SECRET_KEY" in fids
    assert "WEB-JS-SOURCEMAP-EXPOSED" in fids
    assert "WEB-JS-BAAS-FIREBASE-CONFIG" in fids
    assert "WEB-JS-TOKEN-IN-LOCALSTORAGE" in fids
    assert "WEB-ERROR-STACKTRACE-LEAK" in fids
    assert "WEB-AUTH-FORM-PLAINTEXT-SUBPAGE" in fids
    assert "WEB-SUPPLYCHAIN-SRI-MISSING" in fids

    # Clean hardened multi-page URL MUST produce 0 non-INFO false positives
    assert rep.clean_hardened_non_info_findings == 0

    # 8-Question External Uncertainty & 15-Check Anti-Backend-Fabrication QA Gate
    assert rep.all_findings_have_external_boundary is True
    assert rep.qa_15_passed_on_real_run is True
    assert rep.qa_15_caught_fabricated_backend_trap is True

    # DNS EASM checks
    assert rep.spf_lookup_limit_detected is True
    assert rep.dangling_cname_takeover_detected is True
    assert rep.tokens_used == 0


def test_v9_dns_easm_spf_lookup_limit_and_dangling_cname_no_false_positives() -> None:
    # 1. RFC 7208 SPF > 10 lookup limit detection vs valid <= 10 SPF
    heavy = "v=spf1 " + " ".join(f"include:s{i}.mail.test" for i in range(1, 12)) + " -all"
    cnt_heavy, _ = count_spf_mechanisms_static(heavy)
    assert cnt_heavy == 11

    auditor = PassiveIntelligenceAuditor(AuthorizationScopeGuardian(RegistryStore(Path.cwd())))
    email_sec, findings = auditor._evaluate_dns_posture(
        "heavy-spf.example.test",
        {"A": ["93.184.216.34"], "MX": ["10 mail.example.test."], "TXT": [heavy], "DMARC_TXT": ["v=DMARC1; p=reject"], "CAA": ['0 issue "letsencrypt.org"']},
    )
    assert email_sec["spf_lookup_count"] == 11
    assert any(f.finding_id == "DNS-SPF-LOOKUP-LIMIT-EXCEEDED" for f in findings)

    # 2. Dangling CNAME takeover risk: NXDOMAIN on risky cloud provider flagged POTENTIAL, active resolving CNAME ignored!
    dangling, t_findings = evaluate_dangling_cnames(
        {
            "old-docs.client.test": ("orphaned-org.github.io", False),
            "active-shop.client.test": ("active-shop.myshopify.com", True),
            "dead-internal.client.test": ("missing.internal-vendor.invalid", False),
        }
    )
    assert len(dangling) == 1
    assert len(t_findings) == 1
    assert t_findings[0].validation_status == FindingStatus.POTENTIAL
    assert "github pages" in t_findings[0].title.lower()
    assert t_findings[0].external_verification_boundary != ""


def test_v9_js_outdated_libs_strictly_potential_and_secret_redacted() -> None:
    guardian = AuthorizationScopeGuardian(RegistryStore(Path.cwd()))
    analyzer = PublicJsSurfaceAnalyzer(guardian)
    res = analyzer.analyze_scripts(
        "https://app.example.test/",
        [
            "https://cdn.example.invalid/angularjs/1.7.9/angular.min.js",
            "https://cdn.example.invalid/lodash-4.17.15.min.js",
            "https://cdn.example.invalid/vue-2.6.14.min.js",
        ],
    )
    fids = {f.finding_id for f in res["findings"]}
    assert any("ANGULARJS" in i for i in fids)
    assert any("LODASH" in i for i in fids)
    assert any("VUEJS" in i for i in fids)
    # Outdated version hints MUST ALWAYS stay POTENTIAL (never overclaimed as CONFIRMED!)
    assert all(f.validation_status == FindingStatus.POTENTIAL for f in res["findings"])
    assert all(bool(f.external_verification_boundary) for f in res["findings"])
