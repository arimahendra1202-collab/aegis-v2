"""AEGIS V5 Automated & Regression Tests:
- Deterministic FIRST.org CVSS v3.1 Base Score calculator & transparent confidence calibration
- Context-aware stack & vendor remediation (Firebase Hosting, merged actual SPF, zero wrong Nginx/Google advice)
- Fragment anchor `#kontak` auth false-positive regression fix
- Tool failure/skip separation vs 0 results (`ct_subdomains_count is None`)
- Honest `CORR-04-EMAIL-SPOOFING` (`EVIDENCE_CORRELATED` + DKIM caveat, never overclaimed `PROVEN`)
- Threat Scenario Intelligence + 8-Question Defense Mapping + Business Owner Explanation + Inline SVG/Mermaid visuals
- 15-Domain Deep Security Coverage Matrix
- Independent 10-Check Report QA Review Gate (PASS on clean V5, FAIL on deliberate defects)
- Next-Generation 3-Report System (Report A Business Owner, Report B Technical, Report C Internal AI)
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path

from aegis.auditors.deep_website import DeepWebsiteAnalyzer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.intelligence.business_explainer import BusinessOwnerExplanationEngine
from aegis.intelligence.correlation import RiskCorrelationEngine
from aegis.intelligence.coverage import build_security_coverage_matrix
from aegis.intelligence.remediation import RemediationIntelligenceEngine
from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.intelligence.scoring import calculate_cvss31, calibrate_finding_scoring
from aegis.intelligence.threat_scenario import ThreatScenarioDefenseEngine
from aegis.models import (
    AegisFinding,
    FindingStatus,
    RiskCorrelation,
    Severity,
    TechnologySignal,
    ToolExecutionStatus,
    WebsiteProfile,
)
from aegis.orchestration.engine import AegisOrchestrator
from aegis.registry.store import RegistryStore
from aegis.reporting.visuals import render_posture_overview_svg, render_threat_chain_svg


class _FirebaseNextFixtureHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "Next.js")
        self.send_header("X-Served-By", "cache-cgk1800021-CGK")
        self.end_headers()
        body = (
            "<html><head><title>Firebase Next Fixture</title></head><body>"
            '<div id="__next">Landing Page</div>'
            '<a href="#kontak">Hubungi Kami / Masuk Antrean</a>'
            '<a href="/kebijakan-privasi">Kebijakan Privasi</a>'
            "</body></html>"
        )
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def test_first_cvss_v31_reference_vectors() -> None:
    assert calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").score == 9.8
    assert calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").severity == Severity.CRITICAL
    assert calculate_cvss31("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N").score == 4.2
    assert calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N").score == 6.1
    assert calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:L").score == 5.4
    assert calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").score == 0.0


def test_context_aware_remediation_firebase_and_actual_spf_merge() -> None:
    profile = WebsiteProfile(
        target_url="https://kios-demo.id/",
        domain="kios-demo.id",
        final_url="https://kios-demo.id/",
        http_status=200,
        email_security={
            "spf_present": True,
            "spf_policy": "multiple_spf_permerror",
            "spf_records": [
                "v=spf1 include:_spf.firebaseemail.com ~all",
                "v=spf1 include:_spf.mail.hostinger.com ~all",
            ],
            "dmarc_present": True,
            "dmarc_policy": "none",
            "caa_present": False,
        },
        tech_stack=[
            TechnologySignal(name="Firebase Hosting", category="Hosting", evidence="IP 199.36.158.100"),
            TechnologySignal(name="Next.js", category="Framework", evidence="X-Powered-By: Next.js"),
            TechnologySignal(name="Hostinger DNS & Email", category="DNS/Email", evidence="MX hostinger"),
        ],
        ct_subdomains_count=None,
        ct_status="FAILED (TimeoutException)",
        tool_statuses=[
            ToolExecutionStatus(tool_name="public_dns", status="OK", detail="A=1, MX=2, TXT=3"),
            ToolExecutionStatus(tool_name="crt_sh", status="FAILED", detail="TimeoutException"),
        ],
    )
    raw_findings = [
        AegisFinding(
            finding_id="DNS-SPF-MULTIPLE-PERMERROR",
            title="Multiple SPF TXT records",
            affected_component="DNS TXT kios-demo.id",
            sanitized_evidence="2 SPF records",
            validation_status=FindingStatus.CONFIRMED,
            confidence=0.95,
            severity=Severity.MEDIUM,
            cwe_id="CWE-290",
            source_capability="cap.audit.passive_domain_intel",
        ),
        AegisFinding(
            finding_id="WEB-HDR-CSP-MISSING",
            title="Header Content-Security-Policy (CSP) tidak ditemukan",
            affected_component="https://kios-demo.id/",
            sanitized_evidence="Header CSP absen",
            validation_status=FindingStatus.CONFIRMED,
            confidence=0.95,
            severity=Severity.MEDIUM,
            cwe_id="CWE-693",
            source_capability="cap.audit.deep_website_analysis",
        ),
        AegisFinding(
            finding_id="DNS-DMARC-MISSING-OR-NONE",
            title="DMARC belum enforcing",
            affected_component="DNS TXT _dmarc.kios-demo.id",
            sanitized_evidence="v=DMARC1; p=none",
            validation_status=FindingStatus.CONFIRMED,
            confidence=0.95,
            severity=Severity.MEDIUM,
            cwe_id="CWE-290",
            source_capability="cap.audit.passive_domain_intel",
        ),
    ]

    # Run correlation + V5 remediation + threat chains + business explanation + CVSS calibration
    corr_findings, correlations = RiskCorrelationEngine().correlate(raw_findings)
    enriched = RemediationIntelligenceEngine().enrich(corr_findings, profile=profile)
    enriched = ThreatScenarioDefenseEngine().enrich(enriched)
    enriched = BusinessOwnerExplanationEngine().enrich(enriched)
    enriched = [calibrate_finding_scoring(f) for f in enriched]

    by_id = {f.finding_id: f for f in enriched}
    spf_rem = by_id["DNS-SPF-MULTIPLE-PERMERROR"].remediation_layers
    csp_rem = by_id["WEB-HDR-CSP-MISSING"].remediation_layers
    assert spf_rem is not None and csp_rem is not None

    # MUST merge actual Firebase + Hostinger includes and NEVER mention _spf.google.com!
    assert "include:_spf.firebaseemail.com" in (spf_rem.defensive_code_guidance or "")
    assert "include:_spf.mail.hostinger.com" in (spf_rem.defensive_code_guidance or "")
    assert "_spf.google.com" not in (spf_rem.defensive_code_guidance or "")
    assert "_spf.google.com" not in spf_rem.permanent_remediation

    # MUST suggest firebase.json and NEVER suggest Nginx add_header!
    assert "firebase.json" in (csp_rem.defensive_code_guidance or "")
    assert "nginx.conf" not in (csp_rem.defensive_code_guidance or "").lower()
    assert "add_header" not in (csp_rem.defensive_code_guidance or "").lower()
    assert csp_rem.rollback_procedure
    assert csp_rem.compatibility_and_service_impact

    # CORR-04-EMAIL-SPOOFING MUST NOT claim PROVEN without DKIM check
    email_corr = next(c for c in correlations if c.correlation_id == "CORR-04-EMAIL-SPOOFING")
    assert email_corr.relationship_status == "EVIDENCE_CORRELATED"
    assert "DKIM" in email_corr.amplification_explanation

    # Every finding has CVSS v3.1 vector, calibrated confidence, threat chain (3 stages), and business explanation
    for f in enriched:
        assert f.cvss_vector is not None and f.cvss_vector.startswith("CVSS:3.1/")
        assert f.cvss_score is not None
        assert f.confidence_calibration is not None
        assert f.threat_chain is not None and len(f.threat_chain.stages) >= 2
        assert f.business_explanation is not None and f.business_explanation.everyday_analogy

    # Inline SVGs render validly and escape untrusted title characters
    svg = render_threat_chain_svg(by_id["DNS-SPF-MULTIPLE-PERMERROR"].threat_chain, "Test <script>alert(1)</script>")  # type: ignore[arg-type]
    assert svg.startswith("<svg") and "ILUSTRASI KONSEPTUAL" in svg and "DIPUTUS KONTROL" in svg
    assert "<script>" not in svg
    posture = render_posture_overview_svg(enriched, "kios-demo.id")
    assert posture.startswith("<svg") and "BUKTI AUDIT AKTUAL" in posture

    # 15-domain security coverage matrix
    cov = build_security_coverage_matrix(
        profile=profile,
        findings=enriched,
        modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
        has_source_access=False,
    )
    assert len(cov) == 15

    # QA Gate PASSES on clean V5 artifacts
    gate = ReportQualityAssuranceGate()
    qa_ok = gate.review(
        findings=enriched,
        profile=profile,
        correlations=correlations,
        modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
        technical_md="TIDAK mengklaim\n" + "\n".join(f.finding_id for f in enriched),
        business_md="TIDAK mengklaim\nRingkasan",
        report_json=json.dumps({"findings": [{"finding_id": f.finding_id} for f in enriched]}),
    )
    assert qa_ok.passed is True, f"Unexpected QA failures: {qa_ok.issues}"

    # QA Gate MUST CATCH deliberate regressions (wrong Nginx stack, wrong Google SPF, bad crt.sh 0 count, PROVEN email corr)
    bad_csp = by_id["WEB-HDR-CSP-MISSING"].model_copy(
        update={
            "remediation_layers": csp_rem.model_copy(
                update={"defensive_code_guidance": "nginx.conf -> add_header Content-Security-Policy ..."}
            ),
            "cvss_vector": None,
        }
    )
    bad_spf = by_id["DNS-SPF-MULTIPLE-PERMERROR"].model_copy(
        update={
            "remediation_layers": spf_rem.model_copy(
                update={"defensive_code_guidance": "v=spf1 include:_spf.google.com -all"}
            )
        }
    )
    bad_profile = profile.model_copy(update={"ct_subdomains_count": 0})
    bad_corr = RiskCorrelation(
        correlation_id="CORR-04-EMAIL-SPOOFING",
        title="Overclaimed",
        related_finding_ids=["DNS-SPF-MULTIPLE-PERMERROR"],
        trust_boundary="Email",
        relationship_status="PROVEN",
        combined_severity=Severity.HIGH,
        amplification_explanation="Overclaimed",
        mitigation_priority="P1",
    )
    qa_fail = gate.review(
        findings=[bad_csp, bad_spf],
        profile=bad_profile,
        correlations=[bad_corr],
        modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
        technical_md="`0` subdomain unik teramati",
        business_md="No disclaimer",
    )
    assert qa_fail.passed is False
    failed_ids = {i.check_id for i in qa_fail.issues}
    assert "QA-02-STACK-ALIGNMENT" in failed_ids
    assert "QA-03-SPF-PROVIDER-ALIGNMENT" in failed_ids
    assert "QA-04-CVSS-VECTOR" in failed_ids
    assert "QA-06-TOOL-STATUS-SEPARATION" in failed_ids
    assert "QA-07-ANTI-OVERCLAIM" in failed_ids


def test_fragment_anchor_kontak_does_not_trigger_auth_false_positive(tmp_path: Path) -> None:
    registry = RegistryStore(Path.cwd())
    guardian = AuthorizationScopeGuardian(
        registry=registry,
        audit_log_path=tmp_path / "audit.jsonl",
        kill_switch_path=tmp_path / "KILL_SWITCH",
    )
    server = socketserver.TCPServer(("127.0.0.1", 0), _FirebaseNextFixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        profile, _ = DeepWebsiteAnalyzer(guardian).analyze_url(
            f"http://127.0.0.1:{port}/",
            sandbox_localhost_only=True,
            check_aux_files=False,
        )
        # Fragment anchor `#kontak` with text "Masuk Antrean" MUST NOT be classified as login/auth endpoint!
        assert profile.observable_auth_mechanisms == []
        assert any(t.name == "Next.js" for t in profile.tech_stack)
        assert any(ts.tool_name == "passive_http_get" and ts.status == "OK" for ts in profile.tool_statuses)
    finally:
        server.shutdown()
        server.server_close()


def test_v5_end_to_end_3_report_system_and_qa_pass(tmp_path: Path) -> None:
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    server = socketserver.TCPServer(("127.0.0.1", 0), _FirebaseNextFixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        orch = AegisOrchestrator(tmp_path)
        out = orch.run_website_intelligence(
            f"http://127.0.0.1:{port}/",
            output_dir=tmp_path / "v5_reports",
            query_dns=False,
            query_ct=False,
            dual_reports=True,
            sandbox_localhost_only=True,
        )
        assert out["qa_result"] is not None
        assert out["qa_result"]["passed"] is True, f"QA Gate failed: {out['qa_result']}"
        assert len(out["coverage_matrix"]) == 15

        # Tool status separation: sandbox skips crt_sh -> ct_subdomains_count is None
        assert out["website_profile"]["ct_subdomains_count"] is None
        assert "SKIPPED" in out["website_profile"]["ct_status"]

        files = out["report_files"]
        for req_key in (
            "business_owner_markdown",
            "business_owner_html",
            "markdown",
            "html",
            "json",
            "internal_ai_markdown",
            "internal_ai_html",
        ):
            assert req_key in files and Path(files[req_key]).exists()

        biz_html = Path(files["business_owner_html"]).read_text(encoding="utf-8")
        tech_md = Path(files["markdown"]).read_text(encoding="utf-8")
        int_md = Path(files["internal_ai_markdown"]).read_text(encoding="utf-8")

        assert "<svg" in biz_html
        assert "Kamus Istilah Keamanan" in biz_html
        assert "CVSS:3.1/" in tech_md
        assert "Independent Report QA Gate Certificate" in tech_md
        assert "`0` subdomain unik teramati" not in tech_md
        assert "INTERNAL OPERATOR ONLY" in int_md
        assert "Telemetri Multi-Agent" in int_md
    finally:
        server.shutdown()
        server.server_close()


def test_sanitizer_is_idempotent_on_redacted_placeholders() -> None:
    from aegis.governance.sanitizer import UntrustedDataSanitizer

    san = UntrustedDataSanitizer()
    raw = "Set-Cookie: sessionid=super_secret_value_123456; Path=/; Authorization: Bearer eyJhbGciOiJIUzI1NiJ9"
    first = san.sanitize(raw)
    assert first.secrets_redacted == 2
    assert "super_secret_value_123456" not in first.sanitized_text
    # Second pass MUST be strictly idempotent (0 false re-detections!)
    second = san.sanitize(first.sanitized_text)
    assert second.secrets_redacted == 0
    assert second.sanitized_text == first.sanitized_text
    # Documentation placeholders like `sessionid=<token>` must not trigger false secret leakage
    doc_check = san.sanitize("Set-Cookie: sessionid=<token>; HttpOnly; Secure")
    assert doc_check.secrets_redacted == 0


def test_host_ai_parallel_bridge_merges_overlay_and_passes_qa(tmp_path: Path) -> None:
    from aegis.discovery.engine import SkillInspector
    from aegis.models import HostAiAgentContribution, HostAiFindingEnrichment, HostAiOverlay
    from aegis.routing.host_bridge import HostAiParallelBridge

    # 1. Verify Host-AI takeover SKILL.md passes SkillInspector cleanly (zero prompt injection)
    skill_rep = SkillInspector().inspect_file(Path.cwd() / "skills" / "aegis-host-ai-takeover" / "SKILL.md")
    assert skill_rep.valid_schema is True
    assert skill_rep.prompt_injection_detected is False

    # 2. Generate a baseline V5 report bundle then apply a parallel Host-AI overlay
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    server = socketserver.TCPServer(("127.0.0.1", 0), _FirebaseNextFixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        orch = AegisOrchestrator(tmp_path)
        base = orch.run_website_intelligence(
            f"http://127.0.0.1:{port}/",
            output_dir=tmp_path / "base_reports",
            query_dns=False,
            query_ct=False,
            dual_reports=True,
            sandbox_localhost_only=True,
        )
        overlay = HostAiOverlay(
            agent_contributions=[
                HostAiAgentContribution(
                    aegis_agent_id="root_cause_analysis",
                    host_subagent_role="AEGIS Root Cause & Threat Analyst (Antigravity Parallel)",
                    summary="Analisis akar penyebab mendalam selesai.",
                    key_insights=["Next.js static export memerlukan pengujian CSP Report-Only."],
                ),
                HostAiAgentContribution(
                    aegis_agent_id="remediation",
                    host_subagent_role="AEGIS Remediation Architect (Antigravity Parallel)",
                    summary="Panduan konfigurasi kontekstual selesai.",
                    key_insights=["Terapkan header seragam di lapisan edge hosting."],
                ),
            ],
            finding_enrichments=[
                HostAiFindingEnrichment(
                    finding_id="WEB-HDR-CSP-MISSING",
                    deep_root_cause_note="Konfigurasi header edge belum mendefinisikan kebijakan CSP.",
                    stack_specific_patch_note="Gunakan Report-Only di preview sebelum enforce.",
                    business_owner_note="Perubahan ini cepat dan tidak mengganggu pengunjung.",
                )
            ],
            additional_business_summary="Tim AI paralel menilai risiko jangka pendek terkendali bila header segera dipasang.",
            qa_review_notes=["Verifikasi ulang setelah deploy staging."],
            lessons_learned=["Host-AI Parallel Takeover menjaga kualitas reasoning saat LLM lokal belum tersedia."],
        )
        merged = HostAiParallelBridge().apply_overlay(
            Path(base["report_files"]["json"]),
            overlay,
            output_dir=tmp_path / "merged_reports",
            include_pdf=False,
            memory=orch.memory,
            registry=orch.registry,
        )
        assert merged["qa_result"]["passed"] is True
        assert merged["enriched_findings_count"] == 1
        assert merged["lessons_stored"] == 1
        assert "root_cause_analysis" in merged["active_host_ai_seats"]

        int_md = Path(merged["report_files"]["internal_ai_markdown"]).read_text(encoding="utf-8")
        biz_md = Path(merged["report_files"]["business_owner_markdown"]).read_text(encoding="utf-8")
        tech_md = Path(merged["report_files"]["markdown"]).read_text(encoding="utf-8")
        assert "HOST_AI_PARALLEL" in int_md
        assert "Host-AI Parallel Takeover" in int_md
        assert "Tim AI paralel menilai risiko jangka pendek terkendali" in biz_md
        assert "[Host-AI Deep Analysis]" in tech_md
    finally:
        server.shutdown()
        server.server_close()


def test_antibot_challenge_response_is_never_misclassified_as_origin_findings(tmp_path: Path) -> None:
    class _ChallengeHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(403)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "cloudflare")
            self.send_header("cf-mitigated", "challenge")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-eval' https://challenges.cloudflare.com",
            )
            self.send_header("Set-Cookie", "custom_laravel_sess=raw_secret_blob_123456; Path=/; HttpOnly; Secure")
            self.end_headers()
            self.wfile.write(b"<html><title>Just a moment...</title></html>")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    registry = RegistryStore(Path.cwd())
    guardian = AuthorizationScopeGuardian(
        registry=registry,
        audit_log_path=tmp_path / "audit.jsonl",
        kill_switch_path=tmp_path / "KILL_SWITCH",
    )
    server = socketserver.TCPServer(("127.0.0.1", 0), _ChallengeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        profile, findings = DeepWebsiteAnalyzer(guardian).analyze_url(
            f"http://127.0.0.1:{port}/",
            sandbox_localhost_only=True,
            check_aux_files=False,
        )
        # MUST NOT report Cloudflare challenge CSP ('unsafe-eval') as target app vulnerability!
        assert not any(f.finding_id == "WEB-CSP-WEAK-DIRECTIVES" for f in findings)
        assert any(ts.tool_name == "passive_http_get" and ts.status == "BLOCKED_CHALLENGE" for ts in profile.tool_statuses)
        # Structural Set-Cookie redaction MUST mask even custom non-standard cookie names!
        assert "raw_secret_blob_123456" not in profile.headers_observed.get("set-cookie", "")
        assert "custom_laravel_sess=[REDACTED:COOKIE_VALUE]" in profile.headers_observed.get("set-cookie", "")
    finally:
        server.shutdown()
        server.server_close()
