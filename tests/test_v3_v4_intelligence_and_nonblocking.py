"""AEGIS V3 & V4 Automated + Regression Tests:
- Non-Blocking 4-Mode Scope Guardian & Reusable Active Contracts
- Mode A Passive DNS/SPF/DMARC/CAA Intelligence
- Mode B Deep Website Analysis (Tech Stack, Weak CSP, SRI, Outdated jQuery POTENTIAL, Auth Form)
- V4 STRIDE Threat Modeling, Risk Correlation, 12-Category Root Cause, 5-Layer Remediation
- Patch Validation Engine (OPEN -> MITIGATED / PATCHED / VERIFIED / REOPENED)
- Dual Executive & Technical 22-Field Client Reports + Anti-Repeat Error Tracking
"""

from __future__ import annotations

import http.server
import socketserver
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegis.auditors.passive_intel import PassiveIntelligenceAuditor
from aegis.governance.scope_guardian import AuthorizationScopeGuardian, ScopeViolationError
from aegis.intelligence.patch_validator import PatchValidationEngine
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    FindingStatus,
    OperationMode,
    PatchStatus,
    ReflectionRecord,
    Severity,
)
from aegis.orchestration.engine import AegisOrchestrator
from aegis.registry.store import RegistryStore


class _WeakCspTestHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "nginx/1.24.0")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        self.send_header("Set-Cookie", "sid=secret_session_value_123456; Path=/")
        self.end_headers()
        body = (
            "<html><head>"
            '<meta name="generator" content="WordPress 6.5">'
            '<script src="https://cdn.example.invalid/jquery-1.12.4.min.js"></script>'
            "</head><body>"
            '<form action="/login" method="post"><input type="password" name="p"></form>'
            '<a href="/login">Masuk</a>'
            "</body></html>"
        )
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def test_non_blocking_4_mode_scope_guardian_and_reusable_contract(tmp_path: Path) -> None:
    registry = RegistryStore(Path.cwd())
    guardian = AuthorizationScopeGuardian(
        registry=registry,
        audit_log_path=tmp_path / "audit.jsonl",
        kill_switch_path=tmp_path / "KILL_SWITCH",
        contract_cache_path=tmp_path / "active_contracts.json",
    )

    # 1. Mode A & Mode B on public domain ALLOWED without any pentest contract
    dec_a, def_a = guardian.evaluate_non_blocking(
        target="https://example.org",
        method="passive_intel",
        capability_id="cap.audit.passive_domain_intel",
    )
    assert dec_a.allowed is True
    assert dec_a.mode == OperationMode.MODE_A_PASSIVE_INTEL
    assert def_a is None

    dec_b, def_b = guardian.evaluate_non_blocking(
        target="https://example.org/",
        method="deep_website_observe",
        capability_id="cap.audit.deep_website_analysis",
    )
    assert dec_b.allowed is True
    assert dec_b.mode == OperationMode.MODE_B_DEEP_WEBSITE
    assert def_b is None

    # 2. SSRF metadata & private IP STILL HARD-BLOCKED even in Mode A/B
    dec_ssrf, _ = guardian.evaluate_non_blocking(
        target="http://169.254.169.254/latest/meta-data/",
        method="deep_website_observe",
        capability_id="cap.audit.deep_website_analysis",
    )
    assert dec_ssrf.allowed is False
    assert "metadata" in dec_ssrf.reason.lower()

    # 3. Mode C (active_scan) WITHOUT contract -> DEFERRED & strictly blocked on authorize()
    dec_c, def_c = guardian.evaluate_non_blocking(
        target="https://example.org/",
        method="active_scan",
        capability_id="cap.audit.passive_http_headers",
    )
    assert dec_c.allowed is False
    assert dec_c.deferred is True
    assert def_c is not None
    assert def_c.mode == OperationMode.MODE_C_AUTHORIZED_ACTIVE

    with pytest.raises(ScopeViolationError):
        guardian.authorize(None, "https://example.org/", "active_scan", "cap.audit.passive_http_headers")

    # 4. Register valid active contract -> automatically reused without re-passing contract
    now = datetime.now(UTC)
    active_contract = AuthorizationContract(
        engagement_id="reusable-eng-01",
        client_name="PT Reusable",
        authorized_by="CISO",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(hours=2),
        allowed_hosts=["example.org"],
        allowed_methods=["passive_intel", "deep_website_observe", "active_scan"],
    )
    guardian.register_active_contract(active_contract)
    dec_c_ok, def_c_ok = guardian.evaluate_non_blocking(
        target="https://example.org/",
        method="active_scan",
        capability_id="cap.audit.passive_http_headers",
    )
    assert dec_c_ok.allowed is True
    assert def_c_ok is None


def test_mode_a_dns_spf_dmarc_caa_and_infra_detection(tmp_path: Path) -> None:
    registry = RegistryStore(Path.cwd())
    guardian = AuthorizationScopeGuardian(
        registry=registry,
        audit_log_path=tmp_path / "audit.jsonl",
        kill_switch_path=tmp_path / "KILL_SWITCH",
    )
    auditor = PassiveIntelligenceAuditor(guardian)
    mock_records = {
        "A": ["203.0.113.10"],
        "AAAA": [],
        "NS": ["ns1.cloudflare.com.", "ns2.cloudflare.com."],
        "MX": ["10 aspmx.l.google.com."],
        "TXT": ["google-site-verification=abc123"],
        "CAA": [],
        "DMARC_TXT": [],
    }
    email_sec, dns_findings = auditor._evaluate_dns_posture("contoh-bisnis.id", mock_records)
    hints = auditor._infer_infra_from_dns(mock_records)
    assert email_sec["spf_present"] is False
    assert email_sec["dmarc_present"] is False
    fids = {f.finding_id for f in dns_findings}
    assert "DNS-SPF-MISSING-OR-WEAK" in fids
    assert "DNS-DMARC-MISSING-OR-NONE" in fids
    assert "DNS-CAA-MISSING" in fids
    hint_names = {h.name for h in hints}
    assert "Cloudflare DNS/CDN" in hint_names
    assert "Google Workspace Email" in hint_names

    # Regression test: RFC 7208 duplicate SPF records MUST trigger DNS-SPF-MULTIPLE-PERMERROR
    dup_records = {
        "A": ["199.36.158.100"],
        "NS": ["ns1.dns-parking.com."],
        "MX": ["5 mx1.hostinger.com."],
        "TXT": [
            "v=spf1 include:_spf.firebaseemail.com ~all",
            "v=spf1 include:_spf.mail.hostinger.com ~all",
        ],
        "CAA": [],
        "DMARC_TXT": ["v=DMARC1; p=none"],
    }
    dup_email, dup_findings = auditor._evaluate_dns_posture("dup-spf.id", dup_records)
    assert dup_email["spf_policy"] == "multiple_spf_permerror"
    assert any(f.finding_id == "DNS-SPF-MULTIPLE-PERMERROR" for f in dup_findings)
    dup_hints = {h.name for h in auditor._infer_infra_from_dns(dup_records)}
    assert "Firebase Hosting" in dup_hints
    assert "Hostinger DNS & Email" in dup_hints


def test_v3_v4_end_to_end_website_intelligence_dual_reports_and_nl(tmp_path: Path) -> None:
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    server = socketserver.TCPServer(("127.0.0.1", 0), _WeakCspTestHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        orch = AegisOrchestrator(tmp_path)
        # Conversational auto-routing with URL (NO pentest contract provided!)
        nl_out = orch.handle_natural_language(
            f"Analisis website http://127.0.0.1:{port}/ secara mendalam"
        )
        assert nl_out["intent"] == "website_intelligence"
        assert nl_out["data"]["findings_count"] >= 5
        assert nl_out["data"]["threats_count"] >= 2
        assert nl_out["data"]["correlations_count"] >= 2
        # Non-blocking: Mode C & D safely deferred while Mode A & B completed
        assert len(nl_out["data"]["deferred_actions"]) >= 2

        # Direct V4 inspection verifying dual reports & 22-field technical report content
        out = orch.run_website_intelligence(
            f"http://127.0.0.1:{port}/",
            output_dir=tmp_path / "dual_out",
            query_dns=False,
            query_ct=False,
            dual_reports=True,
            sandbox_localhost_only=True,
        )
        tech_names = {t["name"] for t in out["website_profile"]["tech_stack"]}
        assert "Nginx" in tech_names
        assert "WordPress" in tech_names
        assert "jQuery" in tech_names

        # Outdated jQuery MUST be classified POTENTIAL (never confirmed exploitable!)
        jq = next(f for f in out["findings"] if f.finding_id.startswith("WEB-DEP-OUTDATED-JQUERY-"))
        assert jq.validation_status == FindingStatus.POTENTIAL
        assert jq.remediation_layers is not None
        assert jq.remediation_layers.immediate_mitigation
        assert jq.remediation_layers.permanent_remediation
        assert jq.remediation_layers.defense_in_depth
        assert jq.remediation_layers.monitoring_and_detection
        assert jq.remediation_layers.regression_prevention

        # Verify both Executive & Technical 22-field reports exist and contain zero leaked cookie token
        tech_md = Path(out["report_files"]["markdown"]).read_text(encoding="utf-8")
        exec_md = Path(out["report_files"]["executive_markdown"]).read_text(encoding="utf-8")
        assert "secret_session_value_123456" not in tech_md
        assert "14. **Rekomendasi Mitigasi Sementara:**" in tech_md
        assert "22. **Limitasi Pemeriksaan Temuan:**" in tech_md
        assert "Executive Security Report" in exec_md
    finally:
        server.shutdown()
        server.server_close()


def test_patch_validation_engine_lifecycle_transitions() -> None:
    engine = PatchValidationEngine()
    f_fixed = AegisFinding(
        finding_id="WEB-HDR-CSP-MISSING",
        title="Missing CSP",
        affected_component="https://app.test/",
        sanitized_evidence="CSP absent",
        confidence=0.95,
        severity=Severity.MEDIUM,
        source_capability="cap.audit.passive_http_headers",
    )
    f_mitigated = AegisFinding(
        finding_id="WEB-AUTH-FORM-PLAINTEXT-1",
        title="Plaintext form",
        affected_component="https://app.test/login",
        sanitized_evidence="HTTP form",
        confidence=0.95,
        severity=Severity.HIGH,
        source_capability="cap.audit.deep_website_analysis",
    )
    f_reopened = AegisFinding(
        finding_id="WEB-HDR-XCTO-MISSING",
        title="Missing XCTO",
        affected_component="https://app.test/",
        sanitized_evidence="XCTO absent",
        confidence=0.95,
        severity=Severity.LOW,
        patch_status=PatchStatus.VERIFIED,
        source_capability="cap.audit.passive_http_headers",
    )

    after = [
        f_mitigated.model_copy(update={"severity": Severity.LOW}),
        f_reopened.model_copy(),
    ]
    updated, results = engine.validate([f_fixed, f_mitigated, f_reopened], after, regression_tests_passed=True)
    by_id = {r.finding_id: r for r in results}
    assert by_id["WEB-HDR-CSP-MISSING"].after_status == PatchStatus.VERIFIED
    assert by_id["WEB-HDR-CSP-MISSING"].verified is True
    assert by_id["WEB-AUTH-FORM-PLAINTEXT-1"].after_status == PatchStatus.MITIGATED
    assert by_id["WEB-HDR-XCTO-MISSING"].after_status == PatchStatus.REOPENED

    # If regression tests fail, even a disappeared finding MUST NOT be marked VERIFIED
    _, res_fail = engine.validate([f_fixed], [], regression_tests_passed=False)
    assert res_fail[0].after_status == PatchStatus.PATCHED
    assert res_fail[0].verified is False


def test_anti_repeat_error_tracking_in_memory(tmp_path: Path) -> None:
    store = AegisMemoryStore(db_path=tmp_path / "err.db", client_data_dir=tmp_path / "clients")
    rec = ReflectionRecord(
        agent_id="security_audit",
        task_id="t1",
        outcome="FAILURE",
        error_classification="TIMEOUT",
        root_cause="Upstream timeout",
        lesson_learned="Retry politely or degrade gracefully.",
        proposed_improvement="Add fallback",
        proposed_test_case="test_timeout_fallback",
    )
    store.record_reflection(rec)
    assert store.repeat_error_metrics()["repeat_error_rate"] == 0.0
    # Second occurrence of same error signature increases repeat rate
    store.record_reflection(rec)
    stats = store.repeat_error_metrics()
    assert stats["unique_errors"] == 1
    assert stats["repeated_errors"] == 1
    assert stats["repeat_error_rate"] == 1.0
