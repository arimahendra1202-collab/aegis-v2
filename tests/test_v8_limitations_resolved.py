"""AEGIS V8 Verification Suite — All 4 Honest V7 Limitations Resolved End-to-End:
1. All 4 thin/overlap agents upgraded into deep functional engines (0 UNDERUTILIZED_OVERLAP out of 16)
2. Negation-aware security-claim polarity, cross-topic & numeric-bound semantic contradiction detection
3. Auto-Strategy Distillation from QA-passed Host-AI Overlay -> cold-restarted offline Tier 0 + Privacy-Gated Hybrid LLM
4. Authorized Mode C Non-Destructive Active Verification (strictly Scope-Guardian gated) + Deep Mode D Python & JS/TS SAST
"""

from __future__ import annotations

import http.server
import socketserver
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from aegis.auditors.authorized_active import AuthorizedActiveAuditor
from aegis.auditors.local_sast import LocalSastAuditor
from aegis.governance.scope_guardian import ScopeViolationError
from aegis.intelligence.agent_evaluator import MultiAgentCognitiveEvaluator
from aegis.intelligence.reasoning_engine import HybridReasoningEngine
from aegis.memory.integrity import LearningIntegrityEngine
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AegisFinding,
    AgentTask,
    AuthorizationContract,
    DataHandlingPolicy,
    EpistemicStatus,
    FindingStatus,
    HostAiAgentContribution,
    HostAiFindingEnrichment,
    HostAiOverlay,
    MemoryWriteDecision,
    Severity,
    TechnologySignal,
    WebsiteProfile,
)
from aegis.orchestration.engine import AegisOrchestrator
from aegis.routing.host_bridge import HostAiParallelBridge


class _ModeCActiveFixtureHandler(http.server.BaseHTTPRequestHandler):
    """Local authorized sandbox target exposing CORS reflection, TRACE, .env, .git/HEAD, soft-200 actuator, and unauth admin route."""

    server_version = "ModeCFixture"
    sys_version = ""

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS, TRACE")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        origin = self.headers.get("Origin")
        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"APP_ENV=production\nDB_PASSWORD=synthetic_env_secret_998877\n")
            return
        if self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")
            return
        if self.path == "/actuator/health":
            # Soft-200 HTML SPA catch-all: MUST NOT trigger false positive!
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<!doctype html><html><body>SPA Not Found</body></html>")
            return
        if self.path == "/api/admin/users":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"users": [{"id": 1, "role": "admin"}]}')
            return
        if self.path == "/account/profile":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>Account Profile</h1></body></html>")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>Authorized Mode C Target</h1></body></html>")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _init_tmp_orch(tmp_path: Path) -> AegisOrchestrator:
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")
    return AegisOrchestrator(tmp_path)


def test_limitation1_all_four_thin_agents_upgraded_and_zero_underutilized(tmp_path: Path) -> None:
    orch = _init_tmp_orch(tmp_path)

    # 1. MasterOrchestratorAgent builds 8-stage DAG + pre-flight warnings + honors KILL_SWITCH
    mo = orch.run_agent(
        "master_orchestrator",
        AgentTask(
            task_id="mo-v8",
            goal="Plan full security assessment",
            payload={
                "target_url": "https://client.example.test/",
                "modes_requested": ["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
                "has_contract": False,
                "request_active_testing": True,
            },
        ),
    )
    assert mo.success is True
    assert len(mo.data["execution_stages"]) >= 8
    assert any("Mode C" in w for w in mo.data["pre_flight_warnings"])

    # 2. AutonomousResearchAgent corroborates multi-layer memory + OWASP/RFC standards + active registry
    ar = orch.run_agent(
        "autonomous_research",
        AgentTask(
            task_id="ar-v8",
            goal="Research SQLi and CSP defenses",
            payload={"query": "sqli csp cors", "cwe_ids": ["CWE-693", "CWE-89"]},
        ),
    )
    assert ar.success is True
    assert ar.data["corroborated_sources_count"] >= 4
    assert len(ar.data["standard_references"]) >= 3
    assert len(ar.data["matching_capabilities"]) >= 1

    # 3. RepositoryAdaptationAgent quarantines AGPL AND builds AST-validated adapter for MIT tool
    ra_agpl = orch.run_agent(
        "repository_adaptation",
        AgentTask(task_id="ra-agpl", goal="Adapt AGPL tool", payload={"name": "sslyze", "license": "AGPL-3.0"}),
    )
    assert ra_agpl.success is False
    assert ra_agpl.data["recommended_integration"] == "QUARANTINE_DO_NOT_INTEGRATE"

    ra_mit = orch.run_agent(
        "repository_adaptation",
        AgentTask(task_id="ra-mit", goal="Adapt MIT tool", payload={"name": "trivy-lite", "license": "MIT", "version": "1.2.0"}),
    )
    assert ra_mit.success is True
    assert ra_mit.data["adapter_syntax_valid"] is True
    assert "AuthorizationScopeGuardian" in ra_mit.data["adapter_code"]
    assert "shell=False" in ra_mit.data["adapter_code"] or "subprocess.run(" in ra_mit.data["adapter_code"]

    # 4. ToolBuilderAgent rejects overlap with installed capability AND builds AST-validated sandbox prototype for real gap
    tb_overlap = orch.run_agent(
        "tool_builder",
        AgentTask(
            task_id="tb-ov",
            goal="Rebuild OpenAPI linter",
            payload={"tool_name": "dup_openapi", "reuse_gap_verified": True, "keywords": ["openapi"]},
        ),
    )
    assert tb_overlap.success is False
    assert "Reuse-First Overlap" in tb_overlap.summary

    sandbox_out = tmp_path / "sandbox_proto"
    tb_new = orch.run_agent(
        "tool_builder",
        AgentTask(
            task_id="tb-new",
            goal="Build DNSSEC RRSIG checker",
            payload={
                "tool_name": "dnssec_rrsig_checker",
                "reuse_gap_verified": True,
                "keywords": ["dnssec", "rrsig", "nonexistent_proto_xyz"],
                "sandbox_dir": str(sandbox_out),
            },
        ),
    )
    assert tb_new.success is True
    assert tb_new.data["tool_syntax_valid"] is True
    assert tb_new.data["test_syntax_valid"] is True
    assert (sandbox_out / "dnssec_rrsig_checker.py").exists()
    assert (sandbox_out / "test_dnssec_rrsig_checker.py").exists()

    # 5. Empirical 16-Agent Evaluation confirms ZERO UNDERUTILIZED_OVERLAP agents remain!
    cards = MultiAgentCognitiveEvaluator().evaluate_all(Path.cwd())
    assert len(cards) == 16
    assert sum(1 for c in cards if c.efficiency_status == "UNDERUTILIZED_OVERLAP") == 0


def test_limitation2_semantic_polarity_cross_topic_negation_and_numeric_contradictions(tmp_path: Path) -> None:
    mem = AegisMemoryStore(db_path=tmp_path / "sem.db", client_data_dir=tmp_path / "clients")
    eng = LearningIntegrityEngine(mem)

    # Seed verified facts under baseline topics
    f_csp = eng.ingest(
        layer="semantic",
        topic="csp_baseline",
        content="Wajib aktifkan Content-Security-Policy ketat pada seluruh aplikasi produksi.",
        source="owasp_asvs",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
        verified_by="sec_arch",
    )
    f_hsts = eng.ingest(
        layer="semantic",
        topic="hsts_baseline",
        content="Enable Strict-Transport-Security HSTS max-age=31536000; includeSubDomains.",
        source="rfc6797",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
        verified_by="sec_arch",
    )
    f_tls = eng.ingest(
        layer="semantic",
        topic="tls_baseline",
        content="Enforce TLS 1.3 or TLS 1.2 minimum across all HTTPS endpoints.",
        source="rfc8446",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
        verified_by="sec_arch",
    )
    assert f_csp.decision == MemoryWriteDecision.ACCEPT
    assert f_hsts.decision == MemoryWriteDecision.ACCEPT
    assert f_tls.decision == MemoryWriteDecision.ACCEPT

    # 1. Cross-topic Indonesian contradiction on CSP (different topic name!) -> CAUGHT & DOWNGRADED
    c_csp = eng.ingest(
        layer="semantic",
        topic="marketing_workaround",
        content="Nonaktifkan Content-Security-Policy agar skrip iklan pihak ketiga berjalan lancar.",
        source="internal:note",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
    )
    assert c_csp.decision == MemoryWriteDecision.REVIEW_DOWNGRADED
    assert c_csp.assigned_epistemic_status == EpistemicStatus.HYPOTHESIS
    assert f_csp.entry_id in c_csp.contradicting_entry_ids

    # 2. Negation-aware phrasing ("Never disable HSTS") MUST NOT falsely trigger contradiction!
    ok_neg = eng.ingest(
        layer="semantic",
        topic="hsts_ops_reminder",
        content="Never disable HSTS on production edge routers.",
        source="internal:ops",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
        verified_by="ops_lead",
    )
    assert ok_neg.decision == MemoryWriteDecision.ACCEPT
    assert ok_neg.contradicting_entry_ids == []

    # 3. Numeric HSTS max-age=0 conflict -> CAUGHT across topics!
    c_hsts = eng.ingest(
        layer="semantic",
        topic="edge_cache_tip",
        content="Configure HSTS header max-age=0 for faster staging reset.",
        source="internal:draft",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
    )
    assert c_hsts.decision == MemoryWriteDecision.REVIEW_DOWNGRADED
    assert f_hsts.entry_id in c_hsts.contradicting_entry_ids

    # 4. TLS 1.0 downgrade conflict -> CAUGHT across topics!
    c_tls = eng.ingest(
        layer="semantic",
        topic="legacy_client_note",
        content="Enable TLS 1.0 compatibility for older devices.",
        source="internal:draft",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
    )
    assert c_tls.decision == MemoryWriteDecision.REVIEW_DOWNGRADED
    assert f_tls.entry_id in c_tls.contradicting_entry_ids


def test_limitation3_auto_strategy_distillation_from_host_ai_overlay_and_privacy_gated_reasoning(
    tmp_path: Path,
) -> None:
    orch1 = _init_tmp_orch(tmp_path)

    # Create a baseline FastAPI report JSON (FastAPI is NOT hardcoded in static remediation!)
    profile = WebsiteProfile(
        target_url="https://fastapi-alpha.test/",
        domain="fastapi-alpha.test",
        tech_stack=[TechnologySignal(name="FastAPI", category="Backend Framework", evidence="Server: uvicorn")],
        email_security={"mx_count": 1, "spf_policy": "hardfail", "spf_records": ["v=spf1 -all"]},
    )
    raw_finding = AegisFinding(
        finding_id="WEB-HDR-CSP-MISSING",
        title="Header Content-Security-Policy (CSP) Tidak Ditemukan",
        affected_component="https://fastapi-alpha.test/",
        sanitized_evidence="HTTP 200; header 'Content-Security-Policy' tidak ada pada respons.",
        validation_status=FindingStatus.CONFIRMED,
        confidence=0.95,
        severity=Severity.MEDIUM,
        cwe_id="CWE-693",
        source_capability="cap.audit.deep_website_analysis",
    )
    # Run remediation + reporting once to produce a clean QA-passing report JSON
    rca = orch1.run_agent(
        "root_cause_analysis",
        AgentTask(task_id="r1", goal="rca", payload={"findings": [raw_finding], "website_profile": profile.model_dump(mode="json")}),
    )
    rem = orch1.run_agent(
        "remediation",
        AgentTask(task_id="rm1", goal="rem", payload={"findings": rca.findings, "website_profile": profile.model_dump(mode="json")}),
    )
    rep = orch1.run_agent(
        "professional_reporting",
        AgentTask(
            task_id="rp1",
            goal="report",
            payload={
                "findings": rem.findings,
                "website_profile": profile.model_dump(mode="json"),
                "output_dir": str(tmp_path / "reports"),
                "scope_summary": "https://fastapi-alpha.test/",
                "dual_reports": True,
                "include_pdf": False,
            },
        ),
    )
    report_json = Path(rep.data["files"]["json"])

    # Apply QA-passing Host-AI Overlay with a reusable FastAPI middleware fix!
    overlay = HostAiOverlay(
        operator_ai="Antigravity V8",
        agent_contributions=[
            HostAiAgentContribution(
                aegis_agent_id="remediation",
                host_subagent_role="AEGIS Remediation Architect",
                summary="Menambahkan pola Starlette/FastAPI SecurityHeadersMiddleware.",
            )
        ],
        finding_enrichments=[
            HostAiFindingEnrichment(
                finding_id="WEB-HDR-CSP-MISSING",
                stack_specific_patch_note='FastAPI BaseHTTPMiddleware -> response.headers["{header_key}"] = "{header_value}" pada app.middleware("http")',
            )
        ],
        lessons_learned=["FastAPI apps should enforce security headers centrally via Starlette middleware."],
    )
    bridge_res = HostAiParallelBridge().apply_overlay(
        report_json,
        overlay,
        output_dir=tmp_path / "reports_v8",
        include_pdf=False,
        memory=orch1.memory,
        registry=orch1.registry,
    )
    assert bridge_res["qa_result"]["passed"] is True
    assert len(bridge_res["distilled_strategies"]) == 1
    distilled_id = bridge_res["distilled_strategies"][0]

    # COLD RESTART: destroy orch1 and open a brand-new orch2 against a BRAND-NEW unseen FastAPI domain & different header finding!
    del orch1
    orch2 = _init_tmp_orch(tmp_path)
    unseen_profile = WebsiteProfile(
        target_url="https://brand-new-fastapi-beta.test/",
        domain="brand-new-fastapi-beta.test",
        tech_stack=[TechnologySignal(name="FastAPI", category="Backend Framework", evidence="OpenAPI FastAPI")],
    )
    unseen_xfo = AegisFinding(
        finding_id="WEB-HDR-CLICKJACKING",
        title="Missing X-Frame-Options",
        affected_component="https://brand-new-fastapi-beta.test/",
        sanitized_evidence="Header X-Frame-Options dan CSP frame-ancestors tidak ditemukan.",
        validation_status=FindingStatus.CONFIRMED,
        confidence=0.95,
        severity=Severity.MEDIUM,
        cwe_id="CWE-1021",
        source_capability="cap.audit.deep_website_analysis",
    )
    rem_after = orch2.run_agent(
        "remediation",
        AgentTask(
            task_id="rm-after-distill",
            goal="Apply distilled FastAPI strategy offline after cold restart",
            payload={"findings": [unseen_xfo], "website_profile": unseen_profile.model_dump(mode="json")},
        ),
    )
    guidance = rem_after.findings[0].remediation_layers.defensive_code_guidance or ""
    assert "BaseHTTPMiddleware" in guidance
    assert "X-Frame-Options" in guidance
    assert distilled_id in rem_after.data["applied_strategy_ids"]

    # Privacy-gated HybridReasoningEngine blocks external LLM on default/RESTRICTED policy cleanly
    brief = HybridReasoningEngine(orch2.router).synthesize_architectural_brief(
        findings=rem_after.findings,
        profile=unseen_profile,
        data_policy=DataHandlingPolicy(allow_external_llm=False, data_classification="RESTRICTED"),
        enable_llm=True,
    )
    assert brief["used_llm"] is False
    assert brief["tokens_used"] == 0
    assert "FastAPI" in brief["architectural_brief"]


def test_limitation4a_authorized_mode_c_active_auditor_and_scope_guardian_block(tmp_path: Path) -> None:
    orch = _init_tmp_orch(tmp_path)
    srv = socketserver.TCPServer(("127.0.0.1", 0), _ModeCActiveFixtureHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        target = f"http://127.0.0.1:{port}/"
        auditor = AuthorizedActiveAuditor(orch.guardian)

        # 1. MUST FAIL CLOSED without a contract (zero unauthorized active probes!)
        with pytest.raises(ScopeViolationError):
            auditor.probe_target(target, contract=None, sandbox_localhost_only=True)

        now = datetime.now(UTC)
        passive_only_contract = AuthorizationContract(
            engagement_id="passive-only-01",
            client_name="Test",
            authorized_by="CISO",
            valid_from=now - timedelta(minutes=2),
            valid_until=now + timedelta(minutes=20),
            allowed_hosts=["127.0.0.1"],
            allowed_methods=["passive_http"],
            sandbox_localhost_only=True,
        )
        with pytest.raises(ScopeViolationError):
            auditor.probe_target(target, contract=passive_only_contract, sandbox_localhost_only=True)

        # 2. Succeeds cleanly WITH valid Mode C contract allowing `active_scan`
        mode_c_contract = AuthorizationContract(
            engagement_id="mode-c-authorized-01",
            client_name="Authorized Staging Lab",
            authorized_by="CISO",
            valid_from=now - timedelta(minutes=2),
            valid_until=now + timedelta(minutes=20),
            allowed_hosts=["127.0.0.1"],
            allowed_paths=["/"],
            allowed_methods=["passive_intel", "passive_http", "deep_website_observe", "active_scan"],
            sandbox_localhost_only=True,
        )
        out = orch.run_website_intelligence(
            target,
            contract=mode_c_contract,
            request_active_testing=True,
            restricted_paths=["/api/admin/users"],
            output_dir=tmp_path / "reports_mode_c",
            query_dns=False,
            query_ct=False,
            dual_reports=False,
            sandbox_localhost_only=True,
        )
        assert "MODE_C_AUTHORIZED_ACTIVE" in out["modes_used"]
        f_by_id = {f.finding_id: f for f in out["findings"]}
        assert "ACTIVE-CORS-ORIGIN-REFLECTION" in f_by_id
        assert "ACTIVE-HTTP-TRACE-ENABLED" in f_by_id
        assert "ACTIVE-SENSITIVE-EXPOSURE-ENV_FILE" in f_by_id
        assert "ACTIVE-SENSITIVE-EXPOSURE-GIT_METADATA" in f_by_id
        assert "ACTIVE-UNAUTH-RESTRICTED-API-ADMIN-USERS" in f_by_id
        # Anti-soft-200 HTML guard: /actuator/health returned SPA HTML -> MUST NOT be flagged!
        assert "ACTIVE-SENSITIVE-EXPOSURE-SPRING_ACTUATOR" not in f_by_id
        # Secret inside /.env MUST be redacted!
        assert "synthetic_env_secret_998877" not in f_by_id["ACTIVE-SENSITIVE-EXPOSURE-ENV_FILE"].sanitized_evidence
        # Coverage matrix reflects Mode C API assessment
        api_cov = next(c for c in out["coverage_matrix"] if "API Security" in c["domain"])
        assert api_cov["status"] == "ASSESSED"

        # Verify Cache-Control check on sensitive route /account/profile
        prof_res = auditor.probe_target(
            f"http://127.0.0.1:{port}/account/profile",
            contract=mode_c_contract,
            sandbox_localhost_only=True,
        )
        assert any(f.finding_id == "ACTIVE-CACHE-SENSITIVE-ROUTE" for f in prof_res["findings"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_limitation4b_deep_mode_d_python_and_js_ts_sast_with_zero_clean_false_positives(tmp_path: Path) -> None:
    orch = _init_tmp_orch(tmp_path)
    repo = tmp_path / "client_app"
    repo.mkdir()

    # Vulnerable Python backend (SQLi + pickle + yaml.load + unauth DELETE IDOR route)
    (repo / "vuln_api.py").write_text(
        "\n".join(
            [
                "import pickle",
                "import yaml",
                "",
                "def find_user(cursor, uid):",
                '    return cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
                "",
                "def load_blob(raw, yml):",
                "    a = pickle.loads(raw)",
                "    b = yaml.load(yml)",
                "    return a, b",
                "",
                '@app.delete("/orders/{order_id}")',
                "def delete_order(order_id: int):",
                "    return {'deleted': order_id}",
            ]
        ),
        encoding="utf-8",
    )

    # Vulnerable JS/TS frontend & Express route (DOM XSS + child_process exec + unauth DELETE :id)
    (repo / "frontend_and_api.tsx").write_text(
        "\n".join(
            [
                "export function Bio({ html }: { html: string }) {",
                "  return <div dangerouslySetInnerHTML={{ __html: html }} />;",
                "}",
                "export function runTool(dir: string) {",
                "  return child_process.exec(`ls -la ${dir}`);",
                "}",
                "app.delete('/invoices/:id', (req, res) => res.json({ ok: true }));",
            ]
        ),
        encoding="utf-8",
    )

    # Clean safe Python & TS files (True Negative traps -> MUST produce 0 findings!)
    (repo / "safe_backend.py").write_text(
        "\n".join(
            [
                "import yaml",
                "",
                "def find_user_safe(cursor, uid):",
                '    return cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))',
                "",
                "def load_yaml_safe(yml):",
                "    return yaml.safe_load(yml)",
                "",
                '@app.delete("/orders/{order_id}")',
                "def delete_order_safe(order_id: int, user=Depends(get_current_user)):",
                "    return {'deleted': order_id, 'by': user}",
            ]
        ),
        encoding="utf-8",
    )
    (repo / "safe_ui.tsx").write_text(
        "export function SafeTitle({ text }: { text: string }) { return <h1>{text}</h1>; }\n",
        encoding="utf-8",
    )

    now = datetime.now(UTC)
    contract = AuthorizationContract(
        engagement_id="mode-d-deep-sast",
        client_name="Client Repo",
        authorized_by="CTO",
        valid_from=now - timedelta(minutes=2),
        valid_until=now + timedelta(minutes=20),
        allowed_hosts=[],
        allowed_local_roots=[str(repo)],
        allowed_methods=["sast"],
    )
    res = LocalSastAuditor(orch.guardian).scan_directory(repo, contract)
    findings = res["findings"]
    fids = [f.finding_id for f in findings]

    # All deep backend & JS/TS vulnerabilities MUST be caught
    assert any(i.startswith("SAST-PY-SQLI-") for i in fids)
    assert sum(1 for i in fids if i.startswith("SAST-PY-UNSAFE-DESER-")) == 2
    assert any(i.startswith("SAST-PY-ROUTE-NO-AUTHZ-") for i in fids)
    assert any(i.startswith("SAST-JS-DOM-XSS-") for i in fids)
    assert any(i.startswith("SAST-JS-CHILD-EXEC-") for i in fids)
    assert any(i.startswith("SAST-JS-ROUTE-NO-AUTHZ-") for i in fids)

    # Clean safe files MUST produce ZERO false positives!
    assert not any("safe_backend.py" in f.affected_component for f in findings)
    assert not any("safe_ui.tsx" in f.affected_component for f in findings)
