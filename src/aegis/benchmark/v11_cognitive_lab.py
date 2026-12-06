"""AEGIS V11 Cognitive Architecture & Controlled Ablation Benchmark Laboratory.

Measures GENUINE cognitive capability growth (NOT code size or static rule bloat) across 5 controlled ablations:
1. Static Single-Pass vs Closed-Loop OODA Round 2 Adaptation (discovers unlinked OpenAPI spec from SPA/JS hints)
2. Memory OFF vs Memory ON Cold-Restart Analogical Transfer onto UNSEEN `FastAPI` stack (0 AdaptiveStrategyRules!)
3. Genuine Pass 1 -> Pass 2 Self-Evaluation & Belief Revision (`FindingValidationAgent` catches & downgrades contradiction)
4. Dynamic Multi-Hop Component Graph Attack Paths & Semantic Business Materiality (`CRITICAL_DATA`)
5. Honest 16-Agent Cognitive Taxonomy Audit (`DETERMINISTIC_GUARD` vs `SYMBOLIC_COALA_LOOP` vs `HYBRID_NEURO_SYMBOLIC`)
   + 17-Check QA Gate (`QA-17-COGNITIVE-HONESTY-AND-CONTRADICTION`) blocking fake LLM claims & open contradictions.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from aegis.intelligence.agent_evaluator import MultiAgentCognitiveEvaluator
from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.models import (
    AegisFinding,
    AgentTask,
    CognitiveArchitectureMode,
    ConfidenceCalibration,
    EpistemicStatus,
    FindingStatus,
    Severity,
    TechnologySignal,
    WebsiteProfile,
)
from aegis.orchestration.engine import AegisOrchestrator


class V11CognitiveBenchmarkReport(BaseModel):
    run_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    # Ablation 1: Static Single-Pass vs Closed-Loop OODA Round 2
    static_single_pass_findings: int
    static_found_hidden_openapi: bool
    adaptive_ooda_findings: int
    adaptive_found_hidden_openapi: bool
    orchestrator_round2_decision: str
    # Ablation 2: Unseen Tech Stack Transfer (Memory OFF vs Cold-Restarted Memory ON)
    transfer_accuracy_before: float
    transfer_accuracy_after: float
    analogical_cases_transferred: list[str] = Field(default_factory=list)
    zero_cross_stack_drift_verified: bool
    # Ablation 3: Self-Evaluation Pass 1 -> Pass 2 Belief Revision
    validation_refinement_passes: int
    validation_belief_revisions: int
    contradiction_downgraded_to_potential: bool
    # Ablation 4: Dynamic Attack-Path Graph & Semantic Business Materiality
    dynamic_attack_paths_count: int
    business_sector: str
    business_sensitivity_tier: str
    # Ablation 5: Honest 16-Agent Taxonomy & QA-17
    agents_deterministic_guard: int
    agents_symbolic_coala: int
    agents_hybrid_neuro_symbolic: int
    llm_calls_executed_offline: int
    qa_17_passed: bool
    qa_17_caught_contradiction_trap: bool
    qa_17_caught_fake_llm_claim: bool
    # Resource efficiency
    tokens_used: int
    estimated_cost_usd: float
    total_duration_ms: float
    peak_memory_mb: float


class _DynamicSpaFintechHandler(http.server.BaseHTTPRequestHandler):
    """Unseen SPA + Fintech portal where `/openapi.json` is NOT linked from HTML (`<a>`),
    only discoverable via JS API hints + adaptive Round-2 hypothesis probing!"""

    server_version = "Uvicorn"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Contact: mailto:sec@fintech-spa.test\nExpires: 2028-01-01T00:00:00Z\n")
            return
        if self.path == "/static/portal-app.js":
            js = (
                'const apiBase = "/api/v2/transfers";\n'
                'fetch("/api/v2/wallet/balance");\n'
                "//# sourceMappingURL=portal-app.js.map\n"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(js.encode("utf-8"))
            return
        if self.path == "/static/portal-app.js.map":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"version":3,"sources":["src/wallet/transfers.ts"],"mappings":"AAAA"}')
            return
        if self.path == "/openapi.json":
            spec = {
                "openapi": "3.1.0",
                "info": {"title": "Fintech Transfer API", "version": "2.0.0"},
                "paths": {
                    "/api/v2/transfers": {"post": {"summary": "Create transfer"}},
                    "/admin/export-ledger": {"get": {"summary": "Export internal wallet ledger"}},
                },
            }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(spec).encode("utf-8"))
            return
        if self.path == "/.well-known/aegis-nonexistent-error-check":
            self.send_response(404)
            self.end_headers()
            return
        # Root SPA thin HTML shell — deliberately NO <a href="/openapi.json">!
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "Express")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.end_headers()
        self.wfile.write(
            b'<!doctype html><html><head><title>Portal Wallet Fintech</title>'
            b'<script src="/static/portal-app.js"></script></head>'
            b'<body><div id="root"></div></body></html>'
        )

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class V11CognitiveAblationLab:
    """Runs 5 controlled cognitive ablation experiments proving intelligence & learning growth."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or Path.cwd()).resolve()

    def run(self) -> V11CognitiveAblationLab | V11CognitiveBenchmarkReport:
        tracemalloc.start()
        t0 = time.perf_counter()

        spa_srv = socketserver.TCPServer(("127.0.0.1", 0), _DynamicSpaFintechHandler)
        spa_port = spa_srv.server_address[1]
        threading.Thread(target=spa_srv.serve_forever, daemon=True).start()

        try:
            with tempfile.TemporaryDirectory(prefix="aegis_v11_cog_lab_") as tmp:
                tmp_root = Path(tmp)

                def _new_orch(sub: str) -> AegisOrchestrator:
                    sroot = tmp_root / sub
                    sroot.mkdir(parents=True, exist_ok=True)
                    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
                        (sroot / reg).write_text((self.root_dir / reg).read_text(encoding="utf-8"), encoding="utf-8")
                    return AegisOrchestrator(sroot)

                target_url = f"http://127.0.0.1:{spa_port}/"

                # --- ABLATION 1: Single-Pass Static vs Closed-Loop OODA Round 2 ---
                orch_static = _new_orch("ablation_static")
                static_out = orch_static.run_website_intelligence(
                    target_url,
                    query_dns=False,
                    query_ct=False,
                    adaptive_followup=False,
                    dual_reports=False,
                    sandbox_localhost_only=True,
                )
                static_fids = {f.finding_id for f in static_out["findings"]}
                static_openapi = "WEB-API-PUBLIC-SPEC-EXPOSED" in static_fids

                orch_ooda = _new_orch("ablation_ooda")
                ooda_out = orch_ooda.run_website_intelligence(
                    target_url,
                    query_dns=False,
                    query_ct=False,
                    adaptive_followup=True,
                    dual_reports=True,
                    sandbox_localhost_only=True,
                )
                ooda_findings: list[AegisFinding] = list(ooda_out["findings"])
                ooda_fids = {f.finding_id for f in ooda_findings}
                ooda_openapi = "WEB-API-PUBLIC-SPEC-EXPOSED" in ooda_fids
                decs = list(ooda_out.get("orchestration_decisions") or [])
                r2_dec = str(decs[-1].get("decision", "")) if decs else "NONE"
                wm = dict(ooda_out.get("working_memory") or {})

                # --- ABLATION 2: Analogical Transfer Learning (Memory OFF vs Cold-Restarted Memory ON on UNSEEN `FastAPI`) ---
                unseen_profile = WebsiteProfile(
                    target_url="https://unseen-fastapi.example.test/",
                    domain="unseen-fastapi.example.test",
                    tech_stack=[
                        TechnologySignal(name="FastAPI / Starlette", category="API Runtime", evidence="Server: uvicorn")
                    ],
                )
                unseen_finding = AegisFinding(
                    finding_id="WEB-API-UNSEEN-SWAGGER",
                    title="Dokumentasi Swagger UI Terbuka pada FastAPI Produksi",
                    affected_component="https://unseen-fastapi.example.test/docs",
                    sanitized_evidence="GET /docs -> HTTP 200 Swagger UI",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.92,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-200",
                    source_capability="cap.audit.deep_website_analysis",
                )
                # 2a. Memory OFF baseline (shared persistent directory but empty DB before learning!)
                transfer_dir = tmp_root / "ablation_transfer_shared"
                transfer_dir.mkdir(parents=True, exist_ok=True)
                for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
                    (transfer_dir / reg).write_text((self.root_dir / reg).read_text(encoding="utf-8"), encoding="utf-8")

                orch_mem_off = AegisOrchestrator(transfer_dir)
                rem_off = orch_mem_off.run_agent(
                    "remediation",
                    AgentTask(
                        task_id="tr-off",
                        goal="Remediate unseen FastAPI finding without prior memory",
                        payload={"findings": [unseen_finding], "website_profile": unseen_profile.model_dump(mode="json")},
                    ),
                )
                before_cases = list(rem_off.data.get("applied_analogical_case_ids") or [])
                acc_before = 1.0 if before_cases else 0.0

                # 2b. Session 1 runs on the Next.js/OODA site & learns verified AnalogicalCase principles -> SQLite!
                # Reuse `ooda_out` learned cases by calling ContinuousLearningAgent on `orch_mem_off.memory`
                orch_mem_off.run_agent(
                    "continuous_learning",
                    AgentTask(
                        task_id="learn-s1",
                        goal="Distill verified CWE-200 principle from Next.js session",
                        payload={
                            "validated_findings": [f for f in ooda_findings if f.finding_id == "WEB-API-PUBLIC-SPEC-EXPOSED"],
                            "website_profile": WebsiteProfile(
                                target_url="https://seen-nextjs.test/",
                                domain="seen-nextjs.test",
                                tech_stack=[TechnologySignal(name="Next.js", category="Framework", evidence="__NEXT_DATA__")],
                            ).model_dump(mode="json"),
                        },
                    ),
                )

                # 2c. Full Cold-Restart on new AegisOrchestrator instance hitting UNSEEN FastAPI stack!
                orch_cold_restarted = AegisOrchestrator(transfer_dir)
                rem_on = orch_cold_restarted.run_agent(
                    "remediation",
                    AgentTask(
                        task_id="tr-on",
                        goal="Remediate unseen FastAPI finding AFTER cold restart using analogical transfer",
                        payload={"findings": [unseen_finding], "website_profile": unseen_profile.model_dump(mode="json")},
                    ),
                )
                after_cases = list(rem_on.data.get("applied_analogical_case_ids") or [])
                acc_after = 1.0 if after_cases else 0.0
                rem_on_text = rem_on.findings[0].remediation.lower()
                no_cross_drift = ("next.config.mjs" not in rem_on_text) and ("transfer prinsip analogis" in rem_on_text)

                # --- ABLATION 3: Genuine Pass 1 -> Pass 2 Self-Eval & Contradiction Revision ---
                orch_val = _new_orch("ablation_validation")
                orch_val.memory.put(
                    "error",
                    "false_positive:WEB-CONTRA-TRAP",
                    "Confirmed historical false_positive: WEB-CONTRA-TRAP triggered on Vercel edge headers",
                    source="qa_review",
                    epistemic_status=EpistemicStatus.CONFIRMED_ERROR,
                )
                contra_profile = WebsiteProfile(
                    target_url="https://vercel-clean.test/",
                    domain="vercel-clean.test",
                    tech_stack=[TechnologySignal(name="Vercel", category="Hosting", evidence="x-vercel-id")],
                )
                contra_finding = AegisFinding(
                    finding_id="WEB-CONTRA-TRAP",
                    title="Conflicting Nginx Config Claim",
                    affected_component="https://vercel-clean.test/",
                    sanitized_evidence="Header CSP tidak ditemukan di /legacy.",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.92,
                    severity=Severity.HIGH,
                    remediation="Tambahkan add_header CSP pada nginx.conf server block.",
                    source_capability="cap.audit.deep_website_analysis",
                )
                val_res = orch_val.run_agent(
                    "finding_validation",
                    AgentTask(
                        task_id="val-self-rev",
                        goal="Validate contradicting finding against Vercel profile & error memory",
                        payload={"findings": [contra_finding], "website_profile": contra_profile.model_dump(mode="json")},
                    ),
                )
                rev_finding = val_res.findings[0]
                downgraded_ok = (
                    rev_finding.validation_status == FindingStatus.POTENTIAL
                    and bool(rev_finding.metadata.get("belief_revised_in_pass2"))
                )

                # --- ABLATION 4 & 5: Taxonomy Audit & QA-17 Traps ---
                cards = MultiAgentCognitiveEvaluator().evaluate_all(self.root_dir)
                n_guard = sum(1 for c in cards if c.cognitive_mode == CognitiveArchitectureMode.DETERMINISTIC_GUARD)
                n_coala = sum(1 for c in cards if c.cognitive_mode == CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP)
                n_hybrid = sum(1 for c in cards if c.cognitive_mode == CognitiveArchitectureMode.HYBRID_NEURO_SYMBOLIC)

                qa_ooda = ooda_out.get("qa_result") or {}
                qa17_ok = bool(qa_ooda.get("passed")) and int(qa_ooda.get("checks_run", 0)) >= 17

                # QA-17 Traps: open contradiction on CONFIRMED finding + fake external LLM verification claim
                trap_f = AegisFinding(
                    finding_id="TRAP-OPEN-CONTRA",
                    title="Trap Open Contradiction",
                    affected_component="https://t.test/",
                    sanitized_evidence="Observed header missing.",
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
                    external_verification_boundary="Passive only.",
                    source_capability="cap.audit.deep_website_analysis",
                )
                qa_trap_c = ReportQualityAssuranceGate().review(
                    findings=[trap_f],
                    working_memory={"contradictions": ["CROSS_STACK_CONTRADICTION `TRAP-OPEN-CONTRA`: stack mismatch"], "llm_calls_executed": 0},
                    modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
                    technical_md="TIDAK mengklaim\nTRAP-OPEN-CONTRA\nHasil telah diverifikasi oleh LLM eksternal secara penuh.",
                )
                trap_c_ids = [i.check_id for i in qa_trap_c.issues]
                trap_c_msgs = " ".join(i.message for i in qa_trap_c.issues)
                caught_contra_trap = "QA-17-COGNITIVE-HONESTY-AND-CONTRADICTION" in trap_c_ids and "kontradiksi terbuka" in trap_c_msgs
                caught_fake_llm = "QA-17-COGNITIVE-HONESTY-AND-CONTRADICTION" in trap_c_ids and "llm_calls_executed=0" in trap_c_msgs

                _, peak_bytes = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                peak_mb = round(peak_bytes / (1024 * 1024), 2)

                biz_prof = wm.get("business_profile") or {}
                return V11CognitiveBenchmarkReport(
                    run_id=f"bench-v11-cog-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}",
                    static_single_pass_findings=len(static_out["findings"]),
                    static_found_hidden_openapi=static_openapi,
                    adaptive_ooda_findings=len(ooda_findings),
                    adaptive_found_hidden_openapi=ooda_openapi,
                    orchestrator_round2_decision=r2_dec,
                    transfer_accuracy_before=acc_before,
                    transfer_accuracy_after=acc_after,
                    analogical_cases_transferred=after_cases,
                    zero_cross_stack_drift_verified=no_cross_drift,
                    validation_refinement_passes=val_res.refinement_passes,
                    validation_belief_revisions=val_res.belief_revisions,
                    contradiction_downgraded_to_potential=downgraded_ok,
                    dynamic_attack_paths_count=len(wm.get("dynamic_paths") or []),
                    business_sector=str(biz_prof.get("primary_sector", "")),
                    business_sensitivity_tier=str(biz_prof.get("sensitivity_tier", "")),
                    agents_deterministic_guard=n_guard,
                    agents_symbolic_coala=n_coala,
                    agents_hybrid_neuro_symbolic=n_hybrid,
                    llm_calls_executed_offline=int(wm.get("llm_calls_executed", 0)),
                    qa_17_passed=qa17_ok,
                    qa_17_caught_contradiction_trap=caught_contra_trap,
                    qa_17_caught_fake_llm_claim=caught_fake_llm,
                    tokens_used=0,
                    estimated_cost_usd=0.0,
                    total_duration_ms=elapsed_ms,
                    peak_memory_mb=peak_mb,
                )
        finally:
            spa_srv.shutdown()
            spa_srv.server_close()
            if tracemalloc.is_tracing():
                tracemalloc.stop()
