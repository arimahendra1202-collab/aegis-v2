"""AEGIS V11 Neuro-Symbolic CoALA Cognitive Architecture Tests:
- Ablation 1: Static Single-Pass vs Closed-Loop OODA Round 2 (MasterOrchestrator discovers unlinked OpenAPI spec)
- Ablation 2: Analogical Principle Transfer to UNSEEN `FastAPI` stack after cold restart (0% -> 100%, 0 stack drift)
- Ablation 3: Genuine Pass 1 -> Pass 2 Self-Evaluation & Belief Revision (cross-artifact contradiction + prior error)
- Ablation 4: Dynamic Attack-Path Graph Traversal, Semantic Business Materiality & Host-AI Bidirectional Memory
- Ablation 5: Honest 16-Agent Cognitive Taxonomy + QA-17 Contradiction & Anti-Fake-LLM Honesty Gate
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from aegis.benchmark.v11_cognitive_lab import V11CognitiveAblationLab
from aegis.models import (
    AnalogicalCase,
    CognitiveHypothesis,
    HostAiAgentContribution,
    HostAiFindingEnrichment,
    HostAiOverlay,
)
from aegis.orchestration.engine import AegisOrchestrator
from aegis.routing.host_bridge import HostAiParallelBridge


def test_v11_cognitive_ablation_lab_proves_ooda_transfer_and_belief_revision() -> None:
    rep = V11CognitiveAblationLab(Path.cwd()).run()

    # 1. Closed-Loop OODA Adaptation beats Static Single-Pass WITHOUT hardcoding target paths!
    assert rep.static_found_hidden_openapi is False
    assert rep.adaptive_found_hidden_openapi is True
    assert rep.adaptive_ooda_findings > rep.static_single_pass_findings
    assert rep.orchestrator_round2_decision == "ADAPT_TARGETED_PROBE"

    # 2. Cold-Restart Principle Transfer to UNSEEN `FastAPI` stack (Memory OFF 0% -> Memory ON 100%)
    assert rep.transfer_accuracy_before == 0.0
    assert rep.transfer_accuracy_after == 1.0
    assert len(rep.analogical_cases_transferred) >= 1
    assert rep.zero_cross_stack_drift_verified is True

    # 3. Genuine Pass 1 -> Pass 2 Self-Evaluation & Contradiction Belief Revision
    assert rep.validation_refinement_passes == 2
    assert rep.validation_belief_revisions >= 1
    assert rep.contradiction_downgraded_to_potential is True

    # 4. Dynamic Component Graph Attack Paths & Semantic Fintech Business Materiality
    assert rep.dynamic_attack_paths_count >= 1
    assert "Finansial" in rep.business_sector or "Transaksional" in rep.business_sector
    assert rep.business_sensitivity_tier == "CRITICAL_DATA"

    # 5. Honest 16-Agent Taxonomy (zero bloated new agents, exact 16 total) + 17-Check QA Gate
    assert rep.agents_deterministic_guard + rep.agents_symbolic_coala + rep.agents_hybrid_neuro_symbolic == 16
    assert rep.agents_deterministic_guard >= 7
    assert rep.agents_symbolic_coala >= 6
    assert rep.agents_hybrid_neuro_symbolic >= 1
    assert rep.llm_calls_executed_offline == 0  # honest when running offline!
    assert rep.qa_17_passed is True
    assert rep.qa_17_caught_contradiction_trap is True
    assert rep.qa_17_caught_fake_llm_claim is True


def test_v11_host_ai_bridge_integrates_hypotheses_validation_challenges_and_cases(tmp_path: Path) -> None:
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    orch = AegisOrchestrator(tmp_path)

    # Create a real report JSON via reporter to verify bidirectional Host-AI integration
    from aegis.models import (
        AegisFinding,
        ConfidenceCalibration,
        FindingStatus,
        Severity,
        WebsiteProfile,
    )

    sample_f = AegisFinding(
        finding_id="WEB-API-PUBLIC-SPEC-EXPOSED",
        title="Public OpenAPI Spec",
        affected_component="https://hostbridge.test/openapi.json",
        sanitized_evidence="GET /openapi.json returned HTTP 200 JSON spec with paths.",
        validation_status=FindingStatus.CONFIRMED,
        confidence=0.92,
        confidence_calibration=ConfidenceCalibration(
            evidence_type="DIRECT_PROTOCOL_OR_DOM_OBSERVATION",
            base_score=0.90,
            corroboration_bonus=0.05,
            false_positive_penalty=0.02,
            calibrated_score=0.92,
            rationale="Direct JSON check",
        ),
        severity=Severity.MEDIUM,
        cwe_id="CWE-200",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        external_verification_boundary="Backend auth middleware requires Mode C/D.",
        source_capability="cap.audit.deep_website_analysis",
    )
    rep_dir = tmp_path / "reports"
    files = orch.reporter.write_bundle(
        rep_dir,
        None,
        [sample_f],
        "https://hostbridge.test/",
        profile=WebsiteProfile(target_url="https://hostbridge.test/", domain="hostbridge.test", final_url="https://hostbridge.test/"),
        dual_reports=True,
        working_memory={"facts_count": 1, "hypotheses": [], "belief_revisions_count": 0, "llm_calls_executed": 0},
    )
    overlay = HostAiOverlay(
        agent_contributions=[
            HostAiAgentContribution(
                aegis_agent_id="root_cause_analysis",
                host_subagent_role="Host-AI Threat & Cognitive Analyst",
                summary="Challenged severity/validation status and added backend authz hypothesis.",
            )
        ],
        finding_enrichments=[
            HostAiFindingEnrichment(
                finding_id="WEB-API-PUBLIC-SPEC-EXPOSED",
                deep_root_cause_note="OpenAPI documentation route was left mounted on production router.",
                proposed_validation_status="POTENTIAL",  # Challenge CONFIRMED -> POTENTIAL pending endpoint check!
            )
        ],
        proposed_hypotheses=[
            CognitiveHypothesis(
                hypothesis_id="HYP-HOST-ADMIN-AUTH",
                statement="Paths listed in OpenAPI require Mode C auth verification.",
                status="PROPOSED",
                confidence=0.80,
                evidence_refs=["WEB-API-PUBLIC-SPEC-EXPOSED"],
            )
        ],
        proposed_cases=[
            AnalogicalCase(
                case_id="CASE-HOSTAI-OPENAPI-200",
                source_stack_tokens=["fastapi"],
                weakness_mechanism="api_access_and_cors_boundary",
                cwe_family="CWE-200",
                abstract_principle="Production builds must disable or gate API schema endpoints.",
                remediation_principle="Mount OpenAPI/Swagger routes conditionally behind non-prod env flags or admin auth.",
                verification_principle="Confirm HTTP 404/403 on production spec URL.",
                verified_by="host_ai_parallel",
            )
        ],
        lessons_learned=[f"Verified Host-AI cognitive lesson {datetime.now(UTC).isoformat()}"],
    )
    res = HostAiParallelBridge().apply_overlay(
        files["json"],
        overlay,
        include_pdf=False,
        memory=orch.memory,
        registry=orch.registry,
    )
    assert res["host_ai_belief_revisions"] == 1
    assert "CASE-HOSTAI-OPENAPI-200" in res["distilled_analogical_cases"]

    updated_json = json.loads(Path(res["report_files"]["json"]).read_text(encoding="utf-8"))
    assert updated_json["findings"][0]["validation_status"] == "POTENTIAL"
    wm_hyp_ids = [h["hypothesis_id"] for h in updated_json["working_memory"]["hypotheses"]]
    assert "HYP-HOST-ADMIN-AUTH" in wm_hyp_ids
