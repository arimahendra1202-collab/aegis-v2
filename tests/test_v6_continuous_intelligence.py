"""AEGIS V6 Continuous Intelligence & Verified Self-Evolution Tests:
- Persistent Epistemic Memory (VERIFIED_FACT / HYPOTHESIS / CONFIRMED_ERROR / UNVERIFIED_EXTERNAL + migration)
- Bounded Agentic Loop (Recall -> Execute -> Self-Evaluate -> Bounded Refine)
- Automated Regression Test Synthesizer (AST validation + live pytest execution + SQLite resolution)
- Multi-Agent Consensus, Disagreement & Hallucination Detection + 14-Check QA Gate
- Safe AI Code-Change Governance (protecting Scope Guardian as HIGH_RISK_APPROVAL_REQUIRED + rollback)
- Objective V5 vs V6 Benchmark verification
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from aegis.agents.base import AgentContext, BaseAgent
from aegis.governance.change_gate import SafeChangeGovernanceEngine
from aegis.intelligence.consensus import MultiAgentConsensusEngine
from aegis.intelligence.regression_gen import AutoRegressionTestSynthesizer
from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AegisFinding,
    AgentResult,
    AgentTask,
    ChangeRiskTier,
    ConfidenceCalibration,
    EpistemicStatus,
    FindingStatus,
    ReflectionRecord,
    Severity,
    TechnologySignal,
    ThreatScenario,
    WebsiteProfile,
)
from aegis.orchestration.engine import AegisOrchestrator


def test_epistemic_memory_separation_promotion_and_legacy_migration(tmp_path: Path) -> None:
    db_file = tmp_path / "epistemic.db"
    # 1. Create a legacy V5-style table WITHOUT epistemic_status column to prove safe migration
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            """
            CREATE TABLE memory_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                layer TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                topic TEXT NOT NULL,
                content TEXT NOT NULL,
                source TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                confidence REAL NOT NULL DEFAULT 0.8,
                tags_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(layer, content_hash)
            )
            """
        )

    mem = AegisMemoryStore(db_path=db_file, client_data_dir=tmp_path / "clients")
    id_fact = mem.put(
        "semantic",
        "spf_policy_rule",
        "RFC 7208 forbids multiple v=spf1 records on one domain",
        "rfc7208",
        epistemic_status=EpistemicStatus.VERIFIED_FACT,
        verified_by="qa_gate",
    )
    id_hyp = mem.put(
        "semantic",
        "spf_policy_rule",
        "Domain might use custom DKIM selector dkim2026",
        "heuristic",
        epistemic_status=EpistemicStatus.HYPOTHESIS,
    )
    id_err = mem.put(
        "episodic",
        "spf_policy_rule",
        "Mistakenly recommended _spf.google.com on Hostinger DNS",
        "v4_bug",
        epistemic_status=EpistemicStatus.CONFIRMED_ERROR,
    )
    assert id_fact > 0 and id_hyp > 0 and id_err > 0

    # Strict verified-only query MUST NOT return hypotheses or confirmed errors
    verified_hits = mem.search("spf_policy_rule", verified_only=True)
    assert len(verified_hits) == 1
    assert verified_hits[0]["id"] == id_fact

    # Recall helper separates verified facts, known errors, and hypotheses cleanly
    buckets = mem.recall_for_agent("security_audit", "spf_policy_rule")
    assert len(buckets["verified_facts"]) == 1
    assert len(buckets["known_errors"]) == 1
    assert len(buckets["hypotheses"]) == 1

    # Promote hypothesis -> VERIFIED_FACT with provenance
    assert mem.promote_epistemic_status(id_hyp, EpistemicStatus.VERIFIED_FACT, verified_by="dns_check") is True
    verified_after = mem.search("spf_policy_rule", verified_only=True)
    assert len(verified_after) == 2


def test_bounded_agentic_loop_recalls_memory_and_refines_after_self_eval(tmp_path: Path) -> None:
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    orch = AegisOrchestrator(tmp_path)
    orch.memory.put(
        "procedural",
        "dummy_agent_rule",
        "Always include sanitized evidence on findings",
        "test",
        epistemic_status=EpistemicStatus.VERIFIED_FACT,
        tags=["dummy_agent"],
    )

    class _SelfRefiningAgent(BaseAgent):
        agent_id = "dummy_agent"
        role = "Dummy Self-Refining Agent"
        permissions = ("test_perm",)
        success_criteria = "Must self-correct missing evidence on pass 2."

        def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
            feedback = task.payload.get("_self_eval_feedback")
            ev = "Recovered valid sanitized evidence" if feedback else ""
            return AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=True,
                summary="Pass completed",
                findings=[
                    AegisFinding(
                        finding_id="TEST-REFINE-01",
                        title="Refinement test",
                        affected_component="local",
                        sanitized_evidence=ev,
                        confidence=0.9,
                        severity=Severity.LOW,
                        source_capability="test",
                    )
                ],
            )

    agent = _SelfRefiningAgent()
    res = agent.run(orch.ctx, AgentTask(task_id="t-refine", goal="dummy_agent_rule check"))
    assert res.success is True
    assert res.recalled_lessons_count >= 1
    assert res.refinement_passes == 2
    assert res.self_evaluation_passed is True


def test_auto_regression_synthesizer_generates_and_executes_real_pytest(tmp_path: Path) -> None:
    mem = AegisMemoryStore(db_path=tmp_path / "reg.db", client_data_dir=tmp_path / "clients")
    rec = ReflectionRecord(
        agent_id="remediation",
        task_id="t-err-1",
        outcome="FAILURE",
        error_classification="QA-02-STACK-ALIGNMENT",
        root_cause="Recommended nginx.conf on Firebase Hosting target",
        lesson_learned="Bind remediation strictly to WebsiteProfile tech_stack.",
    )
    mem.record_reflection(rec)
    open_errs = mem.list_open_errors()
    assert len(open_errs) == 1

    art = AutoRegressionTestSynthesizer().synthesize(
        error_classification=open_errs[0]["error_classification"],
        root_cause=open_errs[0]["root_cause"],
        error_signature=open_errs[0]["error_signature"],
        output_dir=tmp_path / "synthesized",
        run_pytest=True,
        memory=mem,
    )
    assert art.syntax_valid is True
    assert art.executed is True
    assert art.passed is True
    assert Path(art.file_path).exists()
    # Error MUST now be marked RESOLVED in SQLite error_tracking
    assert mem.list_open_errors() == []


def test_multi_agent_consensus_and_14_check_qa_catch_hallucinations_and_disagreements() -> None:
    profile = WebsiteProfile(
        target_url="https://laravel-app.test/",
        domain="laravel-app.test",
        tech_stack=[TechnologySignal(name="Laravel / PHP", category="Framework", evidence="XSRF-TOKEN")],
        headers_observed={"set-cookie": "onixgaming=eyJpdiI6ImFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6In0=; Path=/"},
        email_security={"spf_policy": "missing", "spf_records": []},
    )
    f_bad = AegisFinding(
        finding_id="WEB-HDR-CSP-MISSING",
        title="Missing CSP",
        affected_component="https://laravel-app.test/",
        sanitized_evidence="CSP absent",
        validation_status=FindingStatus.CONFIRMED,
        confidence=0.93,
        confidence_calibration=ConfidenceCalibration(
            evidence_type="DIRECT",
            base_score=0.9,
            corroboration_bonus=0.05,
            false_positive_penalty=0.02,
            calibrated_score=0.93,
            rationale="direct",
        ),
        severity=Severity.HIGH,  # Mismatch vs CVSS 4.2 MEDIUM
        cvss_score=4.2,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        remediation="Periksa firestore.rules dan hindari dangerouslySetInnerHTML",
        source_capability="cap.audit.deep_website_analysis",
    )
    bad_threat = ThreatScenario(
        threat_id="TM-BAD-COOKIE",
        stride_category="Elevation of Privilege",
        risk_domain="Session",
        title="Hallucinated cookie threat",
        trust_boundary="Browser",
        conceptual_scenario="Claims cookie failure without cookie finding.",
        failed_or_missing_controls=["Cookie HttpOnly/Secure/SameSite"],
        user_impact="impact",
        business_impact="impact",
        evidence_backed=True,
        related_finding_ids=["WEB-HDR-CSP-MISSING"],
    )

    aligned_findings, cons = MultiAgentConsensusEngine().evaluate(
        findings=[f_bad],
        profile=profile,
        threats=[bad_threat],
        peer_opinions=[
            {
                "agent": "aegis_qa_skeptic",
                "finding_id": "WEB-HDR-CSP-MISSING",
                "proposed_severity": "LOW",
                "reason": "Secondary defense-in-depth",
            }
        ],
    )
    # Consensus auto-aligned severity from HIGH -> MEDIUM per CVSS 4.2, caught hallucinated cookie & stack drift & peer dispute
    assert aligned_findings[0].severity == Severity.MEDIUM
    assert len(cons.hallucination_flags) >= 2
    assert len(cons.disagreements) >= 3

    qa = ReportQualityAssuranceGate().review(
        findings=[f_bad],
        profile=profile,
        consensus_report=cons,
        modes_used=["MODE_B_DEEP_WEBSITE"],
        technical_md="TIDAK mengklaim\nWEB-HDR-CSP-MISSING",
    )
    assert qa.checks_run == 14
    assert qa.passed is False
    issue_ids = {i.check_id for i in qa.issues}
    assert "QA-11-CVSS-SEVERITY-ALIGNMENT" in issue_ids
    assert "QA-12-HALLUCINATION-STACK-DRIFT" in issue_ids
    assert "QA-13-RAW-COOKIE-BLOB-GUARD" in issue_ids
    assert "QA-14-AGENT-DISAGREEMENT-CHECK" in issue_ids


def test_safe_change_governance_protects_scope_guardian_and_allows_validated_low_risk() -> None:
    gate = SafeChangeGovernanceEngine(Path.cwd())

    # High-risk change touching Scope Guardian MUST BE BLOCKED without human approval
    blocked = gate.evaluate_change(["src/aegis/governance/scope_guardian.py"], approval_granted=False)
    assert blocked.risk_tier == ChangeRiskTier.HIGH_RISK_APPROVAL_REQUIRED
    assert blocked.requires_human_approval is True
    assert blocked.allowed_to_commit is False
    assert "git checkout" in blocked.rollback_command

    # Low-risk valid test file with Git isolation MUST BE ALLOWED
    allowed = gate.evaluate_change(["tests/test_v6_continuous_intelligence.py"], approval_granted=False)
    assert allowed.risk_tier == ChangeRiskTier.LOW_RISK
    assert allowed.validation_passed is True
    assert allowed.isolation_verified is True
    assert allowed.allowed_to_commit is True
