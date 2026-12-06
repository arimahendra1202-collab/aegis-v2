"""AEGIS V5 Host-AI Parallel Takeover Bridge (`HOST_AI_PARALLEL`).

Allows the Host AI (Antigravity + parallel specialized subagents) to temporarily step into
AEGIS's AI-reasoning agent seats (`root_cause_analysis`, `remediation`, `autonomous_research`,
`finding_validation`, `professional_reporting`) when no standalone local/cloud LLM endpoint is
configured — while keeping 100% of AEGIS's deterministic evidence gathering, sanitization,
10-check Independent QA Gate, SQLite memory persistence, and 3-Report PDF generation intact.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.intelligence.analogical_memory import AnalogicalReasoningEngine
from aegis.intelligence.reasoning_engine import AutoStrategyDistiller
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AegisFinding,
    CognitiveWorkingMemorySnapshot,
    DeferredAction,
    FindingStatus,
    HostAiOverlay,
    ModelTier,
    PatchValidationResult,
    ReflectionRecord,
    RiskCorrelation,
    SecurityCoverageItem,
    ThreatScenario,
    WebsiteProfile,
)
from aegis.registry.store import RegistryStore
from aegis.reporting.generator import ReportGenerator


class HostAiParallelBridge:
    """Merges verified Host-AI parallel subagent reasoning back into an AEGIS report bundle,
    re-runs the 10-check Independent QA Gate, persists lessons learned, and regenerates all 3 reports."""

    def __init__(self) -> None:
        self.sanitizer = UntrustedDataSanitizer()
        self.reporter = ReportGenerator()

    def _clean(self, text: str | None) -> str | None:
        if not text:
            return None
        return self.sanitizer.sanitize(text.strip(), max_length=len(text) + 1).sanitized_text

    def apply_overlay(
        self,
        report_json_path: Path,
        overlay: HostAiOverlay,
        *,
        output_dir: Path | None = None,
        include_pdf: bool = True,
        memory: AegisMemoryStore | None = None,
        registry: RegistryStore | None = None,
    ) -> dict[str, Any]:
        raw_report = json.loads(report_json_path.read_text(encoding="utf-8"))
        eng_id = str(raw_report.get("engagement_id") or report_json_path.stem.replace("aegis_report_", ""))
        scope_summary = str(raw_report.get("scope_summary") or raw_report.get("client_name") or "target")
        modes_str = str(raw_report.get("modes_used") or "MODE_A_PASSIVE_INTEL, MODE_B_DEEP_WEBSITE")
        modes_used = [m.strip() for m in modes_str.split(",") if m.strip()]

        profile = (
            WebsiteProfile.model_validate(raw_report["profile"])
            if raw_report.get("profile")
            else None
        )
        findings = [AegisFinding.model_validate(f) for f in (raw_report.get("findings") or [])]
        threats = [ThreatScenario.model_validate(t) for t in (raw_report.get("threats") or [])]
        correlations = [
            RiskCorrelation.model_validate(c) for c in (raw_report.get("correlations") or [])
        ]
        deferred = [
            DeferredAction.model_validate(d) for d in (raw_report.get("deferred_actions") or [])
        ]
        patch_vals = [
            PatchValidationResult.model_validate(p)
            for p in (raw_report.get("patch_validations") or [])
        ]
        coverage = [
            SecurityCoverageItem.model_validate(c)
            for c in (raw_report.get("coverage_matrix") or [])
        ]
        raw_wm = raw_report.get("working_memory")
        wm = (
            CognitiveWorkingMemorySnapshot.model_validate(raw_wm)
            if isinstance(raw_wm, dict) and raw_wm
            else CognitiveWorkingMemorySnapshot(facts_count=sum(1 for f in findings if f.validation_status == FindingStatus.CONFIRMED))
        )

        # 1. Merge finding-level parallel AI reasoning & evidence-gated belief challenges
        enrichment_by_id = {e.finding_id: e for e in overlay.finding_enrichments}
        enriched_findings: list[AegisFinding] = []
        enriched_count = 0
        host_revisions = 0
        for f in findings:
            enr = enrichment_by_id.get(f.finding_id)
            if not enr:
                enriched_findings.append(f)
                continue
            enriched_count += 1
            updates: dict[str, Any] = {}
            meta = dict(f.metadata)
            meta["enriched_by_host_ai"] = True
            meta["host_ai_operator"] = overlay.operator_ai

            # Evidence-gated Host-AI belief revision (can DOWNGRADE overclaims to POTENTIAL, never force empty CONFIRMED!)
            if enr.proposed_validation_status:
                prop = enr.proposed_validation_status.strip().upper()
                if prop in {"POTENTIAL", "NOT_ASSESSED", "INFORMATIONAL"} and f.validation_status == FindingStatus.CONFIRMED:
                    updates["validation_status"] = FindingStatus(prop)
                    meta["host_ai_status_challenge"] = f"Downgraded {f.validation_status.value} -> {prop}"
                    host_revisions += 1
                elif prop == "CONFIRMED" and len((f.sanitized_evidence or "").strip()) >= 8 and f.confidence >= 0.85:
                    updates["validation_status"] = FindingStatus.CONFIRMED

            updates["metadata"] = meta

            rc_note = self._clean(enr.deep_root_cause_note)
            if rc_note and rc_note not in f.root_cause:
                updates["root_cause"] = f"{f.root_cause} [Host-AI Deep Analysis]: {rc_note}"

            th_note = self._clean(enr.contextual_threat_note)
            if th_note and th_note not in f.conceptual_risk_scenario:
                base_sc = f.conceptual_risk_scenario.strip()
                updates["conceptual_risk_scenario"] = (
                    f"{base_sc} [Host-AI Context]: {th_note}" if base_sc else th_note
                )

            patch_note = self._clean(enr.stack_specific_patch_note)
            if patch_note and f.remediation_layers is not None:
                cur_perm = f.remediation_layers.permanent_remediation
                if patch_note not in cur_perm:
                    new_rl = f.remediation_layers.model_copy(
                        update={
                            "permanent_remediation": f"{cur_perm} [Host-AI Architect Note]: {patch_note}"
                        }
                    )
                    updates["remediation_layers"] = new_rl
                    updates["remediation"] = new_rl.permanent_remediation

            biz_note = self._clean(enr.business_owner_note)
            if biz_note and f.business_explanation is not None:
                cur_what = f.business_explanation.what_could_happen
                if biz_note not in cur_what:
                    updates["business_explanation"] = f.business_explanation.model_copy(
                        update={"what_could_happen": f"{cur_what} ({biz_note})"}
                    )

            enriched_findings.append(f.model_copy(update=updates))

        # 2. Merge Host-AI Cognitive Hypotheses into Shared CoALA Working Memory & Analogical Memory
        existing_hids = {h.hypothesis_id for h in wm.hypotheses}
        merged_hyps = list(wm.hypotheses)
        for h in overlay.proposed_hypotheses:
            if h.hypothesis_id not in existing_hids:
                merged_hyps.append(h.model_copy(update={"source": overlay.operator_ai}))
                existing_hids.add(h.hypothesis_id)

        stored_cases: list[str] = []
        if memory is not None and overlay.proposed_cases:
            analogy = AnalogicalReasoningEngine(memory)
            for case in overlay.proposed_cases:
                if analogy.store_verified_case(case, source=f"host_ai_parallel:{overlay.operator_ai}"):
                    stored_cases.append(case.case_id)

        updated_wm = wm.model_copy(
            update={
                "hypotheses": merged_hyps,
                "belief_revisions_count": wm.belief_revisions_count + host_revisions,
                "memory_transfers_applied": sorted(set(wm.memory_transfers_applied) | set(stored_cases)),
            }
        )

        # 2b. Append any new conceptual threats identified by Host-AI Threat Researcher (deduplicated)
        existing_tids = {t.threat_id for t in threats}
        for raw_t in overlay.additional_threats:
            t_obj = ThreatScenario.model_validate(raw_t)
            if t_obj.threat_id not in existing_tids:
                threats.append(t_obj)
                existing_tids.add(t_obj.threat_id)

        # 3. Build unified multi-agent telemetry showing parallel Host-AI agent seats
        agent_telemetry: list[dict[str, Any]] = [
            {
                "agent_id": "security_audit",
                "role": "Security Audit Agent (Deterministic Evidence Collection)",
                "success": True,
                "duration_ms": 0.0,
                "model_tier": ModelTier.TIER_0_DETERMINISTIC.value,
                "tokens_used": 0,
                "summary": f"Bukti teknis pasif dikumpulkan dari {report_json_path.name} ({len(findings)} temuan).",
            }
        ]
        for contrib in overlay.agent_contributions:
            agent_telemetry.append(
                {
                    "agent_id": contrib.aegis_agent_id,
                    "role": self._clean(contrib.host_subagent_role) or contrib.host_subagent_role,
                    "success": True,
                    "duration_ms": contrib.duration_ms,
                    "model_tier": ModelTier.HOST_AI_PARALLEL.value,
                    "tokens_used": 0,
                    "summary": self._clean(contrib.summary) or contrib.summary,
                }
            )

        host_ai_meta = {
            "operator_ai": overlay.operator_ai,
            "execution_mode": overlay.execution_mode,
            "active_seats": [c.aegis_agent_id for c in overlay.agent_contributions],
            "contributions": [
                {
                    "aegis_agent_id": c.aegis_agent_id,
                    "host_subagent_role": self._clean(c.host_subagent_role),
                    "summary": self._clean(c.summary),
                    "key_insights": [self._clean(k) for k in c.key_insights if k],
                }
                for c in overlay.agent_contributions
            ],
            "additional_business_summary": self._clean(overlay.additional_business_summary),
            "qa_review_notes": [self._clean(n) for n in overlay.qa_review_notes if n],
            "enriched_findings_count": enriched_count,
        }

        # 4. Persist lessons learned to SQLite memory if available
        lessons_stored = 0
        if memory is not None and overlay.lessons_learned:
            for idx, lesson in enumerate(overlay.lessons_learned, start=1):
                clean_lesson = self._clean(lesson)
                if not clean_lesson:
                    continue
                memory.record_reflection(
                    ReflectionRecord(
                        agent_id="host_ai_parallel_reviewer",
                        task_id=f"host-ai-{eng_id}-{idx}",
                        outcome="SUCCESS",
                        lesson_learned=clean_lesson,
                        resolution_status="RESOLVED",
                    )
                )
                lessons_stored += 1

        # 5. Regenerate full 3-Report System (A Business Owner, B Technical, C Internal AI) + 10-Check QA Gate
        target_dir = output_dir or report_json_path.parent
        files = self.reporter.write_bundle(
            target_dir,
            None,
            enriched_findings,
            scope_summary,
            include_pdf=include_pdf,
            dual_reports=True,
            include_internal_report=True,
            profile=profile,
            threats=threats,
            correlations=correlations,
            deferred_actions=deferred,
            patch_validations=patch_vals,
            coverage_matrix=coverage,
            working_memory=updated_wm.model_dump(mode="json"),
            modes_used=modes_used,
            agent_telemetry=agent_telemetry,
            host_ai_meta=host_ai_meta,
            memory_stats=memory.stats() if memory else {},
            repeat_error_stats=memory.repeat_error_metrics() if memory else {},
            registry_summary=registry.summary() if registry else {},
        )
        qa_res = self.reporter.last_qa_result
        # 6. V8 Auto-Strategy Distillation: permanently upgrade offline Tier 0 AEGIS when QA Gate passes!
        distilled_ids: list[str] = []
        if memory is not None and qa_res is not None and qa_res.passed:
            distilled = AutoStrategyDistiller(memory).distill_from_overlay(
                overlay=overlay,
                findings=enriched_findings,
                profile=profile,
                qa_passed=qa_res.passed,
            )
            distilled_ids = [r.strategy_id for r in distilled]

        return {
            "engagement_id": eng_id,
            "enriched_findings_count": enriched_count,
            "active_host_ai_seats": host_ai_meta["active_seats"],
            "lessons_stored": lessons_stored,
            "distilled_strategies": distilled_ids,
            "distilled_analogical_cases": stored_cases,
            "host_ai_belief_revisions": host_revisions,
            "qa_result": qa_res.model_dump(mode="json") if qa_res else None,
            "report_files": {k: str(v) for k, v in files.items()},
        }
