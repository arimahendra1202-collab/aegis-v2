"""Base Agent interface for the 16-agent AEGIS V6 organization.

Upgraded from one-shot execution to a bounded agentic loop:
  Epistemic Memory Recall -> Execute -> Self-Evaluate -> Bounded Refinement (<=2) -> Reflect
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING

from aegis.models import (
    AgentResult,
    AgentTask,
    CognitiveArchitectureMode,
    ModelTier,
    ReflectionRecord,
)

if TYPE_CHECKING:
    from aegis.discovery.engine import DiscoveryEngine, SkillInspector
    from aegis.governance.sanitizer import UntrustedDataSanitizer
    from aegis.governance.scope_guardian import AuthorizationScopeGuardian
    from aegis.memory.store import AegisMemoryStore
    from aegis.registry.store import RegistryStore
    from aegis.reporting.generator import ReportGenerator
    from aegis.routing.model_router import HybridModelRouter


@dataclass
class AgentContext:
    registry: RegistryStore
    guardian: AuthorizationScopeGuardian
    sanitizer: UntrustedDataSanitizer
    memory: AegisMemoryStore
    router: HybridModelRouter
    discovery: DiscoveryEngine
    skill_inspector: SkillInspector
    reporter: ReportGenerator


class BaseAgent(ABC):
    """Typed contract for every AEGIS agent with permissions, epistemic memory recall,
    self-evaluation against success criteria, bounded refinement, and reflection."""

    agent_id: str
    role: str
    permissions: tuple[str, ...]
    preferred_tier: ModelTier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode: CognitiveArchitectureMode = CognitiveArchitectureMode.DETERMINISTIC_GUARD
    success_criteria: str
    max_refinement_passes: int = 2

    def run(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        t0 = time.perf_counter()
        missing = [p for p in task.required_permissions if p not in self.permissions]
        if missing:
            err = f"Agent '{self.agent_id}' tidak memiliki permission: {missing}"
            res = AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=False,
                summary=err,
                errors=[err],
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                model_tier_used=self.preferred_tier,
                cognitive_mode_used=self.cognitive_mode,
                self_evaluation_passed=False,
            )
            res.reflection = self.reflect(res)
            return res

        # Stage 1: Epistemic Memory Recall BEFORE acting (strictly separates verified facts vs known errors)
        recalled_count = 0
        recalled_ctx: dict[str, list[dict[str, object]]] = {
            "verified_facts": [],
            "known_errors": [],
            "hypotheses": [],
        }
        try:
            recalled_ctx = ctx.memory.recall_for_agent(self.agent_id, task.goal, limit=4)
            recalled_count = (
                len(recalled_ctx["verified_facts"])
                + len(recalled_ctx["known_errors"])
                + len(recalled_ctx["hypotheses"])
            )
        except Exception:
            recalled_count = 0

        working_payload = dict(task.payload)
        working_payload["_recalled_memory"] = recalled_ctx
        working_task = task.model_copy(update={"payload": working_payload})

        # Stage 2 & 3: Execute -> Self-Evaluate -> Bounded Refinement (Pass 2 feeds concrete critique!)
        passes = 0
        eval_passed = False
        revisions_acc = 0
        res: AgentResult | None = None
        for attempt in range(1, max(1, self.max_refinement_passes) + 1):
            passes = attempt
            try:
                res = self.execute(ctx, working_task)
            except Exception as exc:
                res = AgentResult(
                    agent_id=self.agent_id,
                    role=self.role,
                    task_id=task.task_id,
                    success=False,
                    summary=f"Eksekusi gagal: {exc}",
                    errors=[f"{type(exc).__name__}: {exc}"],
                    model_tier_used=self.preferred_tier,
                    cognitive_mode_used=self.cognitive_mode,
                    self_evaluation_passed=False,
                )
                break

            revisions_acc += int(res.belief_revisions or 0)
            eval_passed, feedback = self.self_evaluate(res)
            if eval_passed or not res.success or attempt >= self.max_refinement_passes:
                break
            # Feed self-evaluation critique + Pass-1 result back into Pass 2 belief revision!
            next_payload = dict(working_task.payload)
            next_payload["_self_eval_feedback"] = feedback
            next_payload["_previous_findings"] = res.findings
            next_payload["_previous_data"] = res.data
            working_task = working_task.model_copy(update={"payload": next_payload})

        assert res is not None  # nosec B101 - loop executes at least once
        res.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        res.recalled_lessons_count = recalled_count
        if res.cognitive_mode_used == CognitiveArchitectureMode.DETERMINISTIC_GUARD:
            res.cognitive_mode_used = self.cognitive_mode
        res.self_evaluation_passed = eval_passed if res.success else False
        res.refinement_passes = passes
        res.belief_revisions = max(revisions_acc, passes - 1 if eval_passed and passes > 1 else 0)
        res.reflection = self.reflect(res)
        return res

    @abstractmethod
    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        """Executes the agent's specialized responsibility."""

    def self_evaluate(self, result: AgentResult) -> tuple[bool, str]:
        """Evaluates agent output against basic evidence & contract hygiene before handoff."""
        if not result.success:
            return False, "Eksekusi tidak berhasil."
        if not result.summary.strip():
            return False, "Ringkasan hasil kosong."
        for f in result.findings:
            if not f.sanitized_evidence or len(f.sanitized_evidence.strip()) < 3:
                return False, f"Temuan {f.finding_id} tidak memiliki bukti tersanitasi."
        return True, "Memenuhi kriteria evaluasi mandiri."

    def reflect(self, result: AgentResult) -> ReflectionRecord:
        """Causal Observe -> Evaluate -> Reflect hook capturing cognitive mode, memory influence & revisions."""
        if result.success and result.self_evaluation_passed:
            return ReflectionRecord(
                agent_id=self.agent_id,
                task_id=result.task_id,
                outcome="SUCCESS",
                lesson_learned=(
                    f"[{result.cognitive_mode_used.value}] {self.role} | "
                    f"memory_applied={result.memory_influence_applied} (recalled={result.recalled_lessons_count}) | "
                    f"revisions={result.belief_revisions} | passes={result.refinement_passes} | "
                    f"summary={result.summary[:160]}"
                ),
            )
        err_text = "; ".join(result.errors) or result.summary
        return ReflectionRecord(
            agent_id=self.agent_id,
            task_id=result.task_id,
            outcome="FAILURE",
            error_classification="EXECUTION_OR_POLICY_ERROR",
            root_cause=err_text,
            lesson_learned=f"Kegagalan pada {self.role}: {err_text}",
            proposed_improvement=f"Tambahkan validasi pra-kondisi atau fallback pada {self.agent_id}.",
            proposed_test_case=f"test_{self.agent_id}_handles_error_{result.task_id}",
        )
