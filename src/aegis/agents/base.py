"""Base Agent interface for the 16-agent AEGIS V2 organization."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING

from aegis.models import AgentResult, AgentTask, ModelTier, ReflectionRecord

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
    """Typed contract for every AEGIS agent with permissions, reflection, and measurable outcomes."""

    agent_id: str
    role: str
    permissions: tuple[str, ...]
    preferred_tier: ModelTier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria: str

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
            )
            res.reflection = self.reflect(res)
            return res

        try:
            res = self.execute(ctx, task)
        except Exception as exc:
            res = AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=False,
                summary=f"Eksekusi gagal: {exc}",
                errors=[f"{type(exc).__name__}: {exc}"],
                model_tier_used=self.preferred_tier,
            )
        res.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        res.reflection = self.reflect(res)
        return res

    @abstractmethod
    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        """Executes the agent's specialized responsibility."""

    def reflect(self, result: AgentResult) -> ReflectionRecord:
        """Default Observe -> Evaluate -> Reflect hook producing actionable learning records."""
        if result.success:
            return ReflectionRecord(
                agent_id=self.agent_id,
                task_id=result.task_id,
                outcome="SUCCESS",
                lesson_learned=f"{self.role} menyelesaikan tugas '{result.task_id}' dalam {result.duration_ms} ms.",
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
