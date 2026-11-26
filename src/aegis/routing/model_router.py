"""Hybrid Intelligent Model Router with Client Confidentiality Privacy Gate."""

from __future__ import annotations

import os
from dataclasses import dataclass

from aegis.models import ConfidentialityLevel, DataHandlingPolicy, ModelTier


@dataclass(frozen=True)
class RoutingDecision:
    tier: ModelTier
    provider: str
    model_name: str
    reason: str
    external_call_allowed: bool
    estimated_cost_per_1k_tokens: float


class HybridModelRouter:
    """Routes tasks across Tier 0 (Deterministic), Tier 1 (Lightweight), and Tier 2 (Reasoning)
    while strictly enforcing client privacy constraints and host hardware limits."""

    def __init__(self) -> None:
        self.local_router_url = os.environ.get("AEGIS_LOCAL_ROUTER_URL", "http://127.0.0.1:20128")
        self.tier1_model = os.environ.get("AEGIS_TIER1_MODEL", "gemini-2.5-flash")
        self.tier2_model = os.environ.get("AEGIS_TIER2_MODEL", "gemini-2.5-pro")

    def route(
        self,
        *,
        task_type: str,
        deterministic_capable: bool,
        complexity: str = "low",
        data_policy: DataHandlingPolicy | None = None,
    ) -> RoutingDecision:
        policy = data_policy or DataHandlingPolicy()

        # Rule 1: Deterministic-first (0 token, 0 latency, 100% private)
        if deterministic_capable:
            return RoutingDecision(
                tier=ModelTier.TIER_0_DETERMINISTIC,
                provider="local_deterministic",
                model_name="python-rule-engine",
                reason=f"Tugas '{task_type}' dapat diselesaikan secara deterministik (0 token).",
                external_call_allowed=False,
                estimated_cost_per_1k_tokens=0.0,
            )

        # Rule 2: Privacy Gate — NEVER leak confidential/restricted client data externally without consent
        is_sensitive = policy.confidentiality in {
            ConfidentialityLevel.CONFIDENTIAL,
            ConfidentialityLevel.RESTRICTED,
        }
        if is_sensitive and not policy.allow_external_llm:
            return RoutingDecision(
                tier=ModelTier.TIER_0_DETERMINISTIC,
                provider="local_privacy_fallback",
                model_name="deterministic-or-local-only",
                reason=(
                    f"Privacy Gate aktif ({policy.confidentiality.value}, allow_external_llm=False): "
                    "panggilan ke provider LLM eksternal diblokir."
                ),
                external_call_allowed=False,
                estimated_cost_per_1k_tokens=0.0,
            )

        # Rule 3: Complexity-based routing (Light vs Frontier Reasoning)
        if complexity.lower() in {"high", "complex", "architecture", "root_cause"}:
            return RoutingDecision(
                tier=ModelTier.TIER_2_REASONING,
                provider="cloud_authorized_router",
                model_name=self.tier2_model,
                reason=f"Kompleksitas tinggi ('{task_type}') dirutekan ke Tier 2 Reasoning.",
                external_call_allowed=True,
                estimated_cost_per_1k_tokens=0.005,
            )

        return RoutingDecision(
            tier=ModelTier.TIER_1_LIGHTWEIGHT,
            provider="cloud_authorized_router",
            model_name=self.tier1_model,
            reason=f"Tugas rutin ('{task_type}') dirutekan ke Tier 1 Lightweight.",
            external_call_allowed=True,
            estimated_cost_per_1k_tokens=0.0005,
        )
