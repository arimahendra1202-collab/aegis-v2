"""Privacy-Gated OpenAI-Compatible / 9router LLM Adapter for Tier 1 & Tier 2 Reasoning."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.models import DataHandlingPolicy, ModelTier
from aegis.routing.model_router import HybridModelRouter


@dataclass(frozen=True)
class LLMResponse:
    used_llm: bool
    tier: ModelTier
    provider: str
    model: str
    text: str
    tokens_used: int
    reason: str


class PrivacyGatedLLMAdapter:
    """Connects to local 9router or an explicitly authorized OpenAI-compatible endpoint ONLY when
    HybridModelRouter permits external/LLM calls. Sanitizes inputs & outputs automatically."""

    def __init__(self, router: HybridModelRouter, timeout: float = 20.0) -> None:
        self.router = router
        self.timeout = timeout
        self.sanitizer = UntrustedDataSanitizer()
        self.base_url = os.environ.get("AEGIS_LLM_BASE_URL", router.local_router_url).rstrip("/")
        self.api_key = os.environ.get("AEGIS_LLM_API_KEY", "")

    def complete(
        self,
        *,
        task_type: str,
        system_prompt: str,
        user_prompt: str,
        complexity: str = "low",
        data_policy: DataHandlingPolicy | None = None,
        deterministic_fallback: str = "",
    ) -> LLMResponse:
        decision = self.router.route(
            task_type=task_type,
            deterministic_capable=False,
            complexity=complexity,
            data_policy=data_policy,
        )
        if not decision.external_call_allowed:
            return LLMResponse(
                used_llm=False,
                tier=decision.tier,
                provider=decision.provider,
                model=decision.model_name,
                text=deterministic_fallback or decision.reason,
                tokens_used=0,
                reason=decision.reason,
            )

        san_user = self.sanitizer.sanitize(user_prompt).sanitized_text
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload: dict[str, Any] = {
            "model": decision.model_name,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": san_user},
            ],
        }
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(f"{self.base_url}/v1/chat/completions", headers=headers, json=payload)
                resp.raise_for_status()
                body = resp.json()
            text = str(body["choices"][0]["message"]["content"])
            tokens = int((body.get("usage") or {}).get("total_tokens", 0))
            return LLMResponse(
                used_llm=True,
                tier=decision.tier,
                provider=decision.provider,
                model=decision.model_name,
                text=self.sanitizer.sanitize(text).sanitized_text,
                tokens_used=tokens,
                reason="LLM completion succeeded via authorized router.",
            )
        except Exception as exc:
            return LLMResponse(
                used_llm=False,
                tier=ModelTier.TIER_0_DETERMINISTIC,
                provider="deterministic_fallback_on_error",
                model="python-rule-engine",
                text=deterministic_fallback or f"Fallback deterministik (endpoint router tidak aktif: {exc}).",
                tokens_used=0,
                reason=f"Router unavailable ({type(exc).__name__}); safely degraded to Tier 0.",
            )
