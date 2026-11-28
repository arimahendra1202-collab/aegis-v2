"""AEGIS V8 Auto-Strategy Distillation & Privacy-Gated Hybrid Reasoning Engine.

Closes the gap between Tier 0 deterministic speed ($0.00) and deep open-ended reasoning:
1. AutoStrategyDistiller: automatically distills reusable, OWASP-ASI06-verified AdaptiveStrategyRules
   from QA-passed Host-AI Parallel Overlays (and operator-approved insights) into SQLite `strategy`
   memory — so every Host-AI session permanently upgrades offline Tier 0 AEGIS for future clients!
2. HybridReasoningEngine: privacy-gated bridge to local Ollama / 9router / authorized OpenAI-compatible
   LLMs (strictly honoring DataHandlingPolicy & UntrustedDataSanitizer) with automatic graceful
   fallback to Tier 0 deterministic + distilled strategies when offline or restricted.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.memory.integrity import LearningIntegrityEngine
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AdaptiveStrategyRule,
    AegisFinding,
    DataHandlingPolicy,
    EpistemicStatus,
    HostAiOverlay,
    MemoryWriteDecision,
    WebsiteProfile,
)
from aegis.routing.llm_adapter import LLMResponse, PrivacyGatedLLMAdapter
from aegis.routing.model_router import HybridModelRouter

STACK_TOKEN_RE = re.compile(r"[^a-z0-9._-]+")


def _extract_stack_tokens(profile: WebsiteProfile | None) -> tuple[list[str], str]:
    if not profile or not profile.tech_stack:
        return [], ""
    tokens: list[str] = []
    labels: list[str] = []
    for sig in profile.tech_stack:
        name = sig.name.strip()
        if not name:
            continue
        labels.append(name)
        low = name.lower()
        # Normalize primary technology token (e.g. "Laravel / PHP" -> "laravel", "Apache HTTP Server" -> "apache")
        first = low.split("/")[0].split()[0].strip()
        tok = STACK_TOKEN_RE.sub("", first)
        if len(tok) >= 3 and tok not in tokens:
            tokens.append(tok)
    return tokens[:3], ", ".join(labels[:3])


def _finding_prefix_for_distillation(finding_id: str) -> str:
    if finding_id.startswith("WEB-HDR-"):
        return "WEB-HDR-"
    if finding_id.startswith("DNS-SPF-"):
        return "DNS-SPF-"
    if finding_id.startswith("DNS-DMARC-"):
        return "DNS-DMARC-"
    if finding_id.startswith("WEB-COOKIE-"):
        return "WEB-COOKIE-"
    if finding_id.startswith("SAST-PY-"):
        parts = finding_id.split("-")
        return "-".join(parts[:4]) + "-" if len(parts) >= 4 else finding_id
    return finding_id


class AutoStrategyDistiller:
    """Distills QA-verified Host-AI or analyst insights into reusable, persistent AdaptiveStrategyRules."""

    def __init__(self, memory: AegisMemoryStore) -> None:
        self.memory = memory
        self.integrity = LearningIntegrityEngine(memory)
        self.sanitizer = UntrustedDataSanitizer()

    def distill_from_overlay(
        self,
        *,
        overlay: HostAiOverlay,
        findings: list[AegisFinding],
        profile: WebsiteProfile | None,
        qa_passed: bool,
    ) -> list[AdaptiveStrategyRule]:
        """Distills generalizable strategies ONLY when the overlay passed the 14-Check QA Gate."""
        if not qa_passed or not overlay.finding_enrichments:
            return []

        stack_tokens, stack_label = _extract_stack_tokens(profile)
        by_id = {f.finding_id: f for f in findings}
        distilled: list[AdaptiveStrategyRule] = []
        seen_keys: set[tuple[str, tuple[str, ...]]] = set()

        for enr in overlay.finding_enrichments:
            raw_note = (enr.stack_specific_patch_note or "").strip()
            if len(raw_note) < 16 or enr.finding_id not in by_id:
                continue

            # Reject domain-specific / raw-secret notes before turning into generalizable rule
            san = self.sanitizer.sanitize(raw_note, max_length=600)
            if san.prompt_injection_detected:
                continue
            clean_note = san.sanitized_text
            if profile and profile.domain and profile.domain.lower() in clean_note.lower():
                clean_note = re.sub(re.escape(profile.domain), "{domain}", clean_note, flags=re.IGNORECASE)

            prefix = _finding_prefix_for_distillation(enr.finding_id)
            key = (prefix, tuple(stack_tokens))
            if key in seen_keys:
                continue

            # Verify through LearningIntegrityEngine (anti OWASP ASI06 poisoning, PII & contradiction!)
            check = self.integrity.ingest(
                layer="semantic",
                topic=f"distill_check:{prefix}:{'_'.join(stack_tokens) or 'general'}",
                content=clean_note,
                source=f"host_ai_distiller:{overlay.operator_ai}",
                proposed_status=EpistemicStatus.VERIFIED_FACT,
                confidence=0.92,
                verified_by="qa_gate_14check",
                tags=["distilled_strategy", prefix, *stack_tokens],
            )
            if check.decision != MemoryWriteDecision.ACCEPT:
                continue

            digest = hashlib.sha256(f"{prefix}::{stack_tokens}::{clean_note}".encode()).hexdigest()[:8].upper()
            strat_slug = (stack_tokens[0].upper() if stack_tokens else "GEN")[:10]
            rule = AdaptiveStrategyRule(
                strategy_id=f"STRAT-DISTILLED-{strat_slug}-{digest}",
                trigger_finding_prefix=prefix,
                trigger_stack_tokens=stack_tokens,
                target_stack_label=stack_label,
                recommended_guidance=clean_note,
                compatibility_note="Didistilasi otomatis dari Host-AI Parallel Review yang lolos 14-Check QA Gate; uji di staging sebelum produksi.",
                rationale=f"Distilasi otomatis dari sesi {overlay.operator_ai} untuk pola {prefix} pada stack {stack_label or 'umum'}.",
                verified_by=f"auto_distiller:{overlay.operator_ai}",
            )
            self.memory.store_verified_strategy(rule)
            distilled.append(rule)
            seen_keys.add(key)

        return distilled


class HybridReasoningEngine:
    """Privacy-gated deep reasoning bridge combining Tier 0 strategies with optional local/external LLM."""

    def __init__(self, router: HybridModelRouter) -> None:
        self.router = router
        self.adapter = PrivacyGatedLLMAdapter(router)
        self.sanitizer = UntrustedDataSanitizer()

    def synthesize_architectural_brief(
        self,
        *,
        findings: list[AegisFinding],
        profile: WebsiteProfile | None = None,
        data_policy: DataHandlingPolicy | None = None,
        enable_llm: bool = False,
    ) -> dict[str, Any]:
        policy = data_policy or DataHandlingPolicy(allow_external_llm=False)
        stack = ", ".join(t.name for t in (profile.tech_stack if profile else [])) or "Unknown Stack"
        top_findings = [
            f"{f.finding_id} ({f.severity.value}, CWE={f.cwe_id or 'N/A'}): {f.title}"
            for f in findings[:8]
        ]
        deterministic_brief = (
            f"Ringkasan Arsitektur Deterministik (Tier 0): Stack teramati=[{stack}]; "
            f"total {len(findings)} temuan tervalidasi; prioritas utama: "
            + ("; ".join(top_findings[:3]) if top_findings else "tidak ada temuan kritikal/tinggi.")
        )

        if not enable_llm:
            return {
                "used_llm": False,
                "provider": "deterministic_tier0",
                "model": "aegis-rule-and-strategy-engine",
                "tokens_used": 0,
                "reason": "Mode Tier 0 default aktif (--llm-enhance tidak diaktifkan).",
                "architectural_brief": deterministic_brief,
            }

        prompt = (
            "Anda adalah arsitek keamanan defensif senior. Berikan ringkasan akar masalah lintas-temuan "
            "dan 3 langkah hardening paling berdampak secara ringkas berdasarkan bukti berikut saja (dilarang berspekulasi):\n"
            f"Stack: {stack}\nTemuan:\n- " + "\n- ".join(top_findings or ["Tidak ada temuan"])
        )
        llm_resp: LLMResponse = self.adapter.complete(
            task_type="deep_architectural_reasoning",
            system_prompt="You are a strictly defensive senior application security architect. Never invent unverified findings.",
            user_prompt=prompt,
            complexity="high",
            data_policy=policy,
            deterministic_fallback=deterministic_brief,
        )
        return {
            "used_llm": llm_resp.used_llm,
            "provider": llm_resp.provider,
            "model": llm_resp.model,
            "tokens_used": llm_resp.tokens_used,
            "reason": llm_resp.reason,
            "architectural_brief": llm_resp.text,
        }
