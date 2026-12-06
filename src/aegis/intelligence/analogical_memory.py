"""AEGIS V11 Principle-Based Analogical Case Transfer & Adaptive Prior Engine.

Closes V10 Q6/Q7 gaps:
- Moves beyond exact prefix+token rule matching (`AdaptiveStrategyRule`) by storing generalizable
  security principles (`AnalogicalCase`) keyed by `weakness_mechanism` + `cwe_family` in SQLite+vec.
- Transfers abstract architectural & verification principles to **completely unseen tech stacks**
  (e.g., Remix, FastAPI, Cloudflare Workers) without false stack-token drift (enforcing contraindications).
- Tracks empirical confidence/false-positive adjustment priors in SQLite `evaluation` layer so past
  mistakes actively recalibrate future validation & scoring decisions.
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import ValidationError

from aegis.memory.integrity import LearningIntegrityEngine
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AegisFinding,
    AnalogicalCase,
    EpistemicStatus,
    MemoryWriteDecision,
    WebsiteProfile,
)

ANALOGICAL_TOPIC_PREFIX = "analogical_case:"
VALIDATION_PRIOR_PREFIX = "validation_prior:"


def infer_weakness_mechanism(finding: AegisFinding) -> str:
    """Maps a finding semantically to its underlying security mechanism class for cross-stack transfer."""
    fid = finding.finding_id.upper()
    cwe = (finding.cwe_id or "").upper()
    if fid.startswith(("WEB-HDR-", "WEB-CSP-", "WEB-CONFIG-HEADER-DRIFT")) or cwe in {"CWE-693", "CWE-1021"}:
        return "http_browser_policy_headers"
    if fid.startswith("WEB-COOKIE-") or cwe == "CWE-614":
        return "session_cookie_isolation"
    if fid.startswith(("WEB-HTTP-", "WEB-MIXED-", "TLS-")) or cwe in {"CWE-319", "CWE-295"}:
        return "transport_encryption_enforcement"
    if fid.startswith(("WEB-JS-", "WEB-SUPPLYCHAIN-", "WEB-DEP-OUTDATED-")) or cwe in {"CWE-798", "CWE-540", "CWE-922", "CWE-353", "CWE-1104"}:
        return "client_bundle_supplychain_hygiene"
    if fid.startswith(("API-SPEC-", "ACTIVE-SENSITIVE-", "ACTIVE-CORS-", "ACTIVE-UNAUTH-")) or cwe in {"CWE-306", "CWE-915", "CWE-942", "CWE-639"}:
        return "api_access_and_cors_boundary"
    if fid.startswith("WEB-ERROR-") or cwe == "CWE-209":
        return "error_debug_suppression"
    if fid.startswith("DNS-") or cwe == "CWE-290":
        return "dns_email_and_domain_trust"
    return f"general_{(cwe or 'sec').lower()}"


class AnalogicalReasoningEngine:
    """Stores, searches (via SQLite FTS5+vec), and safely transfers security principles across unseen stacks."""

    def __init__(self, memory: AegisMemoryStore) -> None:
        self.memory = memory
        self.integrity = LearningIntegrityEngine(memory)

    def store_verified_case(self, case: AnalogicalCase, *, source: str = "cognitive_experience") -> bool:
        """Verifies a reusable security principle via LearningIntegrityEngine (OWASP ASI06) and persists it."""
        payload = json.dumps(case.model_dump(mode="json"), ensure_ascii=False)
        res = self.integrity.ingest(
            layer="semantic",
            topic=f"{ANALOGICAL_TOPIC_PREFIX}{case.weakness_mechanism}:{case.case_id}",
            content=f"{case.abstract_principle} | {case.remediation_principle}",
            source=source,
            proposed_status=EpistemicStatus.VERIFIED_FACT,
            confidence=0.92,
            verified_by=case.verified_by,
            context={"analogical_case": json.loads(payload)},
            tags=["analogical_case", case.weakness_mechanism, case.cwe_family, *case.source_stack_tokens],
        )
        return res.decision == MemoryWriteDecision.ACCEPT

    @staticmethod
    def _decode_row_context(row: dict[str, Any]) -> dict[str, Any]:
        ctx = row.get("context")
        if isinstance(ctx, dict):
            return ctx
        raw_json = row.get("context_json")
        if isinstance(raw_json, str) and raw_json.strip():
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict):
                    return parsed
            except (ValueError, TypeError):
                return {}
        return {}

    def load_verified_cases(self, mechanism: str | None = None) -> list[AnalogicalCase]:
        prefix = (
            f"{ANALOGICAL_TOPIC_PREFIX}{mechanism}:"
            if mechanism is not None
            else ANALOGICAL_TOPIC_PREFIX
        )
        rows = self.memory.list_verified_by_topic_prefix(prefix, layer="semantic", limit=50)
        cases: list[AnalogicalCase] = []
        seen: set[str] = set()
        for r in rows:
            ctx = self._decode_row_context(r)
            raw_case = ctx.get("analogical_case")
            if not isinstance(raw_case, dict):
                continue
            c: AnalogicalCase | None = None
            try:
                c = AnalogicalCase.model_validate(raw_case)
            except (ValidationError, ValueError, TypeError):
                c = None
            if c is None or (mechanism and c.weakness_mechanism != mechanism):
                continue
            if c.case_id not in seen:
                seen.add(c.case_id)
                cases.append(c)
        return cases

    def transfer_to_unseen_finding(
        self,
        finding: AegisFinding,
        profile: WebsiteProfile | None = None,
    ) -> tuple[AnalogicalCase | None, str]:
        """Finds the best structurally matching AnalogicalCase when exact stack rules don't exist,
        enforcing contraindications so vendor-specific syntax never drifts into the unseen stack."""
        mechanism = infer_weakness_mechanism(finding)
        query = f"{mechanism} {finding.title}"
        rows = self.memory.search(
            query,
            layer="semantic",
            limit=12,
            verified_only=True,
            mode="hybrid",
        )
        candidates = self.load_verified_cases(mechanism=mechanism)
        row_cases: list[AnalogicalCase] = []
        for r in rows:
            ctx = self._decode_row_context(r)
            raw = ctx.get("analogical_case")
            if isinstance(raw, dict):
                c: AnalogicalCase | None = None
                try:
                    c = AnalogicalCase.model_validate(raw)
                except (ValidationError, ValueError, TypeError):
                    c = None
                if c is not None and c.weakness_mechanism == mechanism:
                    row_cases.append(c)
        pool = row_cases or candidates
        if not pool:
            return None, ""

        target_stack_tokens = {
            t.name.lower().split("/")[0].split()[0].strip()
            for t in (profile.tech_stack if profile else [])
            if t.name.strip()
        }
        target_blob = " ".join(target_stack_tokens) + " " + finding.title.lower() + " " + finding.sanitized_evidence.lower()

        best: AnalogicalCase | None = None
        best_score = -1.0
        for case in pool:
            # Strict contraindication guard: skip cases whose contraindications appear on target!
            if any(ci.lower() in target_blob for ci in case.contraindications):
                continue
            score = 0.65  # verified mechanism structural match
            if case.cwe_family and finding.cwe_id and case.cwe_family.upper() == finding.cwe_id.upper():
                score += 0.20
            overlap = len(target_stack_tokens & {s.lower() for s in case.source_stack_tokens})
            score += min(0.15, overlap * 0.08)
            if score > best_score:
                best_score = score
                best = case

        if best is None or best_score < 0.60:
            return None, ""

        stack_desc = ", ".join(sorted(target_stack_tokens)) or "stack belum teridentifikasi"
        # Render stack-safe principle adaptation (never copy-pasting incompatible config filenames!)
        adapted_note = (
            f"[Transfer Prinsip Analogis `{best.case_id}` | Mekanisme={mechanism} -> Target=`{stack_desc}`]: "
            f"{best.abstract_principle} "
            f"Prinsip mitigasi agnostik-stack: {best.remediation_principle} "
            f"Verifikasi objektif: {best.verification_principle}"
        )
        return best, adapted_note

    def record_validation_prior(
        self,
        finding_prefix: str,
        *,
        is_false_positive_or_overclaim: bool,
        reason: str,
        actor: str = "cognitive_validation",
    ) -> None:
        """Persists empirical FP/calibration adjustment priors into SQLite `evaluation` memory."""
        norm = re.sub(r"[^A-Z0-9_-]+", "", finding_prefix.upper()) or "GENERAL"
        topic = f"{VALIDATION_PRIOR_PREFIX}{norm}"
        existing = self.get_validation_prior(norm)
        prev_fp = int(existing.get("fp_count", 0))
        prev_ok = int(existing.get("confirmed_count", 0))
        new_fp = prev_fp + (1 if is_false_positive_or_overclaim else 0)
        new_ok = prev_ok + (0 if is_false_positive_or_overclaim else 1)
        total = new_fp + new_ok
        fp_rate = round(new_fp / total, 4) if total else 0.0
        penalty = round(min(0.25, fp_rate * 0.25), 3) if new_fp > 0 else 0.0
        ctx: dict[str, Any] = {
            "validation_prior": {
                "finding_prefix": norm,
                "fp_count": new_fp,
                "confirmed_count": new_ok,
                "fp_rate": fp_rate,
                "confidence_penalty": penalty,
                "last_reason": reason[:200],
            }
        }
        self.memory.put(
            layer="evaluation",
            topic=topic,
            content=f"Empirical validation prior {norm}: fp={new_fp}/{total}, penalty={penalty} ({reason[:120]})",
            source=f"evaluator:{actor}",
            confidence=0.9,
            epistemic_status=EpistemicStatus.VERIFIED_FACT,
            verified_by=actor,
            context=ctx,
            tags=["validation_prior", norm],
        )

    def get_validation_prior(self, finding_id: str) -> dict[str, Any]:
        up = re.sub(r"[^A-Z0-9_-]+", "", finding_id.upper())
        rows = self.memory.list_verified_by_topic_prefix(VALIDATION_PRIOR_PREFIX, layer="evaluation", limit=50)
        for r in rows:
            ctx = self._decode_row_context(r)
            prior = ctx.get("validation_prior")
            if not isinstance(prior, dict):
                continue
            pref = str(prior.get("finding_prefix", "")).upper()
            if pref and (up == pref or up.startswith(pref)):
                return prior
        return {}
