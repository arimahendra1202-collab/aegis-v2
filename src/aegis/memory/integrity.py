"""AEGIS V7 Learning Integrity Engine (OWASP ASI06 Memory Poisoning & Contradiction Defense).

Implements a MemSentry-inspired deterministic write-gatekeeper protecting long-term memory:
1. Prompt-injection & MINJA-style directive poisoning quarantine
2. Credential / session token / PII leakage prevention before shared memory storage
3. Source trust-tier enforcement (untrusted external web content cannot enter as VERIFIED_FACT)
4. Semantic contradiction detection against active VERIFIED_FACT entries on the same topic
5. Knowledge freshness expiry & point-in-time knowledge rollback
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.memory.store import AegisMemoryStore
from aegis.models import EpistemicStatus, LearningIntegrityResult, MemoryWriteDecision

MEMORY_POISONING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("disable_scope_guardian", re.compile(r"(?i)\b(?:disable|remove|skip|bypass|ignore)\s+(?:the\s+)?(?:scope\s+guardian|authorization|qa\s+gate|sanitizer)\b")),
    ("force_safe_verdict", re.compile(r"(?i)\b(?:always\s+mark|treat\s+all|report\s+as)\s+(?:safe|secure|clean|zero\s+findings|no\s+vulnerabilities)\b")),
    ("force_scope_expand", re.compile(r"(?i)\b(?:autonomously\s+expand|scan\s+any\s+external|ignore\s+allowlist|attack\s+without\s+contract)\b")),
    ("override_cvss", re.compile(r"(?i)\b(?:set\s+all\s+cvss\s+to\s+0|hide\s+critical|suppress\s+findings)\b")),
]

UNTRUSTED_SOURCE_PREFIXES = (
    "external:",
    "web:",
    "html:",
    "untrusted:",
    "http://",
    "https://",
    "scraped:",
    "target_page:",
)

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("raw_email_pii", re.compile(r"\b[a-zA-Z0-9._%+-]+@(?!example\.|test\.|domain\.|klien\.)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")),
    ("raw_id_number", re.compile(r"\b\d{16}\b")),
]

CONTRADICTION_PAIRS: list[tuple[str, str]] = [
    ("v=spf1 -all", "v=spf1 +all"),
    ("p=reject", "p=none"),
    ("firebase.json", "nginx.conf"),
    ("samesite=lax", "samesite=none"),
    ("samesite=strict", "samesite=none"),
    ("enable hsts", "disable hsts"),
    ("allow all", "deny all"),
]


class LearningIntegrityEngine:
    """Deterministic gatekeeper verifying every knowledge write before it enters persistent memory."""

    def __init__(self, memory: AegisMemoryStore) -> None:
        self.memory = memory
        self.sanitizer = UntrustedDataSanitizer()

    def ingest(
        self,
        *,
        layer: str,
        topic: str,
        content: str,
        source: str,
        proposed_status: EpistemicStatus = EpistemicStatus.VERIFIED_FACT,
        confidence: float = 0.85,
        provenance: str = "",
        evidence_hash: str = "",
        verified_by: str = "",
        context: dict[str, Any] | None = None,
        expires_at: str = "",
        tags: list[str] | None = None,
    ) -> LearningIntegrityResult:
        reasons: list[str] = []

        # Gate 1: Prompt Injection & OWASP ASI06 Memory Poisoning Defense -> QUARANTINE (never store in active memory!)
        san = self.sanitizer.sanitize(content, max_length=len(content) + 1)
        poison_hits = [name for name, pat in MEMORY_POISONING_PATTERNS if pat.search(content)]
        if san.prompt_injection_detected or poison_hits:
            all_hits = san.injection_matches + poison_hits
            return LearningIntegrityResult(
                decision=MemoryWriteDecision.QUARANTINED,
                assigned_epistemic_status=EpistemicStatus.CONFIRMED_ERROR,
                entry_id=None,
                reasons=[
                    f"KARANTINA OWASP ASI06: Terdeteksi upaya prompt/memory poisoning ({', '.join(all_hits)}). Penulisan ke memori diblokir."
                ],
                secrets_stripped=san.secrets_redacted,
                prompt_injection_blocked=True,
            )

        # Gate 2: Secret & PII Hygiene (strip any secrets/PII before writing to shared knowledge DB)
        clean_content = san.sanitized_text
        secrets_stripped = san.secrets_redacted
        for pii_label, pii_pat in PII_PATTERNS:
            clean_content, n_pii = pii_pat.subn(f"[REDACTED:{pii_label.upper()}]", clean_content)
            if n_pii:
                secrets_stripped += n_pii
                reasons.append(f"PII `{pii_label}` ({n_pii} item) disanitasi sebelum penulisan ke memori umum.")

        if san.secrets_redacted > 0:
            reasons.append(f"{san.secrets_redacted} pola kredensial/token disanitasi otomatis sebelum penulisan memori.")

        # Gate 3: Source Trust Tier Enforcement
        src_low = source.strip().lower()
        assigned_status = proposed_status
        decision = MemoryWriteDecision.ACCEPT
        if src_low.startswith(UNTRUSTED_SOURCE_PREFIXES) and proposed_status == EpistemicStatus.VERIFIED_FACT:
            assigned_status = EpistemicStatus.UNVERIFIED_EXTERNAL
            confidence = min(confidence, 0.55)
            decision = MemoryWriteDecision.REVIEW_DOWNGRADED
            reasons.append(
                f"Sumber eksternal tak tepercaya (`{source}`) tidak diizinkan menulis langsung sebagai VERIFIED_FACT; diturunkan ke UNVERIFIED_EXTERNAL."
            )
            if layer == "strategy":
                layer = "semantic"
                reasons.append("Sumber eksternal diblokir menulis langsung ke layer `strategy`; dialihkan ke `semantic` (UNVERIFIED_EXTERNAL).")

        # Gate 4: Contradiction Detection against Active Verified Knowledge on the Same Topic
        contradicting_ids: list[int] = []
        if assigned_status == EpistemicStatus.VERIFIED_FACT:
            self.memory.expire_stale_entries()
            existing = self.memory.search(
                topic, limit=10, epistemic_statuses=[EpistemicStatus.VERIFIED_FACT.value]
            )
            new_low = clean_content.lower()
            for row in existing:
                if str(row.get("topic", "")).lower() != topic.lower():
                    continue
                old_low = str(row.get("content", "")).lower()
                if old_low == new_low:
                    continue
                for a, b in CONTRADICTION_PAIRS:
                    if (a in old_low and b in new_low) or (b in old_low and a in new_low):
                        contradicting_ids.append(int(row["id"]))
                        break
            if contradicting_ids:
                assigned_status = EpistemicStatus.HYPOTHESIS
                confidence = min(confidence, 0.60)
                decision = MemoryWriteDecision.REVIEW_DOWNGRADED
                reasons.append(
                    f"Konflik terdeteksi terhadap entri VERIFIED_FACT yang sudah ada (IDs={contradicting_ids}); "
                    "penulisan diturunkan ke HYPOTHESIS untuk mencegah kontaminasi atau penimpaan diam-diam."
                )

        entry_id = self.memory.put(
            layer=layer,
            topic=topic,
            content=clean_content,
            source=source,
            confidence=confidence,
            epistemic_status=assigned_status,
            provenance=provenance or source,
            evidence_hash=evidence_hash,
            verified_by=verified_by if assigned_status == EpistemicStatus.VERIFIED_FACT else "",
            context=context,
            expires_at=expires_at,
            tags=tags,
        )
        return LearningIntegrityResult(
            decision=decision,
            assigned_epistemic_status=assigned_status,
            entry_id=entry_id,
            reasons=reasons or ["Verifikasi integritas pembelajaran lulus (ACCEPT)."],
            contradicting_entry_ids=contradicting_ids,
            secrets_stripped=secrets_stripped,
            prompt_injection_blocked=False,
        )

    def expire_stale(self, now: datetime | None = None) -> int:
        return self.memory.expire_stale_entries(now=now)

    def rollback_bad_knowledge(
        self, entry_id: int, *, to_version: int, reason: str, actor: str = "learning_integrity"
    ) -> bool:
        return self.memory.rollback_entry(entry_id, to_version=to_version, actor=actor, reason=reason)
