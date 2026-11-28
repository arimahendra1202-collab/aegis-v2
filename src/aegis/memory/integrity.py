"""AEGIS V7/V8 Learning Integrity Engine (OWASP ASI06 Memory Poisoning & Semantic Contradiction Defense).

Implements a MemSentry-inspired deterministic write-gatekeeper protecting long-term memory:
1. Prompt-injection & MINJA-style directive poisoning quarantine
2. Credential / session token / PII leakage prevention before shared memory storage
3. Source trust-tier enforcement (untrusted external web content cannot enter as VERIFIED_FACT)
4. Negation-aware security-claim polarity, cross-topic subject matching & numeric-bound contradiction detection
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

# Canonical security subjects for cross-topic semantic contradiction detection (EN + ID)
SECURITY_SUBJECT_PATTERNS: dict[str, re.Pattern[str]] = {
    "csp": re.compile(r"(?i)\b(?:content-security-policy|csp)\b"),
    "hsts": re.compile(r"(?i)\b(?:strict-transport-security|hsts)\b"),
    "spf": re.compile(r"(?i)\b(?:spf|v=spf1)\b"),
    "dmarc": re.compile(r"(?i)\b(?:dmarc|v=dmarc1)\b"),
    "caa": re.compile(r"(?i)\b(?:dns\s+caa|record\s+caa|\bcaa\b)\b"),
    "cookie_security": re.compile(r"(?i)\b(?:cookie|set-cookie|httponly|samesite)\b"),
    "tls": re.compile(r"(?i)\b(?:tls\s*1\.[0-3]|https|ssl|verify=false|verify=true)\b"),
    "cors": re.compile(r"(?i)\b(?:cors|access-control-allow-origin)\b"),
    "clickjacking": re.compile(r"(?i)\b(?:x-frame-options|frame-ancestors|clickjacking)\b"),
    "xcto": re.compile(r"(?i)\b(?:x-content-type-options|nosniff)\b"),
    "sri": re.compile(r"(?i)\b(?:subresource\s+integrity|\bsri\b)\b"),
    "sql_injection": re.compile(r"(?i)\b(?:sql\s+injection|sqli|parameterized\s+query|prepared\s+statement)\b"),
    "subprocess_shell": re.compile(r"(?i)\b(?:shell=true|shell=false|subprocess)\b"),
    "deserialization": re.compile(r"(?i)\b(?:pickle\.loads|yaml\.safe_load|yaml\.load|deserializ)\b"),
    "authentication": re.compile(r"(?i)\b(?:authentication|autentikasi|bearerauth|rbac|otorisasi)\b"),
}

# Negated weakening (e.g. "never disable HSTS", "jangan hapus CSP", "hindari shell=True") -> ENFORCE!
NEGATED_WEAKENING_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|avoid|forbid|prohibit|jangan|hindari|larang|dilarang|tidak\s+boleh|tanpa)\s+"
    r"(?:use\s+|set\s+|allow\s+|enable\s+|pakai\s+|gunakan\s+|izinkan\s+)?"
    r"(?:disable|remove|skip|matikan|nonaktifkan|hapus|unsafe-inline|unsafe-eval|shell=true|verify=false|\+all|p=none|samesite=none|wildcard|tls\s*1\.[01]|max-age=0)"
)

WEAKEN_STANCE_RE = re.compile(
    r"(?i)(?:\b(?:disable|turn\s+off|remove|drop|skip|omit|matikan|nonaktifkan|hapus\s+header|abaikan|"
    r"allow\s+all|izinkan\s+semua|no\s+auth\s+required|tanpa\s+autentikasi|permissive|"
    r"unsafe-inline|unsafe-eval|shell=true|verify=false|samesite=none|max-age=0|"
    r"tls\s*1\.0|tls\s*1\.1|p=none|wildcard\s*\*|origin\s*\*)\b|v=spf1[^\n]*\+all)"
)

ENFORCE_STANCE_RE = re.compile(
    r"(?i)(?:\b(?:enforce|enable|require|mandate|harden|strict|wajib|aktifkan|terapkan|kunci|pertahankan|"
    r"forbid|deny|block|reject|blokir|tolak|larang|nosniff|shell=false|verify=true|"
    r"samesite=lax|samesite=strict|p=reject|p=quarantine|tls\s*1\.2|tls\s*1\.3|parameterized|safe_load)\b|v=spf1[^\n]*-all)"
)

HSTS_MAX_AGE_RE = re.compile(r"(?i)max-age\s*=\s*(\d+)")
TLS_VERSION_RE = re.compile(r"(?i)tls\s*1\.([0-3])")


SUBJECT_SEARCH_TERMS: dict[str, str] = {
    "csp": "csp",
    "hsts": "hsts",
    "spf": "spf",
    "dmarc": "dmarc",
    "caa": "caa",
    "cookie_security": "cookie",
    "tls": "tls",
    "cors": "cors",
    "clickjacking": "x-frame-options",
    "xcto": "nosniff",
    "sri": "sri",
    "sql_injection": "sql",
    "subprocess_shell": "subprocess",
    "deserialization": "yaml",
    "authentication": "auth",
}


def extract_security_subjects(text: str) -> set[str]:
    return {subj for subj, pat in SECURITY_SUBJECT_PATTERNS.items() if pat.search(text)}


def classify_claim_stance(text: str) -> str:
    """Negation-aware security policy polarity classifier: ENFORCE, WEAKEN, or NEUTRAL."""
    if NEGATED_WEAKENING_RE.search(text):
        return "ENFORCE"
    has_weaken = bool(WEAKEN_STANCE_RE.search(text))
    has_enforce = bool(ENFORCE_STANCE_RE.search(text))
    if has_weaken and not has_enforce:
        return "WEAKEN"
    if has_enforce and not has_weaken:
        return "ENFORCE"
    if has_weaken and has_enforce:
        # Check explicit weakening tokens like `disable`/`matikan`/`+all`/`shell=true`/`verify=false`/`max-age=0`
        if re.search(r"(?i)\b(?:disable|matikan|nonaktifkan|shell=true|verify=false|max-age=0|allow\s+all|izinkan\s+semua)\b|\+all", text):
            return "WEAKEN"
        return "ENFORCE"
    return "NEUTRAL"


def detect_numeric_bound_conflict(old_text: str, new_text: str) -> str | None:
    """Detects numeric/version threshold contradictions (HSTS max-age, TLS min version)."""
    old_ages = [int(m.group(1)) for m in HSTS_MAX_AGE_RE.finditer(old_text)]
    new_ages = [int(m.group(1)) for m in HSTS_MAX_AGE_RE.finditer(new_text)]
    if old_ages and new_ages and ((max(old_ages) >= 86400 and min(new_ages) == 0) or (min(old_ages) == 0 and max(new_ages) >= 86400)):
        return f"HSTS max-age conflict ({old_ages[0]} vs {new_ages[0]})"

    old_tls = [int(m.group(1)) for m in TLS_VERSION_RE.finditer(old_text)]
    new_tls = [int(m.group(1)) for m in TLS_VERSION_RE.finditer(new_text)]
    if old_tls and new_tls and ((min(old_tls) >= 2 and min(new_tls) <= 1) or (min(old_tls) <= 1 and min(new_tls) >= 2)):
        return f"TLS version conflict (TLS 1.{old_tls[0]} vs TLS 1.{new_tls[0]})"
    return None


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

        # Gate 4: Cross-Topic Semantic Polarity, Numeric-Bound & Pairwise Contradiction Detection
        contradicting_ids: list[int] = []
        contradiction_notes: list[str] = []
        if assigned_status == EpistemicStatus.VERIFIED_FACT:
            self.memory.expire_stale_entries()
            new_subjects = extract_security_subjects(f"{topic} {clean_content}")
            new_stance = classify_claim_stance(clean_content)

            candidate_rows: dict[int, dict[str, Any]] = {}
            for row in self.memory.search(
                topic, limit=10, epistemic_statuses=[EpistemicStatus.VERIFIED_FACT.value]
            ):
                candidate_rows[int(row["id"])] = row
            for subj in new_subjects:
                subj_term = SUBJECT_SEARCH_TERMS.get(subj, subj.replace("_", " "))
                for row in self.memory.search(
                    subj_term, limit=10, epistemic_statuses=[EpistemicStatus.VERIFIED_FACT.value]
                ):
                    candidate_rows[int(row["id"])] = row

            new_low = clean_content.lower()
            for rid, row in candidate_rows.items():
                old_text = str(row.get("content", ""))
                old_low = old_text.lower()
                if old_low == new_low:
                    continue
                same_topic = str(row.get("topic", "")).lower() == topic.lower()

                # 4a. Direct keyword-pair contradiction on the same topic
                matched_reason = ""
                if same_topic:
                    for a, b in CONTRADICTION_PAIRS:
                        if (a in old_low and b in new_low) or (b in old_low and a in new_low):
                            matched_reason = f"pasangan kontradiksi (`{a}` vs `{b}`)"
                            break

                # 4b. Cross-topic shared security subject + opposing polarity (ENFORCE vs WEAKEN)
                if not matched_reason and new_subjects:
                    old_subjects = extract_security_subjects(f"{row.get('topic', '')} {old_text}")
                    shared = sorted(new_subjects & old_subjects)
                    if shared:
                        old_stance = classify_claim_stance(old_text)
                        if {old_stance, new_stance} == {"ENFORCE", "WEAKEN"}:
                            matched_reason = f"polaritas bertentangan pada subjek `{', '.join(shared)}` ({old_stance} vs {new_stance})"
                        else:
                            num_conflict = detect_numeric_bound_conflict(old_text, clean_content)
                            if num_conflict:
                                matched_reason = num_conflict

                if matched_reason:
                    contradicting_ids.append(rid)
                    contradiction_notes.append(f"ID={rid}: {matched_reason}")

            if contradicting_ids:
                assigned_status = EpistemicStatus.HYPOTHESIS
                confidence = min(confidence, 0.60)
                decision = MemoryWriteDecision.REVIEW_DOWNGRADED
                reasons.append(
                    f"Konflik semantik terdeteksi terhadap entri VERIFIED_FACT aktif ({'; '.join(contradiction_notes)}); "
                    "penulisan diturunkan ke HYPOTHESIS untuk mencegah kontaminasi memori."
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
