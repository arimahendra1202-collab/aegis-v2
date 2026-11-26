"""AEGIS V7 Anti-Recurring Error System (8-Step Verified Error Lifecycle).

Enforces the strict 8-step lifecycle before ANY historical or newly observed error may be marked RESOLVED:
  1. Record error + evidence hash (OPEN)
  2. Classify root cause (ROOT_CAUSED)
  3. Require regression test reference
  4. Prove test FAILS on the old buggy condition (RED_VERIFIED) — rejects tautological tests!
  5. Apply targeted fix (PATCHED)
  6. Prove test PASSES on the fixed condition (GREEN_VERIFIED)
  7. Verify full regression suite passes with zero regressions (NO_REGRESSION)
  8. Store verified anti-repeat lesson in `error` memory layer via LearningIntegrityEngine (RESOLVED)
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from aegis.memory.integrity import LearningIntegrityEngine
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AntiRepeatVerificationRecord,
    EpistemicStatus,
    ErrorLifecycleStage,
    MemoryWriteDecision,
)

LESSON_HEADER_RE = re.compile(r"^##\s+(LL-\d+)\s+—\s+(.+)$", re.MULTILINE)
LESSON_TEST_RE = re.compile(r"\*\*Test Case Terkait:\*\*\s*(.+)")


class AntiRecurringErrorVerifier:
    """Enforces Red-before-Fix -> Green-after-Fix -> Full-Suite Non-Regression -> Verified Memory."""

    def verify_resolution(
        self,
        *,
        error_id: str,
        error_classification: str,
        root_cause: str,
        evidence_text: str,
        regression_test_path: str,
        buggy_probe: Callable[[], bool],
        fixed_probe: Callable[[], bool],
        full_suite_passed: bool,
        memory: AegisMemoryStore | None = None,
    ) -> AntiRepeatVerificationRecord:
        evidence_hash = hashlib.sha256(evidence_text.encode("utf-8")).hexdigest()[:24]
        blocking: list[str] = []
        stage = ErrorLifecycleStage.OPEN

        # Step 1 & 2: Validate evidence & root cause
        if not evidence_text.strip() or not root_cause.strip():
            blocking.append("Bukti atau akar masalah kosong — tidak dapat melanjutkan siklus anti-error.")
            return AntiRepeatVerificationRecord(
                error_id=error_id,
                error_classification=error_classification,
                root_cause=root_cause,
                evidence_hash=evidence_hash,
                regression_test_path=regression_test_path,
                stage=stage,
                resolved=False,
                blocking_reasons=blocking,
            )
        stage = ErrorLifecycleStage.ROOT_CAUSED

        # Step 3: Validate regression test pointer
        if not regression_test_path.strip():
            blocking.append("Path regression test belum ditentukan.")
            return AntiRepeatVerificationRecord(
                error_id=error_id,
                error_classification=error_classification,
                root_cause=root_cause,
                evidence_hash=evidence_hash,
                regression_test_path=regression_test_path,
                stage=stage,
                resolved=False,
                blocking_reasons=blocking,
            )

        # Step 4 (CRITICAL): Prove the test ACTUALLY FAILS on the buggy condition (Red proof)!
        try:
            buggy_passed = bool(buggy_probe())
        except AssertionError:
            buggy_passed = False
        except Exception:
            buggy_passed = False

        red_failed_on_buggy = not buggy_passed
        if not red_failed_on_buggy:
            blocking.append(
                "RED_PROOF_FAILED: Regression probe justru LULUS pada kondisi bug lama — "
                "indikasi tes semu/tautologi; error DILARANG ditandai RESOLVED."
            )
            return AntiRepeatVerificationRecord(
                error_id=error_id,
                error_classification=error_classification,
                root_cause=root_cause,
                evidence_hash=evidence_hash,
                regression_test_path=regression_test_path,
                red_failed_on_buggy=False,
                stage=stage,
                resolved=False,
                blocking_reasons=blocking,
            )
        stage = ErrorLifecycleStage.RED_VERIFIED

        # Step 5 & 6: Prove the test PASSES on the fixed condition (Green proof)
        stage = ErrorLifecycleStage.PATCHED
        try:
            green_passed = bool(fixed_probe())
        except Exception as exc:
            green_passed = False
            blocking.append(f"GREEN_PROOF_EXCEPTION: {type(exc).__name__}: {exc}")

        if not green_passed:
            blocking.append("GREEN_PROOF_FAILED: Regression probe masih gagal pada kondisi pasca-perbaikan.")
            return AntiRepeatVerificationRecord(
                error_id=error_id,
                error_classification=error_classification,
                root_cause=root_cause,
                evidence_hash=evidence_hash,
                regression_test_path=regression_test_path,
                red_failed_on_buggy=True,
                green_passed_on_fixed=False,
                stage=stage,
                resolved=False,
                blocking_reasons=blocking,
            )
        stage = ErrorLifecycleStage.GREEN_VERIFIED

        # Step 7: Full test suite non-regression check
        if not full_suite_passed:
            blocking.append("NO_REGRESSION_FAILED: Suite pengujian penuh belum lulus tanpa regresi.")
            return AntiRepeatVerificationRecord(
                error_id=error_id,
                error_classification=error_classification,
                root_cause=root_cause,
                evidence_hash=evidence_hash,
                regression_test_path=regression_test_path,
                red_failed_on_buggy=True,
                green_passed_on_fixed=True,
                full_suite_no_regression=False,
                stage=stage,
                resolved=False,
                blocking_reasons=blocking,
            )
        stage = ErrorLifecycleStage.NO_REGRESSION

        # Step 8: Persist verified anti-repeat knowledge into `error` memory layer via LearningIntegrityEngine
        lesson_verified = True
        if memory is not None:
            integrity = LearningIntegrityEngine(memory)
            ing = integrity.ingest(
                layer="error",
                topic=f"anti_repeat:{error_id}:{error_classification}",
                content=(
                    f"[{error_id}] {error_classification} | Root cause: {root_cause} | "
                    f"Regression guard: {regression_test_path} (Red->Green->No-Regression verified)"
                ),
                source="anti_repeat_verifier",
                proposed_status=EpistemicStatus.VERIFIED_FACT,
                confidence=0.96,
                provenance=f"red_green_verified:{evidence_hash}",
                evidence_hash=evidence_hash,
                verified_by="anti_repeat_verifier",
                context={
                    "error_id": error_id,
                    "regression_test_path": regression_test_path,
                    "red_failed_on_buggy": True,
                    "green_passed_on_fixed": True,
                    "full_suite_no_regression": True,
                },
                tags=["anti_repeat", error_id, error_classification],
            )
            lesson_verified = ing.decision == MemoryWriteDecision.ACCEPT and ing.entry_id is not None
            if not lesson_verified:
                blocking.append(f"MEMORY_INTEGRITY_REJECTED: {'; '.join(ing.reasons)}")

        resolved = red_failed_on_buggy and green_passed and full_suite_passed and lesson_verified
        if resolved:
            stage = ErrorLifecycleStage.RESOLVED

        return AntiRepeatVerificationRecord(
            error_id=error_id,
            error_classification=error_classification,
            root_cause=root_cause,
            evidence_hash=evidence_hash,
            regression_test_path=regression_test_path,
            red_failed_on_buggy=red_failed_on_buggy,
            green_passed_on_fixed=green_passed,
            full_suite_no_regression=full_suite_passed,
            lesson_verified=lesson_verified,
            stage=stage,
            resolved=resolved,
            blocking_reasons=blocking,
        )

    @staticmethod
    def audit_historical_lessons(root_dir: Path) -> list[dict[str, Any]]:
        """Audits all historical LL-xxx entries in LESSONS_LEARNED.md and verifies test coverage on disk."""
        lessons_file = root_dir / "LESSONS_LEARNED.md"
        if not lessons_file.exists():
            return []
        text = lessons_file.read_text(encoding="utf-8")
        headers = list(LESSON_HEADER_RE.finditer(text))
        audit_rows: list[dict[str, Any]] = []

        for idx, match in enumerate(headers):
            ll_id = match.group(1)
            title = match.group(2).strip()
            start = match.end()
            end = headers[idx + 1].start() if idx + 1 < len(headers) else len(text)
            block = text[start:end]

            test_match = LESSON_TEST_RE.search(block)
            raw_refs = test_match.group(1).strip() if test_match else ""
            # Extract backtick-wrapped references like `tests/foo.py::test_bar` or `tests/foo.py`
            refs = re.findall(r"`([^`]+)`", raw_refs) or ([raw_refs] if raw_refs else [])

            existing_refs: list[str] = []
            missing_refs: list[str] = []
            for ref in refs:
                file_part, _, func_part = ref.partition("::")
                fpath = root_dir / file_part.strip()
                if not fpath.exists():
                    missing_refs.append(ref)
                    continue
                if func_part:
                    src = fpath.read_text(encoding="utf-8")
                    if f"def {func_part.strip()}" in src:
                        existing_refs.append(ref)
                    else:
                        missing_refs.append(ref)
                else:
                    existing_refs.append(ref)

            audit_rows.append(
                {
                    "lesson_id": ll_id,
                    "title": title,
                    "referenced_tests": refs,
                    "verified_on_disk": existing_refs,
                    "missing_or_broken": missing_refs,
                    "regression_covered": bool(existing_refs) and not missing_refs,
                }
            )
        return audit_rows
