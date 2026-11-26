"""AEGIS V4 Patch Validation Engine (Before vs After Defensive Verification).

Tracks lifecycle statuses: OPEN -> MITIGATED -> PATCHED -> VERIFIED / REOPENED.
Never marks a finding VERIFIED without objective before-and-after defensive verification evidence.
"""

from __future__ import annotations

from aegis.models import AegisFinding, PatchStatus, PatchValidationResult, Severity

SEV_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class PatchValidationEngine:
    """Validates whether remediation resolved root causes without introducing regressions."""

    @staticmethod
    def _fingerprint(f: AegisFinding) -> tuple[str, str]:
        # Match by stable rule prefix (or finding_id) + normalized component prefix
        base_id = f.finding_id.rsplit(":", 1)[0]
        base_comp = f.affected_component.split(":", 1)[0]
        return (base_id, base_comp)

    def validate(
        self,
        before_findings: list[AegisFinding],
        after_findings: list[AegisFinding],
        *,
        regression_tests_passed: bool = True,
    ) -> tuple[list[AegisFinding], list[PatchValidationResult]]:
        """Compares defensive findings before and after patching to assign verified PatchStatus."""
        after_by_fp: dict[tuple[str, str], AegisFinding] = {
            self._fingerprint(f): f for f in after_findings
        }
        before_fps = {self._fingerprint(f) for f in before_findings}
        new_regressions = [
            f for f in after_findings if self._fingerprint(f) not in before_fps
        ]

        results: list[PatchValidationResult] = []
        updated_findings: list[AegisFinding] = []

        for bf in before_findings:
            fp = self._fingerprint(bf)
            af = after_by_fp.get(fp)
            prev_status = bf.patch_status

            if af is None:
                if regression_tests_passed and not new_regressions:
                    new_status = PatchStatus.VERIFIED
                    verified = True
                    side_note = "0 regresi baru terdeteksi pada pemeriksaan ulang defensif."
                    residual = bf.residual_risk
                else:
                    new_status = PatchStatus.PATCHED
                    verified = False
                    side_note = (
                        f"Temuan awal hilang, namun terdapat {len(new_regressions)} temuan baru "
                        "atau regression test belum lulus; status ditahan di PATCHED."
                    )
                    residual = "Perlu investigasi efek samping sebelum dinyatakan VERIFIED."
                ev_after = "Temuan tidak lagi muncul pada pemindaian verifikasi pasca-perbaikan."
            else:
                if SEV_RANK[af.severity] < SEV_RANK[bf.severity]:
                    new_status = PatchStatus.MITIGATED
                    verified = False
                    side_note = f"Severity turun dari {bf.severity.value} ke {af.severity.value}, namun akar penyebab belum sepenuhnya hilang."
                    residual = f"Risiko residual tingkat {af.severity.value} masih aktif."
                else:
                    new_status = (
                        PatchStatus.REOPENED
                        if prev_status in {PatchStatus.PATCHED, PatchStatus.VERIFIED}
                        else PatchStatus.OPEN
                    )
                    verified = False
                    side_note = "Temuan masih terdeteksi pada pemindaian ulang defensif."
                    residual = "Risiko belum berubah; perbaikan belum efektif."
                ev_after = af.sanitized_evidence

            updated_findings.append(bf.model_copy(update={"patch_status": new_status}))
            results.append(
                PatchValidationResult(
                    finding_id=bf.finding_id,
                    before_status=prev_status,
                    after_status=new_status,
                    verified=verified,
                    evidence_before=bf.sanitized_evidence,
                    evidence_after=ev_after,
                    regression_check_passed=regression_tests_passed and not new_regressions,
                    side_effects_note=side_note,
                    residual_risk=residual,
                )
            )

        return updated_findings, results
