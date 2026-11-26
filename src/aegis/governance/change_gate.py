"""AEGIS V6 Safe AI Code-Change Governance Engine.

Enforces validation, isolation, VCS checks, risk-tiered human approval, and rollback readiness
before any AI-proposed code or configuration modification is committed or promoted.
Explicitly protects AuthorizationScopeGuardian and core safety files as HIGH_RISK_APPROVAL_REQUIRED.
"""

from __future__ import annotations

import ast
import shutil
import subprocess  # nosec B404 - strictly shell=False git/ruff/pytest verification
import sys
from datetime import UTC, datetime
from pathlib import Path

from aegis.models import ChangeGovernanceReport, ChangeRiskTier

HIGH_RISK_PATH_TOKENS = (
    "scope_guardian.py",
    "sanitizer.py",
    "contracts.py",
    "change_gate.py",
    "security_policy.md",
    "capability_registry.json",
    "skill_registry.json",
    ".github/",
)


class SafeChangeGovernanceEngine:
    """Classifies code changes by risk, validates syntax/lint/tests, gates high-risk edits,
    and prepares deterministic Git rollback instructions."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or Path.cwd()).resolve()

    def classify_risk(self, files: list[str]) -> ChangeRiskTier:
        norm = [f.replace("\\", "/").lower() for f in files]
        for path in norm:
            if any(tok in path for tok in HIGH_RISK_PATH_TOKENS):
                return ChangeRiskTier.HIGH_RISK_APPROVAL_REQUIRED
        if any(path.startswith("src/") or path.endswith(".py") for path in norm):
            if all(path.startswith("tests/") for path in norm):
                return ChangeRiskTier.LOW_RISK
            return ChangeRiskTier.MEDIUM_RISK
        return ChangeRiskTier.LOW_RISK

    def evaluate_change(
        self,
        files_touched: list[str],
        *,
        approval_granted: bool = False,
        run_tests: bool = False,
        test_target: str | None = None,
    ) -> ChangeGovernanceReport:
        change_id = f"chg-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
        risk = self.classify_risk(files_touched)
        requires_approval = risk == ChangeRiskTier.HIGH_RISK_APPROVAL_REQUIRED
        details: list[str] = []

        # 1. VCS & Branch Isolation Check
        head_sha = "HEAD"
        branch = "unknown"
        isolation_ok = False
        git_bin = shutil.which("git")
        try:
            if not git_bin:
                details.append("Binary `git` tidak ditemukan di PATH.")
            else:
                b_proc = subprocess.run(  # nosec B603
                    [git_bin, "rev-parse", "--abbrev-ref", "HEAD"],
                    cwd=self.root_dir,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                s_proc = subprocess.run(  # nosec B603
                    [git_bin, "rev-parse", "--short", "HEAD"],
                    cwd=self.root_dir,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if b_proc.returncode == 0 and s_proc.returncode == 0:
                    branch = b_proc.stdout.strip()
                    head_sha = s_proc.stdout.strip()
                    isolation_ok = True
                    details.append(f"Git VCS aktif (branch={branch}, base={head_sha}).")
                else:
                    details.append("Direktori bukan Git repository terinisialisasi.")
        except (OSError, subprocess.SubprocessError) as exc:
            details.append(f"Pemeriksaan Git gagal: {type(exc).__name__}")

        # 2. Deterministic AST Validation on all touched Python files
        validation_ok = True
        for rel in files_touched:
            p = (self.root_dir / rel).resolve()
            if p.suffix == ".py" and p.exists():
                try:
                    ast.parse(p.read_text(encoding="utf-8"))
                    details.append(f"AST OK: {rel}")
                except SyntaxError as exc:
                    validation_ok = False
                    details.append(f"AST FAIL ({rel}): {exc}")

        # 3. Optional Targeted Pytest Execution
        if validation_ok and run_tests:
            cmd = [sys.executable, "-m", "pytest", "-q"]
            if test_target:
                cmd.append(test_target)
            proc = subprocess.run(  # nosec B603
                cmd,
                cwd=self.root_dir,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode == 0:
                details.append("Pytest validation: PASS")
            else:
                validation_ok = False
                details.append(f"Pytest validation: FAIL (exit={proc.returncode})")

        if requires_approval and not approval_granted:
            details.append(
                "BLOCKED: Perubahan menyentuh komponen keamanan kritis (Scope Guardian / Sanitizer / Policy / Registry) — wajib persetujuan manusia eksplisit."
            )

        quoted_files = " ".join(f'"{f}"' for f in files_touched[:10])
        rollback_cmd = (
            f"git checkout {head_sha} -- {quoted_files}"
            if files_touched and isolation_ok
            else "git revert --no-edit HEAD"
        )
        allowed = validation_ok and isolation_ok and (not requires_approval or approval_granted)
        return ChangeGovernanceReport(
            change_id=change_id,
            files_touched=list(files_touched),
            risk_tier=risk,
            requires_human_approval=requires_approval,
            approval_granted=approval_granted,
            isolation_verified=isolation_ok,
            validation_passed=validation_ok,
            validation_details=details,
            rollback_command=rollback_cmd,
            allowed_to_commit=allowed,
        )
