"""Safe Subprocess Adapters for Verified Open-Source Defensive Security Scanners.

Every adapter enforces:
1. Execution-layer ScopeGuardian check BEFORE launching subprocess
2. subprocess.run(..., shell=False, timeout=...) with strict argument list
3. Automatic evidence redaction & prompt-injection sanitization via UntrustedDataSanitizer
4. Graceful degradation if an optional binary is not yet installed locally
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - vetted adapter module enforcing shell=False & ScopeGuardian
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis.auditors.sarif import parse_sarif_dict
from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import AegisFinding, AuthorizationContract, FindingStatus, Severity

BANDIT_SEVERITY_MAP: dict[str, Severity] = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
BANDIT_CONFIDENCE_MAP: dict[str, float] = {
    "HIGH": 0.92,
    "MEDIUM": 0.80,
    "LOW": 0.65,
}


@dataclass(frozen=True)
class ToolAvailability:
    tool_id: str
    binary_name: str
    installed: bool
    resolved_path: str | None
    capability_id: str
    license_spdx: str


def _resolve_executable(name: str) -> str | None:
    """Finds binary either inside the active virtualenv Scripts/bin or system PATH."""
    venv_dir = Path(sys.executable).resolve().parent
    for candidate in (venv_dir / name, venv_dir / f"{name}.exe"):
        if candidate.exists():
            return str(candidate)
    return shutil.which(name)


def _run_safe_subprocess(cmd: list[str], timeout: int = 90) -> subprocess.CompletedProcess[str]:
    """Runs an external defensive scanner strictly with shell=False and bounded timeout."""
    return subprocess.run(  # nosec B603 - explicit argv list, shell=False, pre-authorized via ScopeGuardian
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


class ExternalToolHub:
    """Unified, Scope-Guardian-enforced adapter hub for verified defensive security tools."""

    KNOWN_TOOLS: tuple[tuple[str, str, str, str], ...] = (
        ("tool.sast.bandit", "bandit", "cap.ext.bandit", "Apache-2.0"),
        ("tool.sca.pip_audit", "pip-audit", "cap.ext.pip_audit", "Apache-2.0"),
        ("tool.sca.osv_scanner", "osv-scanner", "cap.ext.osv_scanner", "Apache-2.0"),
        ("tool.sbom.syft", "syft", "cap.ext.syft_sbom", "Apache-2.0"),
        ("tool.secrets.gitleaks", "gitleaks", "cap.ext.gitleaks", "MIT"),
        ("tool.sca.trivy", "trivy", "cap.ext.trivy", "Apache-2.0"),
        ("tool.sast.opengrep", "opengrep", "cap.ext.opengrep", "LGPL-2.1"),
    )

    def __init__(self, guardian: AuthorizationScopeGuardian) -> None:
        self.guardian = guardian
        self.sanitizer = UntrustedDataSanitizer()

    def probe_installed(self) -> list[ToolAvailability]:
        results: list[ToolAvailability] = []
        for tool_id, binary, cap_id, lic in self.KNOWN_TOOLS:
            resolved = _resolve_executable(binary)
            results.append(
                ToolAvailability(
                    tool_id=tool_id,
                    binary_name=binary,
                    installed=resolved is not None,
                    resolved_path=resolved,
                    capability_id=cap_id,
                    license_spdx=lic,
                )
            )
        return results

    def run_bandit(
        self, target_dir: Path, contract: AuthorizationContract, timeout: int = 60
    ) -> dict[str, Any]:
        """Runs PyCQA Bandit AST security scanner against an authorized local Python directory."""
        resolved_dir = target_dir.resolve()
        cap_id = "cap.ext.bandit"
        exe = _resolve_executable("bandit")
        if not exe:
            return {"tool": "bandit", "available": False, "findings": [], "reason": "binary not found"}

        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved_dir),
            method="sast",
            capability_id=cap_id,
            is_local_path=True,
        )
        proc = _run_safe_subprocess(
            [
                exe,
                "-r",
                str(resolved_dir),
                "-f",
                "json",
                "-q",
                "--exclude",
                ".venv,venv,.git,node_modules,__pycache__",
            ],
            timeout=timeout,
        )
        findings: list[AegisFinding] = []
        raw_json = proc.stdout.strip()
        if raw_json:
            try:
                data = json.loads(raw_json)
            except json.JSONDecodeError:
                data = {}
            for idx, item in enumerate(data.get("results") or [], start=1):
                sev = BANDIT_SEVERITY_MAP.get(str(item.get("issue_severity", "LOW")).upper(), Severity.LOW)
                conf = BANDIT_CONFIDENCE_MAP.get(str(item.get("issue_confidence", "MEDIUM")).upper(), 0.75)
                test_id = str(item.get("test_id", f"B{idx}"))
                filename = str(item.get("filename", "unknown"))
                try:
                    rel_file = str(Path(filename).resolve().relative_to(resolved_dir))
                except ValueError:
                    rel_file = filename
                line_no = item.get("line_number", 0)
                cwe_num = (item.get("issue_cwe") or {}).get("id")
                cwe_id = f"CWE-{cwe_num}" if cwe_num else None
                code_snip = self.sanitizer.sanitize(str(item.get("code") or "")).sanitized_text
                issue_text = self.sanitizer.sanitize(str(item.get("issue_text") or "")).sanitized_text
                findings.append(
                    AegisFinding(
                        finding_id=f"BANDIT-{test_id}-{rel_file}:{line_no}",
                        title=f"[Bandit {test_id}] {issue_text}"[:160],
                        affected_component=f"{rel_file}:{line_no}",
                        sanitized_evidence=f"{issue_text}\n{code_snip}".strip(),
                        validation_status=FindingStatus.CONFIRMED if conf >= 0.9 else FindingStatus.INDICATION,
                        confidence=conf,
                        severity=sev,
                        cwe_id=cwe_id,
                        asvs_ref="OWASP ASVS 5.0 V1.2",
                        root_cause=f"Pola kode Python terdeteksi melanggar aturan Bandit {test_id} ({item.get('test_name', '')}).",
                        business_impact="Berpotensi memicu kelemahan keamanan runtime sesuai klasifikasi CWE terkait.",
                        remediation=f"Tinjau dokumentasi Bandit {test_id} ({item.get('more_info', '')}) dan ganti pola kode rentan.",
                        retest_plan=f"Jalankan ulang `bandit` dan pastikan temuan {test_id} pada {rel_file}:{line_no} hilang.",
                        source_capability=cap_id,
                    )
                )
        return {
            "tool": "bandit",
            "available": True,
            "audit_entry_hash": decision.audit_entry_hash,
            "return_code": proc.returncode,
            "findings": findings,
        }

    def run_pip_audit(
        self,
        project_dir: Path,
        contract: AuthorizationContract,
        *,
        requirements_file: Path | None = None,
        timeout: int = 90,
    ) -> dict[str, Any]:
        """Runs PyCQA pip-audit against requirements.txt or active project dependencies."""
        resolved_dir = project_dir.resolve()
        cap_id = "cap.ext.pip_audit"
        exe = _resolve_executable("pip-audit")
        if not exe:
            return {"tool": "pip-audit", "available": False, "findings": [], "reason": "binary not found"}

        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved_dir),
            method="sca",
            capability_id=cap_id,
            is_local_path=True,
        )
        cmd = [exe, "--format", "json", "--progress-spinner", "off"]
        req = requirements_file or (resolved_dir / "requirements.txt")
        if req.exists():
            cmd.extend(["-r", str(req)])
        proc = _run_safe_subprocess(cmd, timeout=timeout)

        findings: list[AegisFinding] = []
        raw = proc.stdout.strip()
        if raw:
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                data = {}
            for dep in data.get("dependencies") or []:
                pkg_name = str(dep.get("name", "unknown"))
                pkg_ver = str(dep.get("version", "unknown"))
                for vuln in dep.get("vulns") or []:
                    vid = str(vuln.get("id", "PYSEC-UNKNOWN"))
                    aliases = [str(a) for a in (vuln.get("aliases") or []) if str(a).startswith("CVE-")]
                    fix_vers = ", ".join(str(v) for v in (vuln.get("fix_versions") or [])) or "versi terbaru"
                    desc = self.sanitizer.sanitize(str(vuln.get("description") or vid), max_length=500).sanitized_text
                    findings.append(
                        AegisFinding(
                            finding_id=f"PIPAUDIT-{pkg_name}-{vid}",
                            title=f"[pip-audit] {pkg_name}=={pkg_ver} rentan ({vid})",
                            affected_component=f"PyPI:{pkg_name}@{pkg_ver}",
                            sanitized_evidence=desc,
                            validation_status=FindingStatus.CONFIRMED,
                            confidence=0.95,
                            severity=Severity.HIGH,
                            cwe_id="CWE-1395",
                            cve_ids=aliases,
                            asvs_ref="OWASP ASVS 5.0 V14.2.1",
                            root_cause=f"Dependensi Python `{pkg_name}=={pkg_ver}` memiliki kerentanan terdaftar ({vid}).",
                            business_impact="Aplikasi mewarisi kerentanan dari pustaka pihak ketiga.",
                            remediation=f"Upgrade `{pkg_name}` ke {fix_vers} lalu kunci ulang dependensi (`uv lock`).",
                            retest_plan="Jalankan ulang `pip-audit` dan pastikan 0 vulnerability dilaporkan.",
                            source_capability=cap_id,
                        )
                    )
        return {
            "tool": "pip-audit",
            "available": True,
            "audit_entry_hash": decision.audit_entry_hash,
            "return_code": proc.returncode,
            "findings": findings,
        }

    def run_osv_scanner(
        self, project_dir: Path, contract: AuthorizationContract, timeout: int = 90
    ) -> dict[str, Any]:
        """Runs Google OSV-Scanner with SARIF output normalized into AegisFindings."""
        resolved_dir = project_dir.resolve()
        cap_id = "cap.ext.osv_scanner"
        exe = _resolve_executable("osv-scanner")
        if not exe:
            return {"tool": "osv-scanner", "available": False, "findings": [], "reason": "binary not found"}

        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved_dir),
            method="sca",
            capability_id=cap_id,
            is_local_path=True,
        )
        proc = _run_safe_subprocess(
            [exe, "scan", "source", "--format", "sarif", "-r", str(resolved_dir)],
            timeout=timeout,
        )
        findings: list[AegisFinding] = []
        raw = proc.stdout.strip()
        if raw.startswith("{"):
            try:
                findings = parse_sarif_dict(
                    json.loads(raw), source_capability=cap_id, sanitizer=self.sanitizer
                )
            except json.JSONDecodeError:
                findings = []
        return {
            "tool": "osv-scanner",
            "available": True,
            "audit_entry_hash": decision.audit_entry_hash,
            "return_code": proc.returncode,
            "findings": findings,
        }

    def run_gitleaks(
        self, target_dir: Path, contract: AuthorizationContract, timeout: int = 90
    ) -> dict[str, Any]:
        """Runs Gitleaks secret detector in no-git filesystem mode with SARIF output."""
        resolved_dir = target_dir.resolve()
        cap_id = "cap.ext.gitleaks"
        exe = _resolve_executable("gitleaks")
        if not exe:
            return {"tool": "gitleaks", "available": False, "findings": [], "reason": "binary not found"}

        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved_dir),
            method="secret_scan",
            capability_id=cap_id,
            is_local_path=True,
        )
        findings: list[AegisFinding] = []
        with tempfile.TemporaryDirectory(prefix="aegis_gitleaks_") as tmp:
            sarif_out = Path(tmp) / "gitleaks.sarif"
            proc = _run_safe_subprocess(
                [
                    exe,
                    "dir",
                    "--redact",
                    "--report-format",
                    "sarif",
                    "--report-path",
                    str(sarif_out),
                    "--exit-code",
                    "0",
                    str(resolved_dir),
                ],
                timeout=timeout,
            )
            if sarif_out.exists():
                try:
                    findings = parse_sarif_dict(
                        json.loads(sarif_out.read_text(encoding="utf-8")),
                        source_capability=cap_id,
                        sanitizer=self.sanitizer,
                    )
                except json.JSONDecodeError:
                    findings = []
        return {
            "tool": "gitleaks",
            "available": True,
            "audit_entry_hash": decision.audit_entry_hash,
            "return_code": proc.returncode,
            "findings": findings,
        }

    def run_syft_sbom(
        self, target_dir: Path, contract: AuthorizationContract, timeout: int = 90
    ) -> dict[str, Any]:
        """Runs Anchore Syft to generate a CycloneDX JSON SBOM & component license inventory."""
        resolved_dir = target_dir.resolve()
        cap_id = "cap.ext.syft_sbom"
        exe = _resolve_executable("syft")
        if not exe:
            return {"tool": "syft", "available": False, "components": [], "reason": "binary not found"}

        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved_dir),
            method="sca",
            capability_id=cap_id,
            is_local_path=True,
        )
        proc = _run_safe_subprocess(
            [exe, f"dir:{resolved_dir}", "-o", "cyclonedx-json", "-q"], timeout=timeout
        )
        components: list[dict[str, str]] = []
        raw = proc.stdout.strip()
        if raw.startswith("{"):
            try:
                bom = json.loads(raw)
                for comp in bom.get("components") or []:
                    lics = comp.get("licenses") or []
                    lic_id = "UNKNOWN"
                    if lics and isinstance(lics[0], dict):
                        lic_obj = lics[0].get("license") or {}
                        lic_id = str(lic_obj.get("id") or lic_obj.get("name") or "UNKNOWN")
                    components.append(
                        {
                            "name": str(comp.get("name", "unknown")),
                            "version": str(comp.get("version", "")),
                            "license": lic_id,
                            "purl": str(comp.get("purl", "")),
                        }
                    )
            except json.JSONDecodeError:
                components = []
        return {
            "tool": "syft",
            "available": True,
            "audit_entry_hash": decision.audit_entry_hash,
            "return_code": proc.returncode,
            "components_count": len(components),
            "components": components,
        }
