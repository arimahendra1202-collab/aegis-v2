"""Supply Chain Security Auditor: Manifest Parser, License Compliance, and OSV/EPSS/KEV Enricher."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import httpx

from aegis.discovery.engine import evaluate_license
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import AegisFinding, AuthorizationContract, FindingStatus, Severity

CAPABILITY_ID = "cap.audit.supply_chain_sca"


class SupplyChainAuditor:
    """Audits project dependency manifests, license compliance, and optional live OSV/EPSS intelligence."""

    def __init__(self, guardian: AuthorizationScopeGuardian, timeout: float = 8.0) -> None:
        self.guardian = guardian
        self.timeout = timeout

    def parse_manifests(self, project_dir: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []

        # 1. pyproject.toml
        pyproj = project_dir / "pyproject.toml"
        if pyproj.exists():
            data = tomllib.loads(pyproj.read_text(encoding="utf-8"))
            deps = data.get("project", {}).get("dependencies", [])
            for raw in deps:
                m = re.match(r"^([A-Za-z0-9._-]+)\s*(.*)$", str(raw).strip())
                if m:
                    packages.append(
                        {"ecosystem": "PyPI", "name": m.group(1), "spec": m.group(2) or "*"}
                    )

        # 2. requirements.txt
        req = project_dir / "requirements.txt"
        if req.exists():
            for line in req.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z0-9._-]+)\s*(.*)$", stripped)
                if m:
                    packages.append(
                        {"ecosystem": "PyPI", "name": m.group(1), "spec": m.group(2) or "*"}
                    )

        # 3. package.json
        pkg_json = project_dir / "package.json"
        if pkg_json.exists():
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            for section in ("dependencies", "devDependencies"):
                for name, ver in (data.get(section) or {}).items():
                    packages.append({"ecosystem": "npm", "name": str(name), "spec": str(ver)})

        return packages

    def audit_license_list(self, components: list[dict[str, str]]) -> list[AegisFinding]:
        findings: list[AegisFinding] = []
        for comp in components:
            name = comp.get("name", "unknown")
            lic = comp.get("license", "UNKNOWN")
            ok, note = evaluate_license(lic)
            if not ok:
                findings.append(
                    AegisFinding(
                        finding_id=f"SC-LIC-{name}",
                        title=f"Pelanggaran Kebijakan Lisensi Dependensi: {name} ({lic})",
                        affected_component=f"dependency:{name}",
                        sanitized_evidence=f"Paket '{name}' memakai lisensi '{lic}'. {note}",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.98,
                        severity=Severity.HIGH if "AGPL" in lic.upper() else Severity.MEDIUM,
                        cwe_id="CWE-1357",
                        asvs_ref="OWASP ASVS 5.0 V14.2.1",
                        root_cause="Komponen menggunakan lisensi strong copyleft atau belum terverifikasi yang bertentangan dengan kebijakan permissive core.",
                        business_impact="Risiko kewajiban hukum distribusi source code atau ketidakpatuhan lisensi komersial.",
                        remediation="Ganti dengan alternatif berlisensi permisif (MIT/Apache-2.0/BSD) atau karantina di luar core.",
                        retest_plan="Jalankan ulang audit lisensi dan pastikan 0 pelanggaran pada LICENSE_INVENTORY.md.",
                        source_capability=CAPABILITY_ID,
                    )
                )
        return findings

    def query_osv(self, ecosystem: str, package_name: str, version: str | None = None) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {"package": {"name": package_name, "ecosystem": ecosystem}}
        if version:
            payload["version"] = version
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post("https://api.osv.dev/v1/query", json=payload)
            resp.raise_for_status()
            return list(resp.json().get("vulns") or [])

    def query_epss(self, cve_id: str) -> dict[str, Any] | None:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(f"https://api.first.org/data/v1/epss?cve={cve_id}")
            resp.raise_for_status()
            rows = resp.json().get("data") or []
            return dict(rows[0]) if rows else None

    def audit_project(
        self,
        project_dir: Path,
        contract: AuthorizationContract,
        *,
        online_osv: bool = False,
    ) -> dict[str, object]:
        resolved = project_dir.resolve()
        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved),
            method="sca",
            capability_id=CAPABILITY_ID,
            is_local_path=True,
        )
        packages = self.parse_manifests(resolved)
        findings: list[AegisFinding] = []

        if online_osv:
            for pkg in packages:
                ver_match = re.search(r"==\s*([0-9][A-Za-z0-9._-]*)", pkg["spec"])
                exact_ver = ver_match.group(1) if ver_match else None
                if not exact_ver:
                    continue
                try:
                    vulns = self.query_osv(pkg["ecosystem"], pkg["name"], exact_ver)
                except httpx.HTTPError:
                    continue
                for v in vulns[:5]:
                    vid = str(v.get("id", "OSV-UNKNOWN"))
                    aliases = [str(a) for a in (v.get("aliases") or []) if str(a).startswith("CVE-")]
                    findings.append(
                        AegisFinding(
                            finding_id=f"SC-OSV-{pkg['name']}-{vid}",
                            title=f"Kerentanan Dependensi {pkg['name']}=={exact_ver} ({vid})",
                            affected_component=f"{pkg['ecosystem']}:{pkg['name']}@{exact_ver}",
                            sanitized_evidence=str(v.get("summary") or vid)[:400],
                            validation_status=FindingStatus.CONFIRMED,
                            confidence=0.92,
                            severity=Severity.HIGH,
                            cwe_id="CWE-1395",
                            cve_ids=aliases,
                            asvs_ref="OWASP ASVS 5.0 V14.2.1",
                            root_cause=f"Versi paket '{pkg['name']}=={exact_ver}' tercatat rentan pada basis data OSV.dev.",
                            business_impact="Komponen pihak ketiga rentan dapat dieksploitasi melalui rantai pasok aplikasi.",
                            remediation=f"Perbarui '{pkg['name']}' ke versi yang telah ditambal sesuai advisory {vid}.",
                            retest_plan="Jalankan ulang OSV/pip-audit setelah pembaruan lockfile.",
                            source_capability=CAPABILITY_ID,
                        )
                    )

        return {
            "project_path": str(resolved),
            "audit_entry_hash": decision.audit_entry_hash,
            "packages_detected": len(packages),
            "packages": packages,
            "findings": findings,
        }
