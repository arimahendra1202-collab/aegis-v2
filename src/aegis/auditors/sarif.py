"""OASIS SARIF 2.1.0 Normalizer to AEGIS V2 AegisFinding objects."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.models import AegisFinding, FindingStatus, Severity

SARIF_LEVEL_MAP: dict[str, Severity] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}

CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def parse_sarif_dict(
    sarif: dict[str, Any],
    *,
    source_capability: str,
    sanitizer: UntrustedDataSanitizer | None = None,
) -> list[AegisFinding]:
    """Converts a SARIF 2.1.0 document dict into sanitized AegisFinding records."""
    san = sanitizer or UntrustedDataSanitizer()
    findings: list[AegisFinding] = []

    for run in sarif.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or "sarif-tool")
        rules_by_id: dict[str, dict[str, Any]] = {
            str(r.get("id")): r
            for r in (driver.get("rules") or [])
            if isinstance(r, dict) and r.get("id")
        }

        for idx, res in enumerate(run.get("results") or [], start=1):
            rule_id = str(res.get("ruleId") or f"RULE-{idx}")
            rule_meta = rules_by_id.get(rule_id, {})
            level = str(
                res.get("level")
                or (rule_meta.get("defaultConfiguration") or {}).get("level")
                or "warning"
            ).lower()
            severity = SARIF_LEVEL_MAP.get(level, Severity.MEDIUM)

            # Extract affected file & line location
            component = tool_name
            locs = res.get("locations") or []
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
                start_line = (phys.get("region") or {}).get("startLine")
                if uri:
                    component = f"{uri}:{start_line}" if start_line else uri

            msg_text = str((res.get("message") or {}).get("text") or rule_id)
            rule_short = str(
                (rule_meta.get("shortDescription") or {}).get("text")
                or rule_meta.get("name")
                or rule_id
            )
            help_text = str(
                (rule_meta.get("help") or {}).get("text")
                or (rule_meta.get("fullDescription") or {}).get("text")
                or "Tinjau konfigurasi atau kode terkait dan terapkan perbaikan sesuai standar OWASP."
            )

            # Extract CWE & CVE tags from rule properties or message
            blob = json.dumps({"rule": rule_meta, "msg": msg_text}, ensure_ascii=False)
            cwe_match = CWE_RE.search(blob)
            cwe_id = cwe_match.group(0).upper() if cwe_match else None
            cve_ids = sorted({m.upper() for m in CVE_RE.findall(blob)})

            sanitized_ev = san.sanitize(f"[{tool_name}:{rule_id}] {msg_text}").sanitized_text

            findings.append(
                AegisFinding(
                    finding_id=f"SARIF-{tool_name.upper()}-{rule_id}-{idx}",
                    title=f"[{tool_name}] {rule_short}"[:160],
                    affected_component=component,
                    sanitized_evidence=sanitized_ev,
                    validation_status=FindingStatus.INDICATION,
                    confidence=0.88 if level == "error" else 0.78,
                    severity=severity,
                    cwe_id=cwe_id,
                    cve_ids=cve_ids,
                    root_cause=f"Terdeteksi oleh {tool_name} pada aturan '{rule_id}'.",
                    business_impact="Potensi kelemahan keamanan aplikasi/rantai pasok sesuai klasifikasi aturan scanner.",
                    remediation=san.sanitize(help_text, max_length=600).sanitized_text,
                    retest_plan=f"Jalankan ulang pemindaian {tool_name} setelah perbaikan dan pastikan aturan '{rule_id}' bersih.",
                    source_capability=source_capability,
                    metadata={"sarif_tool": tool_name, "sarif_rule_id": rule_id},
                )
            )
    return findings


def parse_sarif_file(
    sarif_path: Path,
    *,
    source_capability: str,
    sanitizer: UntrustedDataSanitizer | None = None,
) -> list[AegisFinding]:
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    return parse_sarif_dict(data, source_capability=source_capability, sanitizer=sanitizer)
