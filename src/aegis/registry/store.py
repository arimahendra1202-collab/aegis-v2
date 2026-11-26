"""Dynamic Registry Engine for CAPABILITY_REGISTRY, SKILL_REGISTRY, and TOOL_REGISTRY."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.models import PRODUCTION_EXECUTABLE_STATUSES, CapabilityStatus


class RegistryStore:
    """Loads, validates, and updates AEGIS JSON registries with lifecycle enforcement."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or Path.cwd()).resolve()
        self.capability_path = self.root_dir / "CAPABILITY_REGISTRY.json"
        self.skill_path = self.root_dir / "SKILL_REGISTRY.json"
        self.tool_path = self.root_dir / "TOOL_REGISTRY.json"

    def _read_json(self, path: Path) -> dict[str, Any]:
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def _write_json(self, path: Path, data: dict[str, Any]) -> None:
        data["last_updated"] = datetime.now(UTC).isoformat()
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def list_capabilities(self) -> list[dict[str, Any]]:
        return list(self._read_json(self.capability_path).get("capabilities", []))

    def get_capability(self, capability_id: str) -> dict[str, Any] | None:
        for cap in self.list_capabilities():
            if cap.get("capability_id") == capability_id:
                return cap
        return None

    def is_capability_executable(self, capability_id: str) -> tuple[bool, str]:
        cap = self.get_capability(capability_id)
        if not cap:
            return False, f"Capability '{capability_id}' tidak terdaftar di CAPABILITY_REGISTRY.json"
        raw_status = cap.get("integration_status", "DISCOVERED")
        try:
            status = CapabilityStatus(raw_status)
        except ValueError:
            return False, f"Status capability tidak valid: {raw_status!r}"
        if status not in PRODUCTION_EXECUTABLE_STATUSES:
            return (
                False,
                f"Capability '{capability_id}' berstatus '{status.value}' "
                f"(hanya APPROVED/ACTIVE yang diizinkan berjalan).",
            )
        return True, f"Capability '{capability_id}' berstatus '{status.value}'"

    def register_discovered_capability(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Registers a newly discovered capability strictly as DISCOVERED (never auto-ACTIVE)."""
        data = self._read_json(self.capability_path)
        caps = list(data.get("capabilities", []))
        safe_entry = dict(entry)
        safe_entry["integration_status"] = CapabilityStatus.DISCOVERED.value
        safe_entry["last_verification_date"] = datetime.now(UTC).strftime("%Y-%m-%d")
        existing_idx = next(
            (i for i, c in enumerate(caps) if c.get("capability_id") == safe_entry["capability_id"]),
            None,
        )
        if existing_idx is None:
            caps.append(safe_entry)
        else:
            # Never auto-upgrade existing status
            safe_entry["integration_status"] = caps[existing_idx].get(
                "integration_status", CapabilityStatus.DISCOVERED.value
            )
            caps[existing_idx] = safe_entry
        data["capabilities"] = caps
        self._write_json(self.capability_path, data)
        return safe_entry

    def list_skills(self) -> list[dict[str, Any]]:
        return list(self._read_json(self.skill_path).get("skills", []))

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self._read_json(self.tool_path).get("tools", []))

    def summary(self) -> dict[str, Any]:
        caps = self.list_capabilities()
        by_status: dict[str, int] = {}
        for c in caps:
            st = str(c.get("integration_status", "UNKNOWN"))
            by_status[st] = by_status.get(st, 0) + 1
        return {
            "capabilities_total": len(caps),
            "capabilities_by_status": by_status,
            "skills_total": len(self.list_skills()),
            "tools_total": len(self.list_tools()),
        }
