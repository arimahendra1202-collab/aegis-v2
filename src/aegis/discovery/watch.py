"""Autonomous Technology Watch — Scheduled Version, License, and Scorecard Drift Monitor."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from aegis.discovery.engine import DiscoveryEngine
from aegis.registry.store import RegistryStore


@dataclass(frozen=True)
class WatchDelta:
    name: str
    source: str
    current_version: str
    latest_version: str
    version_changed: bool
    current_license: str
    latest_license: str
    license_changed: bool
    license_compliant: bool
    score: float
    action_recommended: str


def _normalize_license_tokens(raw: str) -> set[str]:
    upper = (raw or "").upper()
    tokens: set[str] = set()
    for name in ("MIT", "APACHE", "BSD", "ISC", "PSF", "LGPL", "AGPL", "GPL", "MPL"):
        if name in upper:
            tokens.add(name)
    return tokens or {upper.strip() or "UNKNOWN"}


class TechnologyWatchEngine:
    """Compares pinned versions/licenses in TOOL_REGISTRY.json against live upstream releases.
    Never auto-replaces production components; only emits structured evaluation proposals."""

    DEFAULT_WATCHLIST: tuple[tuple[str, str, str], ...] = (
        ("fastmcp", "pypi", "tool.mcp.fastmcp"),
        ("pydantic-ai", "pypi", "tool.agent.pydantic_ai"),
        ("bandit", "pypi", "tool.sast.bandit"),
        ("sqlite-vec", "pypi", "tool.memory.sqlite_vec"),
        ("@playwright/mcp", "npm", "tool.mcp.playwright"),
        ("google/osv-scanner", "github", "tool.sca.osv_scanner"),
        ("anchore/syft", "github", "tool.sbom.syft"),
        ("gitleaks/gitleaks", "github", "tool.secrets.gitleaks"),
    )

    def __init__(self, registry: RegistryStore, discovery: DiscoveryEngine) -> None:
        self.registry = registry
        self.discovery = discovery

    def run_watch(self, limit: int = 8) -> dict[str, Any]:
        tools_by_id = {str(t.get("tool_id")): t for t in self.registry.list_tools()}
        deltas: list[WatchDelta] = []
        errors: list[str] = []

        for pkg_name, source, tool_id in self.DEFAULT_WATCHLIST[:limit]:
            reg_entry = tools_by_id.get(tool_id, {})
            cur_ver = str(reg_entry.get("version") or "untracked").lstrip("v")
            cur_lic = str(reg_entry.get("license") or "UNKNOWN")

            try:
                if source == "pypi":
                    cand = self.discovery.query_pypi(pkg_name)
                elif source == "npm":
                    cand = self.discovery.query_npm(pkg_name)
                else:
                    cand = self.discovery.query_github_repo(pkg_name)
            except Exception as exc:
                errors.append(f"{source}:{pkg_name} -> {exc}")
                continue

            lat_ver = cand.version.lstrip("v")
            ver_changed = cur_ver != "untracked" and lat_ver != cur_ver
            lic_changed = (
                cur_lic != "UNKNOWN"
                and _normalize_license_tokens(cand.license_spdx) != _normalize_license_tokens(cur_lic)
            )

            if not cand.license_compliant:
                action = "ALERT_LICENSE_QUARANTINE"
            elif lic_changed:
                action = "REVIEW_LICENSE_CHANGE"
            elif ver_changed:
                action = "SANDBOX_TEST_UPGRADE_PROPOSAL"
            else:
                action = "UP_TO_DATE"

            deltas.append(
                WatchDelta(
                    name=pkg_name,
                    source=source,
                    current_version=cur_ver,
                    latest_version=lat_ver,
                    version_changed=ver_changed,
                    current_license=cur_lic,
                    latest_license=cand.license_spdx,
                    license_changed=lic_changed,
                    license_compliant=cand.license_compliant,
                    score=cand.score,
                    action_recommended=action,
                )
            )

        return {
            "checked_at": datetime.now(UTC).isoformat(),
            "checked_count": len(deltas),
            "upgrades_available": sum(1 for d in deltas if d.version_changed),
            "license_alerts": sum(1 for d in deltas if not d.license_compliant or d.license_changed),
            "deltas": [d.__dict__ for d in deltas],
            "errors": errors,
            "auto_deployed": False,
        }
