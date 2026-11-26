"""Client Data Isolation & Retention SLA Manager (Phase 10)."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path


@dataclass(frozen=True)
class ClientWorkspaceInfo:
    engagement_id: str
    client_name: str
    created_at: str
    expires_at: str
    retention_days: int
    expired: bool
    file_count: int
    total_bytes: int
    path: str


class ClientRetentionManager:
    """Tracks per-engagement isolated client workspaces and enforces retention-day purge policies."""

    METADATA_FILE = ".retention.json"

    def __init__(self, client_data_dir: Path) -> None:
        self.client_data_dir = client_data_dir.resolve()
        self.client_data_dir.mkdir(parents=True, exist_ok=True)

    def _safe_id(self, engagement_id: str) -> str:
        safe = "".join(c for c in engagement_id if c.isalnum() or c in "._-")
        if not safe:
            raise ValueError(f"Engagement ID tidak valid: {engagement_id!r}")
        return safe

    def init_workspace(
        self,
        engagement_id: str,
        *,
        client_name: str,
        retention_days: int = 30,
        contract_sha256: str = "",
    ) -> Path:
        safe_id = self._safe_id(engagement_id)
        ws = self.client_data_dir / safe_id
        ws.mkdir(parents=True, exist_ok=True)
        now = datetime.now(UTC)
        meta = {
            "engagement_id": safe_id,
            "client_name": client_name,
            "contract_sha256": contract_sha256,
            "created_at": now.isoformat(),
            "retention_days": retention_days,
            "expires_at": (now + timedelta(days=retention_days)).isoformat(),
        }
        (ws / self.METADATA_FILE).write_text(
            json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        return ws

    def list_workspaces(self, now: datetime | None = None) -> list[ClientWorkspaceInfo]:
        ref_now = now or datetime.now(UTC)
        items: list[ClientWorkspaceInfo] = []
        if not self.client_data_dir.exists():
            return items
        for child in sorted(self.client_data_dir.iterdir()):
            if not child.is_dir():
                continue
            meta_file = child / self.METADATA_FILE
            meta: dict[str, object] = {}
            if meta_file.exists():
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    meta = {}
            created_str = str(meta.get("created_at") or datetime.fromtimestamp(child.stat().st_mtime, UTC).isoformat())
            ret_days = int(meta.get("retention_days") or 30)  # type: ignore[arg-type]
            expires_str = str(
                meta.get("expires_at")
                or (datetime.fromisoformat(created_str) + timedelta(days=ret_days)).isoformat()
            )
            exp_dt = datetime.fromisoformat(expires_str)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=UTC)
            files = [p for p in child.rglob("*") if p.is_file() and p.name != self.METADATA_FILE]
            items.append(
                ClientWorkspaceInfo(
                    engagement_id=str(meta.get("engagement_id") or child.name),
                    client_name=str(meta.get("client_name") or "Unknown"),
                    created_at=created_str,
                    expires_at=expires_str,
                    retention_days=ret_days,
                    expired=ref_now >= exp_dt,
                    file_count=len(files),
                    total_bytes=sum(f.stat().st_size for f in files),
                    path=str(child),
                )
            )
        return items

    def purge_workspace(self, engagement_id: str) -> bool:
        safe_id = self._safe_id(engagement_id)
        ws = (self.client_data_dir / safe_id).resolve()
        ws.relative_to(self.client_data_dir)
        if not ws.exists():
            return False
        shutil.rmtree(ws)
        return True

    def purge_expired(self, now: datetime | None = None) -> list[str]:
        purged: list[str] = []
        for ws in self.list_workspaces(now=now):
            if ws.expired and self.purge_workspace(ws.engagement_id):
                purged.append(ws.engagement_id)
        return purged
