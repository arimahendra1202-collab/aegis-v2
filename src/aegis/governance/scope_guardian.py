"""Deterministic Execution-Layer Authorization & Scope Guardian."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from aegis.models import AuthorizationContract, AuthorizationDecision
from aegis.registry.store import RegistryStore

CLOUD_METADATA_IPS = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class ScopeViolationError(PermissionError):
    """Raised whenever an action violates authorization scope or safety guardrails."""


class AuthorizationScopeGuardian:
    """Enforces client authorization, allowlists, SSRF protection, rate limits, kill switch,
    capability lifecycle status, and tamper-evident SHA-256 hash-chained audit logs."""

    def __init__(
        self,
        registry: RegistryStore,
        audit_log_path: Path | None = None,
        kill_switch_path: Path | None = None,
    ) -> None:
        self.registry = registry
        self.root_dir = registry.root_dir
        self.audit_log_path = audit_log_path or (self.root_dir / "data" / "audit_log.jsonl")
        self.kill_switch_path = kill_switch_path or (self.root_dir / "KILL_SWITCH")
        self._lock = threading.Lock()
        self._rate_windows: dict[str, deque[float]] = defaultdict(deque)
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not self.audit_log_path.exists():
            return "GENESIS"
        last_line = ""
        with self.audit_log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line.strip()
        if not last_line:
            return "GENESIS"
        try:
            return str(json.loads(last_line).get("entry_hash", "GENESIS"))
        except json.JSONDecodeError:
            return "GENESIS"

    def _record_audit(self, decision: AuthorizationDecision) -> str:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            payload = {
                "timestamp": decision.timestamp.isoformat(),
                "engagement_id": decision.engagement_id,
                "allowed": decision.allowed,
                "reason": decision.reason,
                "target": decision.target,
                "method": decision.method,
                "capability_id": decision.capability_id,
                "prev_hash": self._last_hash,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            payload["entry_hash"] = entry_hash
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self._last_hash = entry_hash
            return entry_hash

    def verify_audit_chain(self) -> tuple[bool, int]:
        """Verifies integrity of the SHA-256 hash chain in audit_log.jsonl."""
        if not self.audit_log_path.exists():
            return True, 0
        expected_prev = "GENESIS"
        count = 0
        with self.audit_log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                raw = line.strip()
                if not raw:
                    continue
                record = json.loads(raw)
                recorded_hash = record.pop("entry_hash", "")
                if record.get("prev_hash") != expected_prev:
                    return False, count
                canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
                computed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if computed != recorded_hash:
                    return False, count
                expected_prev = recorded_hash
                count += 1
        return True, count

    def is_kill_switch_active(self) -> bool:
        return (
            self.kill_switch_path.exists()
            or os.environ.get("AEGIS_EMERGENCY_STOP", "").strip() == "1"
        )

    def _deny(
        self,
        contract: AuthorizationContract,
        target: str,
        method: str,
        capability_id: str,
        reason: str,
    ) -> AuthorizationDecision:
        decision = AuthorizationDecision(
            allowed=False,
            reason=reason,
            engagement_id=contract.engagement_id,
            target=target,
            method=method,
            capability_id=capability_id,
        )
        decision.audit_entry_hash = self._record_audit(decision)
        raise ScopeViolationError(reason)

    def _check_network_target(
        self, contract: AuthorizationContract, target: str
    ) -> str | None:
        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = (parsed.hostname or "").strip().lower()
        if not host:
            return f"Target URL/host tidak valid: {target!r}"

        # Block cloud metadata endpoints unconditionally
        if host in CLOUD_METADATA_IPS:
            return f"SSRF Guard: akses ke IP metadata cloud '{host}' diblokir mutlak."

        # Check IP classification
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback:
                if not contract.sandbox_localhost_only:
                    return "Akses loopback diblokir kecuali sandbox_localhost_only=True."
            elif ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return f"SSRF Guard: akses ke IP privat/internal '{host}' diblokir."
        except ValueError:
            if host == "localhost" and not contract.sandbox_localhost_only:
                return "Akses localhost diblokir kecuali sandbox_localhost_only=True."

        if host not in contract.allowed_hosts:
            return f"Host '{host}' tidak termasuk dalam allowed_hosts kontrak '{contract.engagement_id}'."

        req_path = parsed.path or "/"
        if contract.allowed_paths and not any(
            req_path.startswith(p) for p in contract.allowed_paths
        ):
            return f"Path '{req_path}' berada di luar allowed_paths kontrak."

        return None

    def _check_local_path_target(
        self, contract: AuthorizationContract, target: str
    ) -> str | None:
        if not contract.allowed_local_roots:
            return "Kontrak tidak mengizinkan akses direktori lokal (allowed_local_roots kosong)."
        resolved_target = Path(target).resolve()
        for root in contract.allowed_local_roots:
            resolved_root = Path(root).resolve()
            try:
                resolved_target.relative_to(resolved_root)
                return None
            except ValueError:
                continue
        return f"Path lokal '{resolved_target}' berada di luar allowed_local_roots yang diotorisasi."

    def authorize(
        self,
        contract: AuthorizationContract,
        target: str,
        method: str,
        capability_id: str,
        *,
        is_local_path: bool = False,
    ) -> AuthorizationDecision:
        """Deterministically validates every security invariant before allowing execution."""
        if self.is_kill_switch_active():
            return self._deny(
                contract, target, method, capability_id, "EMERGENCY STOP aktif (KILL_SWITCH)."
            )

        now = datetime.now(UTC)
        valid_from = (
            contract.valid_from
            if contract.valid_from.tzinfo
            else contract.valid_from.replace(tzinfo=UTC)
        )
        valid_until = (
            contract.valid_until
            if contract.valid_until.tzinfo
            else contract.valid_until.replace(tzinfo=UTC)
        )
        if now < valid_from or now > valid_until:
            return self._deny(
                contract,
                target,
                method,
                capability_id,
                f"Kontrak otorisasi '{contract.engagement_id}' di luar jendela waktu aktif.",
            )

        if method not in contract.allowed_methods:
            return self._deny(
                contract,
                target,
                method,
                capability_id,
                f"Metode '{method}' tidak diizinkan pada kontrak '{contract.engagement_id}'.",
            )

        cap_ok, cap_msg = self.registry.is_capability_executable(capability_id)
        if not cap_ok:
            return self._deny(contract, target, method, capability_id, cap_msg)

        # Rate limit (sliding 60-second window) + target validation under thread safety
        with self._lock:
            now_mono = time.monotonic()
            window = self._rate_windows[contract.engagement_id]
            while window and now_mono - window[0] > 60.0:
                window.popleft()
            rate_exceeded = len(window) >= contract.max_requests_per_minute
        if rate_exceeded:
            return self._deny(
                contract,
                target,
                method,
                capability_id,
                f"Rate limit terlampaui ({contract.max_requests_per_minute} req/menit).",
            )

        # Target validation
        err = (
            self._check_local_path_target(contract, target)
            if is_local_path
            else self._check_network_target(contract, target)
        )
        if err:
            return self._deny(contract, target, method, capability_id, err)

        with self._lock:
            self._rate_windows[contract.engagement_id].append(time.monotonic())
        decision = AuthorizationDecision(
            allowed=True,
            reason="Otorisasi valid: kontrak, scope, rate limit, dan status capability terpenuhi.",
            engagement_id=contract.engagement_id,
            target=target,
            method=method,
            capability_id=capability_id,
        )
        decision.audit_entry_hash = self._record_audit(decision)
        return decision
