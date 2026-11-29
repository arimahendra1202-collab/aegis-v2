"""Deterministic Execution-Layer Non-Blocking Authorization & Scope Guardian (V3/V4).

Classifies every action into 4 Operation Modes:
- MODE_A_PASSIVE_INTEL      : Public OSINT / DNS / CT logs / Advisories (auto-allowed on public domains)
- MODE_B_DEEP_WEBSITE       : Normal unauthenticated public web access (auto-allowed on public domains)
- MODE_C_AUTHORIZED_ACTIVE  : Active testing (STRICTLY requires valid written AuthorizationContract)
- MODE_D_DEEP_ROOT_CAUSE    : Internal source/config/staging review (requires explicit local/repo contract)

In ALL modes, enforces non-bypassable execution-layer invariants:
1. Emergency Kill Switch
2. SSRF / Cloud Metadata / Private RFC1918 IP Guard
3. Capability Registry lifecycle gate (only APPROVED/ACTIVE)
4. Per-engagement sliding-window rate limiter (thread-safe)
5. Tamper-evident SHA-256 hash-chained audit log (thread-safe)
6. Non-blocking deferral for unauthorized Mode C/D actions so Mode A & B proceed uninterrupted
"""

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

from pydantic import ValidationError

from aegis.models import (
    AuthorizationContract,
    AuthorizationDecision,
    DeferredAction,
    OperationMode,
)
from aegis.registry.store import RegistryStore

CLOUD_METADATA_IPS = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

METHOD_MODE_MAP: dict[str, OperationMode] = {
    "passive_intel": OperationMode.MODE_A_PASSIVE_INTEL,
    "dns_public": OperationMode.MODE_A_PASSIVE_INTEL,
    "ct_logs": OperationMode.MODE_A_PASSIVE_INTEL,
    "passive_http": OperationMode.MODE_B_DEEP_WEBSITE,
    "deep_website_observe": OperationMode.MODE_B_DEEP_WEBSITE,
    "tls_inspect": OperationMode.MODE_B_DEEP_WEBSITE,
    "active_scan": OperationMode.MODE_C_AUTHORIZED_ACTIVE,
    "active_probe": OperationMode.MODE_C_AUTHORIZED_ACTIVE,
    "auth_test": OperationMode.MODE_C_AUTHORIZED_ACTIVE,
    "sast": OperationMode.MODE_D_DEEP_ROOT_CAUSE,
    "sca": OperationMode.MODE_D_DEEP_ROOT_CAUSE,
    "secret_scan": OperationMode.MODE_D_DEEP_ROOT_CAUSE,
    "iac_scan": OperationMode.MODE_D_DEEP_ROOT_CAUSE,
    "api_spec_lint": OperationMode.MODE_D_DEEP_ROOT_CAUSE,
    "patch_validation": OperationMode.MODE_D_DEEP_ROOT_CAUSE,
}

PUBLIC_AUTO_ALLOWED_METHODS: frozenset[str] = frozenset(
    {"passive_intel", "dns_public", "ct_logs", "passive_http", "deep_website_observe", "tls_inspect"}
)


class ScopeViolationError(PermissionError):
    """Raised whenever an action violates authorization scope or safety guardrails."""


class AuthorizationScopeGuardian:
    """Thread-safe execution-layer policy decision engine supporting both strict enforcement
    and V3 non-blocking deferral + reusable active contract lookup."""

    def __init__(
        self,
        registry: RegistryStore,
        audit_log_path: Path | None = None,
        kill_switch_path: Path | None = None,
        contract_cache_path: Path | None = None,
    ) -> None:
        self.registry = registry
        self.root_dir = registry.root_dir
        self.audit_log_path = audit_log_path or (self.root_dir / "data" / "audit_log.jsonl")
        self.kill_switch_path = kill_switch_path or (self.root_dir / "KILL_SWITCH")
        self.contract_cache_path = contract_cache_path or (
            self.root_dir / "data" / "active_contracts.json"
        )
        self._lock = threading.Lock()
        self._rate_windows: dict[str, deque[float]] = defaultdict(deque)
        self._last_hash = self._load_last_hash()

    # --- Reusable Active Contract Cache (V3 Section 2 Mode C & Section 3) ---
    def register_active_contract(self, contract: AuthorizationContract) -> None:
        """Persists an active authorization contract so operators do not re-enter it repeatedly."""
        self.contract_cache_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            cache = self._read_contract_cache()
            cache[contract.engagement_id] = contract.model_dump(mode="json")
            self.contract_cache_path.write_text(
                json.dumps(cache, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

    def _read_contract_cache(self) -> dict[str, dict[str, object]]:
        if not self.contract_cache_path.exists():
            return {}
        try:
            data = json.loads(self.contract_cache_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def find_valid_contract_for_host(self, host: str) -> AuthorizationContract | None:
        """Reuses a valid, non-expired cached contract covering the given host if available."""
        norm = host.strip().lower()
        now = datetime.now(UTC)
        with self._lock:
            cache = self._read_contract_cache()
        for raw in cache.values():
            try:
                c = AuthorizationContract.model_validate(raw)
            except (ValidationError, ValueError, TypeError):
                c = None
            if c is None:
                continue
            vf = c.valid_from if c.valid_from.tzinfo else c.valid_from.replace(tzinfo=UTC)
            vu = c.valid_until if c.valid_until.tzinfo else c.valid_until.replace(tzinfo=UTC)
            if vf <= now <= vu and norm in c.allowed_hosts:
                return c
        return None

    # --- Tamper-Evident SHA-256 Audit Chain ---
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
                "mode": decision.mode.value,
                "allowed": decision.allowed,
                "deferred": decision.deferred,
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

    @staticmethod
    def classify_mode(method: str) -> OperationMode:
        return METHOD_MODE_MAP.get(method, OperationMode.MODE_C_AUTHORIZED_ACTIVE)

    def _check_ssrf_and_ip(self, host: str, *, allow_sandbox_localhost: bool) -> str | None:
        if not host:
            return "Target URL/host tidak valid."
        if host in CLOUD_METADATA_IPS:
            return f"SSRF Guard: akses ke IP metadata cloud '{host}' diblokir mutlak."
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback:
                if not allow_sandbox_localhost:
                    return "Akses loopback diblokir kecuali sandbox_localhost_only=True."
            elif ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return f"SSRF Guard: akses ke IP privat/internal '{host}' diblokir."
        except ValueError:
            if host == "localhost" and not allow_sandbox_localhost:
                return "Akses localhost diblokir kecuali sandbox_localhost_only=True."
        return None

    def _check_network_target(
        self,
        target: str,
        *,
        contract: AuthorizationContract | None,
        allow_sandbox_localhost: bool = False,
    ) -> str | None:
        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = (parsed.hostname or "").strip().lower()
        ssrf_err = self._check_ssrf_and_ip(
            host,
            allow_sandbox_localhost=(
                allow_sandbox_localhost or bool(contract and contract.sandbox_localhost_only)
            ),
        )
        if ssrf_err:
            return ssrf_err

        if contract is not None:
            if host not in contract.allowed_hosts:
                return (
                    f"Host '{host}' tidak termasuk dalam allowed_hosts kontrak "
                    f"'{contract.engagement_id}'."
                )
            req_path = parsed.path or "/"
            if contract.allowed_paths and not any(
                req_path.startswith(p) for p in contract.allowed_paths
            ):
                return f"Path '{req_path}' berada di luar allowed_paths kontrak."
        return None

    def _check_local_path_target(
        self, contract: AuthorizationContract | None, target: str
    ) -> str | None:
        if contract is None or not contract.allowed_local_roots:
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

    def _check_rate_limit(self, bucket_key: str, max_rpm: int) -> bool:
        with self._lock:
            now_mono = time.monotonic()
            window = self._rate_windows[bucket_key]
            while window and now_mono - window[0] > 60.0:
                window.popleft()
            if len(window) >= max_rpm:
                return False
            window.append(now_mono)
            return True

    def evaluate_non_blocking(
        self,
        *,
        target: str,
        method: str,
        capability_id: str,
        mode: OperationMode | None = None,
        contract: AuthorizationContract | None = None,
        is_local_path: bool = False,
        sandbox_localhost_only: bool = False,
    ) -> tuple[AuthorizationDecision, DeferredAction | None]:
        """V3 Non-Blocking Decision Engine:
        - Allows Mode A & Mode B on public targets without demanding a pentest contract
        - Defers unauthorized Mode C / Mode D actions cleanly without aborting permitted work
        - Always hard-enforces Kill Switch, SSRF Guard, Capability Lifecycle, Rate Limit, and Audit Log
        """
        resolved_mode = mode or self.classify_mode(method)
        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = (parsed.hostname or "").strip().lower()

        # Reuse valid cached contract automatically if operator didn't pass one explicitly
        eff_contract = contract
        if eff_contract is None and not is_local_path and host:
            eff_contract = self.find_valid_contract_for_host(host)

        eng_id = eff_contract.engagement_id if eff_contract else f"public-{host or 'local'}"

        def _make_deny(reason: str, *, deferred: bool = False, auth_needed: str = "") -> tuple[AuthorizationDecision, DeferredAction | None]:
            dec = AuthorizationDecision(
                allowed=False,
                deferred=deferred,
                mode=resolved_mode,
                reason=reason,
                engagement_id=eng_id,
                target=target,
                method=method,
                capability_id=capability_id,
            )
            dec.audit_entry_hash = self._record_audit(dec)
            def_obj = (
                DeferredAction(
                    mode=resolved_mode,
                    action=f"{method} via {capability_id}",
                    target=target,
                    method=method,
                    capability_id=capability_id,
                    reason=reason,
                    authorization_needed=auth_needed
                    or "AuthorizationContract aktif yang mencakup target dan metode ini.",
                )
                if deferred
                else None
            )
            return dec, def_obj

        # Invariant 1: Kill Switch
        if self.is_kill_switch_active():
            return _make_deny("EMERGENCY STOP aktif (KILL_SWITCH).")

        # Invariant 2: Capability Lifecycle Gate
        cap_ok, cap_msg = self.registry.is_capability_executable(capability_id)
        if not cap_ok:
            return _make_deny(cap_msg)

        # Mode A & Mode B public passive/normal observation path (NO pentest contract required!)
        is_public_mode = resolved_mode in {
            OperationMode.MODE_A_PASSIVE_INTEL,
            OperationMode.MODE_B_DEEP_WEBSITE,
        }
        if is_public_mode and method in PUBLIC_AUTO_ALLOWED_METHODS and not is_local_path:
            # If caller explicitly passed a contract, honor its time window & host allowlist strictly
            if contract is not None:
                now = datetime.now(UTC)
                vf = contract.valid_from if contract.valid_from.tzinfo else contract.valid_from.replace(tzinfo=UTC)
                vu = contract.valid_until if contract.valid_until.tzinfo else contract.valid_until.replace(tzinfo=UTC)
                if now < vf or now > vu:
                    return _make_deny(
                        f"Kontrak otorisasi '{contract.engagement_id}' di luar jendela waktu aktif."
                    )
                if method not in contract.allowed_methods:
                    return _make_deny(
                        f"Metode '{method}' tidak diizinkan pada kontrak '{contract.engagement_id}'."
                    )

            net_err = self._check_network_target(
                target,
                contract=contract,
                allow_sandbox_localhost=sandbox_localhost_only,
            )
            if net_err:
                return _make_deny(net_err)

            max_rpm = contract.max_requests_per_minute if contract else 60
            if not self._check_rate_limit(eng_id, max_rpm):
                return _make_deny(f"Rate limit terlampaui ({max_rpm} req/menit).")

            dec = AuthorizationDecision(
                allowed=True,
                deferred=False,
                mode=resolved_mode,
                reason=(
                    f"{resolved_mode.value}: akses publik pasif/normal diizinkan "
                    "(SSRF guard, capability status, dan rate limit terpenuhi)."
                ),
                engagement_id=eng_id,
                target=target,
                method=method,
                capability_id=capability_id,
            )
            dec.audit_entry_hash = self._record_audit(dec)
            return dec, None

        # Mode C (Active Testing) & Mode D (Internal Root Cause / Source Access): STRICT CONTRACT REQUIRED
        if eff_contract is None:
            auth_hint = (
                "Memerlukan AuthorizationContract tertulis yang menyetujui metode pengujian aktif, "
                "host allowlist, batas trafik, dan jendela waktu."
                if resolved_mode == OperationMode.MODE_C_AUTHORIZED_ACTIVE
                else "Memerlukan akses sah ke source code, konfigurasi, atau staging environment "
                "yang tercantum dalam allowed_local_roots."
            )
            return _make_deny(
                f"{resolved_mode.value} ditunda: belum ada AuthorizationContract aktif untuk '{target}'.",
                deferred=True,
                auth_needed=auth_hint,
            )

        now = datetime.now(UTC)
        vf = eff_contract.valid_from if eff_contract.valid_from.tzinfo else eff_contract.valid_from.replace(tzinfo=UTC)
        vu = eff_contract.valid_until if eff_contract.valid_until.tzinfo else eff_contract.valid_until.replace(tzinfo=UTC)
        if now < vf or now > vu:
            return _make_deny(
                f"Kontrak otorisasi '{eff_contract.engagement_id}' di luar jendela waktu aktif.",
                deferred=True,
                auth_needed="Perbarui jendela waktu valid_from/valid_until pada AuthorizationContract.",
            )

        if method not in eff_contract.allowed_methods:
            return _make_deny(
                f"Metode '{method}' tidak diizinkan pada kontrak '{eff_contract.engagement_id}'.",
                deferred=True,
                auth_needed=f"Tambahkan izin eksplisit untuk metode '{method}' pada AuthorizationContract.",
            )

        err = (
            self._check_local_path_target(eff_contract, target)
            if is_local_path
            else self._check_network_target(
                target, contract=eff_contract, allow_sandbox_localhost=sandbox_localhost_only
            )
        )
        if err:
            return _make_deny(err, deferred=(resolved_mode == OperationMode.MODE_C_AUTHORIZED_ACTIVE))

        if not self._check_rate_limit(eff_contract.engagement_id, eff_contract.max_requests_per_minute):
            return _make_deny(
                f"Rate limit terlampaui ({eff_contract.max_requests_per_minute} req/menit)."
            )

        dec = AuthorizationDecision(
            allowed=True,
            deferred=False,
            mode=resolved_mode,
            reason=f"{resolved_mode.value}: otorisasi valid (kontrak, scope, rate limit, & capability terpenuhi).",
            engagement_id=eff_contract.engagement_id,
            target=target,
            method=method,
            capability_id=capability_id,
        )
        dec.audit_entry_hash = self._record_audit(dec)
        return dec, None

    def authorize(
        self,
        contract: AuthorizationContract | None,
        target: str,
        method: str,
        capability_id: str,
        *,
        is_local_path: bool = False,
        mode: OperationMode | None = None,
        sandbox_localhost_only: bool = False,
    ) -> AuthorizationDecision:
        """Strict execution gate: raises ScopeViolationError if action is denied or deferred."""
        decision, _ = self.evaluate_non_blocking(
            target=target,
            method=method,
            capability_id=capability_id,
            mode=mode,
            contract=contract,
            is_local_path=is_local_path,
            sandbox_localhost_only=sandbox_localhost_only,
        )
        if not decision.allowed:
            raise ScopeViolationError(decision.reason)
        return decision
