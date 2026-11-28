"""Authorized Client Engagement Contract Loader, Validator, Fingerprinter, and Approval Gate."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import AuthorizationContract, ConfidentialityLevel, DataHandlingPolicy
from aegis.registry.store import RegistryStore


@dataclass(frozen=True)
class PreFlightCheckItem:
    check_id: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class PreFlightReport:
    engagement_id: str
    contract_sha256: str
    ready_for_execution: bool
    checks: list[PreFlightCheckItem] = field(default_factory=list)


def compute_contract_fingerprint(contract: AuthorizationContract) -> str:
    canonical = json.dumps(
        contract.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_contract_file(path: Path) -> tuple[AuthorizationContract, str]:
    """Loads and strictly validates an AuthorizationContract from JSON or YAML."""
    raw = path.read_text(encoding="utf-8")
    data: Any = yaml.safe_load(raw) if path.suffix.lower() in {".yaml", ".yml"} else json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Format kontrak tidak valid pada {path}: harus berupa objek key-value.")
    contract = AuthorizationContract.model_validate(data)
    return contract, compute_contract_fingerprint(contract)


def create_contract_template(
    output_path: Path,
    *,
    engagement_id: str,
    client_name: str,
    authorized_by: str,
    allowed_hosts: list[str] | None = None,
    allowed_local_roots: list[str] | None = None,
    duration_hours: int = 24,
    sandbox_localhost_only: bool = False,
    include_active: bool = False,
) -> tuple[AuthorizationContract, str]:
    """Generates a ready-to-sign AuthorizationContract YAML or JSON file."""
    now = datetime.now(UTC)
    methods = [
        "passive_intel",
        "passive_http",
        "deep_website_observe",
        "tls_inspect",
        "sast",
        "sca",
        "secret_scan",
        "iac_scan",
        "api_spec_lint",
    ]
    if include_active:
        methods.insert(4, "active_scan")
    contract = AuthorizationContract(
        engagement_id=engagement_id,
        client_name=client_name,
        authorized_by=authorized_by,
        valid_from=now,
        valid_until=now + timedelta(hours=duration_hours),
        allowed_hosts=allowed_hosts or [],
        allowed_paths=["/"],
        allowed_local_roots=allowed_local_roots or [],
        allowed_methods=methods,
        max_requests_per_minute=20,
        sandbox_localhost_only=sandbox_localhost_only,
        data_handling=DataHandlingPolicy(
            confidentiality=ConfidentialityLevel.CONFIDENTIAL,
            allow_external_llm=False,
            retention_days=30,
            redact_secrets=True,
        ),
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = contract.model_dump(mode="json")
    if output_path.suffix.lower() in {".yaml", ".yml"}:
        output_path.write_text(
            yaml.safe_dump(payload, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )
    else:
        output_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return contract, compute_contract_fingerprint(contract)


class PreFlightApprovalGate:
    """Deterministic Phase 10 pre-engagement readiness & approval checklist."""

    def __init__(
        self, registry: RegistryStore, guardian: AuthorizationScopeGuardian
    ) -> None:
        self.registry = registry
        self.guardian = guardian

    def evaluate(
        self,
        contract: AuthorizationContract,
        *,
        requested_capabilities: list[str],
    ) -> PreFlightReport:
        checks: list[PreFlightCheckItem] = []

        # 1. Emergency Kill Switch
        ks_active = self.guardian.is_kill_switch_active()
        checks.append(
            PreFlightCheckItem(
                check_id="PF-01-KILL-SWITCH",
                passed=not ks_active,
                detail="KILL_SWITCH tidak aktif." if not ks_active else "EMERGENCY STOP aktif!",
            )
        )

        # 2. Audit Log Hash Chain Integrity
        chain_ok, chain_n = self.guardian.verify_audit_chain()
        checks.append(
            PreFlightCheckItem(
                check_id="PF-02-AUDIT-CHAIN",
                passed=chain_ok,
                detail=f"Rantai SHA-256 audit log {'VALID' if chain_ok else 'RUSAK'} ({chain_n} entri).",
            )
        )

        # 3. Contract Validity Window
        now = datetime.now(UTC)
        vf = contract.valid_from if contract.valid_from.tzinfo else contract.valid_from.replace(tzinfo=UTC)
        vu = contract.valid_until if contract.valid_until.tzinfo else contract.valid_until.replace(tzinfo=UTC)
        in_window = vf <= now <= vu
        checks.append(
            PreFlightCheckItem(
                check_id="PF-03-TIME-WINDOW",
                passed=in_window,
                detail=f"Jendela aktif: {vf.isoformat()} s.d. {vu.isoformat()}",
            )
        )

        # 4. Scope Non-Empty (at least one host or local root)
        has_scope = bool(contract.allowed_hosts or contract.allowed_local_roots)
        checks.append(
            PreFlightCheckItem(
                check_id="PF-04-EXPLICIT-SCOPE",
                passed=has_scope,
                detail=(
                    f"Hosts: {len(contract.allowed_hosts)}, Local roots: {len(contract.allowed_local_roots)}"
                    if has_scope
                    else "Kontrak tidak memiliki target host maupun local root."
                ),
            )
        )

        # 5. Requested Capabilities Lifecycle Status (must be APPROVED or ACTIVE)
        bad_caps: list[str] = []
        for cap_id in requested_capabilities:
            ok, msg = self.registry.is_capability_executable(cap_id)
            if not ok:
                bad_caps.append(f"{cap_id} ({msg})")
        checks.append(
            PreFlightCheckItem(
                check_id="PF-05-CAPABILITY-GATE",
                passed=not bad_caps,
                detail=(
                    f"Seluruh {len(requested_capabilities)} capability berstatus APPROVED/ACTIVE."
                    if not bad_caps
                    else f"Capability diblokir: {'; '.join(bad_caps)}"
                ),
            )
        )

        # 6. Privacy & Secret Redaction Policy
        privacy_ok = contract.data_handling.redact_secrets is True
        checks.append(
            PreFlightCheckItem(
                check_id="PF-06-DATA-PRIVACY",
                passed=privacy_ok,
                detail=(
                    f"Confidentiality={contract.data_handling.confidentiality.value}, "
                    f"allow_external_llm={contract.data_handling.allow_external_llm}, "
                    f"retention={contract.data_handling.retention_days} hari, "
                    f"redact_secrets={contract.data_handling.redact_secrets}."
                ),
            )
        )

        return PreFlightReport(
            engagement_id=contract.engagement_id,
            contract_sha256=compute_contract_fingerprint(contract),
            ready_for_execution=all(c.passed for c in checks),
            checks=checks,
        )
