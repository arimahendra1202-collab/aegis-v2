"""Phase 7 & 10 Tests: RoE Contracts, Pre-Flight Gate, Client Retention, OpenAPI Linter,
CISA KEV/EPSS Prioritization, and Real Headless Chrome/Edge PDF Export."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegis.auditors.openapi_auditor import OpenApiSecurityAuditor
from aegis.auditors.threat_intel import ThreatIntelEnricher, compute_composite_priority
from aegis.governance.contracts import (
    PreFlightApprovalGate,
    create_contract_template,
    load_contract_file,
)
from aegis.governance.scope_guardian import AuthorizationScopeGuardian, ScopeViolationError
from aegis.memory.retention import ClientRetentionManager
from aegis.models import AegisFinding, AuthorizationContract, Severity
from aegis.registry.store import RegistryStore
from aegis.reporting.generator import ReportGenerator
from aegis.reporting.pdf_exporter import find_headless_browser


def test_contract_yaml_lifecycle_and_preflight_approval_gate(tmp_path: Path) -> None:
    contract_file = tmp_path / "engagement_roe.yaml"
    created, sha1 = create_contract_template(
        contract_file,
        engagement_id="client-2026-01",
        client_name="PT Contoh Finansial",
        authorized_by="VP Security",
        allowed_hosts=["api.contoh.test"],
        allowed_local_roots=[str(tmp_path)],
        duration_hours=12,
    )
    loaded, sha2 = load_contract_file(contract_file)
    assert sha1 == sha2
    assert loaded.engagement_id == created.engagement_id
    assert loaded.data_handling.allow_external_llm is False

    registry = RegistryStore(Path.cwd())
    guardian = AuthorizationScopeGuardian(
        registry=registry,
        audit_log_path=tmp_path / "audit.jsonl",
        kill_switch_path=tmp_path / "KILL_SWITCH",
    )
    gate = PreFlightApprovalGate(registry, guardian)

    ok_report = gate.evaluate(
        loaded,
        requested_capabilities=[
            "cap.gov.scope_guardian",
            "cap.audit.passive_http_headers",
            "cap.audit.openapi_spec_lint",
        ],
    )
    assert ok_report.ready_for_execution is True

    # Must FAIL if a QUARANTINED capability (cap.ext.sslyze) is requested
    blocked_report = gate.evaluate(
        loaded,
        requested_capabilities=["cap.gov.scope_guardian", "cap.ext.sslyze"],
    )
    assert blocked_report.ready_for_execution is False


def test_client_retention_isolation_and_expired_purge(tmp_path: Path) -> None:
    mgr = ClientRetentionManager(tmp_path / "client_data")
    ws = mgr.init_workspace(
        "eng-short-lived",
        client_name="PT Retensi Uji",
        retention_days=7,
        contract_sha256="abc123",
    )
    (ws / "report.json").write_text('{"ok": true}', encoding="utf-8")

    active_list = mgr.list_workspaces()
    assert len(active_list) == 1
    assert active_list[0].expired is False
    assert active_list[0].file_count == 1

    # Simulate 10 days later -> workspace is expired and purged cleanly
    future = datetime.now(UTC) + timedelta(days=10)
    purged = mgr.purge_expired(now=future)
    assert purged == ["eng-short-lived"]
    assert mgr.list_workspaces(now=future) == []


def test_openapi_security_auditor_and_scope_boundary(tmp_path: Path) -> None:
    spec_file = tmp_path / "openapi.yaml"
    spec_file.write_text(
        """openapi: 3.0.3
info:
  title: Vulnerable Sample API
  version: 1.0.0
servers:
  - url: http://api.public-demo.example/v1
components:
  securitySchemes:
    queryToken:
      type: apiKey
      in: query
      name: token
paths:
  /admin/delete:
    delete:
      summary: Delete record without auth
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: true
""",
        encoding="utf-8",
    )

    registry = RegistryStore(Path.cwd())
    guardian = AuthorizationScopeGuardian(
        registry=registry,
        audit_log_path=tmp_path / "audit.jsonl",
        kill_switch_path=tmp_path / "KILL_SWITCH",
    )
    now = datetime.now(UTC)
    contract = AuthorizationContract(
        engagement_id="api-lint-01",
        client_name="API Review",
        authorized_by="Architect",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(hours=1),
        allowed_local_roots=[str(tmp_path)],
        allowed_methods=["api_spec_lint"],
    )

    auditor = OpenApiSecurityAuditor(guardian)
    res = auditor.audit_spec_file(spec_file, contract)
    ids = {f.finding_id for f in res["findings"]}
    assert any(i.startswith("API-SPEC-HTTP-PLAINTEXT") for i in ids)
    assert any(i.startswith("API-SPEC-APIKEY-QUERY") for i in ids)
    assert any(i.startswith("API-SPEC-NO-AUTH-DELETE") for i in ids)
    assert any(i.startswith("API-SPEC-MASS-ASSIGN-DELETE") for i in ids)

    # Out-of-scope spec file MUST be rejected by ScopeGuardian
    outside_contract = contract.model_copy(update={"allowed_local_roots": [str(tmp_path / "other")]})
    with pytest.raises(ScopeViolationError):
        auditor.audit_spec_file(spec_file, outside_contract)


def test_kev_epss_composite_priority_and_escalation() -> None:
    prio_kev, sev_kev, _ = compute_composite_priority(True, 0.05, 7.5)
    assert prio_kev == "P0_IMMEDIATE_KEV"
    assert sev_kev == Severity.CRITICAL

    prio_epss, sev_epss, _ = compute_composite_priority(False, 0.82, 6.5)
    assert prio_epss == "P1_HIGH_EPSS"
    assert sev_epss == Severity.HIGH

    enricher = ThreatIntelEnricher()
    enricher._kev_set = {"CVE-2021-44228"}
    finding = AegisFinding(
        finding_id="SCA-LOG4J",
        title="Vulnerable dependency",
        affected_component="log4j-core",
        sanitized_evidence="version 2.14.1",
        confidence=0.95,
        severity=Severity.HIGH,
        cve_ids=["CVE-2021-44228"],
        source_capability="cap.audit.supply_chain_sca",
    )
    # Offline mode with pre-populated KEV set escalates HIGH -> CRITICAL
    updated = enricher.enrich_findings([finding], online=False)
    assert updated[0].severity == Severity.CRITICAL
    assert updated[0].metadata["threat_intel"][0]["in_cisa_kev"] is True


def test_real_pdf_report_generation_via_local_browser(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    contract = AuthorizationContract(
        engagement_id="pdf-test-01",
        client_name="PT PDF Uji",
        authorized_by="Operator",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(hours=1),
        allowed_hosts=["app.pdf.test"],
    )
    finding = AegisFinding(
        finding_id="WEB-HDR-CSP-MISSING",
        title="Header Content-Security-Policy Tidak Ditemukan",
        affected_component="https://app.pdf.test/",
        sanitized_evidence="HTTP 200; CSP absent",
        confidence=0.95,
        severity=Severity.MEDIUM,
        cwe_id="CWE-693",
        source_capability="cap.audit.passive_http_headers",
    )
    gen = ReportGenerator()
    bundle = gen.write_bundle(tmp_path, contract, [finding], "https://app.pdf.test/", include_pdf=True)
    assert bundle["markdown"].exists()
    assert bundle["json"].exists()
    assert bundle["html"].exists()
    if find_headless_browser():
        assert "pdf" in bundle
        pdf_bytes = bundle["pdf"].read_bytes()
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 5000
