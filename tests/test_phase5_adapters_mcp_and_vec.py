"""Phase 5 & 6 Integration Tests: External Defensive Adapters (Bandit, Gitleaks, Syft, OSV),
SARIF 2.1.0 Normalizer, FastMCP Server & Skills-over-MCP, sqlite-vec Hybrid Memory, and LLM Privacy Gate."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastmcp import Client

from aegis.auditors.external_adapters import ExternalToolHub
from aegis.auditors.sarif import parse_sarif_dict
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.mcp_server import create_mcp_server
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AuthorizationContract,
    ConfidentialityLevel,
    DataHandlingPolicy,
    ModelTier,
    Severity,
)
from aegis.registry.store import RegistryStore
from aegis.routing.llm_adapter import PrivacyGatedLLMAdapter
from aegis.routing.model_router import HybridModelRouter


def _local_contract(tmp_path: Path) -> AuthorizationContract:
    now = datetime.now(UTC)
    return AuthorizationContract(
        engagement_id="phase5-test-01",
        client_name="AEGIS Phase 5 Lab",
        authorized_by="Test Harness",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(minutes=30),
        allowed_hosts=[],
        allowed_local_roots=[str(tmp_path)],
        allowed_methods=["sast", "sca", "secret_scan"],
        data_handling=DataHandlingPolicy(allow_external_llm=False),
    )


def test_sarif_210_normalizer_and_secret_redaction() -> None:
    sample_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DemoScanner",
                        "rules": [
                            {
                                "id": "RULE-001",
                                "shortDescription": {"text": "Hardcoded Token Leak"},
                                "properties": {"tags": ["CWE-798"]},
                                "help": {"text": "Move secret to Vault."},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "RULE-001",
                        "level": "error",
                        "message": {
                            "text": "Found CVE-2025-12345 with token Bearer supersecretjwtvalue12345"
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/auth.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    findings = parse_sarif_dict(sample_sarif, source_capability="cap.ext.demo")
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH
    assert f.cwe_id == "CWE-798"
    assert "CVE-2025-12345" in f.cve_ids
    assert f.affected_component == "app/auth.py:42"
    assert "supersecretjwtvalue12345" not in f.sanitized_evidence
    assert "REDACTED" in f.sanitized_evidence


def test_external_adapters_bandit_gitleaks_syft_real_execution(tmp_path: Path) -> None:
    registry = RegistryStore(Path.cwd())
    guardian = AuthorizationScopeGuardian(
        registry=registry,
        audit_log_path=tmp_path / "audit.jsonl",
        kill_switch_path=tmp_path / "KILL_SWITCH",
    )
    hub = ExternalToolHub(guardian)
    contract = _local_contract(tmp_path)

    # Create synthetic vulnerable fixture for Bandit + Gitleaks + Syft
    sample_dir = tmp_path / "demo_pkg"
    sample_dir.mkdir()
    fake_gh_token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    (sample_dir / "insecure.py").write_text(
        "import subprocess\n"
        f'GH_TOKEN = "{fake_gh_token}"\n'
        "def run_cmd(x):\n"
        "    return subprocess.run(x, shell=True)\n",
        encoding="utf-8",
    )
    (sample_dir / "requirements.txt").write_text("pydantic==2.14.4\n", encoding="utf-8")

    # 1. Real Bandit run
    b_res = hub.run_bandit(sample_dir, contract)
    assert b_res["available"] is True
    assert any("B602" in f.finding_id for f in b_res["findings"])

    # 2. Real Gitleaks run (if installed via Scoop)
    gl_res = hub.run_gitleaks(sample_dir, contract)
    if gl_res["available"]:
        assert len(gl_res["findings"]) >= 1
        # Ensure raw token is NEVER exposed in sanitized evidence
        for f in gl_res["findings"]:
            assert fake_gh_token not in f.sanitized_evidence

    # 3. Real Syft CycloneDX SBOM run (if installed via Scoop)
    syft_res = hub.run_syft_sbom(sample_dir, contract)
    if syft_res["available"]:
        assert syft_res["components_count"] >= 1
        assert any(c["name"].lower() == "pydantic" for c in syft_res["components"])


def test_sqlite_vec_hybrid_semantic_memory(tmp_path: Path) -> None:
    store = AegisMemoryStore(
        db_path=tmp_path / "vec_test.db",
        client_data_dir=tmp_path / "clients",
    )
    assert store.vec_enabled is True
    store.put(
        "semantic",
        "tls-hardening-guide",
        "Disable TLS 1.0 and TLS 1.1 protocols, enforce strict HSTS header max-age.",
        "owasp-asvs-5.0",
    )
    store.put(
        "semantic",
        "sbom-supply-chain",
        "Generate CycloneDX SBOM with Syft and correlate CVEs using OSV and EPSS.",
        "openssf",
    )

    vec_hits = store.search("CycloneDX OSV dependencies", layer="semantic", mode="vector", limit=2)
    assert len(vec_hits) >= 1
    assert vec_hits[0]["topic"] == "sbom-supply-chain"

    hybrid_hits = store.search("HSTS TLS protocol", layer="semantic", mode="hybrid", limit=2)
    assert len(hybrid_hits) >= 1
    assert hybrid_hits[0]["topic"] == "tls-hardening-guide"


def test_fastmcp_server_tools_and_skills_over_mcp() -> None:
    server = create_mcp_server(Path.cwd())

    async def _exercise() -> tuple[str, str, str]:
        async with Client(server) as client:
            tools = await client.list_tools()
            tool_names = {t.name for t in tools}
            assert "aegis_status" in tool_names
            assert "aegis_check_license" in tool_names
            assert "aegis_audit_local_authorized" in tool_names

            lic_res = await client.call_tool("aegis_check_license", {"spdx_id": "AGPL-3.0"})
            lic_text = str(lic_res)

            idx_res = await client.read_resource("skill://index")
            skill_md = await client.read_resource("skill://passive-web-audit/SKILL.md")
            return lic_text, str(idx_res), str(skill_md)

    lic_out, idx_out, skill_out = asyncio.run(_exercise())
    assert "QUARANTINED" in lic_out
    assert "passive-web-audit" in idx_out
    assert "AuthorizationContract" in skill_out


def test_privacy_gated_llm_adapter_blocks_restricted_data() -> None:
    router = HybridModelRouter()
    adapter = PrivacyGatedLLMAdapter(router)
    resp = adapter.complete(
        task_type="root_cause_analysis",
        system_prompt="You are a security analyst.",
        user_prompt="Analyze confidential client finding.",
        complexity="high",
        data_policy=DataHandlingPolicy(
            confidentiality=ConfidentialityLevel.RESTRICTED, allow_external_llm=False
        ),
        deterministic_fallback="Deterministic CWE analysis only.",
    )
    assert resp.used_llm is False
    assert resp.tier == ModelTier.TIER_0_DETERMINISTIC
    assert resp.tokens_used == 0
    assert "Deterministic" in resp.text
