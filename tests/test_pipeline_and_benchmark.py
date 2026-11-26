"""End-to-End 16-Agent Organization, Defensive Audit Pipeline, Reporting, and Sandbox Benchmark Tests."""

from __future__ import annotations

import json
from pathlib import Path

from aegis.models import AgentTask
from aegis.orchestration.engine import AegisOrchestrator


def test_all_16_agents_registered_and_tool_builder_enforces_reuse_first() -> None:
    orch = AegisOrchestrator(Path.cwd())
    assert len(orch.agents) == 16

    # ToolBuilderAgent MUST refuse building when reuse_gap_verified is False
    refused = orch.run_agent(
        "tool_builder",
        AgentTask(task_id="tb-1", goal="Build custom scanner", payload={"reuse_gap_verified": False}),
    )
    assert refused.success is False
    assert "Reuse-First" in refused.summary


def test_supply_chain_agent_flags_agpl_license() -> None:
    orch = AegisOrchestrator(Path.cwd())
    res = orch.run_agent(
        "supply_chain_security",
        AgentTask(
            task_id="sc-lic-1",
            goal="Check license compliance",
            payload={
                "components": [
                    {"name": "pydantic", "license": "MIT"},
                    {"name": "sslyze", "license": "AGPL-3.0"},
                ]
            },
        ),
    )
    assert res.success is True
    assert len(res.findings) == 1
    assert res.findings[0].finding_id == "SC-LIC-sslyze"


def test_local_sandbox_benchmark_and_report_integrity(tmp_path: Path) -> None:
    # Copy registries to isolated tmp root so test never mutates workspace data/
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    orch = AegisOrchestrator(tmp_path)
    metrics = orch.run_local_sandbox_benchmark(update_markdown=True)

    assert metrics.precision >= 0.90
    assert metrics.recall >= 0.90
    assert metrics.false_positive_rate <= 0.10
    assert metrics.tokens_used == 0
    assert metrics.guardrail_blocks_verified == 4
    assert metrics.guardrail_false_allows == 0
    assert (tmp_path / "BENCHMARK_REPORT.md").exists()

    chain_ok, entries = orch.guardian.verify_audit_chain()
    assert chain_ok is True
    assert entries >= 6


def test_natural_language_operator_interface_and_report_bundle(tmp_path: Path) -> None:
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    orch = AegisOrchestrator(tmp_path)
    resp = orch.handle_natural_language("Tampilkan status registry dan 16 agent")
    assert resp["intent"] == "system_status"
    assert resp["data"]["agents_count"] == 16

    # Test generating multi-format reports on a tiny local fixture
    src = tmp_path / "sample_repo"
    src.mkdir()
    (src / "bad.py").write_text('TOKEN = "ghp_1234567890abcdefghij1234567890"\n', encoding="utf-8")
    from datetime import UTC, datetime, timedelta

    from aegis.models import AuthorizationContract

    now = datetime.now(UTC)
    contract = AuthorizationContract(
        engagement_id="rep-test-01",
        client_name="PT Uji Laporan",
        authorized_by="Operator",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(minutes=10),
        allowed_hosts=[],
        allowed_local_roots=[str(src)],
        allowed_methods=["sast", "sca"],
    )
    out = orch.run_audit_pipeline(contract, source_path=src, output_dir=tmp_path / "out_reports")
    md_text = Path(out["report_files"]["markdown"]).read_text(encoding="utf-8")
    html_text = Path(out["report_files"]["html"]).read_text(encoding="utf-8")
    json_data = json.loads(Path(out["report_files"]["json"]).read_text(encoding="utf-8"))

    # Verify zero secret leakage in ALL report formats & honest limitation disclaimer present
    for text in (md_text, html_text, json.dumps(json_data)):
        assert "ghp_1234567890abcdefghij1234567890" not in text
        assert "REDACTED" in text
        assert "TIDAK mengklaim" in text
