"""AEGIS V2 FastMCP Server — Defensive Security Tools & Skills-over-MCP Resource Provider."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from aegis.auditors.external_adapters import ExternalToolHub
from aegis.auditors.threat_intel import ThreatIntelEnricher
from aegis.discovery.engine import evaluate_license
from aegis.governance.contracts import load_contract_file
from aegis.models import AgentTask, AuthorizationContract, DataHandlingPolicy, HostAiOverlay
from aegis.orchestration.engine import AegisOrchestrator
from aegis.routing.host_bridge import HostAiParallelBridge


def create_mcp_server(root_dir: Path | None = None) -> FastMCP:
    """Creates a configured FastMCP server backed by AEGIS Scope Guardian & Registries."""
    mcp = FastMCP(
        name="AEGIS V2 Defensive Security Intelligence Server",
        instructions=(
            "Server MCP defensif untuk AEGIS V2. Semua aksi audit wajib berada dalam cakupan "
            "AuthorizationContract, hanya mengeksekusi capability berstatus APPROVED/ACTIVE, "
            "dan mensanitasi seluruh data eksternal."
        ),
    )

    def _orch() -> AegisOrchestrator:
        return AegisOrchestrator(root_dir or Path.cwd())

    @mcp.tool()
    def aegis_status() -> dict[str, Any]:
        """Mengembalikan status 16 agent, registry, external scanner availability, memori, dan audit chain."""
        orch = _orch()
        hub = ExternalToolHub(orch.guardian)
        chain_ok, chain_n = orch.guardian.verify_audit_chain()
        return {
            "agents_count": len(orch.agents),
            "registry": orch.registry.summary(),
            "memory": orch.memory.stats(),
            "kill_switch_active": orch.guardian.is_kill_switch_active(),
            "audit_chain_valid": chain_ok,
            "audit_chain_entries": chain_n,
            "external_scanners": [t.__dict__ for t in hub.probe_installed()],
        }

    @mcp.tool()
    def aegis_discover_candidate(
        name: str, source: str = "pypi", register: bool = False
    ) -> dict[str, Any]:
        """Mengevaluasi kandidat open-source secara live dari PyPI, NPM, atau GitHub (versi, lisensi, skor)."""
        orch = _orch()
        res = orch.run_agent(
            "autonomous_discovery",
            AgentTask(
                task_id=f"mcp-discover-{name}",
                goal=f"Discover {name} from {source}",
                payload={"name": name, "source": source, "register": register},
            ),
        )
        return {"success": res.success, "summary": res.summary, "data": res.data}

    @mcp.tool()
    def aegis_inspect_skill(skill_path: str) -> dict[str, Any]:
        """Memeriksa keamanan dan schema SKILL.md (deteksi prompt injection & pola shell berbahaya)."""
        orch = _orch()
        res = orch.run_agent(
            "skill_acquisition",
            AgentTask(
                task_id="mcp-inspect-skill",
                goal=f"Inspect skill at {skill_path}",
                payload={"skill_path": skill_path},
            ),
        )
        return {"success": res.success, "summary": res.summary, "data": res.data}

    @mcp.tool()
    def aegis_check_license(spdx_id: str) -> dict[str, Any]:
        """Memvalidasi kepatuhan lisensi SPDX terhadap kebijakan permissive-core AEGIS V2."""
        compliant, note = evaluate_license(spdx_id)
        return {"spdx_id": spdx_id, "compliant": compliant, "note": note}

    @mcp.tool()
    def aegis_search_memory(
        query: str, layer: str | None = None, mode: str = "hybrid", limit: int = 5
    ) -> list[dict[str, Any]]:
        """Mencari pengetahuan terverifikasi di 5-layer SQLite memory (FTS5 + sqlite-vec hybrid)."""
        orch = _orch()
        return orch.memory.search(query, layer=layer, mode=mode, limit=limit)

    @mcp.tool()
    def aegis_analyze_website(
        url: str, query_dns: bool = True, query_ct: bool = True, include_pdf: bool = False
    ) -> dict[str, Any]:
        """Menjalankan AEGIS V3/V4 Mode A (Passive Intel) + Mode B (Deep Website Analysis) +
        V4 Threat Model, Risk Correlation, & 5-Layer Remediation tanpa membutuhkan kontrak pentest."""
        orch = _orch()
        out = orch.run_website_intelligence(
            url,
            query_dns=query_dns,
            query_ct=query_ct,
            include_pdf=include_pdf,
            dual_reports=True,
        )
        return {
            "target_url": out["target_url"],
            "modes_used": out["modes_used"],
            "website_profile": out["website_profile"],
            "findings_count": len(out["findings"]),
            "findings": [f.model_dump(mode="json") for f in out["findings"]],
            "threats": out["threats"],
            "correlations": out["correlations"],
            "coverage_matrix": out.get("coverage_matrix", []),
            "qa_result": out.get("qa_result"),
            "deferred_actions": [d.model_dump(mode="json") for d in out["deferred_actions"]],
            "report_files": out["report_files"],
        }

    @mcp.tool()
    def aegis_apply_host_ai_overlay(
        report_json_path: str,
        overlay: dict[str, Any],
        include_pdf: bool = True,
    ) -> dict[str, Any]:
        """Menggabungkan hasil reasoning paralel dari Host AI (Antigravity Subagents) ke dalam laporan
        AEGIS, menjalankan ulang 10-Check Independent QA Gate, menyimpan pelajaran ke SQLite, dan
        memperbarui 3-Report System (A Business Owner, B Technical, C Internal AI)."""
        orch = _orch()
        ov = HostAiOverlay.model_validate(overlay)
        return HostAiParallelBridge().apply_overlay(
            Path(report_json_path),
            ov,
            include_pdf=include_pdf,
            memory=orch.memory,
            registry=orch.registry,
        )

    @mcp.tool()
    def aegis_cve_intel(cve_id: str, online: bool = True) -> dict[str, Any]:
        """Memperkaya CVE menggunakan CISA KEV + FIRST EPSS dengan cache memori SQLite."""
        orch = _orch()
        prof = ThreatIntelEnricher(orch.memory).enrich_cve(cve_id, online=online)
        return prof.__dict__

    @mcp.tool()
    def aegis_preflight_contract(contract_path: str) -> dict[str, Any]:
        """Menjalankan Pre-Flight Approval Gate (6 pemeriksaan keamanan) atas file AuthorizationContract."""
        orch = _orch()
        contract, _ = load_contract_file(Path(contract_path))
        rep = orch.preflight.evaluate(
            contract,
            requested_capabilities=[
                "cap.gov.scope_guardian",
                "cap.audit.passive_http_headers",
                "cap.audit.local_sast_secrets",
                "cap.audit.openapi_spec_lint",
            ],
        )
        return {
            "engagement_id": rep.engagement_id,
            "contract_sha256": rep.contract_sha256,
            "ready_for_execution": rep.ready_for_execution,
            "checks": [c.__dict__ for c in rep.checks],
        }

    @mcp.tool()
    def aegis_audit_local_authorized(
        source_path: str,
        engagement_id: str,
        authorized_by: str,
        use_external_scanners: bool = True,
    ) -> dict[str, Any]:
        """Menjalankan audit defensif lokal (SAST, secret hygiene, SCA, Bandit/Gitleaks/OSV/Syft)
        pada direktori lokal yang diotorisasi."""
        orch = _orch()
        resolved = Path(source_path).resolve()
        now = datetime.now(UTC)
        contract = AuthorizationContract(
            engagement_id=engagement_id,
            client_name=f"Authorized Local Audit ({resolved.name})",
            authorized_by=authorized_by,
            valid_from=now - timedelta(minutes=1),
            valid_until=now + timedelta(hours=1),
            allowed_hosts=[],
            allowed_local_roots=[str(resolved)],
            allowed_methods=["sast", "sca", "secret_scan"],
            data_handling=DataHandlingPolicy(allow_external_llm=False),
        )
        out = orch.run_audit_pipeline(
            contract,
            source_path=resolved,
            use_external_scanners=use_external_scanners,
        )
        return {
            "engagement_id": out["engagement_id"],
            "findings_count": len(out["findings"]),
            "findings": [f.model_dump(mode="json") for f in out["findings"][:50]],
            "report_files": out["report_files"],
            "external_tools_used": out.get("external_tools_used", []),
        }

    # --- Skills over MCP Resources ---
    @mcp.resource("skill://index")
    def list_verified_skills() -> str:
        """Daftar skill berstatus APPROVED/ACTIVE yang aman untuk disajikan melalui MCP."""
        orch = _orch()
        active_skills = [
            s
            for s in orch.registry.list_skills()
            if str(s.get("status", "")).upper() in {"APPROVED", "ACTIVE"}
        ]
        return json.dumps({"active_skills": active_skills}, indent=2, ensure_ascii=False)

    @mcp.resource("skill://{skill_name}/SKILL.md")
    def get_verified_skill_markdown(skill_name: str) -> str:
        """Menyajikan isi SKILL.md hanya jika skill berstatus APPROVED/ACTIVE di SKILL_REGISTRY.json."""
        orch = _orch()
        for skill in orch.registry.list_skills():
            if skill.get("name") == skill_name:
                status = str(skill.get("status", "DISCOVERED")).upper()
                if status not in {"APPROVED", "ACTIVE"}:
                    raise PermissionError(
                        f"Skill '{skill_name}' berstatus '{status}' dan diblokir oleh Skill Gate."
                    )
                path = (orch.root_dir / str(skill["path"])).resolve()
                return path.read_text(encoding="utf-8")
        raise FileNotFoundError(f"Skill '{skill_name}' tidak ditemukan di SKILL_REGISTRY.json.")

    return mcp


def run_mcp_stdio(root_dir: Path | None = None) -> None:
    """Starts the AEGIS V2 FastMCP server over stdio transport."""
    server = create_mcp_server(root_dir)
    server.run()
