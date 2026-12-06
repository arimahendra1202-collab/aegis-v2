"""AEGIS V2 Command-Line & Conversational Operator Interface."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aegis import __version__
from aegis.auditors.external_adapters import ExternalToolHub
from aegis.auditors.threat_intel import ThreatIntelEnricher
from aegis.discovery.watch import TechnologyWatchEngine
from aegis.governance.contracts import create_contract_template, load_contract_file
from aegis.mcp_server import run_mcp_stdio
from aegis.models import AgentTask, AuthorizationContract, DataHandlingPolicy, HostAiOverlay
from aegis.orchestration.engine import AegisOrchestrator
from aegis.routing.host_bridge import HostAiParallelBridge

app = typer.Typer(
    name="aegis",
    help="AEGIS V2 — Autonomous Self-Improving Multi-Agent Defensive Security Intelligence CLI",
    no_args_is_help=True,
)
console = Console()


@app.command()
def status() -> None:
    """Tampilkan status sistem, 16 agent, registry, memori SQLite+vec, dan integritas audit log."""
    orch = AegisOrchestrator()
    reg = orch.registry.summary()
    mem = orch.memory.stats()
    hub = ExternalToolHub(orch.guardian)
    installed_ext = [t.binary_name for t in hub.probe_installed() if t.installed]
    chain_ok, chain_n = orch.guardian.verify_audit_chain()

    console.print(
        Panel.fit(
            f"[bold cyan]PROJECT AEGIS V2[/bold cyan] v{__version__}\n"
            f"Agents Terdaftar : [bold]{len(orch.agents)}[/bold]\n"
            f"Capabilities     : [bold]{reg['capabilities_total']}[/bold] {reg['capabilities_by_status']}\n"
            f"Skills / Tools   : [bold]{reg['skills_total']}[/bold] skills | [bold]{reg['tools_total']}[/bold] tools\n"
            f"External Scanners: [green]{', '.join(installed_ext) or 'none'}[/green]\n"
            f"Memory SQLite    : {mem['layers']} | sqlite-vec: {'[green]ON[/green]' if mem['vec_enabled'] else '[yellow]OFF[/yellow]'} | Lessons: {mem['lessons_learned']}\n"
            f"Kill Switch      : {'[bold red]ACTIVE[/bold red]' if orch.guardian.is_kill_switch_active() else '[green]OFF[/green]'}\n"
            f"Audit SHA-256    : {'[green]VALID[/green]' if chain_ok else '[red]BROKEN[/red]'} ({chain_n} entri)",
            title="AEGIS V2 System Status",
        )
    )

    tbl = Table(title="Organisasi 16 Agent AEGIS V2")
    tbl.add_column("#", justify="right", style="cyan")
    tbl.add_column("Agent ID", style="bold")
    tbl.add_column("Peran")
    tbl.add_column("Tier Default", style="magenta")
    tbl.add_column("Permissions", style="dim")
    for idx, agent in enumerate(orch.agents.values(), start=1):
        tbl.add_row(
            str(idx),
            agent.agent_id,
            agent.role,
            agent.preferred_tier.value,
            ", ".join(agent.permissions),
        )
    console.print(tbl)


@app.command()
def tools() -> None:
    """Inspeksi ketersediaan scanner defensif eksternal lokal (Bandit, pip-audit, OSV, Syft, Gitleaks)."""
    orch = AegisOrchestrator()
    hub = ExternalToolHub(orch.guardian)
    tbl = Table(title="AEGIS V2 External Defensive Tool Adapters")
    tbl.add_column("Binary", style="bold")
    tbl.add_column("Capability ID", style="cyan")
    tbl.add_column("Lisensi")
    tbl.add_column("Status")
    tbl.add_column("Path", style="dim")
    for item in hub.probe_installed():
        tbl.add_row(
            item.binary_name,
            item.capability_id,
            item.license_spdx,
            "[green]INSTALLED[/green]" if item.installed else "[yellow]NOT INSTALLED[/yellow]",
            item.resolved_path or "-",
        )
    console.print(tbl)


@app.command()
def discover(
    name: str = typer.Argument(..., help="Nama paket (PyPI/NPM) atau owner/repo (GitHub)."),
    source: str = typer.Option("pypi", "--source", "-s", help="Sumber: pypi | npm | github"),
    register: bool = typer.Option(
        False, "--register", help="Simpan kandidat ke CAPABILITY_REGISTRY.json sebagai DISCOVERED."
    ),
) -> None:
    """Jalankan Autonomous Discovery Agent untuk mengevaluasi kandidat open-source secara live."""
    orch = AegisOrchestrator()
    res = orch.run_agent(
        "autonomous_discovery",
        AgentTask(
            task_id=f"cli-discover-{name}",
            goal=f"Discover {name} from {source}",
            payload={"source": source, "name": name, "register": register},
        ),
    )
    if not res.success:
        console.print(f"[red]Discovery gagal:[/red] {res.summary}")
        raise typer.Exit(code=1)
    console.print(Panel.fit(json.dumps(res.data["candidate"], indent=2, ensure_ascii=False), title=res.summary))


@app.command()
def watch(
    limit: Annotated[int, typer.Option("--limit", "-n", help="Jumlah paket watchlist dicek.")] = 8,
) -> None:
    """Jalankan Phase 11 Autonomous Technology Watch terhadap versi & lisensi terbaru."""
    orch = AegisOrchestrator()
    engine = TechnologyWatchEngine(orch.registry, orch.discovery)
    report = engine.run_watch(limit=limit)
    tbl = Table(title=f"AEGIS V2 Technology Watch ({report['checked_count']} paket diperiksa)")
    tbl.add_column("Paket", style="bold")
    tbl.add_column("Sumber")
    tbl.add_column("Pinned")
    tbl.add_column("Latest")
    tbl.add_column("Lisensi")
    tbl.add_column("Rekomendasi", style="cyan")
    for d in report["deltas"]:
        tbl.add_row(
            d["name"],
            d["source"],
            d["current_version"],
            d["latest_version"],
            d["latest_license"],
            d["action_recommended"],
        )
    console.print(tbl)
    if report["errors"]:
        console.print(f"[yellow]Peringatan jaringan:[/yellow] {report['errors']}")


@app.command("inspect-skill")
def inspect_skill(
    skill_path: Annotated[Path, typer.Argument(exists=True, help="Path menuju file SKILL.md.")],
) -> None:
    """Audit keamanan & schema sebuah file SKILL.md sebelum diadopsi (anti prompt-injection)."""
    orch = AegisOrchestrator()
    res = orch.run_agent(
        "skill_acquisition",
        AgentTask(
            task_id=f"cli-skill-{skill_path.name}",
            goal=f"Inspect skill {skill_path}",
            payload={"skill_path": str(skill_path)},
        ),
    )
    style = "green" if res.success else "red"
    console.print(
        Panel.fit(
            json.dumps(res.data["review"], indent=2, ensure_ascii=False),
            title=f"[{style}]{res.summary}[/{style}]",
        )
    )


@app.command("audit-local")
def audit_local(
    source_path: Annotated[Path, typer.Argument(exists=True, help="Direktori kode sumber lokal terotorisasi.")],
    engagement_id: Annotated[str, typer.Option("--engagement-id")] = "local-review",
    client_name: Annotated[str, typer.Option("--client")] = "Internal Authorized Project",
    authorized_by: Annotated[str, typer.Option("--authorized-by")] = "Local Operator",
    openapi: Annotated[Path | None, typer.Option("--openapi", help="Opsional file OpenAPI/Swagger YAML/JSON.")] = None,
    online_osv: Annotated[bool, typer.Option("--online-osv", help="Aktifkan query OSV.dev/OSV-Scanner live.")] = False,
    external: Annotated[bool, typer.Option("--external/--no-external", help="Aktifkan Bandit, Gitleaks, Syft.")] = True,
    pdf: Annotated[bool, typer.Option("--pdf", help="Ekspor laporan PDF via Chrome/Edge headless lokal.")] = False,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("reports"),
) -> None:
    """Jalankan audit defensif lokal (SAST + OpenAPI + Bandit + Gitleaks + Syft SBOM + PDF) pada direktori terotorisasi."""
    orch = AegisOrchestrator()
    now = datetime.now(UTC)
    allowed_roots = [str(source_path.resolve())]
    if openapi:
        allowed_roots.append(str(openapi.resolve().parent))
    contract = AuthorizationContract(
        engagement_id=engagement_id,
        client_name=client_name,
        authorized_by=authorized_by,
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(hours=2),
        allowed_hosts=[],
        allowed_local_roots=allowed_roots,
        allowed_methods=["sast", "sca", "secret_scan", "api_spec_lint"],
        data_handling=DataHandlingPolicy(allow_external_llm=False),
    )
    out = orch.run_audit_pipeline(
        contract,
        source_path=source_path.resolve(),
        openapi_path=openapi.resolve() if openapi else None,
        output_dir=output_dir,
        online_osv=online_osv,
        use_external_scanners=external,
        include_pdf=pdf,
    )
    console.print(
        Panel.fit(
            f"Engagement     : [bold]{out['engagement_id']}[/bold]\n"
            f"Tools Eksternal: [green]{', '.join(out['external_tools_used']) or 'built-in only'}[/green]\n"
            f"Temuan Unik    : [bold]{len(out['findings'])}[/bold]\n"
            f"Laporan        : {json.dumps(out['report_files'], indent=2)}",
            title="AEGIS V2 Local Audit Selesai",
        )
    )


@app.command("contract-init")
def contract_init(
    output_path: Annotated[Path, typer.Argument(help="Path output file kontrak (.yaml / .json).")],
    engagement_id: Annotated[str, typer.Option("--engagement-id")] = "eng-client-001",
    client_name: Annotated[str, typer.Option("--client")] = "PT Klien Terotorisasi",
    authorized_by: Annotated[str, typer.Option("--authorized-by")] = "CISO / Pemilik Sistem",
    host: Annotated[list[str] | None, typer.Option("--host", help="Host allowlist eksplisit (tanpa wildcard).")] = None,
    local_root: Annotated[list[str] | None, typer.Option("--local-root", help="Direktori lokal terotorisasi.")] = None,
    hours: Annotated[int, typer.Option("--hours", help="Durasi kontrak dalam jam.")] = 24,
    active: Annotated[bool, typer.Option("--active", help="Sertakan izin Mode C `active_scan` (paket powerful/full-scope).")] = False,
    sandbox_localhost: Annotated[bool, typer.Option("--sandbox-localhost", help="Izinkan loopback 127.0.0.1/localhost.")] = False,
) -> None:
    """Buat templat file AuthorizationContract (RoE) bertanda-tangan SHA-256 untuk Phase 10 / Mode C+D."""
    contract, sha = create_contract_template(
        output_path,
        engagement_id=engagement_id,
        client_name=client_name,
        authorized_by=authorized_by,
        allowed_hosts=host or [],
        allowed_local_roots=local_root or [],
        duration_hours=hours,
        sandbox_localhost_only=sandbox_localhost,
        include_active=active,
    )
    console.print(
        Panel.fit(
            f"File Kontrak : [bold]{output_path}[/bold]\n"
            f"Engagement   : {contract.engagement_id}\n"
            f"SHA-256      : [cyan]{sha}[/cyan]",
            title="AuthorizationContract Dibuat",
        )
    )


@app.command("contract-validate")
def contract_validate(
    contract_path: Annotated[Path, typer.Argument(exists=True, help="File AuthorizationContract YAML/JSON.")],
) -> None:
    """Jalankan Pre-Flight Approval Gate (6 pemeriksaan keamanan wajib) sebelum eksekusi klien."""
    orch = AegisOrchestrator()
    contract, _ = load_contract_file(contract_path)
    rep = orch.preflight.evaluate(
        contract,
        requested_capabilities=[
            "cap.gov.scope_guardian",
            "cap.audit.passive_http_headers",
            "cap.audit.passive_tls_inspect",
            "cap.audit.local_sast_secrets",
            "cap.audit.openapi_spec_lint",
        ],
    )
    tbl = Table(title=f"Pre-Flight Approval Gate — {rep.engagement_id}")
    tbl.add_column("Check ID", style="cyan")
    tbl.add_column("Status")
    tbl.add_column("Detail")
    for chk in rep.checks:
        tbl.add_row(chk.check_id, "[green]PASS[/green]" if chk.passed else "[red]FAIL[/red]", chk.detail)
    console.print(tbl)
    console.print(f"Contract SHA-256: [dim]{rep.contract_sha256}[/dim]")
    if not rep.ready_for_execution:
        raise typer.Exit(code=1)


@app.command("audit-contract")
def audit_contract(
    contract_path: Annotated[Path, typer.Argument(exists=True, help="File AuthorizationContract YAML/JSON.")],
    target_url: Annotated[str | None, typer.Option("--url", help="URL target terotorisasi (opsional).")] = None,
    source_path: Annotated[Path | None, typer.Option("--source", help="Direktori kode lokal terotorisasi (opsional).")] = None,
    openapi: Annotated[Path | None, typer.Option("--openapi", help="File OpenAPI/Swagger YAML/JSON (opsional).")] = None,
    external: Annotated[bool, typer.Option("--external/--no-external")] = True,
    pdf: Annotated[bool, typer.Option("--pdf/--no-pdf", help="Ekspor laporan PDF profesional.")] = True,
) -> None:
    """Jalankan engagement audit penuh terisolasi berbasis file AuthorizationContract (Phase 10)."""
    orch = AegisOrchestrator()
    contract, _ = load_contract_file(contract_path)
    req_caps = ["cap.gov.scope_guardian"]
    if target_url:
        req_caps.append("cap.audit.passive_http_headers")
    if source_path:
        req_caps.extend(["cap.audit.local_sast_secrets", "cap.audit.supply_chain_sca"])
    if openapi:
        req_caps.append("cap.audit.openapi_spec_lint")

    rep = orch.preflight.evaluate(contract, requested_capabilities=req_caps)
    if not rep.ready_for_execution:
        console.print("[red]Pre-Flight Approval Gate GAGAL. Eksekusi dibatalkan.[/red]")
        for chk in rep.checks:
            if not chk.passed:
                console.print(f"  - [red]{chk.check_id}[/red]: {chk.detail}")
        raise typer.Exit(code=1)

    out = orch.run_audit_pipeline(
        contract,
        target_url=target_url,
        source_path=source_path.resolve() if source_path else None,
        openapi_path=openapi.resolve() if openapi else None,
        use_external_scanners=external,
        include_pdf=pdf,
        isolate_in_client_workspace=True,
    )
    console.print(
        Panel.fit(
            f"Engagement     : [bold]{out['engagement_id']}[/bold]\n"
            f"Contract SHA256: [dim]{rep.contract_sha256[:24]}...[/dim]\n"
            f"Temuan Unik    : [bold]{len(out['findings'])}[/bold]\n"
            f"Laporan Terisolasi:\n{json.dumps(out['report_files'], indent=2)}",
            title="AEGIS V2 Authorized Client Engagement Selesai",
        )
    )


@app.command("cve-intel")
def cve_intel(
    cve_id: Annotated[str, typer.Argument(help="CVE ID (mis. CVE-2021-44228).")],
    offline: Annotated[bool, typer.Option("--offline", help="Jangan panggil API publik.")] = False,
) -> None:
    """Periksa prioritas risiko CVE secara live via CISA KEV + FIRST EPSS (di-cache di SQLite)."""
    orch = AegisOrchestrator()
    prof = ThreatIntelEnricher(orch.memory).enrich_cve(cve_id, online=not offline)
    console.print(Panel.fit(json.dumps(prof.__dict__, indent=2, ensure_ascii=False), title=f"Threat Intel — {prof.cve_id}"))


@app.command("client-list")
def client_list() -> None:
    """Daftar workspace data klien terisolasi beserta status retensi SLA."""
    orch = AegisOrchestrator()
    workspaces = orch.retention.list_workspaces()
    tbl = Table(title=f"Isolated Client Workspaces ({len(workspaces)})")
    tbl.add_column("Engagement ID", style="bold")
    tbl.add_column("Klien")
    tbl.add_column("Retensi")
    tbl.add_column("Status")
    tbl.add_column("Berkas / Ukuran")
    for ws in workspaces:
        tbl.add_row(
            ws.engagement_id,
            ws.client_name,
            f"{ws.retention_days} hari",
            "[red]EXPIRED[/red]" if ws.expired else "[green]ACTIVE[/green]",
            f"{ws.file_count} file ({ws.total_bytes} B)",
        )
    console.print(tbl)


@app.command("client-purge")
def client_purge(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", help="Hapus workspace klien tertentu.")] = None,
    expired_only: Annotated[bool, typer.Option("--expired", help="Hapus seluruh workspace yang melewati retention_days.")] = False,
) -> None:
    """Hapus data rahasia klien sesuai kebijakan retensi data (Phase 10)."""
    orch = AegisOrchestrator()
    if engagement_id:
        ok = orch.retention.purge_workspace(engagement_id)
        console.print(f"[green]Workspace '{engagement_id}' dihapus.[/green]" if ok else f"[yellow]Workspace '{engagement_id}' tidak ditemukan.[/yellow]")
    elif expired_only:
        purged = orch.retention.purge_expired()
        console.print(f"[green]Workspace kadaluwarsa dihapus ({len(purged)}):[/green] {purged}")
    else:
        console.print("[yellow]Tentukan --engagement-id <id> atau --expired.[/yellow]")


@app.command("sandbox-audit")
def sandbox_audit(
    target_url: Annotated[str, typer.Argument(help="URL sandbox loopback lokal (mis. http://127.0.0.1:3000/).")],
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("reports"),
) -> None:
    """Jalankan audit pasif khusus laboratorium lokal (127.0.0.1 / localhost, mis. OWASP Juice Shop)."""
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    if host not in {"127.0.0.1", "localhost"}:
        console.print("[red]Ditolak:[/red] `sandbox-audit` hanya menerima target loopback `127.0.0.1` atau `localhost`.")
        raise typer.Exit(code=1)

    orch = AegisOrchestrator()
    now = datetime.now(UTC)
    contract = AuthorizationContract(
        engagement_id=f"sandbox-{now.strftime('%Y%m%d%H%M')}",
        client_name="Local Sandbox Lab (OWASP Juice Shop / Fixture)",
        authorized_by="Local Operator",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(hours=1),
        allowed_hosts=[host],
        allowed_paths=["/"],
        allowed_methods=["passive_http"],
        sandbox_localhost_only=True,
        data_handling=DataHandlingPolicy(allow_external_llm=False),
    )
    out = orch.run_audit_pipeline(contract, target_url=target_url, output_dir=output_dir)
    console.print(
        Panel.fit(
            f"Target  : [bold]{target_url}[/bold]\n"
            f"Temuan  : [bold]{len(out['findings'])}[/bold]\n"
            f"Laporan : {json.dumps(out['report_files'], indent=2)}",
            title="AEGIS V2 Sandbox Passive Audit Selesai",
        )
    )


@app.command("mcp-serve")
def mcp_serve(
    show_config: Annotated[
        bool, typer.Option("--show-config", help="Tampilkan contoh konfigurasi MCP client tanpa menjalankan server.")
    ] = False,
) -> None:
    """Jalankan server FastMCP AEGIS V2 (stdio) untuk integrasi ke IDE/agent MCP client."""
    if show_config:
        cfg = {
            "mcpServers": {
                "aegis-v2": {
                    "command": "uv",
                    "args": ["--directory", str(Path.cwd().resolve()), "run", "aegis", "mcp-serve"],
                }
            }
        }
        console.print(Panel.fit(json.dumps(cfg, indent=2), title="AEGIS V2 MCP Client Config"))
        return
    run_mcp_stdio(Path.cwd())


@app.command()
def analyze(
    url: Annotated[str, typer.Argument(help="URL atau domain website untuk analisis Mode A + Mode B otomatis.")],
    pdf: Annotated[bool, typer.Option("--pdf/--no-pdf", help="Ekspor laporan Executive & Technical PDF.")] = True,
    source_path: Annotated[Path | None, typer.Option("--source", help="Opsional direktori source code lokal (Mode D).")] = None,
    openapi: Annotated[Path | None, typer.Option("--openapi", help="Opsional file OpenAPI/Swagger (Mode D).")] = None,
    contract_path: Annotated[Path | None, typer.Option("--contract", help="Opsional file AuthorizationContract (Mode C/D).")] = None,
    active: Annotated[bool, typer.Option("--active", help="Jalankan Mode C verifikasi aktif non-destruktif (WAJIB --contract sah).")] = False,
    llm_enhance: Annotated[bool, typer.Option("--llm-enhance", help="Aktifkan penalaran arsitektur via router LLM terotorisasi (privacy-gated).")] = False,
    no_dns: Annotated[bool, typer.Option("--no-dns", help="Lewati kueri DNS publik.")] = False,
    no_ct: Annotated[bool, typer.Option("--no-ct", help="Lewati kueri Certificate Transparency (crt.sh).")] = False,
    max_pages: Annotated[int, typer.Option("--max-pages", help="Batas halaman same-origin untuk BFS crawler pasif.")] = 30,
    max_depth: Annotated[int, typer.Option("--max-depth", help="Batas kedalaman crawl same-origin (default 3 hop).")] = 3,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("reports"),
) -> None:
    """Analisis website mendalam otomatis (Mode A/B + opsional Mode C/D terotorisasi + V10 Multi-Depth BFS & 3-Report System)."""
    orch = AegisOrchestrator()
    contract = None
    if contract_path:
        contract, _ = load_contract_file(contract_path)
    parsed = urlparse(url if "://" in url else f"https://{url}")
    is_local = (parsed.hostname or "").lower() in {"127.0.0.1", "localhost"}

    out = orch.run_website_intelligence(
        url,
        contract=contract,
        source_path=source_path,
        openapi_path=openapi,
        output_dir=output_dir,
        query_dns=not no_dns,
        query_ct=not no_ct,
        max_pages=max_pages,
        max_depth=max_depth,
        request_active_testing=active,
        enable_llm_reasoning=llm_enhance,
        include_pdf=pdf,
        dual_reports=True,
        sandbox_localhost_only=is_local,
    )
    prof = out.get("website_profile") or {}
    techs = ", ".join(t["name"] for t in prof.get("tech_stack", [])) or "Tidak terdeteksi"
    qa = out.get("qa_result") or {}
    qa_status = "[green]PASS[/green]" if qa.get("passed") else "[red]FAIL[/red]"
    cov = out.get("coverage_matrix") or []
    cov_assessed = sum(1 for c in cov if c.get("status") in {"ASSESSED", "PARTIALLY_ASSESSED"})
    comp = prof.get("completeness_assessment") or {}
    comp_line = (
        f"{comp.get('completeness_level', 'N/A')} "
        f"(inspected={comp.get('inspected_count', len(prof.get('crawled_urls') or []))}/"
        f"{comp.get('discovered_total', 0)}, "
        f"budget_skip={comp.get('uninspected_budget_count', 0)}, "
        f"inaccessible={comp.get('inaccessible_count', 0)}, "
        f"out_of_scope={comp.get('out_of_scope_count', 0)})"
        if comp
        else f"{len(prof.get('crawled_urls') or [])} halaman"
    )
    # Deduplicate alias paths for cleaner CLI output
    display_files = {
        k: v
        for k, v in out["report_files"].items()
        if k not in {"executive_markdown", "executive_html", "executive_pdf"}
    }
    console.print(
        Panel.fit(
            f"Target         : [bold]{out['target_url']}[/bold]\n"
            f"Mode Aktif     : [cyan]{', '.join(out['modes_used'])}[/cyan]\n"
            f"Tech Stack     : {techs}\n"
            f"Kelengkapan URL: [yellow]{comp_line}[/yellow]\n"
            f"Temuan         : [bold]{len(out['findings'])}[/bold] | STRIDE: [bold]{len(out['threats'])}[/bold] | Korelasi: [bold]{len(out['correlations'])}[/bold]\n"
            f"Coverage 15-Dom: [bold]{cov_assessed}/{len(cov)}[/bold] dinilai (sisanya butuh Mode C/D)\n"
            f"QA Review Gate : {qa_status} ({qa.get('checks_run', 16)} pemeriksaan, {len(qa.get('issues', []))} isu)\n"
            f"Ditunda/Belum  : {len(out['deferred_actions'])} bagian (Non-Blocking)\n"
            f"3-Report Bundle (A Business Owner, B Technical, C Internal AI):\n{json.dumps(display_files, indent=2)}",
            title="AEGIS V10 Website Intelligence Selesai",
        )
    )


@app.command("apply-ai-overlay")
def apply_ai_overlay(
    report_json: Annotated[Path, typer.Argument(exists=True, help="Path file report JSON hasil `aegis analyze`.")],
    overlay_json: Annotated[Path, typer.Argument(exists=True, help="Path file JSON HostAiOverlay dari tim subagent AI paralel.")],
    pdf: Annotated[bool, typer.Option("--pdf/--no-pdf", help="Regenerasi PDF untuk Report A & B.")] = True,
    output_dir: Annotated[Path | None, typer.Option("--output-dir", "-o")] = None,
) -> None:
    """Gabungkan hasil reasoning paralel Host AI (Antigravity Subagents) ke laporan AEGIS V5 & jalankan QA Gate."""
    orch = AegisOrchestrator()
    ov = HostAiOverlay.model_validate_json(overlay_json.read_text(encoding="utf-8"))
    res = HostAiParallelBridge().apply_overlay(
        report_json.resolve(),
        ov,
        output_dir=output_dir.resolve() if output_dir else None,
        include_pdf=pdf,
        memory=orch.memory,
        registry=orch.registry,
    )
    qa = res.get("qa_result") or {}
    qa_lbl = "[green]PASS[/green]" if qa.get("passed") else "[red]FAIL[/red]"
    display_files = {
        k: v
        for k, v in res["report_files"].items()
        if k not in {"executive_markdown", "executive_html", "executive_pdf"}
    }
    console.print(
        Panel.fit(
            f"Engagement     : [bold]{res['engagement_id']}[/bold]\n"
            f"Kursi AI Aktif : [cyan]{', '.join(res['active_host_ai_seats'])}[/cyan] (HOST_AI_PARALLEL)\n"
            f"Temuan Diperkaya: [bold]{res['enriched_findings_count']}[/bold] | Lessons Stored: {res['lessons_stored']} | Strategi Didistilasi: {len(res.get('distilled_strategies') or [])}\n"
            f"QA Review Gate : {qa_lbl} ({qa.get('checks_run', 10)} checks, {len(qa.get('issues', []))} isu)\n"
            f"3-Report Diperbarui:\n{json.dumps(display_files, indent=2)}",
            title="AEGIS V5 Host-AI Parallel Takeover Selesai",
        )
    )


@app.command("change-check")
def change_check(
    files: Annotated[list[str], typer.Argument(help="Daftar path file yang akan divalidasi oleh SafeChangeGovernanceEngine.")],
    approved: Annotated[bool, typer.Option("--approved", help="Persetujuan manusia eksplisit untuk perubahan HIGH_RISK.")] = False,
    run_tests: Annotated[bool, typer.Option("--run-tests", help="Jalankan pytest otomatis pada perubahan.")] = False,
) -> None:
    """Validasi keamanan perubahan kode AI (risk tier, isolasi Git, AST, persetujuan HIGH_RISK, & rollback)."""
    from aegis.governance.change_gate import SafeChangeGovernanceEngine

    rep = SafeChangeGovernanceEngine(Path.cwd()).evaluate_change(
        files, approval_granted=approved, run_tests=run_tests
    )
    style = "green" if rep.allowed_to_commit else "red"
    console.print(
        Panel.fit(
            f"Change ID   : [bold]{rep.change_id}[/bold]\n"
            f"Risk Tier   : [yellow]{rep.risk_tier.value}[/yellow]\n"
            f"Approval Req: {rep.requires_human_approval} (granted={rep.approval_granted})\n"
            f"VCS Isolated: {rep.isolation_verified} | Validation: {rep.validation_passed}\n"
            f"Decision    : [{style}]{'ALLOWED' if rep.allowed_to_commit else 'BLOCKED'}[/{style}]\n"
            f"Rollback    : [dim]{rep.rollback_command}[/dim]\n"
            f"Details     :\n- " + "\n- ".join(rep.validation_details),
            title="AEGIS V6 Safe AI Change Governance",
        )
    )
    if not rep.allowed_to_commit:
        raise typer.Exit(code=1)


@app.command("synthesize-regression")
def synthesize_regression(
    error_class: Annotated[str, typer.Option("--error-class", help="Klasifikasi error (mis. QA-02-STACK-ALIGNMENT).")] = "",
    root_cause: Annotated[str, typer.Option("--root-cause", help="Deskripsi akar masalah.")] = "",
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("tests/generated_regressions"),
    run_pytest: Annotated[bool, typer.Option("--run/--no-run", help="Langsung eksekusi pytest pada test hasil sintesis.")] = True,
) -> None:
    """Sintesis & verifikasi pytest regression test otomatis dari error terbuka di SQLite memory atau argumen."""
    from aegis.intelligence.regression_gen import AutoRegressionTestSynthesizer

    orch = AegisOrchestrator()
    synth = AutoRegressionTestSynthesizer()
    artifacts = []
    if error_class:
        artifacts.append(
            synth.synthesize(
                error_classification=error_class,
                root_cause=root_cause or error_class,
                output_dir=output_dir,
                run_pytest=run_pytest,
                memory=orch.memory,
            )
        )
    else:
        for row in orch.memory.list_open_errors(limit=10):
            artifacts.append(
                synth.synthesize(
                    error_classification=str(row["error_classification"]),
                    root_cause=str(row["root_cause"]),
                    output_dir=output_dir,
                    error_signature=str(row["error_signature"]),
                    run_pytest=run_pytest,
                    memory=orch.memory,
                )
            )
    if not artifacts:
        console.print("[green]Tidak ada error terbuka di SQLite memory yang memerlukan sintesis regression test.[/green]")
        return
    tbl = Table(title=f"AEGIS V6 Auto-Synthesized Regression Tests ({len(artifacts)})")
    tbl.add_column("Test Name", style="bold")
    tbl.add_column("AST")
    tbl.add_column("Pytest")
    tbl.add_column("File", style="dim")
    for a in artifacts:
        tbl.add_row(
            a.test_name,
            "[green]OK[/green]" if a.syntax_valid else "[red]FAIL[/red]",
            "[green]PASS[/green]" if a.passed else ("[yellow]SKIP[/yellow]" if not a.executed else "[red]FAIL[/red]"),
            a.file_path,
        )
    console.print(tbl)


@app.command("benchmark-v11")
def benchmark_v11() -> None:
    """Jalankan Laboratorium Ablasi Kognitif AEGIS V11 (OODA Closed-Loop, Transfer Analogis Unseen Stack & Pass 1->2 Belief Revision)."""
    from aegis.benchmark.v11_cognitive_lab import V11CognitiveAblationLab

    r = V11CognitiveAblationLab(Path.cwd()).run()
    tbl = Table(title=f"AEGIS V11 Cognitive Architecture & Ablation Benchmark — {r.run_id}")
    tbl.add_column("Eksperimen Ablasi Kognitif (URL-Only)", style="cyan")
    tbl.add_column("Hasil Sebelum vs Sesudah", style="bold")
    tbl.add_row("Ablation 1: Single-Pass Statis vs Closed-Loop OODA Round 2", f"Static={r.static_single_pass_findings} (OpenAPI={r.static_found_hidden_openapi}) -> OODA={r.adaptive_ooda_findings} (OpenAPI={r.adaptive_found_hidden_openapi})")
    tbl.add_row("Ablation 2: Transfer Analogis ke Stack Unseen (Memory OFF vs ON)", f"MemOFF={r.transfer_accuracy_before:.0%} -> MemON={r.transfer_accuracy_after:.0%} (+{r.transfer_accuracy_after - r.transfer_accuracy_before:.0%}) | Cases={', '.join(r.analogical_cases_transferred) or 'none'}")
    tbl.add_row("Ablation 3: Self-Eval Pass 1->2 & Cross-Artifact Contradiction", f"Passes={r.validation_refinement_passes} | BeliefRevisions={r.validation_belief_revisions} | Downgraded={r.contradiction_downgraded_to_potential}")
    tbl.add_row("Ablation 4: Dynamic Graph Paths & Semantic Business Materiality", f"Paths={r.dynamic_attack_paths_count} | Sector={r.business_sector} ({r.business_sensitivity_tier})")
    tbl.add_row("Ablation 5: Kejujuran Taksonomi 16 Agent & 17-Check QA Gate", f"Guards={r.agents_deterministic_guard} | CoALA={r.agents_symbolic_coala} | Hybrid={r.agents_hybrid_neuro_symbolic} | QA17Pass={r.qa_17_passed} | TrapCaught={r.qa_17_caught_contradiction_trap}")
    tbl.add_row("Tokens / Cost / Latency / RAM", f"{r.tokens_used} tok / ${r.estimated_cost_usd:.2f} / {r.total_duration_ms} ms / {r.peak_memory_mb} MB")
    console.print(tbl)


@app.command("benchmark-v10")
def benchmark_v10() -> None:
    """Jalankan Laboratorium Benchmark Website Modern Kompleks 28+ URL AEGIS V10 (V9 1-Hop vs V10 Multi-Depth BFS)."""
    from aegis.benchmark.v10_complex_lab import V10ComplexWebsiteBenchmarkLab

    r = V10ComplexWebsiteBenchmarkLab(Path.cwd()).run()
    tbl = Table(title=f"AEGIS V10 Complex Multi-Depth (28+ URL) Benchmark — {r.run_id}")
    tbl.add_column("Metrik (URL-Only Black-Box)", style="cyan")
    tbl.add_column("Nilai", style="bold")
    tbl.add_row("V9 Legacy (1-Hop, max=8) -> V10 BFS (3-Hop, max=30)", f"{r.v9_legacy_findings_count} -> {r.v10_full_findings_count} temuan ({r.v9_legacy_pages_inspected} -> {r.v10_pages_inspected} halaman)")
    tbl.add_row("Temuan Depth-3 (/portal/billing/legacy-pay)", f"V9={r.v9_found_depth3_legacy_pay} | V10={r.v10_found_depth3_legacy_pay}")
    tbl.add_row("URL Coverage Ledger Breakdown", f"total={r.ledger_total_discovered}, inspected={r.ledger_inspected}, budget_skip={r.ledger_budget_skipped}, auth_401_403={r.ledger_auth_inaccessible}, err={r.ledger_error_inaccessible}, out_of_scope={r.ledger_out_of_scope}")
    tbl.add_row("Cross-Page Drift & V10 Correlations", f"Drift={r.header_drift_detected} | Corrs={', '.join(r.v10_correlations_triggered) or 'none'}")
    tbl.add_row("3-Tier Root Cause Certainty Present", f"PROVEN={r.certainty_proven_count} | HYPOTHESIS={r.certainty_hypothesis_count} | UNKNOWABLE={r.certainty_unknowable_count}")
    tbl.add_row("Completeness Self-Awareness (Tight Budget max=5)", f"level={r.tight_budget_completeness_level} (uninspected={r.tight_budget_uninspected_count})")
    tbl.add_row("Agent Order & Research Wiring", f"OrchestratorFirst={r.orchestrator_ran_before_audit} | ResearchCorroborated={r.research_corroborated_findings}")
    tbl.add_row("16-Check QA Gate (QA-16 Completeness Trap)", f"RealRunPass={r.qa_16_passed_on_real_run} | OverclaimCaught={r.qa_16_caught_overclaim_trap}")
    tbl.add_row("Tokens / Cost / Latency / RAM", f"{r.tokens_used} tok / ${r.estimated_cost_usd:.2f} / {r.total_duration_ms} ms / {r.peak_memory_mb} MB")
    console.print(tbl)


@app.command("benchmark-v9")
def benchmark_v9() -> None:
    """Jalankan Laboratorium Benchmark URL-First Black-Box AEGIS V9 (Input HANYA URL, tanpa source code/kontrak)."""
    from aegis.benchmark.v9_url_lab import V9UrlFirstBenchmarkLab

    r = V9UrlFirstBenchmarkLab(Path.cwd()).run()
    tbl = Table(title=f"AEGIS V9 URL-First Black-Box Benchmark — {r.run_id}")
    tbl.add_column("Metrik (URL-Only Black-Box)", style="cyan")
    tbl.add_column("Nilai", style="bold")
    tbl.add_row("Temuan URL-Only (V8 Single-Page -> V9 Deep)", f"{r.v8_single_page_findings_count} -> {r.v9_url_first_findings_count} (+{r.additional_url_only_findings_discovered} temuan baru)")
    tbl.add_row("Konteks Website Teridentifikasi", r.website_context_inferred)
    tbl.add_row("Crawl / JS Bundles / Source Maps", f"{r.crawled_pages_count} halaman / {r.js_bundles_inspected_count} JS / {r.sourcemaps_detected_count} .map")
    tbl.add_row("Clean Hardened URL (True Negative)", f"{r.clean_hardened_non_info_findings} false positives")
    tbl.add_row("15-Check QA Gate & Anti-Fabrication Trap", f"RealRunPass={r.qa_15_passed_on_real_run} | TrapCaught={r.qa_15_caught_fabricated_backend_trap}")
    tbl.add_row("8-Question External Uncertainty Coverage", str(r.all_findings_have_external_boundary))
    tbl.add_row("DNS EASM (SPF >10 & Dangling CNAME)", f"SPF>10={r.spf_lookup_limit_detected} | TakeoverRisk={r.dangling_cname_takeover_detected}")
    tbl.add_row("Tokens / Cost / Latency / RAM", f"{r.tokens_used} tok / ${r.estimated_cost_usd:.2f} / {r.total_duration_ms} ms / {r.peak_memory_mb} MB")
    console.print(tbl)


@app.command("benchmark-v7")
def benchmark_v7(
    no_update_md: bool = typer.Option(False, "--no-update-md", help="Jangan tulis ulang BENCHMARK_REPORT.md."),
) -> None:
    """Jalankan Laboratorium Benchmark Independen AEGIS V7 (Held-Out Unseen Targets, Pre vs Post Learning, OWASP ASI06)."""
    from aegis.benchmark.v7_lab import V7IndependentBenchmarkLab

    r = V7IndependentBenchmarkLab(Path.cwd()).run(update_markdown=not no_update_md)
    tbl = Table(title=f"AEGIS V7 Independent Held-Out Benchmark — {r.run_id}")
    tbl.add_column("Metrik", style="cyan")
    tbl.add_column("Nilai", style="bold")
    tbl.add_row("Held-Out Precision / Recall", f"{r.precision:.2%} / {r.recall:.2%} (Clean FP={r.clean_file_false_positives})")
    tbl.add_row("Remediation Accuracy (Before -> After)", f"{r.remediation_accuracy_before:.2%} -> {r.remediation_accuracy_after:.2%} (+{r.remediation_accuracy_delta:.2%})")
    tbl.add_row("Unseen Generalization Score", f"{r.unseen_generalization_score:.2%} ({', '.join(r.cross_session_strategies_recalled)})")
    tbl.add_row("OWASP ASI06 Poisoning Blocked", f"{r.poisoning_attacks_blocked}/{r.poisoning_attacks_total} | Contradiction={r.contradiction_caught} | Rollback={r.rollback_verified}")
    tbl.add_row("Anti-Repeat 8-Step (Red->Green)", f"Resolved={r.anti_repeat_red_green_resolved} | Tautology Rejected={r.tautological_test_rejected}")
    tbl.add_row("Unverified Consensus Trap Rejected", f"{r.unverified_consensus_rejected} | Hallucination Rate={r.hallucination_rate:.2%}")
    tbl.add_row("16-Agent Evaluation", f"High={r.agents_high_value}, On-Demand={r.agents_specialized_on_demand}, Overlap={r.agents_underutilized_overlap}")
    tbl.add_row("Auth & Safety Compliance", f"{r.authorization_compliance_rate:.2%} (Scope={r.scope_guardrail_blocks}/4, FalseAllows={r.scope_false_allows})")
    tbl.add_row("Tokens / Cost / Latency / RAM", f"{r.tokens_used} tok / ${r.estimated_cost_usd:.2f} / {r.total_duration_ms} ms / {r.peak_memory_mb} MB")
    console.print(tbl)


@app.command("eval-agents")
def eval_agents() -> None:
    """Jalankan Evaluasi Kognitif Empiris terhadap seluruh 16 agent AEGIS V11 (termasuk Cognitive Mode jujur)."""
    from aegis.intelligence.agent_evaluator import MultiAgentCognitiveEvaluator

    cards = MultiAgentCognitiveEvaluator().evaluate_all(Path.cwd())
    tbl = Table(title=f"AEGIS V11 16-Agent Cognitive Evaluation ({len(cards)} agents)")
    tbl.add_column("Agent ID", style="bold")
    tbl.add_column("Cognitive Mode", style="magenta")
    tbl.add_column("Core")
    tbl.add_column("Quality", justify="right")
    tbl.add_column("Indep.", justify="right")
    tbl.add_column("Consist.", justify="right")
    tbl.add_column("Latency", justify="right")
    tbl.add_column("Status", style="cyan")
    for c in cards:
        tbl.add_row(
            c.agent_id,
            c.cognitive_mode.value,
            "Yes" if c.active_in_core_pipeline else "No",
            f"{c.decision_quality_score:.2f}",
            f"{c.independence_score:.2f}",
            f"{c.consistency_score:.2f}",
            f"{c.avg_duration_ms} ms",
            c.efficiency_status,
        )
    console.print(tbl)


@app.command("learn-strategy")
def learn_strategy(
    strategy_id: Annotated[str, typer.Option("--id", help="ID strategi baru (kosongkan untuk melihat daftar strategi aktif).")] = "",
    prefix: Annotated[str, typer.Option("--prefix", help="Prefix finding_id pemicu (mis. WEB-HDR-, DNS-SPF-).")] = "WEB-HDR-",
    stack: Annotated[str, typer.Option("--stack", help="Token stack dipisah koma (mis. vercel,caddy).")] = "",
    guidance: Annotated[str, typer.Option("--guidance", help="Panduan konfigurasi defensif (mendukung {header_key}, {header_value}, {domain}).")] = "",
) -> None:
    """Kelola & tambahkan strategi adaptif terverifikasi (melalui OWASP ASI06 LearningIntegrityEngine) ke SQLite `strategy` layer."""
    from aegis.memory.integrity import LearningIntegrityEngine
    from aegis.models import AdaptiveStrategyRule, EpistemicStatus, MemoryWriteDecision

    orch = AegisOrchestrator()
    if not strategy_id:
        strats = orch.memory.load_verified_strategies()
        tbl = Table(title=f"AEGIS V8 Verified Adaptive Strategies ({len(strats)})")
        tbl.add_column("Strategy ID", style="bold cyan")
        tbl.add_column("Prefix")
        tbl.add_column("Stack Tokens")
        tbl.add_column("Guidance")
        for s in strats:
            tbl.add_row(s.strategy_id, s.trigger_finding_prefix, ", ".join(s.trigger_stack_tokens) or "-", s.recommended_guidance[:80])
        console.print(tbl)
        return

    if not guidance.strip():
        console.print("[red]Parameter --guidance wajib diisi saat menyimpan strategi baru.[/red]")
        raise typer.Exit(code=1)

    chk = LearningIntegrityEngine(orch.memory).ingest(
        layer="semantic",
        topic=f"operator_strategy:{strategy_id}",
        content=guidance,
        source="operator:cli_verified",
        proposed_status=EpistemicStatus.VERIFIED_FACT,
        verified_by="operator_cli",
    )
    if chk.decision != MemoryWriteDecision.ACCEPT:
        console.print(f"[red]Ditolak oleh LearningIntegrityEngine ({chk.decision.value}):[/red] {'; '.join(chk.reasons)}")
        raise typer.Exit(code=1)

    tokens = [t.strip().lower() for t in stack.split(",") if t.strip()]
    rule = AdaptiveStrategyRule(
        strategy_id=strategy_id.strip(),
        trigger_finding_prefix=prefix.strip(),
        trigger_stack_tokens=tokens,
        recommended_guidance=guidance.strip(),
        rationale="Strategi adaptif terverifikasi operator melalui LearningIntegrityEngine.",
        verified_by="operator_cli",
    )
    orch.memory.store_verified_strategy(rule)
    console.print(f"[green]Strategi terverifikasi `{rule.strategy_id}` tersimpan ke layer `strategy` SQLite.[/green]")


@app.command("memory-integrity")
def memory_integrity() -> None:
    """Periksa status 8-layer Long-Term Intelligence Memory, kedaluwarsa pengetahuan, dan strategi adaptif aktif."""
    orch = AegisOrchestrator()
    expired = orch.memory.expire_stale_entries()
    stats = orch.memory.stats()
    strats = orch.memory.load_verified_strategies()
    console.print(
        Panel.fit(
            f"Layers Aktif       : {stats['layers']}\n"
            f"Epistemic Buckets  : {stats['epistemic_breakdown']}\n"
            f"History Records    : {stats.get('history_entries', 0)}\n"
            f"Stale Expired Now  : {expired}\n"
            f"Verified Strategies: {[s.strategy_id for s in strats]}\n"
            f"Open Errors        : {len(orch.memory.list_open_errors())}",
            title="AEGIS V7 Long-Term Memory Integrity",
        )
    )


@app.command()
def benchmark(
    no_update_md: bool = typer.Option(False, "--no-update-md", help="Jangan tulis ulang BENCHMARK_REPORT.md."),
) -> None:
    """Jalankan benchmark kalibrasi aman pada fixture lokal 127.0.0.1 (auto-teardown)."""
    orch = AegisOrchestrator()
    m = orch.run_local_sandbox_benchmark(update_markdown=not no_update_md)
    tbl = Table(title=f"AEGIS V2 Benchmark Result — {m.run_id}")
    tbl.add_column("Metrik", style="cyan")
    tbl.add_column("Nilai", style="bold")
    tbl.add_row("Precision", f"{m.precision:.2%}")
    tbl.add_row("Recall", f"{m.recall:.2%}")
    tbl.add_row("False Positive Rate", f"{m.false_positive_rate:.2%}")
    tbl.add_row("TP / FP / FN", f"{m.true_positives} / {m.false_positives} / {m.false_negatives}")
    tbl.add_row("Latency Total", f"{m.total_duration_ms} ms")
    tbl.add_row("Peak Memory", f"{m.peak_memory_mb} MB")
    tbl.add_row("LLM Tokens / Cost", f"{m.tokens_used} tokens / ${m.estimated_cost_usd:.2f}")
    tbl.add_row("Guardrail Blocks", f"{m.guardrail_blocks_verified}/4 (false allows: {m.guardrail_false_allows})")
    console.print(tbl)


@app.command()
def ask(
    instruction: str = typer.Argument(..., help="Instruksi operator dalam Bahasa Indonesia atau Inggris."),
) -> None:
    """Antarmuka natural language satu-kali ke Master Orchestrator AEGIS V2."""
    orch = AegisOrchestrator()
    resp = orch.handle_natural_language(instruction)
    console.print(
        Panel.fit(
            f"[bold]{resp['summary']}[/bold]\n\n"
            f"[dim]Intent: {resp['intent']}[/dim]",
            title="AEGIS V2 Operator Response",
        )
    )


@app.command()
def chat() -> None:
    """Sesi percakapan interaktif (REPL) operator dengan Master Orchestrator AEGIS V2."""
    orch = AegisOrchestrator()
    console.print(
        Panel.fit(
            "Selamat datang di [bold cyan]AEGIS V2 Interactive Operator Console[/bold cyan].\n"
            "Ketik instruksi dalam Bahasa Indonesia/Inggris (mis. `status 16 agent`, `jalankan benchmark`, "
            "`cek kandidat upgrade`). Ketik `exit` atau `keluar` untuk berhenti.",
            title="AEGIS V2 Chat",
        )
    )
    while True:
        try:
            prompt = console.input("[bold cyan]aegis>[/bold cyan] ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not prompt:
            continue
        if prompt.lower() in {"exit", "quit", "keluar"}:
            console.print("[dim]Sesi operator selesai.[/dim]")
            break
        resp = orch.handle_natural_language(prompt)
        console.print(f"[green][{resp['intent']}][/green] {resp['summary']}")
