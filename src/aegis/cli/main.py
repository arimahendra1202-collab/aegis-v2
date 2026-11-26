"""AEGIS V2 Command-Line & Conversational Operator Interface."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aegis import __version__
from aegis.models import AgentTask, AuthorizationContract, DataHandlingPolicy
from aegis.orchestration.engine import AegisOrchestrator

app = typer.Typer(
    name="aegis",
    help="AEGIS V2 — Autonomous Self-Improving Multi-Agent Defensive Security Intelligence CLI",
    no_args_is_help=True,
)
console = Console()


@app.command()
def status() -> None:
    """Tampilkan status sistem, 16 agent, registry, memori SQLite, dan integritas audit log."""
    orch = AegisOrchestrator()
    reg = orch.registry.summary()
    mem = orch.memory.stats()
    chain_ok, chain_n = orch.guardian.verify_audit_chain()

    console.print(
        Panel.fit(
            f"[bold cyan]PROJECT AEGIS V2[/bold cyan] v{__version__}\n"
            f"Agents Terdaftar : [bold]{len(orch.agents)}[/bold]\n"
            f"Capabilities     : [bold]{reg['capabilities_total']}[/bold] {reg['capabilities_by_status']}\n"
            f"Skills / Tools   : [bold]{reg['skills_total']}[/bold] skills | [bold]{reg['tools_total']}[/bold] tools\n"
            f"Memory SQLite    : {mem['layers']} | Lessons: {mem['lessons_learned']} | Benchmarks: {mem['benchmark_runs']}\n"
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
    online_osv: Annotated[bool, typer.Option("--online-osv", help="Aktifkan query OSV.dev live.")] = False,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("reports"),
) -> None:
    """Jalankan audit SAST offline + Supply Chain SCA lokal pada direktori terotorisasi."""
    orch = AegisOrchestrator()
    now = datetime.now(UTC)
    contract = AuthorizationContract(
        engagement_id=engagement_id,
        client_name=client_name,
        authorized_by=authorized_by,
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(hours=2),
        allowed_hosts=[],
        allowed_local_roots=[str(source_path.resolve())],
        allowed_methods=["sast", "sca"],
        data_handling=DataHandlingPolicy(allow_external_llm=False),
    )
    out = orch.run_audit_pipeline(
        contract, source_path=source_path.resolve(), output_dir=output_dir, online_osv=online_osv
    )
    console.print(
        Panel.fit(
            f"Engagement : [bold]{out['engagement_id']}[/bold]\n"
            f"Temuan     : [bold]{len(out['findings'])}[/bold]\n"
            f"Laporan    : {json.dumps(out['report_files'], indent=2)}",
            title="AEGIS V2 Local Audit Selesai",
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
    """Antarmuka natural language operator ke Master Orchestrator AEGIS V2."""
    orch = AegisOrchestrator()
    resp = orch.handle_natural_language(instruction)
    console.print(
        Panel.fit(
            f"[bold]{resp['summary']}[/bold]\n\n"
            f"[dim]Intent: {resp['intent']}[/dim]",
            title="AEGIS V2 Operator Response",
        )
    )
