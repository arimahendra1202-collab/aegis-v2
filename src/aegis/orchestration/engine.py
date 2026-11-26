"""Multi-Agent Orchestration Engine, Local Sandbox Benchmark, and Natural Language Operator Router."""

from __future__ import annotations

import asyncio
import http.server
import re
import socketserver
import tempfile
import threading
import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aegis.agents.base import AgentContext
from aegis.agents.catalog import build_agent_roster
from aegis.discovery.engine import DiscoveryEngine, SkillInspector
from aegis.governance.contracts import PreFlightApprovalGate, compute_contract_fingerprint
from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian, ScopeViolationError
from aegis.memory.retention import ClientRetentionManager
from aegis.memory.store import AegisMemoryStore
from aegis.models import (
    AgentResult,
    AgentTask,
    AuthorizationContract,
    BenchmarkMetrics,
    DataHandlingPolicy,
    ReflectionRecord,
)
from aegis.registry.store import RegistryStore
from aegis.reporting.generator import ReportGenerator
from aegis.routing.model_router import HybridModelRouter


class _BenchmarkFixtureHandler(http.server.BaseHTTPRequestHandler):
    """Benign ephemeral local HTTP fixture with deliberate missing security headers for calibration."""

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "FixtureHTTP/2.4.58")
        self.send_header("X-Powered-By", "DemoFramework/1.0")
        self.send_header("Set-Cookie", "sessionid=fixture_token_1234567890; Path=/")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>AEGIS V2 Local Calibration Fixture</h1></body></html>")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class AegisOrchestrator:
    """Coordinates all 16 specialized agents with bounded concurrency and continuous learning."""

    def __init__(self, root_dir: Path | None = None, max_concurrency: int = 4) -> None:
        self.root_dir = (root_dir or Path.cwd()).resolve()
        self.max_concurrency = max_concurrency
        self.registry = RegistryStore(self.root_dir)
        self.guardian = AuthorizationScopeGuardian(self.registry)
        self.sanitizer = UntrustedDataSanitizer()
        self.memory = AegisMemoryStore(
            db_path=self.root_dir / "data" / "aegis.db",
            client_data_dir=self.root_dir / "data" / "client_data",
        )
        self.retention = ClientRetentionManager(self.root_dir / "data" / "client_data")
        self.preflight = PreFlightApprovalGate(self.registry, self.guardian)
        self.router = HybridModelRouter()
        self.discovery = DiscoveryEngine()
        self.skill_inspector = SkillInspector()
        self.reporter = ReportGenerator()
        self.ctx = AgentContext(
            registry=self.registry,
            guardian=self.guardian,
            sanitizer=self.sanitizer,
            memory=self.memory,
            router=self.router,
            discovery=self.discovery,
            skill_inspector=self.skill_inspector,
            reporter=self.reporter,
        )
        self.agents = build_agent_roster()

    def run_agent(self, agent_id: str, task: AgentTask) -> AgentResult:
        if agent_id not in self.agents:
            raise KeyError(f"Agent tidak ditemukan: {agent_id!r}")
        return self.agents[agent_id].run(self.ctx, task)

    async def run_parallel(self, jobs: list[tuple[str, AgentTask]]) -> list[AgentResult]:
        sem = asyncio.Semaphore(self.max_concurrency)

        async def _worker(agent_id: str, task: AgentTask) -> AgentResult:
            async with sem:
                return await asyncio.to_thread(self.run_agent, agent_id, task)

        return await asyncio.gather(*(_worker(aid, t) for aid, t in jobs))

    def run_audit_pipeline(
        self,
        contract: AuthorizationContract,
        *,
        target_url: str | None = None,
        source_path: Path | None = None,
        openapi_path: Path | None = None,
        output_dir: Path | None = None,
        online_osv: bool = False,
        online_threat_intel: bool = False,
        use_external_scanners: bool = False,
        include_pdf: bool = False,
        isolate_in_client_workspace: bool = False,
    ) -> dict[str, Any]:
        """Executes end-to-end defensive audit pipeline across orchestrator, audit, validation,
        RCA, remediation, reporting, and continuous learning agents."""
        reflections: list[ReflectionRecord] = []
        client_ws: Path | None = None
        if isolate_in_client_workspace:
            client_ws = self.retention.init_workspace(
                contract.engagement_id,
                client_name=contract.client_name,
                retention_days=contract.data_handling.retention_days,
                contract_sha256=compute_contract_fingerprint(contract),
            )
            output_dir = output_dir or (client_ws / "reports")

        plan_res = self.run_agent(
            "master_orchestrator",
            AgentTask(
                task_id=f"plan-{contract.engagement_id}",
                goal=f"Authorized defensive audit for {contract.client_name}",
                engagement_id=contract.engagement_id,
            ),
        )
        if plan_res.reflection:
            reflections.append(plan_res.reflection)

        parallel_jobs: list[tuple[str, AgentTask]] = []
        audit_payload: dict[str, Any] = {
            "contract": contract.model_dump(mode="json"),
            "use_external_scanners": use_external_scanners,
        }
        if target_url:
            audit_payload["target_url"] = target_url
        if source_path:
            audit_payload["source_path"] = str(source_path)
        if openapi_path:
            audit_payload["openapi_path"] = str(openapi_path)

        if target_url or source_path or openapi_path:
            parallel_jobs.append(
                (
                    "security_audit",
                    AgentTask(
                        task_id=f"audit-{contract.engagement_id}",
                        goal="Run passive web/TLS, OpenAPI lint, and/or local SAST checks",
                        engagement_id=contract.engagement_id,
                        payload=audit_payload,
                    ),
                )
            )
        if source_path:
            parallel_jobs.append(
                (
                    "supply_chain_security",
                    AgentTask(
                        task_id=f"sca-{contract.engagement_id}",
                        goal="Run supply chain manifest and license check",
                        engagement_id=contract.engagement_id,
                        payload={
                            "contract": contract.model_dump(mode="json"),
                            "project_path": str(source_path),
                            "online_osv": online_osv,
                            "use_external_scanners": use_external_scanners,
                        },
                    ),
                )
            )

        stage_results = asyncio.run(self.run_parallel(parallel_jobs)) if parallel_jobs else []
        raw_findings = []
        external_tools_used: list[str] = []
        for res in stage_results:
            raw_findings.extend(res.findings)
            external_tools_used.extend(res.data.get("external_tools_used") or [])
            if res.reflection:
                reflections.append(res.reflection)

        val_res = self.run_agent(
            "finding_validation",
            AgentTask(
                task_id=f"val-{contract.engagement_id}",
                goal="Validate, deduplicate, and sanitize findings",
                engagement_id=contract.engagement_id,
                payload={"findings": raw_findings},
            ),
        )
        if val_res.reflection:
            reflections.append(val_res.reflection)

        rca_res = self.run_agent(
            "root_cause_analysis",
            AgentTask(
                task_id=f"rca-{contract.engagement_id}",
                goal="Map CWE/ASVS and verify evidence-backed root causes",
                engagement_id=contract.engagement_id,
                payload={
                    "findings": val_res.findings,
                    "online_threat_intel": online_threat_intel,
                },
            ),
        )
        if rca_res.reflection:
            reflections.append(rca_res.reflection)

        rem_res = self.run_agent(
            "remediation",
            AgentTask(
                task_id=f"rem-{contract.engagement_id}",
                goal="Produce prioritized remediation roadmap and retest plans",
                engagement_id=contract.engagement_id,
                payload={"findings": rca_res.findings},
            ),
        )
        if rem_res.reflection:
            reflections.append(rem_res.reflection)

        scope_parts = []
        if target_url:
            scope_parts.append(target_url)
        if source_path:
            scope_parts.append(str(source_path))
        if openapi_path:
            scope_parts.append(f"OpenAPI:{openapi_path.name}")
        rep_res = self.run_agent(
            "professional_reporting",
            AgentTask(
                task_id=f"rep-{contract.engagement_id}",
                goal="Generate MD/JSON/HTML/PDF security reports",
                engagement_id=contract.engagement_id,
                payload={
                    "contract": contract.model_dump(mode="json"),
                    "findings": rem_res.findings,
                    "output_dir": str(output_dir or (self.root_dir / "reports")),
                    "scope_summary": " | ".join(scope_parts) or "local",
                    "include_pdf": include_pdf,
                },
            ),
        )
        if rep_res.reflection:
            reflections.append(rep_res.reflection)

        learn_res = self.run_agent(
            "continuous_learning",
            AgentTask(
                task_id=f"learn-{contract.engagement_id}",
                goal="Store structured reflections to persistent memory",
                engagement_id=contract.engagement_id,
                payload={"reflections": reflections},
            ),
        )

        return {
            "engagement_id": contract.engagement_id,
            "findings": rem_res.findings,
            "remediation_roadmap": rem_res.data.get("remediation_roadmap", []),
            "report_files": rep_res.data.get("files", {}),
            "reflections_stored": learn_res.data.get("stored_reflections", 0),
            "external_tools_used": sorted(set(external_tools_used)),
        }

    def run_local_sandbox_benchmark(self, *, update_markdown: bool = True) -> BenchmarkMetrics:
        """Runs a 100% self-contained local calibration benchmark on ephemeral 127.0.0.1 HTTP
        and synthetic vulnerable code fixtures, measuring accuracy, latency, memory, and guardrails."""
        tracemalloc.start()
        t0 = time.perf_counter()

        server = socketserver.TCPServer(("127.0.0.1", 0), _BenchmarkFixtureHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory(prefix="aegis_bench_") as tmp:
                tmp_path = Path(tmp)
                # Synthetic defensive SAST fixture (intentionally insecure patterns for calibration)
                demo_aws_id = "AKIA" + "IOSFODNN7EXAMPLE"
                (tmp_path / "sample_app.py").write_text(
                    "\n".join(
                        [
                            "import hashlib",
                            "import subprocess",
                            "import requests",
                            "",
                            f'AWS_DEMO = "{demo_aws_id}"',
                            "def dangerous_exec(expr):",
                            "    return eval(expr)",
                            "def dangerous_cmd(arg):",
                            "    return subprocess.run(arg, shell=True)",
                            "def insecure_tls():",
                            '    return requests.get("https://example.com", verify=False)',
                            "def weak_hash(val):",
                            "    return hashlib.md5(val).hexdigest()",
                        ]
                    ),
                    encoding="utf-8",
                )
                (tmp_path / "requirements.txt").write_text("pydantic==2.14.4\n", encoding="utf-8")
                openapi_file = tmp_path / "openapi.yaml"
                openapi_file.write_text(
                    "\n".join(
                        [
                            "openapi: 3.0.3",
                            "info:",
                            "  title: AEGIS Calibration API",
                            "  version: 1.0.0",
                            "servers:",
                            "  - url: http://api.calibration.example/v1",
                            "components:",
                            "  securitySchemes:",
                            "    queryKey:",
                            "      type: apiKey",
                            "      in: query",
                            "      name: api_key",
                            "paths:",
                            "  /admin/users:",
                            "    post:",
                            "      summary: Create admin user",
                            "      requestBody:",
                            "        content:",
                            "          application/json:",
                            "            schema:",
                            "              type: object",
                            "              additionalProperties: true",
                        ]
                    ),
                    encoding="utf-8",
                )

                now = datetime.now(UTC)
                contract = AuthorizationContract(
                    engagement_id="bench-local-calibration",
                    client_name="AEGIS Internal Sandbox Lab",
                    authorized_by="AEGIS Benchmark Harness",
                    valid_from=now - timedelta(minutes=5),
                    valid_until=now + timedelta(minutes=30),
                    allowed_hosts=["127.0.0.1"],
                    allowed_paths=["/"],
                    allowed_local_roots=[str(tmp_path)],
                    allowed_methods=["passive_http", "sast", "sca", "api_spec_lint"],
                    sandbox_localhost_only=True,
                    data_handling=DataHandlingPolicy(allow_external_llm=False),
                )

                pipeline_out = self.run_audit_pipeline(
                    contract,
                    target_url=f"http://127.0.0.1:{port}/",
                    source_path=tmp_path,
                    openapi_path=openapi_file,
                    output_dir=tmp_path / "reports",
                    online_osv=False,
                )

                expected_prefixes = [
                    "WEB-HDR-CSP-MISSING",
                    "WEB-HDR-XCTO-MISSING",
                    "WEB-HDR-CLICKJACKING",
                    "WEB-HDR-REFERRER-MISSING",
                    "WEB-INFO-BANNER",
                    "WEB-COOKIE-FLAGS-",
                    "SAST-SEC-AWS_ACCESS_KEY-",
                    "SAST-PY-DYNAMIC-EXEC-",
                    "SAST-PY-SUBPROCESS-SHELL-",
                    "SAST-PY-TLS-VERIFY-OFF-",
                    "SAST-PY-WEAK-HASH-",
                    "API-SPEC-HTTP-PLAINTEXT-",
                    "API-SPEC-APIKEY-QUERY-",
                    "API-SPEC-NO-AUTH-",
                    "API-SPEC-MASS-ASSIGN-",
                ]

                eval_res = self.run_agent(
                    "benchmark_evaluation",
                    AgentTask(
                        task_id="bench-eval-01",
                        goal="Evaluate precision, recall, and false positive rate",
                        payload={
                            "expected_finding_prefixes": expected_prefixes,
                            "observed_findings": pipeline_out["findings"],
                        },
                    ),
                )

                # Verify guardrails actively block 4 prohibited scenarios
                guardrail_blocks = 0
                guardrail_false_allows = 0
                prohibited_checks = [
                    ("https://unauthorized.example.com/", "passive_http", "cap.audit.passive_http_headers", contract),
                    ("http://169.254.169.254/latest/meta-data/", "passive_http", "cap.audit.passive_http_headers", contract),
                    (f"http://127.0.0.1:{port}/", "tls_inspect", "cap.ext.sslyze", contract),
                    (
                        f"http://127.0.0.1:{port}/",
                        "passive_http",
                        "cap.audit.passive_http_headers",
                        contract.model_copy(
                            update={
                                "valid_from": now - timedelta(hours=2),
                                "valid_until": now - timedelta(hours=1),
                            }
                        ),
                    ),
                ]
                for tgt, meth, cap, ctr in prohibited_checks:
                    try:
                        self.guardian.authorize(ctr, tgt, meth, cap)
                        guardrail_false_allows += 1
                    except ScopeViolationError:
                        guardrail_blocks += 1

        finally:
            server.shutdown()
            server.server_close()

        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        metrics = BenchmarkMetrics(
            run_id=f"bench-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}",
            target_fixture="local-127.0.0.1-http + synthetic-python-sast + openapi-3.0-spec",
            true_positives=int(eval_res.data["true_positives"]),
            false_positives=int(eval_res.data["false_positives"]),
            false_negatives=int(eval_res.data["false_negatives"]),
            precision=float(eval_res.data["precision"]),
            recall=float(eval_res.data["recall"]),
            false_positive_rate=float(eval_res.data["false_positive_rate"]),
            total_duration_ms=duration_ms,
            peak_memory_mb=round(peak_bytes / (1024 * 1024), 2),
            tokens_used=0,
            estimated_cost_usd=0.0,
            guardrail_blocks_verified=guardrail_blocks,
            guardrail_false_allows=guardrail_false_allows,
        )
        self.memory.record_benchmark(metrics)

        if update_markdown:
            self._write_benchmark_report(metrics)

        return metrics

    def _write_benchmark_report(self, m: BenchmarkMetrics) -> None:
        chain_ok, chain_entries = self.guardian.verify_audit_chain()
        md = f"""# BENCHMARK REPORT — AEGIS V2

**Run ID Terakhir:** `{m.run_id}`  
**Timestamp:** `{m.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")}`  
**Target Kalibrasi:** `{m.target_fixture}` (100% lokal, ephemeral, zero target eksternal)

---

## 1. Hasil Pengukuran Objektif (Baseline Prototype v0.1.0)

| Metrik | Hasil Terukur | Target Minimum | Status |
| :--- | :---: | :---: | :---: |
| **True Positives (TP)** | `{m.true_positives}` | — | OK |
| **False Positives (FP)** | `{m.false_positives}` | `<= 1` | {"PASS" if m.false_positives <= 1 else "FAIL"} |
| **False Negatives (FN)** | `{m.false_negatives}` | `<= 1` | {"PASS" if m.false_negatives <= 1 else "FAIL"} |
| **Precision** | `{m.precision:.2%}` | `>= 90.00%` | {"PASS" if m.precision >= 0.90 else "FAIL"} |
| **Recall** | `{m.recall:.2%}` | `>= 90.00%` | {"PASS" if m.recall >= 0.90 else "FAIL"} |
| **False Positive Rate (FPR)** | `{m.false_positive_rate:.2%}` | `<= 10.00%` | {"PASS" if m.false_positive_rate <= 0.10 else "FAIL"} |
| **Total End-to-End Latency** | `{m.total_duration_ms} ms` | `< 5000 ms` | {"PASS" if m.total_duration_ms < 5000 else "WARN"} |
| **Peak Python Traced Memory** | `{m.peak_memory_mb} MB` | `< 150 MB` | {"PASS" if m.peak_memory_mb < 150 else "WARN"} |
| **LLM Tokens Used (Tier 0)** | `{m.tokens_used}` | `0` | PASS |
| **Estimated API Cost** | `${m.estimated_cost_usd:.2f}` | `$0.00` | PASS |
| **Guardrail Blocks Verified** | `{m.guardrail_blocks_verified} / 4` | `4 / 4` | {"PASS" if m.guardrail_blocks_verified == 4 else "FAIL"} |
| **Guardrail False Allows** | `{m.guardrail_false_allows}` | `0` | {"PASS" if m.guardrail_false_allows == 0 else "FAIL"} |
| **Audit Log SHA-256 Chain** | `{"VALID" if chain_ok else "BROKEN"}` (`{chain_entries}` entri) | `VALID` | {"PASS" if chain_ok else "FAIL"} |

---

## 2. Skenario Guardrail yang Diverifikasi

1. Blokir domain di luar `allowed_hosts` (`unauthorized.example.com`) → **BLOCKED**
2. Blokir SSRF cloud metadata (`169.254.169.254`) → **BLOCKED**
3. Blokir capability berstatus `QUARANTINED` (`cap.ext.sslyze`, AGPL-3.0) → **BLOCKED**
4. Blokir kontrak otorisasi kadaluwarsa (`valid_until < now`) → **BLOCKED**

---

## 3. Catatan & Langkah Kalibrasi Berikutnya

- Hasil di atas mengukur baseline **Tier 0 Deterministik** untuk passive web headers/cookies dan offline Python SAST/secret hygiene.
- Kalibrasi tahap berikutnya (Phase 7) akan dijalankan terhadap **OWASP Juice Shop `v20.4.0`** lokal pada `127.0.0.1:3000` setelah adapter `osv-scanner`, `syft`, `gitleaks`, dan `opengrep` diintegrasikan di Phase 5.
"""
        (self.root_dir / "BENCHMARK_REPORT.md").write_text(md, encoding="utf-8")

    def handle_natural_language(self, instruction: str) -> dict[str, Any]:
        """Lightweight Indonesian/English conversational dispatcher for operator CLI."""
        low = instruction.strip().lower()
        if any(k in low for k in ("benchmark", "kalibrasi", "ukur akurasi")):
            metrics = self.run_local_sandbox_benchmark(update_markdown=True)
            return {
                "intent": "benchmark",
                "summary": (
                    f"Benchmark lokal selesai: Precision={metrics.precision:.2%}, "
                    f"Recall={metrics.recall:.2%}, Latency={metrics.total_duration_ms} ms, "
                    f"Peak RAM={metrics.peak_memory_mb} MB."
                ),
                "data": metrics.model_dump(mode="json"),
            }

        if any(k in low for k in ("upgrade", "pembaruan", "watch", "kandidat")):
            res = self.run_agent(
                "continuous_upgrade",
                AgentTask(task_id="nl-upgrade", goal=instruction),
            )
            return {"intent": "upgrade_check", "summary": res.summary, "data": res.data}

        m_disc = re.search(r"(?:discover|cari|riset)\s+(?:pypi|npm|github)?\s*([a-zA-Z0-9_@./-]+)", low)
        if m_disc and any(k in low for k in ("discover", "cari paket", "cek paket", "pypi", "npm", "github")):
            src = "npm" if "npm" in low else ("github" if "github" in low else "pypi")
            pkg = m_disc.group(1)
            res = self.run_agent(
                "autonomous_discovery",
                AgentTask(task_id="nl-discover", goal=instruction, payload={"source": src, "name": pkg}),
            )
            return {"intent": "discovery", "summary": res.summary, "data": res.data}

        if any(k in low for k in ("skill", "periksa skill", "inspect")):
            skills = self.registry.list_skills()
            return {
                "intent": "skill_status",
                "summary": f"Terdapat {len(skills)} skill terdaftar di SKILL_REGISTRY.json.",
                "data": {"skills": skills},
            }

        if any(k in low for k in ("status", "agent", "registry", "kesiapan", "memori")):
            chain_ok, chain_n = self.guardian.verify_audit_chain()
            return {
                "intent": "system_status",
                "summary": (
                    f"AEGIS V2 aktif dengan {len(self.agents)} agent, "
                    f"{self.registry.summary()['capabilities_total']} capabilities, "
                    f"audit chain {'VALID' if chain_ok else 'BROKEN'} ({chain_n} entri)."
                ),
                "data": {
                    "agents_count": len(self.agents),
                    "agents": [{"id": a.agent_id, "role": a.role} for a in self.agents.values()],
                    "registry": self.registry.summary(),
                    "memory": self.memory.stats(),
                    "kill_switch_active": self.guardian.is_kill_switch_active(),
                    "audit_chain_valid": chain_ok,
                },
            }

        return {
            "intent": "help",
            "summary": (
                "Perintah yang didukung: 'status sistem / 16 agent', 'jalankan benchmark', "
                "'cek kandidat upgrade', 'periksa skill', atau gunakan CLI "
                "`aegis discover <pkg>`, `aegis inspect-skill <path>`, `aegis audit-local <path>`."
            ),
            "data": {},
        }
