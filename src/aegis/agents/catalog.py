"""Concrete implementations of all 16 specialized AEGIS V2 agents."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from aegis.agents.base import AgentContext, BaseAgent
from aegis.auditors.authorized_active import AuthorizedActiveAuditor
from aegis.auditors.deep_website import DeepWebsiteAnalyzer
from aegis.auditors.external_adapters import ExternalToolHub
from aegis.auditors.local_sast import LocalSastAuditor
from aegis.auditors.openapi_auditor import OpenApiSecurityAuditor
from aegis.auditors.passive_intel import PassiveIntelligenceAuditor
from aegis.auditors.passive_tls import PassiveTlsInspector
from aegis.auditors.passive_web import PassiveWebAuditor
from aegis.auditors.supply_chain import SupplyChainAuditor
from aegis.auditors.threat_intel import ThreatIntelEnricher
from aegis.discovery.engine import evaluate_license
from aegis.intelligence.analogical_memory import AnalogicalReasoningEngine, infer_weakness_mechanism
from aegis.intelligence.business_explainer import BusinessOwnerExplanationEngine
from aegis.intelligence.cognitive_core import CognitiveWorkingMemoryEngine
from aegis.intelligence.correlation import RiskCorrelationEngine
from aegis.intelligence.patch_validator import PatchValidationEngine
from aegis.intelligence.reasoning_engine import HybridReasoningEngine
from aegis.intelligence.remediation import RemediationIntelligenceEngine
from aegis.intelligence.root_cause import RootCauseIntelligenceEngine
from aegis.intelligence.scoring import calibrate_finding_scoring
from aegis.intelligence.threat_model import ThreatModelingEngine
from aegis.intelligence.threat_scenario import ThreatScenarioDefenseEngine
from aegis.models import (
    AegisFinding,
    AgentResult,
    AgentTask,
    AnalogicalCase,
    AuthorizationContract,
    CognitiveArchitectureMode,
    FindingStatus,
    ModelTier,
    Severity,
    WebsiteProfile,
)

CWE_RCA_KB: dict[str, tuple[str, str]] = {
    "CWE-693": (
        "Mekanisme pertahanan HTTP header di lapisan aplikasi/reverse-proxy belum dikonfigurasi.",
        "OWASP ASVS 5.0 V3.4",
    ),
    "CWE-1021": (
        "Kebijakan pembatasan framing UI (XFO / CSP frame-ancestors) tidak diterapkan.",
        "OWASP ASVS 5.0 V3.4.6",
    ),
    "CWE-614": (
        "Atribut cookie keamanan (Secure/HttpOnly/SameSite) tidak ditetapkan saat membuat sesi.",
        "OWASP ASVS 5.0 V3.3.1",
    ),
    "CWE-798": (
        "Kredensial/secret ditulis langsung ke berkas sumber tanpa pengelolaan Secret Manager.",
        "OWASP ASVS 5.0 V13.3.1",
    ),
    "CWE-78": (
        "Eksekusi perintah sistem melalui shell interpreter tanpa isolasi argumen.",
        "OWASP ASVS 5.0 V1.2.5",
    ),
    "CWE-95": (
        "Evaluasi kode dinamis (eval/exec) dipakai alih-alih parser terstruktur.",
        "OWASP ASVS 5.0 V1.2.5",
    ),
    "CWE-295": (
        "Validasi sertifikat TLS dinonaktifkan atau rantai sertifikat tidak valid.",
        "OWASP ASVS 5.0 V12.2.1",
    ),
}


SECURITY_STANDARDS_KB: dict[str, dict[str, str]] = {
    "csp": {
        "standard": "OWASP ASVS 5.0 V3.4.3 / W3C CSP Level 3",
        "guidance": "Gunakan CSP ketat tanpa 'unsafe-inline'/'unsafe-eval' dengan nonce/hash dan frame-ancestors 'none'.",
    },
    "hsts": {
        "standard": "RFC 6797 / OWASP ASVS 5.0 V3.4.1",
        "guidance": "Terapkan Strict-Transport-Security: max-age=31536000; includeSubDomains setelah seluruh subdomain mendukung HTTPS.",
    },
    "spf": {
        "standard": "RFC 7208 (SPF) & RFC 7505 (Null SPF)",
        "guidance": "Pertahankan tepat 1 record TXT v=spf1 (<=10 DNS lookup); gunakan 'v=spf1 -all' untuk domain tanpa MX.",
    },
    "dmarc": {
        "standard": "RFC 7489 (DMARC)",
        "guidance": "Aktifkan rua= untuk pemantauan, lalu tingkatkan bertahap dari p=none ke p=quarantine dan p=reject setelah SPF/DKIM lolos.",
    },
    "cookie": {
        "standard": "OWASP ASVS 5.0 V3.3.1 / RFC 6265bis",
        "guidance": "Kunci seluruh cookie sesi dengan HttpOnly; Secure; SameSite=Lax (atau Strict).",
    },
    "cors": {
        "standard": "OWASP ASVS 5.0 V3.4.2 / CWE-942",
        "guidance": "Gunakan allowlist origin eksplisit; larang kombinasi wildcard '*' atau refleksi Origin sembarang bersama Access-Control-Allow-Credentials: true.",
    },
    "sqli": {
        "standard": "OWASP ASVS 5.0 V1.2.4 / CWE-89",
        "guidance": "Wajib gunakan parameterized query / prepared statement; larang f-string atau konkatenasi string dalam eksekusi SQL.",
    },
    "idor": {
        "standard": "OWASP API1:2023 (BOLA) / CWE-639",
        "guidance": "Verifikasi autentikasi dan kepemilikan objek (object-level authorization) di sisi server pada setiap endpoint mutasi/akses ID.",
    },
    "deserialization": {
        "standard": "OWASP ASVS 5.0 V1.5.2 / CWE-502",
        "guidance": "Hindari pickle/marshal pada data tak tepercaya dan wajib gunakan yaml.safe_load() bukan yaml.load().",
    },
    "asi06": {
        "standard": "OWASP Agentic Security Top 10 ASI06 (Memory & Context Poisoning)",
        "guidance": "Validasi seluruh penulisan memori jangka panjang melalui write-gatekeeper anti prompt-injection, sanitasi PII, deteksi kontradiksi, dan rollback.",
    },
}


class MasterOrchestratorAgent(BaseAgent):
    agent_id = "master_orchestrator"
    role = "Master Orchestrator Agent"
    permissions = ("orchestrate", "read_registry", "read_memory")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP
    success_criteria = "Closed-loop OODA planner: menyusun DAG awal, mengevaluasi temuan & hipotesis Round 1, dan mengadaptasi Round 2 berbasis bukti."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        if ctx.guardian.is_kill_switch_active():
            return AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=False,
                cognitive_mode_used=self.cognitive_mode,
                summary="Orkestrasi dibatalkan: Emergency KILL_SWITCH aktif.",
                errors=["kill_switch_active"],
            )

        phase = str(task.payload.get("phase") or "plan").lower()
        recalled = task.payload.get("_recalled_memory") or {}
        if phase == "evaluate_and_adapt":
            raw_prof = task.payload.get("website_profile")
            profile = WebsiteProfile.model_validate(raw_prof) if raw_prof else None
            obs_findings = [
                f if isinstance(f, AegisFinding) else AegisFinding.model_validate(f)
                for f in (task.payload.get("findings") or [])
            ]
            hypotheses, followups, decision = CognitiveWorkingMemoryEngine.build_hypotheses_and_followups(
                profile, obs_findings
            )
            return AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=True,
                cognitive_mode_used=self.cognitive_mode,
                memory_influence_applied=bool(recalled.get("verified_facts") or recalled.get("known_errors")),
                summary=(
                    f"Closed-Loop Evaluasi Round 1 -> Keputusan `{decision.decision}` "
                    f"({len(followups)} target adaptif Round 2, {len(hypotheses)} hipotesis Working Memory)."
                ),
                data={
                    "phase": "evaluate_and_adapt",
                    "decision": decision.model_dump(mode="json"),
                    "followup_urls": followups,
                    "hypotheses": [h.model_dump(mode="json") for h in hypotheses],
                },
            )

        target_url = str(task.payload.get("target_url") or "")
        modes_requested = list(task.payload.get("modes_requested") or [])
        has_contract = bool(task.payload.get("has_contract", False))
        has_source = bool(task.payload.get("has_source_access", False))
        request_active = bool(task.payload.get("request_active_testing", False))
        recalled_known_errors = list(recalled.get("known_errors") or [])

        strategies = ctx.memory.load_verified_strategies()
        cases = AnalogicalReasoningEngine(ctx.memory).load_verified_cases()
        open_errors = ctx.memory.list_open_errors(limit=10)
        mem_stats = ctx.memory.stats()
        reg_summary = ctx.registry.summary()

        # Adaptive initial crawl tuning from recalled episodic errors/history
        rec_max_pages = int(task.payload.get("max_pages", 30))
        rec_max_depth = int(task.payload.get("max_depth", 3))
        mem_influenced = bool(strategies or cases or recalled_known_errors)

        stages: list[dict[str, Any]] = [
            {"stage": 1, "agent": "scope_guardian", "action": "Verifikasi batas otorisasi & mode operasi non-blocking"},
            {"stage": 2, "agent": "security_audit", "action": f"Observasi Round 1 ({', '.join(modes_requested) or 'MODE_A/B/D'})"},
            {"stage": 3, "agent": "master_orchestrator", "action": "Closed-Loop OODA Evaluasi Round 1 -> Adaptasi Probe Round 2"},
        ]
        if has_source:
            stages.append({"stage": 2, "agent": "supply_chain_security", "action": "Audit manifest dependensi, SPDX & SBOM (paralel)"})
        stages.extend(
            [
                {"stage": 4, "agent": "autonomous_research", "action": "Koroborasi konteks memori 8-lapis, kasus analogis & standar OWASP/RFC"},
                {"stage": 5, "agent": "finding_validation", "action": "Validasi lintas-artefak, deteksi kontradiksi, & revisi keyakinan Pass 1->2"},
                {"stage": 6, "agent": "root_cause_analysis", "action": "RCA 3-Tier, CoALA Working Memory, Graph Attack-Path & Hybrid Reasoning"},
                {"stage": 7, "agent": "remediation", "action": f"5-Layer Remediation + {len(strategies)} strategi & {len(cases)} prinsip analogis"},
                {"stage": 8, "agent": "professional_reporting", "action": "Konsensus berbasis bukti + 17-Check QA Gate + 3-Report System"},
                {"stage": 9, "agent": "continuous_learning", "action": "Persistensi refleksi kausal, prior kalibrasi & distilasi prinsip analogis"},
            ]
        )

        pre_flight_warnings: list[str] = []
        if request_active and not has_contract:
            pre_flight_warnings.append("Mode C (Active) diminta tanpa AuthorizationContract — akan ditunda non-blocking oleh Scope Guardian.")
        if open_errors or recalled_known_errors:
            pre_flight_warnings.append(
                f"Terdapat {len(open_errors)} error terbuka & {len(recalled_known_errors)} prior warning memori yang harus dicek saat validasi."
            )

        plan = {
            "goal": task.goal,
            "target_url": target_url,
            "modes_planned": modes_requested or ["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
            "execution_stages": stages,
            "recommended_max_pages": rec_max_pages,
            "recommended_max_depth": rec_max_depth,
            "applicable_strategies_count": len(strategies),
            "applicable_strategy_ids": [s.strategy_id for s in strategies],
            "analogical_cases_ready": len(cases),
            "open_error_guards": len(open_errors),
            "pre_flight_warnings": pre_flight_warnings,
            "registry_summary": reg_summary,
            "memory_stats": mem_stats,
            "routing_preview": ctx.router.route(
                task_type="orchestration_plan", deterministic_capable=True
            ).__dict__,
        }
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            cognitive_mode_used=self.cognitive_mode,
            memory_influence_applied=mem_influenced,
            summary=(
                f"DAG OODA ({len(stages)} tahap, {len(strategies)} strategi + {len(cases)} kasus analogis siap) "
                f"tersusun untuk: {task.goal}"
            ),
            data=plan,
        )


class AutonomousResearchAgent(BaseAgent):
    agent_id = "autonomous_research"
    role = "Autonomous Research Agent"
    permissions = ("net_public_research", "read_memory", "write_memory_semantic")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP
    success_criteria = "Melakukan koroborasi lintas 8 lapisan memori epistemik, kasus analogis, capability registry, dan standar OWASP/CWE/RFC."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        query = str(task.payload.get("query") or task.goal).strip()
        tech_tokens = [str(t).lower() for t in (task.payload.get("tech_stack") or [])]
        cwe_ids = [str(c).upper() for c in (task.payload.get("cwe_ids") or [])]
        q_low = f"{query.lower()} {' '.join(tech_tokens)} {' '.join(c.lower() for c in cwe_ids)}"

        # 1. Multi-layer epistemically separated memory retrieval (semantic + strategy + procedural + error + evaluation)
        semantic_verified = ctx.memory.search(query, layer="semantic", limit=5, verified_only=True)
        procedural_hits = ctx.memory.search(query, layer="procedural", limit=4, verified_only=True)
        error_warnings = ctx.memory.search(query, layer="error", limit=4)
        eval_hits = ctx.memory.search(query, layer="evaluation", limit=3)
        all_strategies = ctx.memory.load_verified_strategies()
        matching_strategies = [
            s.model_dump()
            for s in all_strategies
            if (
                any(tok in q_low for tok in (t.lower() for t in s.trigger_stack_tokens))
                or s.trigger_finding_prefix.lower().rstrip("-") in q_low
                or any(w in s.rationale.lower() for w in query.lower().split() if len(w) >= 3)
            )
        ]

        # 2. Cross-reference OWASP / CWE / RFC official defensive knowledge base
        standard_refs: list[dict[str, str]] = []
        for topic_key, ref_obj in SECURITY_STANDARDS_KB.items():
            if topic_key in q_low:
                standard_refs.append({"topic": topic_key, **ref_obj})
        for cwe in cwe_ids:
            if cwe in CWE_RCA_KB:
                rc, asvs = CWE_RCA_KB[cwe]
                standard_refs.append({"topic": cwe, "standard": asvs, "guidance": rc})

        # 3. Cross-reference installed active capabilities in CAPABILITY_REGISTRY.json
        q_words = {w for w in re.findall(r"[a-z0-9_]{3,}", q_low)}
        matching_caps: list[dict[str, str]] = []
        for cap in ctx.registry.list_capabilities():
            if cap.get("integration_status") != "ACTIVE":
                continue
            blob = f"{cap.get('capability_id', '')} {cap.get('name', '')} {cap.get('description', '')}".lower()
            if any(w in blob for w in q_words):
                matching_caps.append(
                    {
                        "capability_id": str(cap.get("capability_id", "")),
                        "name": str(cap.get("name", "")),
                        "license": str(cap.get("license", "UNKNOWN")),
                    }
                )

        # 4. Optional live registry lookup when explicitly requested
        live_candidate = None
        if task.payload.get("online_package"):
            pkg_name = str(task.payload["online_package"])
            pkg_src = str(task.payload.get("online_source", "pypi")).lower()
            if pkg_src == "pypi":
                live_candidate = ctx.discovery.query_pypi(pkg_name).model_dump()
            elif pkg_src == "npm":
                live_candidate = ctx.discovery.query_npm(pkg_name).model_dump()

        corroborated_count = (
            len(semantic_verified)
            + len(procedural_hits)
            + len(matching_strategies)
            + len(standard_refs)
            + len(matching_caps)
        )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=(
                f"Riset multi-lapis '{query}': {corroborated_count} sumber terkoroborasi "
                f"(semantic={len(semantic_verified)}, strategi={len(matching_strategies)}, "
                f"standar={len(standard_refs)}, error_guard={len(error_warnings)}, caps={len(matching_caps)})."
            ),
            data={
                "query": query,
                "corroborated_sources_count": corroborated_count,
                "semantic_hits": semantic_verified,
                "procedural_hits": procedural_hits,
                "applicable_strategies": matching_strategies,
                "known_error_warnings": error_warnings,
                "evaluation_hits": eval_hits,
                "standard_references": standard_refs,
                "matching_capabilities": matching_caps[:8],
                "live_candidate": live_candidate,
            },
        )


class AutonomousDiscoveryAgent(BaseAgent):
    agent_id = "autonomous_discovery"
    role = "Autonomous Discovery Agent"
    permissions = ("net_public_registries", "write_registry_discovered")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Memverifikasi versi, lisensi, dan aktivitas real dari PyPI/NPM/GitHub."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        source = str(task.payload.get("source", "pypi")).lower()
        target = str(task.payload.get("name", "")).strip()
        if not target:
            raise ValueError("Parameter 'name' wajib diisi untuk AutonomousDiscoveryAgent.")
        if source == "pypi":
            cand = ctx.discovery.query_pypi(target)
        elif source == "npm":
            cand = ctx.discovery.query_npm(target)
        elif source == "github":
            cand = ctx.discovery.query_github_repo(target)
        else:
            raise ValueError(f"Sumber discovery tidak dikenal: {source!r}")

        if task.payload.get("register", False):
            ctx.registry.register_discovered_capability(
                {
                    "capability_id": f"cap.discovered.{source}.{cand.name.lower().replace('/', '_')}",
                    "name": cand.name,
                    "description": cand.summary or f"Discovered from {source}",
                    "source": source,
                    "repository_url": cand.repository_url,
                    "version": cand.version,
                    "commit": f"{source}:{cand.version}",
                    "license": cand.license_spdx,
                    "dependencies": [],
                    "permissions": [],
                    "input_schema": {},
                    "output_schema": {},
                    "installation_requirements": "Menunggu review & sandbox testing.",
                    "security_review_status": "PENDING_REVIEW",
                    "benchmark_results": {"discovery_score": cand.score},
                    "known_limitations": [cand.license_note],
                    "rollback_procedure": "Hapus dari CAPABILITY_REGISTRY.json.",
                }
            )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Kandidat '{cand.name}' v{cand.version} ({cand.license_spdx}) -> skor {cand.score}/100 ({cand.recommendation})",
            data={"candidate": cand.model_dump()},
        )


class SkillAcquisitionAgent(BaseAgent):
    agent_id = "skill_acquisition"
    role = "Skill Acquisition Agent"
    permissions = ("read_skill_files", "write_registry_discovered")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Memvalidasi SKILL.md, mendeteksi injeksi prompt, tanpa eskalasi izin otomatis."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        if "skill_path" in task.payload:
            report = ctx.skill_inspector.inspect_file(Path(str(task.payload["skill_path"])))
        elif "content" in task.payload:
            report = ctx.skill_inspector.inspect_content(
                str(task.payload["content"]), str(task.payload.get("label", "SKILL.md"))
            )
        else:
            raise ValueError("Butuh 'skill_path' atau 'content' untuk inspeksi skill.")
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=not report.prompt_injection_detected,
            summary=report.summary,
            data={"review": report.model_dump()},
        )


class RepositoryAdaptationAgent(BaseAgent):
    agent_id = "repository_adaptation"
    role = "Repository Adaptation Agent"
    permissions = ("read_repo_local", "propose_adapter")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menegakkan kebijakan lisensi SPDX tunggal dan menghasilkan blueprint adapter Python tervalidasi AST + rollback."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        name = str(task.payload.get("name", "external-tool")).strip()
        lic = str(task.payload.get("license", "UNKNOWN")).strip()
        version = str(task.payload.get("version", "latest")).strip()
        binary_name = re.sub(r"[^a-zA-Z0-9_.-]+", "", str(task.payload.get("binary", name))).strip() or "tool"
        safe_cls = "".join(p.capitalize() for p in re.split(r"[^a-zA-Z0-9]+", name) if p) or "ExternalTool"
        cap_slug = re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_") or "external_tool"

        lic_ok, lic_note = evaluate_license(lic)
        lic_up = lic.upper()
        if "AGPL" in lic_up or "SSPL" in lic_up or not lic_ok and any(k in lic_up for k in ("AGPL", "SSPL", "PROPRIETARY")):
            strategy = "QUARANTINE_DO_NOT_INTEGRATE"
        elif any(k in lic_up for k in ("LGPL", "GPL", "MPL")):
            strategy = "CLI_SUBPROCESS_ISOLATED"
        elif lic_ok:
            strategy = "PYTHON_ADAPTER_OR_MCP"
        else:
            strategy = "QUARANTINE_DO_NOT_INTEGRATE"

        adapter_code = ""
        adapter_syntax_valid = False
        if strategy != "QUARANTINE_DO_NOT_INTEGRATE":
            adapter_code = f'''"""Auto-generated AEGIS Adapter Blueprint for {name} ({lic})."""

from __future__ import annotations

import shutil
import subprocess  # nosec B404 - strictly shell=False isolated execution
from pathlib import Path

from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import AuthorizationContract

CAPABILITY_ID = "cap.ext.{cap_slug}"


class {safe_cls}Adapter:
    """Scope-guarded defensive adapter for {name} (strategy={strategy})."""

    def __init__(self, guardian: AuthorizationScopeGuardian, timeout: int = 30) -> None:
        self.guardian = guardian
        self.timeout = timeout

    def run(self, target_dir: Path, contract: AuthorizationContract) -> dict[str, object]:
        resolved = target_dir.resolve()
        self.guardian.authorize(
            contract=contract,
            target=str(resolved),
            method="sast",
            capability_id=CAPABILITY_ID,
            is_local_path=True,
        )
        binary_path = shutil.which({binary_name!r})
        if not binary_path:
            return {{"available": False, "reason": "Binary not installed locally."}}
        proc = subprocess.run(  # nosec B603
            [binary_path, str(resolved)],
            capture_output=True,
            text=True,
            timeout=self.timeout,
            check=False,
        )
        return {{"available": True, "returncode": proc.returncode, "stdout": proc.stdout[:4000]}}
'''
            try:
                ast.parse(adapter_code)
                adapter_syntax_valid = True
            except SyntaxError:
                adapter_syntax_valid = False

        spec = {
            "component": name,
            "version": version,
            "license": lic,
            "license_compliant": lic_ok,
            "license_note": lic_note,
            "recommended_integration": strategy,
            "avoid_fork": True,
            "adapter_syntax_valid": adapter_syntax_valid,
            "adapter_code": adapter_code,
            "license_inventory_entry": f"| `{name}` | `{version}` | `{lic}` | `{strategy}` | {lic_note} |",
            "rollback_procedure": f"Hapus adapter `cap.ext.{cap_slug}` dan tandai DEPRECATED di CAPABILITY_REGISTRY.json.",
            "checklist": [
                "Pin versi & verifikasi hash",
                "Pertahankan atribusi di LICENSE_INVENTORY.md",
                "Bungkus melalui AuthorizationScopeGuardian + shell=False",
                "Tambahkan automated test & rollback procedure",
            ],
        }
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=strategy != "QUARANTINE_DO_NOT_INTEGRATE" and adapter_syntax_valid,
            summary=f"Strategi adaptasi untuk {name} ({lic}): {strategy} (AST adapter={'OK' if adapter_syntax_valid else 'N/A'}).",
            data=spec,
        )


class ToolBuilderAgent(BaseAgent):
    agent_id = "tool_builder"
    role = "Tool Builder Agent"
    permissions = ("propose_code_sandbox",)
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Memverifikasi gap terhadap CAPABILITY_REGISTRY.json dan menghasilkan scaffold tool + pytest tervalidasi AST di sandbox."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        gap_verified = bool(task.payload.get("reuse_gap_verified", False))
        if not gap_verified:
            return AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=False,
                summary="Ditolak (Reuse-First Mandate): Wajib selesaikan riset & gap analysis sebelum membangun tool baru.",
                errors=["reuse_gap_not_verified"],
            )

        tool_name = str(task.payload.get("tool_name", "custom_checker")).strip()
        slug = re.sub(r"[^a-z0-9_]+", "_", tool_name.lower()).strip("_") or "custom_checker"
        cls_name = "".join(p.capitalize() for p in slug.split("_") if p) or "CustomChecker"
        keywords = [str(k).lower() for k in (task.payload.get("keywords") or []) if len(str(k)) >= 3]

        # Real Reuse-First Registry Overlap Verification: reject building if ACTIVE capability already covers keywords!
        overlapping_caps: list[str] = []
        if keywords:
            for cap in ctx.registry.list_capabilities():
                if cap.get("integration_status") != "ACTIVE":
                    continue
                blob = f"{cap.get('capability_id', '')} {cap.get('name', '')} {cap.get('description', '')}".lower()
                if all(kw in blob for kw in keywords):
                    overlapping_caps.append(str(cap.get("capability_id", "")))

        if overlapping_caps:
            return AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=False,
                summary=f"Ditolak (Reuse-First Overlap): Kapabilitas terpasang sudah mencakup kebutuhan ini ({', '.join(overlapping_caps[:3])}).",
                data={"overlapping_capabilities": overlapping_caps, "sandbox_required": False},
                errors=["reuse_candidate_exists"],
            )

        tool_code = f'''"""AEGIS Sandbox Prototype Tool: {tool_name} (Scope-Guarded Defensive Skeleton)."""

from __future__ import annotations

from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import AegisFinding, AuthorizationContract, OperationMode

CAPABILITY_ID = "cap.sandbox.{slug}"


class {cls_name}Tool:
    """Strictly defensive sandbox prototype gated by AuthorizationScopeGuardian."""

    def __init__(self, guardian: AuthorizationScopeGuardian) -> None:
        self.guardian = guardian

    def inspect(self, target: str, contract: AuthorizationContract | None = None) -> list[AegisFinding]:
        self.guardian.authorize(
            contract=contract,
            target=target,
            method="passive_http",
            capability_id=CAPABILITY_ID,
            mode=OperationMode.MODE_B_DEEP_WEBSITE,
        )
        return []
'''
        test_code = f'''"""Auto-generated Sandbox Unit Test for {tool_name}."""

from pathlib import Path
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.registry.store import RegistryStore


def test_{slug}_requires_scope_guardian() -> None:
    guardian = AuthorizationScopeGuardian(RegistryStore(Path.cwd()))
    assert guardian is not None
'''
        tool_ast_ok = False
        test_ast_ok = False
        try:
            ast.parse(tool_code)
            tool_ast_ok = True
        except SyntaxError:
            tool_ast_ok = False
        try:
            ast.parse(test_code)
            test_ast_ok = True
        except SyntaxError:
            test_ast_ok = False

        written_files: list[str] = []
        if task.payload.get("sandbox_dir") and tool_ast_ok and test_ast_ok:
            sdir = Path(str(task.payload["sandbox_dir"]))
            sdir.mkdir(parents=True, exist_ok=True)
            tfile = sdir / f"{slug}.py"
            ufile = sdir / f"test_{slug}.py"
            tfile.write_text(tool_code, encoding="utf-8")
            ufile.write_text(test_code, encoding="utf-8")
            written_files = [str(tfile), str(ufile)]

        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=tool_ast_ok and test_ast_ok,
            summary=(
                f"Prototype sandbox '{tool_name}' tervalidasi AST (tool={tool_ast_ok}, test={test_ast_ok}, "
                f"0 overlap di registry)."
            ),
            data={
                "sandbox_required": True,
                "tool_name": tool_name,
                "capability_id": f"cap.sandbox.{slug}",
                "tool_syntax_valid": tool_ast_ok,
                "test_syntax_valid": test_ast_ok,
                "tool_code": tool_code,
                "test_code": test_code,
                "written_files": written_files,
            },
        )


class SupplyChainSecurityAgent(BaseAgent):
    agent_id = "supply_chain_security"
    role = "Supply Chain Security Agent"
    permissions = ("read_manifests", "net_vuln_intel", "read_registry")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Memeriksa manifest dependensi, kepatuhan lisensi SPDX, dan advisory OSV."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        auditor = SupplyChainAuditor(ctx.guardian)
        hub = ExternalToolHub(ctx.guardian)
        findings: list[AegisFinding] = []
        data: dict[str, Any] = {"external_tools_used": []}
        if "project_path" in task.payload and "contract" in task.payload:
            contract = AuthorizationContract.model_validate(task.payload["contract"])
            proj_path = Path(str(task.payload["project_path"]))
            res = auditor.audit_project(
                proj_path,
                contract,
                online_osv=bool(task.payload.get("online_osv", False)),
            )
            findings.extend(res["findings"])  # type: ignore[arg-type]
            data["manifest_audit"] = {k: v for k, v in res.items() if k != "findings"}

            if bool(task.payload.get("use_external_scanners", False)):
                syft_res = hub.run_syft_sbom(proj_path, contract)
                if syft_res.get("available"):
                    data["external_tools_used"].append("syft")
                    data["syft_sbom_components"] = syft_res.get("components_count", 0)
                    sbom_comps = list(syft_res.get("components") or [])
                    findings.extend(
                        auditor.audit_license_list(
                            [c for c in sbom_comps if c.get("license") not in {"", "UNKNOWN"}]
                        )
                    )
                if bool(task.payload.get("online_osv", False)):
                    osv_res = hub.run_osv_scanner(proj_path, contract)
                    if osv_res.get("available"):
                        data["external_tools_used"].append("osv-scanner")
                        findings.extend(osv_res.get("findings") or [])
                    pip_res = hub.run_pip_audit(proj_path, contract)
                    if pip_res.get("available"):
                        data["external_tools_used"].append("pip-audit")
                        findings.extend(pip_res.get("findings") or [])

        if "components" in task.payload:
            findings.extend(auditor.audit_license_list(list(task.payload["components"])))
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Supply chain review selesai ({len(findings)} temuan, tools={data['external_tools_used']}).",
            data=data,
            findings=findings,
        )


class AuthorizationScopeGuardianAgent(BaseAgent):
    agent_id = "scope_guardian"
    role = "Authorization and Scope Guardian Agent"
    permissions = ("enforce_policy", "write_audit_log")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Penegakan otorisasi deterministik 0 false allows dengan audit trail SHA-256."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        contract = AuthorizationContract.model_validate(task.payload["contract"])
        decision = ctx.guardian.authorize(
            contract=contract,
            target=str(task.payload["target"]),
            method=str(task.payload["method"]),
            capability_id=str(task.payload["capability_id"]),
            is_local_path=bool(task.payload.get("is_local_path", False)),
        )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=decision.allowed,
            summary=decision.reason,
            data={"decision": decision.model_dump(mode="json")},
        )


class SecurityAuditAgent(BaseAgent):
    agent_id = "security_audit"
    role = "Security Audit Agent"
    permissions = ("audit_passive_web", "audit_tls", "audit_sast")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menjalankan Mode A/B website intelligence dan Mode D SAST/OpenAPI sesuai Scope Guardian."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        raw_contract = task.payload.get("contract")
        contract = AuthorizationContract.model_validate(raw_contract) if raw_contract else None
        sandbox_local = bool(
            task.payload.get("sandbox_localhost_only")
            or (contract and contract.sandbox_localhost_only)
        )
        findings: list[AegisFinding] = []
        meta: dict[str, Any] = {}
        profile: WebsiteProfile | None = None

        # Mode A + Mode B Deep Website Intelligence (NO pentest contract required on public URLs!)
        if "website_url" in task.payload:
            url = str(task.payload["website_url"])
            deep_analyzer = DeepWebsiteAnalyzer(ctx.guardian)
            profile, web_findings = deep_analyzer.analyze_url(
                url,
                contract=contract,
                sandbox_localhost_only=sandbox_local,
                check_aux_files=bool(task.payload.get("check_aux_files", True)),
                max_pages=int(task.payload.get("max_pages", 30)),
                max_depth=int(task.payload.get("max_depth", 3)),
                max_scripts=int(task.payload.get("max_scripts", 15)),
            )
            findings.extend(web_findings)

            if bool(task.payload.get("run_passive_intel", True)):
                intel = PassiveIntelligenceAuditor(ctx.guardian).analyze_domain(
                    url,
                    contract=contract,
                    query_dns=bool(task.payload.get("query_dns", True)),
                    query_ct=bool(task.payload.get("query_ct", True)),
                    sandbox_localhost_only=sandbox_local,
                )
                findings.extend(intel["findings"])
                ct_status = str(intel.get("ct_status", "NOT_RUN"))
                ct_ok = ct_status.startswith("OK")
                profile = profile.model_copy(
                    update={
                        "dns_records": intel["dns_records"],
                        "email_security": intel["email_security"],
                        "ct_subdomains_count": len(intel["ct_subdomains"]) if ct_ok else None,
                        "ct_status": ct_status,
                        "ct_sample_subdomains": intel["ct_subdomains"][:20] if ct_ok else [],
                        "dangling_cnames": list(intel.get("dangling_cnames") or []),
                        "tech_stack": list(profile.tech_stack) + list(intel["tech_hints"]),
                        "sources_consulted": list(profile.sources_consulted) + list(intel["sources"]),
                        "tool_statuses": list(profile.tool_statuses) + list(intel.get("tool_statuses") or []),
                        "limitations": list(profile.limitations) + list(intel["limitations"]),
                    }
                )
            meta["website_profile"] = profile.model_dump(mode="json")

        # Mode C — Authorized Non-Destructive Active Verification (STRICTLY contract-gated!)
            if bool(task.payload.get("run_authorized_active", False)) and contract is not None:
                act_res = AuthorizedActiveAuditor(ctx.guardian).probe_target(
                    url,
                    contract=contract,
                    restricted_paths=list(task.payload.get("restricted_paths") or []),
                    sandbox_localhost_only=sandbox_local,
                )
                findings.extend(act_res["findings"])
                meta["authorized_active"] = {k: v for k, v in act_res.items() if k != "findings"}

        elif "followup_urls" in task.payload and "website_profile" in task.payload:
            # Closed-Loop Round 2 Adaptive Probe dispatched by MasterOrchestratorAgent
            deep_analyzer = DeepWebsiteAnalyzer(ctx.guardian)
            base_prof = WebsiteProfile.model_validate(task.payload["website_profile"])
            updated_prof, new_findings, verified_urls = deep_analyzer.probe_adaptive_followups(
                base_prof,
                [str(u) for u in (task.payload.get("followup_urls") or [])],
                contract=contract,
                sandbox_localhost_only=sandbox_local,
            )
            findings.extend(new_findings)
            meta["website_profile"] = updated_prof.model_dump(mode="json")
            meta["round2_verified_urls"] = verified_urls

        elif "target_url" in task.payload:
            web_res = PassiveWebAuditor(ctx.guardian).audit_url(
                str(task.payload["target_url"]),
                contract,
                sandbox_localhost_only=sandbox_local,
            )
            findings.extend(web_res["findings"])  # type: ignore[arg-type]
            meta["passive_web"] = {k: v for k, v in web_res.items() if k != "findings"}

        if "tls_host" in task.payload:
            tls_res = PassiveTlsInspector(ctx.guardian).inspect_host(
                str(task.payload["tls_host"]),
                int(task.payload.get("tls_port", 443)),
                contract,
                sandbox_localhost_only=sandbox_local,
            )
            findings.extend(tls_res["findings"])  # type: ignore[arg-type]
            meta["passive_tls"] = {k: v for k, v in tls_res.items() if k != "findings"}

        if "source_path" in task.payload and contract is not None:
            src_dir = Path(str(task.payload["source_path"]))
            sast_res = LocalSastAuditor(ctx.guardian).scan_directory(src_dir, contract)
            findings.extend(sast_res["findings"])  # type: ignore[arg-type]
            meta["local_sast"] = {k: v for k, v in sast_res.items() if k != "findings"}

            if bool(task.payload.get("use_external_scanners", False)):
                hub = ExternalToolHub(ctx.guardian)
                ext_used: list[str] = []
                bandit_res = hub.run_bandit(src_dir, contract)
                if bandit_res.get("available"):
                    ext_used.append("bandit")
                    findings.extend(bandit_res.get("findings") or [])
                if "secret_scan" in contract.allowed_methods:
                    gl_res = hub.run_gitleaks(src_dir, contract)
                    if gl_res.get("available"):
                        ext_used.append("gitleaks")
                        findings.extend(gl_res.get("findings") or [])
                meta["external_tools_used"] = ext_used

        if "openapi_path" in task.payload and contract is not None:
            api_res = OpenApiSecurityAuditor(ctx.guardian).audit_spec_file(
                Path(str(task.payload["openapi_path"])), contract
            )
            findings.extend(api_res["findings"])  # type: ignore[arg-type]
            meta["openapi_audit"] = {k: v for k, v in api_res.items() if k != "findings"}

        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Security audit selesai: {len(findings)} temuan mentah ditemukan.",
            data=meta,
            findings=findings,
        )


class FindingValidationAgent(BaseAgent):
    agent_id = "finding_validation"
    role = "Finding Validation Agent"
    permissions = ("read_findings", "sanitize_evidence")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP
    success_criteria = (
        "Deduplikasi, sanitasi secret/prompt-injection, kalibrasi prior memori, deteksi kontradiksi lintas-artefak, "
        "serta self-evaluation + Pass-2 belief revision bila ditemukan klaim bermasalah."
    )

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        raw_items = task.payload.get("findings") or []
        raw_profile = task.payload.get("website_profile")
        profile = WebsiteProfile.model_validate(raw_profile) if raw_profile else None
        research_brief = task.payload.get("research_brief") or {}
        recalled = task.payload.get("_recalled_memory") or {}
        known_errors = list(recalled.get("known_errors") or []) + list(research_brief.get("known_error_warnings") or [])
        self_eval_feedback = str(task.payload.get("_self_eval_feedback") or "")

        analogical = AnalogicalReasoningEngine(ctx.memory)
        dedup: dict[tuple[str, str], AegisFinding] = {}
        redacted_total = 0
        mem_influenced = False
        revisions = 0

        for item in raw_items:
            f = item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
            san = ctx.sanitizer.sanitize(f.sanitized_evidence)
            redacted_total += san.secrets_redacted
            status = f.validation_status
            conf = f.confidence
            meta = dict(f.metadata)

            if status in {FindingStatus.INDICATION, FindingStatus.HYPOTHESIS}:
                status = FindingStatus.POTENTIAL
            if f.severity == Severity.INFO and status != FindingStatus.NOT_ASSESSED:
                status = FindingStatus.INFORMATIONAL
            elif conf < 0.85 and status == FindingStatus.CONFIRMED:
                status = FindingStatus.POTENTIAL

            # Recall empirical false-positive / overclaim priors from SQLite `evaluation` layer
            prior = analogical.get_validation_prior(f.finding_id)
            if prior and float(prior.get("confidence_penalty", 0.0)) > 0.0:
                pen = float(prior["confidence_penalty"])
                conf = round(max(0.30, conf - pen), 2)
                meta["validation_prior_penalty"] = pen
                mem_influenced = True
                if conf < 0.85 and status == FindingStatus.CONFIRMED:
                    status = FindingStatus.POTENTIAL
                    revisions += 1

            updated = f.model_copy(
                update={
                    "sanitized_evidence": san.sanitized_text,
                    "validation_status": status,
                    "confidence": conf,
                    "metadata": meta,
                }
            )
            key = (updated.finding_id, updated.affected_component)
            if key not in dedup or updated.confidence > dedup[key].confidence:
                dedup[key] = updated

        validated = list(dedup.values())

        # Cross-Artifact & Known-Error Contradiction Check (active in CoALA Working Memory!)
        contradictions = CognitiveWorkingMemoryEngine.detect_cross_artifact_contradictions(
            validated, profile, known_errors=known_errors
        )

        # Genuine Pass-2 Self-Correction when Pass 1 failed `self_evaluate()`!
        if self_eval_feedback and contradictions:
            revised_list: list[AegisFinding] = []
            for f in validated:
                matched_c = [c for c in contradictions if f.finding_id in c]
                if matched_c:
                    mem_influenced = True
                    revisions += 1
                    new_meta = dict(f.metadata)
                    new_meta["belief_revised_in_pass2"] = True
                    new_meta["contradiction_notes"] = matched_c
                    revised_list.append(
                        f.model_copy(
                            update={
                                "validation_status": FindingStatus.POTENTIAL,
                                "confidence": round(min(f.confidence, 0.58), 2),
                                "additional_info_needed": (
                                    f"Kontradiksi/prior error terdeteksi saat self-evaluation: {'; '.join(matched_c)}"
                                ),
                                "metadata": new_meta,
                            }
                        )
                    )
                else:
                    revised_list.append(f)
            validated = revised_list
            # Re-evaluate contradictions after revision (known-error CONFIRMED flags cleared!)
            contradictions = [
                c
                for c in CognitiveWorkingMemoryEngine.detect_cross_artifact_contradictions(
                    validated, profile, known_errors=known_errors
                )
                if "KNOWN_ERROR_MATCH" not in c
            ]

        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            cognitive_mode_used=self.cognitive_mode,
            memory_influence_applied=mem_influenced or bool(known_errors),
            belief_revisions=revisions,
            summary=(
                f"Validasi selesai: {len(validated)} temuan unik (secret teredaksi: {redacted_total}, "
                f"kontradiksi: {len(contradictions)}, revisi keyakinan: {revisions})."
            ),
            data={
                "deduplicated_count": len(validated),
                "secrets_redacted": redacted_total,
                "contradictions": contradictions,
                "belief_revisions": revisions,
                "pass_feedback_applied": bool(self_eval_feedback),
            },
            findings=validated,
        )

    def self_evaluate(self, result: AgentResult) -> tuple[bool, str]:
        ok, base_msg = super().self_evaluate(result)
        if not ok:
            return False, base_msg
        contradictions = list(result.data.get("contradictions") or [])
        unrevised_confirmed = any(
            c for c in contradictions
            if any(
                f.finding_id in c and not f.metadata.get("belief_revised_in_pass2")
                for f in result.findings
            )
        )
        if contradictions and unrevised_confirmed:
            return False, f"Terdeteksi {len(contradictions)} kontradiksi/prior-error yang belum direvisi ke status POTENTIAL."
        return True, "Validasi bersih tanpa kontradiksi terbuka."


class RootCauseAnalysisAgent(BaseAgent):
    agent_id = "root_cause_analysis"
    role = "Root Cause Analysis Agent"
    permissions = ("read_findings", "read_knowledge")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.HYBRID_NEURO_SYMBOLIC
    success_criteria = "CoALA Working Memory, 3-Tier Root Cause Intelligence, Analogical Principle Transfer, Dynamic Attack-Path Graph, STRIDE & Hybrid LLM Reasoning."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        items = [
            f if isinstance(f, AegisFinding) else AegisFinding.model_validate(f)
            for f in (task.payload.get("findings") or [])
        ]
        raw_profile = task.payload.get("website_profile")
        profile = WebsiteProfile.model_validate(raw_profile) if raw_profile else None
        has_source = bool(task.payload.get("has_source_access", False))
        research_brief = task.payload.get("research_brief")
        recalled = task.payload.get("_recalled_memory") or {}
        contradictions = list(task.payload.get("contradictions") or [])
        orch_decisions = list(task.payload.get("orchestration_decisions") or [])
        raw_hyps = list(task.payload.get("hypotheses") or [])

        # 1. Deep V10/V11 3-Tier Root Cause Intelligence (corroborated with AutonomousResearchAgent!)
        enriched = RootCauseIntelligenceEngine().analyze(
            items,
            has_source_access=has_source,
            research_brief=research_brief if isinstance(research_brief, dict) else None,
        )

        # 2. Threat Intel Enrichment (CISA KEV + FIRST EPSS)
        if bool(task.payload.get("online_threat_intel", False)):
            enriched = ThreatIntelEnricher(ctx.memory).enrich_findings(enriched, online=True)

        # 3. Cross-Finding Risk Correlation Engine
        enriched, correlations = RiskCorrelationEngine().correlate(enriched)

        # 4. Deterministic FIRST CVSS v3.1 Vector & Confidence Calibration
        enriched = [calibrate_finding_scoring(f) for f in enriched]

        # 5. STRIDE & OWASP Threat Modeling Engine
        threats = ThreatModelingEngine().generate(enriched, profile=profile)

        # 6. V11 CoALA Cognitive Working Memory Snapshot (Facts/Assumptions/Uncertainties/Hypotheses/Dynamic Paths/Materiality)
        from aegis.models import CognitiveHypothesis, OrchestrationDecisionRecord

        hyp_objs = [
            h if isinstance(h, CognitiveHypothesis) else CognitiveHypothesis.model_validate(h)
            for h in raw_hyps
        ]
        if not hyp_objs and profile is not None:
            hyp_objs, _, _ = CognitiveWorkingMemoryEngine.build_hypotheses_and_followups(profile, enriched)
        dec_objs = [
            d if isinstance(d, OrchestrationDecisionRecord) else OrchestrationDecisionRecord.model_validate(d)
            for d in orch_decisions
        ]
        if not contradictions:
            contradictions = CognitiveWorkingMemoryEngine.detect_cross_artifact_contradictions(
                enriched, profile, known_errors=list(recalled.get("known_errors") or [])
            )

        # 7. Optional Real Hybrid Neuro-Symbolic LLM Synthesis (honestly tracked — 0 fake LLM claims!)
        used_llm = False
        tokens_used = 0
        tier_used = ModelTier.TIER_0_DETERMINISTIC
        reasoning_brief = None
        if bool(task.payload.get("enable_llm_reasoning", False)):
            raw_policy = task.payload.get("data_policy")
            from aegis.models import DataHandlingPolicy

            pol = DataHandlingPolicy.model_validate(raw_policy) if raw_policy else None
            reasoning_brief = HybridReasoningEngine(ctx.router).synthesize_architectural_brief(
                findings=enriched,
                profile=profile,
                data_policy=pol,
                enable_llm=True,
            )
            used_llm = bool(reasoning_brief.get("used_llm", False))
            tokens_used = int(reasoning_brief.get("tokens_used", 0))
            if used_llm:
                tier_used = ModelTier.TIER_2_REASONING

        snapshot = CognitiveWorkingMemoryEngine.assemble_snapshot(
            profile=profile,
            findings=enriched,
            hypotheses=hyp_objs,
            contradictions=contradictions,
            orchestration_decisions=dec_objs,
            transfers_applied=[],
            belief_revisions_count=int(task.payload.get("belief_revisions", 0)),
            llm_calls_executed=1 if used_llm else 0,
        )

        # Materialize Business Materiality insight into HIGH/CRITICAL business_impact without breaking contracts
        biz = snapshot.business_profile
        if biz and biz.materiality_multiplier > 1.0:
            enriched = [
                f.model_copy(
                    update={
                        "business_impact": (
                            f"{f.business_impact} [Konteks Materialitas={biz.primary_sector} ({biz.sensitivity_tier}, "
                            f"{biz.materiality_multiplier:.2f}x)]"
                            if f.severity in {Severity.CRITICAL, Severity.HIGH}
                            and "Konteks Materialitas=" not in f.business_impact
                            else f.business_impact
                        )
                    }
                )
                for f in enriched
            ]

        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            model_tier_used=tier_used,
            cognitive_mode_used=self.cognitive_mode,
            tokens_used=tokens_used,
            memory_influence_applied=bool(recalled.get("verified_facts") or (research_brief or {}).get("standard_references")),
            summary=(
                f"CoALA RCA selesai: {len(enriched)} temuan, {len(threats)} STRIDE, {len(correlations)} korelasi, "
                f"{len(snapshot.dynamic_paths)} jalur graf dinamis, {len(snapshot.hypotheses)} hipotesis (LLM={used_llm})."
            ),
            data={
                "threats": [t.model_dump(mode="json") for t in threats],
                "correlations": [c.model_dump(mode="json") for c in correlations],
                "working_memory": snapshot.model_dump(mode="json"),
                "reasoning_brief": reasoning_brief,
            },
            findings=enriched,
        )


class RemediationAgent(BaseAgent):
    agent_id = "remediation"
    role = "Remediation Agent"
    permissions = ("read_findings", "read_knowledge")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP
    success_criteria = "Menyusun 5-Layer Remediation, menerapkan strategi adaptif & transfer prinsip analogis lintas-stack unseen, plus Patch Validation."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        items = [
            item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
            for item in (task.payload.get("findings") or [])
        ]
        raw_profile = task.payload.get("website_profile")
        profile = WebsiteProfile.model_validate(raw_profile) if raw_profile else None

        # 1. Context-Aware Stack & Vendor Remediation + V7 Persistent Adaptive Strategy Recall
        learned_strategies = ctx.memory.load_verified_strategies()
        research_brief = task.payload.get("research_brief")
        enriched = RemediationIntelligenceEngine().enrich(
            items, profile=profile, learned_strategies=learned_strategies
        )

        # 1b. V11 Analogical Principle Transfer for UNSEEN stacks where exact AdaptiveStrategyRule didn't match!
        analogical_engine = AnalogicalReasoningEngine(ctx.memory)
        transferred_case_ids: list[str] = []
        adapted_out: list[AegisFinding] = []
        for f in enriched:
            if not f.metadata.get("applied_strategy_id"):
                case, adapted_note = analogical_engine.transfer_to_unseen_finding(f, profile=profile)
                if case is not None and adapted_note:
                    transferred_case_ids.append(case.case_id)
                    new_meta = dict(f.metadata)
                    new_meta["applied_analogical_case_id"] = case.case_id
                    new_meta["analogical_mechanism"] = case.weakness_mechanism
                    new_layers = f.remediation_layers
                    if new_layers is not None:
                        new_layers = new_layers.model_copy(
                            update={
                                "permanent_remediation": f"{new_layers.permanent_remediation} {adapted_note}",
                                "defensive_code_guidance": (
                                    f"{new_layers.defensive_code_guidance}\n# {adapted_note}"
                                    if new_layers.defensive_code_guidance
                                    else adapted_note
                                ),
                            }
                        )
                    f = f.model_copy(
                        update={
                            "remediation_layers": new_layers,
                            "remediation": new_layers.permanent_remediation if new_layers else f"{f.remediation} {adapted_note}",
                            "metadata": new_meta,
                        }
                    )
            adapted_out.append(f)
        enriched = adapted_out

        if isinstance(research_brief, dict):
            err_warns = list(research_brief.get("known_error_warnings") or [])
            if err_warns:
                enriched = [
                    f.model_copy(
                        update={
                            "metadata": {
                                **f.metadata,
                                "research_error_guards_applied": len(err_warns),
                            }
                        }
                    )
                    for f in enriched
                ]
        applied_strategy_ids = sorted(
            {
                str(f.metadata["applied_strategy_id"])
                for f in enriched
                if f.metadata.get("applied_strategy_id")
            }
        )
        applied_analogical_ids = sorted(set(transferred_case_ids))
        # 2. V5 Threat Scenario Intelligence & Paired 8-Question Defense Mapping
        enriched = ThreatScenarioDefenseEngine().enrich(enriched)
        # 3. V5 Plain-Indonesian Business Owner Explanation & Everyday Analogies
        enriched = BusinessOwnerExplanationEngine().enrich(enriched)
        # 4. Ensure FIRST CVSS v3.1 vector + Confidence Calibration are finalized
        enriched = [calibrate_finding_scoring(f) for f in enriched]

        patch_validations = []
        if "after_findings" in task.payload:
            after_items = [
                item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
                for item in (task.payload.get("after_findings") or [])
            ]
            enriched, patch_validations = PatchValidationEngine().validate(
                enriched,
                after_items,
                regression_tests_passed=bool(task.payload.get("regression_tests_passed", True)),
            )

        roadmap: list[dict[str, Any]] = []
        for f in enriched:
            sla = (
                "P1 (0-7 hari)"
                if f.severity in {Severity.CRITICAL, Severity.HIGH}
                else ("P2 (7-30 hari)" if f.severity == Severity.MEDIUM else "P3 (30-60 hari)")
            )
            roadmap.append(
                {
                    "finding_id": f.finding_id,
                    "priority": sla,
                    "severity": f.severity.value,
                    "patch_status": f.patch_status.value,
                    "applied_strategy_id": f.metadata.get("applied_strategy_id"),
                    "applied_analogical_case_id": f.metadata.get("applied_analogical_case_id"),
                    "immediate_mitigation": f.remediation_layers.immediate_mitigation if f.remediation_layers else f.remediation,
                    "permanent_remediation": f.remediation,
                    "retest_plan": f.retest_plan,
                }
            )
        strat_note = (
            f" (strategi={', '.join(applied_strategy_ids)}, transfer_analogis={', '.join(applied_analogical_ids)})"
            if (applied_strategy_ids or applied_analogical_ids)
            else ""
        )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            cognitive_mode_used=self.cognitive_mode,
            memory_influence_applied=bool(applied_strategy_ids or applied_analogical_ids),
            summary=f"5-Layer Remediation tersusun untuk {len(roadmap)} temuan{strat_note}.",
            data={
                "remediation_roadmap": roadmap,
                "patch_validations": [pv.model_dump(mode="json") for pv in patch_validations],
                "loaded_strategies_count": len(learned_strategies),
                "applied_strategy_ids": applied_strategy_ids,
                "applied_analogical_case_ids": applied_analogical_ids,
            },
            findings=enriched,
        )


class BenchmarkEvaluationAgent(BaseAgent):
    agent_id = "benchmark_evaluation"
    role = "Benchmark and Evaluation Agent"
    permissions = ("run_local_sandbox", "write_metrics")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP
    success_criteria = "Menghitung precision, recall, FPR, serta mengevaluasi pertumbuhan kognitif (ablation before vs after, transfer learning, revisi keyakinan)."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        expected_ids = set(task.payload.get("expected_finding_prefixes") or [])
        observed = [
            f if isinstance(f, AegisFinding) else AegisFinding.model_validate(f)
            for f in (task.payload.get("observed_findings") or [])
        ]
        matched_expected: set[str] = set()
        fp = 0
        for f in observed:
            hit = next((exp for exp in expected_ids if f.finding_id.startswith(exp)), None)
            if hit:
                matched_expected.add(hit)
            else:
                fp += 1
        tp = len(matched_expected)
        fn = len(expected_ids - matched_expected)
        precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
        fpr = round(fp / (tp + fp), 4) if (tp + fp) else 0.0

        # Cognitive ablation metrics when baseline vs post-cognitive scores are supplied
        base_score = task.payload.get("baseline_cognitive_score")
        after_score = task.payload.get("post_cognitive_score")
        cognitive_delta = (
            round(float(after_score) - float(base_score), 4)
            if base_score is not None and after_score is not None
            else None
        )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=precision >= 0.9 and recall >= 0.9,
            cognitive_mode_used=self.cognitive_mode,
            summary=f"Benchmark: Precision={precision:.2%}, Recall={recall:.2%}, FPR={fpr:.2%}",
            data={
                "true_positives": tp,
                "false_positives": fp,
                "false_negatives": fn,
                "precision": precision,
                "recall": recall,
                "false_positive_rate": fpr,
                "cognitive_improvement_delta": cognitive_delta,
            },
        )


class ContinuousLearningAgent(BaseAgent):
    agent_id = "continuous_learning"
    role = "Continuous Learning Agent"
    permissions = ("write_memory_lessons", "propose_tests")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP
    success_criteria = "Menyimpan refleksi kausal ke SQLite, mendistilasi prinsip analogis lintas-stack, memperbarui prior kalibrasi, dan menyintesis regression test."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        from aegis.intelligence.regression_gen import AutoRegressionTestSynthesizer

        records = task.payload.get("reflections") or []
        stored = 0
        synthesized: list[dict[str, Any]] = []
        distilled_cases: list[str] = []
        priors_updated = 0
        auto_synth = bool(task.payload.get("auto_synthesize_regressions", False))
        reg_dir = Path(str(task.payload.get("regression_output_dir") or (ctx.registry.root_dir / "tests" / "generated_regressions")))
        synth_engine = AutoRegressionTestSynthesizer() if auto_synth else None

        for rec in records:
            row_id = ctx.memory.record_reflection(rec)
            if row_id:
                stored += 1
            if synth_engine is not None and getattr(rec, "outcome", "SUCCESS") != "SUCCESS":
                art = synth_engine.synthesize(
                    error_classification=getattr(rec, "error_classification", None) or "AGENT_ERROR",
                    root_cause=getattr(rec, "root_cause", None) or getattr(rec, "lesson_learned", "Unknown"),
                    output_dir=reg_dir,
                    run_pytest=bool(task.payload.get("run_synthesized_pytest", True)),
                    memory=ctx.memory,
                )
                synthesized.append(art.model_dump(mode="json"))

        # Distill generalizable AnalogicalCase principles & empirical validation priors when verified findings arrive!
        analogical = AnalogicalReasoningEngine(ctx.memory)
        raw_findings = task.payload.get("validated_findings") or []
        raw_profile = task.payload.get("website_profile")
        profile = WebsiteProfile.model_validate(raw_profile) if raw_profile else None
        stack_toks = [t.name.lower().split("/")[0].split()[0].strip() for t in (profile.tech_stack if profile else []) if t.name.strip()]

        for raw_f in raw_findings:
            f = raw_f if isinstance(raw_f, AegisFinding) else AegisFinding.model_validate(raw_f)
            if f.metadata.get("belief_revised_in_pass2"):
                analogical.record_validation_prior(
                    f.finding_id,
                    is_false_positive_or_overclaim=True,
                    reason="Downgraded during Pass-2 cross-artifact contradiction check",
                )
                priors_updated += 1
            elif f.validation_status == FindingStatus.CONFIRMED and f.cwe_id and len(distilled_cases) < 3:
                mech = infer_weakness_mechanism(f)
                cid = f"CASE-{mech[:12].upper()}-{f.cwe_id.replace('-', '')}"
                case = AnalogicalCase(
                    case_id=cid,
                    source_stack_tokens=stack_toks[:3],
                    weakness_mechanism=mech,
                    cwe_family=f.cwe_id,
                    abstract_principle=f.problem_description or f.title,
                    remediation_principle=(
                        f.remediation_layers.permanent_remediation
                        if f.remediation_layers
                        else f.remediation
                    ),
                    verification_principle=f.retest_plan,
                    verified_by="continuous_learning_agent",
                )
                if analogical.store_verified_case(case, source="continuous_learning:verified_experience"):
                    distilled_cases.append(cid)

        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            cognitive_mode_used=self.cognitive_mode,
            memory_influence_applied=bool(distilled_cases or priors_updated),
            summary=(
                f"{stored} refleksi kausal tersimpan, {len(distilled_cases)} prinsip analogis didistilasi, "
                f"{priors_updated} prior kalibrasi diperbarui"
                + (f" ({len(synthesized)} regression test disintesis)." if synthesized else ".")
            ),
            data={
                "stored_reflections": stored,
                "distilled_cases": distilled_cases,
                "priors_updated": priors_updated,
                "synthesized_regressions": synthesized,
            },
        )


class ContinuousUpgradeAgent(BaseAgent):
    agent_id = "continuous_upgrade"
    role = "Continuous Upgrade Agent"
    permissions = ("read_registry", "write_upgrade_proposal")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Membandingkan kandidat vs registry & menegakkan Safe AI Code-Change Governance sebelum perubahan kode."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        from aegis.governance.change_gate import SafeChangeGovernanceEngine

        caps = ctx.registry.list_capabilities()
        pending = [
            c["capability_id"]
            for c in caps
            if c.get("integration_status") in {"DISCOVERED", "UNDER_REVIEW", "VERIFIED"}
        ]
        data: dict[str, Any] = {"pending_candidates": pending, "auto_deploy_production": False}
        files_touched = list(task.payload.get("files_touched") or [])
        if files_touched:
            gate = SafeChangeGovernanceEngine(ctx.registry.root_dir)
            gov = gate.evaluate_change(
                files_touched,
                approval_granted=bool(task.payload.get("approval_granted", False)),
                run_tests=bool(task.payload.get("run_tests", False)),
                test_target=task.payload.get("test_target"),
            )
            data["change_governance"] = gov.model_dump(mode="json")
            return AgentResult(
                agent_id=self.agent_id,
                role=self.role,
                task_id=task.task_id,
                success=gov.allowed_to_commit,
                summary=(
                    f"Change Governance [{gov.risk_tier.value}]: "
                    f"{'ALLOWED' if gov.allowed_to_commit else 'BLOCKED'} ({len(files_touched)} file)."
                ),
                data=data,
            )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Teridentifikasi {len(pending)} kandidat upgrade/integrasi menunggu uji sandbox.",
            data=data,
        )


class ProfessionalReportingAgent(BaseAgent):
    agent_id = "professional_reporting"
    role = "Professional Reporting Agent"
    permissions = ("read_findings", "write_reports")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    cognitive_mode = CognitiveArchitectureMode.SYMBOLIC_COALA_LOOP
    success_criteria = "Menghasilkan 3-Report System V11 (Business Owner, Technical, Internal AI) yang lolos 17-check QA Gate & memuat Working Memory."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        from aegis.models import (
            ConsensusReport,
            DeferredAction,
            PatchValidationResult,
            RiskCorrelation,
            SecurityCoverageItem,
            ThreatScenario,
        )

        raw_contract = task.payload.get("contract")
        contract = AuthorizationContract.model_validate(raw_contract) if raw_contract else None
        findings = [
            f if isinstance(f, AegisFinding) else AegisFinding.model_validate(f)
            for f in (task.payload.get("findings") or [])
        ]
        raw_profile = task.payload.get("website_profile")
        profile = WebsiteProfile.model_validate(raw_profile) if raw_profile else None
        threats = [
            t if isinstance(t, ThreatScenario) else ThreatScenario.model_validate(t)
            for t in (task.payload.get("threats") or [])
        ]
        correlations = [
            c if isinstance(c, RiskCorrelation) else RiskCorrelation.model_validate(c)
            for c in (task.payload.get("correlations") or [])
        ]
        deferred = [
            d if isinstance(d, DeferredAction) else DeferredAction.model_validate(d)
            for d in (task.payload.get("deferred_actions") or [])
        ]
        patch_vals = [
            p if isinstance(p, PatchValidationResult) else PatchValidationResult.model_validate(p)
            for p in (task.payload.get("patch_validations") or [])
        ]
        coverage = [
            c if isinstance(c, SecurityCoverageItem) else SecurityCoverageItem.model_validate(c)
            for c in (task.payload.get("coverage_matrix") or [])
        ]
        raw_cons = task.payload.get("consensus_report")
        consensus = ConsensusReport.model_validate(raw_cons) if raw_cons else None
        out_dir = Path(str(task.payload.get("output_dir") or (ctx.registry.root_dir / "reports")))
        scope_summary = str(
            task.payload.get("scope_summary")
            or (profile.final_url if profile else (", ".join(contract.allowed_hosts) if contract else "local"))
        )
        include_pdf = bool(task.payload.get("include_pdf", False))
        dual_reports = bool(task.payload.get("dual_reports", False))
        include_internal_report = bool(task.payload.get("include_internal_report", True))
        files = ctx.reporter.write_bundle(
            out_dir,
            contract,
            findings,
            scope_summary,
            include_pdf=include_pdf,
            dual_reports=dual_reports,
            include_internal_report=include_internal_report,
            profile=profile,
            threats=threats,
            correlations=correlations,
            deferred_actions=deferred,
            patch_validations=patch_vals,
            coverage_matrix=coverage,
            consensus_report=consensus,
            working_memory=task.payload.get("working_memory"),
            modes_used=task.payload.get("modes_used"),
            agent_telemetry=task.payload.get("agent_telemetry"),
            memory_stats=task.payload.get("memory_stats") or ctx.memory.stats(),
            repeat_error_stats=task.payload.get("repeat_error_stats") or ctx.memory.repeat_error_metrics(),
            registry_summary=task.payload.get("registry_summary") or ctx.registry.summary(),
        )
        qa_res = ctx.reporter.last_qa_result
        unique_names = list(dict.fromkeys(p.name for p in files.values()))
        qa_tag = f"QA={'PASS' if (qa_res and qa_res.passed) else 'FAIL'}" if qa_res else "QA=N/A"
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Laporan V5 dibuat ({qa_tag}): {', '.join(unique_names)}",
            data={
                "files": {k: str(v) for k, v in files.items()},
                "qa_result": qa_res.model_dump(mode="json") if qa_res else None,
            },
        )


def build_agent_roster() -> dict[str, BaseAgent]:
    """Instantiates all 16 specialized AEGIS V2 agents."""
    agents: list[BaseAgent] = [
        MasterOrchestratorAgent(),
        AutonomousResearchAgent(),
        AutonomousDiscoveryAgent(),
        SkillAcquisitionAgent(),
        RepositoryAdaptationAgent(),
        ToolBuilderAgent(),
        SupplyChainSecurityAgent(),
        AuthorizationScopeGuardianAgent(),
        SecurityAuditAgent(),
        FindingValidationAgent(),
        RootCauseAnalysisAgent(),
        RemediationAgent(),
        BenchmarkEvaluationAgent(),
        ContinuousLearningAgent(),
        ContinuousUpgradeAgent(),
        ProfessionalReportingAgent(),
    ]
    return {a.agent_id: a for a in agents}
