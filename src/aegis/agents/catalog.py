"""Concrete implementations of all 16 specialized AEGIS V2 agents."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aegis.agents.base import AgentContext, BaseAgent
from aegis.auditors.deep_website import DeepWebsiteAnalyzer
from aegis.auditors.external_adapters import ExternalToolHub
from aegis.auditors.local_sast import LocalSastAuditor
from aegis.auditors.openapi_auditor import OpenApiSecurityAuditor
from aegis.auditors.passive_intel import PassiveIntelligenceAuditor
from aegis.auditors.passive_tls import PassiveTlsInspector
from aegis.auditors.passive_web import PassiveWebAuditor
from aegis.auditors.supply_chain import SupplyChainAuditor
from aegis.auditors.threat_intel import ThreatIntelEnricher
from aegis.intelligence.business_explainer import BusinessOwnerExplanationEngine
from aegis.intelligence.correlation import RiskCorrelationEngine
from aegis.intelligence.patch_validator import PatchValidationEngine
from aegis.intelligence.remediation import RemediationIntelligenceEngine
from aegis.intelligence.root_cause import RootCauseIntelligenceEngine
from aegis.intelligence.scoring import calibrate_finding_scoring
from aegis.intelligence.threat_model import ThreatModelingEngine
from aegis.intelligence.threat_scenario import ThreatScenarioDefenseEngine
from aegis.models import (
    AegisFinding,
    AgentResult,
    AgentTask,
    AuthorizationContract,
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


class MasterOrchestratorAgent(BaseAgent):
    agent_id = "master_orchestrator"
    role = "Master Orchestrator Agent"
    permissions = ("orchestrate", "read_registry", "read_memory")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menyusun rencana tugas terstruktur dengan penegakan Scope Guardian."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        plan = {
            "goal": task.goal,
            "registry_summary": ctx.registry.summary(),
            "memory_stats": ctx.memory.stats(),
            "routing_preview": ctx.router.route(
                task_type="orchestration_plan", deterministic_capable=True
            ).__dict__,
        }
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Rencana orkestrasi siap untuk: {task.goal}",
            data=plan,
        )


class AutonomousResearchAgent(BaseAgent):
    agent_id = "autonomous_research"
    role = "Autonomous Research Agent"
    permissions = ("net_public_research", "read_memory", "write_memory_semantic")
    preferred_tier = ModelTier.TIER_1_LIGHTWEIGHT
    success_criteria = "Menggabungkan memori semantik lokal dengan sumber riset terverifikasi."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        query = str(task.payload.get("query") or task.goal)
        hits = ctx.memory.search(query, layer="semantic", limit=5)
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Riset untuk '{query}' menemukan {len(hits)} entri memori semantik terverifikasi.",
            data={"query": query, "semantic_hits": hits},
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
    preferred_tier = ModelTier.TIER_1_LIGHTWEIGHT
    success_criteria = "Menghasilkan spesifikasi adapter/wrapper dengan pelestarian lisensi & rollback."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        name = str(task.payload.get("name", "external-tool"))
        lic = str(task.payload.get("license", "UNKNOWN"))
        lic_up = lic.upper()
        if "AGPL" in lic_up or "SSPL" in lic_up:
            strategy = "QUARANTINE_DO_NOT_INTEGRATE"
        elif any(k in lic_up for k in ("LGPL", "GPL", "MPL")):
            strategy = "CLI_SUBPROCESS_ISOLATED"
        else:
            strategy = "PYTHON_ADAPTER_OR_MCP"
        spec = {
            "component": name,
            "license": lic,
            "recommended_integration": strategy,
            "avoid_fork": True,
            "checklist": [
                "Pin versi & verifikasi hash",
                "Pertahankan atribusi di LICENSE_INVENTORY.md",
                "Bungkus melalui AuthorizationScopeGuardian",
                "Tambahkan automated test & rollback procedure",
            ],
        }
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=strategy != "QUARANTINE_DO_NOT_INTEGRATE",
            summary=f"Strategi adaptasi untuk {name} ({lic}): {strategy}",
            data=spec,
        )


class ToolBuilderAgent(BaseAgent):
    agent_id = "tool_builder"
    role = "Tool Builder Agent"
    permissions = ("propose_code_sandbox",)
    preferred_tier = ModelTier.TIER_2_REASONING
    success_criteria = "Hanya membangun komponen baru apabila riset & gap analysis menyatakan tidak ada kandidat reuse."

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
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Spesifikasi prototype tool '{task.payload.get('tool_name', 'custom')}' disetujui untuk sandbox.",
            data={"sandbox_required": True, "tool_name": task.payload.get("tool_name", "custom")},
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
                        "tech_stack": list(profile.tech_stack) + list(intel["tech_hints"]),
                        "sources_consulted": list(profile.sources_consulted) + list(intel["sources"]),
                        "tool_statuses": list(profile.tool_statuses) + list(intel.get("tool_statuses") or []),
                        "limitations": list(profile.limitations) + list(intel["limitations"]),
                    }
                )
            meta["website_profile"] = profile.model_dump(mode="json")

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
    success_criteria = "Deduplikasi, sanitasi secret/prompt-injection, dan kalibrasi CONFIRMED/POTENTIAL/INFORMATIONAL/NOT_ASSESSED."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        raw_items = task.payload.get("findings") or []
        dedup: dict[tuple[str, str], AegisFinding] = {}
        redacted_total = 0

        for item in raw_items:
            f = item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
            san = ctx.sanitizer.sanitize(f.sanitized_evidence)
            redacted_total += san.secrets_redacted
            status = f.validation_status
            if status in {FindingStatus.INDICATION, FindingStatus.HYPOTHESIS}:
                status = FindingStatus.POTENTIAL
            if f.severity == Severity.INFO and status != FindingStatus.NOT_ASSESSED:
                status = FindingStatus.INFORMATIONAL
            elif f.confidence < 0.85 and status == FindingStatus.CONFIRMED:
                status = FindingStatus.POTENTIAL
            updated = f.model_copy(
                update={"sanitized_evidence": san.sanitized_text, "validation_status": status}
            )
            key = (updated.finding_id, updated.affected_component)
            if key not in dedup or updated.confidence > dedup[key].confidence:
                dedup[key] = updated

        validated = list(dedup.values())
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Validasi selesai: {len(validated)} temuan unik (secret teredaksi: {redacted_total}).",
            data={"deduplicated_count": len(validated), "secrets_redacted": redacted_total},
            findings=validated,
        )


class RootCauseAnalysisAgent(BaseAgent):
    agent_id = "root_cause_analysis"
    role = "Root Cause Analysis Agent"
    permissions = ("read_findings", "read_knowledge")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Root Cause Intelligence, STRIDE Threat Modeling, dan Risk Correlation berbasis bukti."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        items = [
            f if isinstance(f, AegisFinding) else AegisFinding.model_validate(f)
            for f in (task.payload.get("findings") or [])
        ]
        raw_profile = task.payload.get("website_profile")
        profile = WebsiteProfile.model_validate(raw_profile) if raw_profile else None
        has_source = bool(task.payload.get("has_source_access", False))

        # 1. Deep V4 Root Cause Intelligence
        enriched = RootCauseIntelligenceEngine().analyze(items, has_source_access=has_source)

        # 2. Threat Intel Enrichment (CISA KEV + FIRST EPSS)
        if bool(task.payload.get("online_threat_intel", False)):
            enriched = ThreatIntelEnricher(ctx.memory).enrich_findings(enriched, online=True)

        # 3. Cross-Finding Risk Correlation Engine
        enriched, correlations = RiskCorrelationEngine().correlate(enriched)

        # 4. Deterministic FIRST CVSS v3.1 Vector & Confidence Calibration
        enriched = [calibrate_finding_scoring(f) for f in enriched]

        # 5. STRIDE & OWASP Threat Modeling Engine
        threats = ThreatModelingEngine().generate(enriched, profile=profile)

        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=(
                f"V5 Intelligence selesai: {len(enriched)} temuan dianalisis & dikalibrasi, "
                f"{len(threats)} skenario STRIDE, {len(correlations)} korelasi risiko."
            ),
            data={
                "threats": [t.model_dump(mode="json") for t in threats],
                "correlations": [c.model_dump(mode="json") for c in correlations],
            },
            findings=enriched,
        )


class RemediationAgent(BaseAgent):
    agent_id = "remediation"
    role = "Remediation Agent"
    permissions = ("read_findings", "read_knowledge")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menyusun 5-Layer Remediation Intelligence, panduan kode defensif, dan Patch Validation."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        items = [
            item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
            for item in (task.payload.get("findings") or [])
        ]
        raw_profile = task.payload.get("website_profile")
        profile = WebsiteProfile.model_validate(raw_profile) if raw_profile else None

        # 1. Context-Aware Stack & Vendor Remediation + V7 Persistent Adaptive Strategy Recall
        learned_strategies = ctx.memory.load_verified_strategies()
        enriched = RemediationIntelligenceEngine().enrich(
            items, profile=profile, learned_strategies=learned_strategies
        )
        applied_strategy_ids = sorted(
            {
                str(f.metadata["applied_strategy_id"])
                for f in enriched
                if f.metadata.get("applied_strategy_id")
            }
        )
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
                    "immediate_mitigation": f.remediation_layers.immediate_mitigation if f.remediation_layers else f.remediation,
                    "permanent_remediation": f.remediation,
                    "retest_plan": f.retest_plan,
                }
            )
        strat_note = (
            f" (menerapkan {len(applied_strategy_ids)} strategi adaptif terverifikasi: {', '.join(applied_strategy_ids)})"
            if applied_strategy_ids
            else ""
        )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"5-Layer Remediation tersusun untuk {len(roadmap)} temuan{strat_note}.",
            data={
                "remediation_roadmap": roadmap,
                "patch_validations": [pv.model_dump(mode="json") for pv in patch_validations],
                "loaded_strategies_count": len(learned_strategies),
                "applied_strategy_ids": applied_strategy_ids,
            },
            findings=enriched,
        )


class BenchmarkEvaluationAgent(BaseAgent):
    agent_id = "benchmark_evaluation"
    role = "Benchmark and Evaluation Agent"
    permissions = ("run_local_sandbox", "write_metrics")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menghitung precision, recall, FP rate, latency, memori, dan guardrail effectiveness."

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
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=precision >= 0.9 and recall >= 0.9,
            summary=f"Benchmark: Precision={precision:.2%}, Recall={recall:.2%}, FPR={fpr:.2%}",
            data={
                "true_positives": tp,
                "false_positives": fp,
                "false_negatives": fn,
                "precision": precision,
                "recall": recall,
                "false_positive_rate": fpr,
            },
        )


class ContinuousLearningAgent(BaseAgent):
    agent_id = "continuous_learning"
    role = "Continuous Learning Agent"
    permissions = ("write_memory_lessons", "propose_tests")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menyimpan refleksi epistemik ke SQLite memory & menyintesis regression test otomatis saat terjadi kegagalan."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        from aegis.intelligence.regression_gen import AutoRegressionTestSynthesizer

        records = task.payload.get("reflections") or []
        stored = 0
        synthesized: list[dict[str, Any]] = []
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

        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=(
                f"{stored} refleksi epistemik tersimpan ke persistent memory"
                + (f" ({len(synthesized)} regression test disintesis)." if synthesized else ".")
            ),
            data={"stored_reflections": stored, "synthesized_regressions": synthesized},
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
    success_criteria = "Menghasilkan 3-Report System V6 (Business Owner, Technical, Internal AI) yang lolos 14-check QA Gate."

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
