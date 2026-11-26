"""Concrete implementations of all 16 specialized AEGIS V2 agents."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aegis.agents.base import AgentContext, BaseAgent
from aegis.auditors.external_adapters import ExternalToolHub
from aegis.auditors.local_sast import LocalSastAuditor
from aegis.auditors.openapi_auditor import OpenApiSecurityAuditor
from aegis.auditors.passive_tls import PassiveTlsInspector
from aegis.auditors.passive_web import PassiveWebAuditor
from aegis.auditors.supply_chain import SupplyChainAuditor
from aegis.auditors.threat_intel import ThreatIntelEnricher
from aegis.models import (
    AegisFinding,
    AgentResult,
    AgentTask,
    AuthorizationContract,
    FindingStatus,
    ModelTier,
    Severity,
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
        strategy = (
            "CLI_SUBPROCESS_ISOLATED"
            if any(k in lic.upper() for k in ("LGPL", "GPL", "MPL"))
            else ("QUARANTINE_DO_NOT_INTEGRATE" if "AGPL" in lic.upper() else "PYTHON_ADAPTER_OR_MCP")
        )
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
    success_criteria = "Menjalankan audit pasif & non-destruktif dalam batas AuthorizationContract."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        contract = AuthorizationContract.model_validate(task.payload["contract"])
        findings: list[AegisFinding] = []
        meta: dict[str, Any] = {}

        if "target_url" in task.payload:
            web_res = PassiveWebAuditor(ctx.guardian).audit_url(
                str(task.payload["target_url"]), contract
            )
            findings.extend(web_res["findings"])  # type: ignore[arg-type]
            meta["passive_web"] = {k: v for k, v in web_res.items() if k != "findings"}

        if "tls_host" in task.payload:
            tls_res = PassiveTlsInspector(ctx.guardian).inspect_host(
                str(task.payload["tls_host"]), int(task.payload.get("tls_port", 443)), contract
            )
            findings.extend(tls_res["findings"])  # type: ignore[arg-type]
            meta["passive_tls"] = {k: v for k, v in tls_res.items() if k != "findings"}

        if "source_path" in task.payload:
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

        if "openapi_path" in task.payload:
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
    success_criteria = "Deduplikasi, sanitasi secret/prompt-injection, dan kalibrasi CONFIRMED/INDICATION/HYPOTHESIS."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        raw_items = task.payload.get("findings") or []
        dedup: dict[tuple[str, str], AegisFinding] = {}
        redacted_total = 0

        for item in raw_items:
            f = item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
            san = ctx.sanitizer.sanitize(f.sanitized_evidence)
            redacted_total += san.secrets_redacted
            status = f.validation_status
            if f.confidence < 0.6:
                status = FindingStatus.HYPOTHESIS
            elif f.confidence < 0.85 and status == FindingStatus.CONFIRMED:
                status = FindingStatus.INDICATION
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
    success_criteria = "Menyediakan akar penyebab berbasis bukti dan menyatakan keterbatasan akses secara jujur."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        items = task.payload.get("findings") or []
        enriched: list[AegisFinding] = []
        for item in items:
            f = item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
            updates: dict[str, Any] = {}
            if f.cwe_id in CWE_RCA_KB:
                rc_note, asvs = CWE_RCA_KB[f.cwe_id]
                if not f.asvs_ref:
                    updates["asvs_ref"] = asvs
                if "Memerlukan analisis lanjutan" in f.root_cause:
                    updates["root_cause"] = rc_note
            if f.validation_status != FindingStatus.CONFIRMED and not f.additional_info_needed:
                updates["additional_info_needed"] = (
                    "Akses konfigurasi runtime atau kode sumber terkait diperlukan untuk mengonfirmasi akar penyebab 100%."
                )
            enriched.append(f.model_copy(update=updates) if updates else f)
        if bool(task.payload.get("online_threat_intel", False)):
            enriched = ThreatIntelEnricher(ctx.memory).enrich_findings(enriched, online=True)
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Analisis akar penyebab selesai untuk {len(enriched)} temuan.",
            findings=enriched,
        )


class RemediationAgent(BaseAgent):
    agent_id = "remediation"
    role = "Remediation Agent"
    permissions = ("read_findings", "read_knowledge")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menyusun prioritas perbaikan berbasis risiko dan rencana retest terverifikasi."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        items = task.payload.get("findings") or []
        roadmap: list[dict[str, Any]] = []
        for item in items:
            f = item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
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
                    "remediation": f.remediation,
                    "retest_plan": f.retest_plan,
                }
            )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Remediation roadmap tersusun untuk {len(roadmap)} temuan.",
            data={"remediation_roadmap": roadmap},
            findings=[
                item if isinstance(item, AegisFinding) else AegisFinding.model_validate(item)
                for item in items
            ],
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
    success_criteria = "Menyimpan refleksi terstruktur ke SQLite memory & mengusulkan test case saat gagal."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        records = task.payload.get("reflections") or []
        stored = 0
        for rec in records:
            row_id = ctx.memory.record_reflection(rec)
            if row_id:
                stored += 1
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"{stored} refleksi & pelajaran tersimpan ke persistent memory.",
            data={"stored_reflections": stored},
        )


class ContinuousUpgradeAgent(BaseAgent):
    agent_id = "continuous_upgrade"
    role = "Continuous Upgrade Agent"
    permissions = ("read_registry", "write_upgrade_proposal")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Membandingkan kandidat vs registry aktif; tidak pernah mengganti produksi otomatis."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        caps = ctx.registry.list_capabilities()
        pending = [
            c["capability_id"]
            for c in caps
            if c.get("integration_status") in {"DISCOVERED", "UNDER_REVIEW", "VERIFIED"}
        ]
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Teridentifikasi {len(pending)} kandidat upgrade/integrasi menunggu uji sandbox.",
            data={"pending_candidates": pending, "auto_deploy_production": False},
        )


class ProfessionalReportingAgent(BaseAgent):
    agent_id = "professional_reporting"
    role = "Professional Reporting Agent"
    permissions = ("read_findings", "write_reports")
    preferred_tier = ModelTier.TIER_0_DETERMINISTIC
    success_criteria = "Menghasilkan laporan Markdown, JSON, dan HTML (Print-to-PDF) dengan bukti aman & limitasi jelas."

    def execute(self, ctx: AgentContext, task: AgentTask) -> AgentResult:
        contract = AuthorizationContract.model_validate(task.payload["contract"])
        findings = [
            f if isinstance(f, AegisFinding) else AegisFinding.model_validate(f)
            for f in (task.payload.get("findings") or [])
        ]
        out_dir = Path(str(task.payload.get("output_dir") or (ctx.registry.root_dir / "reports")))
        scope_summary = str(task.payload.get("scope_summary") or ", ".join(contract.allowed_hosts))
        include_pdf = bool(task.payload.get("include_pdf", False))
        files = ctx.reporter.write_bundle(
            out_dir, contract, findings, scope_summary, include_pdf=include_pdf
        )
        return AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task_id=task.task_id,
            success=True,
            summary=f"Laporan profesional dibuat: {', '.join(p.name for p in files.values())}",
            data={"files": {k: str(v) for k, v in files.items()}},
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
