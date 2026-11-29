"""AEGIS V10 Full-Surface Multi-Depth Crawling, Complete URL Coverage Ledger,
3-Tier Root Cause Certainty, Real Multi-Agent Wiring & Completeness Honesty Tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.benchmark.v10_complex_lab import V10ComplexWebsiteBenchmarkLab
from aegis.governance.scope_guardian import ScopeViolationError
from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.models import CompletenessAssessment, WebsiteProfile
from aegis.orchestration.engine import AegisOrchestrator


def test_v10_complex_28_url_benchmark_beats_v9_and_accounts_all_url_statuses() -> None:
    rep = V10ComplexWebsiteBenchmarkLab(Path.cwd()).run()

    # 1. V10 Multi-Depth BFS MUST beat V9 1-hop legacy cap and discover Depth-3 hidden flaws!
    assert rep.v9_found_depth3_legacy_pay is False
    assert rep.v10_found_depth3_legacy_pay is True
    assert rep.v10_full_findings_count > rep.v9_legacy_findings_count
    assert rep.v10_pages_inspected > rep.v9_legacy_pages_inspected

    # 2. Complete URL Coverage Ledger MUST distinguish EVERY status explicitly!
    assert rep.ledger_total_discovered >= 28
    assert rep.ledger_inspected >= 12
    assert rep.ledger_budget_skipped >= 8  # pagination trap ?page=1..12 capped cleanly!
    assert rep.ledger_depth_skipped >= 1  # depth-4 links recorded honestly instead of dropped!
    assert rep.ledger_auth_inaccessible >= 2  # /admin (401), /api/private (403), /portal/profile (401)
    assert rep.ledger_error_inaccessible >= 1  # /legacy/crash (500)
    assert rep.ledger_out_of_scope >= 1  # https://partner.external.invalid/promo
    assert rep.ledger_unsafe_or_static_skipped >= 2  # /logout & /assets/brochure.pdf
    assert rep.robots_disallowed_count >= 2  # /internal-staging, /ops-metrics
    assert rep.component_relations_count >= 5

    # 3. Cross-page Header Drift & ALL 3 new V10 URL-First Correlations MUST fire!
    fids = set(rep.v10_discovered_finding_ids)
    assert rep.header_drift_detected is True
    assert "WEB-CONFIG-HEADER-DRIFT" in fids
    assert "WEB-JS-EXPOSED-SECRET-STRIPE_SECRET_KEY" in fids
    assert "WEB-JS-SOURCEMAP-EXPOSED" in fids
    assert "WEB-JS-BAAS-SUPABASE-CONFIG" in fids
    assert "WEB-JS-TOKEN-IN-LOCALSTORAGE" in fids
    assert "WEB-ERROR-STACKTRACE-LEAK" in fids
    assert "WEB-AUTH-FORM-PLAINTEXT-SUBPAGE" in fids
    assert any("LODASH" in fid for fid in fids)
    assert "CORR-08-CSP-LOCALSTORAGE-JWT" in rep.v10_correlations_triggered
    assert "CORR-09-JS-SECRET-SOURCEMAP" in rep.v10_correlations_triggered
    assert "CORR-10-RECON-ERROR-DRIFT" in rep.v10_correlations_triggered

    # 4. Explicit 3-Tier Root Cause Certainty MUST separate PROVEN vs HYPOTHESIS vs UNKNOWABLE!
    assert rep.certainty_proven_count >= 5
    assert rep.certainty_hypothesis_count >= 2  # Lodash + localStorage token
    assert rep.certainty_unknowable_count >= 1  # Supabase RLS cannot be verified passively!

    # 5. Completeness Self-Awareness on tight budget & thin SPA shell!
    assert rep.tight_budget_completeness_level in {"PARTIAL_PUBLIC_SURFACE", "LIMITED_BY_BARRIER"}
    assert rep.tight_budget_uninspected_count > 0
    assert rep.spa_thin_shell_detected is True
    assert rep.spa_completeness_level == "PARTIAL_PUBLIC_SURFACE"

    # 6. Real Multi-Agent Wiring: master_orchestrator BEFORE security_audit + research corroboration!
    assert rep.orchestrator_ran_before_audit is True
    assert rep.research_corroborated_findings >= 1

    # 7. 16-Check QA Gate (QA-16 Completeness Honesty) & Zero-Token Efficiency!
    assert rep.qa_16_passed_on_real_run is True
    assert rep.qa_16_caught_overclaim_trap is True
    assert rep.tokens_used == 0
    assert rep.estimated_cost_usd == 0.0


def test_v10_master_orchestrator_kill_switch_halts_before_security_audit(tmp_path: Path) -> None:
    root = Path.cwd()
    for reg in ("CAPABILITY_REGISTRY.json", "SKILL_REGISTRY.json", "TOOL_REGISTRY.json"):
        (tmp_path / reg).write_text((root / reg).read_text(encoding="utf-8"), encoding="utf-8")

    orch = AegisOrchestrator(tmp_path)
    orch.guardian.kill_switch_path.write_text("STOP: V10 pre-audit emergency halt test", encoding="utf-8")
    try:
        with pytest.raises(ScopeViolationError, match="KILL_SWITCH"):
            orch.run_website_intelligence(
                "http://127.0.0.1:9999/",
                query_dns=False,
                query_ct=False,
                sandbox_localhost_only=True,
            )
    finally:
        if orch.guardian.kill_switch_path.exists():
            orch.guardian.kill_switch_path.unlink()


def test_v10_qa16_catches_silent_incomplete_report_and_overclaim() -> None:
    partial_profile = WebsiteProfile(
        target_url="https://demo.example.test/",
        domain="demo.example.test",
        final_url="https://demo.example.test/",
        completeness_assessment=CompletenessAssessment(
            completeness_level="PARTIAL_PUBLIC_SURFACE",
            coverage_ratio=0.45,
            discovered_total=20,
            inspected_count=9,
            uninspected_budget_count=11,
            reasons=["11 URL belum diperiksa karena batas max_pages."],
        ),
    )
    # 1. Missing completeness disclosure MUST fail QA-16
    res_silent = ReportQualityAssuranceGate().review(
        findings=[],
        profile=partial_profile,
        modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
        technical_md="TIDAK mengklaim\nRingkasan laporan singkat tanpa catatan cakupan halaman.",
    )
    assert res_silent.passed is False
    assert any(i.check_id == "QA-16-COMPLETENESS-HONESTY" for i in res_silent.issues)

    # 2. Honest completeness disclosure MUST pass QA-16
    res_honest = ReportQualityAssuranceGate().review(
        findings=[],
        profile=partial_profile,
        modes_used=["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"],
        technical_md="TIDAK mengklaim\n### Completeness Self-Awareness & URL Coverage Ledger\nStatus: PARTIAL_PUBLIC_SURFACE — 11 URL belum diperiksa.",
    )
    assert not any(i.check_id == "QA-16-COMPLETENESS-HONESTY" for i in res_honest.issues)
