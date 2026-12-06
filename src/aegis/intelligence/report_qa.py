"""AEGIS V5 Independent Report Quality Control & Review Gate.

Audits every generated security report bundle BEFORE final client delivery across 10 concrete
quality dimensions so mistakes like wrong server stack, wrong SPF provider, missing CVSS vectors,
uncalibrated confidence, tool-failure conflation, secret leakage, or overclaiming are caught automatically.
"""

from __future__ import annotations

import json
import re
from typing import Any

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.intelligence.scoring import calculate_cvss31
from aegis.models import (
    AegisFinding,
    ConsensusReport,
    DeferredAction,
    FindingStatus,
    QaIssue,
    ReportQaResult,
    RiskCorrelation,
    Severity,
    WebsiteProfile,
)

FABRICATED_INTERNAL_RE = re.compile(
    r"(?i)(?:/var/www/[a-z0-9_./-]+|c:\\inetpub\\[a-z0-9_.\\-]+|app/controllers/[a-z0-9_.-]+\.(?:php|py|ts|js)|"
    r"src/controllers/[a-z0-9_.-]+\.(?:py|ts|js)|tabel\s+database\s+[`'\"]?[a-z0-9_]+[`'\"]?\s+tidak\s+terenkripsi|"
    r"isi\s+database\s+(?:pelanggan|users)\s+(?:telah\s+)?bocor)"
)

OVERCLAIM_COVERAGE_RE = re.compile(
    r"(?i)(?:100%\s+seluruh\s+(?:url|halaman)|seluruh\s+(?:url|halaman)\s+website\s+telah\s+diperiksa\s+sempurna|"
    r"semua\s+(?:url|kerentanan)\s+telah\s+ditemukan)"
)


class ReportQualityAssuranceGate:
    """Independent 10-check QA reviewer guarding client report accuracy and honesty."""

    def __init__(self) -> None:
        self.sanitizer = UntrustedDataSanitizer()

    def review(
        self,
        *,
        findings: list[AegisFinding],
        profile: WebsiteProfile | None = None,
        correlations: list[RiskCorrelation] | None = None,
        deferred_actions: list[DeferredAction] | None = None,
        consensus_report: ConsensusReport | None = None,
        working_memory: dict[str, Any] | None = None,
        modes_used: list[str] | None = None,
        technical_md: str = "",
        business_md: str = "",
        report_json: str = "",
    ) -> ReportQaResult:
        issues: list[QaIssue] = []
        checks_run = 17

        # QA-01: Every finding must carry non-empty sanitized evidence
        for f in findings:
            if not f.sanitized_evidence or len(f.sanitized_evidence.strip()) < 3:
                issues.append(
                    QaIssue(
                        check_id="QA-01-EVIDENCE",
                        severity="ERROR",
                        message=f"Temuan `{f.finding_id}` tidak memiliki bukti teknis tersanitasi yang memadai.",
                    )
                )

        # QA-02: Stack Alignment (never recommend Nginx for Firebase Hosting, etc.)
        if profile and profile.tech_stack:
            stack_names = {t.name.lower() for t in profile.tech_stack}
            is_firebase = any("firebase" in n for n in stack_names)
            is_nginx = any("nginx" in n for n in stack_names)
            if is_firebase and not is_nginx:
                for f in findings:
                    guidance = (f.remediation_layers.defensive_code_guidance if f.remediation_layers else "") or ""
                    combined = f"{guidance} {f.remediation}".lower()
                    if "nginx.conf" in combined or "add_header " in combined:
                        issues.append(
                            QaIssue(
                                check_id="QA-02-STACK-ALIGNMENT",
                                severity="ERROR",
                                message=(
                                    f"Stack mismatch pada `{f.finding_id}`: target menggunakan Firebase Hosting "
                                    f"tetapi rekomendasi menyarankan konfigurasi Nginx."
                                ),
                            )
                        )
            if is_nginx and not is_firebase:
                for f in findings:
                    guidance = (f.remediation_layers.defensive_code_guidance if f.remediation_layers else "") or ""
                    if "firebase.json" in guidance.lower():
                        issues.append(
                            QaIssue(
                                check_id="QA-02-STACK-ALIGNMENT",
                                severity="ERROR",
                                message=(
                                    f"Stack mismatch pada `{f.finding_id}`: target menggunakan Nginx "
                                    f"tetapi rekomendasi menyarankan `firebase.json`."
                                ),
                            )
                        )

        # QA-03: SPF Provider Alignment (never suggest _spf.google.com when client uses other providers)
        if profile and profile.email_security:
            observed_spf = [str(r).lower() for r in (profile.email_security.get("spf_records") or [])]
            if observed_spf and not any("_spf.google.com" in r for r in observed_spf):
                for f in findings:
                    if f.finding_id.startswith("DNS-SPF-"):
                        guidance = (f.remediation_layers.defensive_code_guidance if f.remediation_layers else "") or ""
                        combined = f"{guidance} {f.remediation}".lower()
                        if "_spf.google.com" in combined:
                            issues.append(
                                QaIssue(
                                    check_id="QA-03-SPF-PROVIDER-ALIGNMENT",
                                    severity="ERROR",
                                    message=(
                                        f"Provider SPF mismatch pada `{f.finding_id}`: rekomendasi menyarankan "
                                        f"`_spf.google.com` padahal DNS aktual tidak memakai Google Workspace."
                                    ),
                                )
                            )

        # QA-04: CVSS v3.1 Vector & Exact Calculation Verification
        for f in findings:
            if f.severity != Severity.INFO and f.cvss_score is not None:
                if not f.cvss_vector or not f.cvss_vector.startswith("CVSS:3.1/"):
                    issues.append(
                        QaIssue(
                            check_id="QA-04-CVSS-VECTOR",
                            severity="ERROR",
                            message=f"Temuan `{f.finding_id}` memiliki skor CVSS {f.cvss_score} tanpa vektor CVSS v3.1 yang valid.",
                        )
                    )
                else:
                    try:
                        calc = calculate_cvss31(f.cvss_vector)
                        if abs(calc.score - f.cvss_score) > 0.05:
                            issues.append(
                                QaIssue(
                                    check_id="QA-04-CVSS-VECTOR",
                                    severity="ERROR",
                                    message=(
                                        f"Skor CVSS `{f.finding_id}` ({f.cvss_score}) tidak cocok dengan hasil kalkulasi "
                                        f"vektor `{f.cvss_vector}` ({calc.score})."
                                    ),
                                )
                            )
                    except ValueError as exc:
                        issues.append(
                            QaIssue(
                                check_id="QA-04-CVSS-VECTOR",
                                severity="ERROR",
                                message=f"Vektor CVSS `{f.finding_id}` tidak valid: {exc}",
                            )
                        )

        # QA-05: Confidence Calibration Rubric Presence
        for f in findings:
            if f.confidence_calibration is None:
                issues.append(
                    QaIssue(
                        check_id="QA-05-CONFIDENCE-CALIBRATION",
                        severity="ERROR",
                        message=f"Temuan `{f.finding_id}` belum memiliki objek `confidence_calibration`.",
                    )
                )
            elif abs(f.confidence - f.confidence_calibration.calibrated_score) > 0.01:
                issues.append(
                    QaIssue(
                        check_id="QA-05-CONFIDENCE-CALIBRATION",
                        severity="ERROR",
                        message=(
                            f"Skor confidence `{f.finding_id}` ({f.confidence}) berbeda dari nilai kalibrasi "
                            f"({f.confidence_calibration.calibrated_score})."
                        ),
                    )
                )

        # QA-06: Tool Status Separation (never report FAILED/SKIPPED tool as "0 subdomain")
        if profile:
            ct_tool = next((t for t in profile.tool_statuses if t.tool_name == "crt_sh"), None)
            if ct_tool and ct_tool.status in {"FAILED", "SKIPPED"}:
                if profile.ct_subdomains_count is not None:
                    issues.append(
                        QaIssue(
                            check_id="QA-06-TOOL-STATUS-SEPARATION",
                            severity="ERROR",
                            message=(
                                f"Tool `crt_sh` berstatus {ct_tool.status}, tetapi `ct_subdomains_count` bernilai "
                                f"`{profile.ct_subdomains_count}` (seharusnya `None` agar tidak dikira 0 hasil)."
                            ),
                        )
                    )
                if technical_md and "`0` subdomain unik teramati" in technical_md:
                    issues.append(
                        QaIssue(
                            check_id="QA-06-TOOL-STATUS-SEPARATION",
                            severity="ERROR",
                            message="Laporan teknis menampilkan `0 subdomain unik teramati` padahal tool `crt_sh` gagal/dilewati.",
                        )
                    )

        # QA-07: Anti-Overclaiming & Honesty Check
        if technical_md and "TIDAK mengklaim" not in technical_md:
            issues.append(
                QaIssue(
                    check_id="QA-07-ANTI-OVERCLAIM",
                    severity="ERROR",
                    message="Laporan teknis tidak menyertakan disclaimer limitasi wajib (`TIDAK mengklaim`).",
                )
            )
        if business_md and "TIDAK mengklaim" not in business_md:
            issues.append(
                QaIssue(
                    check_id="QA-07-ANTI-OVERCLAIM",
                    severity="ERROR",
                    message="Laporan Business Owner tidak menyertakan disclaimer limitasi wajib (`TIDAK mengklaim`).",
                )
            )
        for f in findings:
            if f.finding_id.startswith("WEB-DEP-OUTDATED-") and f.validation_status == FindingStatus.CONFIRMED:
                issues.append(
                    QaIssue(
                        check_id="QA-07-ANTI-OVERCLAIM",
                        severity="ERROR",
                        message=f"Temuan kecocokan versi `{f.finding_id}` tidak boleh berstatus CONFIRMED tanpa validasi eksploitabilitas.",
                    )
                )
        for c in correlations or []:
            if c.correlation_id == "CORR-04-EMAIL-SPOOFING" and c.relationship_status == "PROVEN":
                issues.append(
                    QaIssue(
                        check_id="QA-07-ANTI-OVERCLAIM",
                        severity="ERROR",
                        message="Korelasi `CORR-04-EMAIL-SPOOFING` tidak boleh berstatus PROVEN jika DKIM selector khusus belum diperiksa.",
                    )
                )

        # QA-08: Secret Redaction Gate across all rendered outputs (full length scan)
        for label, text in (("technical_md", technical_md), ("business_md", business_md), ("report_json", report_json)):
            if not text:
                continue
            san = self.sanitizer.sanitize(text, max_length=len(text) + 1)
            if san.secrets_redacted > 0:
                issues.append(
                    QaIssue(
                        check_id="QA-08-SECRET-REDACTION",
                        severity="ERROR",
                        message=f"Terdeteksi {san.secrets_redacted} pola secret belum teredaksi pada artefak `{label}`.",
                    )
                )

        # QA-09: Cross-Format Consistency (JSON vs Technical MD vs Findings list)
        if report_json:
            try:
                parsed: dict[str, Any] = json.loads(report_json)
                json_ids = [item.get("finding_id") for item in parsed.get("findings", [])]
                expected_ids = [f.finding_id for f in findings]
                if sorted(json_ids) != sorted(expected_ids):
                    issues.append(
                        QaIssue(
                            check_id="QA-09-CROSS-FORMAT-CONSISTENCY",
                            severity="ERROR",
                            message="Daftar finding_id pada JSON tidak konsisten dengan daftar temuan aktual.",
                        )
                    )
            except json.JSONDecodeError as exc:
                issues.append(
                    QaIssue(
                        check_id="QA-09-CROSS-FORMAT-CONSISTENCY",
                        severity="ERROR",
                        message=f"Output JSON tidak valid: {exc}",
                    )
                )
        if technical_md:
            for f in findings:
                if f.finding_id not in technical_md:
                    issues.append(
                        QaIssue(
                            check_id="QA-09-CROSS-FORMAT-CONSISTENCY",
                            severity="ERROR",
                            message=f"Temuan `{f.finding_id}` hilang dari Laporan Teknis Markdown.",
                        )
                    )

        # QA-10: Authorization Boundary & Unassessed Mode Disclosure
        used = modes_used or []
        if (
            "MODE_C_AUTHORIZED_ACTIVE" not in used
            and not deferred_actions
            and technical_md
            and "Mode C" not in technical_md
        ):
            issues.append(
                QaIssue(
                    check_id="QA-10-AUTH-BOUNDARY",
                    severity="WARNING",
                    message="Mode C (pengujian aktif) tidak dijalankan tetapi belum didokumentasikan pada laporan.",
                )
            )

        # QA-11: CVSS v3.1 Score vs Finding Severity Band Alignment
        for f in findings:
            if f.severity != Severity.INFO and f.cvss_vector and f.cvss_vector.startswith("CVSS:3.1/"):
                try:
                    calc = calculate_cvss31(f.cvss_vector)
                    if calc.severity != f.severity:
                        issues.append(
                            QaIssue(
                                check_id="QA-11-CVSS-SEVERITY-ALIGNMENT",
                                severity="WARNING",
                                message=(
                                    f"Temuan `{f.finding_id}` berstatus {f.severity.value} sementara "
                                    f"vektor CVSS v3.1 (`{calc.score}`) masuk rentang {calc.severity.value}."
                                ),
                            )
                        )
                except ValueError:
                    pass

        # QA-12: Hallucination & Cross-Stack Template Drift Guard
        if profile is not None:
            stack_low = " ".join(t.name.lower() for t in profile.tech_stack)
            has_firebase = "firebase" in stack_low
            has_react_next = any(k in stack_low for k in ("next.js", "react"))
            spf_policy = str((profile.email_security or {}).get("spf_policy", "")).lower()
            for f in findings:
                rl = f.remediation_layers
                blob = " ".join(
                    [
                        f.remediation or "",
                        (rl.defensive_code_guidance or "") if rl else "",
                        (rl.permanent_remediation or "") if rl else "",
                    ]
                ).lower()
                if not has_firebase and ("firebase.json" in blob or "firestore.rules" in blob):
                    issues.append(
                        QaIssue(
                            check_id="QA-12-HALLUCINATION-STACK-DRIFT",
                            severity="ERROR",
                            message=f"Hallucination stack drift pada `{f.finding_id}`: menyebut Firebase pada target non-Firebase.",
                        )
                    )
                if not has_react_next and "dangerouslysetinnerhtml" in blob:
                    issues.append(
                        QaIssue(
                            check_id="QA-12-HALLUCINATION-STACK-DRIFT",
                            severity="ERROR",
                            message=f"Hallucination stack drift pada `{f.finding_id}`: menyebut React API pada target non-React.",
                        )
                    )
                if spf_policy == "missing" and f.finding_id.startswith("DNS-SPF-") and "spf ganda" in blob:
                    issues.append(
                        QaIssue(
                            check_id="QA-12-HALLUCINATION-STACK-DRIFT",
                            severity="ERROR",
                            message=f"Template drift pada `{f.finding_id}`: menyebut 'SPF ganda' padahal `spf_policy=missing`.",
                        )
                    )

        # QA-13: Structural Set-Cookie Raw Value Leak Guard
        if profile and "set-cookie" in profile.headers_observed:
            sc_val = profile.headers_observed["set-cookie"]
            cookie_attrs = {"path", "domain", "expires", "max-age", "samesite", "priority"}
            for segment in sc_val.replace("|", ";").split(";"):
                seg = segment.strip()
                if "=" not in seg:
                    continue
                k, v = seg.split("=", 1)
                if k.strip().lower() in cookie_attrs:
                    continue
                v_clean = v.strip()
                if len(v_clean) >= 12 and not v_clean.startswith("[REDACTED:"):
                    issues.append(
                        QaIssue(
                            check_id="QA-13-RAW-COOKIE-BLOB-GUARD",
                            severity="ERROR",
                            message=f"Nilai cookie mentah `{k.strip()}` belum teredaksi pada `profile.headers_observed['set-cookie']`.",
                        )
                    )
                    break

        # QA-14: Inter-Agent Consensus & Hallucination Flag Check
        if consensus_report is not None:
            for flag in consensus_report.hallucination_flags:
                issues.append(
                    QaIssue(
                        check_id="QA-14-AGENT-DISAGREEMENT-CHECK",
                        severity="ERROR",
                        message=f"Hallucination flag dari ConsensusEngine: {flag}",
                    )
                )
            for dis in consensus_report.disagreements:
                if dis.requires_human_review:
                    issues.append(
                        QaIssue(
                            check_id="QA-14-AGENT-DISAGREEMENT-CHECK",
                            severity="WARNING",
                            message=f"Ketidaksepakatan antar-agent `{dis.disagreement_id}` ({dis.agent_a} vs {dis.agent_b}) perlu tinjauan manusia.",
                        )
                    )

        # QA-15: URL-First Anti-Backend-Fabrication & External Uncertainty Boundary Gate (V9 Section 4)
        is_blackbox_only = "MODE_D_DEEP_ROOT_CAUSE" not in used
        if is_blackbox_only:
            for f in findings:
                ev_low = (f.sanitized_evidence or "").lower()
                text_to_check = f"{f.root_cause} {f.problem_description} {f.remediation}"
                m_fab = FABRICATED_INTERNAL_RE.search(text_to_check)
                if m_fab and m_fab.group(0).lower() not in ev_low:
                    issues.append(
                        QaIssue(
                            check_id="QA-15-ANTI-BACKEND-FABRICATION",
                            severity="ERROR",
                            message=(
                                f"Indikasi fabrikasi detail internal pada mode black-box `{f.finding_id}`: "
                                f"menyebut `{m_fab.group(0)}` tanpa bukti observasi maupun akses Mode D."
                            ),
                        )
                    )
                if not (f.external_verification_boundary or f.assessment_limitations).strip():
                    issues.append(
                        QaIssue(
                            check_id="QA-15-ANTI-BACKEND-FABRICATION",
                            severity="WARNING",
                            message=f"Temuan `{f.finding_id}` belum menjelaskan batas hal yang tidak dapat dipastikan dari pemeriksaan eksternal.",
                        )
                    )

        # QA-16: Completeness Honesty & Anti-Coverage-Overclaim Gate (V10)
        for label, txt in (("technical_md", technical_md), ("business_md", business_md)):
            if txt and OVERCLAIM_COVERAGE_RE.search(txt):
                issues.append(
                    QaIssue(
                        check_id="QA-16-COMPLETENESS-HONESTY",
                        severity="ERROR",
                        message=f"Artefak `{label}` mengandung klaim cakupan berlebihan (100% seluruh URL/kerentanan) yang tidak dapat dibuktikan secara eksternal.",
                    )
                )
        if profile is not None and profile.completeness_assessment is not None and technical_md:
            ca = profile.completeness_assessment
            is_incomplete = (
                ca.completeness_level != "HIGH_PUBLIC_SURFACE"
                or ca.uninspected_budget_count > 0
                or ca.uninspected_depth_count > 0
                or ca.inaccessible_count > 0
                or ca.spa_dynamic_shell_detected
                or ca.waf_or_challenge_detected
            )
            tech_low = technical_md.lower()
            has_disclosure = (
                ca.completeness_level.lower() in tech_low
                or "belum diperiksa" in tech_low
                or "tidak dapat diakses" in tech_low
                or "url coverage ledger" in tech_low
            )
            if is_incomplete and not has_disclosure:
                issues.append(
                    QaIssue(
                        check_id="QA-16-COMPLETENESS-HONESTY",
                        severity="ERROR",
                        message=(
                            f"Profil menunjukkan pemeriksaan belum lengkap (`{ca.completeness_level}`, "
                            f"belum diperiksa={ca.uninspected_budget_count + ca.uninspected_depth_count}, "
                            f"tidak dapat diakses={ca.inaccessible_count}), tetapi laporan teknis tidak mengungkapkan keterbatasan cakupan ini."
                        ),
                    )
                )

        # QA-17: Cognitive Architecture Honesty & Unresolved Contradiction Guard (V11)
        if working_memory:
            wm_contras = list(working_memory.get("contradictions") or [])
            for c_msg in wm_contras:
                for f in findings:
                    if f.finding_id in str(c_msg) and f.validation_status == FindingStatus.CONFIRMED:
                        issues.append(
                            QaIssue(
                                check_id="QA-17-COGNITIVE-HONESTY-AND-CONTRADICTION",
                                severity="ERROR",
                                message=(
                                    f"Temuan `{f.finding_id}` berstatus CONFIRMED padahal Working Memory mencatat "
                                    f"kontradiksi terbuka: {c_msg}"
                                ),
                            )
                        )
            llm_n = int(working_memory.get("llm_calls_executed", 0))
            if llm_n == 0 and technical_md and "diverifikasi oleh llm eksternal" in technical_md.lower():
                issues.append(
                    QaIssue(
                        check_id="QA-17-COGNITIVE-HONESTY-AND-CONTRADICTION",
                        severity="ERROR",
                        message="Laporan mengklaim verifikasi LLM eksternal padahal Working Memory mencatat `llm_calls_executed=0`.",
                    )
                )

        has_error = any(i.severity == "ERROR" for i in issues)
        return ReportQaResult(
            passed=not has_error,
            checks_run=checks_run,
            issues=issues,
        )
