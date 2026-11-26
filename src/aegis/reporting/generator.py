"""Professional Multi-Format Dual Report Generator (V2/V3/V4).

Supports:
- Standard bundle (Markdown, JSON, HTML, PDF) — backward compatible with V2
- V4 Dual Client Reports:
  1. Executive Report (simple Indonesian for business owners & decision makers)
  2. Technical Remediation Report (ALL 22 required V4 fields per finding + Website Profile +
     Tech Stack + STRIDE Threat Model + Risk Correlations + Patch Validations + Deferred/Not Assessed)
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    DeferredAction,
    PatchValidationResult,
    RiskCorrelation,
    Severity,
    ThreatScenario,
    WebsiteProfile,
)
from aegis.reporting.pdf_exporter import export_html_to_pdf

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

BASE_CSS = """
  :root { --text:#1e293b; --muted:#64748b; --border:#e2e8f0; }
  body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; color: var(--text); margin: 0; padding: 30px; background: #f8fafc; line-height: 1.55; }
  .container { max-width: 1020px; margin: 0 auto; background: #fff; padding: 36px; border-radius: 12px; box-shadow: 0 4px 20px rgba(15,23,42,.06); }
  h1, h2, h3 { color: #0f172a; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; background: #f1f5f9; padding: 16px; border-radius: 8px; margin: 16px 0; font-size: 14px; }
  .kpi-row { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 18px 0; }
  .kpi { text-align: center; padding: 12px; border-radius: 8px; border: 1px solid var(--border); }
  .sev-CRITICAL { background: #fef2f2; color: #991b1b; border-color: #fecaca; }
  .sev-HIGH { background: #fff7ed; color: #9a3412; border-color: #fed7aa; }
  .sev-MEDIUM { background: #fefce8; color: #854d0e; border-color: #fef08a; }
  .sev-LOW { background: #eff6ff; color: #1e40af; border-color: #bfdbfe; }
  .sev-INFO { background: #f8fafc; color: #475569; border-color: #e2e8f0; }
  .card { border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 16px; break-inside: avoid; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-right: 6px; margin-bottom: 4px; }
  table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 14px; }
  th, td { border: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; }
  code, pre { background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 13px; }
  pre { padding: 12px; overflow-x: auto; white-space: pre-wrap; }
  .disclaimer { background: #fffbeb; border-left: 4px solid #d97706; padding: 14px 16px; border-radius: 6px; margin-top: 24px; font-size: 14px; }
  @media print { body { background: #fff; padding: 0; } .container { box-shadow: none; padding: 0; } }
"""

EXECUTIVE_HTML_TEMPLATE = (
    "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
    "<title>AEGIS V4 Executive Security Report — {{ engagement_id }}</title>"
    f"<style>{BASE_CSS}</style></head><body><div class='container'>"
    """
  <h1>AEGIS V4 — Executive Security Intelligence Report</h1>
  <p style="color:var(--muted)">Ringkasan Bahasa Bisnis untuk Pemilik Sistem &amp; Pimpinan Organisasi</p>

  <div class="meta-grid">
    <div><strong>Engagement ID:</strong> {{ engagement_id }}</div>
    <div><strong>Klien / Target:</strong> {{ client_name }}</div>
    <div><strong>Otorisasi / Mode:</strong> {{ authorized_by }} ({{ modes_used }})</div>
    <div><strong>Tanggal Laporan:</strong> {{ generated_at }}</div>
    <div><strong>Cakupan:</strong> {{ scope_summary }}</div>
    <div><strong>Standar Acuan:</strong> OWASP ASVS 5.0, WSTG 4.2, STRIDE, CWE, KEV/EPSS</div>
  </div>

  <h2>1. Ringkasan Eksekutif</h2>
  <p>{{ executive_summary }}</p>
  <div class="kpi-row">
    {% for sev in ['CRITICAL','HIGH','MEDIUM','LOW','INFO'] %}
    <div class="kpi sev-{{ sev }}"><div style="font-size:24px;font-weight:700">{{ counts[sev] }}</div><div style="font-size:12px">{{ sev }}</div></div>
    {% endfor %}
  </div>

  {% if profile %}
  <h2>2. Profil Website &amp; Ringkasan Teknologi</h2>
  <div class="card">
    <p><strong>Domain:</strong> <code>{{ profile.domain }}</code> | <strong>URL Akhir:</strong> <code>{{ profile.final_url }}</code> (HTTP {{ profile.http_status }})</p>
    <p><strong>TLS:</strong> {{ profile.tls_summary.get('protocol_version', 'N/A') }} | <strong>HTTP→HTTPS:</strong> {{ profile.http_to_https_enforced }}</p>
    <p><strong>Teknologi Teridentifikasi:</strong> {% for t in profile.tech_stack %}<span class="badge" style="background:#e2e8f0">{{ t.name }}{% if t.version %} {{ t.version }}{% endif %}</span>{% else %}Belum teridentifikasi{% endfor %}</p>
  </div>
  {% endif %}

  <h2>3. Risiko Utama &amp; Dampak Bisnis</h2>
  {% for f in findings %}
  <div class="card">
    <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
    <span class="badge" style="background:#e2e8f0">{{ f.validation_status.value }}</span>
    <span class="badge" style="background:#f1f5f9">Patch: {{ f.patch_status.value }}</span>
    <h3>{{ loop.index }}. {{ f.title }}</h3>
    <p><strong>Dampak Pengguna:</strong> {{ f.user_impact }}</p>
    <p><strong>Dampak Bisnis:</strong> {{ f.business_impact }}</p>
    <p><strong>Langkah Perbaikan Utama:</strong> {{ f.remediation }}</p>
  </div>
  {% else %}<p>Tidak ditemukan kelemahan dalam cakupan pemeriksaan ini.</p>{% endfor %}

  {% if correlations %}
  <h2>4. Risiko Gabungan (Risk Correlation)</h2>
  {% for c in correlations %}
  <div class="card">
    <span class="badge sev-{{ c.combined_severity.value }}">{{ c.combined_severity.value }}</span>
    <span class="badge" style="background:#ede9fe;color:#5b21b6">{{ c.relationship_status }}</span>
    <strong>{{ c.title }}</strong>
    <p>{{ c.amplification_explanation }}</p>
    <p><strong>Prioritas Mitigasi:</strong> {{ c.mitigation_priority }}</p>
  </div>
  {% endfor %}
  {% endif %}

  <h2>5. Bagian yang Belum Dapat Diperiksa &amp; Rekomendasi Audit Lanjutan</h2>
  <ul>
    {% for d in deferred_actions %}
    <li><strong>[{{ d.mode.value }} — DITUNDA]</strong> {{ d.action }}: {{ d.reason }} <em>({{ d.authorization_needed }})</em></li>
    {% endfor %}
    <li>Kontrol otorisasi backend, logika bisnis internal, dan area di balik autentikasi memerlukan audit lanjutan Mode C/D terotorisasi.</li>
  </ul>

  <div class="disclaimer"><strong>Limitasi Pemeriksaan:</strong><br>{{ limitations }}</div>
</div></body></html>
"""
)

TECHNICAL_HTML_TEMPLATE = (
    "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
    "<title>AEGIS V4 Technical Remediation Report — {{ engagement_id }}</title>"
    f"<style>{BASE_CSS}</style></head><body><div class='container'>"
    """
  <h1>AEGIS V4 — Technical Remediation &amp; Security Intelligence Report</h1>
  <p style="color:var(--muted)">Laporan Teknis 22-Atribut untuk Developer &amp; Security Engineer</p>

  <div class="meta-grid">
    <div><strong>Engagement ID:</strong> {{ engagement_id }}</div>
    <div><strong>Klien / Target:</strong> {{ client_name }}</div>
    <div><strong>Otorisasi / Mode:</strong> {{ authorized_by }} ({{ modes_used }})</div>
    <div><strong>Tanggal Laporan:</strong> {{ generated_at }}</div>
    <div><strong>Cakupan:</strong> {{ scope_summary }}</div>
    <div><strong>Metodologi:</strong> OWASP ASVS 5.0, WSTG 4.2, STRIDE, CWE, OSV/KEV/EPSS</div>
  </div>

  <h2>1. Executive Summary &amp; Ringkasan Severity</h2>
  <p>{{ executive_summary }}</p>
  <div class="kpi-row">
    {% for sev in ['CRITICAL','HIGH','MEDIUM','LOW','INFO'] %}
    <div class="kpi sev-{{ sev }}"><div style="font-size:24px;font-weight:700">{{ counts[sev] }}</div><div style="font-size:12px">{{ sev }}</div></div>
    {% endfor %}
  </div>

  {% if profile %}
  <h2>2. Profil Website, DNS/CT &amp; Technology Stack</h2>
  <div class="card">
    <p><strong>Target:</strong> <code>{{ profile.target_url }}</code> → <code>{{ profile.final_url }}</code> (HTTP {{ profile.http_status }})</p>
    <p><strong>Email Security (DNS):</strong> SPF={{ profile.email_security.get('spf_policy', 'N/A') }} | DMARC={{ profile.email_security.get('dmarc_policy', 'N/A') }} | CAA={{ profile.email_security.get('caa_present', 'N/A') }}</p>
    <p><strong>Certificate Transparency Subdomains:</strong> {{ profile.ct_subdomains_count }} {% if profile.ct_sample_subdomains %}(contoh: {{ profile.ct_sample_subdomains[:5]|join(', ') }}){% endif %}</p>
    <p><strong>TLS:</strong> {{ profile.tls_summary }}</p>
    <p><strong>Sumber Informasi:</strong> {{ profile.sources_consulted|join(', ') }}</p>
    {% if profile.tech_stack %}
    <table><thead><tr><th>Teknologi</th><th>Kategori</th><th>Versi</th><th>Bukti</th><th>Keyakinan</th></tr></thead><tbody>
    {% for t in profile.tech_stack %}
    <tr><td>{{ t.name }}</td><td>{{ t.category }}</td><td>{{ t.version or '-' }}</td><td><code>{{ t.evidence }}</code></td><td>{{ (t.confidence*100)|int }}%</td></tr>
    {% endfor %}
    </tbody></table>
    {% endif %}
  </div>
  {% endif %}

  <h2>3. Daftar Temuan Lengkap (Format 22 Atribut AEGIS V4)</h2>
  {% for f in findings %}
  <div class="card">
    <div>
      <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
      <span class="badge" style="background:#e2e8f0">{{ f.validation_status.value }}</span>
      <span class="badge" style="background:#f1f5f9">Keyakinan: {{ (f.confidence*100)|int }}%</span>
      <span class="badge" style="background:#dcfce7;color:#166534">Patch: {{ f.patch_status.value }}</span>
      {% if f.cwe_id %}<span class="badge" style="background:#ede9fe;color:#5b21b6">{{ f.cwe_id }}</span>{% endif %}
      {% if f.cvss_score is not none %}<span class="badge" style="background:#f1f5f9">CVSS {{ f.cvss_score }}</span>{% endif %}
    </div>
    <h3>{{ loop.index }}. [{{ f.finding_id }}] {{ f.title }}</h3>
    <p><strong>Komponen Terdampak:</strong> <code>{{ f.affected_component }}</code> | <strong>Kontrol Gagal:</strong> {{ f.failed_security_control }}</p>
    <p><strong>Deskripsi Masalah:</strong> {{ f.problem_description }}</p>
    <p><strong>Bukti Teknis (Tersanitasi):</strong></p><pre>{{ f.sanitized_evidence }}</pre>
    <p><strong>Analisis Akar Penyebab ({{ f.root_cause_category.value }}, keyakinan {{ (f.root_cause_confidence*100)|int }}%):</strong> {{ f.root_cause }}</p>
    <p><strong>Skenario Risiko Konseptual:</strong> {{ f.conceptual_risk_scenario }}</p>
    <p><strong>Dampak Pengguna:</strong> {{ f.user_impact }} | <strong>Dampak Perusahaan:</strong> {{ f.business_impact }}</p>
    <p><strong>Hubungan dengan Kelemahan Lain:</strong> {{ f.related_finding_ids|join(', ') if f.related_finding_ids else 'Tidak ada korelasi langsung' }}</p>
    {% if f.remediation_layers %}
    <ul>
      <li><strong>Mitigasi Sementara:</strong> {{ f.remediation_layers.immediate_mitigation }}</li>
      <li><strong>Perbaikan Permanen:</strong> {{ f.remediation_layers.permanent_remediation }}</li>
      <li><strong>Defense in Depth:</strong> {{ f.remediation_layers.defense_in_depth }}</li>
      <li><strong>Monitoring &amp; Deteksi:</strong> {{ f.remediation_layers.monitoring_and_detection }}</li>
      <li><strong>Regression Prevention:</strong> {{ f.remediation_layers.regression_prevention }}</li>
      {% if f.remediation_layers.defensive_code_guidance %}<li><strong>Panduan Kode/Konfigurasi Defensif:</strong> <code>{{ f.remediation_layers.defensive_code_guidance }}</code></li>{% endif %}
      <li><strong>Kriteria Keberhasilan Perbaikan:</strong> {{ f.remediation_layers.verification_criteria }}</li>
    </ul>
    {% else %}
    <p><strong>Rekomendasi Perbaikan:</strong> {{ f.remediation }}</p>
    <p><strong>Retest Plan:</strong> {{ f.retest_plan }}</p>
    {% endif %}
    <p><strong>Risiko Residual:</strong> {{ f.residual_risk }}</p>
    <p><strong>Referensi Resmi:</strong> {{ f.official_references|join(' | ') if f.official_references else (f.asvs_ref or 'OWASP ASVS 5.0') }}</p>
    <p><strong>Limitasi Pemeriksaan Temuan:</strong> {{ f.assessment_limitations }}</p>
    {% if f.additional_info_needed %}<p><strong>Informasi Tambahan Dibutuhkan:</strong> {{ f.additional_info_needed }}</p>{% endif %}
  </div>
  {% else %}<p>Tidak ditemukan temuan dalam cakupan ini.</p>{% endfor %}

  {% if threats %}
  <h2>4. Threat Modeling (STRIDE &amp; OWASP)</h2>
  <table><thead><tr><th>ID</th><th>STRIDE / Domain</th><th>Skenario Konseptual</th><th>Bukti</th><th>Pencegahan Utama</th></tr></thead><tbody>
  {% for t in threats %}
  <tr><td><code>{{ t.threat_id }}</code></td><td><strong>{{ t.stride_category }}</strong><br>{{ t.risk_domain }}</td><td>{{ t.conceptual_scenario }}</td><td>{{ 'EVIDENCE' if t.evidence_backed else 'CONCEPTUAL' }}</td><td>{{ t.preventive_controls|join('; ') }}</td></tr>
  {% endfor %}
  </tbody></table>
  {% endif %}

  {% if correlations %}
  <h2>5. Risk Correlation Engine</h2>
  <table><thead><tr><th>ID</th><th>Status</th><th>Severity</th><th>Temuan Terkait</th><th>Penjelasan &amp; Prioritas</th></tr></thead><tbody>
  {% for c in correlations %}
  <tr><td><code>{{ c.correlation_id }}</code></td><td>{{ c.relationship_status }}</td><td>{{ c.combined_severity.value }}</td><td><code>{{ c.related_finding_ids|join(', ') }}</code></td><td>{{ c.amplification_explanation }}<br><strong>Prioritas:</strong> {{ c.mitigation_priority }}</td></tr>
  {% endfor %}
  </tbody></table>
  {% endif %}

  {% if patch_validations %}
  <h2>6. Patch Validation Results</h2>
  <table><thead><tr><th>Finding ID</th><th>Sebelum</th><th>Sesudah</th><th>Verified</th><th>Regresi</th><th>Catatan</th></tr></thead><tbody>
  {% for pv in patch_validations %}
  <tr><td><code>{{ pv.finding_id }}</code></td><td>{{ pv.before_status.value }}</td><td><strong>{{ pv.after_status.value }}</strong></td><td>{{ 'YES' if pv.verified else 'NO' }}</td><td>{{ 'PASS' if pv.regression_check_passed else 'FAIL' }}</td><td>{{ pv.side_effects_note }}</td></tr>
  {% endfor %}
  </tbody></table>
  {% endif %}

  {% if deferred_actions %}
  <h2>7. Aksi Ditunda / Belum Diperiksa (Non-Blocking Scope Guardian)</h2>
  <ul>
  {% for d in deferred_actions %}
    <li><strong>[{{ d.mode.value }}]</strong> <code>{{ d.action }}</code> ({{ d.target }}): {{ d.reason }} — <em>{{ d.authorization_needed }}</em></li>
  {% endfor %}
  </ul>
  {% endif %}

  <div class="disclaimer"><strong>8. Limitasi Pengujian Keseluruhan:</strong><br>{{ limitations }}</div>
</div></body></html>
"""
)


class ReportGenerator:
    """Generates V2 standard bundles AND V4 Dual Executive + Technical Client Security Reports."""

    def __init__(self) -> None:
        self.sanitizer = UntrustedDataSanitizer()
        self.jinja = Environment(autoescape=select_autoescape(["html"]))

    def _prepare_context(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        *,
        profile: WebsiteProfile | None = None,
        threats: list[ThreatScenario] | None = None,
        correlations: list[RiskCorrelation] | None = None,
        deferred_actions: list[DeferredAction] | None = None,
        patch_validations: list[PatchValidationResult] | None = None,
        modes_used: list[str] | None = None,
    ) -> dict[str, Any]:
        safe_findings: list[AegisFinding] = []
        for f in sorted(findings, key=lambda item: (SEVERITY_ORDER[item.severity], -item.confidence)):
            copy = f.model_copy(
                update={
                    "sanitized_evidence": self.sanitizer.sanitize(
                        f.sanitized_evidence
                    ).sanitized_text
                }
            )
            safe_findings.append(copy)

        cnt = Counter(f.severity.value for f in safe_findings)
        counts = {sev.value: cnt.get(sev.value, 0) for sev in Severity}
        confirmed_n = sum(1 for f in safe_findings if f.validation_status.value == "CONFIRMED")
        eng_id = contract.engagement_id if contract else f"intel-{(profile.domain if profile else 'public').replace('.', '-')}"
        client = contract.client_name if contract else (profile.domain if profile else "Public Target")
        auth_by = contract.authorized_by if contract else "Public Passive / Mode A+B"
        modes_str = ", ".join(modes_used or ["MODE_A_PASSIVE_INTEL", "MODE_B_DEEP_WEBSITE"])

        exec_summary = (
            f"Analisis keamanan untuk {client} ({eng_id}) pada mode [{modes_str}] "
            f"mengidentifikasi total {len(safe_findings)} temuan ({confirmed_n} terkonfirmasi langsung): "
            f"{counts['CRITICAL']} Critical, {counts['HIGH']} High, {counts['MEDIUM']} Medium, "
            f"{counts['LOW']} Low, dan {counts['INFO']} Info. "
            f"Teridentifikasi {len(correlations or [])} korelasi risiko gabungan dan "
            f"{len(threats or [])} skenario ancaman STRIDE konseptual. Seluruh bukti telah disanitasi."
        )
        limitations = (
            "Laporan ini merefleksikan kondisi sistem dalam batas cakupan, mode operasi, dan bukti yang "
            "dapat diakses secara sah. AEGIS TIDAK mengklaim bahwa seluruh kerentanan pada sistem target "
            "telah ditemukan; pengujian aktif, kontrol akses backend, dan logika bisnis internal "
            "memerlukan otorisasi Mode C/D serta akses lingkungan pengujian yang sesuai."
        )
        return {
            "engagement_id": eng_id,
            "client_name": client,
            "authorized_by": auth_by,
            "modes_used": modes_str,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
            "scope_summary": scope_summary,
            "executive_summary": exec_summary,
            "counts": counts,
            "findings": safe_findings,
            "profile": profile,
            "threats": threats or [],
            "correlations": correlations or [],
            "deferred_actions": deferred_actions or [],
            "patch_validations": patch_validations or [],
            "limitations": limitations,
        }

    def render_markdown(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        **kwargs: Any,
    ) -> str:
        """Renders the full Technical Remediation Report in Markdown (22 V4 fields per finding)."""
        ctx = self._prepare_context(contract, findings, scope_summary, **kwargs)
        lines = [
            f"# Laporan Teknis Audit & Remediasi AEGIS V4 — {ctx['engagement_id']}",
            "",
            f"- **Klien / Target:** {ctx['client_name']}",
            f"- **Otorisasi / Mode:** {ctx['authorized_by']} ({ctx['modes_used']})",
            f"- **Tanggal:** {ctx['generated_at']}",
            f"- **Cakupan:** {ctx['scope_summary']}",
            "- **Metodologi:** OWASP ASVS 5.0, OWASP WSTG 4.2, STRIDE, CWE, OSV/KEV/EPSS",
            "",
            "## 1. Executive Summary",
            ctx["executive_summary"],
            "",
            "| Critical | High | Medium | Low | Info |",
            "| :---: | :---: | :---: | :---: | :---: |",
            f"| {ctx['counts']['CRITICAL']} | {ctx['counts']['HIGH']} | {ctx['counts']['MEDIUM']} | {ctx['counts']['LOW']} | {ctx['counts']['INFO']} |",
        ]

        profile: WebsiteProfile | None = ctx["profile"]
        if profile:
            lines.extend(
                [
                    "",
                    "## 2. Profil Website & Technology Stack",
                    f"- **Domain:** `{profile.domain}` | **Final URL:** `{profile.final_url}` (HTTP `{profile.http_status}`)",
                    f"- **HTTP -> HTTPS:** `{profile.http_to_https_enforced}` | **TLS:** `{profile.tls_summary.get('protocol_version', 'N/A')}`",
                    f"- **Email Security (DNS):** SPF=`{profile.email_security.get('spf_policy', 'N/A')}`, DMARC=`{profile.email_security.get('dmarc_policy', 'N/A')}`, CAA=`{profile.email_security.get('caa_present', 'N/A')}`",
                    f"- **Certificate Transparency:** `{profile.ct_subdomains_count}` subdomain unik teramati",
                    f"- **Sumber Informasi:** {', '.join(profile.sources_consulted) or 'N/A'}",
                ]
            )
            if profile.tech_stack:
                lines.append("- **Technology Stack:** " + ", ".join(f"{t.name}{' ' + t.version if t.version else ''} ({t.category})" for t in profile.tech_stack))

        lines.extend(["", "## 3. Daftar Temuan Lengkap (22 Atribut AEGIS V4)"])
        if not ctx["findings"]:
            lines.append("\nTidak ada temuan dalam cakupan ini.\n")
        for idx, f in enumerate(ctx["findings"], start=1):
            lines.extend(
                [
                    "",
                    f"### {idx}. [{f.severity.value}] {f.title}",
                    f"1. **Finding ID:** `{f.finding_id}`",
                    f"2. **Nama Kelemahan:** {f.title}",
                    f"3. **Komponen Terdampak:** `{f.affected_component}`",
                    f"4. **Severity:** `{f.severity.value}` (CVSS: `{f.cvss_score if f.cvss_score is not None else 'N/A'}`)",
                    f"5. **Confidence Level:** `{int(f.confidence * 100)}%`",
                    f"6. **Status Validasi / Patch:** `{f.validation_status.value}` / `{f.patch_status.value}`",
                    f"7. **Bukti Teknis Tersanitasi:** `{f.sanitized_evidence}`",
                    f"8. **Deskripsi Masalah:** {f.problem_description or f.title}",
                    f"9. **Analisis Akar Penyebab:** [{f.root_cause_category.value}, keyakinan {int(f.root_cause_confidence * 100)}%] {f.root_cause}",
                    f"10. **Skenario Risiko Konseptual:** {f.conceptual_risk_scenario or 'N/A'}",
                    f"11. **Potensi Dampak Pengguna:** {f.user_impact}",
                    f"12. **Potensi Dampak Perusahaan:** {f.business_impact}",
                    f"13. **Hubungan dengan Kelemahan Lain:** {', '.join(f.related_finding_ids) if f.related_finding_ids else 'Tidak ada korelasi langsung'}",
                ]
            )
            if f.remediation_layers:
                rl = f.remediation_layers
                lines.extend(
                    [
                        f"14. **Rekomendasi Mitigasi Sementara:** {rl.immediate_mitigation}",
                        f"15. **Rekomendasi Perbaikan Permanen:** {rl.permanent_remediation}",
                        f"16. **Panduan Kode/Konfigurasi Defensif:** `{rl.defensive_code_guidance or 'Sesuaikan pada konfigurasi server/aplikasi terkait.'}`",
                        f"17. **Rekomendasi Monitoring:** {rl.monitoring_and_detection}",
                        f"18. **Kriteria Keberhasilan Perbaikan:** {rl.verification_criteria}",
                        f"19. **Regression Prevention:** {rl.regression_prevention}",
                        f"20. **Risiko Residual:** {rl.residual_risk}",
                    ]
                )
            else:
                lines.extend(
                    [
                        f"14. **Mitigasi & Perbaikan:** {f.remediation}",
                        f"18. **Retest Plan:** {f.retest_plan}",
                        f"20. **Risiko Residual:** {f.residual_risk}",
                    ]
                )
            refs = ", ".join(f.official_references) if f.official_references else (f.asvs_ref or "OWASP ASVS 5.0")
            lines.extend(
                [
                    f"21. **Referensi Resmi:** {refs}",
                    f"22. **Limitasi Pemeriksaan Temuan:** {f.assessment_limitations}",
                ]
            )
            if f.additional_info_needed:
                lines.append(f"- **Informasi Tambahan Dibutuhkan:** {f.additional_info_needed}")

        if ctx["threats"]:
            lines.extend(["", "## 4. Threat Modeling (STRIDE & OWASP)"])
            for t in ctx["threats"]:
                lines.append(f"- **[{t.threat_id} | {t.stride_category}] {t.title}** ({'EVIDENCE' if t.evidence_backed else 'CONCEPTUAL'}): {t.conceptual_scenario}")

        if ctx["correlations"]:
            lines.extend(["", "## 5. Risk Correlation Engine"])
            for c in ctx["correlations"]:
                lines.append(f"- **[{c.correlation_id} | {c.relationship_status} | {c.combined_severity.value}] {c.title}**: {c.amplification_explanation} *(Prioritas: {c.mitigation_priority})*")

        if ctx["deferred_actions"]:
            lines.extend(["", "## 6. Bagian Belum Diperiksa / Ditunda (Non-Blocking Scope Guardian)"])
            for d in ctx["deferred_actions"]:
                lines.append(f"- **[{d.mode.value}]** `{d.action}`: {d.reason} — *{d.authorization_needed}*")

        lines.extend(["", "## 7. Limitasi Pengujian Keseluruhan", ctx["limitations"], ""])
        return "\n".join(lines)

    def render_executive_markdown(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        **kwargs: Any,
    ) -> str:
        """Renders simplified Executive Report in Indonesian for business owners."""
        ctx = self._prepare_context(contract, findings, scope_summary, **kwargs)
        lines = [
            f"# Executive Security Report AEGIS V4 — {ctx['engagement_id']}",
            "",
            f"- **Klien / Website:** {ctx['client_name']}",
            f"- **Tanggal:** {ctx['generated_at']}",
            f"- **Mode Analisis:** {ctx['modes_used']}",
            "",
            "## 1. Ringkasan Untuk Pemilik Bisnis",
            ctx["executive_summary"],
            "",
            "## 2. Prioritas Perbaikan",
        ]
        for idx, f in enumerate(ctx["findings"], start=1):
            lines.append(
                f"{idx}. **[{f.severity.value} | {f.validation_status.value}] {f.title}** — "
                f"Dampak Bisnis: {f.business_impact} Solusi Utama: {f.remediation}"
            )
        if not ctx["findings"]:
            lines.append("Tidak ditemukan masalah keamanan pada cakupan yang diperiksa.")
        if ctx["deferred_actions"]:
            lines.extend(["", "## 3. Bagian yang Belum Diperiksa & Saran Audit Lanjutan"])
            for d in ctx["deferred_actions"]:
                lines.append(f"- **{d.mode.value}:** {d.reason} ({d.authorization_needed})")
        lines.extend(["", "## 4. Limitasi Pemeriksaan", ctx["limitations"], ""])
        return "\n".join(lines)

    def render_json(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        **kwargs: Any,
    ) -> str:
        ctx = self._prepare_context(contract, findings, scope_summary, **kwargs)
        payload = {
            "engagement_id": ctx["engagement_id"],
            "client_name": ctx["client_name"],
            "authorized_by": ctx["authorized_by"],
            "modes_used": ctx["modes_used"],
            "generated_at": ctx["generated_at"],
            "scope_summary": ctx["scope_summary"],
            "executive_summary": ctx["executive_summary"],
            "counts": ctx["counts"],
            "profile": ctx["profile"].model_dump(mode="json") if ctx["profile"] else None,
            "findings": [f.model_dump(mode="json") for f in ctx["findings"]],
            "threats": [t.model_dump(mode="json") for t in ctx["threats"]],
            "correlations": [c.model_dump(mode="json") for c in ctx["correlations"]],
            "deferred_actions": [d.model_dump(mode="json") for d in ctx["deferred_actions"]],
            "patch_validations": [p.model_dump(mode="json") for p in ctx["patch_validations"]],
            "limitations": ctx["limitations"],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    def render_html(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        *,
        variant: str = "technical",
        **kwargs: Any,
    ) -> str:
        ctx = self._prepare_context(contract, findings, scope_summary, **kwargs)
        tmpl = self.jinja.from_string(
            EXECUTIVE_HTML_TEMPLATE if variant == "executive" else TECHNICAL_HTML_TEMPLATE
        )
        return tmpl.render(**ctx)

    def write_bundle(
        self,
        out_dir: Path,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        *,
        include_pdf: bool = False,
        dual_reports: bool = False,
        **kwargs: Any,
    ) -> dict[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        eng_id = (
            contract.engagement_id
            if contract
            else f"intel-{(kwargs.get('profile').domain if kwargs.get('profile') else 'public').replace('.', '-')}"
        )
        stem = f"aegis_report_{eng_id}"
        md_path = out_dir / f"{stem}.md"
        json_path = out_dir / f"{stem}.json"
        html_path = out_dir / f"{stem}.html"
        md_path.write_text(self.render_markdown(contract, findings, scope_summary, **kwargs), encoding="utf-8")
        json_path.write_text(self.render_json(contract, findings, scope_summary, **kwargs), encoding="utf-8")
        html_path.write_text(self.render_html(contract, findings, scope_summary, variant="technical", **kwargs), encoding="utf-8")
        bundle: dict[str, Path] = {"markdown": md_path, "json": json_path, "html": html_path}
        if include_pdf:
            pdf_path = out_dir / f"{stem}.pdf"
            ok, _ = export_html_to_pdf(html_path, pdf_path)
            if ok:
                bundle["pdf"] = pdf_path

        if dual_reports:
            exec_md = out_dir / f"{stem}_executive.md"
            exec_html = out_dir / f"{stem}_executive.html"
            exec_md.write_text(
                self.render_executive_markdown(contract, findings, scope_summary, **kwargs),
                encoding="utf-8",
            )
            exec_html.write_text(
                self.render_html(contract, findings, scope_summary, variant="executive", **kwargs),
                encoding="utf-8",
            )
            bundle["executive_markdown"] = exec_md
            bundle["executive_html"] = exec_html
            if include_pdf:
                exec_pdf = out_dir / f"{stem}_executive.pdf"
                ok_exec, _ = export_html_to_pdf(exec_html, exec_pdf)
                if ok_exec:
                    bundle["executive_pdf"] = exec_pdf
        return bundle
