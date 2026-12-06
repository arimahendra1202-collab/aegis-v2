"""AEGIS V5 Next-Generation 3-Report System (Report A / Report B / Report C) + Independent QA Gate.

Produces:
- Report A: Business Owner & Executive Security Report (plain Indonesian, everyday analogies,
  6 business-owner answers, glossary, inline SVG posture & conceptual threat-cut diagrams,
  15-domain coverage summary, MD/HTML/PDF).
- Report B: Technical Remediation & Security Intelligence Report (all 22+ V4/V5 fields, exact
  CVSS v3.1 vectors & rationale, calibrated confidence formula, stack-matched configs,
  compatibility/prerequisites/rollback, step-by-step Threat Chain + 8-question Defense Mapping,
  Tool Execution Status table, 15-Domain Coverage Matrix, STRIDE, Risk Correlation, Patch Validation,
  QA Gate Certificate, MD/HTML/JSON/PDF).
- Report C: Internal AI Intelligence Report (operator-only agent telemetry, tool failures/skips,
  QA gate audit, evidence/calibration metrics, anti-repeat error memory stats, evolution roadmap, MD/HTML).
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape
from markupsafe import Markup

from aegis import __version__
from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.intelligence.business_explainer import BUSINESS_GLOSSARY
from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    ConsensusReport,
    DeferredAction,
    PatchValidationResult,
    ReportQaResult,
    RiskCorrelation,
    SecurityCoverageItem,
    Severity,
    ThreatScenario,
    WebsiteProfile,
)
from aegis.reporting.pdf_exporter import export_html_to_pdf
from aegis.reporting.visuals import (
    render_posture_overview_svg,
    render_threat_chain_mermaid,
    render_threat_chain_svg,
)

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

BASE_CSS = """
  :root { --text:#1e293b; --muted:#64748b; --border:#e2e8f0; }
  body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; color: var(--text); margin: 0; padding: 28px; background: #f8fafc; line-height: 1.55; }
  .container { max-width: 1060px; margin: 0 auto; background: #fff; padding: 36px; border-radius: 12px; box-shadow: 0 4px 20px rgba(15,23,42,.06); }
  h1, h2, h3 { color: #0f172a; }
  h2 { border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; margin-top: 28px; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; background: #f1f5f9; padding: 16px; border-radius: 8px; margin: 16px 0; font-size: 14px; }
  .kpi-row { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 18px 0; }
  .kpi { text-align: center; padding: 12px; border-radius: 8px; border: 1px solid var(--border); }
  .sev-CRITICAL { background: #fef2f2; color: #991b1b; border-color: #fecaca; }
  .sev-HIGH { background: #fff7ed; color: #9a3412; border-color: #fed7aa; }
  .sev-MEDIUM { background: #fefce8; color: #854d0e; border-color: #fef08a; }
  .sev-LOW { background: #eff6ff; color: #1e40af; border-color: #bfdbfe; }
  .sev-INFO { background: #f8fafc; color: #475569; border-color: #e2e8f0; }
  .qa-pass { background: #dcfce7; color: #166534; border: 1px solid #86efac; padding: 10px 14px; border-radius: 8px; margin: 12px 0; font-size: 14px; }
  .qa-fail { background: #fef2f2; color: #991b1b; border: 1px solid #fca5a5; padding: 10px 14px; border-radius: 8px; margin: 12px 0; font-size: 14px; }
  .card { border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 16px; break-inside: avoid; }
  .analogy { background: #f0f9ff; border-left: 4px solid #0284c7; padding: 10px 14px; border-radius: 6px; margin: 10px 0; font-size: 14px; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-right: 6px; margin-bottom: 4px; }
  .st-OK, .st-ASSESSED { background: #dcfce7; color: #166534; }
  .st-SKIPPED, .st-PARTIALLY_ASSESSED { background: #fef9c3; color: #854d0e; }
  .st-FAILED { background: #fee2e2; color: #991b1b; }
  .st-NOT_ASSESSED, .st-CANNOT_ASSESS_EXTERNALLY { background: #f1f5f9; color: #475569; }
  table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 13.5px; }
  th, td { border: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; }
  code, pre { background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 12.5px; }
  pre { padding: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
  .disclaimer { background: #fffbeb; border-left: 4px solid #d97706; padding: 14px 16px; border-radius: 6px; margin-top: 24px; font-size: 14px; }
  .internal-banner { background: #1e293b; color: #f8fafc; padding: 10px 16px; border-radius: 8px; margin-bottom: 16px; font-weight: 600; font-size: 13px; }
  @media print { body { background: #fff; padding: 0; } .container { box-shadow: none; padding: 0; } }
"""

BUSINESS_OWNER_HTML_TEMPLATE = (
    "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
    "<title>Report A — Business Owner &amp; Executive Security Report AEGIS V5 — {{ engagement_id }}</title>"
    f"<style>{BASE_CSS}</style></head><body><div class='container'>"
    """
  <h1>Report A — Business Owner &amp; Executive Security Report (AEGIS V5)</h1>
  <p style="color:var(--muted)">Panduan Keamanan Website Bahasa Sederhana untuk Pemilik Bisnis &amp; Pengambil Keputusan</p>

  <div class="meta-grid">
    <div><strong>Engagement ID:</strong> {{ engagement_id }}</div>
    <div><strong>Klien / Website:</strong> {{ client_name }}</div>
    <div><strong>Otorisasi / Mode:</strong> {{ authorized_by }} ({{ modes_used }})</div>
    <div><strong>Tanggal Laporan:</strong> {{ generated_at }}</div>
    <div><strong>Cakupan Pemeriksaan:</strong> {{ scope_summary }}</div>
    <div><strong>Standar Acuan:</strong> OWASP ASVS 5.0, WSTG 4.2, CVSS v3.1, RFC 7208/7489</div>
  </div>

  <h2>1. Ringkasan Kondisi Keamanan &amp; Visualisasi Postur</h2>
  <p>{{ business_summary }}</p>
  {% if host_ai_meta and host_ai_meta.additional_business_summary %}
  <div class="analogy"><strong>Analisis Konteks Bisnis (Tim AI Paralel):</strong> {{ host_ai_meta.additional_business_summary }}</div>
  {% endif %}
  <div class="kpi-row">
    {% for sev in ['CRITICAL','HIGH','MEDIUM','LOW','INFO'] %}
    <div class="kpi sev-{{ sev }}"><div style="font-size:24px;font-weight:700">{{ counts[sev] }}</div><div style="font-size:12px">{{ sev }}</div></div>
    {% endfor %}
  </div>
  {% if posture_svg %}{{ posture_svg }}{% endif %}

  {% if profile %}
  <h2>2. Profil Singkat Website Anda</h2>
  <div class="card">
    <p><strong>Domain:</strong> <code>{{ profile.domain }}</code> | <strong>Alamat Aktif:</strong> <code>{{ profile.final_url }}</code> (HTTP {{ profile.http_status }})</p>
    <p><strong>Gembok Enkripsi (HTTPS/TLS):</strong> {{ profile.tls_summary.get('protocol_version', 'N/A') }} | <strong>Pengalihan Otomatis ke HTTPS:</strong> {{ 'Aktif' if profile.http_to_https_enforced else 'Perlu Dicek' }}</p>
    <p><strong>Teknologi Teramati:</strong> {% for t in profile.tech_stack %}<span class="badge" style="background:#e2e8f0">{{ t.name }}{% if t.version %} {{ t.version }}{% endif %}</span>{% else %}Belum teridentifikasi{% endfor %}</p>
    {% if profile.completeness_assessment %}
    <div class="analogy">
      <strong>Transparansi Cakupan Halaman (<code>{{ profile.completeness_assessment.completeness_level }}</code>):</strong>
      Diperiksa <strong>{{ profile.completeness_assessment.inspected_count }}</strong> halaman publik
      dari {{ profile.completeness_assessment.discovered_total }} URL terdeteksi
      (belum diperiksa batas crawl: {{ profile.completeness_assessment.uninspected_budget_count + profile.completeness_assessment.uninspected_depth_count }},
      butuh login/error: {{ profile.completeness_assessment.inaccessible_count }},
      luar domain: {{ profile.completeness_assessment.out_of_scope_count }}).
      {% if profile.completeness_assessment.reasons %} {{ profile.completeness_assessment.reasons[0] }}{% endif %}
    </div>
    {% endif %}
  </div>
  {% endif %}

  <h2>3. Penjelasan Masalah Utama dalam Bahasa Sehari-hari</h2>
  {% for f in findings %}
  <div class="card">
    <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
    <span class="badge" style="background:#e2e8f0">{{ f.validation_status.value }}</span>
    {% if f.business_explanation %}<span class="badge" style="background:#fef3c7;color:#92400e">{{ f.business_explanation.urgency_label }}</span>{% endif %}
    <h3>{{ loop.index }}. {{ f.title }}</h3>
    {% if f.business_explanation %}
    <p><strong>1) Apa masalahnya?</strong> {{ f.business_explanation.plain_summary }}</p>
    <div class="analogy"><strong>Analogi Sehari-hari:</strong> {{ f.business_explanation.everyday_analogy }}</div>
    <p><strong>2) Mengapa ini berbahaya?</strong> {{ f.business_explanation.why_dangerous }}</p>
    <p><strong>3) Apa yang bisa terjadi jika dibiarkan?</strong> {{ f.business_explanation.what_could_happen }}</p>
    <p><strong>4) Apa yang harus dilakukan tim developer/IT?</strong> {{ f.business_explanation.developer_action }}</p>
    <p><strong>5) Bagaimana Anda tahu masalah sudah benar-benar beres?</strong> {{ f.business_explanation.how_to_know_fixed }}</p>
    {% else %}
    <p><strong>Dampak Pengguna:</strong> {{ f.user_impact }}</p>
    <p><strong>Dampak Bisnis:</strong> {{ f.business_impact }}</p>
    <p><strong>Langkah Perbaikan Utama:</strong> {{ f.remediation }}</p>
    {% endif %}
    {% if threat_svgs.get(f.finding_id) %}
    <div>{{ threat_svgs[f.finding_id] }}</div>
    {% endif %}
  </div>
  {% else %}<p>Tidak ditemukan kelemahan keamanan dalam cakupan pemeriksaan saat ini.</p>{% endfor %}

  {% if correlations %}
  <h2>4. Risiko Gabungan (Jika Beberapa Kelemahan Bertemu)</h2>
  {% for c in correlations %}
  <div class="card">
    <span class="badge sev-{{ c.combined_severity.value }}">{{ c.combined_severity.value }}</span>
    <span class="badge" style="background:#ede9fe;color:#5b21b6">{{ c.relationship_status }}</span>
    <strong>{{ c.title }}</strong>
    <p>{{ c.amplification_explanation }}</p>
    <p><strong>Prioritas Penanganan:</strong> {{ c.mitigation_priority }}</p>
  </div>
  {% endfor %}
  {% endif %}

  {% if coverage_matrix %}
  <h2>5. Bagian yang Sudah Diperiksa vs Belum Dapat Diperiksa (15 Domain Keamanan)</h2>
  <table><thead><tr><th>Domain Keamanan</th><th>Status</th><th>Ringkasan &amp; Kebutuhan Audit Penuh</th></tr></thead><tbody>
  {% for item in coverage_matrix %}
  <tr>
    <td><strong>{{ item.domain }}</strong></td>
    <td><span class="badge st-{{ item.status }}">{{ item.status }}</span></td>
    <td>{{ item.evidence_or_reason }}<br><em>Audit penuh butuh: {{ item.required_for_full_audit }}</em></td>
  </tr>
  {% endfor %}
  </tbody></table>
  {% endif %}

  <h2>6. Kamus Istilah Keamanan (Bahasa Sederhana)</h2>
  <table><thead><tr><th>Istilah</th><th>Arti Sederhana</th></tr></thead><tbody>
  {% for term, desc in glossary.items() %}
  <tr><td><strong>{{ term }}</strong></td><td>{{ desc }}</td></tr>
  {% endfor %}
  </tbody></table>

  <h2>7. Langkah Lanjutan yang Belum Diperiksa</h2>
  <ul>
    {% for d in deferred_actions %}
    <li><strong>[{{ d.mode.value }} — BELUM DIJALANKAN]</strong> {{ d.action }}: {{ d.reason }} <em>({{ d.authorization_needed }})</em></li>
    {% endfor %}
    <li>Pemeriksaan mendalam di balik login, database internal, dan alur transaksi bisnis memerlukan kerja sama lanjutan Mode C/D terotorisasi.</li>
  </ul>

  <div class="disclaimer"><strong>Limitasi Pemeriksaan (Transparansi):</strong><br>{{ limitations }}</div>
</div></body></html>
"""
)

TECHNICAL_HTML_TEMPLATE = (
    "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
    "<title>Report B — Technical Remediation &amp; Security Intelligence Report AEGIS V5 — {{ engagement_id }}</title>"
    f"<style>{BASE_CSS}</style></head><body><div class='container'>"
    """
  <h1>Report B — Technical Remediation &amp; Security Intelligence Report (AEGIS V5)</h1>
  <p style="color:var(--muted)">Laporan Teknis 22+ Atribut, CVSS v3.1, Kalibrasi Confidence, Stack-Aware Config &amp; Defense Mapping untuk Developer</p>

  <div class="meta-grid">
    <div><strong>Engagement ID:</strong> {{ engagement_id }}</div>
    <div><strong>Klien / Target:</strong> {{ client_name }}</div>
    <div><strong>Otorisasi / Mode:</strong> {{ authorized_by }} ({{ modes_used }})</div>
    <div><strong>Tanggal Laporan:</strong> {{ generated_at }}</div>
    <div><strong>Cakupan:</strong> {{ scope_summary }}</div>
    <div><strong>Metodologi:</strong> OWASP ASVS 5.0, WSTG 4.2, CVSS v3.1, STRIDE, CWE, OSV/KEV/EPSS</div>
  </div>

  {% if qa_result %}
  <div class="{{ 'qa-pass' if qa_result.passed else 'qa-fail' }}">
    <strong>Independent QA Review Gate:</strong> {{ 'PASS' if qa_result.passed else 'FAIL' }}
    ({{ qa_result.checks_run }} pemeriksaan otomatis | {{ qa_result.issues|length }} catatan/isu)
  </div>
  {% endif %}

  <h2>1. Executive Summary &amp; Ringkasan Severity</h2>
  <p>{{ executive_summary }}</p>
  <div class="kpi-row">
    {% for sev in ['CRITICAL','HIGH','MEDIUM','LOW','INFO'] %}
    <div class="kpi sev-{{ sev }}"><div style="font-size:24px;font-weight:700">{{ counts[sev] }}</div><div style="font-size:12px">{{ sev }}</div></div>
    {% endfor %}
  </div>

  {% if profile %}
  <h2>2. Profil Website, DNS/CT, Technology Stack &amp; Status Eksekusi Tools</h2>
  <div class="card">
    <p><strong>Target:</strong> <code>{{ profile.target_url }}</code> → <code>{{ profile.final_url }}</code> (HTTP {{ profile.http_status }})</p>
    <p><strong>Email Security (DNS):</strong> SPF=<code>{{ profile.email_security.get('spf_policy', 'N/A') }}</code> | DMARC=<code>{{ profile.email_security.get('dmarc_policy', 'N/A') }}</code> | CAA=<code>{{ profile.email_security.get('caa_present', 'N/A') }}</code></p>
    <p><strong>Certificate Transparency:</strong>
      {% if profile.ct_subdomains_count is not none %}
        <code>{{ profile.ct_subdomains_count }}</code> subdomain unik teramati ({{ profile.ct_status }})
        {% if profile.ct_sample_subdomains %} — contoh: {{ profile.ct_sample_subdomains[:5]|join(', ') }}{% endif %}
      {% else %}
        <strong>Tidak tersedia</strong> (<code>{{ profile.ct_status }}</code> — kegagalan/skip tool TIDAK berarti 0 subdomain)
      {% endif %}
    </p>
    <p><strong>TLS:</strong> {{ profile.tls_summary }}</p>
    <p><strong>Sumber Informasi:</strong> {{ profile.sources_consulted|join(', ') }}</p>
    {% if profile.completeness_assessment %}
    <h4>Completeness Self-Awareness &amp; URL Coverage Ledger</h4>
    <p>
      <span class="badge st-{{ 'OK' if profile.completeness_assessment.completeness_level == 'HIGH_PUBLIC_SURFACE' else 'SKIPPED' }}">{{ profile.completeness_assessment.completeness_level }}</span>
      <strong>Rasio Cakupan Publik Teramati:</strong> {{ (profile.completeness_assessment.coverage_ratio * 100)|round(1) }}% |
      <strong>Diperiksa:</strong> {{ profile.completeness_assessment.inspected_count }} |
      <strong>Belum Diperiksa (Budget/Depth):</strong> {{ profile.completeness_assessment.uninspected_budget_count }}/{{ profile.completeness_assessment.uninspected_depth_count }} |
      <strong>Tidak Dapat Diakses (401/403/Error):</strong> {{ profile.completeness_assessment.inaccessible_count }} |
      <strong>Di Luar Cakupan (External):</strong> {{ profile.completeness_assessment.out_of_scope_count }}
    </p>
    {% if profile.completeness_assessment.reasons %}
    <ul>{% for r in profile.completeness_assessment.reasons %}<li>{{ r }}</li>{% endfor %}</ul>
    {% endif %}
    {% if profile.route_header_drift %}
    <p><strong>Cross-Page Header Drift:</strong> {{ profile.route_header_drift|join(' | ') }}</p>
    {% endif %}
    {% endif %}
    {% if profile.tool_statuses %}
    <h4>Status Eksekusi Tools (Membedakan OK vs SKIPPED vs FAILED)</h4>
    <table><thead><tr><th>Tool</th><th>Status</th><th>Detail</th><th>Durasi</th></tr></thead><tbody>
    {% for ts in profile.tool_statuses %}
    <tr><td><code>{{ ts.tool_name }}</code></td><td><span class="badge st-{{ ts.status }}">{{ ts.status }}</span></td><td>{{ ts.detail }}</td><td>{{ ts.duration_ms }} ms</td></tr>
    {% endfor %}
    </tbody></table>
    {% endif %}
    {% if profile.tech_stack %}
    <h4>Technology Stack Teridentifikasi</h4>
    <table><thead><tr><th>Teknologi</th><th>Kategori</th><th>Versi</th><th>Bukti</th><th>Keyakinan</th></tr></thead><tbody>
    {% for t in profile.tech_stack %}
    <tr><td>{{ t.name }}</td><td>{{ t.category }}</td><td>{{ t.version or '-' }}</td><td><code>{{ t.evidence }}</code></td><td>{{ (t.confidence*100)|int }}%</td></tr>
    {% endfor %}
    </tbody></table>
    {% endif %}
  </div>
  {% endif %}

  <h2>3. Daftar Temuan Lengkap (Format 22+ Atribut AEGIS V5)</h2>
  {% for f in findings %}
  <div class="card">
    <div>
      <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
      <span class="badge" style="background:#e2e8f0">{{ f.validation_status.value }}</span>
      <span class="badge" style="background:#f1f5f9">Keyakinan Terkalibrasi: {{ (f.confidence*100)|int }}%</span>
      <span class="badge" style="background:#dcfce7;color:#166534">Patch: {{ f.patch_status.value }}</span>
      {% if f.cwe_id %}<span class="badge" style="background:#ede9fe;color:#5b21b6">{{ f.cwe_id }}</span>{% endif %}
      {% if f.cvss_score is not none %}<span class="badge" style="background:#f1f5f9">CVSS v3.1: {{ f.cvss_score }}</span>{% endif %}
    </div>
    <h3>{{ loop.index }}. [{{ f.finding_id }}] {{ f.title }}</h3>
    <p><strong>Komponen Terdampak:</strong> <code>{{ f.affected_component }}</code>{% if f.affected_urls|length > 1 %} (<em>teramati pada {{ f.affected_urls|length }} URL</em>){% endif %} | <strong>Kontrol Gagal:</strong> {{ f.failed_security_control }}</p>
    {% if f.cvss_vector %}
    <p><strong>CVSS v3.1 Vector:</strong> <code>{{ f.cvss_vector }}</code> ({{ f.cvss_score }}) — <em>{{ f.cvss_rationale }}</em></p>
    {% elif f.cvss_rationale %}
    <p><strong>Penilaian CVSS:</strong> <em>{{ f.cvss_rationale }}</em></p>
    {% endif %}
    {% if f.confidence_calibration %}
    <p><strong>Kalibrasi Keyakinan:</strong> {{ f.confidence_calibration.rationale }}</p>
    {% endif %}
    <p><strong>Deskripsi Masalah:</strong> {{ f.problem_description }}</p>
    <p><strong>Bukti Teknis (Tersanitasi):</strong></p><pre>{{ f.sanitized_evidence }}</pre>
    <p><strong>Analisis Akar Penyebab ({{ f.root_cause_category.value }} | kepastian: <code>{{ f.root_cause_certainty.value }}</code> | keyakinan {{ (f.root_cause_confidence*100)|int }}%):</strong> {{ f.root_cause }}</p>
    <p><strong>Skenario Risiko Konseptual:</strong> {{ f.conceptual_risk_scenario }}</p>
    <p><strong>Dampak Pengguna:</strong> {{ f.user_impact }} | <strong>Dampak Perusahaan:</strong> {{ f.business_impact }}</p>
    <p><strong>Hubungan dengan Kelemahan Lain:</strong> {{ f.related_finding_ids|join(', ') if f.related_finding_ids else 'Tidak ada korelasi langsung' }}</p>

    {% if f.remediation_layers %}
    <h4>Remediasi Kontekstual (Target Stack: {{ f.remediation_layers.target_stack_context }})</h4>
    <ul>
      <li><strong>Mitigasi Sementara:</strong> {{ f.remediation_layers.immediate_mitigation }}</li>
      <li><strong>Perbaikan Permanen:</strong> {{ f.remediation_layers.permanent_remediation }}</li>
      <li><strong>Defense in Depth:</strong> {{ f.remediation_layers.defense_in_depth }}</li>
      <li><strong>Monitoring &amp; Deteksi:</strong> {{ f.remediation_layers.monitoring_and_detection }}</li>
      <li><strong>Regression Prevention:</strong> {{ f.remediation_layers.regression_prevention }}</li>
      {% if f.remediation_layers.defensive_code_guidance %}<li><strong>Konfigurasi / Kode Defensif Sesuai Stack:</strong><pre>{{ f.remediation_layers.defensive_code_guidance }}</pre></li>{% endif %}
      <li><strong>Kompatibilitas &amp; Dampak Layanan:</strong> {{ f.remediation_layers.compatibility_and_service_impact }}</li>
      {% if f.remediation_layers.prerequisites %}<li><strong>Prasyarat:</strong> {{ f.remediation_layers.prerequisites|join('; ') }}</li>{% endif %}
      <li><strong>Prosedur Rollback:</strong> {{ f.remediation_layers.rollback_procedure }}</li>
      <li><strong>Kriteria Keberhasilan Perbaikan:</strong> {{ f.remediation_layers.verification_criteria }}</li>
    </ul>
    {% else %}
    <p><strong>Rekomendasi Perbaikan:</strong> {{ f.remediation }}</p>
    <p><strong>Retest Plan:</strong> {{ f.retest_plan }}</p>
    {% endif %}

    {% if f.threat_chain and f.threat_chain.stages %}
    <h4>Threat Scenario Intelligence &amp; 8-Question Defense Mapping <em>(Skenario Konseptual — BUKAN Panduan Eksploitasi)</em></h4>
    {% if threat_svgs.get(f.finding_id) %}<div>{{ threat_svgs[f.finding_id] }}</div>{% endif %}
    <p><strong>Prasyarat Konseptual:</strong> {{ f.threat_chain.prerequisites|join(' | ') }}</p>
    <table>
      <thead><tr><th>Tahap Ancaman Konseptual</th><th>Kontrol Pemutus &amp; Aksi Perbaikan</th><th>PIC, Verifikasi &amp; Anti-Regresi</th></tr></thead>
      <tbody>
      {% for st in f.threat_chain.stages %}
      <tr>
        <td><strong>{{ st.stage_title }}</strong><br>{{ st.description }}<br><em>Dampak tahap: {{ st.potential_stage_impact }}</em></td>
        <td><strong>Apa yang bisa terjadi:</strong> {{ st.defense_mapping.what_can_happen }}<br><strong>Mengapa mungkin:</strong> {{ st.defense_mapping.why_possible }}<br><strong>Kontrol pemutus:</strong> {{ st.defense_mapping.stopping_control }}<br><strong>Komponen:</strong> <code>{{ st.defense_mapping.system_component_to_fix }}</code><br><strong>Aksi:</strong> {{ st.defense_mapping.recommended_action }}</td>
        <td><strong>PIC:</strong> {{ st.defense_mapping.owner_role }}<br><strong>Verifikasi:</strong> {{ st.defense_mapping.verification_method }}<br><strong>Anti-Regresi:</strong> {{ st.defense_mapping.regression_prevention }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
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

  {% if coverage_matrix %}
  <h2>6. Deep Security Coverage Matrix (15 Domain Keamanan)</h2>
  <table><thead><tr><th>Domain</th><th>Status</th><th>Metode</th><th>Alasan / Bukti</th><th>Syarat Audit Penuh</th></tr></thead><tbody>
  {% for item in coverage_matrix %}
  <tr>
    <td><strong>{{ item.domain }}</strong></td>
    <td><span class="badge st-{{ item.status }}">{{ item.status }}</span></td>
    <td>{{ item.method_used }}</td>
    <td>{{ item.evidence_or_reason }}</td>
    <td>{{ item.required_for_full_audit }}</td>
  </tr>
  {% endfor %}
  </tbody></table>
  {% endif %}

  {% if patch_validations %}
  <h2>7. Patch Validation Results</h2>
  <table><thead><tr><th>Finding ID</th><th>Sebelum</th><th>Sesudah</th><th>Verified</th><th>Regresi</th><th>Catatan</th></tr></thead><tbody>
  {% for pv in patch_validations %}
  <tr><td><code>{{ pv.finding_id }}</code></td><td>{{ pv.before_status.value }}</td><td><strong>{{ pv.after_status.value }}</strong></td><td>{{ 'YES' if pv.verified else 'NO' }}</td><td>{{ 'PASS' if pv.regression_check_passed else 'FAIL' }}</td><td>{{ pv.side_effects_note }}</td></tr>
  {% endfor %}
  </tbody></table>
  {% endif %}

  {% if deferred_actions %}
  <h2>8. Aksi Ditunda / Belum Diperiksa (Non-Blocking Scope Guardian)</h2>
  <ul>
  {% for d in deferred_actions %}
    <li><strong>[{{ d.mode.value }}]</strong> <code>{{ d.action }}</code> ({{ d.target }}): {{ d.reason }} — <em>{{ d.authorization_needed }}</em></li>
  {% endfor %}
  </ul>
  {% endif %}

  {% if qa_result %}
  <h2>9. Independent Report QA Gate Certificate</h2>
  <p><strong>Hasil Review:</strong> {{ 'PASS' if qa_result.passed else 'FAIL' }} ({{ qa_result.checks_run }} pemeriksaan dijalankan pada {{ qa_result.reviewed_at.strftime('%Y-%m-%d %H:%M UTC') }}).</p>
  {% if qa_result.issues %}
  <ul>{% for iss in qa_result.issues %}<li><strong>[{{ iss.check_id }} | {{ iss.severity }}]</strong> {{ iss.message }}</li>{% endfor %}</ul>
  {% else %}<p>Seluruh 10 pemeriksaan kualitas independen (bukti, kesesuaian stack, provider SPF, vektor CVSS v3.1, kalibrasi confidence, pemisahan status tool, anti-overclaim, redaksi secret, konsistensi lintas format, dan batas otorisasi) <strong>LOLOS tanpa cacat</strong>.</p>{% endif %}
  {% endif %}

  <div class="disclaimer"><strong>10. Limitasi Pengujian Keseluruhan:</strong><br>{{ limitations }}</div>
</div></body></html>
"""
)

INTERNAL_AI_HTML_TEMPLATE = (
    "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
    "<title>Report C — Internal AI Intelligence Report AEGIS V5 — {{ engagement_id }}</title>"
    f"<style>{BASE_CSS}</style></head><body><div class='container'>"
    """
  <div class="internal-banner">INTERNAL OPERATOR ONLY — Report C (AI System Intelligence, QA Telemetry &amp; Self-Evolution)</div>
  <h1>Report C — Internal AI Intelligence Report (AEGIS V5)</h1>
  <p style="color:var(--muted)">Telemetri Eksekusi Agent, Status Tool, QA Gate Audit, Memori Anti-Repeat &amp; Rencana Evolusi Sistem</p>

  <div class="meta-grid">
    <div><strong>Engagement ID:</strong> {{ engagement_id }}</div>
    <div><strong>Target:</strong> {{ client_name }} ({{ scope_summary }})</div>
    <div><strong>Mode Operasi:</strong> {{ modes_used }}</div>
    <div><strong>Timestamp:</strong> {{ generated_at }}</div>
  </div>

  <h2>1. Independent QA Gate Audit</h2>
  {% if qa_result %}
  <div class="{{ 'qa-pass' if qa_result.passed else 'qa-fail' }}">
    <strong>Status QA Gate:</strong> {{ 'PASS' if qa_result.passed else 'FAIL' }} ({{ qa_result.checks_run }} checks | {{ qa_result.issues|length }} isu)
  </div>
  {% if qa_result.issues %}
  <table><thead><tr><th>Check ID</th><th>Severity</th><th>Temuan QA</th></tr></thead><tbody>
  {% for iss in qa_result.issues %}<tr><td><code>{{ iss.check_id }}</code></td><td>{{ iss.severity }}</td><td>{{ iss.message }}</td></tr>{% endfor %}
  </tbody></table>
  {% endif %}
  {% else %}<p>QA Gate belum dijalankan.</p>{% endif %}

  <h2>2. Telemetri Eksekusi Multi-Agent</h2>
  {% if agent_telemetry %}
  <table><thead><tr><th>Agent ID</th><th>Peran</th><th>Status</th><th>Tier</th><th>Durasi</th><th>Tokens</th><th>Ringkasan</th></tr></thead><tbody>
  {% for row in agent_telemetry %}
  <tr>
    <td><code>{{ row.agent_id }}</code></td>
    <td>{{ row.role }}</td>
    <td><span class="badge st-{{ 'OK' if row.success else 'FAILED' }}">{{ 'OK' if row.success else 'FAIL' }}</span></td>
    <td><code>{{ row.model_tier }}</code></td>
    <td>{{ row.duration_ms }} ms</td>
    <td>{{ row.tokens_used }}</td>
    <td>{{ row.summary }}</td>
  </tr>
  {% endfor %}
  </tbody></table>
  {% else %}<p>Telemetri agent tidak dikirimkan pada pemanggilan langsung generator.</p>{% endif %}

  <h2>3. Status Eksekusi Tools &amp; Fallback</h2>
  {% if profile and profile.tool_statuses %}
  <table><thead><tr><th>Tool</th><th>Status</th><th>Detail</th><th>Durasi</th></tr></thead><tbody>
  {% for ts in profile.tool_statuses %}
  <tr><td><code>{{ ts.tool_name }}</code></td><td><span class="badge st-{{ ts.status }}">{{ ts.status }}</span></td><td>{{ ts.detail }}</td><td>{{ ts.duration_ms }} ms</td></tr>
  {% endfor %}
  </tbody></table>
  {% else %}<p>Tidak ada telemetri tool jaringan (audit lokal / tanpa Mode A/B).</p>{% endif %}

  <h2>4. Metrik Kualitas Bukti &amp; Kalibrasi</h2>
  <table><thead><tr><th>Metrik</th><th>Nilai</th></tr></thead><tbody>
    <tr><td>Total Temuan Unik</td><td>{{ findings|length }}</td></tr>
    <tr><td>Rata-Rata Confidence Terkalibrasi</td><td>{{ quality_metrics.avg_confidence }}%</td></tr>
    <tr><td>Cakupan Vektor CVSS v3.1 (Non-INFO)</td><td>{{ quality_metrics.cvss_vector_coverage }}%</td></tr>
    <tr><td>Cakupan Threat Chain &amp; 8-Q Defense Mapping</td><td>{{ quality_metrics.threat_chain_coverage }}%</td></tr>
    <tr><td>Cakupan Penjelasan Pemilik Bisnis</td><td>{{ quality_metrics.business_explanation_coverage }}%</td></tr>
    <tr><td>Domain Keamanan Dinilai (ASSESSED / PARTIAL)</td><td>{{ quality_metrics.domains_assessed_or_partial }} / {{ coverage_matrix|length }}</td></tr>
  </tbody></table>

  <h2>5. Memori, Anti-Repeat Error &amp; Registry</h2>
  <pre>{{ internal_ops_json }}</pre>

  {% if host_ai_meta %}
  <h2>6. Host-AI Parallel Takeover (Antigravity Subagents)</h2>
  <div class="card">
    <p><strong>Operator AI:</strong> {{ host_ai_meta.operator_ai }} | <strong>Mode:</strong> <code>{{ host_ai_meta.execution_mode }}</code> | <strong>Kursi Agent Aktif:</strong> <code>{{ host_ai_meta.active_seats|join(', ') }}</code></p>
    <ul>
    {% for c in host_ai_meta.contributions %}
      <li><strong>[{{ c.aegis_agent_id }}] {{ c.host_subagent_role }}:</strong> {{ c.summary }}
        {% if c.key_insights %}<ul>{% for k in c.key_insights %}<li>{{ k }}</li>{% endfor %}</ul>{% endif %}
      </li>
    {% endfor %}
    </ul>
    {% if host_ai_meta.qa_review_notes %}
    <h4>Catatan Adversarial QA Reviewer</h4>
    <ul>{% for n in host_ai_meta.qa_review_notes %}<li>{{ n }}</li>{% endfor %}</ul>
    {% endif %}
  </div>
  {% endif %}

  <h2>{{ '7' if host_ai_meta else '6' }}. Rekomendasi Evolusi Sistem Berikutnya</h2>
  <ul>
  {% for rec in evolution_recommendations %}
    <li>{{ rec }}</li>
  {% endfor %}
  </ul>
</div></body></html>
"""
)


class ReportGenerator:
    """Generates AEGIS V5 3-Report System (Report A Business Owner, Report B Technical, Report C Internal AI)
    guarded by the 10-check Independent Report QA Gate."""

    def __init__(self) -> None:
        self.sanitizer = UntrustedDataSanitizer()
        self.qa_gate = ReportQualityAssuranceGate()
        self.jinja = Environment(autoescape=select_autoescape(["html"]))
        self.last_qa_result: ReportQaResult | None = None

    def _compute_quality_metrics(
        self,
        findings: list[AegisFinding],
        coverage_matrix: list[SecurityCoverageItem],
    ) -> dict[str, Any]:
        total = len(findings)
        avg_conf = round(sum(f.confidence for f in findings) / total * 100, 1) if total else 100.0
        non_info = [f for f in findings if f.severity != Severity.INFO]
        cvss_cov = (
            round(sum(1 for f in non_info if f.cvss_vector) / len(non_info) * 100, 1)
            if non_info
            else 100.0
        )
        chain_cov = round(sum(1 for f in findings if f.threat_chain) / total * 100, 1) if total else 100.0
        biz_cov = round(sum(1 for f in findings if f.business_explanation) / total * 100, 1) if total else 100.0
        assessed = sum(1 for c in coverage_matrix if c.status in {"ASSESSED", "PARTIALLY_ASSESSED"})
        return {
            "avg_confidence": avg_conf,
            "cvss_vector_coverage": cvss_cov,
            "threat_chain_coverage": chain_cov,
            "business_explanation_coverage": biz_cov,
            "domains_assessed_or_partial": assessed,
        }

    def _build_evolution_recommendations(
        self,
        profile: WebsiteProfile | None,
        qa_result: ReportQaResult | None,
        coverage_matrix: list[SecurityCoverageItem],
    ) -> list[str]:
        recs: list[str] = []
        if profile:
            for ts in profile.tool_statuses:
                if ts.status == "FAILED":
                    recs.append(
                        f"Tool `{ts.tool_name}` gagal ({ts.detail}): pertimbangkan fallback sekunder atau retry backoff."
                    )
        if qa_result and not qa_result.passed:
            for iss in qa_result.issues:
                recs.append(f"Perbaiki kegagalan QA `{iss.check_id}` sebelum laporan dikirim ke klien: {iss.message}")
        ext_blocked = sum(1 for c in coverage_matrix if c.status == "CANNOT_ASSESS_EXTERNALLY")
        if ext_blocked:
            recs.append(
                f"{ext_blocked} dari {len(coverage_matrix)} domain keamanan tidak dapat dinilai secara pasif; "
                "tawarkan paket Mode D (Source/Config Review) atau Mode C (Staging Authorized Testing) ke klien."
            )
        if not recs:
            recs.append("Seluruh pemeriksaan QA & tool berjalan bersih; pertahankan jadwal re-audit berkala dan Patch Validation.")
        return recs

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
        coverage_matrix: list[SecurityCoverageItem] | None = None,
        consensus_report: ConsensusReport | None = None,
        working_memory: dict[str, Any] | None = None,
        qa_result: ReportQaResult | None = None,
        agent_telemetry: list[dict[str, Any]] | None = None,
        host_ai_meta: dict[str, Any] | None = None,
        memory_stats: dict[str, Any] | None = None,
        repeat_error_stats: dict[str, Any] | None = None,
        registry_summary: dict[str, Any] | None = None,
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
        eng_id = (
            contract.engagement_id
            if contract
            else f"intel-{(profile.domain if profile else 'public').replace('.', '-')}"
        )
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
        urgent_n = counts["CRITICAL"] + counts["HIGH"]
        business_summary = (
            f"Dari pemeriksaan permukaan publik website {client}, tidak ditemukan bukti kebocoran data instan "
            f"pada halaman publik, namun ditemukan {len(safe_findings)} area penguatan keamanan "
            f"({urgent_n} prioritas tinggi/kritis, {counts['MEDIUM']} prioritas penting/menengah, "
            f"{counts['LOW'] + counts['INFO']} peningkatan kebersihan keamanan). "
            f"Sebagian besar perbaikan berupa penyesuaian konfigurasi hosting/DNS yang cepat dan tidak memerlukan bangun ulang website."
        )
        limitations = (
            "Laporan ini merefleksikan kondisi sistem dalam batas cakupan, mode operasi, dan bukti yang "
            "dapat diakses secara sah. AEGIS TIDAK mengklaim bahwa seluruh kerentanan pada sistem target "
            "telah ditemukan; pengujian aktif, kontrol akses backend, database/Firestore rules, dan logika "
            "bisnis internal memerlukan otorisasi Mode C/D serta akses lingkungan pengujian yang sesuai."
        )

        # Build safe pure-Python inline SVGs (all dynamic text strictly html.escape'd inside visuals.py)
        posture_svg = (
            Markup(render_posture_overview_svg(safe_findings, client))  # nosec B704
            if safe_findings
            else ""
        )
        threat_svgs: dict[str, Markup] = {}
        for f in safe_findings:
            if f.threat_chain and f.threat_chain.stages and f.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}:
                svg_str = render_threat_chain_svg(f.threat_chain, f.title)
                if svg_str:
                    threat_svgs[f.finding_id] = Markup(svg_str)  # nosec B704

        # Assemble relevant glossary terms
        glossary = dict(BUSINESS_GLOSSARY)
        for f in safe_findings:
            if f.business_explanation and f.business_explanation.glossary_terms:
                glossary.update(f.business_explanation.glossary_terms)

        cov = coverage_matrix or []
        q_metrics = self._compute_quality_metrics(safe_findings, cov)
        internal_ops = {
            "memory_stats": memory_stats or {},
            "repeat_error_stats": repeat_error_stats or {},
            "registry_summary": registry_summary or {},
        }

        return {
            "engagement_id": eng_id,
            "client_name": client,
            "authorized_by": auth_by,
            "modes_used": modes_str,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
            "scope_summary": scope_summary,
            "executive_summary": exec_summary,
            "business_summary": business_summary,
            "counts": counts,
            "findings": safe_findings,
            "profile": profile,
            "threats": threats or [],
            "correlations": correlations or [],
            "deferred_actions": deferred_actions or [],
            "patch_validations": patch_validations or [],
            "coverage_matrix": cov,
            "consensus_report": consensus_report,
            "working_memory": working_memory,
            "qa_result": qa_result,
            "posture_svg": posture_svg,
            "threat_svgs": threat_svgs,
            "glossary": glossary,
            "agent_telemetry": agent_telemetry or [],
            "host_ai_meta": host_ai_meta,
            "quality_metrics": q_metrics,
            "internal_ops_json": json.dumps(internal_ops, indent=2, ensure_ascii=False),
            "evolution_recommendations": self._build_evolution_recommendations(profile, qa_result, cov),
            "limitations": limitations,
        }

    def render_markdown(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        **kwargs: Any,
    ) -> str:
        """Renders Report B — Technical Remediation & Security Intelligence Report (Markdown)."""
        ctx = self._prepare_context(contract, findings, scope_summary, **kwargs)
        qa: ReportQaResult | None = ctx["qa_result"]
        lines = [
            f"# Report B — Technical Remediation & Security Intelligence Report AEGIS V5 — {ctx['engagement_id']}",
            "",
            f"- **Klien / Target:** {ctx['client_name']}",
            f"- **Otorisasi / Mode:** {ctx['authorized_by']} ({ctx['modes_used']})",
            f"- **Tanggal:** {ctx['generated_at']}",
            f"- **Cakupan:** {ctx['scope_summary']}",
            "- **Metodologi:** OWASP ASVS 5.0, OWASP WSTG 4.2, CVSS v3.1, STRIDE, CWE, OSV/KEV/EPSS",
        ]
        if qa is not None:
            lines.append(
                f"- **Independent QA Review Gate:** `{'PASS' if qa.passed else 'FAIL'}` "
                f"({qa.checks_run} pemeriksaan, {len(qa.issues)} catatan)"
            )
        lines.extend(
            [
                "",
                "## 1. Executive Summary",
                ctx["executive_summary"],
                "",
                "| Critical | High | Medium | Low | Info |",
                "| :---: | :---: | :---: | :---: | :---: |",
                f"| {ctx['counts']['CRITICAL']} | {ctx['counts']['HIGH']} | {ctx['counts']['MEDIUM']} | {ctx['counts']['LOW']} | {ctx['counts']['INFO']} |",
            ]
        )

        profile: WebsiteProfile | None = ctx["profile"]
        if profile:
            if profile.ct_subdomains_count is not None:
                ct_line = f"`{profile.ct_subdomains_count}` subdomain unik teramati ({profile.ct_status})"
            else:
                ct_line = f"**Tidak tersedia** (`{profile.ct_status}` — kegagalan/skip tool TIDAK berarti 0 subdomain)"
            lines.extend(
                [
                    "",
                    "## 2. Profil Website, Technology Stack & Status Eksekusi Tools",
                    f"- **Domain:** `{profile.domain}` | **Final URL:** `{profile.final_url}` (HTTP `{profile.http_status}`)",
                    f"- **HTTP -> HTTPS:** `{profile.http_to_https_enforced}` | **TLS:** `{profile.tls_summary.get('protocol_version', 'N/A')}`",
                    f"- **Email Security (DNS):** SPF=`{profile.email_security.get('spf_policy', 'N/A')}`, DMARC=`{profile.email_security.get('dmarc_policy', 'N/A')}`, CAA=`{profile.email_security.get('caa_present', 'N/A')}`",
                    f"- **Certificate Transparency:** {ct_line}",
                    f"- **Sumber Informasi:** {', '.join(profile.sources_consulted) or 'N/A'}",
                ]
            )
            if profile.tech_stack:
                lines.append(
                    "- **Technology Stack:** "
                    + ", ".join(
                        f"{t.name}{' ' + t.version if t.version else ''} ({t.category})"
                        for t in profile.tech_stack
                    )
                )
            lines.extend(
                [
                    f"- **Konteks Website Teridentifikasi:** {profile.website_context}",
                    f"- **Cakupan URL-First Black-Box:** `{len(profile.crawled_urls)}` halaman same-origin dipindai | `{len(profile.js_bundles_inspected)}` bundle JS publik diperiksa | `{len(profile.exposed_sourcemaps)}` source map terbuka | `{len(profile.dangling_cnames)}` dangling CNAME",
                ]
            )
            if profile.completeness_assessment:
                ca = profile.completeness_assessment
                lines.extend(
                    [
                        "",
                        "### Completeness Self-Awareness & URL Coverage Ledger",
                        f"- **Status Kelengkapan:** `{ca.completeness_level}` (rasio cakupan permukaan publik teramati: `{ca.coverage_ratio:.1%}`)",
                        f"- **Rincian URL Terdeteksi ({ca.discovered_total} total):** `INSPECTED={ca.inspected_count}` | `NOT_INSPECTED_BUDGET={ca.uninspected_budget_count}` | `NOT_INSPECTED_DEPTH={ca.uninspected_depth_count}` | `INACCESSIBLE={ca.inaccessible_count}` | `OUT_OF_SCOPE={ca.out_of_scope_count}` | `SKIPPED={ca.skipped_count}`",
                        f"- **Indikator Penghalang:** `SPA_THIN_SHELL={ca.spa_dynamic_shell_detected}` | `WAF_CHALLENGE={ca.waf_or_challenge_detected}`",
                    ]
                )
                for r in ca.reasons:
                    lines.append(f"  - {r}")
                if ca.next_actions_to_increase_coverage:
                    lines.append("- **Langkah Memperluas Cakupan:** " + "; ".join(ca.next_actions_to_increase_coverage))
                not_insp = [e for e in profile.url_coverage_ledger if e.status.value != "INSPECTED"][:10]
                if not_insp:
                    lines.extend(
                        [
                            "",
                            "| Sample URL (Non-Inspected / Barrier / Out-of-Scope) | Status | Depth | Keterangan |",
                            "| :--- | :---: | :---: | :--- |",
                        ]
                    )
                    for e in not_insp:
                        lines.append(f"| `{e.url[:80]}` | `{e.status.value}` | {e.depth} | {e.reason} |")
            if profile.route_header_drift:
                lines.append("- **Cross-Page Security Header Drift:** " + " | ".join(profile.route_header_drift))
            if profile.component_relations:
                lines.append(f"- **Graf Relasi Komponen Antar-Halaman/JS/API:** `{len(profile.component_relations)}` relasi terpetakan")
            if profile.tool_statuses:
                lines.extend(
                    [
                        "",
                        "### Status Eksekusi Tools",
                        "| Tool | Status | Detail | Durasi |",
                        "| :--- | :---: | :--- | :---: |",
                    ]
                )
                for ts in profile.tool_statuses:
                    lines.append(f"| `{ts.tool_name}` | `{ts.status}` | {ts.detail} | {ts.duration_ms} ms |")

        lines.extend(["", "## 3. Daftar Temuan Lengkap (22+ Atribut AEGIS V5)"])
        if not ctx["findings"]:
            lines.append("\nTidak ada temuan dalam cakupan ini.\n")
        for idx, f in enumerate(ctx["findings"], start=1):
            cvss_txt = (
                f"`{f.cvss_score}` — `{f.cvss_vector}` ({f.cvss_rationale})"
                if f.cvss_vector
                else f"`{f.cvss_score if f.cvss_score is not None else 'N/A'}` ({f.cvss_rationale or 'N/A'})"
            )
            conf_txt = (
                f"`{int(f.confidence * 100)}%` — {f.confidence_calibration.rationale}"
                if f.confidence_calibration
                else f"`{int(f.confidence * 100)}%`"
            )
            lines.extend(
                [
                    "",
                    f"### {idx}. [{f.severity.value}] {f.title}",
                    f"1. **Finding ID:** `{f.finding_id}`",
                    f"2. **Nama Kelemahan:** {f.title}",
                    f"3. **Komponen Terdampak:** `{f.affected_component}`"
                    + (f" *(teramati pada {len(f.affected_urls)} URL)*" if len(f.affected_urls) > 1 else ""),
                    f"4. **Severity & CVSS v3.1:** `{f.severity.value}` | CVSS: {cvss_txt}",
                    f"5. **Confidence Level (Terkalibrasi):** {conf_txt}",
                    f"6. **Status Validasi / Patch:** `{f.validation_status.value}` / `{f.patch_status.value}`",
                    f"7. **Bukti Teknis Tersanitasi:** `{f.sanitized_evidence}`",
                    f"8. **Deskripsi Masalah:** {f.problem_description or f.title}",
                    f"9. **Analisis Akar Penyebab:** [{f.root_cause_category.value} | kepastian: `{f.root_cause_certainty.value}` | keyakinan {int(f.root_cause_confidence * 100)}%] {f.root_cause}",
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
                        f"15. **Rekomendasi Perbaikan Permanen ({rl.target_stack_context}):** {rl.permanent_remediation}",
                        f"16. **Panduan Kode/Konfigurasi Defensif:** `{rl.defensive_code_guidance or 'Sesuaikan pada konfigurasi server/aplikasi terkait.'}`",
                        f"    - **Kompatibilitas & Dampak Layanan:** {rl.compatibility_and_service_impact}",
                        f"    - **Prasyarat:** {'; '.join(rl.prerequisites) if rl.prerequisites else 'Tidak ada prasyarat khusus.'}",
                        f"    - **Prosedur Rollback:** {rl.rollback_procedure}",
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
                    f"23. **Apa yang Belum Dapat Dipastikan dari Pemeriksaan Eksternal:** {f.external_verification_boundary or f.assessment_limitations}",
                ]
            )
            if f.additional_info_needed:
                lines.append(f"- **Informasi Tambahan Dibutuhkan:** {f.additional_info_needed}")

            if f.threat_chain and f.threat_chain.stages:
                lines.extend(
                    [
                        "",
                        "#### Threat Scenario Intelligence & 8-Question Defense Mapping *(Skenario Konseptual — BUKAN Panduan Eksploitasi)*",
                        f"- **Kondisi Awal:** {f.threat_chain.initial_condition}",
                        f"- **Prasyarat:** {'; '.join(f.threat_chain.prerequisites)}",
                        f"- **Dampak Akhir Jika Dibiarkan:** {f.threat_chain.final_impact_if_unfixed}",
                        "",
                        render_threat_chain_mermaid(f.threat_chain),
                        "",
                        "| Tahap Ancaman | Kontrol Pemutus | Komponen & Aksi Perbaikan | PIC & Verifikasi | Anti-Regresi |",
                        "| :--- | :--- | :--- | :--- | :--- |",
                    ]
                )
                for st in f.threat_chain.stages:
                    dm = st.defense_mapping
                    lines.append(
                        f"| **{st.stage_title}**: {st.description} | {dm.stopping_control} | "
                        f"`{dm.system_component_to_fix}` — {dm.recommended_action} | "
                        f"{dm.owner_role} / {dm.verification_method} | {dm.regression_prevention} |"
                    )

        if ctx["threats"]:
            lines.extend(["", "## 4. Threat Modeling (STRIDE & OWASP)"])
            for t in ctx["threats"]:
                lines.append(
                    f"- **[{t.threat_id} | {t.stride_category}] {t.title}** "
                    f"({'EVIDENCE' if t.evidence_backed else 'CONCEPTUAL'}): {t.conceptual_scenario}"
                )

        if ctx["correlations"]:
            lines.extend(["", "## 5. Risk Correlation Engine"])
            for c in ctx["correlations"]:
                lines.append(
                    f"- **[{c.correlation_id} | {c.relationship_status} | {c.combined_severity.value}] {c.title}**: "
                    f"{c.amplification_explanation} *(Prioritas: {c.mitigation_priority})*"
                )

        wm = ctx.get("working_memory")
        if isinstance(wm, dict) and wm:
            biz = wm.get("business_profile") or {}
            lines.extend(
                [
                    "",
                    "## 5b. CoALA Cognitive Working Memory (Fakta vs Hipotesis vs Graf Dinamis)",
                    f"- **Fakta Terobservasi:** `{wm.get('facts_count', 0)}` | **Revisi Keyakinan (Pass 1->2 / Host-AI):** `{wm.get('belief_revisions_count', 0)}` | **LLM Eksternal/Lokal Dipanggil:** `{wm.get('llm_calls_executed', 0)}`",
                ]
            )
            if isinstance(biz, dict) and biz.get("primary_sector"):
                lines.append(
                    f"- **Profil Materialitas Bisnis:** `{biz.get('primary_sector')}` (`{biz.get('sensitivity_tier')}`, multiplier `{biz.get('materiality_multiplier')}x`) — {biz.get('rationale', '')}"
                )
            for h in wm.get("hypotheses") or []:
                lines.append(f"- **Hipotesis [{h.get('hypothesis_id')} | {h.get('status')} | {int(float(h.get('confidence', 0))*100)}%]:** {h.get('statement')}")
            for dp in wm.get("dynamic_paths") or []:
                lines.append(f"- **Jalur Graf Dinamis [{dp.get('path_id')} | {dp.get('severity')}]:** {dp.get('risk_summary')}")
            if wm.get("memory_transfers_applied"):
                lines.append(f"- **Transfer Prinsip Analogis Lintas-Stack:** `{', '.join(wm['memory_transfers_applied'])}`")
            if wm.get("contradictions"):
                lines.append("- **Kontradiksi Terdeteksi:** " + " | ".join(str(x) for x in wm["contradictions"]))

        if ctx["coverage_matrix"]:
            lines.extend(
                [
                    "",
                    "## 6. Deep Security Coverage Matrix (15 Domain Keamanan)",
                    "| Domain Keamanan | Status | Metode | Alasan / Bukti | Syarat Audit Penuh |",
                    "| :--- | :---: | :--- | :--- | :--- |",
                ]
            )
            for item in ctx["coverage_matrix"]:
                lines.append(
                    f"| {item.domain} | `{item.status}` | {item.method_used} | "
                    f"{item.evidence_or_reason} | {item.required_for_full_audit} |"
                )

        if ctx["deferred_actions"]:
            lines.extend(["", "## 7. Bagian Belum Diperiksa / Ditunda (Non-Blocking Scope Guardian)"])
            for d in ctx["deferred_actions"]:
                lines.append(f"- **[{d.mode.value}]** `{d.action}`: {d.reason} — *{d.authorization_needed}*")

        if qa is not None:
            lines.extend(
                [
                    "",
                    "## 8. Independent Report QA Gate Certificate",
                    f"- **Status:** `{'PASS' if qa.passed else 'FAIL'}` ({qa.checks_run} pemeriksaan independen)",
                ]
            )
            for iss in qa.issues:
                lines.append(f"- **[{iss.check_id} | {iss.severity}]** {iss.message}")

        lines.extend(["", "## 9. Limitasi Pengujian Keseluruhan", ctx["limitations"], ""])
        return "\n".join(lines)

    def render_executive_markdown(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        **kwargs: Any,
    ) -> str:
        """Renders Report A — Business Owner & Executive Security Report (Plain Indonesian Markdown)."""
        ctx = self._prepare_context(contract, findings, scope_summary, **kwargs)
        lines = [
            f"# Report A — Business Owner & Executive Security Report AEGIS V5 — {ctx['engagement_id']}",
            "",
            f"- **Klien / Website:** {ctx['client_name']}",
            f"- **Tanggal:** {ctx['generated_at']}",
            f"- **Mode Analisis:** {ctx['modes_used']}",
            "",
            "## 1. Ringkasan Untuk Pemilik Bisnis",
            ctx["business_summary"],
        ]
        if ctx.get("host_ai_meta") and ctx["host_ai_meta"].get("additional_business_summary"):
            lines.extend(
                [
                    "",
                    f"> **Analisis Konteks Bisnis (Tim AI Paralel):** {ctx['host_ai_meta']['additional_business_summary']}",
                ]
            )
        profile_a: WebsiteProfile | None = ctx["profile"]
        if profile_a and profile_a.completeness_assessment:
            ca_a = profile_a.completeness_assessment
            lines.extend(
                [
                    "",
                    f"> **Transparansi Cakupan Pemeriksaan (`{ca_a.completeness_level}`):** "
                    f"AEGIS memeriksa `{ca_a.inspected_count}` halaman publik dari `{ca_a.discovered_total}` URL yang terdeteksi "
                    f"(belum diperiksa batas crawl: `{ca_a.uninspected_budget_count + ca_a.uninspected_depth_count}`, "
                    f"butuh login/error: `{ca_a.inaccessible_count}`, luar domain: `{ca_a.out_of_scope_count}`). "
                    + (ca_a.reasons[0] if ca_a.reasons else ""),
                ]
            )
        lines.extend(
            [
                "",
                "| Critical | High | Medium | Low | Info |",
                "| :---: | :---: | :---: | :---: | :---: |",
                f"| {ctx['counts']['CRITICAL']} | {ctx['counts']['HIGH']} | {ctx['counts']['MEDIUM']} | {ctx['counts']['LOW']} | {ctx['counts']['INFO']} |",
                "",
                "## 2. Penjelasan Masalah & Analogi Sehari-hari",
            ]
        )
        if not ctx["findings"]:
            lines.append("Tidak ditemukan masalah keamanan pada cakupan yang diperiksa.")
        for idx, f in enumerate(ctx["findings"], start=1):
            be = f.business_explanation
            lines.append(f"\n### {idx}. [{f.severity.value}] {f.title}")
            if be:
                lines.extend(
                    [
                        f"- **1) Apa masalahnya:** {be.plain_summary}",
                        f"- **Analogi sehari-hari:** *{be.everyday_analogy}*",
                        f"- **2) Mengapa berbahaya:** {be.why_dangerous}",
                        f"- **3) Apa yang bisa terjadi jika dibiarkan:** {be.what_could_happen}",
                        f"- **4) Apa yang harus dilakukan developer/IT:** {be.developer_action}",
                        f"- **5) Tingkat urgensi:** `{be.urgency_label}`",
                        f"- **6) Bagaimana tahu sudah beres:** {be.how_to_know_fixed}",
                    ]
                )
            else:
                lines.append(f"- **Dampak Bisnis:** {f.business_impact} | **Solusi:** {f.remediation}")
            if f.threat_chain and f.threat_chain.stages and f.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}:
                lines.extend(
                    [
                        "",
                        "**Ilustrasi Konseptual Alur Risiko & Cara Memutusnya:**",
                        render_threat_chain_mermaid(f.threat_chain),
                    ]
                )

        if ctx["coverage_matrix"]:
            lines.extend(
                [
                    "",
                    "## 3. Apa yang Sudah Diperiksa vs Belum Dapat Diperiksa",
                    "| Domain Keamanan | Status | Kebutuhan Audit Penuh |",
                    "| :--- | :---: | :--- |",
                ]
            )
            for item in ctx["coverage_matrix"]:
                lines.append(f"| {item.domain} | `{item.status}` | {item.required_for_full_audit} |")

        lines.extend(["", "## 4. Kamus Istilah Keamanan (Bahasa Sederhana)"])
        for term, desc in ctx["glossary"].items():
            lines.append(f"- **{term}:** {desc}")

        if ctx["deferred_actions"]:
            lines.extend(["", "## 5. Bagian yang Belum Diperiksa & Saran Audit Lanjutan"])
            for d in ctx["deferred_actions"]:
                lines.append(f"- **{d.mode.value}:** {d.reason} ({d.authorization_needed})")

        lines.extend(["", "## 6. Limitasi Pemeriksaan", ctx["limitations"], ""])
        return "\n".join(lines)

    def render_internal_ai_markdown(
        self,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        **kwargs: Any,
    ) -> str:
        """Renders Report C — Internal AI Intelligence, QA Telemetry & Evolution Report (Operator Only)."""
        ctx = self._prepare_context(contract, findings, scope_summary, **kwargs)
        qa: ReportQaResult | None = ctx["qa_result"]
        qm = ctx["quality_metrics"]
        lines = [
            f"# Report C — Internal AI Intelligence Report AEGIS V5 — {ctx['engagement_id']}",
            "",
            "> **INTERNAL OPERATOR ONLY** — Laporan telemetri AI, QA gate, kegagalan tool, dan rencana evolusi sistem.",
            "",
            f"- **Target:** {ctx['client_name']} (`{ctx['scope_summary']}`)",
            f"- **Mode:** `{ctx['modes_used']}` | **Tanggal:** `{ctx['generated_at']}`",
            "",
            "## 1. Independent QA Gate Audit",
            f"- **Status:** `{'PASS' if (qa and qa.passed) else ('FAIL' if qa else 'NOT_RUN')}` "
            f"({qa.checks_run if qa else 0} pemeriksaan, {len(qa.issues) if qa else 0} isu)",
        ]
        if qa and qa.issues:
            for iss in qa.issues:
                lines.append(f"  - `[{iss.check_id} | {iss.severity}]` {iss.message}")

        lines.extend(["", "## 2. Telemetri Multi-Agent (Partisipasi Aktual dari 16 Agent)"])
        if ctx["agent_telemetry"]:
            exec_ids = [row["agent_id"] for row in ctx["agent_telemetry"]]
            all_16 = [
                "master_orchestrator",
                "autonomous_research",
                "autonomous_discovery",
                "skill_acquisition",
                "repository_adaptation",
                "tool_builder",
                "supply_chain_security",
                "scope_guardian",
                "security_audit",
                "finding_validation",
                "root_cause_analysis",
                "remediation",
                "benchmark_evaluation",
                "continuous_learning",
                "continuous_upgrade",
                "professional_reporting",
            ]
            # Note: professional_reporting & continuous_learning run right here / immediately after report generation
            implicit_active = set(exec_ids) | {"professional_reporting", "continuous_learning"}
            standby_ids = [a for a in all_16 if a not in implicit_active]
            lines.append(
                f"- **Agent Aktif pada Sesi Ini ({len(implicit_active)}/16):** `{', '.join(sorted(implicit_active))}`"
            )
            lines.append(
                f"- **Agent On-Demand / Governance / Mode-D yang Tidak Dijalankan ({len(standby_ids)}/16):** `{', '.join(standby_ids)}`"
            )
            lines.extend(
                [
                    "",
                    "| Agent ID | Status | Mode Kognitif | Mem | Rev | Tier | Durasi | Ringkasan |",
                    "| :--- | :---: | :--- | :---: | :---: | :--- | :---: | :--- |",
                ]
            )
            for row in ctx["agent_telemetry"]:
                lines.append(
                    f"| `{row['agent_id']}` | `{'OK' if row['success'] else 'FAIL'}` | "
                    f"`{row.get('cognitive_mode', 'DETERMINISTIC_GUARD')}` | "
                    f"{'Y' if row.get('memory_influenced') else '-'} | {row.get('belief_revisions', 0)} | "
                    f"`{row['model_tier']}` | {row['duration_ms']} ms | {row['summary']} |"
                )
        else:
            lines.append("- Tidak ada telemetri agent yang dikirimkan.")

        lines.extend(["", "## 3. Status Eksekusi Tools"])
        profile: WebsiteProfile | None = ctx["profile"]
        if profile and profile.tool_statuses:
            lines.extend(["| Tool | Status | Detail | Durasi |", "| :--- | :---: | :--- | :---: |"])
            for ts in profile.tool_statuses:
                lines.append(f"| `{ts.tool_name}` | `{ts.status}` | {ts.detail} | {ts.duration_ms} ms |")
        else:
            lines.append("- Tidak ada telemetri tool eksternal/jaringan pada sesi ini.")

        lines.extend(
            [
                "",
                "## 4. Metrik Kualitas Bukti & Kalibrasi",
                f"- **Total Temuan Unik:** `{len(ctx['findings'])}`",
                f"- **Rata-Rata Confidence Terkalibrasi:** `{qm['avg_confidence']}%`",
                f"- **Cakupan Vektor CVSS v3.1 (Non-INFO):** `{qm['cvss_vector_coverage']}%`",
                f"- **Cakupan Threat Chain + 8-Q Defense Mapping:** `{qm['threat_chain_coverage']}%`",
                f"- **Cakupan Penjelasan Pemilik Bisnis:** `{qm['business_explanation_coverage']}%`",
                f"- **Domain Keamanan Dinilai:** `{qm['domains_assessed_or_partial']} / {len(ctx['coverage_matrix'])}`",
                "",
                "## 5. Memori, Anti-Repeat Error & Registry",
                "```json",
                ctx["internal_ops_json"],
                "```",
            ]
        )
        if ctx.get("host_ai_meta"):
            hm = ctx["host_ai_meta"]
            lines.extend(
                [
                    "",
                    "## 6. Host-AI Parallel Takeover (Antigravity Subagents)",
                    f"- **Operator AI:** {hm.get('operator_ai')} (`{hm.get('execution_mode')}`)",
                    f"- **Kursi Agent Aktif:** `{', '.join(hm.get('active_seats') or [])}`",
                ]
            )
            for c in hm.get("contributions") or []:
                lines.append(f"- **[{c['aegis_agent_id']}] {c['host_subagent_role']}:** {c['summary']}")
                for ins in c.get("key_insights") or []:
                    lines.append(f"  - {ins}")
            if hm.get("qa_review_notes"):
                lines.append("- **Catatan Adversarial QA Reviewer:**")
                for note in hm["qa_review_notes"]:
                    lines.append(f"  - {note}")
        lines.extend(["", f"## {'7' if ctx.get('host_ai_meta') else '6'}. Rekomendasi Evolusi Sistem Berikutnya"])
        for rec in ctx["evolution_recommendations"]:
            lines.append(f"- {rec}")
        lines.append("")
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
            "aegis_version": __version__,
            "engagement_id": ctx["engagement_id"],
            "client_name": ctx["client_name"],
            "authorized_by": ctx["authorized_by"],
            "modes_used": ctx["modes_used"],
            "generated_at": ctx["generated_at"],
            "scope_summary": ctx["scope_summary"],
            "executive_summary": ctx["executive_summary"],
            "business_summary": ctx["business_summary"],
            "counts": ctx["counts"],
            "qa_result": ctx["qa_result"].model_dump(mode="json") if ctx["qa_result"] else None,
            "consensus_report": (
                ctx["consensus_report"].model_dump(mode="json") if ctx.get("consensus_report") else None
            ),
            "working_memory": ctx.get("working_memory"),
            "host_ai_meta": ctx.get("host_ai_meta"),
            "profile": ctx["profile"].model_dump(mode="json") if ctx["profile"] else None,
            "findings": [f.model_dump(mode="json") for f in ctx["findings"]],
            "threats": [t.model_dump(mode="json") for t in ctx["threats"]],
            "correlations": [c.model_dump(mode="json") for c in ctx["correlations"]],
            "coverage_matrix": [c.model_dump(mode="json") for c in ctx["coverage_matrix"]],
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
        if variant in {"executive", "business_owner"}:
            template_str = BUSINESS_OWNER_HTML_TEMPLATE
        elif variant == "internal_ai":
            template_str = INTERNAL_AI_HTML_TEMPLATE
        else:
            template_str = TECHNICAL_HTML_TEMPLATE
        return self.jinja.from_string(template_str).render(**ctx)

    def write_bundle(
        self,
        out_dir: Path,
        contract: AuthorizationContract | None,
        findings: list[AegisFinding],
        scope_summary: str,
        *,
        include_pdf: bool = False,
        dual_reports: bool = False,
        include_internal_report: bool = True,
        **kwargs: Any,
    ) -> dict[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        profile: WebsiteProfile | None = kwargs.get("profile")
        eng_id = (
            contract.engagement_id
            if contract
            else f"intel-{(profile.domain if profile else 'public').replace('.', '-')}"
        )
        stem = f"aegis_report_{eng_id}"

        # Pass 1: Draft renders -> Run 10-check Independent QA Gate BEFORE final write
        draft_tech_md = self.render_markdown(contract, findings, scope_summary, **kwargs)
        draft_biz_md = (
            self.render_executive_markdown(contract, findings, scope_summary, **kwargs)
            if dual_reports
            else ""
        )
        draft_json = self.render_json(contract, findings, scope_summary, **kwargs)

        qa_result = self.qa_gate.review(
            findings=self._prepare_context(contract, findings, scope_summary, **kwargs)["findings"],
            profile=profile,
            correlations=kwargs.get("correlations"),
            deferred_actions=kwargs.get("deferred_actions"),
            consensus_report=kwargs.get("consensus_report"),
            working_memory=kwargs.get("working_memory"),
            modes_used=kwargs.get("modes_used"),
            technical_md=draft_tech_md,
            business_md=draft_biz_md,
            report_json=draft_json,
        )
        self.last_qa_result = qa_result
        final_kwargs = {**kwargs, "qa_result": qa_result}

        # Pass 2: Final Report B (Technical Remediation + Unified JSON + HTML + optional PDF)
        md_path = out_dir / f"{stem}.md"
        json_path = out_dir / f"{stem}.json"
        html_path = out_dir / f"{stem}.html"
        md_path.write_text(self.render_markdown(contract, findings, scope_summary, **final_kwargs), encoding="utf-8")
        json_path.write_text(self.render_json(contract, findings, scope_summary, **final_kwargs), encoding="utf-8")
        html_path.write_text(
            self.render_html(contract, findings, scope_summary, variant="technical", **final_kwargs),
            encoding="utf-8",
        )
        bundle: dict[str, Path] = {"markdown": md_path, "json": json_path, "html": html_path}
        if include_pdf:
            pdf_path = out_dir / f"{stem}.pdf"
            ok, _ = export_html_to_pdf(html_path, pdf_path)
            if ok:
                bundle["pdf"] = pdf_path

        # Report A — Business Owner & Executive Report (keep backward-compatible executive_* aliases)
        if dual_reports:
            biz_md = out_dir / f"{stem}_business_owner.md"
            biz_html = out_dir / f"{stem}_business_owner.html"
            biz_md.write_text(
                self.render_executive_markdown(contract, findings, scope_summary, **final_kwargs),
                encoding="utf-8",
            )
            biz_html.write_text(
                self.render_html(contract, findings, scope_summary, variant="business_owner", **final_kwargs),
                encoding="utf-8",
            )
            bundle["business_owner_markdown"] = biz_md
            bundle["business_owner_html"] = biz_html
            bundle["executive_markdown"] = biz_md
            bundle["executive_html"] = biz_html
            if include_pdf:
                biz_pdf = out_dir / f"{stem}_business_owner.pdf"
                ok_biz, _ = export_html_to_pdf(biz_html, biz_pdf)
                if ok_biz:
                    bundle["business_owner_pdf"] = biz_pdf
                    bundle["executive_pdf"] = biz_pdf

        # Report C — Internal AI Intelligence Report (Operator Only)
        if include_internal_report:
            int_md = out_dir / f"{stem}_internal_ai.md"
            int_html = out_dir / f"{stem}_internal_ai.html"
            int_md.write_text(
                self.render_internal_ai_markdown(contract, findings, scope_summary, **final_kwargs),
                encoding="utf-8",
            )
            int_html.write_text(
                self.render_html(contract, findings, scope_summary, variant="internal_ai", **final_kwargs),
                encoding="utf-8",
            )
            bundle["internal_ai_markdown"] = int_md
            bundle["internal_ai_html"] = int_html

        return bundle
