"""Professional Multi-Format Report Generator (Markdown, JSON, and Print-to-PDF HTML)."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.models import AegisFinding, AuthorizationContract, Severity
from aegis.reporting.pdf_exporter import export_html_to_pdf

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>AEGIS V2 Security Audit Report — {{ engagement_id }}</title>
<style>
  :root { --bg:#0f172a; --card:#ffffff; --text:#1e293b; --muted:#64748b; --border:#e2e8f0; }
  body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; color: var(--text); margin: 0; padding: 32px; background: #f8fafc; line-height: 1.55; }
  .container { max-width: 980px; margin: 0 auto; background: var(--card); padding: 36px; border-radius: 12px; box-shadow: 0 4px 20px rgba(15,23,42,.06); }
  h1, h2, h3 { color: #0f172a; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; background: #f1f5f9; padding: 16px; border-radius: 8px; margin: 16px 0; font-size: 14px; }
  .kpi-row { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 20px 0; }
  .kpi { text-align: center; padding: 12px; border-radius: 8px; border: 1px solid var(--border); }
  .sev-CRITICAL { background: #fef2f2; color: #991b1b; border-color: #fecaca; }
  .sev-HIGH { background: #fff7ed; color: #9a3412; border-color: #fed7aa; }
  .sev-MEDIUM { background: #fefce8; color: #854d0e; border-color: #fef08a; }
  .sev-LOW { background: #eff6ff; color: #1e40af; border-color: #bfdbfe; }
  .sev-INFO { background: #f8fafc; color: #475569; border-color: #e2e8f0; }
  .finding { border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 16px; break-inside: avoid; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-right: 6px; }
  code, pre { background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 13px; }
  pre { padding: 12px; overflow-x: auto; white-space: pre-wrap; }
  .disclaimer { background: #fffbeb; border-left: 4px solid #d97706; padding: 14px 16px; border-radius: 6px; margin-top: 24px; font-size: 14px; }
  @media print { body { background: #fff; padding: 0; } .container { box-shadow: none; padding: 0; } }
</style>
</head>
<body>
<div class="container">
  <h1>AEGIS V2 — Laporan Audit Keamanan Profesional</h1>
  <p style="color:var(--muted)">Disusun secara otomatis oleh AEGIS V2 Multi-Agent Security Intelligence System (Mode Defensif &amp; Terotorisasi)</p>

  <div class="meta-grid">
    <div><strong>Engagement ID:</strong> {{ engagement_id }}</div>
    <div><strong>Klien:</strong> {{ client_name }}</div>
    <div><strong>Otorisasi Oleh:</strong> {{ authorized_by }}</div>
    <div><strong>Tanggal Laporan:</strong> {{ generated_at }}</div>
    <div><strong>Cakupan Target:</strong> {{ scope_summary }}</div>
    <div><strong>Metodologi:</strong> OWASP ASVS 5.0, OWASP WSTG 4.2, CWE, OSV/KEV/EPSS</div>
  </div>

  <h2>1. Ringkasan Eksekutif</h2>
  <p>{{ executive_summary }}</p>
  <div class="kpi-row">
    {% for sev in ['CRITICAL','HIGH','MEDIUM','LOW','INFO'] %}
    <div class="kpi sev-{{ sev }}">
      <div style="font-size:24px;font-weight:700">{{ counts[sev] }}</div>
      <div style="font-size:12px">{{ sev }}</div>
    </div>
    {% endfor %}
  </div>

  <h2>2. Daftar Temuan Tervalidasi &amp; Analisis Akar Penyebab</h2>
  {% if not findings %}
    <p>Tidak ditemukan temuan dalam cakupan pemeriksaan ini.</p>
  {% endif %}
  {% for f in findings %}
  <div class="finding">
    <div>
      <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
      <span class="badge" style="background:#e2e8f0;color:#0f172a">{{ f.validation_status.value }}</span>
      <span class="badge" style="background:#f1f5f9;color:#334155">Keyakinan: {{ (f.confidence * 100)|int }}%</span>
      {% if f.cwe_id %}<span class="badge" style="background:#ede9fe;color:#5b21b6">{{ f.cwe_id }}</span>{% endif %}
      {% if f.cvss_score is not none %}<span class="badge" style="background:#f1f5f9;color:#0f172a">CVSS {{ f.cvss_score }}</span>{% endif %}
    </div>
    <h3>{{ loop.index }}. {{ f.title }}</h3>
    <p><strong>Komponen Terdampak:</strong> <code>{{ f.affected_component }}</code></p>
    <p><strong>Standar Referensi:</strong> {{ f.asvs_ref or 'N/A' }} | <strong>Sumber:</strong> <code>{{ f.source_capability }}</code></p>
    <p><strong>Bukti Teknis (Tersanitasi):</strong></p>
    <pre>{{ f.sanitized_evidence }}</pre>
    <p><strong>Akar Penyebab:</strong> {{ f.root_cause }}</p>
    <p><strong>Dampak Bisnis:</strong> {{ f.business_impact }}</p>
    <p><strong>Rekomendasi Perbaikan:</strong> {{ f.remediation }}</p>
    <p><strong>Rencana Retest:</strong> {{ f.retest_plan }}</p>
    {% if f.additional_info_needed %}
    <p><strong>Informasi Tambahan Dibutuhkan:</strong> {{ f.additional_info_needed }}</p>
    {% endif %}
  </div>
  {% endfor %}

  <h2>3. Roadmap Prioritas Perbaikan</h2>
  <ol>
    <li><strong>Prioritas 1 (Segera / 0–7 Hari):</strong> Tuntaskan seluruh temuan <code>CRITICAL</code> dan <code>HIGH</code> (secret hardcoded, eksekusi dinamis/subprocess berbahaya, CORS/TLS kritis).</li>
    <li><strong>Prioritas 2 (Jangka Pendek / 7–30 Hari):</strong> Perkuat kontrol <code>MEDIUM</code> (CSP, HSTS, anti-clickjacking, atribut keamanan cookie, verifikasi TLS).</li>
    <li><strong>Prioritas 3 (Hardening Berkelanjutan / 30–60 Hari):</strong> Tuntaskan temuan <code>LOW</code> &amp; integrasikan SAST/SCA otomatis di pipeline CI/CD.</li>
  </ol>

  <div class="disclaimer">
    <strong>4. Limitasi Pengujian (Pernyataan Keterbatasan):</strong><br>
    {{ limitations }}
  </div>
</div>
</body>
</html>
"""


class ReportGenerator:
    """Generates sanitized professional reports in Markdown, JSON, and print-ready HTML (PDF via browser)."""

    def __init__(self) -> None:
        self.sanitizer = UntrustedDataSanitizer()
        self.jinja = Environment(autoescape=select_autoescape(["html"]))

    def _prepare_context(
        self, contract: AuthorizationContract, findings: list[AegisFinding], scope_summary: str
    ) -> dict[str, Any]:
        # Re-sanitize all evidences defensively before rendering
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
        exec_summary = (
            f"Audit keamanan terotorisasi untuk {contract.client_name} ({contract.engagement_id}) "
            f"mengidentifikasi total {len(safe_findings)} temuan ({confirmed_n} terkonfirmasi langsung): "
            f"{counts['CRITICAL']} Critical, {counts['HIGH']} High, {counts['MEDIUM']} Medium, "
            f"{counts['LOW']} Low, dan {counts['INFO']} Info. Seluruh bukti telah melalui sanitasi otomatis."
        )
        limitations = (
            "Laporan ini merefleksikan kondisi sistem dalam batas cakupan, jendela waktu, dan metode "
            "pengujian pasif/non-destruktif yang diizinkan pada AuthorizationContract. "
            "AEGIS V2 TIDAK mengklaim bahwa seluruh kerentanan pada sistem target telah ditemukan; "
            "pengujian logika bisnis mendalam, arsitektur runtime penuh, atau area di luar scope "
            "memerlukan akses dan pengujian tambahan yang disetujui secara terpisah."
        )
        return {
            "engagement_id": contract.engagement_id,
            "client_name": contract.client_name,
            "authorized_by": contract.authorized_by,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
            "scope_summary": scope_summary,
            "executive_summary": exec_summary,
            "counts": counts,
            "findings": safe_findings,
            "limitations": limitations,
        }

    def render_markdown(
        self, contract: AuthorizationContract, findings: list[AegisFinding], scope_summary: str
    ) -> str:
        ctx = self._prepare_context(contract, findings, scope_summary)
        lines = [
            f"# Laporan Audit Keamanan AEGIS V2 — {ctx['engagement_id']}",
            "",
            f"- **Klien:** {ctx['client_name']}",
            f"- **Otorisasi Oleh:** {ctx['authorized_by']}",
            f"- **Tanggal:** {ctx['generated_at']}",
            f"- **Cakupan:** {ctx['scope_summary']}",
            "- **Metodologi:** OWASP ASVS 5.0, OWASP WSTG 4.2, CWE, OSV/KEV/EPSS",
            "",
            "## 1. Executive Summary",
            ctx["executive_summary"],
            "",
            "| Critical | High | Medium | Low | Info |",
            "| :---: | :---: | :---: | :---: | :---: |",
            f"| {ctx['counts']['CRITICAL']} | {ctx['counts']['HIGH']} | {ctx['counts']['MEDIUM']} | {ctx['counts']['LOW']} | {ctx['counts']['INFO']} |",
            "",
            "## 2. Daftar Temuan",
        ]
        if not ctx["findings"]:
            lines.append("\nTidak ada temuan dalam cakupan ini.\n")
        for idx, f in enumerate(ctx["findings"], start=1):
            lines.extend(
                [
                    "",
                    f"### {idx}. [{f.severity.value}] {f.title}",
                    f"- **ID:** `{f.finding_id}` | **Status Validasi:** `{f.validation_status.value}` | **Keyakinan:** `{int(f.confidence * 100)}%`",
                    f"- **Komponen Terdampak:** `{f.affected_component}`",
                    f"- **CWE / CVSS / ASVS:** `{f.cwe_id or 'N/A'}` / `{f.cvss_score if f.cvss_score is not None else 'N/A'}` / `{f.asvs_ref or 'N/A'}`",
                    f"- **Bukti Teknis Tersanitasi:** `{f.sanitized_evidence}`",
                    f"- **Akar Penyebab:** {f.root_cause}",
                    f"- **Dampak Bisnis:** {f.business_impact}",
                    f"- **Rekomendasi Perbaikan:** {f.remediation}",
                    f"- **Retest Plan:** {f.retest_plan}",
                ]
            )
            if f.additional_info_needed:
                lines.append(f"- **Informasi Tambahan Dibutuhkan:** {f.additional_info_needed}")

        lines.extend(
            [
                "",
                "## 3. Remediation Roadmap",
                "1. **Prioritas 1 (0–7 Hari):** Selesaikan seluruh temuan `CRITICAL` dan `HIGH`.",
                "2. **Prioritas 2 (7–30 Hari):** Selesaikan temuan `MEDIUM` (security headers, cookie flags, TLS hardening).",
                "3. **Prioritas 3 (30–60 Hari):** Selesaikan temuan `LOW` dan integrasikan pemeriksaan otomatis di CI/CD.",
                "",
                "## 4. Limitasi Pengujian",
                ctx["limitations"],
                "",
            ]
        )
        return "\n".join(lines)

    def render_json(
        self, contract: AuthorizationContract, findings: list[AegisFinding], scope_summary: str
    ) -> str:
        ctx = self._prepare_context(contract, findings, scope_summary)
        payload = {
            **{k: v for k, v in ctx.items() if k != "findings"},
            "findings": [f.model_dump(mode="json") for f in ctx["findings"]],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    def render_html(
        self, contract: AuthorizationContract, findings: list[AegisFinding], scope_summary: str
    ) -> str:
        ctx = self._prepare_context(contract, findings, scope_summary)
        tmpl = self.jinja.from_string(HTML_TEMPLATE)
        return tmpl.render(**ctx)

    def write_bundle(
        self,
        out_dir: Path,
        contract: AuthorizationContract,
        findings: list[AegisFinding],
        scope_summary: str,
        *,
        include_pdf: bool = False,
    ) -> dict[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = f"aegis_report_{contract.engagement_id}"
        md_path = out_dir / f"{stem}.md"
        json_path = out_dir / f"{stem}.json"
        html_path = out_dir / f"{stem}.html"
        md_path.write_text(self.render_markdown(contract, findings, scope_summary), encoding="utf-8")
        json_path.write_text(self.render_json(contract, findings, scope_summary), encoding="utf-8")
        html_path.write_text(self.render_html(contract, findings, scope_summary), encoding="utf-8")
        bundle: dict[str, Path] = {"markdown": md_path, "json": json_path, "html": html_path}
        if include_pdf:
            pdf_path = out_dir / f"{stem}.pdf"
            ok, _ = export_html_to_pdf(html_path, pdf_path)
            if ok:
                bundle["pdf"] = pdf_path
        return bundle
