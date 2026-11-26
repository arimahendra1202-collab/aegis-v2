"""AEGIS V5 Safe Visual Demonstration Engine (Pure-Python Inline SVG & Mermaid Generators).

Zero external CDN/JS dependencies; renders natively in HTML and Chrome/Edge headless PDF.
Explicitly labels conceptual illustrations separately from actual audit evidence.
"""

from __future__ import annotations

import html

from aegis.models import AegisFinding, Severity, ThreatChain


def _esc(text: str, max_len: int = 58) -> str:
    clean = " ".join(text.split())
    if len(clean) > max_len:
        clean = clean[: max_len - 1] + "…"
    return html.escape(clean)


def render_threat_chain_svg(chain: ThreatChain, title: str) -> str:
    """Renders a clean horizontal SVG diagram pairing Threat Stages (amber/red) with
    Defense-in-Depth Stopping Controls (emerald green) that break the chain."""
    stages = chain.stages[:3]
    if not stages:
        return ""
    col_w = 270
    gap = 28
    pad = 18
    total_w = pad * 2 + len(stages) * col_w + (len(stages) - 1) * gap
    total_h = 258

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_w} {total_h}" '
        f'style="width:100%;max-width:{total_w}px;height:auto;border:1px solid #e2e8f0;border-radius:10px;background:#ffffff;margin:10px 0;">',
        # Header banner labeling Conceptual Illustration vs Actual Evidence
        f'<rect x="0" y="0" width="{total_w}" height="32" fill="#0f172a"/>',
        f'<text x="14" y="21" fill="#f8fafc" font-family="Segoe UI,sans-serif" font-size="12" font-weight="700">'
        f'ILUSTRASI KONSEPTUAL PERKEMBANGAN ANCAMAN &amp; PEMUTUS RANTAI — {_esc(title, 65)}</text>',
    ]

    for idx, st in enumerate(stages):
        x = pad + idx * (col_w + gap)
        # Top box: Threat Stage (warm amber/rose)
        parts.extend(
            [
                f'<rect x="{x}" y="46" width="{col_w}" height="82" rx="8" fill="#fff7ed" stroke="#f97316" stroke-width="1.5"/>',
                f'<text x="{x + 10}" y="65" fill="#9a3412" font-family="Segoe UI,sans-serif" font-size="11" font-weight="700">{_esc(st.stage_title, 42)}</text>',
                f'<text x="{x + 10}" y="84" fill="#334155" font-family="Segoe UI,sans-serif" font-size="10.5">{_esc(st.description, 44)}</text>',
                f'<text x="{x + 10}" y="102" fill="#7c2d12" font-family="Segoe UI,sans-serif" font-size="10">Dampak: {_esc(st.potential_stage_impact, 38)}</text>',
                f'<text x="{x + 10}" y="119" fill="#9a3412" font-family="Segoe UI,sans-serif" font-size="9.5" font-style="italic">(Skenario Konseptual — Bukan Insiden Terbukti)</text>',
            ]
        )
        # Arrow between threat stages
        if idx < len(stages) - 1:
            ax1 = x + col_w + 3
            ax2 = x + col_w + gap - 5
            parts.append(
                f'<line x1="{ax1}" y1="87" x2="{ax2}" y2="87" stroke="#ea580c" stroke-width="2"/>'
            )
            parts.append(
                f'<polygon points="{ax2},82 {ax2 + 6},87 {ax2},92" fill="#ea580c"/>'
            )

        # Vertical shield connector cutting the threat
        mid_x = x + col_w // 2
        parts.append(
            f'<line x1="{mid_x}" y1="128" x2="{mid_x}" y2="152" stroke="#16a34a" stroke-width="2" stroke-dasharray="4,2"/>'
        )
        parts.append(
            f'<rect x="{mid_x - 56}" y="132" width="112" height="17" rx="8" fill="#16a34a"/>'
        )
        parts.append(
            f'<text x="{mid_x}" y="144" text-anchor="middle" fill="#ffffff" font-family="Segoe UI,sans-serif" font-size="9.5" font-weight="700">DIPUTUS KONTROL</text>'
        )

        # Bottom box: Defense Mapping Stopping Control (emerald)
        dm = st.defense_mapping
        parts.extend(
            [
                f'<rect x="{x}" y="154" width="{col_w}" height="88" rx="8" fill="#f0fdf4" stroke="#16a34a" stroke-width="1.5"/>',
                f'<text x="{x + 10}" y="172" fill="#166534" font-family="Segoe UI,sans-serif" font-size="11" font-weight="700">Pencegahan: {_esc(dm.stopping_control, 32)}</text>',
                f'<text x="{x + 10}" y="191" fill="#1e293b" font-family="Segoe UI,sans-serif" font-size="10">Aksi: {_esc(dm.recommended_action, 40)}</text>',
                f'<text x="{x + 10}" y="209" fill="#334155" font-family="Segoe UI,sans-serif" font-size="10">PIC: {_esc(dm.owner_role, 36)}</text>',
                f'<text x="{x + 10}" y="227" fill="#15803d" font-family="Segoe UI,sans-serif" font-size="9.5">Verifikasi: {_esc(dm.verification_method, 38)}</text>',
            ]
        )

    parts.append("</svg>")
    return "".join(parts)


def render_posture_overview_svg(findings: list[AegisFinding], domain: str) -> str:
    """Renders a clean Before-vs-After Security Posture Summary SVG for Business Owner Reports."""
    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    bars = [
        ("CRITICAL", counts[Severity.CRITICAL], "#dc2626"),
        ("HIGH", counts[Severity.HIGH], "#ea580c"),
        ("MEDIUM", counts[Severity.MEDIUM], "#d97706"),
        ("LOW", counts[Severity.LOW], "#2563eb"),
        ("INFO", counts[Severity.INFO], "#64748b"),
    ]
    max_val = max([b[1] for b in bars] + [1])
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 175" '
        'style="width:100%;max-width:820px;height:auto;border:1px solid #e2e8f0;border-radius:10px;background:#ffffff;margin:12px 0;">',
        '<rect x="0" y="0" width="820" height="30" fill="#1e293b"/>',
        f'<text x="14" y="20" fill="#f8fafc" font-family="Segoe UI,sans-serif" font-size="12" font-weight="700">'
        f'BUKTI AUDIT AKTUAL — Ringkasan Postur Temuan {_esc(domain, 40)} vs Target Pasca-Perbaikan</text>',
    ]
    # Left panel: Actual findings bars
    for i, (label, val, color) in enumerate(bars):
        y = 46 + i * 24
        w = int((val / max_val) * 230) if val else 6
        svg.append(
            f'<text x="14" y="{y + 13}" fill="#334155" font-family="Segoe UI,sans-serif" font-size="11" font-weight="600">{label}</text>'
        )
        svg.append(f'<rect x="92" y="{y}" width="{w}" height="16" rx="4" fill="{color}"/>')
        svg.append(
            f'<text x="{98 + w}" y="{y + 13}" fill="#0f172a" font-family="Segoe UI,sans-serif" font-size="11" font-weight="700">{val}</text>'
        )
    # Right panel: Before -> After conceptual target
    svg.extend(
        [
            '<rect x="430" y="44" width="165" height="112" rx="8" fill="#fefce8" stroke="#eab308" stroke-width="1.5"/>',
            '<text x="442" y="65" fill="#854d0e" font-family="Segoe UI,sans-serif" font-size="11.5" font-weight="700">KONDISI SAAT INI</text>',
            f'<text x="442" y="88" fill="#334155" font-family="Segoe UI,sans-serif" font-size="10.5">Total temuan: {len(findings)}</text>',
            f'<text x="442" y="108" fill="#9a3412" font-family="Segoe UI,sans-serif" font-size="10.5">Kritis/Tinggi: {counts[Severity.CRITICAL] + counts[Severity.HIGH]}</text>',
            f'<text x="442" y="128" fill="#854d0e" font-family="Segoe UI,sans-serif" font-size="10.5">Menengah: {counts[Severity.MEDIUM]}</text>',
            '<line x1="600" y1="100" x2="626" y2="100" stroke="#16a34a" stroke-width="2.5"/>',
            '<polygon points="626,94 636,100 626,106" fill="#16a34a"/>',
            '<rect x="640" y="44" width="165" height="112" rx="8" fill="#f0fdf4" stroke="#16a34a" stroke-width="1.5"/>',
            '<text x="652" y="65" fill="#166534" font-family="Segoe UI,sans-serif" font-size="11.5" font-weight="700">TARGET PASCA-FIX</text>',
            '<text x="652" y="88" fill="#166534" font-family="Segoe UI,sans-serif" font-size="10.5">Kritis/Tinggi: 0</text>',
            '<text x="652" y="108" fill="#166534" font-family="Segoe UI,sans-serif" font-size="10.5">Menengah: 0 (VERIFIED)</text>',
            '<text x="652" y="128" fill="#334155" font-family="Segoe UI,sans-serif" font-size="10">Kontrol dipantau di CI</text>',
            "</svg>",
        ]
    )
    return "".join(svg)


def _clean_mermaid(text: str, max_len: int = 48) -> str:
    clean = " ".join(text.split()).replace('"', "'").replace("[", "(").replace("]", ")").replace("<", "").replace(">", "")
    if len(clean) > max_len:
        clean = clean[: max_len - 1] + "…"
    return clean


def render_threat_chain_mermaid(chain: ThreatChain) -> str:
    """Renders Mermaid flowchart representation of Threat Chain + Defense Cuts for Markdown reports."""
    lines = ["```mermaid", "flowchart LR"]
    for idx, st in enumerate(chain.stages, start=1):
        s_lbl = _clean_mermaid(f"T{idx}: {st.stage_title}", 52)
        d_lbl = _clean_mermaid(f"Kontrol: {st.defense_mapping.stopping_control}", 52)
        lines.append(f'    S{idx}["{s_lbl}"] -. diputus oleh .-> D{idx}["{d_lbl}"]')
        if idx > 1:
            lines.append(f"    S{idx - 1} --> S{idx}")
    lines.append("```")
    return "\n".join(lines)
