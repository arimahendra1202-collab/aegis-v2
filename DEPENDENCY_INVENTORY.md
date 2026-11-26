# DEPENDENCY INVENTORY — AEGIS V2

**Tanggal Verifikasi Terakhir:** 2026-11-26  
**Target Python Runtime:** CPython `3.11.15` (dikelola melalui `uv 0.12.5`)

---

## 1. Core Runtime Dependencies (Prototype v0.1.0 — Terpasang di `.venv`)

Seluruh dependensi inti dipilih agar **ultra-ringan** di Windows 11 (15,4 GB RAM, tanpa kompilasi C/GTK):

| Paket | Versi Target / Terverifikasi | Peran | Ukuran Estimasi | Lisensi | Sumber Verifikasi |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `pydantic` | `>=2.10,<3.0` (latest `2.14.4`) | Validasi kontrak otorisasi, schema 16 agent, registry, & temuan | ~5 MB | MIT | PyPI (2026-11-19) |
| `httpx` | `>=0.28.1,<1.0` | Klien HTTP async untuk audit header pasif & discovery API | ~2 MB | BSD-3-Clause | PyPI (2024-12-06) |
| `jinja2` | `>=3.1.6,<4.0` | Template engine laporan HTML & Markdown profesional | ~1 MB | BSD-3-Clause | PyPI (2025-03-05) |
| `typer` | `>=0.15.0` (latest `0.29.2`) | CLI terstruktur & antarmuka operator natural language | ~1 MB | MIT | PyPI (2026-11-18) |
| `rich` | `>=13.9.0` (latest `15.0.0`) | Tabel, panel status, dan visualisasi terminal | ~2 MB | MIT | PyPI (2026-04-12) |

## 2. Development & Verification Dependencies

| Paket | Versi Terverifikasi | Peran | Lisensi |
| :--- | :--- | :--- | :--- |
| `pytest` | `>=8.3.0` (latest `9.2.0`) | Unit, security guardrail, prompt-injection, & regression testing | MIT |
| `ruff` | `>=0.11.0` (latest `0.17.6`) | Linter & formatter statis super cepat | MIT |

## 3. Optional / Planned Dependencies (Phase 5–7 — Belum Diinstal Otomatis)

Sesuai kebijakan supply chain, komponen eksternal berikut hanya diinstal setelah review & persetujuan per fase:

| Paket / Binary | Versi Terverifikasi | Fase | Lisensi | OpenSSF Scorecard |
| :--- | :--- | :--- | :--- | :--- |
| `pydantic-ai` | `v2.75.0` | Phase 5 | MIT | — |
| `fastmcp` / `mcp` | `v4.2.6` / `v2.3.0` | Phase 5 | Apache-2.0 / MIT | — |
| `sqlite-vec` | `v0.1.9` | Phase 6 | MIT OR Apache-2.0 | — |
| `osv-scanner` | `v2.7.1` | Phase 5 | Apache-2.0 | 8.6 / 10 |
| `syft` | `v1.57.2` | Phase 5 | Apache-2.0 | 8.9 / 10 |
| `trivy` | `v0.76.2` | Phase 5 | Apache-2.0 | 6.4 / 10 |
| `opengrep` | `v2.1.0` | Phase 5 | LGPL-2.1 (CLI terpisah) | — |
| `gitleaks` | `v8.30.1` | Phase 5 | MIT | — |
| `bandit` / `pip-audit` | `v1.9.4` / `v2.10.1` | Phase 5 | Apache-2.0 | — |
| `@playwright/mcp` | `v0.0.86` | Phase 5 | Apache-2.0 | — |
| `chrome-devtools-mcp` | `v1.14.0` | Phase 5 | Apache-2.0 | — |
| `@stoplight/spectral-cli` | `v6.17.1` | Phase 5 | Apache-2.0 | — |
| `juice-shop/juice-shop` | `v20.4.0` | Phase 7 (Docker sandbox sementara) | MIT | — |
