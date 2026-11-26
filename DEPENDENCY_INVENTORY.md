# DEPENDENCY INVENTORY — AEGIS V2

**Tanggal Verifikasi Terakhir:** 2026-11-26  
**Target Python Runtime:** CPython `3.11.15` (dikelola melalui `uv 0.12.5`)

---

## 1. Core Runtime Dependencies (v0.2.0 — Terpasang di `.venv` via `uv`)

Seluruh dependensi inti dipilih agar **ringan, prebuilt wheel di Windows 11, dan 100% lisensi permisif**:

| Paket | Versi Terpasang | Peran | Lisensi | Sumber Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| `pydantic` | `2.14.4` | Validasi kontrak otorisasi, schema 16 agent, registry, & temuan | MIT | PyPI (2026-11-19) |
| `httpx` | `0.28.1` | Klien HTTP untuk audit header pasif & discovery API | BSD-3-Clause | PyPI (2024-12-06) |
| `jinja2` | `3.1.6` | Template engine laporan HTML & Markdown profesional | BSD-3-Clause | PyPI (2025-03-05) |
| `typer` / `rich` | `0.29.2` / `15.0.0` | CLI terstruktur, tabel terminal, & sesi interaktif `aegis chat` | MIT | PyPI (2026-11-18) |
| `fastmcp` / `mcp` | `4.2.6` / `2.3.0` | Server MCP defensif & penyedia *Skills over MCP* (`aegis mcp-serve`) | Apache-2.0 / MIT | PyPI (2026-11-25) |
| `sqlite-vec` | `0.1.9` | Ekstensi pencarian vektor lokal SQLite (0 GPU, 0 daemon) | MIT OR Apache-2.0 | PyPI (2026-03-31) |
| `bandit` | `1.9.4` | Python AST SAST adapter (`cap.ext.bandit`) | Apache-2.0 | PyPI (2026-02-25) |
| `pip-audit` | `2.10.1` | Python SCA dependency vulnerability adapter (`cap.ext.pip_audit`) | Apache-2.0 | PyPI (2026-06-10) |
| `dnspython` | `2.9.2` | Mode A Passive DNS, SPF, DMARC, & CAA intelligence (`cap.audit.passive_domain_intel`) | ISC | PyPI (2026-11-03) |
| `beautifulsoup4` | `4.15.0` | Mode B Deep Website HTML/Tech/SRI/Auth/Privacy parser (`cap.audit.deep_website_analysis`) | MIT | PyPI (2026-06-07) |

## 2. External CLI Scanners (Terpasang via Scoop — SHA-256 Hash Verified)

| Binary | Versi Terpasang | Peran | Lisensi | OpenSSF Scorecard |
| :--- | :--- | :--- | :--- | :--- |
| `osv-scanner` | `2.7.1` | SCA lockfile & source berformat SARIF (`cap.ext.osv_scanner`) | Apache-2.0 | **8.6 / 10** |
| `syft` | `1.57.2` | CycloneDX SBOM & audit lisensi (`cap.ext.syft_sbom`) | Apache-2.0 | **8.9 / 10** |
| `gitleaks` | `8.30.1` | Secret detection `--redact` berformat SARIF (`cap.ext.gitleaks`) | MIT | — |

## 3. Development & Verification Dependencies

| Paket | Versi Terpasang | Peran | Lisensi |
| :--- | :--- | :--- | :--- |
| `pytest` | `9.2.0` | Unit, security guardrail, prompt-injection, MCP, & integration testing | MIT |
| `ruff` | `0.17.6` | Linter & formatter statis | MIT |

## 4. Optional / Deferred Dependencies (On-Demand — Belum Diinstal)

| Paket / Binary | Versi Terverifikasi | Fase | Lisensi | Alasan Ditunda |
| :--- | :--- | :--- | :--- | :--- |
| `pydantic-ai` | `v2.75.0` | Opsional | MIT | Saat ini `PrivacyGatedLLMAdapter` sudah terhubung ringan ke `9router`/OpenAI API tanpa menambah dependensi berat. |
| `opengrep` | `v2.1.0` | Opsional | LGPL-2.1 (CLI) | Dipasang jika proyek klien membutuhkan SAST multi-bahasa non-Python. |
| `trivy` | `v0.76.2` | Opsional | Apache-2.0 | Ditunda untuk menghemat ~150 MB cache DB lokal. |
| `@playwright/mcp` / `chrome-devtools-mcp` | `0.0.86` / `1.14.0` | Opsional | Apache-2.0 | Siap dijalankan via `npx` saat inspeksi DOM/network browser pasif dibutuhkan. |
| `bkimminich/juice-shop` | `v20.4.0` | Phase 7 (Docker on-demand) | MIT | Dijalankan sementara via `docker-compose.sandbox.yml` (`mem_limit: 512m`). |
