# LICENSE INVENTORY & COMPLIANCE AUDIT — AEGIS V2

**Tanggal Audit:** 2026-11-26  
**Kebijakan Lisensi Core AEGIS V2:** Permissive-only (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `PSF-2.0`, `ISC`) untuk library yang di-import langsung ke dalam proses Python inti.

---

## 1. Ringkasan Kepatuhan Lisensi

| Komponen | Versi | SPDX License | Kategori | Keputusan Kepatuhan |
| :--- | :--- | :--- | :--- | :--- |
| **AEGIS V2 Core** | `0.1.0` | `MIT` | Permissive | Lisensi internal proyek. |
| `pydantic` | `2.14.4` | `MIT` | Permissive | **APPROVED** (Core) |
| `httpx` | `0.28.1` | `BSD-3-Clause` | Permissive | **APPROVED** (Core) |
| `jinja2` | `3.1.6` | `BSD-3-Clause` | Permissive | **APPROVED** (Core) |
| `typer` / `rich` | `0.29.2` / `15.0.0` | `MIT` | Permissive | **APPROVED** (Core) |
| `pytest` / `ruff` | `9.2.0` / `0.17.6` | `MIT` | Permissive | **APPROVED** (Dev) |
| `dnspython` / `beautifulsoup4` | `2.9.2` / `4.15.0` | `ISC` / `MIT` | Permissive | **APPROVED** (Core V3/V4 Mode A & B) |
| `python-Wappalyzer` / `webtech` | `0.3.1` / `1.3.4` | `GPL-3.0` | Strong Copyleft (Stale) | **REJECTED** — Diganti parser transparan berbasis `beautifulsoup4` (MIT). |
| `pytm` (OWASP) | `1.4.1` | `MIT` | Permissive | **VERIFIED (Optional Companion)** — Core menggunakan Threat Modeling STRIDE berbasis bukti langsung agar tidak butuh Graphviz di Windows. |
| `pydantic-ai` | `2.75.0` | `MIT` | Permissive | **APPROVED** (Phase 5) |
| `langgraph` (core) | `1.2.24` | `MIT` | Permissive | **APPROVED (Core only)** — Hindari *LangGraph Server* komersial. |
| `fastmcp` / `mcp` | `4.2.6` / `2.3.0` | `Apache-2.0` / `MIT` | Permissive | **APPROVED** (Phase 5) |
| `sqlite-vec` | `0.1.9` | `MIT OR Apache-2.0` | Permissive | **APPROVED** (Phase 6) |
| `osv-scanner` / `syft` / `trivy` | `2.7.1` / `1.57.2` / `0.76.2` | `Apache-2.0` | Permissive | **APPROVED** (Adapter CLI) |
| `bandit` / `pip-audit` / `checkov` | `1.9.4` / `2.10.1` / `3.4.11` | `Apache-2.0` | Permissive | **APPROVED** (Phase 5) |
| `gitleaks` (CLI core) | `8.30.1` | `MIT` | Permissive | **APPROVED** (CLI core saja; jangan gunakan action berbayar) |
| `@playwright/mcp`, `chrome-devtools-mcp`, `spectral-cli` | `0.0.86`, `1.14.0`, `6.17.1` | `Apache-2.0` | Permissive | **APPROVED** (Phase 5) |
| `OWASP ASVS 5.0` / `WSTG` | `5.0` / `4.2` | `CC-BY-SA-4.0` | Content Share-Alike | **APPROVED WITH ATTRIBUTION** — Pertahankan atribusi OWASP pada referensi dokumentasi/laporan. |
| `@mdn/mdn-http-observatory` | `1.7.2` | `MPL-2.0` | Weak File Copyleft | **APPROVED AS EXTERNAL CLI** — Jalankan via subprocess terpisah tanpa modifikasi source file MPL. |
| `opengrep` | `2.1.0` | `LGPL-2.1` | Weak Copyleft | **APPROVED AS EXTERNAL CLI ONLY** — Dipilih menggantikan Semgrep (karena *Semgrep Rules License v1.0* membatasi bundling platform keamanan). Wajib dipanggil via subprocess terpisah. |
| **Semgrep Official Rules** | — | `Semgrep Rules License v1.0` | Source-Available / Restrictive | **REJECTED FOR BUNDLING** — Dilarang membundel official Semgrep rules ke dalam produk/platform audit. |
| **`sslyze`** | `6.3.1` | **`AGPL-3.0`** | **Strong Network Copyleft** | **QUARANTINED** — Dilarang keras di-import di dalam core Python AEGIS. Digantikan oleh stdlib `ssl` pasif di core (`cap.audit.passive_tls_inspect`). |

---

## 2. Aturan Otomatisasi `SupplyChainSecurityAgent`

- Lisensi `AGPL-*` dan `SSPL-*` → Otomatis ditolak (`BLOCKED` / `QUARANTINED`) pada dependensi core.
- Lisensi `GPL-*` / `LGPL-*` / `MPL-*` → Dilarang di-link langsung ke core Python; hanya boleh dipertimbangkan sebagai proses CLI eksternal terisolasi dengan persetujuan eksplisit.
- Setiap perubahan dependensi wajib memperbarui berkas ini dan `DEPENDENCY_INVENTORY.md`.
