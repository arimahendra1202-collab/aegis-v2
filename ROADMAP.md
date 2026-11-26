# ROADMAP — AEGIS V2

**Strategi Pengembangan:** Research → Reuse → Adapt → Integrate → Evaluate → Evolve  
**Target Host Baseline:** Windows 11, Ryzen 7 7730U (8C/16T), 15,4 GB RAM, 0,5 GB iGPU VRAM, 92 GB Disk Bebas

---

## Ringkasan Fase & Status

| Fase | Nama Fase | Status | Estimasi Resource (RAM / Disk / Biaya API) | Kriteria Selesai (Definition of Done) |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 0** | Environment Discovery | **DONE** | < 100 MB RAM / 0 Disk / \$0 | Inventaris hardware, OS, runtime, browser, MCP, dan tools host terdokumentasi di `PROJECT_RESEARCH.md`. |
| **Phase 1** | Technology Discovery | **DONE** | < 150 MB RAM / 0 Disk / \$0 | Riset & verifikasi live (PyPI/NPM/GitHub/Scorecard) selesai; matriks kandidat lengkap. |
| **Phase 2** | Gap Analysis | **DONE** | 0 / 0 / \$0 | Pemisahan tegas komponen Reuse vs Adapt vs Build beserta mitigasi lisensi (AGPL `sslyze`, Semgrep Rules). |
| **Phase 3** | Architecture & Governance | **DONE** | 0 / ~1 MB / \$0 | `ARCHITECTURE.md`, `SECURITY_POLICY.md`, 3 Registry JSON, dan 15 artefak inti terversioning di Git. |
| **Phase 4** | Capability Acquisition & Core Prototype | **IN PROGRESS (MVP Ready)** | < 200 MB RAM / ~120 MB venv / \$0 (Tier 0) | Paket `aegis` + 16 agent contracts + Scope Guardian + Discovery Engine + Passive Web/TLS/SAST/SCA + Reporting + `pytest` lulus 100%. |
| **Phase 5** | Orchestration & MCP Integration | **PLANNED** | < 350 MB RAM / ~250 MB / \$0–\$5/bln | Integrasi adapter `FastMCP`, `PydanticAI`, dan external CLI adapters (`osv-scanner`, `trivy`, `gitleaks`, `opengrep`, `syft`, `bandit`). |
| **Phase 6** | Persistent Memory & Continuous Learning | **IN PROGRESS (Core Ready)** | < 100 MB RAM / ~50 MB SQLite / \$0 | 5-layer SQLite memory aktif + penambahan opsional `sqlite-vec` untuk pencarian semantik lokal + auto-generation test case dari error. |
| **Phase 7** | Sandbox Testing (Local Lab) | **PLANNED** | 1,5–2,5 GB RAM (saat Docker aktif) / ~1,5 GB image / \$0 | Pengujian kalibrasi di OWASP Juice Shop lokal (`127.0.0.1:3000`) menggunakan kontrak sandbox terisolasi. |
| **Phase 8** | Benchmark & Regression Calibration | **IN PROGRESS (Baseline Ready)** | < 250 MB RAM / ~20 MB / \$0 | Benchmark otomatis mengukur Precision, Recall, FP rate, Latency, dan Memory pada fixture lokal & OWASP Juice Shop; tercatat di `BENCHMARK_REPORT.md`. |
| **Phase 9** | Conversational Operator Interface | **IN PROGRESS (CLI Ready)** | < 200 MB RAM / ~50 MB / Sesuai Tier | CLI natural language (`aegis ask` / `aegis chat`) + opsional antarmuka web lokal ringan dengan approval gates interaktif. |
| **Phase 10** | Authorized Client Deployment Readiness | **PLANNED** | < 500 MB RAM / per engagement / Sesuai Tier | Checklist pra-engagement, enkripsi artefak klien, prosedur retensi/penghapusan data, dan export PDF siap klien. |
| **Phase 11** | Continuous Evolution & Tech Watch | **PLANNED** | < 150 MB RAM (terjadwal mingguan) / minimal / \$0 | Jadwal `aegis watch` mingguan mengecek rilis baru, CVE dependensi internal, dan membuat `UPGRADE_PROPOSALS.md` secara otomatis. |

---

## Rencana Eksekusi Detail Pasca-Prototype (Phase 5–11)

### Phase 5 — Integrasi Adapter Tool Open-Source (Prioritas Tinggi)
1. Pasang binary terverifikasi satu per satu melalui `scoop`/`winget`/`uv` setelah pemeriksaan checksum & lisensi:
   - `osv-scanner` (Apache-2.0, Scorecard 8.6/10)
   - `syft` (Apache-2.0, Scorecard 8.9/10)
   - `gitleaks` (MIT)
   - `bandit` + `pip-audit` (Apache-2.0)
   - `trivy` (Apache-2.0) & `opengrep` (LGPL-2.1)
2. Bungkus setiap tool dengan `SubprocessToolAdapter` (`shell=False`, timeout ketat, output SARIF → `AegisFinding`).
3. Ekspos tool & skill terverifikasi melalui server `FastMCP` lokal (`src/aegis/mcp_server.py`).

### Phase 7 — Laboratorium Sandbox Lokal (OWASP Juice Shop)
1. Aktifkan Docker Desktop sementara hanya saat sesi pengujian sandbox (`docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop`).
2. Jalankan AEGIS dengan kontrak `sandbox_localhost_only=True` hanya terhadap `127.0.0.1:3000` (pemeriksaan pasif header, cookie, TLS/transport, serta SAST/SCA terhadap source repo Juice Shop).
3. Matikan Docker Desktop setelah sesi selesai agar RAM laptop kembali longgar.

### Phase 11 — Autonomous Technology Watch
- Jalankan `aegis discover` secara terjadwal (mis. mingguan) terhadap daftar watchlist di `CAPABILITY_REGISTRY.json`.
- Bandingkan versi baru, skor OpenSSF Scorecard, dan perubahan lisensi; buat draf di `UPGRADE_PROPOSALS.md` tanpa auto-deploy ke produksi.
