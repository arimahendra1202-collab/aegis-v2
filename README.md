# PROJECT AEGIS V8
**Full 16-Agent Adaptive Intelligence, OWASP ASI06 Semantic Integrity, Auto-Strategy Distillation, Mode C Active Verification & Deep Mode D SAST Platform**

> **RESEARCH FIRST · DISCOVER FIRST · REUSE FIRST · ADAPT FIRST · BUILD LAST RESORT · CONTINUOUSLY LEARN**

AEGIS V8 (`v0.8.0`) adalah platform intelijen dan audit keamanan defensif multi-agent dengan filosofi **reuse-first**, **hemat resource** (Windows 11, 15,4 GB RAM, tanpa GPU diskret), **16 agent fungsional aktif (0 underutilized/overlap)**, **execution-layer Scope Guardian yang selalu aktif**, memori jangka panjang 8 lapis dengan deteksi kontradiksi polaritas lintas-topik & pertahanan OWASP ASI06, distilasi strategi adaptif otomatis dari sesi Host-AI, Mode C verifikasi aktif non-destruktif terotorisasi kontrak, serta Mode D SAST mendalam (Python SQLi/Deserialization/IDOR & JS/TS/React/Express).

---

## Ringkasan Cepat

- **Organisasi Multi-Agent (16 Agent):** Tetap ringkas pada 16 agent (`src/aegis/agents/`) dengan kontrak Pydantic v2, permission eksplisit, telemetri eksekusi, dan loop refleksi anti-repeat error.
- **Non-Blocking 4-Mode Scope Guardian:** Mode A (Passive Intel) & Mode B (Deep Website Analysis) berjalan langsung pada URL publik, sementara Mode C (Active) & Mode D (Source/Config) ditunda secara non-blocking hingga `AuthorizationContract` diberikan (dengan SSRF/metadata guard, kill switch, dan audit log SHA-256).
- **V5 Security Intelligence Engines (`src/aegis/intelligence/`):**
  - **FIRST.org CVSS v3.1 & Calibrated Confidence** (`scoring.py`): Vektor CVSS v3.1 deterministik + rumus kalibrasi keyakinan transparan.
  - **Context-Aware Stack & Vendor Remediation** (`remediation.py`): Menyesuaikan konfigurasi ke stack aktual (`firebase.json`, `next.config.mjs`, `nginx.conf`, `.htaccess`, Cloudflare) & menggabungkan record SPF aktual klien secara dinamis + kompatibilitas, prasyarat, dan rollback.
  - **Threat Scenario Intelligence & 8-Question Defense Mapping** (`threat_scenario.py`): Progresi ancaman konseptual bertahap (non-eksploitasi) berpasangan 1-ke-1 dengan 8 pertanyaan kontrol pemutus + diagram inline SVG & Mermaid (`visuals.py`).
  - **Business Owner Explanation Engine** (`business_explainer.py`): Bahasa Indonesia sederhana, analogi sehari-hari, jawaban 6 pertanyaan bisnis, dan Kamus Istilah Keamanan.
  - **15-Domain Deep Security Coverage Matrix** (`coverage.py`) & **Independent 10-Check Report QA Gate** (`report_qa.py`).
- **Next-Generation 3-Report System (`src/aegis/reporting/`):**
  - **Report A (Business Owner):** MD / HTML / PDF dengan visual SVG, analogi, dan glossary.
  - **Report B (Technical Remediation):** MD / HTML / JSON / PDF 22+ atribut lengkap, CVSS v3.1, status tool (`OK`/`SKIPPED`/`FAILED`), coverage matrix, dan sertifikat QA Gate.
  - **Report C (Internal AI Intelligence):** MD / HTML khusus operator (telemetri agent, error tool, QA audit, memori anti-repeat, rencana evolusi).

---

## Struktur Artefak Wajib

| Artefak | Deskripsi |
| :--- | :--- |
| [PROJECT_RESEARCH.md](PROJECT_RESEARCH.md) | Inventarisasi hardware/runtime (Phase 0), riset ekosistem live (Phase 1), & Gap Analysis Reuse/Adapt/Build (Phase 2). |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Arsitektur sistem, diagram Mermaid, kontrak 16 agent, memori 5 lapis, dan model routing. |
| [ROADMAP.md](ROADMAP.md) | Peta jalan Phase 0–11 beserta estimasi RAM, disk, dan biaya operasional. |
| [SECURITY_POLICY.md](SECURITY_POLICY.md) | Kebijakan otorisasi, RoE, guardrail anti-prompt-injection, isolasi klien, dan larangan keras. |
| [CAPABILITY_REGISTRY.json](CAPABILITY_REGISTRY.json) | Registry kemampuan dinamis beserta status lifecycle (`DISCOVERED` → `ACTIVE` / `QUARANTINED`). |
| [SKILL_REGISTRY.json](SKILL_REGISTRY.json) | Registry Agent Skills (`SKILL.md`) beserta status audit keamanan. |
| [TOOL_REGISTRY.json](TOOL_REGISTRY.json) | Registry tool lokal, scanner eksternal, dan server MCP terverifikasi. |
| [DEPENDENCY_INVENTORY.md](DEPENDENCY_INVENTORY.md) | Inventaris dependensi terpasang & terencana beserta versi terverifikasi. |
| [LICENSE_INVENTORY.md](LICENSE_INVENTORY.md) | Audit kepatuhan lisensi SPDX (termasuk karantina AGPL `sslyze` & pemilihan OpenGrep vs Semgrep). |
| [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) | Hasil benchmark objektif (precision, recall, FP rate, latency, memori) pada sandbox lokal. |
| [LESSONS_LEARNED.md](LESSONS_LEARNED.md) | Catatan pelajaran teknik, klasifikasi error, dan perbaikan berkelanjutan. |
| [UPGRADE_PROPOSALS.md](UPGRADE_PROPOSALS.md) | Proposal peningkatan terukur berdasarkan bukti & hasil riset teknologi. |
| [TEST_PLAN.md](TEST_PLAN.md) | Rencana pengujian unit, keamanan guardrail, prompt injection, dan kalibrasi sandbox. |
| [CHANGELOG.md](CHANGELOG.md) | Riwayat perubahan proyek berformat Keep a Changelog. |

---

## Instalasi & Menjalankan Prototype Lokal (Python 3.11 + `uv`)

```powershell
# 1. Sinkronisasi environment virtual Python 3.11 (ringan, tanpa Docker)
uv sync --python 3.11

# 2. Analisis Website Mendalam Otomatis (Mode A + Mode B; tambahkan --contract roe.yaml --active untuk Mode C terotorisasi atau --llm-enhance untuk hybrid LLM privacy-gated)
uv run aegis analyze https://domain-anda.id --pdf
uv run aegis analyze https://staging-klien.id --contract data/client_roe.yaml --active --pdf

# 2b. Host-AI Parallel Takeover (otomatis mendistilasi strategi terverifikasi ke SQLite saat QA Gate lulus!)
uv run aegis apply-ai-overlay reports/aegis_report_intel-domain-anda-id.json data/host_ai_overlay.json --pdf

# 2c. Kelola strategi adaptif terverifikasi secara langsung
uv run aegis learn-strategy

# 3. Interaksi natural language (otomatis memilih Mode A + Mode B saat diberi URL)
uv run aegis ask "Analisis website https://domain-anda.id secara mendalam dan buat laporan klien"
uv run aegis chat

# 4. Lihat status sistem, registry, scanner eksternal, dan 16 agent terdaftar
uv run aegis status
uv run aegis tools

# 5. Jalankan discovery teknologi live & Technology Watch (Phase 11)
uv run aegis discover "fastmcp" --source pypi
uv run aegis watch

# 6. Periksa keamanan sebuah file SKILL.md sebelum diadopsi
uv run aegis inspect-skill skills/passive-web-audit/SKILL.md

# 7. Jalankan audit lokal defensif Mode D (Built-in SAST + OpenAPI + Bandit + Gitleaks + Syft + PDF)
uv run aegis audit-local src --engagement-id self-audit --external --pdf

# 8. Alur Engagement Kontrak Klien (Mode C/D: RoE Contract -> Pre-Flight Gate -> Isolated Audit + PDF -> Retention Purge)
uv run aegis contract-init data/client_roe.yaml --engagement-id client-01 --client "PT Contoh" --authorized-by "CISO" --local-root src
uv run aegis contract-validate data/client_roe.yaml
uv run aegis audit-contract data/client_roe.yaml --source src --pdf
uv run aegis client-list
uv run aegis client-purge --expired

# 9. Enrich CVE secara live via CISA KEV + FIRST EPSS (di-cache di SQLite)
uv run aegis cve-intel CVE-2021-44228

# 10. Jalankan server FastMCP (Skills over MCP & Defensive Tools)
uv run aegis mcp-serve --show-config
uv run aegis mcp-serve

# 11. Jalankan benchmark kalibrasi V4/V6 & Laboratorium Held-Out Independen V7 + Evaluasi 16 Agent + Memory Integrity
uv run aegis benchmark
uv run aegis benchmark-v7
uv run aegis eval-agents
uv run aegis memory-integrity

# 12. Jalankan seluruh automated test suite & linter
uv run pytest -v
uv run ruff check src tests
```

---

## Emergency Stop (Kill Switch)

Untuk menghentikan seluruh eksekusi aksi secara instan:

```powershell
New-Item -Path KILL_SWITCH -ItemType File
```

Hapus file `KILL_SWITCH` hanya setelah investigasi selesai dan operator memberikan otorisasi lanjut.
