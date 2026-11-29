# PROJECT AEGIS V10
**URL-First Multi-Depth Black-Box Security Posture, Complete URL Coverage Honesty, 3-Tier Root Cause Certainty & Adaptive Multi-Agent Platform**

> **URL-FIRST · COVERAGE-HONEST · RESEARCH FIRST · REUSE FIRST · EVIDENCE-BOUND · CONTINUOUSLY LEARN**

AEGIS V10 (`v0.10.0`) dirancang khusus untuk skenario nyata konsultan keamanan di mana klien **cukup memberikan URL website** (tanpa source code, akses database, SSH, maupun akun admin). Dari satu URL saja, AEGIS menjalankan Mode A + Mode B (DNS/SPF-depth/DMARC/CAA/Dangling CNAME, TLS, **Multi-Depth Priority BFS Crawler** `--max-pages 30 --max-depth 3` anti-pagination-trap, **Complete 7-Status URL Coverage Ledger**, **Completeness Self-Awareness**, Cross-Page Header Drift, Component Relation Graph, Public JS Bundle Secret/SourceMap/BaaS Posture, **3-Tier Root Cause Certainty** `PROVEN_OBSERVABLE` / `INDICATIVE_HYPOTHESIS` / `UNKNOWABLE_EXTERNALLY`, **16-Check QA Gate** `QA-16-COMPLETENESS-HONESTY`, & 3-Report System) sambil mempertahankan Mode C/D sebagai fasilitas tambahan berotorisasi, 16 agent fungsional (`0` overlap), memori 8 lapis anti OWASP ASI06, dan hemat resource (`0 token` / `\$0.00` di Tier 0, Windows 11, ~5.5 MB RAM).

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

# 11. Jalankan benchmark kalibrasi, Held-Out V7/V8, URL-First Black-Box V9, Evaluasi 16 Agent & Memory Integrity
uv run aegis benchmark
uv run aegis benchmark-v7
uv run aegis benchmark-v9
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
