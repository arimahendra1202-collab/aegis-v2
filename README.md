# PROJECT AEGIS V2
**Autonomous Self-Improving Multi-Agent Security Intelligence System**

> **RESEARCH FIRST · DISCOVER FIRST · REUSE FIRST · ADAPT FIRST · BUILD LAST RESORT · CONTINUOUSLY LEARN**

AEGIS V2 adalah platform intelijen dan audit keamanan multi-agent yang dirancang dengan filosofi **reuse-first**, **hemat resource** (dioptimalkan untuk Windows 11, 15,4 GB RAM, tanpa GPU diskret), dan **keamanan berbasis execution-layer** untuk audit keamanan defensif (posture web pasif, TLS, SAST, SCA/OSV/KEV/EPSS, secret hygiene, supply-chain security, serta pelaporan profesional) pada aset yang telah memperoleh otorisasi tertulis.

---

## Ringkasan Cepat

- **Organisasi Multi-Agent:** 16 peran agent terstruktur (`src/aegis/agents/`) dengan kontrak input/output Pydantic, permission eksplisit, dan loop refleksi.
- **Execution-Layer Governance:** `AuthorizationScopeGuardian` (`src/aegis/governance/scope_guardian.py`) menegakkan allowlist, masa berlaku kontrak, rate limit, SSRF/IP guard, kill switch, status capability `ACTIVE`, serta audit log *hash-chained* SHA-256.
- **Discovery & Supply Chain:** `AutonomousDiscoveryAgent` & `SupplyChainSecurityAgent` mengkueri PyPI, NPM, GitHub API, OSV.dev, CISA KEV, FIRST EPSS, dan OpenSSF Scorecard.
- **5-Layer SQLite Memory:** Memori `short_term`, `long_term`, `episodic`, `semantic`, dan `procedural` pada satu file SQLite (`data/aegis.db`) dengan isolasi penuh dari data rahasia klien.
- **Hybrid Intelligent Model Routing:** Tier 0 Deterministik (0 token, 100% lokal) → Tier 1 Ringan → Tier 2 Reasoning, dilindungi **Client Privacy Gate**.
- **Pelaporan Profesional:** Ekspor **Markdown**, **JSON**, dan **HTML** (*print-to-PDF ready*) yang membedakan `CONFIRMED`, `INDICATION`, dan `HYPOTHESIS`.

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

# 2. Analisis Website Mendalam Otomatis (AEGIS V3/V4: Mode A + Mode B + STRIDE + Korelasi + Dual Executive/Technical PDF — tanpa kontrak pentest!)
uv run aegis analyze https://domain-anda.id --pdf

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

# 11. Jalankan benchmark V4 Before/After pada laboratorium lokal 127.0.0.1
uv run aegis benchmark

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
