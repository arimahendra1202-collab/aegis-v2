# PROJECT RESEARCH — AEGIS V2
**Tanggal Verifikasi:** 2026-11-26  
**Filosofi:** Research First → Discover First → Reuse First → Adapt First → Build Last Resort  
**Fokus Domain:** Platform Audit Keamanan Defensif, Posture Assessment Pasif, SAST/SCA/IaC, Threat Intelligence (NVD/KEV/EPSS/OSV), & Multi-Agent Governance

---

## 1. Phase 0 — Inventarisasi Lingkungan Laptop (Host Baseline)

Pengukuran dilakukan langsung pada mesin host Windows 11 untuk memastikan seluruh keputusan arsitektur realistis terhadap kapasitas hardware.

| Komponen | Spesifikasi Terukur | Implikasi Arsitektur |
| :--- | :--- | :--- |
| **OS** | Microsoft Windows 11 Home Single Language 10.0.26200 (64-bit) | Hindari library dengan dependency C/GTK berat di Windows (mis. WeasyPrint); utamakan pure-Python / prebuilt wheels. |
| **CPU** | AMD Ryzen 7 7730U (8 Core / 16 Thread) | Cukup kuat untuk paralelisme `asyncio` terbatas (concurrency cap 4–6 worker) dan SAST/SCA lokal. |
| **RAM** | **15,40 GB Total** (~1,63 GB bebas saat beban desktop aktif) | **Kritis:** Tidak layak menjalankan LLM lokal besar (7B–70B) atau stack multi-container (Postgres + Qdrant + Redis + DefectDojo) secara permanen. Gunakan arsitektur **SQLite-first, single-process, zero-daemon**. |
| **GPU** | AMD Radeon Integrated (**0,50 GB VRAM**, tanpa CUDA/NVIDIA) | Inferensi LLM berat wajib melalui Cloud API (dengan privacy gate) atau model router; pekerjaan bulk wajib **Tier 0 Deterministik (0 token)**. |
| **Storage** | Disk C: 92,33 GB bebas / 475,27 GB total | Cukup untuk `uv` venv, binary scanner ringan, SQLite DB, dan container sandbox sementara (mis. OWASP Juice Shop saat diuji). |
| **Python** | CPython `3.11.15` (via `uv`) & CPython `3.14.3` | Pin proyek ke **Python 3.11** via `uv` agar seluruh native wheel (`sqlite-vec`, security packages) terpasang mulus tanpa kompilasi C++. |
| **Node.js** | Node `v24.12.0`, `npm 11.6.2`, `pnpm 11.22.0` | Siap menjalankan MCP server berbasis Node (`@playwright/mcp`, `chrome-devtools-mcp`, `@stoplight/spectral-cli`, `@mdn/mdn-http-observatory`). |
| **Container & WSL** | Docker `29.5.3` (daemon *stopped*), WSL2 `Ubuntu` (*stopped*) | Pertahankan *stopped* secara default untuk hemat RAM; aktifkan on-demand hanya pada Phase 7 (Sandbox Testing). |
| **Browser** | Google Chrome & Microsoft Edge terpasang | Siap untuk integrasi Playwright MCP / Chrome DevTools MCP dan export Print-to-PDF. |
| **Package Managers & CLI** | `uv 0.12.5`, `git 2.52.0`, `gh 2.93.0`, `winget`, `scoop`, `sqlite3`, `curl`, `java 21`, `dotnet` | Ekosistem developer sangat lengkap untuk akuisisi tool otomatis. |

### 1.1 Aset AI, Agent, MCP, & Skill yang Sudah Terpasang di Host

| Aset Terdeteksi | Versi / Lokasi | Potensi Reuse di AEGIS V2 |
| :--- | :--- | :--- |
| **`uv`** | `0.12.5` | Package & virtualenv manager utama (sangat cepat, lockfile deterministik). |
| **`9router`** | `0.5.75` (npm global) | Kandidat lokal proxy/router multi-provider LLM tanpa lock-in enterprise. |
| **`mcporter`** | `0.7.3` (npm global) | Utilitas CLI untuk inspeksi & menjembatani MCP server lokal. |
| **`clawhub`** | `0.8.0` (npm global) | Referensi klien registry skill lokal. |
| **`@colbymchenry/codegraph`** | `0.9.9` + MCP `codegraph` | Analisis call-graph & impact analysis pada source code review yang terotorisasi. |
| **MCP Aktif IDE** | `GitKraken`, `codegraph`, `dart-mcp-server`, `firebase-mcp-server` | Dapat direferensikan untuk workflow review repositori dan keamanan proyek Firebase/Dart. |
| **Code Quality Tools** | `depcheck 1.4.7`, `jscpd 4.0.8`, `madge 8.0.0` | Reuse langsung untuk audit dependensi & arsitektur proyek JavaScript/TypeScript. |

---

## 2. Phase 1 — Riset Ekosistem Open-Source & Verifikasi Langsung

Seluruh versi, tanggal rilis, lisensi, dan skor OpenSSF Scorecard di bawah ini diverifikasi langsung pada **2026-11-26** melalui PyPI JSON API, NPM Registry API, GitHub REST API, dan OpenSSF Scorecard API (`api.scorecard.dev`).

### 2.1 Multi-Agent Orchestration Framework

| Kandidat | Versi Terverifikasi | Tanggal Rilis | Lisensi | Kelebihan | Risiko / Catatan | Keputusan |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **PydanticAI** (`pydantic/pydantic-ai`) | `v2.75.0` | 2026-11-25 | **MIT** | Strict Pydantic typing, multi-provider routing bawaan, integrasi MCP native, sangat ringan (no bloat), 0 lock-in server. | Tidak membawa visual control plane bawaan (justru menguntungkan di laptop 15 GB RAM). | **ADOPT (Primary SDK Layer)** |
| **LangGraph** (`langchain-ai/langgraph`) | `v1.2.24` | 2026-11-20 | **MIT** (Core) | State machine graph deterministik + SQLite checkpointer untuk pause/resume & approval gates. | *LangGraph Server* enterprise berbayar; gunakan core Python library in-process saja. | **ADOPT (Optional Complex Graph Engine)** |
| **Microsoft Agent Framework** | Active (2026) | 2026 | **MIT** | Pengganti resmi AutoGen (yang sudah *archived*) + Semantic Kernel. | Orientasi enterprise Azure/multi-language (.NET/Python) lebih berat untuk laptop lokal. | **WATCH / BACKUP** |
| **CrewAI** | Active | 2026 | **MIT** (Core) | Abstraksi role-playing cepat. | Mendorong upsell *CrewAI AMP* untuk RBAC/governance; kontrol state kurang ketat dibanding typed graph. | **REJECT** |
| **AutoGen (Legacy)** | Archived | — | MIT | — | Resmi diarsipkan Microsoft (digantikan Microsoft Agent Framework). | **REJECT (Deprecated)** |

### 2.2 Protocol, Skill Standard, & Browser Automation

| Kandidat | Versi Terverifikasi | Lisensi | Fungsi di AEGIS V2 | Keputusan |
| :--- | :--- | :--- | :--- | :--- |
| **MCP Python SDK (`mcp`)** | `v2.3.0` (2026-10-02) | **MIT** | Standar koneksi live antara agent dan tool/sumber data. | **REUSE** |
| **FastMCP (`fastmcp`)** | `v4.2.6` (2026-11-25) | **Apache-2.0** | Server MCP ringan Python + pola *Skills over MCP* (`skill://{name}/SKILL.md`). | **REUSE** |
| **Agent Skills (`SKILL.md` spec)** | Open Spec (2025–2026) | Open Spec | Format standar portabel untuk instruksi prosedural (*progressive disclosure*). | **REUSE + ADAPT (Security Gate)** |
| **Official MCP Registry API** | `registry.modelcontextprotocol.io` | OpenAPI / Open | Sumber utama discovery metadata MCP (`server.json`). | **REUSE (Discovery Source)** |
| **Microsoft Playwright MCP (`@playwright/mcp`)** | `v0.0.86` | **Apache-2.0** | Otomasi browser terstruktur berbasis accessibility snapshot untuk riset & passive DOM inspection. | **REUSE (Phase 4)** |
| **Chrome DevTools MCP (`chrome-devtools-mcp`)** | `v1.14.0` | **Apache-2.0** | Inspeksi network headers, console, & cookie melalui CDP secara pasif. | **REUSE (Phase 4)** |

### 2.3 Defensive Security Auditing, SAST, SCA, Secret, IaC & Web Posture

| Domain | Kandidat | Versi Terverifikasi | Rilis | Lisensi | OpenSSF Scorecard | Evaluasi & Keputusan |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **SAST Multi-Bahasa** | **OpenGrep** (`opengrep/opengrep`) | `v2.1.0` | 2026-11-25 | **LGPL-2.1** | N/A | **REUSE (Adapter CLI).** Fork komunitas dari Semgrep 1.100.0 yang menghindari restriksi *Semgrep Rules License v1.0* untuk platform keamanan. |
| **SAST Multi-Bahasa** | Semgrep CE | Active | 2026 | LGPL-2.1 (engine) / **Semgrep Rules License v1.0** (rules) | N/A | **AVOID BUNDLING RULES.** Rules resmi membatasi bundling pada platform audit pihak ketiga; pilih OpenGrep + custom rules. |
| **SAST Python** | **Bandit** (`bandit`) | `v1.9.4` | 2026-02-25 | **Apache-2.0** | N/A | **REUSE.** Ringan, berbasis AST Python, zero-overhead. |
| **SCA / Dependency** | **OSV-Scanner** (`google/osv-scanner`) | `v2.7.1` | 2026-11-09 | **Apache-2.0** | **8.6 / 10** | **REUSE (Primary SCA).** Didukung Google/OpenSSF, terhubung langsung ke OSV.dev. |
| **SCA Python** | **pip-audit** (`pip-audit`) | `v2.10.1` | 2026-06-10 | **Apache-2.0** | N/A | **REUSE.** Audit cepat environment/lockfile Python. |
| **Universal Scanner (IaC/Container/FS)** | **Trivy** (`aquasecurity/trivy`) | `v0.76.2` | 2026-11-05 | **Apache-2.0** | **6.4 / 10** | **REUSE (Adapter CLI).** All-in-one SCA, IaC misconfig, secret, dan license scanning; mendukung output SARIF. |
| **SBOM Generator** | **Syft** (`anchore/syft`) | `v1.57.2` | 2026-11-16 | **Apache-2.0** | **8.9 / 10** | **REUSE (Supply Chain Agent).** Menghasilkan SBOM CycloneDX/SPDX akurat + inventaris lisensi. |
| **Secret Scanning** | **Gitleaks** (`gitleaks/gitleaks`) | `v8.30.1` | 2026-03-21 | **MIT** | N/A | **REUSE (CLI Core).** Sangat cepat untuk mendeteksi kebocoran secret di git/source code. |
| **IaC / Cloud Config** | **Checkov** (`checkov`) | `v3.4.11` | 2026-11-25 | **Apache-2.0** | N/A | **REUSE (On-demand).** Terraform, Kubernetes, Dockerfile, CloudFormation; cukup berat di RAM sehingga dipanggil on-demand saja. |
| **API Spec Security Linting** | **Spectral** (`@stoplight/spectral-cli`) | `v6.17.1` | 2026 | **Apache-2.0** | N/A | **REUSE.** Linting pasif terhadap OpenAPI/Swagger (`openapi.yaml`) untuk mendeteksi missing auth/TLS sebelum deployment. |
| **Passive HTTP Headers** | **MDN HTTP Observatory** (`@mdn/mdn-http-observatory`) | `v1.7.2` | 2026 | **MPL-2.0** | N/A | **REUSE + WRAP.** Referensi rubrik HTTP headers (CSP, HSTS, Cookies, XFO); dilengkapi auditor Python pasif native untuk mode offline/sandbox lokal. |
| **TLS/SSL Inspection** | **Python `ssl` + `cryptography`** vs **SSLyze** (`v6.3.1`) | Stdlib / `v6.3.1` | 2026-03-29 | PSF / Apache-2.0 vs **AGPL-3.0** | N/A | **CRITICAL LICENSE FINDING:** `sslyze` berlisensi **AGPL-3.0** (strong copyleft). Jangan di-embed sebagai library Python inti! Gunakan **stdlib `ssl` pasif** di core AEGIS; `sslyze` dikarantina sebagai CLI eksternal opsional terpisah hanya jika disetujui. |

### 2.4 Vulnerability Intelligence, Memory, Model Routing & Reporting

| Domain | Pilihan Utama | Versi / Endpoint | Lisensi | Alasan Pemilihan |
| :--- | :--- | :--- | :--- | :--- |
| **Threat Intel Enrichment** | **OSV.dev + CISA KEV + FIRST EPSS + NVD API v2** | REST/JSON Publik | Public Domain / Open | Mengatasi backlog NVD dengan menggabungkan *active exploitation ground truth* (KEV) + probabilitas 30 hari (EPSS) + ekosistem paket (OSV). |
| **Security Standards** | **OWASP ASVS 5.0 + OWASP WSTG + CWE + SARIF 2.1.0** | ASVS 5.0 (2025–2026) | CC-BY-SA-4.0 / OASIS | Standar verifikasi modern cloud-native & format pertukaran temuan lintas tool. |
| **Persistent Memory** | **SQLite (WAL + FTS5) + `sqlite-vec`** | `sqlite-vec v0.1.9` | MIT / Apache-2.0 | Zero-daemon, single-file, konsumsi RAM < 30 MB, isolasi klien terpisah; cocok untuk laptop 15,4 GB RAM. |
| **Model Routing** | **AEGIS Hybrid Model Router + `9router` / PydanticAI** | `pydantic-ai v2.75.0` / `9router v0.5.75` | MIT | Menghindari enterprise gating LiteLLM; mendukung Tier 0 (deterministik 0 token) → Tier 1 (ringan) → Tier 2 (reasoning) dengan **Privacy Gate**. |
| **Reporting (MD/JSON/HTML/PDF)** | **Jinja2 (`v3.1.6`) + HTML Print CSS + Playwright PDF** | `jinja2 v3.1.6` | BSD-3-Clause / Apache-2.0 | **WeasyPrint ditolak untuk host Windows** karena dependency GTK/Cairo/Pango rumit di Windows. Jinja2 HTML + `@media print` (export PDF via Chrome/Playwright headless) jauh lebih andal di Windows 11. |
| **Sandbox Lab Target** | **OWASP Juice Shop** (`juice-shop/juice-shop`) | `v20.4.0` (2026-11-08) | **MIT** | Laboratorium lokal standar untuk kalibrasi audit pasif, SAST/SCA, dan validasi temuan pada Phase 7. |

---

## 3. Phase 2 — Gap Analysis (Reuse vs Adapt vs Build)

Berdasarkan hasil riset di atas, berikut klasifikasi tegas untuk mencegah pembuatan ulang komponen yang sudah matang:

### A. REUSE LANGSUNG (Tanpa Membangun Ulang)
1. **Runtime & Packaging:** `uv`, Python 3.11, Node.js 24, `pytest`, `ruff`, `pydantic`, `httpx`, `typer`, `rich`, `jinja2`.
2. **Scanner Deterministik (via Adapter):** `osv-scanner`, `trivy`, `syft`, `gitleaks`, `bandit`, `pip-audit`, `opengrep`, `checkov`, `@stoplight/spectral-cli`.
3. **Threat Intel Feeds:** OSV.dev API, CISA KEV JSON, FIRST EPSS API, NVD API v2, OpenSSF Scorecard API.
4. **Protocol & Browser Layer:** `mcp`, `fastmcp`, `@playwright/mcp`, `chrome-devtools-mcp`, `sqlite-vec`.
5. **Sandbox Target:** OWASP Juice Shop (`v20.4.0`, dijalankan lokal/Docker saat Phase 7).

### B. ADAPT / WRAPPER (Integrasi Aman & Normalisasi Schema)
1. **Tool Adapters (`src/aegis/auditors/`):** Wrapper seragam yang memanggil scanner di atas melalui `AuthorizationScopeGuardian`, menormalisasi keluaran ke `AegisFinding` (termasuk SARIF mapping), dan mensanitasi output.
2. **Agent Skills (`SKILL.md`):** Mengadopsi format standar `SKILL.md` dengan penambahan **Skill Security Gate** (pemindaian prompt injection & pelarangan eskalasi permission otomatis).
3. **Model Routing (`src/aegis/routing/`):** Mengadaptasi koneksi ke `9router` / provider kompatibel OpenAI / PydanticAI dengan **Client Confidentiality Privacy Gate**.
4. **External Repo Discovery (`src/aegis/discovery/`):** Wrapper terstruktur ke GitHub API, PyPI JSON API, NPM Registry API, MCP Registry API, dan OpenSSF Scorecard API.

### C. BUILD FROM SCRATCH (Justifikasi Kuat — Tidak Ada Solusi Siap Pakai yang Memenuhi Spesifikasi)
1. **Execution-Layer Authorization & Scope Guardian (`src/aegis/governance/scope_guardian.py`):** Penegakan kontrak RoE, allowlist host, rate limit, blokir SSRF/IP internal, kill switch, dan audit log *hash-chained* yang deterministik di layer eksekusi (bukan sekadar prompt).
2. **Untrusted Data Sanitizer & Secret Redactor (`src/aegis/governance/sanitizer.py`):** Sanitasi bukti teknis & proteksi prompt-injection spesifik alur audit keamanan sebelum data menyentuh LLM atau laporan klien.
3. **Dynamic Capability / Skill / Tool Registry Engine (`src/aegis/registry/`):** Manajemen lifecycle (`DISCOVERED` → `ACTIVE` / `QUARANTINED`) yang mengikat eksekusi agent dengan status persetujuan.
4. **AEGIS 16-Agent Typed Orchestration & Continuous Learning Loop (`src/aegis/agents/`, `src/aegis/orchestration/`, `src/aegis/memory/`):** Kontrak 16 peran agent dengan 5 lapisan memori SQLite yang memisahkan pengetahuan umum dan data klien, plus loop evaluasi & refleksi terukur.
5. **Built-in Passive Audit Core (Zero-Copyleft Fallback):** Pemeriksa pasif HTTP security headers, cookie hygiene, TLS certificate (via Python stdlib `ssl`), serta static source/secret hygiene offline agar AEGIS tetap berfungsi 100% deterministik bahkan tanpa binary eksternal atau koneksi internet.

---

## 4. Riset Ekosistem 2025–2026 untuk AEGIS V7 (Memory Architecture, Memory Poisoning Defense & Evaluation Harnesses)

Verifikasi langsung terhadap PyPI API (`DiscoveryEngine`) dan literatur keamanan agentic AI terbaru (2025–2026) dilakukan sebelum membangun komponen V7:

| Kandidat / Literatur | Versi / Referensi | Lisensi SPDX | Kebutuhan Resource / Dependensi | Keputusan V7 | Alasan Rekayasa Berbasis Bukti |
|---|---|---|---|---|---|
| **`mem0ai`** | `v2.2.1` (PyPI live) | `Apache-2.0` | Membutuhkan external vector DB (Qdrant/Chroma) + LLM API eksternal untuk ekstraksi memori | **ADAPT PATTERN (Jangan Install)** | Pola pemisahan memori jangka panjang + riwayat versi diadaptasi ke SQLite WAL + `sqlite-vec` lokal (<5 MB RAM, 0 daemon, 0 kebocoran data klien ke LLM API). |
| **`letta`** (ex-MemGPT) | `v0.34.12` (PyPI live) | `Apache-2.0` | Daemon server stateful + PostgreSQL/LLM stack berat | **ADAPT PATTERN (Jangan Install)** | Pola hierarki memori multi-lapis diadaptasi menjadi 8 lapisan kognitif deterministik di SQLite lokal agar tetap ringan di laptop 15,4 GB RAM / Windows 11. |
| **`deepeval`** | `v4.3.6` (PyPI live) | `Apache-2.0` | Bergantung pada LLM-as-a-Judge API (biaya token & non-deterministik) | **ADAPT PATTERN (Jangan Install)** | Konsep metrik hallucination/faithfulness & evidence grounding diadaptasi secara deterministik pada `MultiAgentConsensusEngine` & `V7IndependentBenchmarkLab` (0 token). |
| **`inspect-ai`** (UK AISI) | `v0.3.292` (PyPI live) | `MIT` | Harness evaluasi LLM penuh | **ADAPT PATTERN (Jangan Install)** | Metodologi pemisahan *held-out evaluation set*, skor objektif, dan reproduksibilitas lintas sesi diadaptasi langsung ke `src/aegis/benchmark/v7_lab.py`. |
| **OWASP ASI06 & MemSentry / MINJA / MemoryDojo** | 2025–2026 Agentic Security Research | Standar / Literatur Terbuka | N/A (Arsitektur Kontrol Keamanan) | **IMPLEMENTASI PENUH (`integrity.py`)** | Memori persisten rentan terhadap *memory poisoning* (injeksi arahan berbahaya via konten web/dokumen). Diimplementasikan write-gatekeeper deterministik (`ACCEPT` / `REVIEW_DOWNGRADED` / `QUARANTINED`), stripping PII/secret, deteksi kontradiksi, kedaluwarsa (`SUPERSEDED`), dan point-in-time rollback via tabel `memory_history`. |

---

## 5. Riset Ekosistem 2025–2026 untuk AEGIS V9 (URL-First Black-Box External Security Posture & EASM)

Evaluasi arsitektur EASM/ESPM terbuka (`OWASP Top 10:2025`, Mozilla HTTP Observatory, ProjectDiscovery `subfinder`/`httpx`/`katana`/`nuclei`, `can-i-take-over-xyz`) dan verifikasi live PyPI untuk kebutuhan **URL-First tanpa source code/SSH/admin**:

| Kandidat / Referensi | Versi / Sumber | Lisensi SPDX | Keputusan V9 | Alasan Rekayasa Berbasis Bukti |
|---|---|---|---|---|
| **OWASP Top 10:2025 & EASM Stack (`Mozilla Observatory` / `katana` / `can-i-take-over-xyz`)** | 2025–2026 | MIT / MPL / Terbuka | **ADAPT PATTERN (`url_crawler.py`, `js_surface.py`, `passive_intel.py`)** | Diadaptasi secara 100% pasif & same-origin di Python murni (`httpx` + `bs4` + `dnspython`): multi-page crawl berbatas, inspeksi JS bundle & `.js.map`, deteksi BaaS Firebase/Supabase non-eksploitasi, kebocoran stack trace (OWASP A10:2025), SPF >10 lookup (RFC 7208), dan dangling CNAME takeover pasif — tanpa binary Go berat maupun risiko scan agresif tanpa izin. |
| **`checkdmarc`** | `v6.0.4` (PyPI live) | `Apache-2.0` | **ADAPT PATTERN** | Logika batas 10 lookup SPF RFC 7208, MTA-STS, TLS-RPT, dan DNSSEC diadaptasi langsung ke `passive_intel.py` memanfaatkan `dnspython` yang sudah terpasang. |
| **`cryptography` / `tldextract` / `python-whois`** | `v50.0.2` / `v5.4.0` / `v0.9.6` | `Apache-2.0/BSD/MIT` | **VERIFIED (Opsional)** | Lisensi permisif terverifikasi; sementara tidak menambah dependensi baru ke inti agar jejak RAM tetap <5 MB. |
| **`sslyze`** | `v6.3.1` (PyPI live) | `AGPL` | **TETAP QUARANTINED** | Melanggar kebijakan lisensi permissive core; tetap menggunakan stdlib `ssl` pasif. |

