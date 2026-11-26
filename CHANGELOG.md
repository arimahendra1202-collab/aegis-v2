# CHANGELOG — AEGIS V2

Format mengacu pada [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) dan [Semantic Versioning](https://semver.org/).

## [0.4.0] — 2026-11-26 (AEGIS V3 + V4 Upgrade)

### Added
- **V3 Intelligent 4-Mode Operation & Non-Blocking Scope Guardian (`src/aegis/governance/scope_guardian.py`):**
  - `MODE_A_PASSIVE_INTEL` & `MODE_B_DEEP_WEBSITE` berjalan otomatis pada URL/domain publik tanpa meminta kontrak pentest, sambil tetap menegakkan Kill Switch, SSRF/IP-metadata guard, capability lifecycle gate, rate limit, dan SHA-256 audit chain.
  - `MODE_C_AUTHORIZED_ACTIVE` & `MODE_D_DEEP_ROOT_CAUSE` tetap mewajibkan `AuthorizationContract`, dengan **non-blocking deferral** (`DeferredAction`) dan **Reusable Active Contract Cache** (`data/active_contracts.json`).
- **Mode A Passive Intelligence (`src/aegis/auditors/passive_intel.py`):** Reuse `dnspython` (ISC) untuk audit publik DNS (`A/AAAA/MX/NS/TXT/CAA`, SPF, DMARC) + Certificate Transparency (`crt.sh`) + deteksi penyedia infrastruktur.
- **Mode B Deep Website Analysis (`src/aegis/auditors/deep_website.py`):** Reuse `beautifulsoup4` (MIT), `PassiveWebAuditor`, dan `PassiveTlsInspector` untuk fingerprinting technology stack, analisis kualitas CSP (`'unsafe-inline'`/`'unsafe-eval'`/wildcard), SRI skrip CDN, mixed content, redirect HTTP→HTTPS, observasi form autentikasi & privasi, `robots.txt`/`security.txt`, serta indikasi pustaka klien lawas (`POTENTIAL`).
- **V4 Intelligence Suite (`src/aegis/intelligence/`):**
  - `ThreatModelingEngine` (STRIDE & OWASP konseptual defensif + Identity/Account Security).
  - `RiskCorrelationEngine` (korelasi lintas temuan `PROVEN` vs `HYPOTHESIS` + kontrol kompensasi).
  - `RootCauseIntelligenceEngine` (12 kategori akar penyebab + kejujuran black-box vs white-box).
  - `RemediationIntelligenceEngine` (5 lapis: *Immediate Mitigation, Permanent Remediation, Defense in Depth, Monitoring & Detection, Regression Prevention* + panduan kode/konfigurasi defensif).
  - `PatchValidationEngine` (`OPEN` / `MITIGATED` / `PATCHED` / `VERIFIED` / `REOPENED` berbasis verifikasi sebelum-vs-sesudah).
- **Dual Client Security Reports (22 Atribut V4, `src/aegis/reporting/generator.py`):** Menghasilkan **Executive Report** (bahasa bisnis sederhana) dan **Technical Remediation Report** (22 atribut lengkap per temuan) dalam Markdown, JSON, HTML, dan PDF.
- **Anti-Repeat Error Tracking (`src/aegis/memory/store.py`):** Melacak `recurrence_count` & `repeat_error_rate` di SQLite.
- **CLI & MCP Auto-Mode:** `aegis analyze <url> --pdf`, conversational URL auto-routing (`aegis ask` / `aegis chat`), dan MCP tool `aegis_analyze_website`.

## [0.3.0-alpha] — 2026-11-26

### Added
- **Phase 10 RoE Contract Workflow & Pre-Flight Approval Gate (`src/aegis/governance/contracts.py`):** Pembuatan & validasi file kontrak `AuthorizationContract` YAML/JSON dengan SHA-256 fingerprint serta 6 pemeriksaan pra-engagement wajib (`aegis contract-init`, `aegis contract-validate`, `aegis audit-contract`, + MCP tool `aegis_preflight_contract`).
- **Client Data Retention & Purge SLA (`src/aegis/memory/retention.py`):** Manajemen workspace klien terisolasi per engagement (`data/client_data/<engagement_id>/`) lengkap dengan pelacakan masa retensi dan pembersihan otomatis (`aegis client-list`, `aegis client-purge`).
- **Native Zero-Bloat PDF Report Exporter (`src/aegis/reporting/pdf_exporter.py`):** Ekspor laporan profesional `.pdf` menggunakan Chrome/Edge headless yang sudah terpasang di host Windows 11 — melengkapi dukungan penuh **Markdown, JSON, HTML, dan PDF**.
- **Passive OpenAPI 3.x / Swagger 2.0 Security Auditor (`src/aegis/auditors/openapi_auditor.py`):** Deteksi statis OWASP API Security Top 10 / ASVS 5.0 (HTTP plaintext `CWE-319`, API key di query `CWE-598`, endpoint mutasi tanpa auth `CWE-306`, mass assignment `CWE-915`).
- **CISA KEV + FIRST EPSS Threat Intelligence Enricher (`src/aegis/auditors/threat_intel.py`):** Prioritisasi risiko CVE komposit (`P0_IMMEDIATE_KEV` → `P3_STANDARD`) dengan cache SQLite semantic memory (`aegis cve-intel`, + MCP tool `aegis_cve_intel`).
- **Upgraded 3-Surface Benchmark (`src/aegis/orchestration/engine.py`):** Kalibrasi otomatis 15 temuan *ground truth* mencakup Passive Web + Local SAST/Secrets + OpenAPI 3.0 Spec + 4 blokir guardrail.

## [0.2.0-alpha] — 2026-11-26

### Added
- **Phase 5 External Defensive Adapters & SARIF 2.1.0 (`src/aegis/auditors/external_adapters.py`, `sarif.py`):** Integrasi subprocess aman (`shell=False`, Scope Guardian gated) untuk `bandit v1.9.4`, `pip-audit v2.10.1`, `osv-scanner v2.7.1`, `syft v1.57.2` (CycloneDX SBOM), dan `gitleaks v8.30.1` (`--redact`) dengan normalisasi OASIS SARIF 2.1.0.
- **FastMCP Server & Skills over MCP (`src/aegis/mcp_server.py`):** Server MCP berbasis `fastmcp v4.2.6` (`aegis mcp-serve`) yang mengekspos tool audit defensif dan resource `skill://{name}/SKILL.md` khusus skill berstatus `APPROVED`/`ACTIVE`.
- **Phase 6 Hybrid Vector Memory (`src/aegis/memory/store.py`):** Integrasi `sqlite-vec v0.1.9` (`vec0`) + SQLite FTS5 dengan Reciprocal Rank Fusion (0 GPU, 0 daemon).
- **Phase 7 Sandbox Kit (`docker-compose.sandbox.yml`, `aegis sandbox-audit`):** Konfigurasi OWASP Juice Shop `v20.4.0` terikat `127.0.0.1:3000` dengan `mem_limit: 512m`.
- **Phase 9 & 11 Operator Capabilities:** Sesi interaktif `aegis chat`, `aegis tools`, `aegis watch` (`src/aegis/discovery/watch.py`), dan `PrivacyGatedLLMAdapter` (`src/aegis/routing/llm_adapter.py`).

### Fixed
- **Thread-Safe Audit Hash Chain (`src/aegis/governance/scope_guardian.py`):** Menambahkan `threading.Lock()` pada `_record_audit()` dan sliding-window rate limiter agar eksekusi agent paralel menjaga integritas rantai SHA-256 100% (`LL-004`).
- **Hybrid Vector Distance Threshold (`src/aegis/memory/store.py`):** Mengetatkan jarak L2 `sqlite-vec` ke `<= 1.20` untuk mencegah noise vektor ortogonal (`LL-005`).

## [0.1.0-alpha] — 2026-11-26

### Added
- **Phase 0–3 Artifacts:** Menyelesaikan seluruh 15 artefak wajib proyek (`README.md`, `PROJECT_RESEARCH.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `CAPABILITY_REGISTRY.json`, `SKILL_REGISTRY.json`, `TOOL_REGISTRY.json`, `SECURITY_POLICY.md`, `DEPENDENCY_INVENTORY.md`, `LICENSE_INVENTORY.md`, `BENCHMARK_REPORT.md`, `LESSONS_LEARNED.md`, `CHANGELOG.md`, `UPGRADE_PROPOSALS.md`, `TEST_PLAN.md`).
- **Execution-Layer Governance (`src/aegis/governance/`):** `AuthorizationScopeGuardian`, validasi `AuthorizationContract`, allowlist host, expiry check, SSRF/private-IP guard, sliding-window rate limiter, emergency `KILL_SWITCH`, audit log SHA-256 hash-chained, serta `UntrustedDataSanitizer` (deteksi prompt injection & redaksi secret).
- **Dynamic Registry Engine (`src/aegis/registry/`):** Manajemen lifecycle `CAPABILITY_REGISTRY.json`, `SKILL_REGISTRY.json`, dan `TOOL_REGISTRY.json` dengan pembatasan eksekusi hanya untuk status `APPROVED`/`ACTIVE`.
- **16-Agent Modular Organization (`src/aegis/agents/` & `src/aegis/orchestration/`):** Seluruh 16 peran agent terimplementasi dengan kontrak interface, permission, refleksi, dan eksekusi async paralel terukur.
- **Autonomous Technology Discovery (`src/aegis/discovery/`):** Integrasi live API PyPI, NPM, GitHub, dan OpenSSF Scorecard dengan matriks evaluasi lisensi & maintenance.
- **Skill Acquisition Inspector:** Parser `SKILL.md` dengan deteksi prompt injection dan larangan auto-escalation permission.
- **Defensive Auditors (`src/aegis/auditors/`):** Passive HTTP Security Headers & Cookie Hygiene, Passive TLS Certificate Inspector (stdlib `ssl`), Local Offline SAST & Secret Hygiene Scanner, dan Supply Chain Manifest + OSV/KEV/EPSS Enricher.
- **5-Layer SQLite Persistent Memory (`src/aegis/memory/`):** `short_term`, `long_term`, `episodic`, `semantic`, dan `procedural` dengan isolasi data klien & tabel `lessons_learned`.
- **Intelligent Model Router (`src/aegis/routing/`):** Routing Tier 0/1/2 dengan Client Privacy Gate.
- **Professional Reporting (`src/aegis/reporting/`):** Ekspor Markdown, JSON, dan HTML *print-to-PDF ready* dengan klasifikasi `CONFIRMED` / `INDICATION` / `HYPOTHESIS`.
- **CLI & Natural Language Interface (`src/aegis/cli/`):** `aegis status`, `aegis discover`, `aegis inspect-skill`, `aegis audit-local`, `aegis benchmark`, `aegis ask`.
- **Automated Verification (`tests/`):** Test suite unit, keamanan guardrail, prompt injection, discovery, memory, reporting, dan benchmark lokal 127.0.0.1.
