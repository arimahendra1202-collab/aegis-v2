# CHANGELOG — AEGIS V2

Format mengacu pada [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) dan [Semantic Versioning](https://semver.org/).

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
