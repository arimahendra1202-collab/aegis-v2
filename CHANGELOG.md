# CHANGELOG — AEGIS V10

Format mengacu pada [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) dan [Semantic Versioning](https://semver.org/).

## [0.10.0] — 2026-11-29 (AEGIS V10 — Multi-Depth Priority BFS Crawler, Complete URL Coverage Ledger, 3-Tier Root Cause Certainty, True Agent Wiring & 16-Check Completeness Honesty)

### Fixed (Real V9 Source-Code Flaws Uncovered by 10-Question Audit)
- **Upgrade 1-Hop `max_pages=8` Crawler menjadi True Multi-Depth Priority BFS (`src/aegis/auditors/url_crawler.py`, `deep_website.py`, `cli/main.py`):** Menghapus batas keras 8 halaman 1-hop V9 yang membuang seluruh link sub-halaman; kini mendukung multi-depth BFS terkonfigurasi (`--max-pages 30`, `--max-depth 3`), parsing `robots.txt` (`Disallow:` & `Sitemap:`) dan `<sitemapindex>`, perlindungan anti-jebakan pagination (`max_per_route_pattern=3` agar `?page=1..1000` tidak menghabiskan anggaran), agregasi `affected_urls` lintas halaman, serta pemberhentian halus saat menyentuh rate-limit Scope Guardian tanpa membuang temuan yang sudah dikumpulkan.
- **Complete URL Coverage Ledger & Completeness Self-Awareness (`src/aegis/models.py`, `url_crawler.py`, `generator.py`):** Tidak lagi membuang URL `401`/`403`/`404`/`5xx`/timeout/cross-origin/terpotong-budget secara diam-diam. Setiap URL terdeteksi kini dicatat dalam `url_coverage_ledger` (`INSPECTED`, `NOT_INSPECTED_BUDGET_LIMIT`, `NOT_INSPECTED_DEPTH_LIMIT`, `INACCESSIBLE_AUTH_REQUIRED`, `INACCESSIBLE_ERROR`, `SKIPPED_NON_HTML_OR_UNSAFE`, `OUT_OF_SCOPE`), mendeteksi thin SPA shell (`spa_dynamic_shell_detected`), dan menghasilkan `CompletenessAssessment` kuantitatif (`HIGH_PUBLIC_SURFACE`, `PARTIAL_PUBLIC_SURFACE`, `LIMITED_BY_BARRIER`).
- **True Multi-Agent Orchestration & Research Wiring (`src/aegis/orchestration/engine.py`, `catalog.py`, `root_cause.py`):** Memperbaiki cacat urutan eksekusi V9 di mana `master_orchestrator` berjalan *setelah* `security_audit` dan output `autonomous_research` tidak pernah dikonsumsi downstream. Kini `master_orchestrator` berjalan **sebelum** `security_audit` (dan memblokir eksekusi lebih awal saat `KILL_SWITCH` aktif), sedangkan `research_brief` (`standard_references` & `known_error_warnings`) secara aktif memperkaya `root_cause_analysis` dan `remediation`. Report C kini menampilkan secara transparan daftar agent aktif vs agent on-demand dari 16 agent.

### Added
- **Cross-Page Security Header Drift (`WEB-CONFIG-HEADER-DRIFT`) & Component Relation Graph (`url_crawler.py`, `js_surface.py`, `correlation.py`, `scoring.py`, `remediation.py`, `business_explainer.py`):** Mendeteksi inkonsistensi penerapan CSP/XFO/XCTO antar-halaman, membangun graf relasi `ComponentRelation` (`PAGE_LOADS_SCRIPT`, `PAGE_CONFIG_DRIFT`, `PAGE_LINKS_AUTH_SURFACE`, `SCRIPT_EXPOSES_SOURCEMAP`, `SCRIPT_CALLS_API`), serta menambahkan 3 korelasi URL-First baru (`CORR-08-CSP-LOCALSTORAGE-JWT`, `CORR-09-JS-SECRET-SOURCEMAP`, `CORR-10-RECON-ERROR-DRIFT`).
- **Explicit 3-Tier Root Cause Certainty (`src/aegis/models.py`, `root_cause.py`, `generator.py`):** Memisahkan secara eksplisit pada setiap temuan antara `PROVEN_OBSERVABLE` (terbukti langsung dari observasi), `INDICATIVE_HYPOTHESIS` (indikasi/heuristik seperti versi library atau pola kode statis), dan `UNKNOWABLE_EXTERNALLY` (tidak dapat diverifikasi dari luar, mis. Firebase Security Rules / Supabase PostgreSQL RLS).
- **16-Check Independent QA Gate — `QA-16-COMPLETENESS-HONESTY` (`src/aegis/intelligence/report_qa.py`):** Memblokir laporan yang mengklaim `"100% seluruh URL/kerentanan diperiksa"` atau menyembunyikan status pemeriksaan parsial/terbatas.
- **V10 Complex Modern Website Benchmark Lab (`src/aegis/benchmark/v10_complex_lab.py`, CLI `aegis benchmark-v10`, `tests/test_v10_full_surface_and_honesty.py`):** Website sintetis 37 URL terdeteksi dengan pagination trap (`?page=1..12`), `<sitemapindex>`, rantai 3-hop ke `/portal/billing/legacy-pay`, overflow depth-4, auth wall `401`/`403`, error `500` stack trace, 3 JS chunk, dan varian SPA thin shell — membuktikan lonjakan **V9 Legacy (`1` temuan, `8` halaman, depth-3 miss) → V10 Multi-Depth BFS (`14` temuan, `17` halaman, depth-3 ditemukan, `0` token / `\$0.00`)**.

## [0.9.0] — 2026-11-29 (AEGIS V9 — URL-First Black-Box External Security Posture Intelligence & 15-Check Anti-Fabrication QA Gate)

### Added
- **URL-First Same-Origin Passive Multi-Page Crawler & Site Context Profiler (`src/aegis/auditors/url_crawler.py`):** Cukup dari input URL saja (tanpa source code/SSH/admin), otomatis membaca `sitemap.xml` & link internal same-origin (dibatasi aman maks 8 halaman, memprioritaskan `/login`, `/checkout`, `/register`, `/admin`, `/api`), menyimpulkan konteks bisnis website, menangkap kelemahan khusus sub-halaman tanpa duplikasi noise, serta memeriksa kebocoran stack trace pada halaman error (**OWASP Top 10:2025 A10**, `WEB-ERROR-STACKTRACE-LEAK`).
- **Public JS Bundle Secret, Source Map & BaaS Posture Analyzer (`src/aegis/auditors/js_surface.py`):** Memeriksa berkas JS publik same-origin yang disajikan ke browser untuk mendeteksi kredensial bocor (`WEB-JS-EXPOSED-SECRET-*` dengan redaksi seketika), production source map terbuka (`WEB-JS-SOURCEMAP-EXPOSED`), konfigurasi klien Firebase/Supabase (advisory jujur tanpa eksploitasi), sinyal `localStorage` JWT (`POTENTIAL`), rute API publik, serta library frontend EOL beyond jQuery (AngularJS 1.x, Bootstrap <4, Lodash <4.17.21, Vue 2.x — selalu `POTENTIAL`).
- **Deep DNS EASM Posture (`src/aegis/auditors/passive_intel.py`):** Menambahkan penghitung mekanisme DNS lookup SPF RFC 7208 (`DNS-SPF-LOOKUP-LIMIT-EXCEEDED` bila >10), metadata pasif MTA-STS/TLS-RPT/DNSSEC, serta detektor pasif **Dangling CNAME / Risiko Subdomain Takeover** (`DNS-SUBDOMAIN-TAKEOVER-RISK-*`, `POTENTIAL`, 0 eksploitasi) dari subdomain Certificate Transparency.
- **8-Question Deep External Root Cause & 15-Check QA Gate (`root_cause.py`, `report_qa.py`, `generator.py`, `scoring.py`, `remediation.py`, `business_explainer.py`):** Setiap temuan kini secara eksplisit menjawab pertanyaan ke-8 (*"Apa yang belum dapat dipastikan dari pemeriksaan eksternal?"* — `external_verification_boundary`), sementara **`QA-15-ANTI-BACKEND-FABRICATION`** memblokir fabrikasi path file internal atau tabel database pada mode black-box.
- **V9 URL-Only Black-Box Benchmark Lab (`src/aegis/benchmark/v9_url_lab.py`, CLI `aegis benchmark-v9`):** Membuktikan secara objektif keunggulan V9 URL-First dibanding V8 single-page saat input **hanya URL** (0 source code, 0 kontrak), 0 false positive pada situs hardened, dan verifikasi `QA-15`.

## [0.8.0] — 2026-11-29 (AEGIS V8 — Penuntasan Seluruh 4 Keterbatasan V7: 0 Underutilized Agents, Semantic Polarity Contradiction, Auto-Distillation & Mode C/D Deep Security)

### Added
- **Penguatan 4 Agent Sekunder menjadi 0 `UNDERUTILIZED_OVERLAP` (`src/aegis/agents/catalog.py`, `engine.py`, `agent_evaluator.py`):**
  - `MasterOrchestratorAgent`: kini aktif di `run_website_intelligence()` menyusun DAG eksekusi 8-tahap, memeriksa `KILL_SWITCH`, strategi memori aktif, dan peringatan pre-flight.
  - `AutonomousResearchAgent`: kini aktif melakukan koroborasi lintas 8 lapisan memori epistemik, `CAPABILITY_REGISTRY.json`, dan basis standar OWASP/CWE/RFC.
  - `RepositoryAdaptationAgent`: terhubung tunggal ke `evaluate_license()`, mengkarantina `AGPL`/`SSPL`, dan menghasilkan blueprint adapter Python tervalidasi AST + baris `LICENSE_INVENTORY.md`.
  - `ToolBuilderAgent`: memeriksa overlap nyata terhadap `CAPABILITY_REGISTRY.json` (menolak rebuild kapabilitas aktif) dan menyintesis scaffold tool + unit test tervalidasi AST di sandbox saat gap terbukti.
- **Negation-Aware Cross-Topic Semantic & Numeric-Bound Contradiction Detection (`src/aegis/memory/integrity.py`):** Mendeteksi konflik polaritas `ENFORCE` vs `WEAKEN` lintas nama topik berbeda (Bahasa Indonesia & Inggris), mengenali negasi aman (`Never disable HSTS` tidak memicu false contradiction), serta menangkap konflik batas numerik (`HSTS max-age=0` vs `31536000`, `TLS 1.0/1.1` vs `1.2/1.3`).
- **Auto-Strategy Distillation & Privacy-Gated Hybrid LLM Reasoning (`src/aegis/intelligence/reasoning_engine.py`, `host_bridge.py`, CLI `aegis learn-strategy` & `--llm-enhance`):** Setiap overlay Host-AI yang lolos 14-Check QA Gate otomatis didistilasi (via `LearningIntegrityEngine`) menjadi `AdaptiveStrategyRule` permanen yang langsung menaikkan akurasi mode offline Tier 0 setelah cold restart; penalaran LLM eksternal tetap privacy-gated dan gagal-aman ke Tier 0 pada data `RESTRICTED`.
- **Mode C Authorized Non-Destructive Active Verification Auditor (`src/aegis/auditors/authorized_active.py`, CLI `aegis analyze --contract roe.yaml --active`):** Strictly gated oleh `AuthorizationScopeGuardian` (`MODE_C_AUTHORIZED_ACTIVE`, 0 false allows tanpa kontrak sah); menguji CORS dynamic origin reflection, metode `OPTIONS`/`TRACE`, eksposur `.env`/`.git/HEAD`/actuator/OpenAPI (dengan guard anti-soft-200 HTML & redaksi secret otomatis), `Cache-Control` rute sensitif, dan akses tanpa token pada rute terbatas.
- **Deep Mode D Backend Python & JS/TS SAST (`src/aegis/auditors/local_sast.py`, `coverage.py`):** Menambahkan deteksi AST Python untuk **SQL Injection (`CWE-89`)**, **Unsafe Deserialization (`pickle`/`marshal`/`yaml.load`, `CWE-502`)**, dan **Endpoint Mutasi Tanpa AuthZ/IDOR (`CWE-639`)**, serta pola keamanan **JS/TS/React/Express** (`dangerouslySetInnerHTML`/`innerHTML`, `child_process.exec`, `eval`, dan route Express tanpa middleware auth) dengan **0 false positive** pada kode aman terparameterisasi.

## [0.7.0] — 2026-11-26 (AEGIS V7 — Adaptive Intelligence, 8-Layer Long-Term Memory, OWASP ASI06 Integrity & Independent Held-Out Lab)

### Added
- **8-Layer Long-Term Intelligence Memory (`src/aegis/memory/store.py`):** Memperluas SQLite WAL + FTS5 + `sqlite-vec` ke 8 lapisan kognitif (`episodic`, `semantic`, `procedural`, `error`, `strategy`, `evaluation`, `short_term`, `long_term`) lengkap dengan `context_json`, `expires_at`, tabel audit `memory_history` immutable, migrasi skema otomatis tanpa kehilangan data dari tabel V6 5-lapis, `expire_stale_entries()`, `rollback_entry()`, `store_verified_strategy()`, dan `load_verified_strategies()`.
- **Learning Integrity Engine — OWASP ASI06 Defense (`src/aegis/memory/integrity.py`, CLI `aegis memory-integrity`):** Write-gatekeeper deterministik bergaya MemSentry yang mengkarantina upaya prompt/memory poisoning (`QUARANTINED`), menyanitasi PII & kredensial sebelum masuk memori bersama, menurunkan sumber eksternal tak tepercaya ke `UNVERIFIED_EXTERNAL` (diblokir menulis ke layer `strategy`), mendeteksi kontradiksi terhadap fakta terverifikasi (`REVIEW_DOWNGRADED`), serta mendukung expiry & rollback pengetahuan salah.
- **True Cross-Session Adaptive Strategy Execution (`src/aegis/intelligence/remediation.py`, `src/aegis/agents/catalog.py`):** Menutup kelemahan terbesar V6 (`_recalled_memory` no-op). `RemediationAgent` kini memuat `AdaptiveStrategyRule` terverifikasi dari SQLite lintas cold-restart dan menerapkannya secara generalizable ke target/domain unseen baru (terbukti menaikkan akurasi remediasi unseen dari **0,00% → 100,00%** setelah restart penuh pada stack Vercel, Caddy, dan Null-SPF tanpa MX).
- **8-Step Verified Anti-Recurring Error System (`src/aegis/intelligence/anti_repeat.py`):** Menegakkan state machine ketat `OPEN -> ROOT_CAUSED -> RED_VERIFIED -> PATCHED -> GREEN_VERIFIED -> NO_REGRESSION -> RESOLVED`, menolak tes tautologi yang gagal membuktikan error pada kondisi bug lama (`RED_PROOF_FAILED`), serta menyediakan `audit_historical_lessons()` untuk memverifikasi cakupan tes `LL-001`..`LL-011`.
- **Empirical 16-Agent Cognitive Evaluator (`src/aegis/intelligence/agent_evaluator.py`, CLI `aegis eval-agents`):** Mengevaluasi seluruh 16 agent pada kualitas keputusan, independensi, konsistensi, latensi, error rate, dan mengklasifikasikan secara jujur 7 `HIGH_VALUE`, 5 `SPECIALIZED_ON_DEMAND`, dan 4 `UNDERUTILIZED_OVERLAP` tanpa menambah jumlah agent.
- **Independent V7 Held-Out Benchmark Laboratory (`src/aegis/benchmark/v7_lab.py`, CLI `aegis benchmark-v7`):** Laboratorium benchmark independen (terpisah total dari fixture kalibrasi V4–V6) yang menguji target unseen + berkas aman True-Negative (`0` FP) + payload poisoning OWASP ASI06 + cold-restart generalization + 11 metrik objektif Section F.

### Fixed
- **Anti-Echo-Chamber Consensus (`src/aegis/intelligence/consensus.py`):** Menambahkan gerbang bukti independen (`UNSUPPORTED_CLAIM`) dan penolakan kesepakatan antar-agent tanpa bukti independen (`UNVERIFIED_CONSENSUS`) — konsensus tanpa bukti tidak lagi pernah dianggap kebenaran terverifikasi.
- **Bug Kebijakan Lisensi `AGPL-3.0` di `RepositoryAdaptationAgent` (`src/aegis/agents/catalog.py`):** Memperbaiki bug lama di mana `"GPL" in "AGPL-3.0"` memicu `CLI_SUBPROCESS_ISOLATED` sebelum cek `AGPL`; kini `AGPL`/`SSPL` selalu diperiksa pertama dan dikarantina (`QUARANTINE_DO_NOT_INTEGRATE`) — bug nyata yang tertangkap oleh evaluator 16-agent V7 (`LL-011`).
- **Drift Referensi Tes `LL-001` (`LESSONS_LEARNED.md`):** Memperbaiki path tes historis `LL-001` ke berkas tes aktual yang terverifikasi di disk (`10/10` → `11/11` terverifikasi).
- **Passive Fingerprinting `Caddy` & `mx_count` (`deep_website.py`, `passive_intel.py`):** Menambahkan deteksi pasif header `Server: Caddy` dan pencatatan `mx_count` pada `email_security`.

## [0.6.0] — 2026-11-26 (AEGIS V6 — Continuous Intelligence, Epistemic Memory, Consensus, Auto-Regression & Safe Evolution)

### Added
- **Persistent Epistemic Memory Governance (`src/aegis/memory/store.py`):** Menambahkan `EpistemicStatus` (`VERIFIED_FACT`, `HYPOTHESIS`, `CONFIRMED_ERROR`, `UNVERIFIED_EXTERNAL`, `SUPERSEDED`), `provenance`, `evidence_hash`, `verified_by`, migrasi skema otomatis tanpa kehilangan data lama, `promote_epistemic_status()`, `search(..., verified_only=True)`, serta `recall_for_agent()`.
- **Bounded Agentic Loop di Seluruh 16 Agent (`src/aegis/agents/base.py`):** Meningkatkan `BaseAgent.run()` menjadi siklus **Epistemic Recall → Execute → Self-Evaluate → Bounded Refinement (maks 2 pass) → Reflect**, tanpa menambah jumlah agent (tetap optimal di 16 agent).
- **Automated Regression Test Synthesizer (`src/aegis/intelligence/regression_gen.py`, CLI `aegis synthesize-regression`):** Mengubah error yang tercatat di SQLite `error_tracking` / refleksi menjadi file `pytest` tervalidasi AST yang dieksekusi otomatis untuk mencegah bug berulang.
- **Multi-Agent Consensus & Disagreement Engine (`src/aegis/intelligence/consensus.py`):** Mendeteksi ketidaksepakatan antar-agent (`CVSS vs Severity`, `Validation vs Evidence`, `Threat vs Finding`, `Remediation vs Tech Stack`, dan `Peer Disagreement`) serta menandai konflik High/Critical untuk tinjauan manusia.
- **14-Check Independent Report QA Gate (`src/aegis/intelligence/report_qa.py`):** Menambahkan 4 gerbang baru: `QA-11-CVSS-SEVERITY-ALIGNMENT`, `QA-12-HALLUCINATION-STACK-DRIFT`, `QA-13-RAW-COOKIE-BLOB-GUARD`, dan `QA-14-AGENT-DISAGREEMENT-CHECK`.
- **Safe AI Code-Change Governance Engine (`src/aegis/governance/change_gate.py`, CLI `aegis change-check`):** Mengklasifikasikan risiko perubahan kode AI (`LOW_RISK`, `MEDIUM_RISK`, `HIGH_RISK_APPROVAL_REQUIRED`), **melindungi `scope_guardian.py` / `sanitizer.py` / `SECURITY_POLICY.md` dari perubahan tanpa persetujuan manusia**, memvalidasi Git/AST/pytest, serta menghasilkan perintah rollback deterministik.
- **V6 Continuous Intelligence Benchmark (`src/aegis/orchestration/engine.py`, `BENCHMARK_REPORT.md`):** Mengukur secara objektif perbandingan V5 (`v0.5.0`) vs V6 (`v0.6.0`) pada pemisahan memori epistemik, deteksi 4 jebakan halusinasi/overclaim/cookie-leak, deteksi konflik antar-agent, eksekusi live auto-regression test, Safe Change Gate, dan 4/4 blokir Scope Guardian yang tetap aktif.

### Security & Governance Preserved
- `AuthorizationScopeGuardian` tetap dipertahankan penuh di lapisan eksekusi (Mode A+B pasif non-blocking; Mode C aktif, SSRF/cloud-metadata, Kill Switch, rate limit, dan larangan ekspansi cakupan otomatis ke website eksternal tanpa otorisasi tetap ditegakkan).

## [0.5.0] — 2026-11-26 (AEGIS V5 — Threat Scenario, Defense Mapping, Context-Aware Remediation, QA Gate & 3-Report System)

### Added
- **Deterministic FIRST.org CVSS v3.1 Calculator & Confidence Calibrator (`src/aegis/intelligence/scoring.py`):** Implementasi murni spesifikasi FIRST CVSS v3.1 (menghindari dependensi LGPL `cvss` PyPI) dengan vektor lengkap + rationale, serta formula kalibrasi keyakinan transparan (`base_score + corroboration_bonus - false_positive_penalty`).
- **Threat Scenario Intelligence & 8-Question Defense Mapping (`src/aegis/intelligence/threat_scenario.py`):** Rantai progresi ancaman konseptual defensif bertahap (bukan panduan eksploitasi) yang berpasangan 1-ke-1 dengan 8 pertanyaan Defense Mapping untuk memutus setiap tahap.
- **Business Owner Explanation Engine (`src/aegis/intelligence/business_explainer.py`):** Penjelasan bahasa Indonesia sederhana, analogi sehari-hari, jawaban 6 pertanyaan pemilik bisnis, serta Kamus Istilah Keamanan (`BUSINESS_GLOSSARY`).
- **Safe Visual Demonstration Engine (`src/aegis/reporting/visuals.py`):** Generator inline SVG pure-Python (tanpa CDN/JS eksternal, 100% ter-escape) & Mermaid untuk diagram Postur Keamanan Aktual vs Target dan Diagram Progresi Ancaman + Pemutus Kontrol (berlabel jelas *ILUSTRASI KONSEPTUAL* vs *BUKTI AUDIT AKTUAL*).
- **15-Domain Deep Security Coverage Matrix (`src/aegis/intelligence/coverage.py`):** Memetakan 15 domain keamanan (`ASSESSED`, `PARTIALLY_ASSESSED`, `NOT_ASSESSED`, `CANNOT_ASSESS_EXTERNALLY`) beserta syarat audit penuh Mode C/D.
- **Independent 10-Check Report QA Review Gate (`src/aegis/intelligence/report_qa.py`):** Memeriksa bukti, kesesuaian stack (`Firebase` vs `Nginx`), kesesuaian provider SPF aktual, kecocokan skor & vektor CVSS v3.1, kalibrasi confidence, pemisahan status tool `FAILED`/`SKIPPED` vs `0` hasil, anti-overclaim, redaksi secret, konsistensi lintas format, dan batas otorisasi sebelum pengiriman laporan.
- **Next-Generation 3-Report System (`src/aegis/reporting/generator.py`):**
  - **Report A:** Business Owner & Executive Security Report (`*_business_owner.md/.html/.pdf`)
  - **Report B:** Technical Remediation & Security Intelligence Report (`*.md/.html/.json/.pdf`)
  - **Report C:** Internal AI Intelligence Report (`*_internal_ai.md/.html`, khusus operator)
- **Host-AI Parallel Takeover Bridge (`src/aegis/routing/host_bridge.py`, `skills/aegis-host-ai-takeover/SKILL.md`):** Memungkinkan Host AI (Antigravity + 4 subagent spesialis paralel) mengisi langsung kursi reasoning agent AEGIS (`HOST_AI_PARALLEL`) tanpa membutuhkan LLM API/GPU lokal, lengkap dengan CLI `aegis apply-ai-overlay`, MCP tool `aegis_apply_host_ai_overlay`, sanitasi otomatis, persistensi pelajaran ke SQLite, dan verifikasi ulang 10-check QA Gate.

### Fixed
- **Context-Aware Stack & Vendor Remediation (`src/aegis/intelligence/remediation.py`):** Memperbaiki cacat laporan V4 yang menyarankan `Nginx` pada target Firebase Hosting dan `_spf.google.com` pada target Hostinger+Firebase. Kini menggabungkan secara dinamis record SPF aktual klien, mencocokkan konfigurasi stack (`firebase.json` / `next.config.mjs` / `nginx.conf` / `.htaccess` / Cloudflare), serta melengkapi kompatibilitas layanan, prasyarat, dan rollback (`LL-007`).
- **Tool Failure vs 0-Result Separation (`src/aegis/auditors/passive_intel.py`, `deep_website.py`, `models.py`):** Menambahkan `ToolExecutionStatus` (`OK` / `SKIPPED` / `FAILED`) dan `ct_subdomains_count: int | None` agar kegagalan/timeout `crt.sh` tidak pernah dilaporkan sebagai `0 subdomain`.
- **Fragment Anchor Auth False Positive (`src/aegis/auditors/deep_website.py`):** Tautan anchor internal seperti `#kontak` tidak lagi keliru memicu deteksi permukaan login/autentikasi.
- **Anti-Overclaim Email Spoofing Correlation (`src/aegis/intelligence/correlation.py`):** Menurunkan status `CORR-04-EMAIL-SPOOFING` dari `PROVEN` menjadi `EVIDENCE_CORRELATED` dengan catatan eksplisit bahwa DKIM selector khusus berstatus `NOT ASSESSED` pada pemeriksaan pasif.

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
