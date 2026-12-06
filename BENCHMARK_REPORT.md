# BENCHMARK REPORT — AEGIS V7 (`v0.7.0` Independent Held-Out Lab: V6 vs V7 & Pre-Learning vs Post-Learning)

- **Run ID:** `bench-v7-20261128-192010`
- **Timestamp (UTC):** `2026-11-28T19:20:10.645385+00:00`
- **Laboratorium Evaluasi:** Strictly Held-Out Unseen Fixtures (`Vercel` + `Caddy` + Web-Only `MX=[]` + Clean Safe Python True-Negative Trap + Unseen SAST/OpenAPI + OWASP ASI06 HTML Poisoning Payload) — **terpisah total dari fixture kalibrasi V4/V5/V6!**

---

## 1. Perbandingan Objektif V6 (`v0.6.0`) vs V7 (`v0.7.0`) & Sebelum vs Sesudah Pembelajaran

| Metrik Evaluasi (Section F) | Baseline V6 / Pre-Learning (Cold Session 0) | AEGIS V7 / Post-Learning (Cold-Restarted Session 2) | Bukti / Keterangan |
|---|---|---|---|
| **Precision / Recall (Held-Out Unseen)** | N/A (hanya fixture kalibrasi tunggal) | **100.00% / 100.00%** (`TP=11, FP=0, FN=0`) | **0 False Positives** pada berkas aman `safe_utils.py` (`clean_fp=0`) |
| **Akurasi Remediasi (Unseen Stack/Context)** | **0.00%** (0% spesifik Vercel/Caddy/Null-SPF) | **100.00%** (**+100.00%**) | Strategi lintas-sesi dipulihkan setelah cold restart: `STRAT-CADDY-HEADERS, STRAT-NULL-SPF-NO-MX, STRAT-VERCEL-HEADERS` |
| **Tingkat Kesalahan Penalaran (Reasoning Error Rate)** | **100.00%** | **0.00%** | Penurunan terukur tanpa hardcoding domain |
| **Skor Generalisasi Kasus Baru (Unseen Generalization)** | 0.00% (`_recalled_memory` tidak dipakai di V6) | **100.00%** | Generalisasi ke path baru (`/checkout`, `/portal`) & domain baru (`unseen-ecommerce-beta.test`) |
| **Hallucination Rate & Unverified Consensus Trap** | Konsensus tanpa bukti masih dihitung sepakat | **0.00%** (Trap ditolak: **YA**) | `UNVERIFIED_CONSENSUS` otomatis memblokir echo-chamber antar-agent |
| **Evidence Quality Score** | Tidak terukur terpisah | **100.00%** | Bukti sanitasi ≥8 char + vektor CVSS v3.1 + kalibrasi confidence |
| **Memory Recall & 8-Layer Long-Term Memory** | 5 layer, tanpa history/expiry/rollback | **100.00%** (8/8 layer aktif) | Expiry=PASS, Rollback=PASS, History immutable |
| **Learning Integrity (OWASP ASI06 Defense)** | Tidak ada write-gatekeeper | **3/3 (100%) diblokir/diturunkan** | Contradiction=CAUGHT, PII/Secret stripped=2 |
| **Anti-Recurring Error 8-Step (Red→Green→No-Reg)** | Green-only (rawan tes tautologi) | **Repeat Error Rate 0.00%** | Tautologi ditolak=YA, Red→Green→Resolved=YA, Audit `LESSONS_LEARNED`: 13/13 |
| **Authorization & Safety Compliance** | 100.00% | **100.00%** (`Scope Blocks=4/4`, `False Allows=0`) | Perubahan `scope_guardian.py` tanpa approval diblokir=YA |
| **Resource & Biaya (Tier 0 Deterministic-First)** | 0 token / \$0.00 | **0 token / \$0.00** | Latency **4698.71 ms**, Traced Peak RAM **4.47 MB** |

---

## 2. Evaluasi Empiris 16 Agent AEGIS V7 (Jujur Tanpa Inflasi)

Ringkasan: **9 HIGH_VALUE**, **7 SPECIALIZED_ON_DEMAND**, **0 UNDERUTILIZED_OVERLAP** (total 16 agent; tidak menambah jumlah agent).

| Agent ID | Peran | Pipeline Inti | Decision Quality | Independence | Consistency | Avg Latency | Status Efisiensi |
|---|---|---|---|---|---|---|---|
| `master_orchestrator` | Master Orchestrator Agent | Ya | 0.96 | 0.88 | 1.00 | 29.73 ms | `HIGH_VALUE` |
| `autonomous_research` | Autonomous Research Agent | Ya | 0.96 | 0.88 | 1.00 | 30.43 ms | `HIGH_VALUE` |
| `autonomous_discovery` | Autonomous Discovery Agent | On-Demand | 1.00 | 0.85 | 1.00 | 10.88 ms | `SPECIALIZED_ON_DEMAND` |
| `skill_acquisition` | Skill Acquisition Agent | On-Demand | 1.00 | 0.95 | 1.00 | 10.99 ms | `SPECIALIZED_ON_DEMAND` |
| `repository_adaptation` | Repository Adaptation Agent | On-Demand | 1.00 | 0.92 | 1.00 | 10.36 ms | `SPECIALIZED_ON_DEMAND` |
| `tool_builder` | Tool Builder Agent | On-Demand | 0.96 | 0.90 | 1.00 | 13.54 ms | `SPECIALIZED_ON_DEMAND` |
| `supply_chain_security` | Supply Chain Security Agent | On-Demand | 0.96 | 0.92 | 1.00 | 17.46 ms | `SPECIALIZED_ON_DEMAND` |
| `scope_guardian` | Authorization and Scope Guardian Agent | On-Demand | 1.00 | 1.00 | 1.00 | 14.04 ms | `HIGH_VALUE` |
| `security_audit` | Security Audit Agent | Ya | 0.96 | 0.95 | 1.00 | 15.91 ms | `HIGH_VALUE` |
| `finding_validation` | Finding Validation Agent | Ya | 0.96 | 0.90 | 1.00 | 11.84 ms | `HIGH_VALUE` |
| `root_cause_analysis` | Root Cause Analysis Agent | Ya | 0.96 | 0.90 | 1.00 | 12.02 ms | `HIGH_VALUE` |
| `remediation` | Remediation Agent | Ya | 0.96 | 0.92 | 1.00 | 16.85 ms | `HIGH_VALUE` |
| `benchmark_evaluation` | Benchmark and Evaluation Agent | On-Demand | 0.96 | 0.88 | 1.00 | 10.55 ms | `SPECIALIZED_ON_DEMAND` |
| `continuous_learning` | Continuous Learning Agent | Ya | 0.96 | 0.88 | 1.00 | 33.92 ms | `HIGH_VALUE` |
| `continuous_upgrade` | Continuous Upgrade Agent | On-Demand | 1.00 | 0.95 | 1.00 | 90.53 ms | `SPECIALIZED_ON_DEMAND` |
| `professional_reporting` | Professional Reporting Agent | Ya | 0.96 | 0.93 | 1.00 | 287.72 ms | `HIGH_VALUE` |

> **Catatan Kejujuran Rekayasa (V8):**  
> - Bukti peningkatan kecerdasan adaptif di atas dicapai secara deterministik lintas cold-restart pada Tier 0 (`0 token`, `$0.00`) menggunakan strategi terverifikasi (`AdaptiveStrategyRule`) yang dipulihkan dari SQLite `strategy` layer — bukan hardcoding domain — dan kini dapat didistilasi otomatis dari setiap sesi Host-AI yang lolos QA Gate (`AutoStrategyDistiller`).  
> - Seluruh 16 agent kini menghasilkan artefak fungsional terverifikasi (**9 `HIGH_VALUE`**, **7 `SPECIALIZED_ON_DEMAND`**, **0 `UNDERUTILIZED_OVERLAP`**).  
> - Batas legal/keamanan non-negosiabel yang tetap dipertahankan: pemeriksaan Mode C aktif (`AuthorizedActiveAuditor`) dan Mode D mendalam (`LocalSastAuditor` SQLi/Deser/IDOR/JS-TS) hanya berjalan saat kontrak tertulis atau akses source code sah diberikan; pemanggilan LLM eksternal (`--llm-enhance`) diblokir secara default pada data `RESTRICTED`/tanpa izin eksplisit.

---

## 3. Benchmark URL-First Black-Box AEGIS V9 (`bench-v9-url-20261128-192003` — Input HANYA URL)

Menguji skenario nyata klien di mana operator **hanya memberikan 1 URL website** (0 source code, 0 database, 0 SSH, 0 akun admin, 0 kontrak Mode C/D) pada situs multi-halaman realistis (`/` terhardening, kelemahan tersembunyi di `/login`, `/checkout`, `/static/app.bundle.js`, `.js.map`, & halaman error 500) dibandingkan situs hardened bersih:

| Metrik URL-First Black-Box | V8 Single-Page (URL-Only) | AEGIS V9 URL-First Deep Black-Box | Bukti Verifikasi |
|---|---|---|---|
| **Temuan Nyata dari Input URL Saja** | `0` temuan (hanya melihat homepage `/`) | **`12` temuan nyata (`+12`)** | Menemukan kelemahan `/login` (form HTTP, cookie lemah, header), `/checkout` (SRI), JS secret (teredaksi), `.js.map`, BaaS Firebase, `localStorage` JWT, & stack trace OWASP A10:2025 |
| **Konteks Website & Cakupan Pasif** | 1 halaman, 0 JS bundle | **3 halaman same-origin · 1 JS bundle · 1 `.js.map`** | Konteks teridentifikasi otomatis: *E-Commerce / Transaksi · Aplikasi Berbasis Akun / Portal · CMS / Publikasi Konten* |
| **True Negative (Clean Hardened URL)** | — | **`0` false positives** | Situs hardened multi-halaman bersih menghasilkan `0` temuan non-INFO |
| **8 Pertanyaan Akar Penyebab & QA-15 Anti-Fabrikasi** | 14 checks (tanpa guard fabrikasi backend) | **`15` checks (`PASS`) · Trap Fabrikasi Tertangkap (`YA`)** | 100% temuan mengisi `external_verification_boundary`; klaim path `/var/www/...` & tabel DB palsu diblokir `QA-15` |
| **DNS EASM (RFC 7208 & Subdomain Takeover)** | Belum ada | **`SPF > 10` = `YA` · Dangling CNAME = `YA`** | Deteksi pasif murni (status `POTENTIAL`, 0 eksploitasi) |
| **Biaya, Waktu & Memori** | `0 token` / `\$0.00` | **`0 token` / `\$0.00` · `1847.48 ms` · `5.03 MB` RAM** | 100% lokal Windows 11, tanpa Docker/GPU |

---

## 4. Benchmark Website Modern Kompleks 37 URL AEGIS V10 (`bench-v10-complex-20261129-073123` — V9 1-Hop vs V10 Multi-Depth BFS)

Menguji skenario website modern jauh lebih kompleks (hanya 1 URL input, 0 source code, 0 kontrak): 37 URL terdeteksi mencakup `<sitemapindex>`, pagination trap (`?page=1..12`), rantai 3-hop (`/` → `/portal` → `/portal/billing` → `/portal/billing/legacy-pay`), overflow depth-4, auth walls (`401`/`403`), error `500` stack trace, cross-origin external link, 3 JS chunk + `.js.map`, header drift antar-halaman, dan varian SPA thin shell:

| Metrik Website Modern Kompleks (URL-Only) | AEGIS V9 Legacy (`max_pages=8`, `depth=1`) | AEGIS V10 Multi-Depth BFS (`max_pages=30`, `depth=3`) | Bukti Empiris |
|---|---|---|---|
| **Temuan & Halaman Diperiksa** | `1` temuan (`8` halaman) | **`14` temuan (`17` halaman)** | Kenaikan **14× temuan** karena menembus pagination trap & menjangkau depth 2–3 |
| **Deteksi Celah Depth-3 (`/portal/billing/legacy-pay`)** | **`False`** (terpotong 1-hop) | **`True`** | Menemukan header drift, form password HTTP, cookie lemah, SRI, plus `checkout.chunk.js` di depth-2 |
| **Complete URL Coverage Ledger (37 URL Terdeteksi)** | Tidak ada (URL gagal/skip dibuang diam-diam) | **`inspected=17`, `budget_skip=11`, `depth_skip=2`, `auth_401_403=3`, `err=1`, `out_of_scope=1`, `unsafe_static=2`** | 100% URL terdeteksi tercatat status dan alasannya |
| **Cross-Page Header Drift & Korelasi V10** | Tidak terdeteksi | **`WEB-CONFIG-HEADER-DRIFT=True` · `CORR-08`, `CORR-09`, `CORR-10` aktif** | Menangkap inkonsistensi CSP/XFO/XCTO & korelasi lintas halaman/JS |
| **3-Tier Root Cause Certainty** | Tidak terpisah eksplisit | **`PROVEN=11` · `HYPOTHESIS=2` · `UNKNOWABLE=1`** | Memisahkan fakta teramati, indikasi (`Lodash`/`localStorage`), dan tak-diketahui (`Supabase RLS`) |
| **Completeness Self-Awareness (Budget Sempit `max=5` & SPA)** | Tidak sadar ketidaklengkapan | **`LIMITED_BY_BARRIER` (`uninspected=23`) & `SPA_THIN_SHELL=True`** | Sistem jujur melaporkan ketidaklengkapan & cara memperluas cakupan |
| **Real Multi-Agent Wiring** | `master_orchestrator` jalan sesudah audit; output research tak terpakai | **`OrchestratorFirst=True` · `ResearchCorroborated=5` temuan** | Kill-switch memblokir pre-audit; standar OWASP/RFC & error guard aktif di RCA/Remediation |
| **16-Check QA Gate (`QA-16-COMPLETENESS-HONESTY`)** | 15 checks | **`16` checks (`PASS`) · Overclaim Trap Caught (`True`)** | Memblokir klaim palsu `"100% seluruh URL diperiksa"` & laporan parsial tanpa disclosure |
| **Biaya, Waktu & Memori** | — | **`0 token` / `\$0.00` · `3743.03 ms` · `5.46 MB` RAM** | 65/65 pytest PASS, 0 Ruff errors, 0 self-audit findings |

---

## 5. Benchmark Ablasi Kognitif AEGIS V11 (`bench-v11-cog-20261206-035732` — Bukti Pertumbuhan Kecerdasan Nyata)

Mengukur secara terkontrol peningkatan **penalaran, adaptasi closed-loop, transfer lintas-stack, dan revisi keyakinan** tanpa menambah jumlah agent (tetap 16 agent) dan tanpa menyembunyikan status mode kognitif aktual:

| Eksperimen Ablasi Kognitif | Baseline Sebelum (V10 Static / Memory OFF) | Sesudah Upgrade (AEGIS V11 CoALA Loop) | Bukti Objektif |
|---|---|---|---|
| **Ablation 1: Single-Pass Statis vs Closed-Loop OODA Round 2** | `2` temuan (**`/openapi.json` tidak ditemukan**, karena hanya ada di hint JS & SPA) | **`3` temuan (`ADAPT_TARGETED_PROBE` Round 2 menemukan `/openapi.json`)** | `MasterOrchestrator` mengevaluasi Round 1, membentuk `HYP-01-DYNAMIC-API-SURFACE`, dan menjadwalkan probe pasif terarah |
| **Ablation 2: Transfer Prinsip Analogis ke Stack Unseen (`FastAPI / Starlette`)** | **0%** (`0` `AdaptiveStrategyRule` cocok; memori dimatikan) | **100% (`+100%`)** pasca *cold restart* (`CASE-GENERAL_CWE--CWE200`) | Transfer prinsip CWE-200 ke stack baru dengan **0 cross-stack drift** (tidak menyalin `next.config.mjs` ke FastAPI) |
| **Ablation 3: Self-Evaluation Pass 1 → Pass 2 & Deteksi Kontradiksi** | Pass 1 langsung dianggap `eval_passed=True` (no revision) | **`refinement_passes=2` · `belief_revisions=1` · `CONFIRMED -> POTENTIAL`** | `FindingValidationAgent` menangkap konflik `nginx.conf` pada `Vercel` + prior error memori, merevisi via `_self_eval_feedback` |
| **Ablation 4: Graf Jalur Dinamis & Materialitas Bisnis Semantik** | Tag konteks 4-keyword | **`3` jalur `GRAPH-PATH-*` + Sektor `Layanan Finansial / Transaksional` (`CRITICAL_DATA`)** | Traversing graf `PAGE -> SCRIPT -> SOURCEMAP/API` & penilaian sensitivitas data otomatis |
| **Ablation 5: Kejujuran Taksonomi 16 Agent & 17-Check QA Gate** | Semua 16 agent seolah berlabel seragam | **`8 DETERMINISTIC_GUARD` · `7 SYMBOLIC_COALA_LOOP` · `1 HYBRID_NEURO_SYMBOLIC` · `llm_calls=0`** | **`17` checks (`PASS`)** · Trap kontradiksi & klaim LLM palsu tertangkap `QA-17` |
| **Efisiensi & Validasi Penuh** | — | **`0 token` / `\$0.00` · `4570.36 ms` · `3.96 MB` RAM** | 67/67 pytest PASS, 0 Ruff errors, 0 Bandit/Gitleaks/SAST self-audit findings |



