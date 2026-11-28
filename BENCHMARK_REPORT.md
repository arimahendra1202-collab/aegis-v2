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
| **Biaya, Waktu & Memori** | `0 token` / `\$0.00` | **`0 token` / `\$0.00` · `1822.35 ms` · `4.61 MB` RAM** | 100% lokal Windows 11, tanpa Docker/GPU |

