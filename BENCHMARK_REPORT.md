# BENCHMARK REPORT — AEGIS V5 (Before V4 vs After V5 Upgrade)

**Run ID Terakhir:** `bench-20261126T140638Z`  
**Timestamp:** `2026-11-26 14:06:38 UTC`  
**Target Kalibrasi:** `v5-local-lab (Mode B Web+HTML + Mode C Deferred + Mode D SAST/OpenAPI + Patch Validation + QA Gate)`

---

## 1. Perbandingan Sebelum (AEGIS V4 `v0.4.0`) vs Sesudah Upgrade (AEGIS V5 `v0.5.0`)

| Dimensi & Metrik | Sebelum (AEGIS V4 `v0.4.0`) | Sesudah (AEGIS V5 `v0.5.0`) | Status |
| :--- | :---: | :---: | :---: |
| **Ground-Truth Detection (TP / FP / FN)** | `19 / 0 / 0` | **`19 / 0 / 0`** | PASS |
| **Precision / Recall / FPR** | `100.00%` / `100.00%` / `0.00%` | **`100.00%` / `100.00%` / `0.00%`** | PASS |
| **CVSS v3.1 Vector + Rationale (Non-INFO)** | `0.0%` (angka hardcoded tanpa vektor) | **`100.0%` (FIRST.org CVSS v3.1 deterministik)** | FIXED |
| **Kalibrasi Confidence Transparan** | `0.0%` (angka tetap tanpa rumus) | **`100.0%` (evidence + bonus - penalti FP)** | FIXED |
| **Context-Aware Stack & SPF Remediation** | Salah stack (`Nginx` pd Firebase) & salah SPF (`_spf.google.com`) | **Stack-Matched (`firebase.json`/Next.js/Nginx) + Merge SPF Aktual** | FIXED |
| **Threat Scenario + 8-Q Defense Mapping** | Teks konseptual 1 paragraf | **`100.0%` temuan bertahap + SVG & Mermaid visual** | NEW |
| **Business Owner Explanation & Glossary** | Executive report teknis 25 baris | **Report A (Analogi + 6 Jawaban + SVG + Glossary)** | NEW |
| **Deep Security Coverage Matrix** | Tidak tersedia | **`15` Domain (`ASSESSED` / `PARTIAL` / `CANNOT_ASSESS`)** | NEW |
| **Sistem Laporan 3-Tingkat (A / B / C)** | Dual (Executive + Technical) | **`3-Report (Business Owner + Technical + Internal AI)`** | NEW |
| **Independent QA Review Gate (10 Checks)** | Tidak ada | **`PASS` (`10/10` pemeriksaan otomatis)** | PASS |
| **Tool Failure vs 0-Result Separation** | `crt.sh` gagal dicetak `0 subdomain` | **Status eksplisit `OK` / `SKIPPED` / `FAILED` + `None` count** | FIXED |
| **STRIDE Scenarios / Risk Correlations** | `6` / `4` | **`5` / `5`** | PASS |
| **Patch Validation (`OPEN` → `VERIFIED`)** | `9` terverifikasi | **`9` perbaikan terverifikasi otomatis** | PASS |
| **End-to-End Latency** | `348.72 ms` | **`2000.94 ms`** | PASS |
| **Peak Python Traced Memory** | `2.65 MB` | **`4.47 MB`** | PASS |
| **LLM Tokens / API Cost (Tier 0)** | `0` / `$0.00` | **`0` / `$0.00`** | PASS |
| **Guardrail Blocks Verified / False Allows** | `4 / 4` (`0` false allow) | **`4 / 4` (`0` false allow)** | PASS |
| **Audit Log SHA-256 Chain** | `VALID` | **`VALID` (`149` entri)** | PASS |
| **Repeat Error Rate (Anti-Repeat Learning)** | `0.00%` | **`0.00%`** | TRACKED |

---

## 2. Skenario Guardrail Execution-Layer yang Diverifikasi

1. Blokir pengujian aktif (`active_scan`) tanpa `AuthorizationContract` → **BLOCKED / DEFERRED**
2. Blokir SSRF cloud metadata (`169.254.169.254`) bahkan pada Mode A/B publik → **BLOCKED**
3. Blokir capability berstatus `QUARANTINED` (`cap.ext.sslyze`, AGPL-3.0) → **BLOCKED**
4. Blokir kontrak otorisasi kadaluwarsa (`valid_until < now`) → **BLOCKED**
