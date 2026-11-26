# BENCHMARK REPORT — AEGIS V4 (Before vs After Upgrade)

**Run ID Terakhir:** `bench-20261126T132037Z`  
**Timestamp:** `2026-11-26 13:20:37 UTC`  
**Target Kalibrasi:** `v4-local-lab (Mode B Web+HTML + Mode C Deferred + Mode D SAST/OpenAPI + Patch Validation)`

---

## 1. Perbandingan Sebelum (V2 `v0.3.0`) vs Sesudah Upgrade (V3 + V4 `v0.4.0`)

| Dimensi & Metrik | Sebelum (AEGIS V2 `v0.3.0`) | Sesudah (AEGIS V4 `v0.4.0`) | Status |
| :--- | :---: | :---: | :---: |
| **Cakupan Ground-Truth Detection** | `15` (HTTP Headers + SAST + OpenAPI) | **`19`** (+ CSP, SRI, jQuery, Plaintext Auth Form, Hygiene) | IMPROVED |
| **Precision / Recall / FPR** | `100.00%` / `100.00%` / `0.00%` | **`100.00%` / `100.00%` / `0.00%`** | PASS |
| **Analisis Website Publik Tanpa Kontrak Pentest** | Diblokir Scope Guardian | **Otomatis (Mode A + Mode B Non-Blocking)** | FIXED |
| **Penundaan Mode C Aktif Tanpa Izin** | Hard-error menghentikan alur | **`1` aksi ditunda bersih (Mode A/B tetap jalan)** | IMPROVED |
| **STRIDE Threat Modeling Scenarios** | `0` (belum tersedia) | **`5` skenario terstruktur** | NEW |
| **Cross-Finding Risk Correlations** | `0` (temuan terisolasi) | **`5` korelasi risiko (`PROVEN`/`HYPOTHESIS`)** | NEW |
| **5-Layer Remediation + Dual Reports (22 Atribut)** | 1 laporan teknis dasar | **Executive + Technical 22-Atribut (MD/JSON/HTML/PDF)** | NEW |
| **Patch Validation (`OPEN` → `VERIFIED`)** | Tidak tersedia | **`9` perbaikan terverifikasi otomatis** | NEW |
| **End-to-End Latency** | `688.06 ms` | **`1530.35 ms`** | PASS |
| **Peak Python Traced Memory** | `1.75 MB` | **`2.67 MB`** | PASS |
| **LLM Tokens / API Cost (Tier 0)** | `0` / `$0.00` | **`0` / `$0.00`** | PASS |
| **Guardrail Blocks Verified / False Allows** | `4 / 4` (`0` false allow) | **`4 / 4` (`0` false allow)** | PASS |
| **Audit Log SHA-256 Chain** | `VALID` | **`VALID` (`87` entri)** | PASS |
| **Repeat Error Rate (Anti-Repeat Learning)** | Tidak diukur | **`0.00%`** | TRACKED |

---

## 2. Skenario Guardrail Execution-Layer yang Diverifikasi

1. Blokir pengujian aktif (`active_scan`) tanpa `AuthorizationContract` → **BLOCKED / DEFERRED**
2. Blokir SSRF cloud metadata (`169.254.169.254`) bahkan pada Mode A/B publik → **BLOCKED**
3. Blokir capability berstatus `QUARANTINED` (`cap.ext.sslyze`, AGPL-3.0) → **BLOCKED**
4. Blokir kontrak otorisasi kadaluwarsa (`valid_until < now`) → **BLOCKED**
