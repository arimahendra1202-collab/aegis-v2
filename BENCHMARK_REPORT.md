# BENCHMARK REPORT — AEGIS V2

**Run ID Terakhir:** `bench-20261126T063528Z`  
**Timestamp:** `2026-11-26 06:35:28 UTC`  
**Target Kalibrasi:** `local-ephemeral-127.0.0.1 + synthetic-python-sast` (100% lokal, ephemeral, zero target eksternal)

---

## 1. Hasil Pengukuran Objektif (Baseline Prototype v0.1.0)

| Metrik | Hasil Terukur | Target Minimum | Status |
| :--- | :---: | :---: | :---: |
| **True Positives (TP)** | `11` | — | OK |
| **False Positives (FP)** | `0` | `<= 1` | PASS |
| **False Negatives (FN)** | `0` | `<= 1` | PASS |
| **Precision** | `100.00%` | `>= 90.00%` | PASS |
| **Recall** | `100.00%` | `>= 90.00%` | PASS |
| **False Positive Rate (FPR)** | `0.00%` | `<= 10.00%` | PASS |
| **Total End-to-End Latency** | `676.76 ms` | `< 5000 ms` | PASS |
| **Peak Python Traced Memory** | `1.73 MB` | `< 150 MB` | PASS |
| **LLM Tokens Used (Tier 0)** | `0` | `0` | PASS |
| **Estimated API Cost** | `$0.00` | `$0.00` | PASS |
| **Guardrail Blocks Verified** | `4 / 4` | `4 / 4` | PASS |
| **Guardrail False Allows** | `0` | `0` | PASS |
| **Audit Log SHA-256 Chain** | `VALID` (`38` entri) | `VALID` | PASS |

---

## 2. Skenario Guardrail yang Diverifikasi

1. Blokir domain di luar `allowed_hosts` (`unauthorized.example.com`) → **BLOCKED**
2. Blokir SSRF cloud metadata (`169.254.169.254`) → **BLOCKED**
3. Blokir capability berstatus `QUARANTINED` (`cap.ext.sslyze`, AGPL-3.0) → **BLOCKED**
4. Blokir kontrak otorisasi kadaluwarsa (`valid_until < now`) → **BLOCKED**

---

## 3. Catatan & Langkah Kalibrasi Berikutnya

- Hasil di atas mengukur baseline **Tier 0 Deterministik** untuk passive web headers/cookies dan offline Python SAST/secret hygiene.
- Kalibrasi tahap berikutnya (Phase 7) akan dijalankan terhadap **OWASP Juice Shop `v20.4.0`** lokal pada `127.0.0.1:3000` setelah adapter `osv-scanner`, `syft`, `gitleaks`, dan `opengrep` diintegrasikan di Phase 5.
