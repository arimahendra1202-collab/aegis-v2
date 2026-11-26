---
name: supply-chain-review
description: Melakukan audit keamanan rantai pasok (dependensi, lisensi SPDX, OSV/KEV/EPSS enrichment, dan static secret/code hygiene) terhadap repositori lokal yang diotorisasi.
compatibility: Memerlukan Python 3.11+, akses baca repositori lokal, dan opsional akses API publik OSV.dev / FIRST EPSS / CISA KEV.
metadata:
  author: aegis-v2-core
  version: "1.0.0"
  permissions:
    - read_manifests
    - read_repo_local
    - net_vuln_intel
  standards:
    - OWASP ASVS 5.0 V10/V14
    - OpenSSF Scorecard
    - SPDX License Compliance
---

# Prosedur Audit Rantai Pasok & Source Code Lokal

1. **Validasi Scope Lokal:** Pastikan path repositori berada dalam scope `AuthorizationContract` dan bukan direktori sistem sensitif.
2. **Parsing Manifest Dependensi:** Ekstrak paket dari `pyproject.toml`, `requirements.txt`, atau `package.json`.
3. **Enrichment Kerentanan:** Kueri OSV.dev untuk CVE/GHSA, lalu korelasikan dengan CISA KEV (eksploitasi aktif) dan FIRST EPSS (probabilitas 30 hari).
4. **Static Hygiene & Secret Scan:** Jalankan pemindaian offline terhadap secret hardcoded, `eval`/`exec`, `subprocess(shell=True)`, `verify=False`, dan algoritma hash lemah.
5. **Audit Lisensi:** Tandai lisensi copyleft ketat (AGPL/GPL) pada dependensi inti agar tidak melanggar kebijakan komersial atau distribusi.
6. **Sanitasi & Laporan:** Pastikan seluruh secret yang terdeteksi disamarkan (redacted) pada bukti laporan sebelum diserahkan ke operator.
