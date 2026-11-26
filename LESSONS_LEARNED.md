# LESSONS LEARNED — AEGIS V2

Berkas ini dikelola secara kolaboratif oleh engineer dan `ContinuousLearningAgent` melalui siklus:  
**Observe → Research → Plan → Execute → Evaluate → Reflect → Learn → Improve**.

---

## LL-001 — Verifikasi Lisensi Sebelum Adopsi Mencegah Jebakan Copyleft (`sslyze` & Semgrep)
- **Tanggal:** 2026-11-26
- **Kategori:** `LICENSE_AND_SUPPLY_CHAIN`
- **Observasi:** Pada riset awal Phase 1, `sslyze` dan Semgrep sering direkomendasikan secara populer untuk audit TLS dan SAST. Namun verifikasi langsung terhadap metadata PyPI dan kebijakan lisensi menemukan bahwa `sslyze v6.3.1` berlisensi **AGPL-3.0** dan aturan resmi Semgrep memakai **Semgrep Rules License v1.0** yang membatasi platform audit.
- **Akar Penyebab:** Mengandalkan popularitas repositori (bintang GitHub) tanpa memeriksa metadata lisensi aktual.
- **Pelajaran:** Setiap kandidat wajib melewati pemeriksaan SPDX otomatis sebelum masuk status `VERIFIED`/`APPROVED`.
- **Perbaikan Diterapkan:** `sslyze` dikarantina di `CAPABILITY_REGISTRY.json`, digantikan stdlib `ssl` pasif; OpenGrep (`v2.1.0`, LGPL-2.1 via subprocess terpisah) dipilih menggantikan bundling Semgrep Rules.
- **Test Case Terkait:** `tests/test_supply_chain_and_registry.py::test_quarantined_capability_blocked`

## LL-002 — Arsitektur Harus Mengikuti Realitas Hardware Host (15,4 GB RAM / 0,5 GB VRAM)
- **Tanggal:** 2026-11-26
- **Kategori:** `ARCHITECTURE_AND_RESOURCE`
- **Observasi:** Inventarisasi Phase 0 menunjukkan laptop hanya memiliki 15,40 GB RAM (dengan ~1,63 GB bebas saat desktop aktif) dan 0,50 GB VRAM iGPU AMD tanpa CUDA, serta Windows 11.
- **Akar Penyebab:** Banyak referensi platform multi-agent mengasumsikan server Linux 64 GB RAM + Docker stack permanen (Postgres, Redis, Qdrant, Ollama 14B) + WeasyPrint (GTK/Cairo).
- **Pelajaran:** Menjalankan stack berat di host ini akan memicu OOM/thrashing dan kegagalan instalasi library C/GTK di Windows.
- **Perbaikan Diterapkan:** Mengadopsi arsitektur **zero-daemon single-process**, **SQLite WAL + FTS5**, **Tier 0 Deterministic-First (0 token)**, pinning ke **Python 3.11 via `uv`**, dan pelaporan **Jinja2 HTML + Print-to-PDF CSS** (menggantikan WeasyPrint).
- **Test Case Terkait:** `tests/test_memory_and_routing.py::test_deterministic_tier0_zero_token_routing`

## LL-003 — PowerShell Auto-Parsing ISO Timestamp pada Discovery Script
- **Tanggal:** 2026-11-26
- **Kategori:** `TOOL_EXECUTION_ERROR`
- **Observasi:** Saat melakukan verifikasi live PyPI & GitHub API via `Invoke-RestMethod`, pemanggilan `.Substring(0,10)` gagal karena PowerShell otomatis mengonversi string tanggal ISO-8601 menjadi objek `[System.DateTime]`.
- **Akar Penyebab:** Asumsi tipe data JSON string pada deserialisasi PowerShell.
- **Pelajaran:** Gunakan klien Python bertipe (`httpx` + `pydantic`) dengan parsing tanggal eksplisit pada `AutonomousDiscoveryAgent` agar deterministik lintas OS.
- **Perbaikan Diterapkan:** Seluruh engine discovery ditulis dalam Python murni (`src/aegis/discovery/engine.py`) dengan normalisasi timestamp ISO-8601 aman.
- **Test Case Terkait:** `tests/test_discovery_and_skills.py::test_parse_pypi_and_github_metadata`
