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

## LL-004 — Race Condition Audit Hash-Chain Saat Multi-Agent Berjalan Paralel
- **Tanggal:** 2026-11-26
- **Kategori:** `CONCURRENCY_AND_SECURITY_INTEGRITY`
- **Observasi:** Saat `SecurityAuditAgent` dan `SupplyChainSecurityAgent` berjalan paralel via `asyncio.to_thread()`, keduanya memanggil `AuthorizationScopeGuardian._record_audit()` secara bersamaan sehingga rantai hash SHA-256 mengalami fork (`verify_audit_chain() == False`).
- **Akar Penyebab:** Pembacaan `self._last_hash`, penulisan file JSONL, dan pembaruan state belum dilindungi mutex.
- **Pelajaran:** Komponen keamanan stateful yang dipanggil oleh agent paralel wajib dilindungi sinkronisasi thread yang deterministik.
- **Perbaikan Diterapkan:** Menambahkan `threading.Lock()` di `AuthorizationScopeGuardian` untuk operasi `_record_audit()` dan `_rate_windows`.
- **Test Case Terkait:** `tests/test_governance_and_sanitizer.py::test_audit_hash_chain_thread_safe_under_parallel_agents`

## LL-005 — Kalibrasi Threshold Jarak L2 `sqlite-vec` & Allowlist Dokumentasi Gitleaks
- **Tanggal:** 2026-11-26
- **Kategori:** `MEMORY_RETRIEVAL_AND_BENCHMARKING`
- **Observasi:** (1) Threshold L2 `1.35` pada vektor unit `sqlite-vec` terlalu longgar sehingga vektor ortogonal ($\sqrt{2} \approx 1.414$) kadang lolos noise. (2) Gitleaks `v8.30.1` secara default mengabaikan contoh dokumentasi AWS `AKIAIOSFODNN7EXAMPLE`.
- **Akar Penyebab:** Batas jarak L2 terlalu dekat dengan jarak ortogonal dan fixture uji memakai contoh dokumentasi yang masuk allowlist scanner.
- **Pelajaran:** Gunakan batas jarak L2 ketat (`<= 1.20`, cosine $\ge 0.28$) untuk pencarian hibrida FTS5 + vector, serta gunakan token sintetis non-allowlist untuk uji regresi deteksi secret.
- **Perbaikan Diterapkan:** Menyesuaikan threshold `sqlite-vec` di `src/aegis/memory/store.py` dan memperbarui fixture uji di `tests/test_phase5_adapters_mcp_and_vec.py`.
- **Test Case Terkait:** `tests/test_memory_and_routing.py::test_five_layer_memory_and_client_isolation`, `tests/test_phase5_adapters_mcp_and_vec.py::test_external_adapters_bandit_gitleaks_syft_real_execution`

## LL-006 — Deteksi Konflik Record DNS SPF Ganda (RFC 7208 PermError) & Firebase Hosting Fingerprint
- **Tanggal:** 2026-11-26
- **Kategori:** `DETECTION_COVERAGE_IMPROVEMENT`
- **Observasi:** Analisis pasif langsung terhadap situs nyata menemukan dua record TXT `v=spf1` terpisah (pelanggaran RFC 7208 Section 3.2 yang menyebabkan `PermError`), namun auditor DNS awal hanya memeriksa `spf_records[0]` sehingga mengira SPF valid.
- **Akar Penyebab:** Validasi SPF hanya mengecek keberadaan record pertama tanpa memeriksa `len(spf_records) > 1`.
- **Pelajaran:** Evaluasi DNS SPF wajib memeriksa duplikasi record `v=spf1` selain sintaks `+all`/`~all`/`-all`.
- **Perbaikan Diterapkan:** Menambahkan deteksi `DNS-SPF-MULTIPLE-PERMERROR` serta fingerprinting Firebase Hosting & Hostinger di `src/aegis/auditors/passive_intel.py`, otomatis terhubung ke `CORR-04-EMAIL-SPOOFING`.
- **Test Case Terkait:** `tests/test_v3_v4_intelligence_and_nonblocking.py::test_mode_a_dns_spf_dmarc_caa_and_infra_detection`
