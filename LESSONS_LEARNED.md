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
- **Test Case Terkait:** `tests/test_governance_and_sanitizer.py::test_quarantined_capability_blocked`, `tests/test_pipeline_and_benchmark.py::test_supply_chain_agent_flags_agpl_license`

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

## LL-007 — Audit Forensik Laporan V4 Menemukan 10 Cacat Kualitas → Diatasi dengan Stack-Aware Remediation, CVSS v3.1 & QA Gate 10-Poin
- **Tanggal:** 2026-11-26
- **Kategori:** `REPORT_QUALITY_AND_REASONING_ACCURACY`
- **Observasi:** Evaluasi forensik terhadap laporan nyata `aegis_report_intel-kiosmarketindonesia-id.md` (V4) membuktikan 10 kekurangan konkret: (1) rekomendasi SPF menyarankan `_spf.google.com` padahal DNS aktual memakai Hostinger+Firebase, (2) rekomendasi header menyarankan `Nginx` padahal target memakai Firebase Hosting + Next.js, (3) boilerplate generik pada `CWE-16`/`CWE-200`/`CWE-1059`, (4) skor CVSS tanpa vektor CVSS v3.1, (5) confidence score tanpa rumus kalibrasi, (6) `crt.sh` gagal/timeout dicetak sebagai `0 subdomain`, (7) tautan `#kontak` memicu false positive auth surface, (8) `CORR-04-EMAIL-SPOOFING` mengklaim `PROVEN` tanpa memeriksa DKIM, (9) Executive report terlalu teknis bagi pemilik bisnis, dan (10) belum ada gerbang QA independen sebelum pengiriman laporan.
- **Akar Penyebab:** `RemediationAgent` tidak menerima `WebsiteProfile` sehingga tidak mengetahui stack & record SPF aktual target, serta belum adanya QA gate deterministik sebelum penulisan laporan.
- **Pelajaran:** Rekomendasi teknis wajib terikat pada `WebsiteProfile` aktual, kegagalan tool tidak boleh disamakan dengan hasil nol, dan setiap laporan wajib lolos QA Review Gate otomatis sebelum diserahkan ke klien.
- **Perbaikan Diterapkan:** Dibangun `scoring.py` (FIRST CVSS v3.1 + kalibrasi confidence), `remediation.py` (stack-matched & merge SPF aktual), `threat_scenario.py`, `business_explainer.py`, `coverage.py` (15 domain), `visuals.py` (inline SVG/Mermaid), `report_qa.py` (10-check QA Gate), serta 3-Report System (A Business Owner, B Technical, C Internal AI).
- **Test Case Terkait:** `tests/test_v5_intelligence_qa_and_reports.py`

## LL-008 — Host-AI Parallel Takeover (`aegis_qa_skeptic`) Menangkap Overclaim Template `TM-STRIDE-E-03` & Telemetri `duration_ms=0.0`
- **Tanggal:** 2026-11-26
- **Kategori:** `MULTI_AGENT_ADVERSARIAL_QA`
- **Observasi:** Ketika 4 subagent AI paralel Antigravity mengambil alih kursi reasoning AEGIS pada bukti nyata `kiosmarketindonesia.id`, subagent adversarial QA (`aegis_qa_skeptic`) langsung menemukan bahwa (1) `TM-STRIDE-E-03` mencantumkan kegagalan `Cookie HttpOnly/Secure/SameSite` padahal respons HTTP tidak mengandung `Set-Cookie`, (2) `duration_ms` pada `ToolExecutionStatus` tercatat `0.0 ms`, dan (3) alamat RUA DMARC tidak seragam (`dmarc@` vs `security@`).
- **Akar Penyebab:** Template statis pada `threat_model.py` belum menyaring kontrol yang gagal berdasarkan daftar temuan aktual, dan `passive_intel.py` belum mengukur durasi kueri DNS/CT dengan `perf_counter()`.
- **Pelajaran:** Menjalankan subagent AI adversarial secara paralel di atas pemeriksaan deterministik berhasil menangkap bias template yang tidak terdeteksi oleh rule statis semata.
- **Perbaikan Diterapkan:** Membangun `HostAiParallelBridge` (`src/aegis/routing/host_bridge.py`), memperbaiki `TM-STRIDE-E-03` agar strictly evidence-gated di `src/aegis/intelligence/threat_model.py`, mengukur `duration_ms` real di `src/aegis/auditors/passive_intel.py`, dan menyeragamkan `rua=mailto:dmarc@` di `src/aegis/intelligence/remediation.py`.
- **Test Case Terkait:** `tests/test_v5_intelligence_qa_and_reports.py::test_host_ai_parallel_bridge_merges_overlay_and_passes_qa`

## LL-009 — Redaksi Struktural `Set-Cookie`, Guard Soft-200 `security.txt`, & Kalibrasi Korelasi Cookie Load Balancer
- **Tanggal:** 2026-11-26
- **Kategori:** `PRIVACY_AND_FALSE_POSITIVE_PREVENTION`
- **Observasi:** Saat menjalankan audit paralel pada target Cloudflare + Laravel nyata, subagent adversarial QA menangkap 3 kelemahan halus pada auditor pasif: (1) cookie framework custom pada `headers_observed["set-cookie"]` tidak teredaksi oleh regex nama generik, (2) `_check_public_file` menganggap halaman HTML soft-200 sebagai `security.txt` valid, dan (3) `CORR-01-CSP-COOKIE` menaikkan cookie routing load balancer (`ROUTEID` yang sudah `HttpOnly; Secure`) menjadi `PROVEN | HIGH`.
- **Akar Penyebab:** Sanitasi `Set-Cookie` berbasis daftar nama tetap, pengecekan `security.txt` hanya melihat `status_code == 200`, dan aturan korelasi belum membedakan cookie infrastruktur dari cookie sesi tanpa `HttpOnly`.
- **Pelajaran:** Redaksi `Set-Cookie` wajib struktural untuk seluruh nama cookie, pemeriksaan RFC 9116 `security.txt` wajib menolak HTML & memverifikasi `Contact:`, serta korelasi cookie harus membedakan cookie infrastruktur vs autentikasi.
- **Perbaikan Diterapkan:** Redaksi struktural seluruh `Set-Cookie` + pengukuran `duration_ms` real + guard soft-200 `security.txt` di `src/aegis/auditors/deep_website.py`, kalibrasi `CORR-01-CSP-COOKIE` di `src/aegis/intelligence/correlation.py`, serta pembedaan narasi DMARC `missing` vs `p=none` di `src/aegis/intelligence/business_explainer.py`.
- **Test Case Terkait:** `tests/test_v5_intelligence_qa_and_reports.py`

## LL-010 — Continuous Intelligence Membutuhkan Memori Epistemik, Deteksi Konflik Antar-Agent, Auto-Regression & Governance Perubahan Kode
- **Tanggal:** 2026-11-26
- **Kategori:** `CONTINUOUS_INTELLIGENCE_AND_SELF_EVOLUTION`
- **Observasi:** Audit mendalam terhadap AEGIS V5 menunjukkan 5 celah pembelajaran sejati: (1) memori SQLite belum memisahkan fakta terverifikasi dari hipotesis/kesalahan (`epistemic_status`), (2) `BaseAgent` bersifat satu-kali jalan tanpa recall memori & self-evaluation loop, (3) `proposed_test_case` hanya teks tanpa sintesis & eksekusi `pytest` otomatis, (4) belum ada engine formal untuk mendeteksi ketidaksepakatan antar-agent & halusinasi lintas-stack, dan (5) belum ada gerbang tata kelola perubahan kode AI berjenjang risiko + rollback.
- **Akar Penyebab:** Fokus V2–V5 masih pada kapabilitas deteksi, pelaporan, dan QA pasca-eksekusi, belum pada siklus pembelajaran epistemik dan tata kelola self-evolution tertutup.
- **Pelajaran:** Pembelajaran berkelanjutan yang dapat dipercaya wajib memisahkan status epistemik memori, menguji ulang setiap kelas kesalahan via regression test otomatis, menampakkan konflik antar-agent secara eksplisit, dan mengunci komponen keamanan kritis (`scope_guardian.py`) dengan persetujuan manusia wajib.
- **Perbaikan Diterapkan:** Diimplementasikan Epistemic Memory Governance (`store.py`), Bounded Agentic Loop (`base.py`), `AutoRegressionTestSynthesizer` (`regression_gen.py`), `MultiAgentConsensusEngine` (`consensus.py`), 14-Check QA Gate (`report_qa.py`), dan `SafeChangeGovernanceEngine` (`change_gate.py`) dengan verifikasi benchmark V5 vs V6.
- **Test Case Terkait:** `tests/test_v6_continuous_intelligence.py`

## LL-011 — Bukti Adaptasi Lintas-Sesi Nyata, Bug Substring `AGPL` vs `GPL`, Drift Referensi `LL-001`, dan Anti-Echo-Chamber Consensus (V7)
- **Tanggal:** 2026-11-26
- **Kategori:** `ADAPTIVE_LEARNING_AND_VERIFICATION_INTEGRITY`
- **Observasi:** Audit mendalam terhadap AEGIS V6 & eksekusi perdana Laboratorium V7 membongkar 4 cacat nyata: (1) `_recalled_memory` yang ditarik oleh `BaseAgent.run()` tidak pernah dibaca atau diterapkan oleh `RemediationAgent`, sehingga adaptasi lintas-sesi di V6 bernilai 0%; (2) `MultiAgentConsensusEngine` masih menghitung kesepakatan antar-agent tanpa bukti independen sebagai `agreement` serta tidak menangkap `UNVERIFIED_CONSENSUS` saat temuan diturunkan lebih dulu di tahap validasi; (3) `AntiRecurringErrorVerifier.audit_historical_lessons()` menemukan referensi test usang pada `LL-001` (`tests/test_supply_chain_and_registry.py` yang tidak ada di disk); dan (4) `MultiAgentCognitiveEvaluator` menangkap bug kebijakan lisensi lama di `RepositoryAdaptationAgent`: pemeriksaan `"GPL" in "AGPL-3.0"` bernilai `True` lebih dulu daripada pemeriksaan `"AGPL"`, sehingga lisensi `AGPL-3.0` keliru diklasifikasikan sebagai `CLI_SUBPROCESS_ISOLATED` alih-alih `QUARANTINE_DO_NOT_INTEGRATE`!
- **Akar Penyebab:** Recall memori belum terhubung ke mesin strategi remediasi, urutan pencocokan substring lisensi menaruh `GPL` sebelum `AGPL`, dan verifikasi error V6 hanya mengecek Green pass tanpa bukti Red gagal pada bug lama.
- **Pelajaran:** Pembelajaran adaptif harus dibuktikan melalui peningkatan akurasi terukur setelah cold-restart pada target unseen, setiap error harus melewati bukti Red→Green→No-Regression, konsensus tanpa bukti independen wajib ditolak, dan evaluasi empiris seluruh agent mampu membongkar bug tersembunyi di agent yang jarang dipanggil.
- **Perbaikan Diterapkan:** Memori 8 lapis + `memory_history` + rollback/expiry (`store.py`), `LearningIntegrityEngine` anti-OWASP ASI06 (`integrity.py`), recall & eksekusi `AdaptiveStrategyRule` di `RemediationAgent` (`remediation.py`, `catalog.py`), penolakan `UNVERIFIED_CONSENSUS` (`consensus.py`), perbaikan urutan cek `AGPL`/`SSPL` sebelum `GPL` di `RepositoryAdaptationAgent`, perbaikan referensi test `LL-001`, `AntiRecurringErrorVerifier` 8-langkah (`anti_repeat.py`), `MultiAgentCognitiveEvaluator` (`agent_evaluator.py`), serta `V7IndependentBenchmarkLab` (`v7_lab.py`).
- **Test Case Terkait:** `tests/test_v7_adaptive_learning_and_lab.py`

## LL-012 — Penuntasan 4 Keterbatasan Jujur V7: 0 Agent Underutilized, Kontradiksi Semantik Lintas-Topik, Auto-Strategy Distillation & Mode C/D Mendalam (V8)
- **Tanggal:** 2026-11-29
- **Kategori:** `ARCHITECTURAL_COMPLETENESS_AND_CAPABILITY_UPGRADE`
- **Observasi:** Laporan kejujuran V7 mencatat 4 keterbatasan sisa: (1) 4 agent (`master_orchestrator`, `autonomous_research`, `repository_adaptation`, `tool_builder`) berstatus `UNDERUTILIZED_OVERLAP`, (2) deteksi kontradiksi di `LearningIntegrityEngine` masih terbatas pada 7 pasangan string statis di topik yang sama, (3) wawasan dari Host-AI Parallel Takeover belum terdistilasi otomatis menjadi `AdaptiveStrategyRule` permanen untuk mode offline Tier 0, dan (4) pemeriksaan Mode C aktif & Mode D backend (SQLi/Deserialization/IDOR/JS-TS) belum tersedia saat kontrak atau akses kode diberikan.
- **Akar Penyebab:** Prioritas V7 difokuskan pada fondasi memori 8 lapis dan laboratorium held-out; pendalaman 4 agent sekunder, NLP polaritas/negasi, distilasi strategi, dan auditor Mode C/D belum dibangun.
- **Pelajaran:** Setiap keterbatasan arsitektur yang diakui secara jujur harus ditutup secara bertahap dengan tetap menghormati batas legal Scope Guardian (fail-closed tanpa kontrak Mode C) dan standar 0 false positive pada berkas kode aman.
- **Perbaikan Diterapkan:** Penguatan seluruh 4 agent (`catalog.py`, `engine.py`, `agent_evaluator.py` → 0 `UNDERUTILIZED_OVERLAP`), analyzer polaritas + negasi + batas numerik lintas-topik (`integrity.py`), `AutoStrategyDistiller` + `HybridReasoningEngine` (`reasoning_engine.py`, `host_bridge.py`, CLI `aegis learn-strategy`), serta `AuthorizedActiveAuditor` Mode C (`authorized_active.py`) + SAST Mode D SQLi/Deserialization/IDOR/JS-TS (`local_sast.py`, `coverage.py`).
- **Test Case Terkait:** `tests/test_v8_limitations_resolved.py`

## LL-013 — Arsitektur URL-First Black-Box Membongkar Kelemahan Sub-Halaman, JS Bundle, Source Map, Stack Trace A10:2025 & Dangling CNAME Tanpa Akses Internal (V9)
- **Tanggal:** 2026-11-29
- **Kategori:** `URL_FIRST_BLACKBOX_POSTURE_AND_ANTI_FABRICATION`
- **Observasi:** Pada praktik layanan klien nyata, klien umumnya hanya memberikan alamat/URL website tanpa source code, SSH, database, maupun akun admin. Sebelum V9, pemeriksaan URL-only hanya mengecek 1 halaman root `/` sehingga melewatkan kelemahan yang bersembunyi di `/login`, `/checkout`, berkas JS bundle publik (kredensial bocor, `.js.map` source map, konfigurasi BaaS, token `localStorage`, library EOL), halaman error 404/500 (OWASP A10:2025), SPF >10 lookup RFC 7208, serta dangling CNAME subdomain takeover. Selain itu, QA Gate belum secara eksplisit mencegah fabrikasi nama berkas internal/tabel database pada mode black-box.
- **Akar Penyebab:** Mode B sebelumnya dirancang untuk 1 permintaan HTML tunggal dan belum menggabungkan inspeksi aset JS/sourcemap/sub-halaman same-origin serta gerbang QA anti-fabrikasi internal.
- **Pelajaran:** Pendekatan URL-First yang unggul harus memaksimalkan bukti publik yang sah lintas halaman & aset browser, sambil mengunci setiap temuan dengan jawaban eksplisit atas batas ketidakpastian eksternal dan gerbang QA-15 anti-fabrikasi.
- **Perbaikan Diterapkan:** Dibangun `PassiveUrlCrawler` (`url_crawler.py`), `PublicJsSurfaceAnalyzer` (`js_surface.py`), perluasan DNS EASM (`passive_intel.py`: SPF >10 lookup, MTA-STS, TLS-RPT, DNSSEC, dangling CNAME), penguatan 8 pertanyaan akar penyebab + `external_verification_boundary` (`root_cause.py`, `generator.py`), 15-Check QA Gate `QA-15-ANTI-BACKEND-FABRICATION` (`report_qa.py`), serta `V9UrlFirstBenchmarkLab` (`v9_url_lab.py`, CLI `aegis benchmark-v9`).
- **Test Case Terkait:** `tests/test_v9_url_first_blackbox.py`

## LL-014 — Audit Jujur V9 Membongkar 5 Cacat Nyata: 1-Hop Crawler, Silent URL Drops, Urutan Orkestrasi, Dead Research Output, dan Rate-Limit Crash (V10)
- **Tanggal:** 2026-11-29
- **Kategori:** `CRAWL_COMPLETENESS_ORCHESTRATION_AND_RESILIENCE`
- **Observasi:** Audit kritis kode sumber V9 (`6b34cd2`) menemukan 5 cacat implementasi nyata yang sebelumnya tersembunyi di balik benchmark 3-halaman: (1) `url_crawler.py` hardcoded `max_pages=8`, hanya 1-hop (membuang seluruh link sub-halaman!), dan mengabaikan `<sitemapindex>` serta `robots.txt`; (2) URL yang mengembalikan `401`/`403`/`404`/`500`/timeout/cross-origin/terpotong-budget dibuang diam-diam dengan `continue` tanpa dicatat ke laporan; (3) di `engine.py`, `master_orchestrator` dipanggil *setelah* `security_audit` selesai dan hasil `autonomous_research` tidak pernah diteruskan ke agent hilir; (4) belum ada pemisahan eksplisit 3 tingkat kepastian akar penyebab (`PROVEN_OBSERVABLE` vs `INDICATIVE_HYPOTHESIS` vs `UNKNOWABLE_EXTERNALLY`) maupun kesadaran kelengkapan (`CompletenessAssessment`); dan (5) pengujian V10 mengungkap bahwa batas rate-limit Scope Guardian di tengah crawl sebelumnya membatalkan seluruh `SecurityAuditAgent` dan membuang halaman yang sudah diperiksa.
- **Akar Penyebab:** Desain awal V9 berfokus pada bukti cepat 1-hop 3-halaman dan belum memodelkan graf URL penuh, ketahanan rate-limit parsial, maupun aliran data riil antar-agent pada `run_website_intelligence()`.
- **Pelajaran:** Benchmark yang terlalu sederhana (3 halaman) memberi rasa aman palsu. Evaluasi harus selalu memakai situs kompleks multi-kedalaman dengan jebakan pagination, auth wall, error 500, header drift, dan keterbatasan budget; rate limit tidak boleh membuang bukti yang sudah dikumpulkan melainkan menghentikan crawl secara elegan dan mencatat sisa URL secara transparan.
- **Perbaikan Diterapkan:** Multi-Depth Priority BFS Crawler (`max_pages=30`, `max_depth=3`, `max_per_route_pattern=3`), Complete `UrlCoverageLedger` (7 status), `CompletenessAssessment` (termasuk deteksi thin SPA shell & pemberhentian halus saat rate-limit), `WEB-CONFIG-HEADER-DRIFT`, `ComponentRelation` graph, 3-Tier `RootCauseCertainty`, `CORR-08`/`09`/`10`, perbaikan urutan `master_orchestrator` pre-audit + wiring `research_brief` ke `root_cause_analysis`/`remediation`, `QA-16-COMPLETENESS-HONESTY`, serta `V10ComplexWebsiteBenchmarkLab` (37 URL terdeteksi).
- **Test Case Terkait:** `tests/test_v10_full_surface_and_honesty.py`

## LL-015 — Evaluasi Kognitif Jujur: Mengubah 16 Fungsi Deterministik + Overlay Kosmetik Menjadi Arsitektur CoALA Neuro-Simbolik Sejati (V11)
- **Tanggal:** 2026-12-06
- **Kategori:** `COGNITIVE_ARCHITECTURE_CLOSED_LOOP_AND_HONESTY`
- **Observasi:** Audit kritis terhadap arsitektur kognitif V10 membongkar 5 kenyataan mendasar: (1) seluruh 16/16 agent masih menyetel `preferred_tier = TIER_0_DETERMINISTIC` tanpa penalaran adaptif; (2) `BaseAgent.run()` mengisi `_recalled_memory` dan `_self_eval_feedback`, tetapi **0/16 agent membacanya**, membuat Pass 2 menjadi kode mati; (3) `MasterOrchestratorAgent` bersifat satu-arah (one-shot DAG list statis) tanpa evaluasi pasca-audit; (4) `HostAiParallelBridge` hanya menempelkan catatan laporan tanpa mengintervensi Working Memory, validasi, maupun penyimpanan prinsip lintas-stack; dan (5) selama uji V11, self-audit `Bandit B112` menangkap 3 pola `try ... except Exception: continue` baru (yang juga berisiko menekan `ScopeViolationError` di Round 2) serta bug SQLite `context_json` vs `context` pada pencarian memori analogis.
- **Akar Penyebab:** Lapisan memori dan loop self-evaluation V6–V10 dibangun di `BaseAgent`, namun sebagian besar implementasi konkret agent di `catalog.py` dan `host_bridge.py` belum mengonsumsi sinyal umpan balik atau menyimpan kasus prinsip abstrak.
- **Pelajaran:** Kecerdasan agentic AI tidak diukur dari label "AI Agent" atau jumlah regex, melainkan dari **closed-loop OODA adaptation**, **working-memory belief revision** saat self-evaluation menemukan kontradiksi, **transfer prinsip lintas teknologi unseen**, dan **kejujuran taksonomi** (mana komponen deterministic guard, mana CoALA symbolic loop, dan apakah LLM benar-benar dipanggil atau tidak).
- **Perbaikan Diterapkan:** Dibangun `AnalogicalReasoningEngine` (`analogical_memory.py` + `list_verified_by_topic_prefix()` di `store.py`), `CognitiveWorkingMemoryEngine` + `derive_dynamic_attack_paths` + `infer_business_materiality` (`cognitive_core.py`), Closed-Loop Round-2 OODA di `MasterOrchestratorAgent` + `DeepWebsiteAnalyzer.probe_adaptive_followups()`, Pass 1→2 contradiction belief revision di `FindingValidationAgent`, taksonomi eksplisit `CognitiveArchitectureMode`, integrasi Working Memory & tantangan validasi di `HostAiParallelBridge`, `QA-17-COGNITIVE-HONESTY-AND-CONTRADICTION` (`report_qa.py`), perbaikan `Bandit B112`, serta `V11CognitiveAblationLab` (`v11_cognitive_lab.py`).
- **Test Case Terkait:** `tests/test_v11_cognitive_architecture.py`
