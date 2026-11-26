# UPGRADE PROPOSALS — AEGIS V2

Setiap usulan peningkatan komponen, tool, skill, atau arsitektur wajib melalui evaluasi manfaat vs risiko, uji sandbox, benchmark komparatif, dan persetujuan operator sebelum diaktifkan di produksi.

---

## UP-001 — Integrasi Adapter CLI `osv-scanner v2.7.1` & `syft v1.57.2`
- **Status:** `PROPOSED` (Target: Phase 5)
- **Komponen Saat Ini:** `cap.audit.supply_chain_sca` (parsing manifest langsung Python).
- **Kandidat Peningkatan:** `google/osv-scanner v2.7.1` (Apache-2.0, OpenSSF Scorecard **8.6/10**) + `anchore/syft v1.57.2` (Apache-2.0, Scorecard **8.9/10**).
- **Manfaat Terukur:** Mendukung dependensi transitif penuh dari lockfile (`uv.lock`, `package-lock.json`, `pnpm-lock.yaml`, `go.sum`) dan generasi SBOM CycloneDX resmi.
- **Risiko & Mitigasi:** Menambah 2 binary eksternal (~60 MB disk). Mitigasi: verifikasi SHA-256 release, jalankan via `subprocess(shell=False)` dengan timeout, rollback instan ke parser internal.
- **Kriteria Penerimaan:** Recall CVE transitif meningkat >40% pada repositori sampel tanpa kenaikan false positive.

## UP-002 — Integrasi `FastMCP v4.2.6` & `PydanticAI v2.75.0`
- **Status:** `PROPOSED` (Target: Phase 5)
- **Komponen Saat Ini:** Orchestrator Python async internal (`Tier 0` deterministik + router siap-ekstensi).
- **Kandidat Peningkatan:** `fastmcp v4.2.6` (Apache-2.0) untuk mengekspos capability & `SKILL.md` via protokol MCP (*Skills over MCP*), dan `pydantic-ai v2.75.0` (MIT) untuk reasoning terstruktur Tier 1/Tier 2 melalui `9router` / provider terotorisasi.
- **Manfaat Terukur:** Kompatibilitas langsung dengan ekosistem MCP (Antigravity, Claude Code, Playwright MCP, Chrome DevTools MCP) tanpa vendor lock-in.
- **Risiko & Mitigasi:** Potensi biaya token jika tidak dibatasi. Mitigasi: pertahankan Tier 0 deterministik sebagai default dan aktifkan Privacy Gate ketat.

## UP-003 — Penambahan `sqlite-vec v0.1.9` untuk Semantic Vector Memory
- **Status:** `PROPOSED` (Target: Phase 6)
- **Komponen Saat Ini:** SQLite WAL + FTS5 full-text search pada `data/aegis.db`.
- **Kandidat Peningkatan:** `sqlite-vec v0.1.9` (MIT/Apache-2.0).
- **Manfaat Terukur:** Pencarian kesamaan semantik pada `semantic_memory` & `lessons_learned` tanpa menambah server vector database (RAM tetap < 40 MB).
- **Risiko & Mitigasi:** Memerlukan model embedding ringan (CPU/API). Mitigasi: jadikan ekstensi opsional dengan fallback otomatis ke FTS5.

## UP-004 — Kalibrasi Sandbox pada OWASP Juice Shop `v20.4.0`
- **Status:** `PROPOSED` (Target: Phase 7)
- **Target:** `juice-shop/juice-shop v20.4.0` (MIT) dijalankan secara sementara di `127.0.0.1:3000`.
- **Manfaat Terukur:** Mengukur akurasi audit pasif (header, cookie, exposure) dan SAST/SCA pada aplikasi web dunia nyata yang disengaja rentan secara aman di lokal.
- **Risiko & Mitigasi:** Konsumsi RAM Docker Desktop ~1,5–2,5 GB. Mitigasi: aktifkan Docker hanya selama benchmark dan hentikan segera setelah selesai.
