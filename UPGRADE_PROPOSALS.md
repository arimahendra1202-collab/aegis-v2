# UPGRADE PROPOSALS — AEGIS V2

Setiap usulan peningkatan komponen, tool, skill, atau arsitektur wajib melalui evaluasi manfaat vs risiko, uji sandbox, benchmark komparatif, dan persetujuan operator sebelum diaktifkan di produksi.

---

## UP-001 — Integrasi Adapter CLI `osv-scanner v2.7.1`, `syft v1.57.2`, `gitleaks v8.30.1`, `bandit v1.9.4`, & `pip-audit v2.10.1`
- **Status:** `IMPLEMENTED & ACTIVE` (2026-11-26)
- **Komponen:** `src/aegis/auditors/external_adapters.py` + `src/aegis/auditors/sarif.py` (OASIS SARIF 2.1.0 Normalizer).
- **Verifikasi:** Binary Scoop terverifikasi SHA-256 (`osv-scanner 2.7.1`, `syft 1.57.2`, `gitleaks 8.30.1`), `bandit 1.9.4` & `pip-audit 2.10.1` via `uv`; seluruh adapter lulus `pytest` dengan `shell=False` dan redaksi secret otomatis.

## UP-002 — Integrasi `FastMCP v4.2.6` (Skills over MCP) & Privacy-Gated LLM Adapter
- **Status:** `IMPLEMENTED & ACTIVE` (2026-11-26)
- **Komponen:** `src/aegis/mcp_server.py` (`aegis mcp-serve`) + `src/aegis/routing/llm_adapter.py` (koneksi opsional ke `9router` lokal dengan Privacy Gate).
- **Verifikasi:** Tool MCP dan resource `skill://{name}/SKILL.md` teruji live via `fastmcp.Client`; skill yang belum berstatus `APPROVED`/`ACTIVE` otomatis diblokir.

## UP-003 — Penambahan `sqlite-vec v0.1.9` untuk Semantic Vector Memory
- **Status:** `IMPLEMENTED & ACTIVE` (2026-11-26)
- **Komponen:** `src/aegis/memory/store.py` (Hybrid FTS5 + `sqlite-vec` `vec0` dengan Reciprocal Rank Fusion & local deterministic embedding, 0 GPU).
- **Verifikasi:** Lulus uji `test_sqlite_vec_hybrid_semantic_memory` dan isolasi tenant klien tetap bersih 100%.

## UP-004 — Kalibrasi Sandbox pada OWASP Juice Shop `v20.4.0`
- **Status:** `READY_FOR_EXECUTION` (Target: Phase 7)
- **Target:** `docker-compose.sandbox.yml` (`bkimminich/juice-shop:v20.4.0`, MIT) terikat ketat pada `127.0.0.1:3000` dengan `mem_limit: 512m` + perintah `uv run aegis sandbox-audit http://127.0.0.1:3000/`.
- **Catatan Resource:** Jalankan Docker Desktop sementara hanya saat RAM bebas memadai (saat ini ~2,25 GB), lalu hentikan segera setelah kalibrasi selesai.
