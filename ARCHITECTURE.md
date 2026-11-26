# ARCHITECTURE — AEGIS V2
**Autonomous Self-Improving Multi-Agent Security Intelligence System**

---

## 1. Prinsip Desain Arsitektur

1. **Reuse-First & Modular Adapter Pattern:** Setiap scanner, model AI, registry, dan sumber discovery diisolasi di belakang antarmuka Python bertipe ketat (*Pydantic v2*). Komponen dapat diganti tanpa mengubah core.
2. **Execution-Layer Security Governance (Non-Bypassable):** Guardrail keamanan (allowlist, masa berlaku otorisasi, rate limit, blokir SSRF/private IP, emergency kill switch, status capability `ACTIVE`) ditegakkan secara deterministik di kode Python sebelum I/O terjadi—**tidak pernah hanya mengandalkan prompt LLM**.
3. **Hardware-Aware Lean Footprint (Windows 11, 15,4 GB RAM, 0,5 GB VRAM):**
   - Single-process async orchestrator (`asyncio` dengan concurrency semaphore).
   - Penyimpanan tunggal lokal **SQLite (WAL + FTS5 + opsional `sqlite-vec`)** — nol container database permanen.
   - **Deterministic-First (Tier 0):** Analisis statis, header pasif, TLS, OSV/KEV/EPSS, validasi schema dieksekusi dengan **0 token LLM**.
4. **Strict Data & Trust Boundary:**
   - Pengetahuan umum (`semantic`, `procedural`) dipisahkan total dari data rahasia klien (`data/client_data/<engagement_id>/`).
   - Seluruh output web, repositori, `SKILL.md`, dan hasil tool diperlakukan sebagai **Untrusted External Data** dan melewati `UntrustedDataSanitizer`.

---

## 2. Diagram Arsitektur Sistem

```mermaid
flowchart TD
    OP["Operator (Natural Language CLI / Chat)"] --> ORCH["1. Master Orchestrator Agent"]
    ORCH --> GOV["8. Authorization & Scope Guardian (Deterministic Execution Gate)"]
    ORCH --> ROUTER["Intelligent Model Router (Tier 0 / Tier 1 / Tier 2 + Privacy Gate)"]
    ORCH --> REG["Dynamic Registry Engine (CAPABILITY / SKILL / TOOL)"]

    subgraph DISCOVERY["Discovery, Acquisition & Supply Chain Layer"]
        RES["2. Autonomous Research Agent"]
        DISC["3. Autonomous Discovery Agent (PyPI/NPM/GitHub/MCP)"]
        SKILL["4. Skill Acquisition Agent (SKILL.md Inspector)"]
        ADAPT["5. Repository Adaptation Agent"]
        BUILD["6. Tool Builder Agent"]
        SUP["7. Supply Chain Security Agent (SBOM/OSV/Scorecard)"]
    end

    subgraph AUDIT["Defensive Security Audit & Analysis Pipeline"]
        AUD["9. Security Audit Agent (Passive Web/TLS/SAST/SCA)"]
        VAL["10. Finding Validation Agent (Dedup & Confidence)"]
        RCA["11. Root Cause Analysis Agent (CWE/ASVS 5.0)"]
        REM["12. Remediation Agent (Fix + Retest Plan)"]
        REP["16. Professional Reporting Agent (MD/JSON/HTML/PDF)"]
    end

    subgraph EVOLUTION["Evaluation, Memory & Continuous Evolution"]
        BENCH["13. Benchmark & Evaluation Agent"]
        LEARN["14. Continuous Learning Agent"]
        UPG["15. Continuous Upgrade Agent"]
        MEM[("5-Layer SQLite Memory + Hash-Chained Audit Log")]
    end

    GOV --> AUDIT
    GOV --> DISCOVERY
    AUDIT --> VAL --> RCA --> REM --> REP
    ORCH --> DISCOVERY
    ORCH --> AUDIT
    ORCH --> EVOLUTION
    EVOLUTION --> MEM
    AUDIT --> MEM
    REG --> GOV
```

---

## 3. Organisasi 16 Agent (Kontrak, Permission & Kriteria Keberhasilan)

Setiap agent mewarisi kelas dasar `BaseAgent` (`src/aegis/agents/base.py`) yang mewajibkan deklarasi permission eksplisit, input/output schema terstruktur, error handling, dan hook refleksi (`reflect()`).

| # | Agent ID & Peran | Permission Minimum | Tier Model Default | Output Terverifikasi | Kriteria Keberhasilan |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `master_orchestrator` | `orchestrate`, `read_registry` | Tier 0 / Tier 2 | `OrchestrationPlan`, `MissionSummary` | Memecah misi ke tugas paralel/sekuensial, wajib lewat Guardian. |
| 2 | `autonomous_research` | `net_public_research`, `read_memory` | Tier 0 / Tier 1 | `ResearchDossier` | Sumber terverifikasi, tanpa klaim yang dikarang. |
| 3 | `autonomous_discovery` | `net_public_registries`, `write_registry_discovered` | Tier 0 | `DiscoveryCandidate[]` | Mengambil versi, lisensi, dan aktivitas real dari PyPI/NPM/GitHub/Scorecard. |
| 4 | `skill_acquisition` | `read_skill_files`, `write_registry_discovered` | Tier 0 / Tier 1 | `SkillReviewReport` | Memvalidasi frontmatter `SKILL.md`, mendeteksi injeksi prompt, tidak pernah auto-approve. |
| 5 | `repository_adaptation` | `read_repo_local`, `propose_adapter` | Tier 1 / Tier 2 | `AdaptationSpec` | Mengutamakan wrapper/MCP dibanding fork penuh; menjaga attribution lisensi. |
| 6 | `tool_builder` | `propose_code_sandbox` | Tier 2 | `ToolPrototypeSpec` | Hanya aktif jika Gap Analysis membuktikan tidak ada kandidat reuse yang layak. |
| 7 | `supply_chain_security` | `read_manifests`, `net_vuln_intel` | Tier 0 | `SupplyChainAuditReport` | Memeriksa dependensi (OSV/KEV/EPSS), OpenSSF Scorecard, dan kepatuhan lisensi (blokir AGPL di core). |
| 8 | `scope_guardian` | `enforce_policy`, `write_audit_log` | **Tier 0 (100% Deterministik)** | `AuthorizationDecision` | Menolak target di luar allowlist, kontrak kadaluwarsa, private IP tidak sah, atau saat `KILL_SWITCH` aktif. |
| 9 | `security_audit` | `audit_passive_web`, `audit_tls`, `audit_sast` | Tier 0 | `RawFinding[]` | Hanya menjalankan metode yang diizinkan kontrak & capability berstatus `ACTIVE`. |
| 10 | `finding_validation` | `read_findings`, `sanitize_evidence` | Tier 0 / Tier 1 | `ValidatedFinding[]` | Memisahkan `CONFIRMED`, `INDICATION`, `HYPOTHESIS`; zero secret bocor pada evidence. |
| 11 | `root_cause_analysis` | `read_findings`, `read_knowledge` | Tier 0 / Tier 2 | `RootCauseRecord[]` | Pemetaan CWE & OWASP ASVS 5.0 berbasis bukti; menyatakan keterbatasan jika akses tidak cukup. |
| 12 | `remediation` | `read_findings`, `read_knowledge` | Tier 0 / Tier 2 | `RemediationPlan[]` | Rekomendasi perbaikan konkret, prioritas risiko, dan rencana retest yang dapat diuji. |
| 13 | `benchmark_evaluation` | `run_local_sandbox`, `write_metrics` | Tier 0 | `BenchmarkReport` | Mengukur precision, recall, false-positive rate, latency, dan estimasi memori secara objektif. |
| 14 | `continuous_learning` | `write_memory_lessons`, `propose_tests` | Tier 0 / Tier 1 | `LessonLearnedRecord` | Setiap error/FP menghasilkan klasifikasi error, akar penyebab, pelajaran, dan usulan test case. |
| 15 | `continuous_upgrade` | `read_registry`, `write_upgrade_proposal` | Tier 0 / Tier 1 | `UpgradeProposal[]` | Membandingkan versi/kandidat baru; dilarang mengganti produksi tanpa benchmark sandbox & persetujuan. |
| 16 | `professional_reporting` | `read_findings`, `write_reports` | Tier 0 / Tier 1 | File MD, JSON, HTML (Print-to-PDF) | Laporan aman untuk eksekutif & engineer, menyertakan limitasi pengujian secara jujur. |

---

## 4. Alur Penegakan 4 Mode Operasi & Non-Blocking Scope Guardian (AEGIS V3/V4)

```mermaid
flowchart TD
    OP["Operator (URL / Domain / Kontrak / Kode)"] --> GUARD["Non-Blocking Scope Guardian (Execution Layer)"]
    GUARD --> INV["Invarian Mutlak: Kill Switch + SSRF/IP Guard + Capability ACTIVE + Rate Limit + Audit SHA-256"]
    INV --> MA["MODE A: Passive Intelligence (Auto-Allowed: DNS/SPF/DMARC/CAA, crt.sh, Advisories)"]
    INV --> MB["MODE B: Deep Website Analysis (Auto-Allowed: Normal GET, TLS, CSP, Cookies, Tech Stack, SRI, Auth/Privacy)"]
    INV --> MC{"MODE C: Active Testing — Kontrak Aktif Valid?"}
    INV --> MD{"MODE D: Deep Root Cause — Akses Source/Config Sah?"}
    MC -- Tidak --> DEF["DEFERRED (Dicatat tanpa menghentikan Mode A/B)"]
    MC -- Ya --> ACT["Jalankan Sesuai RoE (Reusable Contract Cache)"]
    MD -- Tidak --> DEF
    MD -- Ya --> SRC["SAST + Bandit + Gitleaks + Syft + OSV + OpenAPI"]
    MA & MB & SRC --> V4["V4 Intelligence: Validation -> 12-Cat Root Cause + STRIDE Threat Model + Risk Correlation -> 5-Layer Remediation -> Patch Validation"]
    V4 --> REP["Dual Reports: Executive (Bisnis) + Technical (22 Atribut) — MD / JSON / HTML / PDF"]
```

---

## 5. Arsitektur 5 Lapisan Memori (SQLite WAL + FTS5)

Seluruh memori disimpan dalam database SQLite lokal (`data/aegis.db`) untuk efisiensi RAM (< 30 MB) dan portabilitas penuh:

1. **Short-Term Memory (`short_term_memory`):** Konteks misi aktif per sesi (TTL singkat, dibersihkan setelah misi selesai).
2. **Long-Term Memory (`long_term_memory`):** Fakta terverifikasi jangka panjang dengan skor kepercayaan (*confidence score*), sumber, dan versi.
3. **Episodic Memory (`episodic_memory`):** Riwayat eksekusi audit, insiden kegagalan tool, dan klasifikasi error beserta waktu eksekusi.
4. **Semantic Memory (`semantic_memory`):** Pengetahuan keamanan umum (OWASP ASVS 5.0, WSTG, CWE, CVE/KEV/EPSS cache, evaluasi repositori). **Bebas dari data klien.**
5. **Procedural Memory (`procedural_memory`):** Playbook audit, skill terverifikasi, pola remediasi, dan pelajaran (*lessons learned*).

**Isolasi Data Klien:** Data spesifik engagement (bukti temuan, laporan, konfigurasi target) disimpan terpisah di direktori `data/client_data/<engagement_id>/` dengan retensi eksplisit, dan **dilarang** masuk ke tabel `semantic_memory` umum.

---

## 6. Intelligent Hybrid Model Routing

```mermaid
flowchart LR
    REQ["Task Request + Confidentiality Level"] --> PRIV{"Data Klien Sensitif & allow_external_llm == false?"}
    REQ --> DET{"Bisa diselesaikan deterministik?"}
    DET -- Ya --> T0["Tier 0: Deterministic Engine (0 Token, 100% Lokal)"]
    DET -- Tidak --> PRIV
    PRIV -- Ya --> LOC["Local-Only Endpoint (9router/Ollama jika tersedia) atau Fallback Tier 0"]
    PRIV -- Tidak --> COMP{"Kompleksitas Tugas"}
    COMP -- Rutin/Ringkas --> T1["Tier 1: Fast/Light Model (Biaya Rendah)"]
    COMP -- Reasoning/Arsitektur --> T2["Tier 2: Frontier Reasoning Model"]
```

---

## 7. Standar Komunikasi & Integrasi MCP / Skills

- **Internal Agent Bus:** Objek Pydantic `AgentTask` dan `AgentResult` yang serializable ke JSON untuk checkpointing & audit trail.
- **External Tools:** Diintegrasikan melalui adapter CLI (`subprocess` dengan `shell=False`, timeout ketat, allowlist argumen) atau melalui **MCP (`FastMCP`)**.
- **Agent Skills:** Disimpan di `skills/<skill-name>/SKILL.md`, divalidasi oleh `SkillAcquisitionAgent`, dan hanya dapat diaktifkan jika statusnya `APPROVED`/`ACTIVE` di `SKILL_REGISTRY.json`.
