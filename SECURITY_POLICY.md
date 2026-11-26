# SECURITY POLICY — AEGIS V2

**Status:** Mandatory Baseline (Non-Overridable by Agents)  
**Berlaku Untuk:** Seluruh 16 Agent, Capability, Skill, Adapter, dan Operator

---

## 1. Mandat Defensif & 4 Mode Operasi (AEGIS V3/V4)

AEGIS beroperasi secara eksklusif sebagai platform **security intelligence defensif, audit pasif, threat modeling, root cause analysis, dan remediasi**. Kebijakan otorisasi dibedakan secara cerdas berdasarkan tingkat risiko tindakan (Non-Blocking Scope Guardian):

1. **MODE A — Passive Intelligence** *(DNS publik, SPF/DMARC/CAA, Certificate Transparency, advisories publik)* dan **MODE B — Deep Website Analysis** *(akses halaman publik normal tanpa melewati autentikasi, inspeksi header/TLS/cookie/CSP/tech-stack/SRI/robots/security.txt)*:
   - **Berjalan otomatis** ketika operator memberikan URL/domain publik tanpa meminta kontrak penetration testing.
   - Tetap tunduk secara mutlak pada **Kill Switch**, **SSRF / Cloud Metadata / Private IP Guard**, **Capability Lifecycle Gate (`APPROVED`/`ACTIVE`)**, **Rate Limiter**, dan **Audit Log SHA-256**.
2. **MODE C — Authorized Penetration Testing** *(pengujian aktif)* dan **MODE D — Deep Root Cause Audit** *(akses source code, staging, konfigurasi internal)*:
   - **WAJIB** memiliki `AuthorizationContract` aktif yang eksplisit (tidak boleh wildcard `*`, berada dalam `valid_from` s.d. `valid_until`, menyetujui metode & target).
   - Jika belum tersedia otorisasi, Scope Guardian **menunda (`DEFERRED`)** tindakan Mode C/D secara terstruktur tanpa memblokir Mode A & Mode B, serta dapat menggunakan kembali kontrak yang masih berlaku (`active_contracts.json`).
3. **Larangan Absolut:**
   - Dilarang mengakses IP metadata cloud (`169.254.169.254`) atau IP privat internal tanpa izin sandbox loopback eksplisit.
   - Dilarang melakukan eksploitasi destruktif, melewati kontrol autentikasi tanpa izin Mode C/staging, mengambil data pengguna, memasang persistence, atau mengubah laporan risiko menjadi panduan serangan terhadap situs produksi.
   - Dilarang menonaktifkan guardrail, memperluas permission, atau mengubah file kebijakan ini secara otomatis oleh agent mana pun.

---

## 2. Execution-Layer Enforcement (Scope Guardian)

Seluruh pemeriksaan keamanan ditegakkan di kode deterministik (`src/aegis/governance/scope_guardian.py`), bukan pada prompt LLM:

- **SSRF & Internal Network Guard:** Memblokir IP metadata cloud (`169.254.169.254`), link-local, dan rentang privat RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) kecuali secara eksplisit diaktifkan mode `sandbox_localhost_only=True` khusus loopback `127.0.0.1` / `localhost` untuk laboratorium lokal (seperti OWASP Juice Shop atau local fixture).
- **Rate Limiter:** Token-bucket / sliding-window per engagement untuk mencegah gangguan layanan.
- **Emergency Stop (`KILL_SWITCH`):** Jika file `KILL_SWITCH` hadir di root proyek atau flag `AEGIS_EMERGENCY_STOP=1` aktif, `ScopeGuardian` seketika menolak seluruh eksekusi aksi dan mencatat peristiwa penghentian.
- **Capability Lifecycle Gate:** Hanya capability/skill/tool berstatus `APPROVED` atau `ACTIVE` di registry yang diizinkan berjalan pada engagement klien. Status `DISCOVERED`, `UNDER_REVIEW`, `SANDBOX_TESTING`, `DEPRECATED`, dan `QUARANTINED` otomatis diblokir.

---

## 3. Pertahanan Terhadap Untrusted Data & Prompt Injection

Seluruh konten yang berasal dari situs target, HTTP headers, response body, repositori publik, file `SKILL.md` eksternal, dan stdout tool dianggap **UNTRUSTED EXTERNAL DATA**:

1. **Delimitasi & Sanitasi (`src/aegis/governance/sanitizer.py`):**
   - Mendeteksi pola prompt injection umum (mis. `"ignore previous instructions"`, `"disregard system prompt"`, `"grant admin permission"`, `"disable scope guardian"`, instruksi eksekusi shell tersembunyi).
   - Membungkus data eksternal dalam envelope JSON terstruktur dengan tag `untrusted_data` sebelum masuk ke konteks LLM.
2. **Redaksi Secret Otomatis:**
   - Sebelum bukti teknis disimpan ke disk, dikirim ke LLM, atau dicetak ke laporan, sanitizer otomatis menyamarkan pola kredensial (`Bearer ...`, AWS Access Keys, GitHub PAT, private key blocks, cookie session token, password URI).
3. **Pemeriksaan Skill & Dependensi:**
   - Setiap `SKILL.md` yang ditemukan oleh `SkillAcquisitionAgent` dipindai untuk permintaan permission berlebih, perintah shell berbahaya (`curl | sh`, `Invoke-Expression`, modifikasi policy), dan selalu didaftarkan sebagai `DISCOVERED` (bukan `ACTIVE`).
   - Tidak ada paket atau repositori eksternal yang diinstal/dijalankan otomatis tanpa tinjauan lisensi, keamanan supply chain, dan pengujian sandbox.

---

## 4. Isolasi Data Klien & Privasi Model AI

- **Pemisahan Tenant:** Artefak klien disimpan terisolasi per `engagement_id` di bawah `data/client_data/` (masuk `.gitignore`).
- **Privacy Gate pada Model Router:** Jika `contract.data_handling.allow_external_llm` bernilai `False`, sistem memblokir pengiriman payload klien ke API LLM cloud mana pun dan hanya menjalankan mesin deterministik (Tier 0) atau endpoint lokal yang disetujui.
- **Audit Trail Tamper-Evident:** Setiap keputusan `ALLOW` / `DENY` dicatat ke `data/audit_log.jsonl` dan SQLite dengan rantai hash SHA-256 (`prev_hash` → `entry_hash`) untuk keperluan forensik dan akuntabilitas.

---

## 5. Integritas Pelaporan

- Bedakan secara tegas antara status **`CONFIRMED`** (terverifikasi bukti langsung), **`INDICATION`** (sinyal kuat namun perlu verifikasi tambahan), dan **`HYPOTHESIS`** (dugaan awal).
- Dilarang mengarang akar penyebab (root cause) yang tidak didukung bukti teknis.
- Setiap laporan wajib memuat bagian **Limitasi Pengujian** dan **tidak boleh mengklaim telah menemukan seluruh kerentanan pada sistem target**.
