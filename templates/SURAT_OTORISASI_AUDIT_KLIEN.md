# SURAT OTORISASI & ATURAN MAIN AUDIT KEAMANAN SIBER
## (Authorization Contract & Rules of Engagement — Paket Full-Scope / Powerful)

> **Catatan Penggunaan untuk Operator:**  
> Ganti bagian dalam tanda `[...]` sesuai data klien. Dokumen ini dapat dikirim dalam format PDF, Word/Google Docs, atau disetujui secara tertulis via Email resmi / WhatsApp bisnis klien sebelum Anda menyalakan mode aktif (`--active`) atau mengaudit source code (`--source`).

---

**Nomor Referensi Engagement:** `[eng-namaklien-2026-01]`  
**Tanggal Pengajuan:** `[DD Bulan YYYY]`  
**Klasifikasi Dokumen:** `CONFIDENTIAL (RAHASIA KLIEN)`

---

## 1. IDENTITAS PARA PIHAK

### Pihak Pertama (Pemilik Sistem / Pemberi Otorisasi — "Klien")
- **Nama Perusahaan / Organisasi:** `[PT / CV / Nama Usaha Klien]`
- **Nama Penanggung Jawab (PIC):** `[Nama Lengkap Pemilik / Direktur / CTO / CISO]`
- **Jabatan:** `[Owner / CTO / Head of IT]`
- **Email / WhatsApp Resmi:** `[email@domainklien.id / 08xx-xxxx-xxxx]`

### Pihak Kedua (Pelaksana Audit Keamanan Defensif — "Auditor")
- **Nama Pelaksana / Tim:** `[Nama Anda / Nama Konsultan]`
- **Platform Audit:** `PROJECT AEGIS V8 (Defensive Security Intelligence Platform)`
- **Email / WhatsApp Kontak:** `[email-anda@domain.id / 08xx-xxxx-xxxx]`

---

## 2. PERNYATAAN OTORISASI EKSPLISIT

Dengan menandatangani atau menyetujui dokumen ini secara tertulis (termasuk melalui balasan Email resmi atau WhatsApp bisnis yang mencantumkan Nomor Referensi Engagement), **Pihak Pertama** menyatakan bahwa:
1. Pihak Pertama adalah **pemilik sah** atau memiliki kewenangan hukum penuh atas seluruh domain, server, aplikasi, API, dan/atau repositori kode yang tercantum pada **Bagian 3**.
2. Pihak Pertama memberikan **izin resmi dan eksplisit** kepada Pihak Kedua untuk melakukan pemeriksaan keamanan defensif sesuai cakupan, metode, dan jendela waktu yang disepakati dalam dokumen ini.

---

## 3. RUANG LINGKUP TARGET (EXPLICIT SCOPE)

> **Penting:** Sistem AEGIS menegakkan allowlist ketat (**tanpa wildcard `*`**). Hanya target yang tertulis eksplisit di bawah ini yang akan disentuh.

| Jenis Target | Alamat / Lokasi Eksplisit | Lingkungan | Catatan Khusus |
|---|---|---|---|
| **Domain / Website Utama** | `[https://domainklien.id]` | `[Produksi / Staging]` | `[mis. termasuk www.domainklien.id]` |
| **API / Subdomain (Opsional)** | `[https://api.domainklien.id]` | `[Staging / Produksi]` | `[kosongkan jika tidak ada]` |
| **Endpoint Terbatas untuk Uji Akses Tanpa Token (Opsional)** | `[/api/admin/users, /dashboard/export]` | `[Staging / Produksi]` | `[diuji GET pasif tanpa kredensial]` |
| **Source Code / Repositori (Mode D — Opsional)** | `[Link Repo Read-Only / Arsip ZIP]` | `Lokal Terisolasi` | `[Python, Next.js, Node/Express, PHP, dll.]` |
| **Spesifikasi API (Mode D — Opsional)** | `[openapi.yaml / swagger.json]` | `Lokal Terisolasi` | `[untuk audit OWASP API Top 10]` |

### Target yang DIKECUALIKAN (Out-of-Scope — Dilarang Disentuh)
- `[mis. server pihak ketiga / payment gateway Midtrans/Xendit / subdomain mail.* / server produksi saat jam sibuk]`

---

## 4. PILIHAN PAKET & METODE PENGUJIAN YANG DIIZINKAN

Centang `[x]` pada mode yang disetujui oleh Klien:

- `[x]` **MODE A & B — Passive Intelligence & Deep Website Surface Analysis (Standar)**
  - Analisis DNS publik (SPF, DMARC, CAA), Certificate Transparency, TLS/HTTPS, HTTP security headers (CSP, HSTS, Clickjacking, XCTO, Referrer), atribut keamanan cookie, identifikasi tech stack, SRI skrip pihak ketiga, hygiene (`robots.txt`/`security.txt`), dan pemetaan risiko STRIDE + CVSS v3.1.
- `[x]` **MODE C — Authorized Non-Destructive Active Verification (Powerful)**
  - Verifikasi aktif aman dan non-destruktif terhadap:
    1. **CORS Dynamic Origin Reflection** + kombinasi `Allow-Credentials` (`CWE-942`).
    2. **Metode HTTP Berisiko** (`OPTIONS` / `TRACE`).
    3. **Eksposur Berkas/Endpoint Sensitif** (`/.env`, `/.git/HEAD`, `/actuator/health`, `/openapi.json`) dengan redaksi nilai rahasia otomatis.
    4. **Cache-Control Hygiene** pada rute akun/sensitif (`CWE-525`).
    5. **Verifikasi Akses Tanpa Autentikasi** pada endpoint terbatas yang dideklarasikan Klien (`CWE-306`).
- `[x]` **MODE D — Deep Source Code, API & Supply Chain Audit (Root Cause Level Kode)**
  - Audit statis lokal (SAST/SCA/Secret Hygiene) terhadap repositori kode & spesifikasi OpenAPI Klien:
    - Python AST (**SQL Injection `CWE-89`**, **Unsafe Deserialization `CWE-502`**, **Route Mutasi Tanpa AuthZ/IDOR `CWE-639`**, Command Injection `CWE-78`, Dynamic `eval`/`exec`, TLS `verify=False`, Bandit).
    - Frontend/Backend **JS/TS/React/Express** (DOM XSS `dangerouslySetInnerHTML`/`innerHTML`, `child_process.exec`, `eval`, Express route tanpa middleware auth).
    - Deteksi kredensial bocor (**Gitleaks** + Built-in Secret Scanner), audit kontrak **OpenAPI/Swagger**, serta SBOM & kepatuhan lisensi (**Syft** / **OSV**).

---

## 5. JENDELA WAKTU, BATAS LAJU & KONDISI BERHENTI OTOMATIS

- **Waktu Mulai (`valid_from`):** `[YYYY-MM-DD 00:00 WIB]`
- **Waktu Berakhir (`valid_until`):** `[YYYY-MM-DD 23:59 WIB]`
- **Batas Laju Permintaan (`max_requests_per_minute`):** Maksimal `[20]` permintaan/menit (sangat aman untuk server produksi maupun staging).
- **Stop Conditions Otomatis (Pengujian Dihentikan Seketika Jika):**
  1. Terjadi lonjakan respons `HTTP 5xx` pada server target.
  2. Server target mengembalikan pembatasan laju `HTTP 429 Too Many Requests` / blokir WAF berulang.
  3. Pihak Pertama meminta penghentian mendadak via Kontak Darurat (Pihak Kedua mengaktifkan `KILL_SWITCH` seketika).

---

## 6. JAMINAN KEAMANAN NON-DESTRUKTIF & LARANGAN KERAS

Pihak Kedua **menjamin sepenuhnya** bahwa selama pengujian berlangsung:
1. **TIDAK** melakukan serangan Denial-of-Service (DoS/DDoS), flooding, atau stress testing yang membebani server.
2. **TIDAK** melakukan perubahan, penghapusan, atau perusakan data produksi/database Klien.
3. **TIDAK** mengambil, menyimpan, atau menyebarkan data pribadi pelanggan/pengguna Klien.
4. **TIDAK** menjalankan payload eksploitasi destruktif, malware, backdoor, atau persistence.
5. Seluruh aksi tercatat otomatis dengan jejak audit integritas **SHA-256 hash chain** yang dapat diverifikasi.

---

## 7. KERAHASIAAN (NDA), PRIVASI & RETENSI DATA

1. Seluruh hasil temuan, bukti teknis, dan source code Klien bersifat **RAHASIA (`CONFIDENTIAL`)** dan hanya diserahkan kepada PIC resmi Pihak Pertama.
2. **Redaksi Otomatis:** Seluruh cookie sesi, API key, token Bearer, dan nilai `.env` yang tidak sengaja terlihat akan **otomatis disensor (`[REDACTED]`)** sebelum masuk ke laporan maupun log.
3. **Zero Kebocoran ke AI Eksternal:** Opsi pengiriman data ke LLM eksternal dinonaktifkan secara default (`allow_external_llm: false`); seluruh analisis inti berjalan 100% lokal di mesin terisolasi Pihak Kedua.
4. **Penghapusan Data (Retention SLA):** Seluruh data & salinan kode Klien di workspace terisolasi akan dihapus permanen maksimal **`[30]` hari** setelah laporan akhir diserahkan (atau lebih cepat atas permintaan tertulis Klien).

---

## 8. HASIL YANG DITERIMA KLIEN & KEJUJURAN CAKUPAN

Klien akan menerima **Paket Laporan Profesional (MD + HTML + PDF + JSON)** yang telah lolos **14-Check Independent QA Gate**:
1. **Report A — Laporan Pemilik Bisnis & Eksekutif:** Bahasa Indonesia sederhana, analogi sehari-hari, ringkasan risiko bisnis, diagram visual, dan daftar prioritas perbaikan.
2. **Report B — Laporan Teknis & Panduan Perbaikan Developer:** Bukti tersanitasi, skor & vektor **CVSS v3.1**, skenario ancaman defensif + Defense Mapping, kode perbaikan sesuai tech stack Klien, langkah rollback, dan **15-Domain Security Coverage Matrix** (memisahkan secara jujur area `ASSESSED` vs `NOT ASSESSED`).

> **Batasan Jujur:** Audit keamanan menggambarkan postur sistem pada jendela waktu pengujian dan hanya mencakup ruang lingkup yang disepakati pada Bagian 3 & 4. Area di luar izin atau tanpa akses kode/akun uji akan ditandai eksplisit sebagai `NOT ASSESSED`.

---

## 9. KONTAK DARURAT (EMERGENCY ESCALATION)

- **Kontak Darurat Klien (IT / DevOps):** `[Nama PIC IT]` — `[No. HP / WhatsApp 24 Jam]`
- **Kontak Darurat Auditor (Kill Switch):** `[Nama Anda]` — `[No. HP / WhatsApp]`

---

## 10. PERSETUJUAN & TANDA TANGAN

Disetujui pada tanggal: `[DD Bulan YYYY]`

| Pihak Pertama (Pemilik Sistem / Klien) | Pihak Kedua (Pelaksana Audit Keamanan) |
|---|---|
| | |
| *(Tanda tangan / Stempel / Persetujuan Email)* | *(Tanda tangan)* |
| **Nama:** `[Nama Penanggung Jawab Klien]` | **Nama:** `[Nama Anda]` |
| **Jabatan:** `[Jabatan]` | **Peran:** `Lead Defensive Security Auditor` |

---

## LAMPIRAN PRAKTIS — Template Pesan WhatsApp / Email untuk Klien

> *Halo Pak/Bu `[Nama Klien]`,*  
> *Untuk pengecekan keamanan mendalam (Full-Scope / Mode A+B+C+D) pada `[domainklien.id]`, sesuai standar profesional & keamanan hukum kami lampirkan **Surat Otorisasi & Aturan Main Audit (RoE)**.*  
> *Pengujian ini **100% aman & non-destruktif** (tanpa membebani server, tanpa mengubah data, dan seluruh data/kode klien dijaga kerahasiaannya serta dihapus otomatis setelah selesai).*  
> *Bapak/Ibu cukup membalas pesan/email ini dengan kalimat:*  
> **`"Saya [Nama & Jabatan] menyetujui Surat Otorisasi Audit nomor [eng-namaklien-2026-01] untuk target [domainklien.id] pada periode [tanggal]."`**  
> *(Jika ingin sekaligus audit kode/API hingga level SQLi & IDOR, silakan lampirkan juga akses read-only repo atau file `openapi.yaml`).*  
> *Begitu disetujui, kami langsung eksekusi dan kirimkan Laporan Bisnis + Laporan Teknis Developer dalam format PDF.*
