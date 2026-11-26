"""AEGIS V4 5-Layer Remediation Intelligence Engine.

Produces actionable, evidence-specific remediation across all 5 V4 layers:
1. Immediate Mitigation
2. Permanent Remediation
3. Defense in Depth
4. Monitoring and Detection
5. Regression Prevention
Plus defensive code/config guidance, verification criteria, residual risk, and references.
"""

from __future__ import annotations

from aegis.models import AegisFinding, RemediationGuidance

REMEDIATION_TEMPLATES: dict[str, dict[str, str]] = {
    "CWE-693": {
        "immediate": "Tambahkan header `Content-Security-Policy-Report-Only` pada reverse proxy/CDN untuk memetakan sumber aset sah tanpa memutus tampilan produksi.",
        "permanent": "Aktifkan `Content-Security-Policy` dalam mode enforcing menggunakan cryptographic `nonce` atau hash SHA-256 pada skrip resmi, tanpa `'unsafe-inline'` atau `'unsafe-eval'`.",
        "defense": "Kombinasikan dengan output encoding kontekstual di template engine, Trusted Types (browser modern), dan cookie `HttpOnly`.",
        "monitoring": "Arahkan direktif `report-to` / `report-uri` ke endpoint kolektor log keamanan dan pantau lonjakan pelanggaran CSP.",
        "regression": "Tambahkan automated integration test di CI yang memverifikasi header CSP hadir dan menolak `'unsafe-inline'`/`'unsafe-eval'`.",
        "code": "Nginx: `add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'nonce-$request_id'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';\" always;`",
        "verify": "Permintaan GET pasif mengembalikan header `Content-Security-Policy` enforcing tanpa `'unsafe-inline'`, `'unsafe-eval'`, atau wildcard `*`.",
        "residual": "Rendah setelah CSP enforcing aktif dan sanitasi output di sisi aplikasi terverifikasi.",
    },
    "CWE-1021": {
        "immediate": "Tambahkan header `X-Frame-Options: DENY` (atau `SAMEORIGIN` jika iframe internal diperlukan) pada level reverse proxy/CDN.",
        "permanent": "Konfigurasikan direktif `frame-ancestors 'none'` (atau daftar origin eksplisit) di dalam header `Content-Security-Policy` pada seluruh respons HTML.",
        "defense": "Aktifkan atribut cookie `SameSite=Lax` atau `Strict` dan verifikasi ulang aksi sensitif (re-auth / confirmation).",
        "monitoring": "Catat pelanggaran CSP `frame-ancestors` melalui CSP reporting endpoint.",
        "regression": "Tambahkan tes otomatis di pipeline CI/CD untuk memastikan setiap rute HTML menyertakan `frame-ancestors` / `X-Frame-Options`.",
        "code": "Nginx: `add_header X-Frame-Options \"DENY\" always;` dan `frame-ancestors 'none'` di CSP.",
        "verify": "Header `X-Frame-Options: DENY` dan/atau `CSP frame-ancestors 'none'` terdeteksi pada seluruh halaman publik & terautentikasi.",
        "residual": "Sangat rendah setelah kedua header diterapkan konsisten.",
    },
    "CWE-614": {
        "immediate": "Aktifkan flag `HttpOnly; Secure; SameSite=Lax` pada konfigurasi session middleware aplikasi/proxy.",
        "permanent": "Standarisasi penerbitan seluruh cookie sesi & autentikasi melalui konfigurasi terpusat dengan prefix `__Host-` jika memungkinkan, rotasi session ID saat login, dan idle/absolute timeout.",
        "defense": "Terapkan CSP ketat, validasi CSRF token untuk operasi mutasi, dan pengikatan metadata sesi secara wajar.",
        "monitoring": "Pantau anomali penggunaan sesi (perubahan ASN/geo mendadak atau replay token) di log autentikasi.",
        "regression": "Tambahkan security test otomatis yang memeriksa setiap header `Set-Cookie` pada respons login/aplikasi wajib memiliki `HttpOnly`, `Secure`, dan `SameSite`.",
        "code": "Express/Node: `cookie: { httpOnly: true, secure: true, sameSite: 'lax' }` | FastAPI/Python: `response.set_cookie(..., httponly=True, secure=True, samesite='lax')`",
        "verify": "Seluruh header `Set-Cookie` sensitif memuat atribut `HttpOnly`, `Secure`, dan `SameSite` tanpa pengecualian.",
        "residual": "Rendah apabila dikombinasikan dengan HTTPS penuh dan rotasi sesi pasca-login.",
    },
    "CWE-319": {
        "immediate": "Aktifkan redirect paksa HTTP (port 80) -> HTTPS (port 443) di reverse proxy/CDN dan ganti referensi aset `http://` menjadi `https://`.",
        "permanent": "Terapkan TLS 1.2/1.3 murni di seluruh endpoint, aktifkan `Strict-Transport-Security: max-age=31536000; includeSubDomains`, dan pastikan seluruh API/form hanya berjalan di HTTPS.",
        "defense": "Tambahkan direktif CSP `upgrade-insecure-requests` dan pertimbangkan HSTS Preload setelah seluruh subdomain siap HTTPS.",
        "monitoring": "Aktifkan alert otomatis untuk masa berlaku sertifikat TLS (< 30 hari) dan deteksi traffic plaintext tak terduga di edge.",
        "regression": "Tambahkan pemeriksaan otomatis di CI/staging yang memastikan `http://` merespons 301/308 ke `https://` dan header HSTS hadir.",
        "code": "Nginx: `return 301 https://$host$request_uri;` + `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;`",
        "verify": "HTTP port 80 mengalihkan 301/308 ke HTTPS, header HSTS memiliki `max-age >= 31536000`, dan 0 referensi mixed-content `http://`.",
        "residual": "Sangat rendah setelah HSTS dan HTTPS-only terverifikasi pada seluruh host.",
    },
    "CWE-290": {
        "immediate": "Publikasikan record DNS SPF yang hanya mencantumkan pengirim email sah dan record `_dmarc` minimal `v=DMARC1; p=none; rua=mailto:dmarc@<domain>` untuk mulai memantau.",
        "permanent": "Aktifkan penandatanganan DKIM untuk setiap layanan pengirim, kunci SPF ke `~all`/`-all`, dan tingkatkan kebijakan DMARC ke `p=quarantine` lalu `p=reject`.",
        "defense": "Aktifkan BIMI/MTA-STS dan tinjau rutin daftar layanan pihak ketiga yang diizinkan mengirim email atas nama domain.",
        "monitoring": "Kumpulkan dan audit laporan agregat DMARC (RUA) mingguan untuk mendeteksi percobaan spoofing domain.",
        "regression": "Tambahkan pemeriksaan DNS posture berkala (AEGIS Mode A) untuk mendeteksi perubahan tidak sah pada record SPF/DMARC/CAA.",
        "code": "DNS TXT `@`: `v=spf1 include:_spf.google.com -all` | DNS TXT `_dmarc`: `v=DMARC1; p=quarantine; pct=100; rua=mailto:security@domain.tld`",
        "verify": "Kueri DNS publik menunjukkan SPF tanpa `+all` dan DMARC dengan kebijakan `p=quarantine` atau `p=reject`.",
        "residual": "Rendah terhadap pemalsuan domain utama (tetap waspadai domain lookalike/typosquatting terpisah).",
    },
    "CWE-798": {
        "immediate": "Segera cabut (revoke) dan rotasi kredensial yang terpapar, serta audit log akses layanan terkait untuk memastikan tidak ada penggunaan tak sah.",
        "permanent": "Pindahkan seluruh secret ke Secret Manager (Vault / AWS Secrets Manager / GCP Secret Manager / GitHub Secrets) dan injeksikan melalui environment runtime.",
        "defense": "Terapkan prinsip least-privilege & masa berlaku pendek (short-lived OIDC/IAM tokens) agar dampak kebocoran minimal.",
        "monitoring": "Aktifkan alert pemakaian kredensial anomali serta secret scanning otomatis pada seluruh repositori Git.",
        "regression": "Pasang pre-commit hook & CI gate `gitleaks` agar commit berisi secret otomatis ditolak sebelum merge.",
        "code": "Python: `api_key = os.environ['SERVICE_API_KEY']` (hapus literal secret dari kode & bersihkan riwayat Git jika sudah ter-push).",
        "verify": "Pemindaian ulang Gitleaks + AEGIS SAST menghasilkan 0 temuan secret dan kredensial lama terbukti sudah nonaktif.",
        "residual": "Rendah setelah rotasi selesai dan riwayat repositori dibersihkan.",
    },
    "CWE-78": {
        "immediate": "Batasi input yang mencapai pemanggilan proses eksternal menggunakan allowlist karakter/nilai ketat.",
        "permanent": "Ganti seluruh pemanggilan `subprocess(..., shell=True)` menjadi daftar argumen eksplisit dengan `shell=False`, atau gunakan library Python native tanpa memanggil proses OS.",
        "defense": "Jalankan proses aplikasi dengan akun OS non-root, filesystem read-only, dan pembatasan syscall/sandbox.",
        "monitoring": "Catat eksekusi proses anak (child process audit) dan beri alert bila proses web memicu shell tak terduga.",
        "regression": "Aktifkan `bandit` (aturan B602) dan AEGIS SAST sebagai wajib-lulus (blocking check) di CI/CD.",
        "code": "Python: `subprocess.run(['tool', '--flag', validated_arg], shell=False, check=True, timeout=30)`",
        "verify": "SAST ulang + Bandit B602 mengembalikan 0 temuan dan unit test memverifikasi argumen karakter khusus tidak dieksekusi sebagai shell.",
        "residual": "Sangat rendah setelah `shell=True` dihilangkan sepenuhnya.",
    },
    "CWE-306": {
        "immediate": "Pasang proteksi autentikasi pada API Gateway / reverse proxy untuk memblokir akses anonim ke endpoint sensitif/mutasi.",
        "permanent": "Terapkan middleware autentikasi & otorisasi berbasis peran/kepemilikan objek (RBAC/BOLA check) di backend serta deklarasikan `security` secara eksplisit di OpenAPI.",
        "defense": "Terapkan default-deny authorization policy sehingga setiap rute baru otomatis memerlukan autentikasi kecuali ditandai publik secara sadar.",
        "monitoring": "Pantau lonjakan HTTP 401/403 dan panggilan ke endpoint admin/mutasi pada log akses API.",
        "regression": "Tambahkan integration test yang memastikan permintaan tanpa token ke endpoint mutasi wajib mengembalikan HTTP 401/403, plus linting OpenAPI di CI.",
        "code": "OpenAPI 3.x: deklarasikan `security: [{ bearerAuth: [] }]` global dan enforce dependency auth di setiap route handler backend.",
        "verify": "OpenAPI linter mengembalikan 0 endpoint mutasi tanpa auth dan integration test staging mengonfirmasi HTTP 401 tanpa kredensial.",
        "residual": "Rendah apabila otorisasi level objek (BOLA/IDOR) juga ikut diuji pada Mode C/D.",
    },
}


class RemediationIntelligenceEngine:
    """Builds specific, 5-layer V4 remediation plans for every security finding."""

    def enrich(self, findings: list[AegisFinding]) -> list[AegisFinding]:
        out: list[AegisFinding] = []
        for f in findings:
            tpl = REMEDIATION_TEMPLATES.get(f.cwe_id or "")
            if tpl:
                layers = RemediationGuidance(
                    immediate_mitigation=tpl["immediate"],
                    permanent_remediation=tpl["permanent"],
                    defense_in_depth=tpl["defense"],
                    monitoring_and_detection=tpl["monitoring"],
                    regression_prevention=tpl["regression"],
                    defensive_code_guidance=tpl["code"],
                    verification_criteria=tpl["verify"],
                    residual_risk=tpl["residual"],
                    official_references=list(f.official_references),
                )
            else:
                layers = RemediationGuidance(
                    immediate_mitigation=f"Terapkan pembatasan konfigurasi sementara pada `{f.affected_component}` untuk menurunkan paparan risiko.",
                    permanent_remediation=f.remediation,
                    defense_in_depth="Lengkapi dengan prinsip least-privilege, validasi sisi server, dan segmentasi batas kepercayaan.",
                    monitoring_and_detection=f"Tambahkan pencatatan log dan alert anomali pada komponen `{f.affected_component}`.",
                    regression_prevention="Tambahkan automated security test pada pipeline CI/CD untuk memastikan konfigurasi tidak mengalami regresi.",
                    defensive_code_guidance=None,
                    verification_criteria=f.retest_plan,
                    residual_risk=f.residual_risk,
                    official_references=list(f.official_references),
                )
            out.append(
                f.model_copy(
                    update={
                        "remediation_layers": layers,
                        "remediation": layers.permanent_remediation,
                        "residual_risk": layers.residual_risk,
                    }
                )
            )
        return out
