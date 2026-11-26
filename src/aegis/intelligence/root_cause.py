"""AEGIS V4 Deep Root Cause & Vulnerability Understanding Intelligence Engine."""

from __future__ import annotations

from aegis.models import AegisFinding, FindingStatus, RootCauseCategory

ROOT_CAUSE_KNOWLEDGE: dict[str, dict[str, object]] = {
    "CWE-693": {
        "category": RootCauseCategory.CONFIGURATION,
        "failed_control": "HTTP Browser Security Policy / Content-Security-Policy (CSP)",
        "problem": "Respons HTTP tidak menerapkan kebijakan pertahanan browser yang memadai terhadap eksekusi skrip tidak sah.",
        "scenario": "Jika terdapat celah injeksi markup/skrip di halaman mana pun, browser tidak memiliki kebijakan CSP untuk menahan eksekusi skrip atau eksfiltrasi data ke domain tak dikenal.",
        "user_impact": "Risiko pencurian sesi, manipulasi tampilan, atau pengalihan pengguna ke situs berbahaya.",
        "refs": [
            "https://owasp.org/www-project-application-security-verification-standard/",
            "https://cwe.mitre.org/data/definitions/693.html",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        ],
    },
    "CWE-1021": {
        "category": RootCauseCategory.CONFIGURATION,
        "failed_control": "UI Redress / Anti-Clickjacking Control (X-Frame-Options / CSP frame-ancestors)",
        "problem": "Website tidak membatasi domain eksternal untuk menyematkan halamannya ke dalam iframe.",
        "scenario": "Situs pihak ketiga secara konseptual dapat melapisi halaman aplikasi di dalam iframe transparan untuk memicu klik tidak disadari oleh pengguna yang sedang login.",
        "user_impact": "Pengguna dapat tanpa sadar melakukan perubahan pengaturan akun atau aksi sensitif.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/1021.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
        ],
    },
    "CWE-614": {
        "category": RootCauseCategory.AUTHENTICATION_DESIGN,
        "failed_control": "Secure Session Cookie Attributes (HttpOnly, Secure, SameSite)",
        "problem": "Cookie sesi atau aplikasi diterbitkan tanpa bendera proteksi browser yang lengkap.",
        "scenario": "Cookie tanpa HttpOnly dapat dibaca oleh JavaScript; tanpa Secure dapat terkirim melalui HTTP polos; tanpa SameSite dapat ikut terkirim dalam permintaan lintas situs.",
        "user_impact": "Meningkatkan risiko pembajakan sesi akun (session hijacking) atau CSRF.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/614.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        ],
    },
    "CWE-319": {
        "category": RootCauseCategory.DEPLOYMENT,
        "failed_control": "End-to-End Transport Encryption (HTTPS, HSTS, TLS 1.2+)",
        "problem": "Komunikasi atau aset masih diizinkan melalui saluran tidak terenkripsi (HTTP polos) atau tanpa kebijakan HSTS.",
        "scenario": "Pada jaringan publik (Wi-Fi terbuka/proxy tak tepercaya), lalu lintas HTTP polos dapat diamati atau dimodifikasi sebelum koneksi HTTPS terbentuk.",
        "user_impact": "Data formulir, kredensial, atau konten halaman pengguna berisiko disadap atau diubah.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/319.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "CWE-290": {
        "category": RootCauseCategory.IDENTITY_MANAGEMENT,
        "failed_control": "Domain Email Authentication Controls (SPF, DKIM, DMARC)",
        "problem": "Konfigurasi DNS domain tidak menegakkan otorisasi pengirim email secara ketat.",
        "scenario": "Pengirim tidak sah dapat memalsukan header pengirim email menggunakan domain organisasi untuk menipu pelanggan atau karyawan.",
        "user_impact": "Pengguna rentan menjadi korban email phishing yang tampak berasal dari domain resmi.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/290.html",
            "https://dmarc.org/overview/",
        ],
    },
    "CWE-798": {
        "category": RootCauseCategory.IMPLEMENTATION,
        "failed_control": "Centralized Secret Management & Pre-Commit Secret Prevention",
        "problem": "Kredensial/kunci rahasia ditulis secara eksplisit di dalam berkas kode atau konfigurasi.",
        "scenario": "Siapa pun yang memperoleh akses baca ke repositori, artefak build, atau backup kode dapat menyalahgunakan kredensial tersebut untuk mengakses sistem hilir.",
        "user_impact": "Data pengguna yang disimpan di layanan hilir berisiko diakses secara tidak sah.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/798.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        ],
    },
    "CWE-78": {
        "category": RootCauseCategory.BACKEND_VALIDATION,
        "failed_control": "Safe Process Execution Boundary (shell=False + Argument Allowlist)",
        "problem": "Aplikasi memanggil perintah sistem operasi melalui shell interpreter.",
        "scenario": "Jika parameter yang berasal dari input pengguna masuk ke argumen shell tanpa sanitasi ketat, karakter meta-shell dapat mengubah perintah yang dieksekusi.",
        "user_impact": "Kerahasiaan dan ketersediaan seluruh data aplikasi pada server dapat terancam.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
        ],
    },
    "CWE-95": {
        "category": RootCauseCategory.BACKEND_VALIDATION,
        "failed_control": "Safe Data Parsing (Avoiding eval/exec Dynamic Code Evaluation)",
        "problem": "Kode mengevaluasi ekspresi string secara dinamis dengan fungsi eksekusi kode.",
        "scenario": "Input yang dimanipulasi dan mencapai fungsi eval/exec dapat dieksekusi sebagai kode runtime penuh di server.",
        "user_impact": "Integritas layanan dan data seluruh pengguna dapat terkompromi.",
        "refs": ["https://cwe.mitre.org/data/definitions/95.html"],
    },
    "CWE-306": {
        "category": RootCauseCategory.AUTHORIZATION_DESIGN,
        "failed_control": "Endpoint Authentication & Authorization Enforcement",
        "problem": "Endpoint sensitif/mutasi tidak mendeklarasikan kontrol autentikasi pada spesifikasi API.",
        "scenario": "Jika backend tidak menerapkan autentikasi di luar spesifikasi, pihak anonim dapat memanggil operasi perubahan data secara langsung.",
        "user_impact": "Data atau status akun pengguna berisiko diubah atau dihapus oleh pihak tak berwenang.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/306.html",
            "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
        ],
    },
    "CWE-598": {
        "category": RootCauseCategory.ARCHITECTURE_DESIGN,
        "failed_control": "Confidential Credential Transport in HTTP Headers (Not URL Query)",
        "problem": "Kredensial API dirancang untuk dikirimkan melalui parameter URL query string.",
        "scenario": "URL beserta parameter query tercatat otomatis pada access log reverse proxy, CDN, SIEM, dan riwayat browser sehingga kredensial mudah bocor.",
        "user_impact": "Token akses API pengguna/klien rentan terekspos melalui log perantara.",
        "refs": ["https://cwe.mitre.org/data/definitions/598.html"],
    },
    "CWE-915": {
        "category": RootCauseCategory.BACKEND_VALIDATION,
        "failed_control": "Strict Input Schema / DTO Allowlist (Mass Assignment Prevention)",
        "problem": "Schema request API mengizinkan properti tambahan yang tidak didefinisikan secara eksplisit.",
        "scenario": "Jika backend langsung memetakan payload JSON ke model objek internal, properti sensitif seperti role/is_admin berisiko ikut tertimpa.",
        "user_impact": "Integritas data akun dan batas hak akses dapat dilanggar.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/915.html",
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
        ],
    },
    "CWE-353": {
        "category": RootCauseCategory.INSECURE_DEPENDENCY,
        "failed_control": "Subresource Integrity (SRI) Verification on Third-Party Scripts",
        "problem": "Skrip eksternal pihak ketiga dimuat tanpa verifikasi hash kriptografis.",
        "scenario": "Jika berkas pada CDN eksternal diubah akibat kompromi pihak ketiga, browser akan langsung menjalankan kode yang dimodifikasi di konteks origin website.",
        "user_impact": "Data formulir atau aktivitas pengguna di browser dapat diakses skrip tak sah.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/353.html",
            "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
        ],
    },
    "CWE-1104": {
        "category": RootCauseCategory.INSECURE_DEPENDENCY,
        "failed_control": "Dependency Lifecycle & Patch Governance",
        "problem": "Teramati indikasi penggunaan komponen/pustaka pihak ketiga yang sudah usang.",
        "scenario": "Komponen usang tidak lagi menerima pembaruan keamanan; apabila fungsi rentan terpanggil oleh alur data aplikasi, kerentanan lama dapat berdampak kembali.",
        "user_impact": "Pengguna terpapar potensi celah keamanan yang sudah diketahui publik pada komponen lawas.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/1104.html",
            "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
        ],
    },
}


class RootCauseIntelligenceEngine:
    """Enriches findings with evidence-backed V4 root-cause analysis while strictly forbidding
    hallucination of unseen internal code/architecture in black-box assessments."""

    def analyze(
        self, findings: list[AegisFinding], *, has_source_access: bool = False
    ) -> list[AegisFinding]:
        enriched: list[AegisFinding] = []
        for f in findings:
            kb = ROOT_CAUSE_KNOWLEDGE.get(f.cwe_id or "", {})
            updates: dict[str, object] = {}

            if not f.problem_description:
                updates["problem_description"] = str(kb.get("problem") or f.title)
            if not f.failed_security_control:
                updates["failed_security_control"] = str(
                    kb.get("failed_control") or (f.asvs_ref or "Kontrol keamanan aplikasi terkait")
                )
            if "category" in kb and f.root_cause_category == RootCauseCategory.CONFIGURATION:
                updates["root_cause_category"] = kb["category"]
            if not f.conceptual_risk_scenario:
                updates["conceptual_risk_scenario"] = str(
                    kb.get("scenario")
                    or "Kelemahan kontrol ini dapat memperbesar risiko keamanan apabila dikombinasikan dengan kondisi lain."
                )
            if f.user_impact.startswith("Berpotensi memengaruhi") and "user_impact" in kb:
                updates["user_impact"] = str(kb["user_impact"])

            refs = list(f.official_references)
            for ref in kb.get("refs") or []:  # type: ignore[union-attr]
                if str(ref) not in refs:
                    refs.append(str(ref))
            if f.asvs_ref and f.asvs_ref not in refs:
                refs.append(f.asvs_ref)
            updates["official_references"] = refs

            # Enforce Black-Box vs White-Box honesty (V4 Section 5)
            is_code_finding = f.source_capability in {
                "cap.audit.local_sast_secrets",
                "cap.ext.bandit",
                "cap.ext.gitleaks",
                "cap.audit.openapi_spec_lint",
            }
            if has_source_access or is_code_finding:
                updates["root_cause_confidence"] = round(min(max(f.confidence, 0.85), 0.98), 2)
                updates["assessment_limitations"] = (
                    "Analisis akar penyebab didukung akses langsung ke kode sumber / artefak konfigurasi terkait."
                )
            else:
                updates["root_cause_confidence"] = round(min(f.confidence, 0.85), 2)
                updates["assessment_limitations"] = (
                    "Analisis dilakukan secara eksternal/pasif (black-box); nama berkas internal, fungsi backend, "
                    "dan struktur basis data tidak diasumsikan atau dikarang."
                )
                if f.validation_status != FindingStatus.CONFIRMED and not f.additional_info_needed:
                    updates["additional_info_needed"] = (
                        "Akses konfigurasi server/reverse proxy atau source code (Mode D) diperlukan untuk memastikan akar penyebab pada level implementasi."
                    )

            enriched.append(f.model_copy(update=updates))
        return enriched
