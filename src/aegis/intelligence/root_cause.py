"""AEGIS V4 Deep Root Cause & Vulnerability Understanding Intelligence Engine."""

from __future__ import annotations

from typing import Any

from aegis.models import AegisFinding, FindingStatus, RootCauseCategory, RootCauseCertainty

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
        "external_boundary": "Pemeriksaan eksternal hanya mengamati tanda versi pada aset publik; apakah fungsi rentan benar-benar terpanggil oleh input pengguna atau telah di-backport belum dapat dipastikan tanpa audit kode.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/1104.html",
            "https://owasp.org/Top10/A03_2025-Software_Supply_Chain_Failures/",
        ],
    },
    "CWE-540": {
        "category": RootCauseCategory.DEPLOYMENT,
        "failed_control": "Production Build Artifact Hygiene (Disabling Public Source Maps)",
        "problem": "Berkas production JavaScript Source Map (.js.map) dapat diunduh secara publik.",
        "scenario": "Pihak luar dapat memulihkan kode sumber frontend asli, komentar developer, dan peta rute API klien tanpa autentikasi.",
        "user_impact": "Mempercepat pemetaan celah sisi klien serta rute sensitif aplikasi.",
        "external_boundary": "Pemeriksaan eksternal memverifikasi keterbukaan berkas .js.map tertentu; apakah ada logika rahasia lain pada seluruh modul build hanya dapat dipastikan di repositori build.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/540.html",
            "https://owasp.org/Top10/A02_2025-Security_Misconfiguration/",
        ],
    },
    "CWE-209": {
        "category": RootCauseCategory.CONFIGURATION,
        "failed_control": "Safe Exception Handling & Production Debug Suppression (OWASP A10:2025)",
        "problem": "Respons error publik membocorkan stack trace, nama kelas internal, atau pesan database.",
        "scenario": "Informasi detail exception membantu pihak luar memetakan versi framework, struktur direktori, dan titik lemah query/handler.",
        "user_impact": "Meningkatkan risiko serangan lanjutan yang lebih akurat terhadap aplikasi.",
        "external_boundary": "Pemeriksaan eksternal mengamati perilaku error pada rute publik; bagaimana exception ditangani pada endpoint pasca-login belum dapat dipastikan tanpa pengujian berizin atau akses kode.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/209.html",
            "https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/",
        ],
    },
    "CWE-200": {
        "category": RootCauseCategory.DEPLOYMENT,
        "failed_control": "API Specification & Metadata Exposure Boundary (OWASP API9:2023)",
        "problem": "Spesifikasi OpenAPI/Swagger atau metadata endpoint internal tetap dipublikasikan secara bebas di lingkungan produksi.",
        "scenario": "Pihak luar dapat memetakan seluruh rute API, skema payload, dan operasi sensitif tanpa perlu menebak struktur aplikasi.",
        "user_impact": "Mempercepat penargetan endpoint kritis jika terdapat kontrol autentikasi atau otorisasi yang lemah.",
        "external_boundary": "Pemeriksaan eksternal memverifikasi spesifikasi yang tersedia publik; apakah endpoint di dalamnya dilindungi autentikasi backend tetap membutuhkan Mode C/D.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/200.html",
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
        ],
    },
    "CWE-284": {
        "category": RootCauseCategory.AUTHORIZATION_DESIGN,
        "failed_control": "External Resource Ownership & Access Control Governance",
        "problem": "Teramati indikasi kepemilikan resource eksternal/DNS atau konfigurasi akses klien yang perlu diverifikasi.",
        "scenario": "Dangling CNAME atau aturan akses backend-as-a-service yang longgar berisiko dimanfaatkan pihak tidak berwenang.",
        "user_impact": "Risiko phishing pada subdomain resmi atau paparan data bila kontrol akses internal longgar.",
        "external_boundary": "Pemeriksaan pasif eksternal tidak mencoba mengambil alih subdomain atau mengakses database klien; status kepemilikan cloud/rules internal wajib dikonfirmasi oleh pemilik sistem.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/284.html",
            "https://owasp.org/Top10/A01_2025-Broken_Access_Control/",
        ],
    },
    "CWE-922": {
        "category": RootCauseCategory.AUTHENTICATION_DESIGN,
        "failed_control": "Secure Browser Session Token Storage (HttpOnly Cookie vs localStorage)",
        "problem": "Teramati indikasi penyimpanan token autentikasi di browser localStorage yang dapat dibaca JavaScript.",
        "scenario": "Apabila terjadi injeksi skrip (XSS) pada origin yang sama, token di localStorage dapat langsung dibaca dan dieksfiltrasi.",
        "user_impact": "Memperbesar dampak XSS menjadi pengambilalihan akun pengguna.",
        "external_boundary": "Pemeriksaan eksternal hanya mengamati pola kode pada bundle JS publik; masa berlaku token, rotasi, dan cakupan izin aktual di server belum dapat diverifikasi secara pasif.",
        "refs": [
            "https://cwe.mitre.org/data/definitions/922.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
        ],
    },
}


def _default_external_boundary(finding: AegisFinding) -> str:
    fid = finding.finding_id
    if fid.startswith("WEB-HDR-") or fid.startswith("WEB-CSP-"):
        return (
            "Pemeriksaan eksternal memverifikasi header respons HTTP aktual pada rute publik yang diakses; "
            "konfigurasi reverse proxy/CDN internal, rute pasca-login, serta ada tidaknya celah XSS di kode aplikasi belum dapat dipastikan tanpa akses internal."
        )
    if fid.startswith("WEB-COOKIE-"):
        return (
            "Pemeriksaan eksternal memverifikasi atribut Set-Cookie pada respons publik; fungsi sesi internal cookie, "
            "rotasi session ID saat login, dan mekanisme invalidasi saat logout memerlukan uji akun atau tinjauan kode."
        )
    if fid.startswith("DNS-"):
        return (
            "Pemeriksaan eksternal memverifikasi record DNS publik aktual; daftar lengkap layanan pengirim email sah internal, "
            "DKIM selector khusus yang tidak dipublikasikan, dan kontrol konsol DNS/cloud internal memerlukan konfirmasi pemilik domain."
        )
    if fid.startswith("TLS-") or fid.startswith("WEB-HTTP-") or fid.startswith("WEB-MIXED-"):
        return (
            "Pemeriksaan eksternal mengamati lapisan transport publik; enkripsi lalu lintas internal antar-layanan "
            "(di belakang load balancer/CDN) tidak terlihat dari pemeriksaan luar."
        )
    return (
        "Pemeriksaan dilakukan secara eksternal/black-box dari informasi yang dapat diakses publik; struktur kode backend, "
        "nama berkas internal, konfigurasi database, dan kontrol otorisasi pasca-login belum dapat dipastikan tanpa Mode C/D."
    )


class RootCauseIntelligenceEngine:
    """Enriches findings with evidence-backed V10 3-Tier Root Cause Certainty
    (PROVEN_OBSERVABLE vs INDICATIVE_HYPOTHESIS vs UNKNOWABLE_EXTERNALLY) while strictly
    forbidding hallucination of unseen internal code/architecture in black-box assessments."""

    @staticmethod
    def _classify_certainty(
        finding: AegisFinding, *, has_source_access: bool, is_code_finding: bool
    ) -> RootCauseCertainty:
        fid = finding.finding_id
        # 1. Externally UNKNOWABLE backend rules/policies (e.g. Firebase Security Rules, Supabase RLS, NOT_ASSESSED)
        if not (has_source_access or is_code_finding) and (
            finding.validation_status == FindingStatus.NOT_ASSESSED
            or fid.startswith("WEB-JS-BAAS-")
        ):
            return RootCauseCertainty.UNKNOWABLE_EXTERNALLY
        # 2. Indicative / heuristic / version-based / contract-only hypotheses
        if (
            finding.validation_status in {FindingStatus.POTENTIAL, FindingStatus.INDICATION, FindingStatus.HYPOTHESIS}
            or fid.startswith(
                (
                    "WEB-DEP-OUTDATED-",
                    "WEB-JS-TOKEN-",
                    "DNS-SUBDOMAIN-TAKEOVER-RISK-",
                    "API-SPEC-NO-AUTH-",
                    "API-SPEC-MASS-ASSIGN-",
                )
            )
        ):
            return RootCauseCertainty.INDICATIVE_HYPOTHESIS
        # 3. Direct observable configuration/protocol/artifact/AST evidence
        return RootCauseCertainty.PROVEN_OBSERVABLE

    def analyze(
        self,
        findings: list[AegisFinding],
        *,
        has_source_access: bool = False,
        research_brief: dict[str, Any] | None = None,
    ) -> list[AegisFinding]:
        std_refs = list((research_brief or {}).get("standard_references") or [])
        known_err_guards = list((research_brief or {}).get("known_error_warnings") or [])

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

            # V10 Active Corroboration from AutonomousResearchAgent (no longer dead output!)
            new_meta = dict(f.metadata)
            matched_research_standards: list[str] = []
            fid_title_low = f"{f.finding_id} {f.title} {f.cwe_id or ''}".lower()
            for sr in std_refs:
                if not isinstance(sr, dict):
                    continue
                topic = str(sr.get("topic", "")).lower()
                std_label = str(sr.get("standard", "")).strip()
                if topic and topic in fid_title_low and std_label:
                    matched_research_standards.append(std_label)
                    if std_label not in refs:
                        refs.append(std_label)
            if matched_research_standards:
                new_meta["research_corroborated"] = True
                new_meta["research_standards"] = matched_research_standards
            if known_err_guards:
                new_meta["known_error_guards_checked"] = len(known_err_guards)
            updates["official_references"] = refs
            updates["metadata"] = new_meta

            # Enforce Black-Box vs White-Box honesty (V4/V10 3-Tier Root Cause Certainty)
            is_code_finding = f.source_capability in {
                "cap.audit.local_sast_secrets",
                "cap.ext.bandit",
                "cap.ext.gitleaks",
                "cap.audit.openapi_spec_lint",
            }
            certainty = self._classify_certainty(
                f, has_source_access=has_source_access, is_code_finding=is_code_finding
            )
            updates["root_cause_certainty"] = certainty

            if has_source_access or is_code_finding:
                updates["root_cause_confidence"] = round(min(max(f.confidence, 0.85), 0.98), 2)
                if not f.external_verification_boundary:
                    updates["external_verification_boundary"] = (
                        "Temuan berasal dari inspeksi kode/spesifikasi lokal (Mode D); perilaku runtime produksi, "
                        "WAF eksternal, dan konfigurasi environment deployment tetap perlu diverifikasi di staging/produksi."
                    )
                updates["assessment_limitations"] = (
                    "Analisis akar penyebab didukung akses langsung ke kode sumber / artefak konfigurasi terkait."
                )
            else:
                if certainty == RootCauseCertainty.UNKNOWABLE_EXTERNALLY:
                    updates["root_cause_confidence"] = round(min(f.confidence, 0.45), 2)
                elif certainty == RootCauseCertainty.INDICATIVE_HYPOTHESIS:
                    updates["root_cause_confidence"] = round(min(f.confidence, 0.72), 2)
                else:
                    updates["root_cause_confidence"] = round(min(f.confidence, 0.88), 2)
                boundary_note = (
                    f.external_verification_boundary
                    or str(kb.get("external_boundary") or "")
                    or _default_external_boundary(f)
                )
                updates["external_verification_boundary"] = boundary_note
                updates["assessment_limitations"] = boundary_note
                if certainty != RootCauseCertainty.PROVEN_OBSERVABLE and not f.additional_info_needed:
                    updates["additional_info_needed"] = (
                        "Akses konfigurasi server/reverse proxy, Security Rules/RLS, atau source code (Mode D) "
                        "diperlukan untuk memastikan akar penyebab pada level implementasi."
                    )

            enriched.append(f.model_copy(update=updates))
        return enriched
