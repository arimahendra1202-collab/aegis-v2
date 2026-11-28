"""AEGIS V5 Deep Security Coverage Matrix (15 Security Domains — Section 10).

Explicitly distinguishes ASSESSED, PARTIALLY_ASSESSED, NOT_ASSESSED, and CANNOT_ASSESS_EXTERNALLY
so operators and clients never mistake an unassessed area for 'confirmed secure'.
"""

from __future__ import annotations

from aegis.models import AegisFinding, SecurityCoverageItem, WebsiteProfile


def build_security_coverage_matrix(
    *,
    profile: WebsiteProfile | None,
    findings: list[AegisFinding],
    modes_used: list[str],
    has_source_access: bool,
    has_openapi_spec: bool = False,
) -> list[SecurityCoverageItem]:
    has_mode_a = "MODE_A_PASSIVE_INTEL" in modes_used
    has_mode_b = "MODE_B_DEEP_WEBSITE" in modes_used
    has_mode_c = "MODE_C_AUTHORIZED_ACTIVE" in modes_used
    has_mode_d = has_source_access or ("MODE_D_DEEP_ROOT_CAUSE" in modes_used)

    f_ids = [f.finding_id for f in findings]
    has_dns_email = any(i.startswith(("DNS-SPF-", "DNS-DMARC-")) for i in f_ids) or bool(
        profile and profile.email_security
    )
    has_cookie = any(i.startswith("WEB-COOKIE-") for i in f_ids)
    has_sast = any(i.startswith(("SAST-", "BANDIT-", "SARIF-GITLEAKS")) for i in f_ids) or has_mode_d
    has_sca = any(i.startswith(("SC-", "PIPAUDIT-", "SARIF-OSV", "WEB-DEP-", "WEB-SUPPLYCHAIN-")) for i in f_ids) or has_mode_d
    has_cloud = bool(profile and any("firebase" in t.name.lower() or "cloudflare" in t.name.lower() or "aws" in t.name.lower() for t in profile.tech_stack))

    return [
        SecurityCoverageItem(
            domain="1. Keamanan Identitas & Domain Email",
            status="PARTIALLY_ASSESSED" if has_mode_a and has_dns_email else "NOT_ASSESSED",
            method_used="Mode A Public DNS (SPF, DMARC, CAA)" if has_mode_a else "Belum dijalankan",
            evidence_or_reason=(
                "SPF/DMARC/CAA publik diperiksa; DKIM selector khusus & kontrol identitas internal belum diperiksa."
                if has_mode_a
                else "Mode A (DNS publik) tidak dijalankan pada sesi ini."
            ),
            required_for_full_audit="Sampel header email asli (verifikasi DKIM) & audit konfigurasi Identity Provider (Mode D).",
        ),
        SecurityCoverageItem(
            domain="2. Verifikasi Kepemilikan Email",
            status="CANNOT_ASSESS_EXTERNALLY" if not (has_mode_c or has_mode_d) else "PARTIALLY_ASSESSED",
            method_used="Mode D Source Review" if has_mode_d else "Tidak dapat diverifikasi dari akses publik pasif",
            evidence_or_reason="Memerlukan pengujian alur pendaftaran & token verifikasi email pada akun uji / source code.",
            required_for_full_audit="Akun uji di staging (Mode C) atau source code handler registrasi (Mode D).",
        ),
        SecurityCoverageItem(
            domain="3. Keamanan Pendaftaran Akun",
            status="CANNOT_ASSESS_EXTERNALLY" if not (has_mode_c or has_mode_d) else "PARTIALLY_ASSESSED",
            method_used="Mode B observasi pasif form" if has_mode_b else "Belum dijalankan",
            evidence_or_reason="Anti-abuse, rate-limiting registrasi, & validasi duplikasi akun memerlukan pengujian aktif/kode.",
            required_for_full_audit="Akses staging + izin Mode C atau source code backend (Mode D).",
        ),
        SecurityCoverageItem(
            domain="4. Authentication (Login, Password Policy, MFA)",
            status="PARTIALLY_ASSESSED" if has_mode_b else "NOT_ASSESSED",
            method_used="Mode B observasi pasif HTTPS/form login" if has_mode_b else "Belum dijalankan",
            evidence_or_reason="Hanya transportasi HTTPS/form publik yang diamati; kebijakan password, lockout, & MFA tidak terlihat secara pasif.",
            required_for_full_audit="Akun pengujian staging (Mode C) + tinjauan auth config / Firebase Auth (Mode D).",
        ),
        SecurityCoverageItem(
            domain="5. Authorization (RBAC / BOLA / IDOR)",
            status="ASSESSED" if (has_mode_c and has_mode_d) else ("PARTIALLY_ASSESSED" if (has_openapi_spec or has_mode_d or has_mode_c) else "CANNOT_ASSESS_EXTERNALLY"),
            method_used=(
                "Mode C Active Restricted-Route Probe + Mode D Route AuthZ/IDOR AST Review"
                if (has_mode_c and has_mode_d)
                else ("Mode C Active Route Probe / Mode D Route AuthZ AST & OpenAPI" if (has_openapi_spec or has_mode_d or has_mode_c) else "Tidak dapat diuji secara pasif")
            ),
            evidence_or_reason="Mode D memeriksa guard AuthN/AuthZ pada handler rute mutasi Python/JS-TS & OpenAPI; Mode C menguji akses tanpa token pada rute terbatas terotorisasi.",
            required_for_full_audit="Source code backend / security rules (Mode D) & akun uji multi-peran di staging (Mode C).",
        ),
        SecurityCoverageItem(
            domain="6. Password Reset",
            status="CANNOT_ASSESS_EXTERNALLY" if not (has_mode_c or has_mode_d) else "PARTIALLY_ASSESSED",
            method_used="Mode D Source Review" if has_mode_d else "Tidak dapat diuji secara pasif",
            evidence_or_reason="Entropi token reset, kedaluwarsa, & proteksi Host Header Injection butuh akses kode/staging.",
            required_for_full_audit="Akses staging dengan akun uji (Mode C) atau kode reset password (Mode D).",
        ),
        SecurityCoverageItem(
            domain="7. Account Recovery",
            status="CANNOT_ASSESS_EXTERNALLY" if not (has_mode_c or has_mode_d) else "PARTIALLY_ASSESSED",
            method_used="Mode D Source Review" if has_mode_d else "Tidak dapat diuji secara pasif",
            evidence_or_reason="Alur pemulihan akun & perubahan email/nomor telepon tidak dapat diuji dari halaman publik.",
            required_for_full_audit="Dokumentasi alur recovery & source code / staging (Mode C/D).",
        ),
        SecurityCoverageItem(
            domain="8. Session Management & Browser Headers",
            status="ASSESSED" if (has_mode_b and has_cookie) else ("PARTIALLY_ASSESSED" if has_mode_b else "NOT_ASSESSED"),
            method_used="Mode B Passive HTTP Headers, CSP, Clickjacking, Cookie Flags, TLS" if has_mode_b else "Belum dijalankan",
            evidence_or_reason=(
                "Header pertahanan browser & TLS terverifikasi langsung; rotasi/invalidasi sesi pasca-login butuh akun uji."
                if has_mode_b
                else "Mode B (HTTP/TLS) tidak dijalankan pada sesi audit lokal ini."
            ),
            required_for_full_audit="Akun uji staging untuk menguji rotasi session ID, idle timeout, dan invalidasi saat logout.",
        ),
        SecurityCoverageItem(
            domain="9. API Security",
            status="ASSESSED" if (has_openapi_spec or has_mode_c) else ("PARTIALLY_ASSESSED" if (has_mode_b or has_mode_d) else "NOT_ASSESSED"),
            method_used=(
                "Mode C Active CORS/OPTIONS/Endpoint Probes + OpenAPI/Mode D Route SAST"
                if has_mode_c
                else ("OpenAPI Security Linter & Mode D Route SAST" if (has_openapi_spec or has_mode_d) else "Deteksi pasif CORS & tautan API docs")
            ),
            evidence_or_reason=(
                "CORS origin reflection, metode HTTP, dan eksposur kontrak API diverifikasi aktif dalam ruang lingkup Mode C."
                if has_mode_c
                else "Kontrak API penuh belum diperiksa kecuali file OpenAPI/Swagger, Mode C terotorisasi, atau kode API routes disediakan."
            ),
            required_for_full_audit="File `openapi.yaml`/`swagger.json`, source code API routes (Mode D), atau Mode C terotorisasi.",
        ),
        SecurityCoverageItem(
            domain="10. Database Access Control (termasuk Firestore/Storage Rules)",
            status="PARTIALLY_ASSESSED" if has_mode_d else "CANNOT_ASSESS_EXTERNALLY",
            method_used="Mode D AST SQLi & Unsafe Deserialization Review" if has_mode_d else "Tidak dapat diverifikasi dari luar secara pasif",
            evidence_or_reason="Mode D memeriksa SQL injection dinamis (`execute(f'...')`) & deserialisasi tak aman; aturan akses DB/Firestore/IAM internal memerlukan tinjauan rules lengkap.",
            required_for_full_audit="Akses repositori (`firestore.rules`, `storage.rules`, kode query backend) pada Mode D.",
        ),
        SecurityCoverageItem(
            domain="11. Cloud & Edge Hosting Security",
            status="PARTIALLY_ASSESSED" if has_cloud or has_mode_b else "NOT_ASSESSED",
            method_used="Mode A/B edge headers, TLS, DNS hosting fingerprint",
            evidence_or_reason="Konfigurasi edge publik (TLS/HSTS/headers) diamati; IAM cloud, bucket policy, & secret cloud tidak terlihat dari luar.",
            required_for_full_audit="Akses `firebase.json` / Terraform / IAM audit read-only (Mode D).",
        ),
        SecurityCoverageItem(
            domain="12. Business Logic Security",
            status="CANNOT_ASSESS_EXTERNALLY" if not (has_mode_c or has_mode_d) else "PARTIALLY_ASSESSED",
            method_used="Memerlukan pemahaman alur bisnis + kode/staging",
            evidence_or_reason="Celah alur bisnis (bypass langkah, manipulasi kupon/status) tidak dapat dideteksi dari pemeriksaan pasif.",
            required_for_full_audit="Dokumentasi alur bisnis, source code (Mode D), dan pengujian di staging (Mode C).",
        ),
        SecurityCoverageItem(
            domain="13. Transaction & Payment Integrity",
            status="CANNOT_ASSESS_EXTERNALLY" if not (has_mode_c or has_mode_d) else "PARTIALLY_ASSESSED",
            method_used="Memerlukan tinjauan kode webhook/payment & sandbox transaksi",
            evidence_or_reason="Validasi harga sisi server, tanda tangan webhook payment gateway, & idempotency tidak terlihat secara pasif.",
            required_for_full_audit="Source code pembayaran/webhook (Mode D) & sandbox payment gateway (Mode C).",
        ),
        SecurityCoverageItem(
            domain="14. Privacy & Data Exposure",
            status="PARTIALLY_ASSESSED" if has_mode_b else "NOT_ASSESSED",
            method_used="Mode B deteksi tracker pihak ketiga, tautan kebijakan privasi, Referrer-Policy, & banner info",
            evidence_or_reason="Sinyal privasi halaman publik diamati; penyimpanan PII & enkripsi at-rest butuh audit internal.",
            required_for_full_audit="Peta aliran data pribadi (ROPA) & tinjauan skema database (Mode D).",
        ),
        SecurityCoverageItem(
            domain="15. Dependency & Supply Chain Security",
            status="ASSESSED" if (has_sast and has_sca and has_mode_d) else ("PARTIALLY_ASSESSED" if has_mode_b else "NOT_ASSESSED"),
            method_used="Mode D (OSV-Scanner, Syft SBOM, pip-audit, Gitleaks, Bandit)" if has_mode_d else "Mode B SRI skrip CDN & versi JS klien publik",
            evidence_or_reason="Mode B hanya mengamati skrip klien publik; dependensi backend penuh (`package-lock.json`/`uv.lock`) butuh Mode D.",
            required_for_full_audit="Akses repositori & lockfile (`package-lock.json`, `uv.lock`) pada Mode D.",
        ),
    ]
