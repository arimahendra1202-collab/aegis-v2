"""AEGIS V5 Context-Aware Stack & Vendor Remediation Intelligence Engine.

Replaces generic boilerplate with remediation tailored strictly to observed client technology:
- Detects actual hosting/web stack (Firebase Hosting, Next.js, Nginx, Apache, Cloudflare, Vercel)
- Dynamically merges client's ACTUAL observed DNS SPF includes (never hardcodes wrong providers!)
- Provides all 5 V4 layers PLUS compatibility impact, prerequisites, and rollback procedure
"""

from __future__ import annotations

from aegis.models import AdaptiveStrategyRule, AegisFinding, RemediationGuidance, WebsiteProfile

HEADER_DEFAULTS_BY_FINDING: dict[str, tuple[str, str]] = {
    "WEB-HDR-CSP-MISSING": (
        "Content-Security-Policy-Report-Only",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https:; frame-ancestors 'none'; object-src 'none'; base-uri 'self';",
    ),
    "WEB-CSP-WEAK-DIRECTIVES": (
        "Content-Security-Policy-Report-Only",
        "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';",
    ),
    "WEB-HDR-CLICKJACKING": ("X-Frame-Options", "DENY"),
    "WEB-HDR-XCTO-MISSING": ("X-Content-Type-Options", "nosniff"),
    "WEB-HDR-REFERRER-MISSING": ("Referrer-Policy", "strict-origin-when-cross-origin"),
    "WEB-HDR-HSTS-MISSING": ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
}


def _detect_stack_context(profile: WebsiteProfile | None) -> tuple[str, set[str]]:
    if not profile:
        return "Local / Source Code", set()
    names = {t.name.lower() for t in profile.tech_stack}
    tags: set[str] = set()
    if any("firebase" in n for n in names):
        tags.add("firebase_hosting")
    if any("next.js" in n for n in names):
        tags.add("nextjs")
    if any("nginx" in n for n in names):
        tags.add("nginx")
    if any("apache" in n for n in names):
        tags.add("apache")
    if any("cloudflare" in n for n in names):
        tags.add("cloudflare")
    if any("vercel" in n for n in names):
        tags.add("vercel")
    if any("hostinger" in n for n in names):
        tags.add("hostinger_dns")
    label = ", ".join(t.name for t in profile.tech_stack) or "Web Server Umum (belum teridentifikasi)"
    return label, tags


def _merge_actual_spf_records(spf_records: list[str]) -> str:
    """Extracts actual observed SPF mechanisms and merges them into ONE RFC 7208 compliant record."""
    mechanisms: list[str] = []
    seen: set[str] = set()
    qualifier = "~all"
    for rec in spf_records:
        for tok in rec.split():
            low = tok.lower()
            if low == "v=spf1":
                continue
            if low in {"-all", "~all", "?all", "+all"}:
                if low == "-all":
                    qualifier = "-all"
                continue
            if low not in seen:
                seen.add(low)
                mechanisms.append(tok)
    if not mechanisms:
        return "v=spf1 <include:LAYANAN_EMAIL_SAH_ANDA> ~all"
    return f"v=spf1 {' '.join(mechanisms)} {qualifier}"


def _header_snippet_for_stack(tags: set[str], header_key: str, header_value: str) -> str:
    if "firebase_hosting" in tags:
        return (
            f'firebase.json -> "hosting": {{ "headers": [{{ "source": "**", "headers": '
            f'[{{ "key": "{header_key}", "value": "{header_value}" }}] }}] }}'
        )
    if "nextjs" in tags:
        return (
            f'next.config.mjs -> async headers() {{ return [{{ source: "/(.*)", headers: '
            f'[{{ key: "{header_key}", value: "{header_value}" }}] }}]; }}'
        )
    if "nginx" in tags:
        return f'nginx.conf -> add_header {header_key} "{header_value}" always;'
    if "apache" in tags:
        return f'.htaccess / VirtualHost -> Header always set {header_key} "{header_value}"'
    if "cloudflare" in tags:
        return f'Cloudflare Dashboard -> Rules -> Transform Rules -> Modify Response Header: Set static `{header_key}` = `{header_value}`'
    return (
        f'Konfigurasi HTTP Response Header (pada reverse proxy/CDN yang digunakan): '
        f'`{header_key}: {header_value}`'
    )


class RemediationIntelligenceEngine:
    """Builds specific, stack-matched 5-layer V5/V7 remediation plans for every security finding,
    dynamically applying verified persistent AdaptiveStrategyRules recalled from long-term `strategy` memory."""

    def enrich(
        self,
        findings: list[AegisFinding],
        profile: WebsiteProfile | None = None,
        learned_strategies: list[AdaptiveStrategyRule] | None = None,
    ) -> list[AegisFinding]:
        stack_label, tags = _detect_stack_context(profile)
        domain = profile.domain if profile else "<domain-klien>"
        actual_spf_list: list[str] = list(
            (profile.email_security.get("spf_records") or []) if profile else []
        )
        merged_spf = _merge_actual_spf_records(actual_spf_list)
        dns_panel = "Panel DNS Hostinger" if "hostinger_dns" in tags else "Panel DNS Domain Anda"
        strategies = list(learned_strategies or [])

        out: list[AegisFinding] = []
        for f in findings:
            layers = self._build_for_finding(f, stack_label, tags, domain, merged_spf, dns_panel)
            matched_rule = self._match_learned_strategy(f, profile, strategies)
            new_meta = dict(f.metadata)
            if matched_rule is not None:
                layers = self._apply_learned_strategy(f, layers, matched_rule, domain)
                new_meta["applied_strategy_id"] = matched_rule.strategy_id
                new_meta["applied_strategy_rationale"] = matched_rule.rationale
            out.append(
                f.model_copy(
                    update={
                        "remediation_layers": layers,
                        "remediation": layers.permanent_remediation,
                        "residual_risk": layers.residual_risk,
                        "metadata": new_meta,
                    }
                )
            )
        return out

    @staticmethod
    def _match_learned_strategy(
        finding: AegisFinding,
        profile: WebsiteProfile | None,
        strategies: list[AdaptiveStrategyRule],
    ) -> AdaptiveStrategyRule | None:
        if not strategies:
            return None
        stack_blob = ""
        headers_low: dict[str, str] = {}
        email_sec: dict[str, object] = {}
        dns_recs: dict[str, list[str]] = {}
        if profile is not None:
            stack_blob = " ".join(
                [t.name.lower() for t in profile.tech_stack]
                + [f"{k.lower()}:{v.lower()}" for k, v in profile.headers_observed.items()]
            )
            headers_low = {k.lower(): str(v).lower() for k, v in profile.headers_observed.items()}
            email_sec = dict(profile.email_security or {})
            dns_recs = dict(profile.dns_records or {})

        for rule in strategies:
            prefix = rule.trigger_finding_prefix.strip()
            if prefix != "*" and not finding.finding_id.startswith(prefix):
                continue

            if rule.trigger_stack_tokens and not any(
                tok.lower() in stack_blob for tok in rule.trigger_stack_tokens
            ):
                continue

            if rule.condition_key:
                ck = rule.condition_key.strip().lower()
                cv = rule.condition_value.strip().lower()
                cond_ok = False
                if ck == "email_security.mx_count":
                    mx_val = email_sec.get("mx_count")
                    if mx_val is None and "MX" in dns_recs:
                        mx_val = len(dns_recs.get("MX") or [])
                    cond_ok = mx_val is not None and str(mx_val).lower() == cv
                elif ck.startswith("email_security."):
                    sub = ck.split(".", 1)[1]
                    cond_ok = str(email_sec.get(sub, "")).lower() == cv
                elif ck.startswith("header:"):
                    hdr = ck.split(":", 1)[1]
                    cond_ok = cv in headers_low.get(hdr, "")
                elif ck == "evidence_contains":
                    cond_ok = cv in (finding.sanitized_evidence or "").lower()
                elif ck == "component_contains":
                    cond_ok = cv in (finding.affected_component or "").lower()
                if not cond_ok:
                    continue

            return rule
        return None

    @staticmethod
    def _apply_learned_strategy(
        finding: AegisFinding,
        layers: RemediationGuidance,
        rule: AdaptiveStrategyRule,
        domain: str,
    ) -> RemediationGuidance:
        hdr_key, hdr_val = HEADER_DEFAULTS_BY_FINDING.get(
            finding.finding_id, ("Content-Security-Policy", "default-src 'self'; object-src 'none';")
        )
        rendered_guidance = (
            rule.recommended_guidance.replace("{header_key}", hdr_key)
            .replace("{header_value}", hdr_val)
            .replace("{domain}", domain)
            .replace("{component}", finding.affected_component)
        )
        updates: dict[str, object] = {
            "defensive_code_guidance": rendered_guidance,
            "permanent_remediation": f"{layers.permanent_remediation} [Strategi Adaptif Terverifikasi {rule.strategy_id}: {rendered_guidance}]",
        }
        if rule.target_stack_label:
            updates["target_stack_context"] = rule.target_stack_label
        if rule.compatibility_note:
            updates["compatibility_and_service_impact"] = rule.compatibility_note
        return layers.model_copy(update=updates)

    def _build_for_finding(
        self,
        f: AegisFinding,
        stack_label: str,
        tags: set[str],
        domain: str,
        merged_spf: str,
        dns_panel: str,
    ) -> RemediationGuidance:
        fid = f.finding_id
        refs = list(f.official_references)

        if fid == "WEB-CONFIG-HEADER-DRIFT":
            return RemediationGuidance(
                immediate_mitigation="Audit konfigurasi routing/middleware per-halaman dan aktifkan pewarisan global security headers (CSP, X-Frame-Options, X-Content-Type-Options) pada seluruh sub-rute termasuk halaman login/checkout/legacy.",
                permanent_remediation="Pindahkan seluruh deklarasi HTTP security headers ke lapisan edge/reverse proxy/middleware global (`source: /**`) agar setiap rute (termasuk halaman error 4xx/5xx dan rute legacy) menerima perlindungan seragam.",
                defense_in_depth="Gunakan kebijakan default-deny pada konfigurasi router/edge serta hindari pengecualian rute tanpa review keamanan.",
                monitoring_and_detection="Jadwalkan pemindaian multi-halaman AEGIS (`aegis analyze --max-pages 30 --max-depth 3`) pasca setiap rilis untuk mendeteksi header drift baru.",
                regression_prevention="Tambahkan integration test di CI/CD yang memeriksa keberadaan header keamanan pada sampel rute utama, rute autentikasi, dan rute error.",
                defensive_code_guidance=_header_snippet_for_stack(
                    tags,
                    "X-Content-Type-Options / X-Frame-Options / Content-Security-Policy",
                    "Terapkan pada pola global `/**` (bukan hanya `/`)",
                ),
                target_stack_context=stack_label,
                compatibility_and_service_impact="Uji rute legacy/checkout terlebih dahulu menggunakan `Content-Security-Policy-Report-Only` agar skrip pembayaran/widget sah tidak terblokir.",
                prerequisites=["Inventarisasi seluruh sub-rute publik dan pengecualian middleware pada aplikasi."],
                rollback_procedure="Revert perubahan konfigurasi edge/middleware melalui Git apabila ada sub-rute pihak ketiga yang terganggu.",
                verification_criteria="Pemeriksaan ulang multi-halaman AEGIS menunjukkan 0 temuan `WEB-CONFIG-HEADER-DRIFT` pada seluruh rute yang diinspeksi.",
                residual_risk="Rendah untuk halaman publik; konsistensi rute pasca-login tetap perlu diverifikasi dengan akun uji staging.",
                official_references=refs or ["https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"],
            )

        if fid == "WEB-JS-SOURCEMAP-EXPOSED":
            cfg = (
                "`next.config.mjs`: `productionBrowserSourceMaps: false`"
                if "nextjs" in tags
                else "Matikan publikasi `.js.map` pada bundler produksi (Vite `build.sourcemap: false/'hidden'`, Webpack `devtool: false`) dan blokir `*.map` di reverse proxy/CDN."
            )
            return RemediationGuidance(
                immediate_mitigation="Blokir akses HTTP ke berkas `*.js.map` pada konfigurasi CDN/reverse proxy (HTTP 404/403).",
                permanent_remediation="Nonaktifkan publikasi source map di build produksi dan unggah `.map` hanya ke error monitoring privat bila diperlukan.",
                defense_in_depth="Terapkan pemeriksaan artefak build di CI/CD agar tidak ada file `.map` yang ikut ter-deploy ke hosting publik.",
                monitoring_and_detection="Pantau akses berulang terhadap path `*.map` pada log web/CDN.",
                regression_prevention="Jalankan `aegis analyze` pasca-deploy untuk memverifikasi 0 source map publik terbuka.",
                defensive_code_guidance=cfg,
                target_stack_context=stack_label,
                compatibility_and_service_impact="Nol dampak pada tampilan maupun fungsionalitas pengguna akhir; debugging error tetap dapat memakai source map privat.",
                prerequisites=["Pastikan proses error tracking privat (mis. Sentry) menerima upload source map saat CI jika dipakai."],
                rollback_procedure="Aktifkan kembali sementara hanya pada lingkungan staging/preview, bukan produksi.",
                verification_criteria="Permintaan GET pasif ke URL `.js.map` mengembalikan HTTP 404/403.",
                residual_risk="Sangat rendah setelah artefak `.map` dihapus dari hosting publik.",
                official_references=refs or ["https://cwe.mitre.org/data/definitions/540.html"],
            )

        if fid == "WEB-ERROR-STACKTRACE-LEAK":
            return RemediationGuidance(
                immediate_mitigation="Nonaktifkan mode debug produksi (`APP_DEBUG=false`, `DEBUG=False`, `NODE_ENV=production`) segera pada environment server.",
                permanent_remediation="Pasang global exception handler yang mengembalikan halaman error generik (404/500) ke publik sambil mencatat stack trace lengkap secara aman hanya di log server internal.",
                defense_in_depth="Terapkan pemisahan konfigurasi environment (dev vs staging vs prod) melalui secret/config manager.",
                monitoring_and_detection="Kirim error 500 ke sistem observabilitas internal (tanpa menampilkan detail ke respons HTTP).",
                regression_prevention="Tambahkan smoke test pasca-deploy terhadap rute acak untuk memastikan tidak ada stack trace pada respons error.",
                defensive_code_guidance="Produksi env: `APP_DEBUG=false` (Laravel) / `DEBUG=False` (Django/Flask) / `NODE_ENV=production` (Express/Next.js) + custom 404/500 page.",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Aman; hanya mengubah tampilan halaman error agar tidak menampilkan detail teknis internal.",
                prerequisites=["Pastikan server logging internal aktif agar tim developer tetap bisa melacak error."],
                rollback_procedure="Kembalikan perubahan custom error page melalui Git (jangan aktifkan debug mode di produksi).",
                verification_criteria="GET ke rute tak dikenal mengembalikan 404 bersih tanpa pola `Traceback`, `SQLSTATE`, `Whoops!`, atau stack trace.",
                residual_risk="Sangat rendah.",
                official_references=refs or ["https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/"],
            )

        if fid.startswith("DNS-SUBDOMAIN-TAKEOVER-RISK-"):
            return RemediationGuidance(
                immediate_mitigation=f"Hapus segera record DNS CNAME yang sudah tidak dipakai pada {dns_panel}.",
                permanent_remediation="Terapkan proses dekomisioning DNS wajib: hapus seluruh record CNAME/A sebelum atau bersamaan dengan penghapusan layanan cloud/hosting.",
                defense_in_depth="Gunakan atribut cookie `HostOnly` (tanpa `Domain=.domainutama`) agar subdomain tak terpercaya tidak bisa membaca cookie domain induk.",
                monitoring_and_detection="Jadwalkan pemindaian Mode A AEGIS berkala untuk mendeteksi CNAME menggantung baru dari log Certificate Transparency.",
                regression_prevention="Tambahkan checklist penghapusan DNS pada SOP penutupan campaign/staging subdomain.",
                defensive_code_guidance=f"{dns_panel}: Hapus record CNAME pada `{f.affected_component.replace('DNS CNAME ', '')}` yang mengarah ke target NXDOMAIN.",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Konfirmasi terlebih dahulu bahwa subdomain tersebut memang sudah tidak melayani trafik bisnis aktif.",
                prerequisites=["Verifikasi dengan pemilik layanan/marketing bahwa subdomain sudah dinonaktifkan."],
                rollback_procedure="Buat ulang record CNAME hanya setelah resource cloud sah aktif kembali di akun organisasi.",
                verification_criteria="Kueri DNS CNAME pada subdomain terkait tidak lagi mengembalikan target NXDOMAIN yatim.",
                residual_risk="Sangat rendah setelah CNAME dibersihkan.",
                official_references=refs or ["https://cwe.mitre.org/data/definitions/284.html"],
            )

        # 1. Duplicate SPF Record (RFC 7208 PermError) — tailored to ACTUAL client SPF includes!
        if fid == "DNS-SPF-MULTIPLE-PERMERROR":
            return RemediationGuidance(
                immediate_mitigation=f"Buka {dns_panel}, cadangkan kedua record TXT SPF lama, lalu gabungkan ke 1 record TXT tunggal: `{merged_spf}` dan hapus record duplikatnya.",
                permanent_remediation=f"Pertahankan tepat SATU record TXT `v=spf1` pada `{domain}` (`{merged_spf}`) yang hanya mencantumkan layanan email terverifikasi, dipasangkan dengan DKIM aktif.",
                defense_in_depth="Aktifkan penandatanganan DKIM untuk setiap pengirim sah, lalu tingkatkan DMARC secara bertahap dari `p=none` -> `p=quarantine` -> `p=reject`.",
                monitoring_and_detection=f"Tambahkan tag `rua=mailto:dmarc@{domain}` pada record `_dmarc.{domain}` dan pantau laporan agregat mingguan.",
                regression_prevention="Jalankan pemeriksaan DNS Mode A AEGIS secara berkala atau pasca setiap perubahan DNS untuk memastikan jumlah record `v=spf1` selalu tepat 1.",
                defensive_code_guidance=f"{dns_panel} (TXT `@` tunggal): `{merged_spf}` (hapus seluruh record TXT `v=spf1` duplikat lainnya).",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Risiko gangguan rendah apabila seluruh mekanisme `include:` pengirim email sah tetap dimasukkan dan total DNS lookup SPF <= 10 (RFC 7208).",
                prerequisites=[
                    f"Konfirmasi seluruh layanan yang mengirim email atas nama `{domain}` (berdasarkan DNS aktual: `{merged_spf}`).",
                    "Catat nilai record TXT lama sebelum menghapus duplikat.",
                ],
                rollback_procedure=f"Jika ada pengirim sah yang gagal, tambahkan `include:` resminya ke record tunggal di {dns_panel} (TTL umumnya propagasi < 15–60 menit).",
                verification_criteria=f"Kueri DNS TXT `{domain}` mengembalikan tepat 1 record `v=spf1` dengan total lookup <= 10 dan status SPF Pass.",
                residual_risk="Rendah setelah SPF tunggal valid dan DKIM aktif.",
                official_references=refs or ["https://datatracker.ietf.org/doc/html/rfc7208#section-3.2"],
            )

        # 2. Missing/Weak SPF
        if fid.startswith("DNS-SPF-"):
            return RemediationGuidance(
                immediate_mitigation=f"Tambahkan tepat 1 record TXT SPF pada {dns_panel} dengan mekanisme `~all` untuk layanan email sah Anda.",
                permanent_remediation=f"Kunci SPF pada `{domain}` hanya ke pengirim sah (`~all` atau `-all`) bersama DKIM & DMARC enforcing.",
                defense_in_depth="Terapkan DKIM 2048-bit dan DMARC `p=quarantine`/`p=reject`.",
                monitoring_and_detection="Pantau laporan DMARC RUA untuk mendeteksi pengirim tidak sah.",
                regression_prevention="Cek DNS berkala via AEGIS Mode A.",
                defensive_code_guidance=f"{dns_panel} (TXT `@`): `{merged_spf}`",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Pastikan seluruh layanan email transaksi/marketing resmi sudah tercantum sebelum memakai `-all`.",
                prerequisites=["Inventarisasi seluruh server/SaaS pengirim email organisasi."],
                rollback_procedure="Ubah sementara `-all` kembali ke `~all` bila ditemukan pengirim sah yang belum terdaftar.",
                verification_criteria=f"DNS TXT `{domain}` memuat 1 record SPF valid tanpa `+all`.",
                residual_risk="Rendah setelah dikombinasikan dengan DKIM & DMARC.",
                official_references=refs,
            )

        # 3. DMARC Missing or p=none
        if fid.startswith("DNS-DMARC-"):
            return RemediationGuidance(
                immediate_mitigation=f"Tambahkan alamat penerima laporan agregat (`rua=mailto:dmarc@{domain}`) pada TXT `_dmarc.{domain}` untuk mengamati hasil SPF & DKIM selama 1–2 minggu.",
                permanent_remediation=f"Setelah SPF tunggal valid dan DKIM setiap penyedia email terkonfirmasi lulus, tingkatkan `_dmarc.{domain}` ke `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@{domain}` lalu menuju `p=reject`.",
                defense_in_depth="Lengkapi dengan SPF tunggal yang bersih, DKIM aktif pada semua pengirim, dan MTA-STS.",
                monitoring_and_detection="Tinjau laporan XML DMARC (RUA) secara mingguan untuk mendeteksi percobaan spoofing atau pengirim sah yang belum terautentikasi.",
                regression_prevention="Audit DNS berkala melalui AEGIS Mode A sebelum dan sesudah onboarding layanan email baru.",
                defensive_code_guidance=f"{dns_panel} (TXT `_dmarc.{domain}`): `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@{domain}`",
                target_stack_context=stack_label,
                compatibility_and_service_impact="PERHATIAN: Menaikkan ke `p=quarantine`/`p=reject` SEBELUM konflik SPF ganda & DKIM diperbaiki dapat menyebabkan email sah masuk Spam/ditolak!",
                prerequisites=[
                    "Selesaikan perbaikan SPF tunggal (0 PermError) terlebih dahulu.",
                    "Verifikasi penandatanganan DKIM aktif di panel penyedia email Anda.",
                ],
                rollback_procedure=f"Turunkan sementara `p=quarantine` kembali ke `p=none; rua=mailto:dmarc@{domain}` di {dns_panel} jika terjadi false-reject email sah.",
                verification_criteria=f"Kueri TXT `_dmarc.{domain}` menampilkan `p=quarantine` atau `p=reject` disertai `rua=`.",
                residual_risk="Rendah terhadap spoofing domain utama (tetap waspadai domain typosquatting terpisah).",
                official_references=refs,
            )

        # 4. Missing DNS CAA
        if fid == "DNS-CAA-MISSING":
            ca_hint = (
                '`0 issue "letsencrypt.org"` dan `0 issue "pki.goog"` (CA yang dipakai Firebase Hosting)'
                if "firebase_hosting" in tags
                else '`0 issue "letsencrypt.org"` (sesuaikan dengan CA resmi yang Anda pakai)'
            )
            return RemediationGuidance(
                immediate_mitigation=f"Identifikasi Certificate Authority (CA) penerbit sertifikat TLS `{domain}` saat ini sebelum menambahkan record CAA.",
                permanent_remediation=f"Tambahkan record DNS CAA pada {dns_panel} untuk membatasi penerbitan sertifikat hanya ke CA resmi: {ca_hint}.",
                defense_in_depth="Aktifkan pemantauan Certificate Transparency (CT) untuk mendeteksi penerbitan sertifikat baru pada domain.",
                monitoring_and_detection=f"Tambahkan tag `0 iodef \"mailto:security@{domain}\"` agar CA mengirim laporan bila ada permintaan sertifikat yang ditolak.",
                regression_prevention="Periksa kecocokan record CAA setiap kali mengganti penyedia hosting atau CDN.",
                defensive_code_guidance=f"{dns_panel} (CAA `@`): {ca_hint}",
                target_stack_context=stack_label,
                compatibility_and_service_impact="PERHATIAN: Salah mencantumkan CA dapat menggagalkan perpanjangan otomatis sertifikat TLS! Pastikan CA hosting (mis. pki.goog & letsencrypt.org untuk Firebase) diizinkan.",
                prerequisites=["Verifikasi CA penerbit sertifikat aktif saat ini dan CA cadangan penyedia hosting."],
                rollback_procedure=f"Hapus record CAA yang keliru di {dns_panel} bila perpanjangan sertifikat terhambat.",
                verification_criteria=f"Kueri DNS CAA `{domain}` mengembalikan daftar CA resmi yang valid.",
                residual_risk="Sangat rendah (kontrol defense-in-depth).",
                official_references=refs or ["https://datatracker.ietf.org/doc/html/rfc8659"],
            )

        # 5. Missing or Weak CSP
        if fid in {"WEB-HDR-CSP-MISSING", "WEB-CSP-WEAK-DIRECTIVES"}:
            csp_val = (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: https:; connect-src 'self' https:; frame-ancestors 'none'; "
                "object-src 'none'; base-uri 'self';"
            )
            return RemediationGuidance(
                immediate_mitigation="Aktifkan terlebih dahulu header `Content-Security-Policy-Report-Only` pada lingkungan preview/produksi untuk mencatat aset/skrip sah tanpa merusak tampilan website.",
                permanent_remediation="Aktifkan header `Content-Security-Policy` dalam mode enforcing yang membatasi `script-src`, `object-src 'none'`, `base-uri 'self'`, dan `frame-ancestors 'none'` (gunakan nonce/hash untuk skrip inline bila aplikasi dinamis).",
                defense_in_depth="Pertahankan auto-escaping JSX/template, hindari `dangerouslySetInnerHTML`, dan kunci cookie sesi dengan `HttpOnly; Secure; SameSite`.",
                monitoring_and_detection="Tambahkan direktif `report-to` / `report-uri` dan pantau Console browser serta log pelanggaran CSP setelah rilis.",
                regression_prevention="Tambahkan tes otomatis di CI/CD (atau `aegis analyze`) yang memverifikasi header `Content-Security-Policy` hadir pada respons HTTP.",
                defensive_code_guidance=_header_snippet_for_stack(tags, "Content-Security-Policy-Report-Only", csp_val),
                target_stack_context=stack_label,
                compatibility_and_service_impact=(
                    "PERHATIAN: Pada Next.js/Firebase static export, CSP terlalu ketat tanpa pengujian dapat memblokir hydration script atau Google Fonts/Analytics. Wajib uji dengan Report-Only di preview channel terlebih dahulu!"
                    if ("nextjs" in tags or "firebase_hosting" in tags)
                    else "Uji dengan `Content-Security-Policy-Report-Only` terlebih dahulu agar skrip/font/CDN sah tidak terblokir."
                ),
                prerequisites=["Audit seluruh domain eksternal yang sah (font, analytics, API, CDN) melalui browser DevTools."],
                rollback_procedure="Kembalikan nama header ke `Content-Security-Policy-Report-Only` atau revert commit konfigurasi header.",
                verification_criteria="Respons GET mengembalikan header `Content-Security-Policy` enforcing tanpa `'unsafe-eval'` atau wildcard `*`, dan 0 error CSP di DevTools Console.",
                residual_risk="Rendah setelah CSP enforcing aktif bersama sanitasi output aplikasi.",
                official_references=refs,
            )

        # 6. Clickjacking (X-Frame-Options / frame-ancestors)
        if fid == "WEB-HDR-CLICKJACKING":
            return RemediationGuidance(
                immediate_mitigation="Tambahkan header `X-Frame-Options: DENY` (atau `SAMEORIGIN` jika website perlu iframe internal) pada konfigurasi hosting.",
                permanent_remediation="Terapkan `X-Frame-Options: DENY` bersamaan dengan direktif CSP `frame-ancestors 'none'` secara konsisten pada seluruh respons HTML.",
                defense_in_depth="Gunakan atribut cookie `SameSite=Lax/Strict` serta konfirmasi eksplisit pada aksi sensitif.",
                monitoring_and_detection="Pantau pelanggaran CSP `frame-ancestors` apabila reporting endpoint diaktifkan.",
                regression_prevention="Verifikasi otomatis keberadaan `X-Frame-Options` & `frame-ancestors` di pipeline rilis.",
                defensive_code_guidance=_header_snippet_for_stack(tags, "X-Frame-Options", "DENY"),
                target_stack_context=stack_label,
                compatibility_and_service_impact="Pastikan tidak ada portal mitra/widget resmi yang memang perlu menyematkan website ini di dalam iframe sebelum memilih `DENY`.",
                prerequisites=["Konfirmasi bahwa website tidak perlu di-embed di domain eksternal."],
                rollback_procedure="Ubah `DENY` menjadi `SAMEORIGIN` atau daftar origin eksplisit pada `frame-ancestors`.",
                verification_criteria="Header `X-Frame-Options: DENY` dan/atau CSP `frame-ancestors 'none'` hadir di respons HTTP.",
                residual_risk="Sangat rendah setelah header terpasang konsisten.",
                official_references=refs,
            )

        # 7. X-Content-Type-Options: nosniff
        if fid == "WEB-HDR-XCTO-MISSING":
            return RemediationGuidance(
                immediate_mitigation="Tambahkan header `X-Content-Type-Options: nosniff` pada konfigurasi hosting/server untuk seluruh rute (`**`).",
                permanent_remediation="Standarisasi header `X-Content-Type-Options: nosniff` bersama `Content-Type` akurat pada seluruh respons web & aset statis.",
                defense_in_depth="Pastikan seluruh file upload/statis dilayani dengan MIME type eksplisit yang benar.",
                monitoring_and_detection="Pantau error MIME di DevTools setelah deploy (sangat jarang terjadi bila ekstensi aset standar).",
                regression_prevention="Tambahkan pengecekan header `X-Content-Type-Options: nosniff` di smoke test pasca-deploy.",
                defensive_code_guidance=_header_snippet_for_stack(tags, "X-Content-Type-Options", "nosniff"),
                target_stack_context=stack_label,
                compatibility_and_service_impact="Risiko gangguan sangat rendah pada aplikasi modern dengan MIME type standar.",
                prerequisites=["Pastikan file JS/CSS memiliki ekstensi dan Content-Type standar."],
                rollback_procedure="Hapus baris header dari konfigurasi hosting dan re-deploy.",
                verification_criteria="Respons HTTP mengembalikan `X-Content-Type-Options: nosniff`.",
                residual_risk="Sangat rendah.",
                official_references=refs or ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
            )

        # 8. Referrer-Policy
        if fid == "WEB-HDR-REFERRER-MISSING":
            return RemediationGuidance(
                immediate_mitigation="Tambahkan header `Referrer-Policy: strict-origin-when-cross-origin` pada seluruh respons HTML.",
                permanent_remediation="Konfigurasikan `Referrer-Policy: strict-origin-when-cross-origin` (atau `no-referrer` untuk halaman sensitif) pada konfigurasi hosting.",
                defense_in_depth="Hindari meletakkan token, ID sensitif, atau data pribadi di dalam parameter query URL.",
                monitoring_and_detection="Tidak memerlukan monitoring runtime khusus; cukup audit header berkala.",
                regression_prevention="Masukkan pemeriksaan `Referrer-Policy` pada tes smoke header di CI/CD.",
                defensive_code_guidance=_header_snippet_for_stack(tags, "Referrer-Policy", "strict-origin-when-cross-origin"),
                target_stack_context=stack_label,
                compatibility_and_service_impact="Sangat rendah; `strict-origin-when-cross-origin` tetap mempertahankan origin untuk analitik normal sambil melindungi path/query.",
                prerequisites=["Pastikan integrasi pihak ketiga tidak bergantung pada full path di header Referer."],
                rollback_procedure="Hapus atau sesuaikan nilai `Referrer-Policy` lalu deploy ulang.",
                verification_criteria="Respons HTTP mengembalikan `Referrer-Policy: strict-origin-when-cross-origin` (atau lebih ketat).",
                residual_risk="Sangat rendah.",
                official_references=refs or ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"],
            )

        # 9. Missing security.txt (RFC 9116)
        if fid == "WEB-HYGIENE-SECURITY-TXT-MISSING":
            loc = "public/.well-known/security.txt (Next.js / Firebase Hosting)" if ("nextjs" in tags or "firebase_hosting" in tags) else "/.well-known/security.txt pada web root"
            return RemediationGuidance(
                immediate_mitigation=f"Siapkan alamat email kontak keamanan resmi (mis. `mailto:security@{domain}`) dan buat berkas `{loc}`.",
                permanent_remediation="Publikasikan `/.well-known/security.txt` sesuai RFC 9116 berisi `Contact`, `Expires` (maks 1 tahun), dan `Preferred-Languages: id, en`, lalu perbarui sebelum kedaluwarsa.",
                defense_in_depth="Tetapkan SOP internal penanganan laporan kerentanan (Vulnerability Disclosure Policy / VDP) agar laporan dari pihak luar segera ditindaklanjuti.",
                monitoring_and_detection="Pasang pengingat kalender 30 hari sebelum tanggal `Expires` pada `security.txt`.",
                regression_prevention="Tambahkan unit/smoke test untuk memastikan `GET /.well-known/security.txt` mengembalikan HTTP 200.",
                defensive_code_guidance=f"Buat `{loc}`:\nContact: mailto:security@{domain}\nExpires: 2027-11-26T00:00:00.000Z\nPreferred-Languages: id, en",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Nol risiko gangguan layanan (berkas teks statis murni).",
                prerequisites=[f"Pastikan kotak masuk `security@{domain}` aktif dan dipantau."],
                rollback_procedure="Hapus berkas statis jika perlu diperbaiki.",
                verification_criteria=f"`GET https://{domain}/.well-known/security.txt` mengembalikan HTTP 200 dengan field `Contact` dan `Expires` valid.",
                residual_risk="Nol risiko teknis (best practice komunikasi keamanan).",
                official_references=refs or ["https://www.rfc-editor.org/rfc/rfc9116"],
            )

        # 10. Specific CWE templates for Cookies, Transport, Secrets, Subprocess, API Auth
        if f.cwe_id == "CWE-614":
            return RemediationGuidance(
                immediate_mitigation="Aktifkan flag `HttpOnly; Secure; SameSite=Lax` pada konfigurasi session/cookie middleware aplikasi.",
                permanent_remediation="Standarisasi penerbitan seluruh cookie autentikasi/sesi secara terpusat dengan `HttpOnly; Secure; SameSite=Lax/Strict`, rotasi session ID saat login, dan batas kedaluwarsa sesi.",
                defense_in_depth="Kombinasikan dengan CSP ketat, perlindungan CSRF token, dan pemantauan anomali sesi.",
                monitoring_and_detection="Catat event pembuatan/invalidasi sesi dan pantau anomali pemakaian token.",
                regression_prevention="Tambahkan tes otomatis yang memeriksa seluruh header `Set-Cookie` wajib memiliki `HttpOnly`, `Secure`, dan `SameSite`.",
                defensive_code_guidance="Set-Cookie: sessionid=<token>; Path=/; HttpOnly; Secure; SameSite=Lax",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Pastikan tidak ada skrip klien sah yang perlu membaca cookie tersebut via `document.cookie` sebelum mengaktifkan `HttpOnly`.",
                prerequisites=["Identifikasi fungsi setiap cookie (sesi/auth vs preferensi UI)."],
                rollback_procedure="Revert perubahan atribut cookie pada middleware aplikasi.",
                verification_criteria="Seluruh cookie sesi pada respons HTTP memiliki `HttpOnly`, `Secure`, dan `SameSite`.",
                residual_risk="Rendah setelah seluruh atribut aktif di atas HTTPS.",
                official_references=refs,
            )

        if f.cwe_id == "CWE-319":
            return RemediationGuidance(
                immediate_mitigation="Aktifkan redirect 301/308 dari HTTP (port 80) ke HTTPS dan ubah tautan/aset `http://` menjadi `https://`.",
                permanent_remediation="Terapkan HTTPS murni (TLS 1.2/1.3), header `Strict-Transport-Security: max-age=31536000; includeSubDomains`, dan hapus seluruh mixed-content / form plaintext.",
                defense_in_depth="Tambahkan direktif CSP `upgrade-insecure-requests`.",
                monitoring_and_detection="Aktifkan alert masa berlaku sertifikat TLS (< 30 hari).",
                regression_prevention="Verifikasi otomatis redirect HTTP->HTTPS dan keberadaan HSTS di CI/staging.",
                defensive_code_guidance=_header_snippet_for_stack(tags, "Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                target_stack_context=stack_label,
                compatibility_and_service_impact="Pastikan seluruh subdomain sudah mendukung HTTPS sebelum menambahkan `includeSubDomains`.",
                prerequisites=["Sertifikat TLS valid aktif pada seluruh hostname terkait."],
                rollback_procedure="Hapus `includeSubDomains` bila ada subdomain legacy non-HTTPS.",
                verification_criteria="HTTP mengalihkan 301/308 ke HTTPS, HSTS aktif, dan 0 mixed-content.",
                residual_risk="Sangat rendah.",
                official_references=refs,
            )

        if f.cwe_id == "CWE-798":
            return RemediationGuidance(
                immediate_mitigation="Segera cabut (revoke) & rotasi kredensial yang terpapar serta periksa log akses layanan terkait.",
                permanent_remediation="Pindahkan seluruh kredensial ke Secret Manager / environment variable runtime dan bersihkan dari repositori Git.",
                defense_in_depth="Gunakan kredensial least-privilege dan token berumur pendek (OIDC/IAM).",
                monitoring_and_detection="Aktifkan alert akses tidak biasa pada layanan hilir serta secret scanning repositori.",
                regression_prevention="Pasang pre-commit hook & CI gate `gitleaks` agar secret tidak pernah ter-commit.",
                defensive_code_guidance="Ganti literal secret dengan `os.environ['SERVICE_SECRET']` (Python) atau `process.env.SERVICE_SECRET` (Node/Next.js server-only).",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Pastikan environment variable baru sudah terpasang di staging/produksi SEBELUM mencabut kunci lama.",
                prerequisites=["Siapkan kredensial pengganti di Secret Manager."],
                rollback_procedure="Aktifkan kredensial baru versi cadangan (jangan pernah pakai ulang kunci yang sudah bocor).",
                verification_criteria="Pemindaian ulang Gitleaks + AEGIS SAST menghasilkan 0 temuan dan kunci lama telah dinonaktifkan.",
                residual_risk="Rendah setelah rotasi & pembersihan riwayat Git selesai.",
                official_references=refs,
            )

        if f.cwe_id == "CWE-78":
            return RemediationGuidance(
                immediate_mitigation="Batasi input yang diteruskan ke proses OS menggunakan allowlist nilai yang ketat.",
                permanent_remediation="Hilangkan `shell=True`; gunakan daftar argumen eksplisit (`subprocess.run([...], shell=False)`) atau pustaka bahasa native.",
                defense_in_depth="Jalankan layanan dengan user OS non-root & sandbox container minimal.",
                monitoring_and_detection="Audit eksekusi proses anak (child process) yang tak terduga pada runtime.",
                regression_prevention="Jadikan `bandit` (B602) & AEGIS SAST sebagai blocking check di CI.",
                defensive_code_guidance="Python: `subprocess.run(['cmd', '--flag', validated_arg], shell=False, check=True, timeout=30)`",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Perlu penyesuaian argumen jika sebelumnya memakai pipe/wildcard shell.",
                prerequisites=["Unit test perilaku perintah eksternal yang diharapkan."],
                rollback_procedure="Revert melalui version control Git jika terjadi ketidaksesuaian argumen.",
                verification_criteria="Bandit B602 & SAST ulang mengembalikan 0 temuan.",
                residual_risk="Sangat rendah.",
                official_references=refs,
            )

        if f.cwe_id == "CWE-306":
            return RemediationGuidance(
                immediate_mitigation="Terapkan verifikasi autentikasi pada API Gateway / middleware untuk seluruh endpoint sensitif/mutasi.",
                permanent_remediation="Deklarasikan `security` di spesifikasi OpenAPI dan wajibkan kontrol AuthN + AuthZ (RBAC/BOLA) di backend.",
                defense_in_depth="Gunakan kebijakan default-deny untuk setiap route baru.",
                monitoring_and_detection="Pantau lonjakan HTTP 401/403 pada endpoint admin/mutasi.",
                regression_prevention="Integration test otomatis memastikan akses tanpa token mengembalikan HTTP 401/403.",
                defensive_code_guidance="OpenAPI: tambahkan `security: [{ bearerAuth: [] }]` + verifikasi token & peran di middleware backend.",
                target_stack_context=stack_label,
                compatibility_and_service_impact="Koordinasikan dengan klien API yang ada agar mengirim header autentikasi sebelum penegakan ketat.",
                prerequisites=["Inventarisasi seluruh consumer API resmi."],
                rollback_procedure="Rollback melalui Git / API Gateway configuration.",
                verification_criteria="OpenAPI linter 0 temuan missing-auth dan integration test mengonfirmasi penolakan HTTP 401.",
                residual_risk="Rendah apabila otorisasi objek (BOLA/IDOR) ikut diverifikasi.",
                official_references=refs,
            )

        # Fallback: still specific to the finding's actual remediation & component (never nonsensical boilerplate)
        return RemediationGuidance(
            immediate_mitigation=f"Tinjau konfigurasi terkait pada `{f.affected_component}` dan terapkan langkah mitigasi awal di lingkungan staging terlebih dahulu.",
            permanent_remediation=f.remediation,
            defense_in_depth="Terapkan prinsip least-privilege, validasi sisi server, dan segmentasi batas kepercayaan terkait.",
            monitoring_and_detection=f"Pantau log keamanan dan hasil pemindaian berkala pada `{f.affected_component}`.",
            regression_prevention="Tambahkan pemeriksaan regresi otomatis pada pipeline CI/CD.",
            defensive_code_guidance=f.remediation,
            target_stack_context=stack_label,
            compatibility_and_service_impact="Uji terlebih dahulu di staging/preview sebelum diterapkan ke produksi.",
            prerequisites=["Cadangkan konfigurasi saat ini sebelum perubahan."],
            rollback_procedure="Kembalikan konfigurasi sebelumnya melalui Git atau panel manajemen.",
            verification_criteria=f.retest_plan,
            residual_risk=f.residual_risk,
            official_references=refs,
        )
