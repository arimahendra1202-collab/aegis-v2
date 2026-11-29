"""AEGIS V4 Cross-Finding Risk Correlation Engine.

Identifies compound risks across multiple findings and trust boundaries, explicitly distinguishing
PROVEN (evidence-backed) correlations from HYPOTHESIS correlations plus compensating controls.
"""

from __future__ import annotations

from aegis.models import AegisFinding, RiskCorrelation, Severity


class RiskCorrelationEngine:
    """Evaluates compound risk interactions across findings and updates related_finding_ids."""

    def correlate(
        self, findings: list[AegisFinding]
    ) -> tuple[list[AegisFinding], list[RiskCorrelation]]:
        correlations: list[RiskCorrelation] = []
        rel_map: dict[str, set[str]] = {f.finding_id: set(f.related_finding_ids) for f in findings}

        def _ids_matching(prefixes: tuple[str, ...]) -> list[str]:
            return [f.finding_id for f in findings if any(f.finding_id.startswith(p) for p in prefixes)]

        def _link(ids: list[str]) -> None:
            for fid in ids:
                rel_map.setdefault(fid, set()).update(other for other in ids if other != fid)

        # 1. Missing/Weak CSP + Insecure Cookie Flags -> Amplified Client-Side Session Risk
        csp_ids = _ids_matching(("WEB-HDR-CSP-MISSING", "WEB-CSP-WEAK-"))
        cookie_findings = [f for f in findings if f.finding_id.startswith("WEB-COOKIE-FLAGS-")]
        cookie_ids = [f.finding_id for f in cookie_findings]
        if csp_ids and cookie_ids:
            combo = csp_ids + cookie_ids
            _link(combo)
            infra_cookies = ("routeid", "__cf_bm", "awsalb", "bigip")
            only_infra_samesite = all(
                any(ic in f.affected_component.lower() for ic in infra_cookies)
                and "httponly" not in f.title.lower()
                for f in cookie_findings
            )
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-01-CSP-COOKIE",
                    title=(
                        "Kombinasi CSP Absen + Cookie Infrastruktur Tanpa SameSite (Perlu Audit Cookie Sesi)"
                        if only_infra_samesite
                        else "Kombinasi CSP Lemah/Absen + Cookie Tanpa HttpOnly/SameSite Memperbesar Risiko Sesi"
                    ),
                    related_finding_ids=combo,
                    trust_boundary="Browser DOM <-> Cookie Storage",
                    relationship_status="EVIDENCE_CORRELATED" if only_infra_samesite else "PROVEN",
                    combined_severity=Severity.MEDIUM if only_infra_samesite else Severity.HIGH,
                    amplification_explanation=(
                        "Cookie yang terdeteksi kurang `SameSite` adalah cookie routing load balancer (sudah memakai HttpOnly & Secure), "
                        "bukan cookie sesi tanpa HttpOnly. Namun ketiadaan CSP tetap memperlemah pertahanan browser dan seluruh cookie sesi "
                        "aplikasi tetap wajib diaudit kebijakan `SameSite`-nya."
                        if only_infra_samesite
                        else (
                            "Tanpa CSP yang kuat untuk menahan eksekusi skrip tidak sah DAN tanpa atribut HttpOnly/SameSite "
                            "pada cookie, kegagalan sanitasi input di satu halaman dapat berdampak langsung pada keamanan sesi pengguna."
                        )
                    ),
                    compensating_controls=[
                        "Output encoding kontekstual di framework frontend (auto-escaping)",
                        "Short-lived session tokens dengan rotasi & deteksi anomali sesi di backend",
                    ],
                    mitigation_priority=(
                        "P2 — Lengkapi SameSite pada cookie routing, audit kebijakan SameSite cookie sesi, lalu terapkan CSP."
                        if only_infra_samesite
                        else "P1 — Terapkan atribut cookie HttpOnly; Secure; SameSite segera, lalu perketat CSP."
                    ),
                )
            )

        # 2. Missing Clickjacking Protection + Cookie Missing SameSite -> Cross-Site UI/Action Risk
        cj_ids = _ids_matching(("WEB-HDR-CLICKJACKING",))
        if cj_ids and cookie_ids:
            combo = cj_ids + cookie_ids
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-02-CLICKJACKING-COOKIE",
                    title="Absennya Anti-Clickjacking + Cookie Tanpa SameSite Memperbesar Risiko Aksi Lintas Situs",
                    related_finding_ids=combo,
                    trust_boundary="Third-Party Framing Site <-> Authenticated User Actions",
                    relationship_status="PROVEN",
                    combined_severity=Severity.MEDIUM,
                    amplification_explanation=(
                        "Halaman yang dapat disematkan di iframe lintas origin bersamaan dengan cookie tanpa SameSite "
                        "memungkinkan pengiriman kredensial sesi dalam konteks cross-site framing."
                    ),
                    compensating_controls=["Anti-CSRF token pada seluruh operasi perubahan state"],
                    mitigation_priority="P2 — Tambahkan `Content-Security-Policy: frame-ancestors 'none'` dan `SameSite=Lax/Strict`.",
                )
            )

        # 3. Transport Weaknesses Combined (Missing HSTS + HTTP No Redirect / Mixed Content / Plaintext Auth)
        hsts_ids = _ids_matching(("WEB-HDR-HSTS-MISSING",))
        transport_extra = _ids_matching(("WEB-HTTP-NO-HTTPS-", "WEB-MIXED-CONTENT-", "WEB-AUTH-FORM-PLAINTEXT-", "TLS-"))
        if hsts_ids and transport_extra:
            combo = hsts_ids + transport_extra
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-03-TRANSPORT-CHAIN",
                    title="Kelemahan Transport Berlapis (HSTS Absen + HTTP/Mixed-Content/TLS Lemah)",
                    related_finding_ids=combo,
                    trust_boundary="Public Network <-> TLS Edge Termination",
                    relationship_status="PROVEN",
                    combined_severity=Severity.HIGH,
                    amplification_explanation=(
                        "Absennya HSTS digabungkan dengan celah transport aktif (redirect HTTP, mixed content, atau TLS lemah) "
                        "menghilangkan jaminan enkripsi end-to-end bagi pengguna pada koneksi awal."
                    ),
                    compensating_controls=["Akses eksklusif melalui browser modern HTTPS-First Mode (tidak merata di semua klien)"],
                    mitigation_priority="P1 — Perbaiki sertifikat/HTTPS redirect/mixed content terlebih dahulu, lalu aktifkan HSTS.",
                )
            )

        # 4. DNS SPF + DMARC Weaknesses -> Compound Brand Spoofing Surface (honest DKIM caveat!)
        spf_ids = _ids_matching(("DNS-SPF-",))
        dmarc_ids = _ids_matching(("DNS-DMARC-",))
        if spf_ids and dmarc_ids:
            combo = spf_ids + dmarc_ids
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-04-EMAIL-SPOOFING",
                    title="Kelemahan SPF dan DMARC Bersamaan Melemahkan Proteksi Anti-Spoofing Email",
                    related_finding_ids=combo,
                    trust_boundary="External Mail Servers <-> Brand Domain Reputation",
                    relationship_status="EVIDENCE_CORRELATED",
                    combined_severity=Severity.MEDIUM,
                    amplification_explanation=(
                        "Bukti DNS mengonfirmasi masalah SPF bersamaan dengan kebijakan DMARC yang belum enforcing "
                        "(absen atau `p=none`). Catatan kejujuran: status DKIM pada selector khusus tidak dapat "
                        "diverifikasi tanpa sampel header email; namun tanpa penegakan DMARC (`quarantine`/`reject`), "
                        "server penerima tidak diinstruksikan menolak email spoofing domain."
                    ),
                    compensating_controls=[
                        "Penandatanganan DKIM (status NOT ASSESSED secara pasif — wajib diverifikasi di panel email)",
                        "Filter anti-phishing milik penyedia email penerima (di luar kendali pemilik domain)",
                    ],
                    mitigation_priority="P1/P2 — Perbaiki SPF tunggal terlebih dahulu, verifikasi DKIM, lalu tingkatkan DMARC ke p=quarantine/p=reject.",
                )
            )

        # 5. OpenAPI Unauthenticated Mutating Endpoint + Mass Assignment (additionalProperties: true)
        no_auth_ids = _ids_matching(("API-SPEC-NO-AUTH-",))
        mass_ids = _ids_matching(("API-SPEC-MASS-ASSIGN-",))
        if no_auth_ids and mass_ids:
            combo = no_auth_ids + mass_ids
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-05-API-AUTH-MASSASSIGN",
                    title="Endpoint Mutasi Tanpa Deklarasi Auth + Schema Terbuka (Risiko Modifikasi Data API)",
                    related_finding_ids=combo,
                    trust_boundary="Public API Interface <-> Backend Data Models",
                    relationship_status="HYPOTHESIS",
                    combined_severity=Severity.HIGH,
                    amplification_explanation=(
                        "Apabila implementasi backend mengikuti kontrak OpenAPI yang tidak mewajibkan autentikasi "
                        "sekaligus menerima field tak dibatasi (`additionalProperties: true`), risiko modifikasi "
                        "field sensitif meningkat signifikan. Berstatus HYPOTHESIS sampai middleware backend diverifikasi."
                    ),
                    compensating_controls=["Middleware autentikasi global di API Gateway & DTO allowlist di kode backend"],
                    mitigation_priority="P1 — Verifikasi kontrol autentikasi & validasi DTO backend segera.",
                )
            )

        # 6. Hardcoded Secret + Dynamic/Shell Execution in Source Code
        secret_ids = _ids_matching(("SAST-SEC-", "SARIF-GITLEAKS"))
        exec_ids = _ids_matching(("SAST-PY-DYNAMIC-EXEC-", "SAST-PY-SUBPROCESS-SHELL-", "BANDIT-B602", "BANDIT-B307"))
        if secret_ids and exec_ids:
            combo = secret_ids + exec_ids
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-06-CODE-SECRET-EXEC",
                    title="Kombinasi Secret Hardcoded + Pola Eksekusi Berbahaya Memperluas Blast Radius",
                    related_finding_ids=combo,
                    trust_boundary="Application Runtime <-> Downstream Cloud/DB Credentials",
                    relationship_status="PROVEN",
                    combined_severity=Severity.CRITICAL,
                    amplification_explanation=(
                        "Keberadaan secret hardcoded di repositori yang sama dengan pola eksekusi dinamis/shell "
                        "meningkatkan dampak insiden apabila terjadi kebocoran kode atau eksekusi tak sah."
                    ),
                    compensating_controls=["Isolasi proses kontainer least-privilege & rotasi secret berkala"],
                    mitigation_priority="P0 — Rotasi secret segera dan hilangkan eval/shell=True sebelum rilis.",
                )
            )

        # 7. Missing CSP + External Scripts Without SRI or Outdated JS Library
        supply_web_ids = _ids_matching(("WEB-SUPPLYCHAIN-SRI-", "WEB-DEP-OUTDATED-"))
        if csp_ids and supply_web_ids:
            combo = csp_ids + supply_web_ids
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-07-CLIENTSIDE-SUPPLYCHAIN",
                    title="Absennya CSP + Skrip Eksternal Tanpa SRI/Lawas Memperbesar Risiko Client-Side Supply Chain",
                    related_finding_ids=combo,
                    trust_boundary="Third-Party CDN <-> User Browser Execution Context",
                    relationship_status="PROVEN",
                    combined_severity=Severity.MEDIUM,
                    amplification_explanation=(
                        "Tanpa batasan origin skrip pada CSP dan tanpa verifikasi hash SRI, browser akan mengeksekusi "
                        "perubahan apa pun dari penyedia skrip eksternal tanpa pemeriksaan integritas."
                    ),
                    compensating_controls=["Self-hosting aset JS statis atau memakai CDN dengan pin versi + SRI"],
                    mitigation_priority="P2 — Tambahkan SRI pada seluruh skrip CDN statis dan terapkan CSP script-src ketat.",
                )
            )

        # 8. Missing/Weak CSP + JWT/Auth Token in Browser localStorage (V10 URL-First Correlation)
        ls_tok_ids = _ids_matching(("WEB-JS-TOKEN-IN-LOCALSTORAGE",))
        if csp_ids and ls_tok_ids:
            combo = csp_ids + ls_tok_ids
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-08-CSP-LOCALSTORAGE-JWT",
                    title="CSP Absen/Lemah + Token Autentikasi di localStorage Memperbesar Dampak XSS",
                    related_finding_ids=combo,
                    trust_boundary="Browser DOM Execution <-> Client localStorage Auth Token",
                    relationship_status="EVIDENCE_CORRELATED",
                    combined_severity=Severity.HIGH,
                    amplification_explanation=(
                        "Halaman tidak memiliki CSP ketat untuk membendung skrip tidak sah, sementara bundle JS publik "
                        "memperlihatkan indikasi penyimpanan token autentikasi di `localStorage` yang dapat dibaca JavaScript. "
                        "Jika terjadi celah XSS di halaman mana pun pada origin ini, token sesi dapat langsung dieksfiltrasi."
                    ),
                    compensating_controls=["Sanitasi output ketat + token berumur sangat pendek dengan deteksi anomali"],
                    mitigation_priority="P1 — Pindahkan token ke cookie `HttpOnly; Secure; SameSite=Lax` dan aktifkan CSP ketat.",
                )
            )

        # 9. Exposed Secret in Public JS Bundle + Exposed Production Source Map (.js.map)
        js_sec_ids = _ids_matching(("WEB-JS-EXPOSED-SECRET-",))
        sm_ids = _ids_matching(("WEB-JS-SOURCEMAP-EXPOSED",))
        if js_sec_ids and sm_ids:
            combo = js_sec_ids + sm_ids
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-09-JS-SECRET-SOURCEMAP",
                    title="Kunci Rahasia di JS Publik + Source Map Terbuka Mempercepat Penyalahgunaan Kredensial",
                    related_finding_ids=combo,
                    trust_boundary="Public Frontend Build Artifacts <-> Downstream Cloud/Payment APIs",
                    relationship_status="PROVEN",
                    combined_severity=Severity.CRITICAL,
                    amplification_explanation=(
                        "Keberadaan pola secret pada bundle JS produksi yang disertai berkas `.js.map` terbuka memungkinkan "
                        "pihak luar melihat konteks penggunaan kunci, nama endpoint API, dan arsitektur panggilan layanan secara jelas."
                    ),
                    compensating_controls=["Pembatasan IP/scope IAM pada kunci layanan hilir (belum dapat dipastikan dari luar)"],
                    mitigation_priority="P0 — Cabut/rotasi secret segera, pindahkan ke backend server-only, dan matikan publikasi `.js.map`.",
                )
            )

        # 10. Error Stack Trace Leak + Server Banner or Cross-Page Header Drift
        err_ids = _ids_matching(("WEB-ERROR-STACKTRACE-LEAK",))
        drift_or_banner = _ids_matching(("WEB-CONFIG-HEADER-DRIFT", "WEB-INFO-BANNER"))
        if err_ids and drift_or_banner:
            combo = err_ids + drift_or_banner
            _link(combo)
            correlations.append(
                RiskCorrelation(
                    correlation_id="CORR-10-RECON-ERROR-DRIFT",
                    title="Kebocoran Stack Trace + Drift Header / Banner Server Memperjelas Pemetaan Target",
                    related_finding_ids=combo,
                    trust_boundary="Public Error Responses <-> Multi-Route Web Edge Configuration",
                    relationship_status="PROVEN",
                    combined_severity=Severity.MEDIUM,
                    amplification_explanation=(
                        "Kombinasi pesan error debug/stack trace dengan inkonsistensi security header antar-halaman atau "
                        "banner versi server mempermudah identifikasi rute legacy yang kurang terhardening."
                    ),
                    compensating_controls=["WAF/rate-limiting di tepi jaringan"],
                    mitigation_priority="P2 — Matikan mode debug produksi dan standarisasi security headers secara global di semua rute.",
                )
            )

        updated = [
            f.model_copy(update={"related_finding_ids": sorted(rel_map.get(f.finding_id, set()))})
            for f in findings
        ]
        return updated, correlations
