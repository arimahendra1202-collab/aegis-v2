"""AEGIS V4 Conceptual STRIDE & OWASP Threat Modeling Engine (Strictly Defensive, Zero Exploit Guides)."""

from __future__ import annotations

from aegis.models import AegisFinding, Severity, ThreatScenario, WebsiteProfile


class ThreatModelingEngine:
    """Synthesizes evidence-backed and architectural STRIDE / OWASP threat scenarios
    covering identity, authentication, session, API, supply chain, privacy, and trust boundaries."""

    def generate(
        self,
        findings: list[AegisFinding],
        profile: WebsiteProfile | None = None,
    ) -> list[ThreatScenario]:
        scenarios: list[ThreatScenario] = []
        f_by_prefix = {f.finding_id: f for f in findings}

        def _matching(prefixes: tuple[str, ...]) -> list[AegisFinding]:
            return [f for fid, f in f_by_prefix.items() if any(fid.startswith(p) for p in prefixes)]

        target_label = profile.domain if profile else "target-system"

        # 1. Spoofing — Identity, Email & Domain Spoofing (SPF/DMARC)
        dns_hits = _matching(("DNS-SPF-", "DNS-DMARC-"))
        if dns_hits:
            scenarios.append(
                ThreatScenario(
                    threat_id="TM-STRIDE-S-01",
                    stride_category="Spoofing",
                    risk_domain="Identity & Email Domain Security",
                    title="Pemalsuan Identitas Email Domain (Brand Phishing / BEC)",
                    affected_assets=[f"Domain DNS {target_label}"],
                    trust_boundary="External Email Receivers <-> Organization Domain Identity",
                    conceptual_scenario=(
                        "Tanpa kebijakan SPF ketat dan DMARC enforcement (quarantine/reject), "
                        "pihak luar secara konseptual dapat mengirim email mengatasnamakan domain organisasi "
                        "sehingga penerima kesulitan membedakan komunikasi resmi dari pesan palsu."
                    ),
                    failed_or_missing_controls=["SPF enforcement (-all/~all)", "DMARC enforcement (p=quarantine/reject)"],
                    user_impact="Pelanggan rentan tertipu tautan phishing atau permintaan kredensial palsu.",
                    business_impact="Menurunnya kepercayaan pelanggan dan potensi kerugian finansial akibat penipuan merek.",
                    preventive_controls=[
                        "Terapkan SPF spesifik dengan mekanisme -all atau ~all",
                        "Aktifkan penandatanganan DKIM untuk seluruh pengirim sah",
                        "Tingkatkan kebijakan DMARC bertahap menuju p=reject disertai pelaporan RUA",
                    ],
                    evidence_backed=True,
                    related_finding_ids=[f.finding_id for f in dns_hits],
                    severity=Severity.MEDIUM,
                )
            )

        # 2. Tampering & Information Disclosure — Transport & Credential Protection
        transport_hits = _matching(("WEB-HDR-HSTS-", "WEB-HTTP-NO-HTTPS-", "WEB-MIXED-CONTENT-", "WEB-AUTH-FORM-PLAINTEXT-", "TLS-", "API-SPEC-HTTP-", "SAST-PY-TLS-"))
        if transport_hits:
            scenarios.append(
                ThreatScenario(
                    threat_id="TM-STRIDE-TI-02",
                    stride_category="Tampering / Information Disclosure",
                    risk_domain="Transport Security & Session Confidentiality",
                    title="Degradasi Enkripsi Transport atau Paparan Data Saat Transit",
                    affected_assets=[target_label, "Browser-to-Server Transport Channel"],
                    trust_boundary="Untrusted Public Network <-> Application Edge / TLS Termination",
                    conceptual_scenario=(
                        "Ketika redirect HTTP->HTTPS, HSTS, validasi sertifikat TLS, atau pencegahan mixed-content "
                        "tidak ditegakkan secara menyeluruh, sesi awal pengguna di jaringan publik berpotensi "
                        "mengalami intersepsi atau modifikasi lalu lintas."
                    ),
                    failed_or_missing_controls=["HSTS (max-age >= 1 tahun)", "HTTPS-only enforcement", "TLS certificate validation"],
                    user_impact="Kredensial login, cookie sesi, atau data formulir pengguna berisiko terekspos di jaringan publik.",
                    business_impact="Pelanggaran kerahasiaan data pengguna dan risiko ketidakpatuhan regulasi perlindungan data.",
                    preventive_controls=[
                        "Paksakan redirect 301/308 dari HTTP ke HTTPS di reverse proxy/CDN",
                        "Aktifkan header Strict-Transport-Security: max-age=31536000; includeSubDomains",
                        "Pastikan seluruh aset skrip, API, dan form menggunakan HTTPS murni (TLS 1.2+)",
                    ],
                    evidence_backed=True,
                    related_finding_ids=[f.finding_id for f in transport_hits],
                    severity=Severity.HIGH if any(f.severity == Severity.HIGH for f in transport_hits) else Severity.MEDIUM,
                )
            )

        # 3. Elevation of Privilege / Information Disclosure — Browser Defense & Session Security
        browser_hits = _matching(("WEB-HDR-CSP-", "WEB-CSP-WEAK-", "WEB-COOKIE-", "WEB-HDR-CLICKJACKING", "WEB-CORS-"))
        if browser_hits:
            has_csp_gap = any(f.finding_id.startswith(("WEB-HDR-CSP-", "WEB-CSP-WEAK-")) for f in browser_hits)
            has_cookie_gap = any(f.finding_id.startswith("WEB-COOKIE-") for f in browser_hits)
            has_clickjack_gap = any(f.finding_id == "WEB-HDR-CLICKJACKING" for f in browser_hits)
            has_cors_gap = any(f.finding_id.startswith("WEB-CORS-") for f in browser_hits)
            missing_ctrls: list[str] = []
            if has_csp_gap:
                missing_ctrls.append("Strict CSP (hash/nonce)")
            if has_cookie_gap:
                missing_ctrls.append("Cookie HttpOnly/Secure/SameSite")
            if has_clickjack_gap:
                missing_ctrls.append("frame-ancestors / X-Frame-Options")
            if has_cors_gap:
                missing_ctrls.append("Strict CORS Allowlist")
            gap_text = ", ".join(missing_ctrls)
            scenarios.append(
                ThreatScenario(
                    threat_id="TM-STRIDE-E-03",
                    stride_category="Elevation of Privilege / Information Disclosure",
                    risk_domain="Client-Side Defense-in-Depth & Browser Hardening",
                    title="Pelemahan Pertahanan Browser terhadap Penyalahgunaan DOM & UI Redress",
                    affected_assets=[target_label, "User Browser DOM & Client Context"],
                    trust_boundary="Untrusted Browser Content / Cross-Origin Sites <-> User Browser Context",
                    conceptual_scenario=(
                        f"Kesenjangan kontrol teramati ({gap_text}) menghilangkan lapisan pertahanan sekunder browser "
                        "jika di kemudian hari terdapat celah input, penyematan iframe asing, atau skrip pihak ketiga terkompromi."
                    ),
                    failed_or_missing_controls=missing_ctrls,
                    user_impact="Pengunjung lebih rentan terhadap manipulasi tampilan/DOM atau klik tidak disadari (UI redress).",
                    business_impact="Potensi penyalahgunaan interaksi pengguna dan penurunan kepercayaan terhadap keamanan website.",
                    preventive_controls=[
                        "Terapkan CSP ketat berbasis hash (static hosting) atau nonce (SSR) tanpa 'unsafe-eval'",
                        "Tambahkan X-Frame-Options: DENY dan CSP frame-ancestors 'none'",
                        "Bila aplikasi menggunakan sesi/login (verifikasi Mode D), kunci cookie dengan HttpOnly; Secure; SameSite=Lax/Strict",
                    ],
                    evidence_backed=True,
                    related_finding_ids=[f.finding_id for f in browser_hits],
                    severity=Severity.HIGH if any(f.severity == Severity.HIGH for f in browser_hits) else Severity.MEDIUM,
                )
            )

        # 4. Supply Chain & Dependency Integrity (Client-side & Server-side)
        sc_hits = _matching(("WEB-SUPPLYCHAIN-", "WEB-DEP-OUTDATED-", "SC-", "PIPAUDIT-", "SARIF-OSV"))
        if sc_hits:
            scenarios.append(
                ThreatScenario(
                    threat_id="TM-STRIDE-T-04",
                    stride_category="Tampering",
                    risk_domain="Software & Client-Side Supply Chain Security",
                    title="Risiko Integritas Komponen Pihak Ketiga (Client CDN / Dependency)",
                    affected_assets=[target_label, "Third-Party Dependencies & External Scripts"],
                    trust_boundary="External Package Registries / CDNs <-> Application Runtime",
                    conceptual_scenario=(
                        "Penggunaan pustaka lawas, dependensi dengan kerentanan terdaftar, atau skrip eksternal "
                        "tanpa Subresource Integrity (SRI) memperluas permukaan risiko rantai pasok apabila "
                        "komponen hulu atau CDN mengalami kompromi."
                    ),
                    failed_or_missing_controls=["Subresource Integrity (SRI)", "Automated SCA / SBOM governance"],
                    user_impact="Skrip klien tidak sah dapat memanipulasi tampilan atau menangkap input sensitif pengguna.",
                    business_impact="Insiden keamanan rantai pasok (skimming/supply-chain breach) dan kewajiban pemulihan luas.",
                    preventive_controls=[
                        "Pasang atribut integrity (SRI) & crossorigin pada skrip CDN atau self-host aset kritis",
                        "Jalankan pemindaian SCA berkala (OSV-Scanner/pip-audit) & SBOM (Syft) di CI/CD",
                        "Perbarui dependensi frontend & backend sesuai kebijakan patching berbasis KEV/EPSS",
                    ],
                    evidence_backed=True,
                    related_finding_ids=[f.finding_id for f in sc_hits],
                    severity=Severity.HIGH if any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in sc_hits) else Severity.MEDIUM,
                )
            )

        # 5. API & Backend Access Control / Code Security
        api_sast_hits = _matching(("API-SPEC-", "SAST-", "BANDIT-", "SARIF-GITLEAKS"))
        if api_sast_hits:
            scenarios.append(
                ThreatScenario(
                    threat_id="TM-STRIDE-AE-05",
                    stride_category="Elevation of Privilege / Tampering",
                    risk_domain="API Security, Secrets & Backend Code Integrity",
                    title="Kelemahan Kontrol Akses API, Validasi Input, atau Pengelolaan Secret",
                    affected_assets=["Backend API / Application Source Code"],
                    trust_boundary="External API Callers <-> Backend Business Logic & Data Store",
                    conceptual_scenario=(
                        "Spesifikasi API tanpa deklarasi autentikasi, schema yang menerima properti bebas, "
                        "eksekusi dinamis/shell berbahaya, atau secret hardcoded dapat memicu akses tidak sah "
                        "atau modifikasi data lintas batas kepercayaan."
                    ),
                    failed_or_missing_controls=["API AuthN/AuthZ enforcement", "Strict DTO schema validation", "Secret Management"],
                    user_impact="Data akun pengguna lain atau integritas transaksi berisiko terpengaruh.",
                    business_impact="Risiko kebocoran data masif, manipulasi logika bisnis, dan kerugian operasional.",
                    preventive_controls=[
                        "Terapkan autentikasi dan otorisasi RBAC/ABAC pada setiap endpoint backend",
                        "Matikan additionalProperties: true dan gunakan allowlist DTO ketat",
                        "Pindahkan seluruh secret ke Secret Manager dan blokir eval/shell=True melalui CI SAST",
                    ],
                    evidence_backed=True,
                    related_finding_ids=[f.finding_id for f in api_sast_hits],
                    severity=Severity.HIGH,
                )
            )

        # 6. Identity & Account Security Checklist (V4 Section 8 — explicitly marks NOT ASSESSED areas!)
        if profile and profile.observable_auth_mechanisms:
            scenarios.append(
                ThreatScenario(
                    threat_id="TM-IDENTITY-06",
                    stride_category="Spoofing / Repudiation",
                    risk_domain="Identity & Account Lifecycle Security",
                    title="Verifikasi Kontrol Keamanan Akun & Identitas (Memerlukan Audit Mode C/D)",
                    affected_assets=[f"Authentication Surface ({target_label})"],
                    trust_boundary="Anonymous Visitors <-> Authenticated User Accounts",
                    conceptual_scenario=(
                        "Teramati permukaan autentikasi publik pada website. Kontrol kritis seperti "
                        "verifikasi kepemilikan email, kebijakan password, proteksi brute-force/anti-abuse, "
                        "keamanan reset password, MFA, siklus hidup sesi, dan RBAC backend TIDAK dapat "
                        "diverifikasi secara menyeluruh dari observasi pasif saja."
                    ),
                    failed_or_missing_controls=["NOT ASSESSED pada Mode A/B — memerlukan akun uji / akses source code"],
                    user_impact="Kelemahan pada siklus akun (jika ada) dapat berdampak langsung pada keamanan identitas pengguna.",
                    business_impact="Risiko pengambilalihan akun, penyalahgunaan registrasi, dan insiden privasi.",
                    preventive_controls=[
                        "Wajibkan verifikasi kepemilikan email dengan token acak berdurasi singkat & sekali pakai",
                        "Terapkan rate limiting, lockout adaptif, MFA untuk akun sensitif, dan rotasi sesi saat login",
                        "Lakukan audit lanjutan Mode D (source code review) atau Mode C terotorisasi pada staging",
                    ],
                    evidence_backed=False,
                    related_finding_ids=[],
                    severity=Severity.INFO,
                )
            )

        return scenarios
