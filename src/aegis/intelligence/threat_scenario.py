"""AEGIS V5 Threat Scenario Intelligence & Paired 8-Question Defense Mapping Engine.

Explains conceptually how each weakness can progress into user/business risk in sequential
plain-language stages — strictly defensive, NEVER an exploit guide — with every stage paired
1-to-1 with an 8-question Defense Mapping breaking the threat chain.
"""

from __future__ import annotations

from aegis.models import AegisFinding, DefenseMappingStep, ThreatChain, ThreatStage


class ThreatScenarioDefenseEngine:
    """Generates step-by-step conceptual Threat Chains paired with Defense-in-Depth Mappings."""

    def enrich(self, findings: list[AegisFinding]) -> list[AegisFinding]:
        return [f.model_copy(update={"threat_chain": self._build_chain(f)}) for f in findings]

    def _build_chain(self, f: AegisFinding) -> ThreatChain:
        fid = f.finding_id
        comp = f.affected_component
        remed = f.remediation_layers
        code_hint = (remed.defensive_code_guidance if remed else None) or f.remediation
        verify_hint = (remed.verification_criteria if remed else None) or f.retest_plan
        reg_hint = (remed.regression_prevention if remed else None) or "Tambahkan tes otomatis di CI/CD."

        if fid.startswith(("DNS-SPF-", "DNS-DMARC-")):
            return ThreatChain(
                finding_id=fid,
                is_hypothetical_progression=True,
                initial_condition=f"Konfigurasi autentikasi email DNS pada `{comp}` belum valid/enforcing ({f.sanitized_evidence}).",
                expected_control="1 record TXT SPF valid (`~all`/`-all`), DKIM aktif, dan DMARC `p=quarantine`/`p=reject`.",
                failed_control=f.failed_security_control or "SPF & DMARC Email Authentication",
                prerequisites=[
                    "Pihak luar mencoba mengirim email memakai alamat pengirim atas nama domain organisasi.",
                    "Server email penerima tidak menolak pesan karena SPF gagal (PermError)/lemah dan DMARC masih `p=none`.",
                ],
                stages=[
                    ThreatStage(
                        stage_number=1,
                        stage_title="Tahap 1 — Kesenjangan Verifikasi DNS",
                        description="Record SPF ganda/lemah dan DMARC `p=none` membuat server email penerima tidak mendapat instruksi tegas untuk menolak pengirim tak sah.",
                        potential_stage_impact="Email resmi berisiko gagal verifikasi (masuk Spam) sementara email palsu tetap lolos.",
                        defense_mapping=DefenseMappingStep(
                            what_can_happen="Evaluasi SPF menghasilkan PermError atau email tak terotorisasi tidak diblokir.",
                            why_possible="DNS mempublikasikan lebih dari satu record `v=spf1` atau kebijakan DMARC hanya mode monitoring.",
                            stopping_control="Record SPF tunggal yang valid (RFC 7208) + DKIM terverifikasi.",
                            system_component_to_fix=comp,
                            recommended_action=code_hint,
                            owner_role="DNS / IT Infrastructure Admin",
                            verification_method=verify_hint,
                            regression_prevention=reg_hint,
                        ),
                    ),
                    ThreatStage(
                        stage_number=2,
                        stage_title="Tahap 2 — Pengiriman Pesan Mengatasnamakan Merek",
                        description="Secara konseptual, pihak tak berwenang dapat mengirim email phishing yang tampak berasal dari domain resmi ke pelanggan atau mitra.",
                        potential_stage_impact="Pelanggan sulit membedakan komunikasi resmi dari email palsu.",
                        defense_mapping=DefenseMappingStep(
                            what_can_happen="Email spoofing masuk ke kotak masuk pelanggan/mitra tanpa penolakan otomatis.",
                            why_possible="DMARC belum disetel ke `p=quarantine` atau `p=reject`.",
                            stopping_control="Penegakan kebijakan DMARC (`p=quarantine` -> `p=reject`) + laporan RUA.",
                            system_component_to_fix=f"DNS TXT _dmarc ({comp})",
                            recommended_action="Aktifkan DKIM di seluruh layanan email lalu tingkatkan DMARC bertahap ke `p=quarantine` dan `p=reject`.",
                            owner_role="DNS / Email Security Admin",
                            verification_method="Kueri DNS `_dmarc` menunjukkan `p=quarantine` atau `p=reject` disertai alamat `rua`.",
                            regression_prevention="Audit rutin laporan agregat DMARC (RUA) mingguan.",
                        ),
                    ),
                    ThreatStage(
                        stage_number=3,
                        stage_title="Tahap 3 — Dampak Kepercayaan & Bisnis",
                        description="Jika penerima terkecoh oleh email palsu (mis. tagihan palsu atau tautan login palsu), timbul kerugian finansial maupun reputasi merek.",
                        potential_stage_impact="Menurunnya kepercayaan pelanggan dan beban penanganan insiden penipuan.",
                        defense_mapping=DefenseMappingStep(
                            what_can_happen="Pelanggan tertipu transaksi/phishing yang mencatut nama bisnis.",
                            why_possible="Tidak ada lapisan proteksi domain email dan kanal pelaporan resmi.",
                            stopping_control="Defense-in-Depth: DMARC `p=reject`, edukasi pelanggan tentang kanal resmi, & publikasi `security.txt`.",
                            system_component_to_fix="Kebijakan Komunikasi Domain & VDP",
                            recommended_action="Sediakan kanal verifikasi kontak resmi di website & publikasikan `/.well-known/security.txt`.",
                            owner_role="Business Owner & Security Lead",
                            verification_method="Uji pengiriman email resmi lolos SPF+DKIM+DMARC Pass dan `security.txt` dapat diakses.",
                            regression_prevention="Jadwalkan pemeriksaan Mode A AEGIS berkala setiap bulan.",
                        ),
                    ),
                ],
                final_impact_if_unfixed="Email transaksi resmi terganggu deliverability-nya dan merek bisnis rentan disalahgunakan untuk phishing.",
            )

        if fid in {"WEB-HDR-CSP-MISSING", "WEB-CSP-WEAK-DIRECTIVES"}:
            return ThreatChain(
                finding_id=fid,
                is_hypothetical_progression=True,
                initial_condition=f"Respons HTTP pada `{comp}` belum menerapkan `Content-Security-Policy` (CSP) yang ketat.",
                expected_control="Header `Content-Security-Policy` enforcing yang membatasi sumber skrip sah.",
                failed_control="Content-Security-Policy (Browser Script Execution Guard)",
                prerequisites=[
                    "Terdapat celah injeksi skrip/HTML di aplikasi ATAU skrip pihak ketiga yang terkompromi di kemudian hari.",
                    "Pengguna membuka halaman terdampak di browser.",
                ],
                stages=[
                    ThreatStage(
                        stage_number=1,
                        stage_title="Tahap 1 — Ketiadaan Batas Eksekusi Browser",
                        description="Browser tidak menerima daftar putih (allowlist) sumber skrip yang diizinkan dari server.",
                        potential_stage_impact="Browser mengizinkan eksekusi skrip inline maupun eksternal tanpa pembatasan kebijakan CSP.",
                        defense_mapping=DefenseMappingStep(
                            what_can_happen="Browser mengeksekusi skrip tak terduga apabila muncul di DOM halaman.",
                            why_possible="Header `Content-Security-Policy` belum dikonfigurasi pada hosting/aplikasi.",
                            stopping_control="CSP `Report-Only` diikuti `Content-Security-Policy` enforcing.",
                            system_component_to_fix=comp,
                            recommended_action=code_hint,
                            owner_role="Frontend / DevOps Engineer",
                            verification_method=verify_hint,
                            regression_prevention=reg_hint,
                        ),
                    ),
                    ThreatStage(
                        stage_number=2,
                        stage_title="Tahap 2 — Amplifikasi Dampak Jika Terjadi Celah Input/Pihak Ketiga",
                        description="Jika suatu hari muncul celah XSS atau dependensi klien bermasalah, tidak ada lapisan CSP untuk menahan pemuatan skrip eksternal atau pengiriman data ke domain asing.",
                        potential_stage_impact="Manipulasi tampilan halaman atau pembacaan data sisi klien yang aktif.",
                        defense_mapping=DefenseMappingStep(
                            what_can_happen="Skrip tak sah membaca DOM sensitif atau mengirim data keluar origin.",
                            why_possible="Tidak ada pembatasan `script-src` & `connect-src` pada CSP serta sanitasi input/output teruji.",
                            stopping_control="Output encoding framework + CSP `script-src`/`connect-src` ketat + cookie `HttpOnly`.",
                            system_component_to_fix="Frontend Template & Konfigurasi Header Hosting",
                            recommended_action="Gunakan output encoding bawaan framework (hindari penyisipan HTML mentah tak tersanitasi), kunci cookie sesi dengan `HttpOnly`, dan enforce CSP.",
                            owner_role="Frontend / Security Engineer",
                            verification_method="Verifikasi DevTools Console bebas error CSP dan header `Content-Security-Policy` aktif.",
                            regression_prevention="SAST otomatis + integration test header keamanan di CI/CD.",
                        ),
                    ),
                ],
                final_impact_if_unfixed="Hilangnya lapisan pertahanan browser penting (defense-in-depth) apabila terjadi celah XSS atau kompromi skrip pihak ketiga.",
            )

        if fid == "WEB-HDR-CLICKJACKING":
            return ThreatChain(
                finding_id=fid,
                is_hypothetical_progression=True,
                initial_condition=f"Halaman pada `{comp}` belum mengirim `X-Frame-Options` maupun CSP `frame-ancestors`.",
                expected_control="Header `X-Frame-Options: DENY` dan `Content-Security-Policy: frame-ancestors 'none'`.",
                failed_control="Anti-Clickjacking Framing Policy",
                prerequisites=[
                    "Situs pihak ketiga menyematkan halaman website ini di dalam iframe tersembunyi.",
                    "Pengguna mengunjungi situs pihak ketiga tersebut sambil memiliki sesi aktif atau mengisi formulir.",
                ],
                stages=[
                    ThreatStage(
                        stage_number=1,
                        stage_title="Tahap 1 — Halaman Dapat Disematkan di Iframe Asing",
                        description="Browser mengizinkan situs lain memuat halaman website ini di dalam elemen `<iframe>`.",
                        potential_stage_impact="Tampilan website dapat dibungkus dalam antarmuka pihak ketiga yang menipu.",
                        defense_mapping=DefenseMappingStep(
                            what_can_happen="Situs eksternal memuat halaman website ini dalam frame transparan.",
                            why_possible="Header `X-Frame-Options` dan `frame-ancestors` tidak dikirim oleh server.",
                            stopping_control="Header `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'`.",
                            system_component_to_fix=comp,
                            recommended_action=code_hint,
                            owner_role="Frontend / DevOps Engineer",
                            verification_method=verify_hint,
                            regression_prevention=reg_hint,
                        ),
                    ),
                    ThreatStage(
                        stage_number=2,
                        stage_title="Tahap 2 — Pengguna Tertipu Melakukan Klik Tak Disengaja",
                        description="Pengguna yang mengira sedang menekan tombol di situs lain dapat tanpa sadar menekan tombol/aksi di halaman website ini.",
                        potential_stage_impact="Perubahan pengaturan atau pengiriman aksi sensitif tanpa persetujuan sadar pengguna.",
                        defense_mapping=DefenseMappingStep(
                            what_can_happen="Aksi sensitif terpicu dalam konteks framing lintas situs.",
                            why_possible="Kombinasi ketiadaan anti-framing dan potensi pengiriman cookie lintas situs.",
                            stopping_control="Anti-framing header + cookie `SameSite=Lax/Strict` + konfirmasi ulang aksi kritis.",
                            system_component_to_fix="Konfigurasi Hosting & Session Middleware",
                            recommended_action="Aktifkan `X-Frame-Options: DENY`, `frame-ancestors 'none'`, dan `SameSite=Lax` pada cookie sesi.",
                            owner_role="Fullstack / Security Engineer",
                            verification_method="Verifikasi header anti-framing hadir dan uji browser menolak embedding di halaman uji lokal.",
                            regression_prevention="Smoke test header keamanan otomatis pada setiap deployment.",
                        ),
                    ),
                ],
                final_impact_if_unfixed="Pengguna berisiko tertipu melakukan aksi sensitif melalui antarmuka palsu (UI redress).",
            )

        # General structured 2-stage Threat Chain & Defense Mapping for all other findings (XCTO, Referrer, CAA, security.txt, SAST, OpenAPI, Cookies, TLS)
        return ThreatChain(
            finding_id=fid,
            is_hypothetical_progression=True,
            initial_condition=f"Terdeteksi kondisi `{f.title}` pada `{comp}`.",
            expected_control=f.failed_security_control or (f.asvs_ref or "Kontrol keamanan OWASP ASVS 5.0"),
            failed_control=f.failed_security_control or f.title,
            prerequisites=[
                f"Kondisi `{f.title}` dibiarkan aktif tanpa kontrol kompensasi yang memadai.",
                "Terdapat interaksi pengguna, konfigurasi terkait, atau akses tak berwenang yang memanfaatkan celah tersebut.",
            ],
            stages=[
                ThreatStage(
                    stage_number=1,
                    stage_title="Tahap 1 — Kesenjangan Kontrol Keamanan Teramati",
                    description=f.problem_description or f.title,
                    potential_stage_impact=f.user_impact,
                    defense_mapping=DefenseMappingStep(
                        what_can_happen=f.conceptual_risk_scenario or f.business_impact,
                        why_possible=f.root_cause,
                        stopping_control=f.failed_security_control or "Hardening konfigurasi / kontrol kode defensif",
                        system_component_to_fix=comp,
                        recommended_action=code_hint,
                        owner_role="Developer / DevOps Engineer",
                        verification_method=verify_hint,
                        regression_prevention=reg_hint,
                    ),
                ),
                ThreatStage(
                    stage_number=2,
                    stage_title="Tahap 2 — Eskalasi Risiko Operasional & Bisnis",
                    description=f"Jika tidak diperbaiki, kelemahan ini berpotensi memperbesar dampak insiden keamanan: {f.business_impact}",
                    potential_stage_impact=f.business_impact,
                    defense_mapping=DefenseMappingStep(
                        what_can_happen=f.business_impact,
                        why_possible="Ketiadaan pertahanan berlapis dan pemeriksaan regresi otomatis.",
                        stopping_control=(remed.defense_in_depth if remed else "Defense-in-Depth & automated verification"),
                        system_component_to_fix=f"{comp} + CI/CD Pipeline",
                        recommended_action=(remed.permanent_remediation if remed else f.remediation),
                        owner_role="Engineering Lead / Security Owner",
                        verification_method=verify_hint,
                        regression_prevention=reg_hint,
                    ),
                ),
            ],
            final_impact_if_unfixed=f.business_impact,
        )
