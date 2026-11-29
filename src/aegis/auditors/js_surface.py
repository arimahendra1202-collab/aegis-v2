"""AEGIS V9 URL-First Public JS Bundle, Client-Side Supply Chain & Source Map Analyzer.

Strictly passive Mode B black-box analysis of JavaScript assets served normally to browsers:
- Inspects bounded same-origin public JS bundles (max_scripts=8, max_bytes=512 KB)
- Detects accidentally bundled client-side secrets (AWS, Stripe sk_live_, GitHub PAT, Supabase service_role,
  private keys) with IMMEDIATE redaction (zero raw secret persistence!)
- Detects publicly downloadable production Source Maps (.js.map) with anti-soft-200 HTML guard
- Detects public Firebase & Supabase client configurations (honest non-alarmist posture advisory)
- Extracts observable client-side API/GraphQL routes & risky token-in-localStorage signals (strictly POTENTIAL)
- Detects outdated frontend libraries beyond jQuery (AngularJS 1.x, Bootstrap < 4, Lodash < 4.17.21, Vue 2.x)
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian, ScopeViolationError
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    ComponentRelation,
    FindingStatus,
    OperationMode,
    RootCauseCategory,
    Severity,
    TechnologySignal,
)

CAPABILITY_ID = "cap.audit.url_first_js_surface"

JS_SECRET_RULES: list[tuple[str, str, re.Pattern[str], Severity]] = [
    ("AWS_ACCESS_KEY", "Hardcoded AWS Access Key ID pada JS Bundle Publik", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.HIGH),
    ("STRIPE_SECRET_KEY", "Stripe Secret/Restricted API Key Terekspos pada JS Bundle Publik", re.compile(r"\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b"), Severity.CRITICAL),
    ("GITHUB_PAT", "GitHub Personal Access Token Terekspos pada JS Bundle Publik", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), Severity.HIGH),
    ("PRIVATE_KEY_PEM", "Material Private Key PEM Terekspos pada JS Bundle Publik", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), Severity.CRITICAL),
    ("SUPABASE_SERVICE_ROLE", "Indikasi Supabase service_role / Secret Key Terekspos pada JS Publik", re.compile(r"""(?i)\b(?:supabase_service_role_key|service_role_key)\b\s*[:=]\s*['"][A-Za-z0-9._-]{20,}['"]"""), Severity.CRITICAL),
    ("HARDCODED_API_SECRET", "Potensi Secret/Private Token Hardcoded pada JS Bundle Publik", re.compile(r"""(?i)\b(?:client_secret|jwt_secret|webhook_secret|db_password|private_api_key)\b\s*[:=]\s*['"][A-Za-z0-9_\-!@#$%^&*]{12,}['"]"""), Severity.HIGH),
]

SOURCEMAP_DIRECTIVE_RE = re.compile(r"//#\s*sourceMappingURL\s*=\s*([^\s'\"<>]+)")
FIREBASE_CONFIG_RE = re.compile(r"""(?i)(?:firebaseConfig|initializeApp)\s*[\(=]\s*\{[^}]{0,400}(?:projectId|authDomain|firebaseapp\.com)""")
SUPABASE_URL_RE = re.compile(r"https://[a-z0-9-]+\.supabase\.co\b", re.IGNORECASE)
API_ROUTE_RE = re.compile(r"""['"](/api/[a-zA-Z0-9_./{}-]{2,80}|/graphql\b|/v[12]/[a-zA-Z0-9_./{}-]{2,80})['"]""")
LOCALSTORAGE_TOKEN_RE = re.compile(r"""localStorage\.setItem\s*\(\s*['"](?:access_?token|auth_?token|jwt|id_?token|refresh_?token)['"]""", re.IGNORECASE)

OUTDATED_LIB_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("AngularJS", re.compile(r"angular(?:\.min)?\.js.*?(1\.\d+\.\d+)|angularjs/(1\.\d+\.\d+)", re.IGNORECASE), "AngularJS 1.x telah End-of-Life (EOL)."),
    ("Bootstrap", re.compile(r"bootstrap[.-]([1-3]\.\d+\.\d+)", re.IGNORECASE), "Bootstrap < 4.x memiliki riwayat kelemahan XSS pada tooltip/popover jika input tidak disanitasi."),
    ("Lodash", re.compile(r"lodash[.-](4\.(?:[0-9]|1[0-6])\.\d+|4\.17\.(?:[0-9]|1\d|20)|3\.\d+\.\d+)", re.IGNORECASE), "Versi Lodash < 4.17.21 berpotensi terkait riwayat prototype pollution."),
    ("Vue.js", re.compile(r"vue[.-](2\.\d+\.\d+)", re.IGNORECASE), "Vue 2.x telah mencapai End-of-Life (EOL)."),
]


class PublicJsSurfaceAnalyzer:
    """Passively inspects public same-origin JavaScript bundles and source maps given only a URL."""

    def __init__(
        self,
        guardian: AuthorizationScopeGuardian,
        *,
        timeout: float = 6.0,
        max_scripts: int = 15,
        max_bytes: int = 512_000,
    ) -> None:
        self.guardian = guardian
        self.timeout = timeout
        self.max_scripts = max_scripts
        self.max_bytes = max_bytes
        self.sanitizer = UntrustedDataSanitizer()

    def analyze_scripts(
        self,
        base_url: str,
        script_urls: list[str],
        *,
        contract: AuthorizationContract | None = None,
        sandbox_localhost_only: bool = False,
    ) -> dict[str, Any]:
        base_parsed = urlparse(base_url)
        base_host = (base_parsed.hostname or "").lower()

        findings: list[AegisFinding] = []
        tech_signals: list[TechnologySignal] = []
        api_routes: list[str] = []
        inspected: list[str] = []
        sourcemaps_exposed: list[str] = []
        component_relations: list[ComponentRelation] = []
        seen_findings: set[str] = set()

        # Check outdated library version hints even on CDN URLs (no download required!)
        for raw_src in script_urls:
            for lib_name, pat, note in OUTDATED_LIB_PATTERNS:
                m = pat.search(raw_src)
                if not m:
                    continue
                ver = next((g for g in m.groups() if g), "legacy")
                fid = f"WEB-DEP-OUTDATED-{lib_name.upper().replace('.', '')}-{ver}"
                if fid in seen_findings:
                    continue
                seen_findings.add(fid)
                tech_signals.append(
                    TechnologySignal(
                        name=lib_name,
                        category="Frontend JS Library",
                        version=ver,
                        evidence=self.sanitizer.sanitize(raw_src, max_length=180).sanitized_text,
                        confidence=0.88,
                        outdated_indication=True,
                        note=note,
                    )
                )
                findings.append(
                    AegisFinding(
                        finding_id=fid,
                        title=f"Indikasi Library Frontend Lawas/EOL: {lib_name} {ver}",
                        affected_component=f"{base_url} [script: {raw_src[:120]}]",
                        sanitized_evidence=f"Referensi skrip publik teramati: {raw_src[:200]}",
                        validation_status=FindingStatus.POTENTIAL,
                        confidence=0.80,
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-1104",
                        cvss_score=5.3,
                        asvs_ref="OWASP ASVS 5.0 V14.2.1",
                        root_cause=f"Halaman publik memuat pustaka {lib_name} versi {ver}. {note}",
                        root_cause_category=RootCauseCategory.INSECURE_DEPENDENCY,
                        user_impact="Pustaka frontend yang sudah EOL tidak menerima patch keamanan resmi.",
                        business_impact="Meningkatkan risiko kerentanan sisi klien dan utang pemeliharaan aplikasi.",
                        remediation=f"Perbarui {lib_name} ke rilis LTS/aktif terbaru yang didukung dan uji regresi antarmuka.",
                        retest_plan=f"Periksa kembali referensi skrip publik dan pastikan {lib_name} {ver} tidak lagi dimuat.",
                        external_verification_boundary=(
                            "Pemeriksaan eksternal hanya mengamati string versi pada URL/aset publik; apakah fungsi rentan "
                            "benar-benar dipanggil dengan input pengguna atau sudah dipatch secara custom belum dapat dipastikan tanpa akses source code."
                        ),
                        source_capability=CAPABILITY_ID,
                    )
                )

        # Fetch bounded SAME-ORIGIN public JS bundles lawfully
        same_origin_scripts: list[str] = []
        for s in script_urls:
            full = urljoin(base_url, s)
            p = urlparse(full)
            if p.scheme in {"http", "https"} and (p.hostname or "").lower() == base_host and full not in same_origin_scripts:
                same_origin_scripts.append(full)

        if not same_origin_scripts:
            return {
                "inspected": inspected,
                "exposed_sourcemaps": sourcemaps_exposed,
                "api_routes": api_routes,
                "tech_signals": tech_signals,
                "component_relations": component_relations,
                "findings": findings,
            }

        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=True,
            headers={"User-Agent": "AEGIS-V9-UrlFirst-PassiveAnalyzer/0.9"},
        ) as client:
            for js_url in same_origin_scripts[: self.max_scripts]:
                try:
                    self.guardian.authorize(
                        contract=contract,
                        target=js_url,
                        method="deep_website_observe",
                        capability_id=CAPABILITY_ID,
                        mode=OperationMode.MODE_B_DEEP_WEBSITE,
                        sandbox_localhost_only=sandbox_localhost_only,
                    )
                except ScopeViolationError as exc:
                    if "rate limit" in str(exc).lower():
                        break
                    raise
                try:
                    resp = client.get(js_url)
                except httpx.HTTPError:
                    continue
                if resp.status_code != 200:
                    continue
                body = resp.text[: self.max_bytes]
                low_head = body[:300].lower().lstrip()
                if not body.strip() or low_head.startswith(("<!doctype html", "<html")):
                    continue

                inspected.append(js_url)

                # 1. Client-side exposed secrets (IMMEDIATELY REDACTED!)
                for rule_id, title, pat, sev in JS_SECRET_RULES:
                    m = pat.search(body)
                    if not m:
                        continue
                    fid = f"WEB-JS-EXPOSED-SECRET-{rule_id}"
                    if fid in seen_findings:
                        continue
                    seen_findings.add(fid)
                    snippet_start = max(0, m.start() - 25)
                    snippet_end = min(len(body), m.end() + 25)
                    raw_snip = body[snippet_start:snippet_end]
                    masked_val = m.group(0)[:6] + "...[REDACTED:JS_SECRET]"
                    safe_snip = self.sanitizer.sanitize(
                        raw_snip.replace(m.group(0), masked_val), max_length=200
                    ).sanitized_text
                    findings.append(
                        AegisFinding(
                            finding_id=fid,
                            title=title,
                            affected_component=js_url,
                            sanitized_evidence=f"Pola secret `{rule_id}` teramati pada JS publik {js_url} (teredaksi): {safe_snip}",
                            validation_status=FindingStatus.CONFIRMED if rule_id != "HARDCODED_API_SECRET" else FindingStatus.POTENTIAL,
                            confidence=0.95 if rule_id != "HARDCODED_API_SECRET" else 0.80,
                            severity=sev,
                            cwe_id="CWE-798",
                            cvss_score=9.1 if sev == Severity.CRITICAL else 7.5,
                            asvs_ref="OWASP ASVS 5.0 V13.3.1",
                            root_cause="Kunci rahasia/kredensial masuk ke dalam bundle JavaScript sisi klien yang diunduh oleh browser publik (mis. kesalahan prefix env publik atau hardcode di kode frontend).",
                            root_cause_category=RootCauseCategory.IMPLEMENTATION,
                            user_impact="Pihak tidak berwenang dapat membaca kunci tersebut dari DevTools browser dan menyalahgunakan layanan hilir.",
                            business_impact="Potensi akses tidak sah ke layanan pembayaran, database, atau cloud serta kerugian finansial langsung.",
                            remediation="Segera cabut/rotasi kunci yang terekspos, pindahkan seluruh panggilan ber-secret ke backend/API server (jangan pernah gunakan prefix publik seperti `NEXT_PUBLIC_`/`VITE_` untuk secret), dan bangun ulang bundle produksi.",
                            retest_plan=f"Unduh ulang `{js_url}` pasca-deploy dan pastikan pola secret `{rule_id}` tidak lagi ditemukan serta kunci lama sudah dinonaktifkan.",
                            external_verification_boundary=(
                                "Pemeriksaan eksternal mengonfirmasi keberadaan pola kredensial pada bundle publik, namun tidak menguji "
                                "keaktifan maupun cakupan izin (permissions/IAM) kunci tersebut pada layanan hilir karena dilarang melakukan akses tidak sah."
                            ),
                            source_capability=CAPABILITY_ID,
                        )
                    )

                # 2. Production Source Map Exposure (.js.map)
                sm_match = SOURCEMAP_DIRECTIVE_RE.search(body[-2000:])
                if sm_match:
                    sm_ref = sm_match.group(1).strip()
                    if not sm_ref.startswith("data:"):
                        sm_url = urljoin(js_url, sm_ref)
                        sm_parsed = urlparse(sm_url)
                        if (sm_parsed.hostname or "").lower() == base_host:
                            try:
                                sm_resp = client.get(sm_url)
                                if sm_resp.status_code == 200:
                                    sm_body = sm_resp.text[:100_000]
                                    if not sm_body.lstrip().lower().startswith(("<!doctype html", "<html")):
                                        sm_json = json.loads(sm_body)
                                        if isinstance(sm_json, dict) and "sources" in sm_json:
                                            sourcemaps_exposed.append(sm_url)
                                            component_relations.append(
                                                ComponentRelation(
                                                    source_component=js_url,
                                                    relation_type="SCRIPT_EXPOSES_SOURCEMAP",
                                                    target_component=sm_url,
                                                    security_note=f"Exposes {len(sm_json.get('sources') or [])} original source files",
                                                )
                                            )
                                            fid = "WEB-JS-SOURCEMAP-EXPOSED"
                                            if fid not in seen_findings:
                                                seen_findings.add(fid)
                                                sample_srcs = [str(x)[:80] for x in (sm_json.get("sources") or [])[:4]]
                                                findings.append(
                                                    AegisFinding(
                                                        finding_id=fid,
                                                        title="Production JavaScript Source Map (.js.map) Dapat Diunduh Publik",
                                                        affected_component=sm_url,
                                                        sanitized_evidence=(
                                                            f"GET {sm_url} -> HTTP 200 JSON valid dengan {len(sm_json.get('sources') or [])} "
                                                            f"entri `sources` (contoh: {', '.join(sample_srcs)})."
                                                        ),
                                                        validation_status=FindingStatus.CONFIRMED,
                                                        confidence=0.96,
                                                        severity=Severity.MEDIUM,
                                                        cwe_id="CWE-540",
                                                        cvss_score=5.3,
                                                        asvs_ref="OWASP ASVS 5.0 V13.1.1",
                                                        root_cause="Pipeline build frontend mempublikasikan berkas `.js.map` ke server produksi bersama bundle produksi.",
                                                        root_cause_category=RootCauseCategory.DEPLOYMENT,
                                                        user_impact="Mempermudah pihak luar merekonstruksi source code frontend asli, alur validasi klien, dan daftar endpoint internal.",
                                                        business_impact="Paparan kekayaan intelektual kode frontend dan percepatan pemetaan permukaan serangan.",
                                                        remediation="Nonaktifkan publikasi source map di lingkungan produksi (`productionBrowserSourceMaps: false` di Next.js, `build.sourcemap: 'hidden'` di Vite/Webpack) dan unggah `.map` hanya ke error tracker privat (mis. Sentry) jika dibutuhkan.",
                                                        retest_plan=f"Kirim GET pasif ke `{sm_url}` dan pastikan mengembalikan HTTP 404/403.",
                                                        external_verification_boundary=(
                                                            "Pemeriksaan eksternal memverifikasi keterbukaan berkas source map frontend; apakah berkas tersebut "
                                                            "memuat logika sensitif tambahan di seluruh chunk lain bergantung pada konfigurasi build proyek."
                                                        ),
                                                        source_capability=CAPABILITY_ID,
                                                    )
                                                )
                            except (httpx.HTTPError, ValueError):
                                pass

                # 3. Public BaaS Configuration Observation (Firebase / Supabase — honest non-alarmist!)
                if FIREBASE_CONFIG_RE.search(body):
                    tech_signals.append(
                        TechnologySignal(
                            name="Firebase Client SDK",
                            category="BaaS / Cloud Backend",
                            evidence=f"Konfigurasi Firebase SDK teramati pada {js_url}",
                            confidence=0.94,
                        )
                    )
                    fid = "WEB-JS-BAAS-FIREBASE-CONFIG"
                    if fid not in seen_findings:
                        seen_findings.add(fid)
                        findings.append(
                            AegisFinding(
                                finding_id=fid,
                                title="Konfigurasi Klien Firebase Teramati pada Bundle Publik (Verifikasi Security Rules Diperlukan)",
                                affected_component=js_url,
                                sanitized_evidence=f"Konfigurasi publik Firebase SDK teramati pada {js_url} (kunci SDK klien bersifat publik secara desain).",
                                validation_status=FindingStatus.INFORMATIONAL,
                                confidence=0.94,
                                severity=Severity.INFO,
                                cwe_id="CWE-284",
                                asvs_ref="OWASP ASVS 5.0 V4.1",
                                root_cause="Aplikasi frontend terhubung langsung ke layanan Firebase dari browser menggunakan Firebase Client SDK.",
                                root_cause_category=RootCauseCategory.ARCHITECTURE_DESIGN,
                                user_impact="Kunci konfigurasi Firebase klien memang dirancang publik, namun keamanan data bergantung 100% pada ketatnya Firestore/RTDB/Storage Security Rules.",
                                business_impact="Bila Security Rules salah dikonfigurasi (mis. `allow read, write: if true`), seluruh data aplikasi berisiko diakses publik.",
                                remediation="Tinjau dan kunci `firestore.rules`, `storage.rules`, serta aktifkan Firebase App Check dan pembatasan HTTP Referer pada Google Cloud API Key.",
                                retest_plan="Audit berkas `firestore.rules`/`storage.rules` (Mode D) atau uji akses dengan Firebase Emulator.",
                                external_verification_boundary=(
                                    "Dari pemeriksaan pasif eksternal, AEGIS TIDAK menguji akses baca/tulis langsung ke database Firestore/Storage klien "
                                    "tanpa izin; apakah Security Rules sudah ketat berstatus NOT ASSESSED hingga tinjauan Mode D dilakukan."
                                ),
                                source_capability=CAPABILITY_ID,
                            )
                        )

                sb_m = SUPABASE_URL_RE.search(body)
                if sb_m:
                    tech_signals.append(
                        TechnologySignal(
                            name="Supabase BaaS",
                            category="BaaS / PostgreSQL Backend",
                            evidence=f"Endpoint Supabase teramati pada {js_url}: {sb_m.group(0)}",
                            confidence=0.95,
                        )
                    )
                    fid = "WEB-JS-BAAS-SUPABASE-CONFIG"
                    if fid not in seen_findings:
                        seen_findings.add(fid)
                        findings.append(
                            AegisFinding(
                                finding_id=fid,
                                title="Konfigurasi Klien Supabase Teramati pada Bundle Publik (Verifikasi PostgreSQL RLS Diperlukan)",
                                affected_component=js_url,
                                sanitized_evidence=f"Endpoint Supabase publik `{sb_m.group(0)}` teramati pada {js_url}.",
                                validation_status=FindingStatus.INFORMATIONAL,
                                confidence=0.94,
                                severity=Severity.INFO,
                                cwe_id="CWE-284",
                                asvs_ref="OWASP ASVS 5.0 V4.1",
                                root_cause="Frontend mengakses backend Supabase langsung dari browser.",
                                root_cause_category=RootCauseCategory.ARCHITECTURE_DESIGN,
                                user_impact="Jika ada tabel pada schema `public` yang belum mengaktifkan Row Level Security (RLS), data dapat terbaca/dimodifikasi menggunakan kunci `anon` publik.",
                                business_impact="Potensi kebocoran basis data pelanggan bila PostgreSQL RLS belum diaktifkan pada seluruh tabel.",
                                remediation="Pastikan `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` aktif di seluruh tabel schema publik, jangan pernah pakai `service_role` di klien, dan gunakan `supabase.auth.getUser()` (bukan `getSession()`) di sisi server.",
                                retest_plan="Verifikasi status RLS di Supabase Dashboard atau audit migrasi SQL melalui Mode D.",
                                external_verification_boundary=(
                                    "Pemeriksaan eksternal pasif TIDAK melakukan query data ke PostgREST/Supabase klien; "
                                    "apakah seluruh tabel telah dilindungi RLS belum dapat dipastikan dari luar tanpa akses Mode D/izin eksplisit."
                                ),
                                source_capability=CAPABILITY_ID,
                            )
                        )

                # 4. Observable API endpoints & localStorage JWT storage signal
                for m_api in API_ROUTE_RE.finditer(body):
                    route = m_api.group(1)
                    if route not in api_routes and len(api_routes) < 25:
                        api_routes.append(route)
                        component_relations.append(
                            ComponentRelation(
                                source_component=js_url,
                                relation_type="SCRIPT_CALLS_API",
                                target_component=route,
                                security_note="API endpoint referenced in client JS bundle",
                            )
                        )

                if LOCALSTORAGE_TOKEN_RE.search(body):
                    fid = "WEB-JS-TOKEN-IN-LOCALSTORAGE"
                    if fid not in seen_findings:
                        seen_findings.add(fid)
                        findings.append(
                            AegisFinding(
                                finding_id=fid,
                                title="Indikasi Penyimpanan Token Autentikasi di browser localStorage",
                                affected_component=js_url,
                                sanitized_evidence=f"Pola `localStorage.setItem(<token/jwt>)` teramati pada bundle publik {js_url}.",
                                validation_status=FindingStatus.POTENTIAL,
                                confidence=0.78,
                                severity=Severity.LOW,
                                cwe_id="CWE-922",
                                cvss_score=3.7,
                                asvs_ref="OWASP ASVS 5.0 V3.3",
                                root_cause="Frontend menyimpan token sesi/JWT di `localStorage` yang dapat diakses oleh seluruh skrip JavaScript pada origin yang sama.",
                                root_cause_category=RootCauseCategory.AUTHENTICATION_DESIGN,
                                user_impact="Apabila terjadi XSS di halaman mana pun pada origin yang sama, token autentikasi di `localStorage` dapat langsung dicuri oleh skrip berbahaya.",
                                business_impact="Memperbesar dampak insiden XSS menjadi pengambilalihan akun pengguna.",
                                remediation="Pindahkan penyimpanan token sesi ke cookie `HttpOnly; Secure; SameSite=Lax` yang dikelola server, disertai CSP ketat.",
                                retest_plan="Periksa kode frontend dan DevTools Application -> Local Storage setelah login untuk memastikan tidak ada token sesi sensitif.",
                                external_verification_boundary=(
                                    "Pemeriksaan eksternal hanya mengamati pola kode statis pada bundle JS; masa berlaku token, "
                                    "cakupan hak akses token, dan apakah jalur kode tersebut aktif saat login pengguna memerlukan uji akun/Mode D."
                                ),
                                source_capability=CAPABILITY_ID,
                            )
                        )

        return {
            "inspected": inspected,
            "exposed_sourcemaps": sourcemaps_exposed,
            "api_routes": api_routes,
            "tech_signals": tech_signals,
            "component_relations": component_relations,
            "findings": findings,
        }
