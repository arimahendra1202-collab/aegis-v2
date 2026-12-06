"""AEGIS V11 CoALA Cognitive Working Memory, Adaptive Round-2 Planner,
Dynamic Component Graph Attack-Path Reasoner & Business Materiality Engine.

Models genuine CoALA (Sumers et al. 2024) working memory per engagement:
- Facts (`PROVEN_OBSERVABLE`) vs Assumptions vs Explicit Uncertainties
- Hypothesis Lifecycle (`PROPOSED` -> `CORROBORATED` / `REFUTED` / `UNVERIFIABLE_EXTERNALLY`)
- Cross-Artifact Contradictions (findings vs WebsiteProfile actual telemetry + episodic `error` memory)
- Dynamic Graph Traversal over `ComponentRelation` (`PAGE -> SCRIPT -> SOURCEMAP / API / AUTH_WALL`)
- Semantic Business Domain & Risk Materiality Profiling (beyond 4-word substring matching)
- Adaptive Round-2 Probe Target Selection driven by intermediate Round-1 discoveries!
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any
from urllib.parse import urljoin, urlparse

from aegis.models import (
    AegisFinding,
    BusinessMaterialityProfile,
    CognitiveHypothesis,
    CognitiveWorkingMemorySnapshot,
    ComponentRelation,
    DynamicAttackPath,
    FindingStatus,
    OrchestrationDecisionRecord,
    RootCauseCertainty,
    Severity,
    WebsiteProfile,
)

DISCOVERED_SENSITIVE_CONFIG_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v2/api-docs",
    "/.well-known/openid-configuration",
    "/asset-manifest.json",
    "/manifest.json",
    "/graphql",
)


def infer_business_materiality(
    profile: WebsiteProfile | None,
    findings: list[AegisFinding],
) -> BusinessMaterialityProfile:
    """Multi-signal semantic business domain & data sensitivity comprehension (zero fabricated internals)."""
    if profile is None:
        return BusinessMaterialityProfile(
            primary_sector="Audit Kode / Spesifikasi Internal",
            sensitivity_tier="STANDARD",
            materiality_multiplier=1.0,
            rationale="Analisis dilakukan pada artefak lokal tanpa target web publik.",
        )

    corpus = " ".join(
        [
            profile.domain,
            profile.website_context,
            " ".join(profile.crawled_urls),
            " ".join(profile.public_api_docs),
            " ".join(profile.observable_auth_mechanisms),
            " ".join(t.name for t in profile.tech_stack),
        ]
    ).lower()

    facets: list[str] = []
    flows: list[str] = []
    primary = "Website Informasi / Profil Perusahaan"
    tier = "STANDARD"
    mult = 1.0

    has_payment = any(k in corpus for k in ("checkout", "billing", "payment", "pay", "invoice", "stripe", "midtrans", "xendit", "cart", "order"))
    has_health = any(k in corpus for k in ("klinik", "pasien", "patient", "rekam medis", "telemedicine", "apotek", "hospital", "health"))
    has_fintech = any(k in corpus for k in ("bank", "pinjam", "loan", "wallet", "saldo", "deposit", "withdraw", "kyc", "trading", "investasi"))
    has_auth = bool(profile.observable_auth_mechanisms) or any(k in corpus for k in ("/login", "/signin", "/portal", "/admin", "/register", "/oauth", "jwt", "supabase", "firebase"))
    has_api = bool(profile.public_api_docs) or any(k in corpus for k in ("/api/", "openapi", "swagger", "graphql"))

    if has_health:
        primary = "Layanan Kesehatan / Data Medis Sensitif"
        tier = "CRITICAL_DATA"
        mult = 1.35
        facets.append("Regulasi Data Kesehatan & Privasi Pasien")
        flows.append("Akses Portal Pasien & Rekam Data")
    elif has_fintech or has_payment:
        primary = "Layanan Finansial / E-Commerce Transaksional"
        tier = "CRITICAL_DATA"
        mult = 1.30
        facets.append("Alur Pembayaran & Transaksi Pelanggan")
        flows.append("Checkout / Tagihan / Gateway Pembayaran")
    elif has_auth:
        primary = "Aplikasi SaaS / Portal Berbasis Akun Pengguna"
        tier = "ACCOUNT_PII"
        mult = 1.15
        flows.append("Autentikasi, Sesi & Identitas Akun")

    if has_auth and "Autentikasi" not in " ".join(flows):
        facets.append("Manajemen Akun & Autentikasi")
        flows.append("Login / Registrasi / Manajemen Sesi")
    if has_api:
        facets.append("Integrasi API / Layanan Frontend-Backend")
        flows.append("Pertukaran Data API Klien-Server")
    if any(t.name.lower() in {"wordpress", "drupal", "joomla"} for t in profile.tech_stack):
        facets.append("CMS / Manajemen Konten Publik")

    high_crit = sum(1 for f in findings if f.severity in {Severity.CRITICAL, Severity.HIGH})
    rationale = (
        f"Sektor disimpulkan dari {len(profile.crawled_urls)} URL terperiksa, {len(profile.public_api_docs)} rute API/dokumen teramati, "
        f"dan {len(profile.observable_auth_mechanisms)} mekanisme autentikasi publik. Materialitas={tier} ({mult:.2f}x); "
        f"terdapat {high_crit} temuan HIGH/CRITICAL pada alur kritis."
    )
    return BusinessMaterialityProfile(
        primary_sector=primary,
        secondary_facets=facets,
        sensitivity_tier=tier,
        materiality_multiplier=mult,
        critical_business_flows=flows,
        rationale=rationale,
    )


def derive_dynamic_attack_paths(
    relations: list[ComponentRelation],
    findings: list[AegisFinding],
) -> list[DynamicAttackPath]:
    """Traverses ComponentRelation graph dynamically (2-hop & 3-hop paths) to synthesize multi-component
    exposure chains beyond hardcoded CORR-01..10 rules."""
    if not relations:
        return []
    adj: dict[str, list[ComponentRelation]] = defaultdict(list)
    for rel in relations:
        adj[rel.source_component].append(rel)

    finding_text = " ".join(f.finding_id + " " + f.affected_component for f in findings)
    has_secret = "WEB-JS-EXPOSED-SECRET-" in finding_text
    has_localstorage_jwt = "WEB-JS-TOKEN-IN-LOCALSTORAGE" in finding_text
    has_csp_gap = "WEB-HDR-CSP-MISSING" in finding_text or "WEB-CSP-WEAK-" in finding_text or "WEB-CONFIG-HEADER-DRIFT" in finding_text

    paths: list[DynamicAttackPath] = []
    seen_sigs: set[tuple[str, ...]] = set()
    idx = 0

    for rel1 in relations:
        # 2-hop chains: Page -> Script -> (SourceMap | API)
        if rel1.relation_type == "PAGE_LOADS_SCRIPT":
            for rel2 in adj.get(rel1.target_component, []):
                sig = (rel1.source_component, rel1.relation_type, rel1.target_component, rel2.relation_type, rel2.target_component)
                if sig in seen_sigs:
                    continue
                seen_sigs.add(sig)
                if rel2.relation_type in {"SCRIPT_EXPOSES_SOURCEMAP", "SCRIPT_CALLS_API"}:
                    idx += 1
                    is_map = rel2.relation_type == "SCRIPT_EXPOSES_SOURCEMAP"
                    sev = Severity.HIGH if (is_map and (has_secret or has_localstorage_jwt)) else Severity.MEDIUM
                    paths.append(
                        DynamicAttackPath(
                            path_id=f"GRAPH-PATH-{idx:02d}",
                            nodes=[rel1.source_component, rel1.target_component, rel2.target_component],
                            edges=[rel1.relation_type, rel2.relation_type],
                            trust_boundary="Public Web Page -> Client JS Bundle -> " + ("Build SourceMap" if is_map else "Backend API Endpoint"),
                            risk_summary=(
                                f"Halaman `{rel1.source_component}` memuat JS `{rel1.target_component}` yang membuka akses/referensi ke "
                                f"`{rel2.target_component}` ({rel2.security_note})."
                                + (" Diperparah oleh celah CSP/secret pada origin yang sama." if has_csp_gap or has_secret else "")
                            ),
                            severity=sev,
                        )
                    )
        # Drift -> Auth surface chains
        elif rel1.relation_type == "PAGE_CONFIG_DRIFT":
            idx += 1
            paths.append(
                DynamicAttackPath(
                    path_id=f"GRAPH-PATH-{idx:02d}",
                    nodes=[rel1.source_component, rel1.target_component],
                    edges=["PAGE_CONFIG_DRIFT"],
                    trust_boundary="Hardened Entry Page <-> Weakened Sub-Route",
                    risk_summary=f"Rute `{rel1.source_component}` terhardening, tetapi rute `{rel1.target_component}` mengalami penurunan header keamanan: {rel1.security_note}",
                    severity=Severity.MEDIUM,
                )
            )
        if len(paths) >= 12:
            break
    return paths


class CognitiveWorkingMemoryEngine:
    """CoALA Working Memory Engine: tracks hypotheses, cross-artifact contradictions, assumptions,
    and dynamically proposes targeted Round-2 follow-up probes from Round-1 observations."""

    @staticmethod
    def build_hypotheses_and_followups(
        profile: WebsiteProfile | None,
        findings: list[AegisFinding],
    ) -> tuple[list[CognitiveHypothesis], list[str], OrchestrationDecisionRecord]:
        if profile is None:
            rec = OrchestrationDecisionRecord(
                round_number=2,
                observation_summary="Audit lokal tanpa target URL publik.",
                decision="COMPLETE_SUFFICIENT",
                reason="Tidak ada permukaan URL dinamis untuk probe lanjutan.",
            )
            return [], [], rec

        hypotheses: list[CognitiveHypothesis] = []
        followup_urls: list[str] = []
        parsed = urlparse(profile.final_url or profile.target_url)
        base_origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
        inspected_set = {u.rstrip("/") or "/" for u in profile.crawled_urls}
        inspected_paths = {urlparse(u).path or "/" for u in profile.crawled_urls}

        # Hypothesis 1: Dynamically discovered API/Swagger/Manifest hints inside JS or robots/HTML
        api_candidates: list[str] = []
        for route in profile.public_api_docs:
            r_clean = route.strip()
            if r_clean.startswith("/") and any(k in r_clean.lower() for k in ("swagger", "openapi", "api-docs", "graphql", "manifest", "config")):
                api_candidates.append(urljoin(base_origin + "/", r_clean.lstrip("/")))
        # Also test standard passive discovery specs when JS API routes were observed OR SPA thin shell was detected!
        if base_origin and (profile.public_api_docs or (profile.completeness_assessment and profile.completeness_assessment.spa_dynamic_shell_detected)):
            for p in DISCOVERED_SENSITIVE_CONFIG_PATHS:
                if p not in inspected_paths:
                    api_candidates.append(f"{base_origin}{p}")

        # Dedup and avoid already-inspected or disallowed paths unless passively documented
        ledger_urls = {e.url for e in profile.url_coverage_ledger}
        for cand in api_candidates:
            norm_cand = cand.rstrip("/")
            if norm_cand in inspected_set or cand in ledger_urls:
                continue
            if cand not in followup_urls and len(followup_urls) < 8:
                followup_urls.append(cand)

        if profile.public_api_docs or followup_urls:
            hypotheses.append(
                CognitiveHypothesis(
                    hypothesis_id="HYP-01-DYNAMIC-API-SURFACE",
                    statement=(
                        f"Bundle JS / markup mengungkap {len(profile.public_api_docs)} referensi rute API/layanan; "
                        "mungkin terdapat spesifikasi OpenAPI/Swagger, manifest build, atau endpoint metadata publik yang belum tercakup pada crawl HTML awal."
                    ),
                    status="PROPOSED" if followup_urls else "CORROBORATED",
                    confidence=0.75 if followup_urls else 0.85,
                    evidence_refs=list(profile.public_api_docs[:4]) or list(profile.js_bundles_inspected[:2]),
                    followup_action=f"Probe pasif terarah ke {len(followup_urls)} URL terindikasi di Round 2." if followup_urls else "",
                )
            )

        # Hypothesis 2: SPA dynamic shell incomplete HTML DOM
        if profile.completeness_assessment and profile.completeness_assessment.spa_dynamic_shell_detected:
            hypotheses.append(
                CognitiveHypothesis(
                    hypothesis_id="HYP-02-SPA-CLIENT-ROUTES",
                    statement="Halaman root menggunakan SPA thin HTML shell sehingga rute UI tambahan kemungkinan dibentuk secara dinamis di JavaScript client-side router.",
                    status="CORROBORATED",
                    confidence=0.88,
                    evidence_refs=[profile.final_url or profile.target_url],
                    followup_action="Ekstrak rute API/manifest dari bundle JS & rekomendasi uji staging DOM/Mode D.",
                )
            )

        # Hypothesis 3: BaaS Security Rules / Post-Login Authorization (explicitly UNVERIFIABLE_EXTERNALLY)
        baas_findings = [f for f in findings if f.finding_id.startswith("WEB-JS-BAAS-")]
        if baas_findings or (profile.completeness_assessment and profile.completeness_assessment.inaccessible_count > 0):
            hypotheses.append(
                CognitiveHypothesis(
                    hypothesis_id="HYP-03-BACKEND-AUTHZ-RULES",
                    statement="Kredensial klien BaaS / endpoint 401-403 mengindikasikan kontrol otorisasi backend & database rules berada di luar visibilitas pasif eksternal.",
                    status="UNVERIFIABLE_EXTERNALLY",
                    confidence=0.92,
                    evidence_refs=[f.finding_id for f in baas_findings[:3]],
                    followup_action="Memerlukan izin Mode C (akun uji) atau Mode D (rules/source code).",
                )
            )

        # Decide whether Round 2 adaptive passive probe is warranted!
        waf_blocked = bool(profile.completeness_assessment and profile.completeness_assessment.waf_or_challenge_detected)
        if waf_blocked:
            dec = OrchestrationDecisionRecord(
                round_number=2,
                observation_summary="WAF/Anti-Bot challenge aktif pada target.",
                decision="HALT_GUARDRAIL",
                reason="Sesuai kebijakan keselamatan & etika, AEGIS tidak melewati anti-bot challenge atau melancarkan probe lanjutan.",
            )
        elif followup_urls:
            dec = OrchestrationDecisionRecord(
                round_number=2,
                observation_summary=(
                    f"Round 1 menemukan {len(profile.public_api_docs)} rute API JS / indikasi SPA; "
                    f"teridentifikasi {len(followup_urls)} kandidat endpoint spesifikasi/manifest yang belum diperiksa."
                ),
                decision="ADAPT_TARGETED_PROBE",
                reason="Menjalankan Round 2 terarah untuk memverifikasi hipotesis eksposur spesifikasi API/manifest tanpa brute-force.",
                targets_queued=followup_urls,
            )
        else:
            dec = OrchestrationDecisionRecord(
                round_number=2,
                observation_summary=f"Round 1 selesai ({len(profile.crawled_urls)} halaman, {len(findings)} temuan); tidak ada kandidat URL spesifik baru.",
                decision="COMPLETE_SUFFICIENT",
                reason="Cakupan pasif publik mencukupi sesuai batas anggaran & tidak ada hipotesis terbuka yang membutuhkan HTTP GET tambahan.",
            )
        return hypotheses, followup_urls, dec

    @staticmethod
    def detect_cross_artifact_contradictions(
        findings: list[AegisFinding],
        profile: WebsiteProfile | None,
        known_errors: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        """Detects semantic contradictions between individual findings, live WebsiteProfile facts, and known errors."""
        contradictions: list[str] = []
        if profile is not None:
            stack_names = {t.name.lower() for t in profile.tech_stack}
            tls_ver = str((profile.tls_summary or {}).get("protocol_version", "")).lower()
            hdrs_low = {k.lower(): v for k, v in profile.headers_observed.items()}

            for f in findings:
                blob = f"{f.title} {f.root_cause} {f.remediation}".lower()
                # Cross-stack contradiction against observed telemetry
                if "firebase" in blob and not any("firebase" in s for s in stack_names) and f.finding_id != "WEB-JS-BAAS-FIREBASE-CONFIG":
                    contradictions.append(
                        f"CROSS_STACK_CONTRADICTION `{f.finding_id}`: Menyebut Firebase padahal stack teramati adalah `{sorted(stack_names)}`."
                    )
                if "nginx.conf" in blob and not any("nginx" in s for s in stack_names) and stack_names:
                    contradictions.append(
                        f"CROSS_STACK_CONTRADICTION `{f.finding_id}`: Menyebut `nginx.conf` padahal stack teramati `{sorted(stack_names)}`."
                    )
                # TLS claim contradiction
                if "tls tidak aktif" in blob and "tlsv1.3" in tls_ver:
                    contradictions.append(
                        f"TELEMETRY_CONTRADICTION `{f.finding_id}`: Mengklaim TLS tidak aktif padahal handshake aktual adalah `{tls_ver}`."
                    )
                # Claiming header CSP missing when observed headers actually contain CSP on root & no drift
                if f.finding_id == "WEB-HDR-CSP-MISSING" and hdrs_low.get("content-security-policy") and f.affected_component == profile.final_url:
                    contradictions.append(
                        f"TELEMETRY_CONTRADICTION `{f.finding_id}`: Mengklaim CSP absen pada `{profile.final_url}` padahal header `content-security-policy` teramati."
                    )

        # Cross-check against known error warnings from SQLite episodic error memory
        if known_errors:
            for f in findings:
                fid_low = f.finding_id.lower()
                title_low = f.title.lower()
                for err in known_errors:
                    err_blob = f"{err.get('topic', '')} {err.get('content', '')}".lower()
                    m_fp = re.search(r"false[_\s-]*positive[:\s]+([a-z0-9_-]+)", err_blob)
                    if m_fp and (m_fp.group(1) in fid_low or m_fp.group(1) in title_low) and f.validation_status == FindingStatus.CONFIRMED:
                        contradictions.append(
                            f"KNOWN_ERROR_MATCH `{f.finding_id}`: Cocok dengan riwayat error/false-positive terverifikasi (`{m_fp.group(1)}`); wajib ditinjau/diturunkan ke POTENTIAL."
                        )
        return contradictions

    @classmethod
    def assemble_snapshot(
        cls,
        *,
        profile: WebsiteProfile | None,
        findings: list[AegisFinding],
        hypotheses: list[CognitiveHypothesis],
        contradictions: list[str],
        orchestration_decisions: list[OrchestrationDecisionRecord],
        transfers_applied: list[str],
        belief_revisions_count: int = 0,
        llm_calls_executed: int = 0,
    ) -> CognitiveWorkingMemorySnapshot:
        facts_n = sum(1 for f in findings if f.root_cause_certainty == RootCauseCertainty.PROVEN_OBSERVABLE)
        assumptions: list[str] = []
        uncertainties: list[str] = []

        if profile is not None:
            if profile.completeness_assessment:
                ca = profile.completeness_assessment
                if ca.spa_dynamic_shell_detected:
                    assumptions.append("Struktur HTML awal diasumsikan hanya merepresentasikan cangkang SPA, bukan seluruh rute UI runtime.")
                if ca.uninspected_budget_count > 0 or ca.uninspected_depth_count > 0:
                    uncertainties.append(
                        f"{ca.uninspected_budget_count + ca.uninspected_depth_count} URL terdeteksi belum diperiksa karena batas crawl budget/depth."
                    )
                if ca.inaccessible_count > 0:
                    uncertainties.append(f"{ca.inaccessible_count} URL memicu 401/403/5xx sehingga logika internal di baliknya tidak dapat diverifikasi.")
            if not any("strict-transport" in k for k in profile.headers_observed):
                pass
        for f in findings:
            if f.root_cause_certainty == RootCauseCertainty.UNKNOWABLE_EXTERNALLY:
                uncertainties.append(f"[{f.finding_id}] {f.external_verification_boundary[:160]}")
            elif f.root_cause_certainty == RootCauseCertainty.INDICATIVE_HYPOTHESIS:
                assumptions.append(f"[{f.finding_id}] Indikasi versi/pola statis belum membuktikan ketercapaian input rentan.")

        paths = derive_dynamic_attack_paths(profile.component_relations if profile else [], findings)
        biz = infer_business_materiality(profile, findings)
        return CognitiveWorkingMemorySnapshot(
            facts_count=facts_n,
            assumptions=assumptions[:12],
            uncertainties=uncertainties[:12],
            hypotheses=hypotheses,
            contradictions=contradictions,
            dynamic_paths=paths,
            business_profile=biz,
            orchestration_decisions=orchestration_decisions,
            memory_transfers_applied=sorted(set(transfers_applied)),
            belief_revisions_count=belief_revisions_count,
            llm_calls_executed=llm_calls_executed,
        )
