"""Mode A — Passive Public Intelligence Engine (Public DNS, SPF/DMARC/CAA, & Certificate Transparency).

Reuses installed `dnspython` (ISC) and public `crt.sh` JSON API strictly for passive public metadata.
Runs automatically on public domains under MODE_A_PASSIVE_INTEL without requiring a pentest contract.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import httpx

from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    FindingStatus,
    OperationMode,
    RootCauseCategory,
    Severity,
    TechnologySignal,
    ToolExecutionStatus,
)

CAPABILITY_ID = "cap.audit.passive_domain_intel"

TAKEOVER_CNAME_SIGNATURES: dict[str, str] = {
    ".s3.amazonaws.com": "AWS S3 Bucket",
    ".s3-website": "AWS S3 Website",
    ".github.io": "GitHub Pages",
    ".herokuapp.com": "Heroku",
    ".azurewebsites.net": "Azure App Service",
    ".cloudapp.net": "Azure CloudApp",
    ".myshopify.com": "Shopify",
    ".fastly.net": "Fastly CDN",
    ".surge.sh": "Surge.sh",
    ".netlify.app": "Netlify",
    ".pantheonsite.io": "Pantheon",
    ".ghost.io": "Ghost",
    ".herokudns.com": "Heroku DNS",
}


def count_spf_mechanisms_static(spf_record: str) -> tuple[int, list[str]]:
    """Counts RFC 7208 DNS-querying mechanisms in an SPF record (a, mx, ptr, include, exists, redirect)."""
    count = 0
    includes: list[str] = []
    for tok in spf_record.split():
        low = tok.lower().lstrip("+-~?")
        if low.startswith("include:"):
            count += 1
            includes.append(low.split(":", 1)[1])
        elif low.startswith("redirect="):
            count += 1
            includes.append(low.split("=", 1)[1])
        elif low == "a" or low.startswith(("a:", "a/")) or low == "mx" or low.startswith(("mx:", "mx/")) or low == "ptr" or low.startswith("ptr:") or low.startswith("exists:"):
            count += 1
    return count, includes


def evaluate_dangling_cnames(
    cname_map: dict[str, tuple[str, bool]],
) -> tuple[list[str], list[AegisFinding]]:
    """Evaluates passively observed subdomain CNAMEs for potential dangling cloud-takeover risk.

    `cname_map`: mapping `subdomain -> (cname_target, target_resolves_to_ip)`.
    Strictly passive DNS evidence — NEVER attempts claiming/exploitation.
    """
    dangling: list[str] = []
    findings: list[AegisFinding] = []
    for sub, (target, resolves) in cname_map.items():
        if resolves:
            continue
        t_low = target.lower().rstrip(".")
        provider = next(
            (pname for suffix, pname in TAKEOVER_CNAME_SIGNATURES.items() if suffix in f".{t_low}"),
            None,
        )
        if not provider:
            continue
        dangling.append(f"{sub} -> {target} ({provider}, NXDOMAIN)")
        findings.append(
            AegisFinding(
                finding_id=f"DNS-SUBDOMAIN-TAKEOVER-RISK-{sub.replace('.', '-').upper()[:36]}",
                title=f"Indikasi Dangling CNAME / Risiko Subdomain Takeover ({sub} -> {provider})",
                affected_component=f"DNS CNAME {sub}",
                sanitized_evidence=f"Subdomain `{sub}` memiliki CNAME menuju `{target}` ({provider}) yang saat ini tidak ter-resolve (NXDOMAIN).",
                validation_status=FindingStatus.POTENTIAL,
                confidence=0.84,
                severity=Severity.HIGH,
                cwe_id="CWE-284",
                cvss_score=7.5,
                asvs_ref="OWASP ASVS 5.0 V13.1 / EASM DNS Hygiene",
                root_cause=f"Record DNS CNAME `{sub}` masih menunjuk ke resource cloud eksternal (`{provider}`) yang kemungkinan sudah dihapus/tidak aktif.",
                root_cause_category=RootCauseCategory.DEPLOYMENT,
                user_impact="Jika pihak luar berhasil mendaftarkan ulang nama resource yatim pada penyedia cloud tersebut, subdomain resmi klien dapat dipakai untuk phishing atau membaca cookie scope domain induk.",
                business_impact="Risiko penyalahgunaan reputasi domain resmi, phishing pelanggan, dan kebocoran sesi cookie lintas subdomain.",
                remediation=f"Segera hapus record DNS CNAME `{sub}` pada panel DNS jika layanan sudah tidak digunakan, atau klaim/aktifkan kembali resource sah di `{provider}`.",
                retest_plan=f"Jalankan kueri DNS CNAME/A terhadap `{sub}` dan pastikan CNAME menggantung telah dihapus atau mengarah ke resource aktif milik organisasi.",
                external_verification_boundary=(
                    "Pemeriksaan pasif hanya mengonfirmasi DNS CNAME menunjuk ke target NXDOMAIN pada penyedia cloud berisiko; "
                    "AEGIS TIDAK mencoba mendaftarkan atau mengambil alih resource tersebut sehingga ketersediaan klaim aktual di sisi vendor cloud bersifat indikatif."
                ),
                source_capability=CAPABILITY_ID,
            )
        )
    return dangling, findings


def _extract_domain(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    return (parsed.hostname or target).strip().lower().rstrip(".")


class PassiveIntelligenceAuditor:
    """Collects verifiable public DNS, email-security posture (SPF/DMARC/CAA),
    infrastructure provider hints, and Certificate Transparency metadata."""

    def __init__(self, guardian: AuthorizationScopeGuardian, timeout: float = 6.0) -> None:
        self.guardian = guardian
        self.timeout = timeout

    def analyze_domain(
        self,
        target: str,
        contract: AuthorizationContract | None = None,
        *,
        query_dns: bool = True,
        query_ct: bool = True,
        sandbox_localhost_only: bool = False,
    ) -> dict[str, Any]:
        domain = _extract_domain(target)
        decision = self.guardian.authorize(
            contract=contract,
            target=f"https://{domain}",
            method="passive_intel",
            capability_id=CAPABILITY_ID,
            mode=OperationMode.MODE_A_PASSIVE_INTEL,
            sandbox_localhost_only=sandbox_localhost_only,
        )

        dns_records: dict[str, list[str]] = {}
        email_sec: dict[str, Any] = {}
        ct_subs: list[str] = []
        tech_hints: list[TechnologySignal] = []
        findings: list[AegisFinding] = []
        sources: list[str] = []
        limitations: list[str] = []
        tool_statuses: list[ToolExecutionStatus] = []
        ct_status = "NOT_RUN"

        is_local = domain in {"localhost", "127.0.0.1", "::1"}
        if is_local:
            limitations.append(
                "Target merupakan host loopback lokal (sandbox); kueri DNS publik & Certificate Transparency dilewati."
            )
            tool_statuses.append(
                ToolExecutionStatus(tool_name="public_dns", status="SKIPPED", detail="Target loopback sandbox.")
            )
            tool_statuses.append(
                ToolExecutionStatus(tool_name="crt_sh", status="SKIPPED", detail="Target loopback sandbox.")
            )
            return {
                "domain": domain,
                "audit_entry_hash": decision.audit_entry_hash,
                "dns_records": dns_records,
                "email_security": email_sec,
                "ct_subdomains": ct_subs,
                "ct_status": "SKIPPED (sandbox)",
                "tech_hints": tech_hints,
                "findings": findings,
                "sources": ["local_sandbox"],
                "tool_statuses": tool_statuses,
                "limitations": limitations,
            }

        if query_dns:
            t_dns = time.perf_counter()
            dns_records = self._query_public_dns(domain)
            dns_ms = round((time.perf_counter() - t_dns) * 1000, 1)
            resolved_any = bool(dns_records.get("A") or dns_records.get("AAAA") or dns_records.get("NS"))
            if resolved_any:
                sources.append("Public DNS (dnspython)")
                tool_statuses.append(
                    ToolExecutionStatus(
                        tool_name="public_dns",
                        status="OK",
                        detail=f"A={len(dns_records.get('A', []))}, MX={len(dns_records.get('MX', []))}, TXT={len(dns_records.get('TXT', []))}",
                        duration_ms=dns_ms,
                    )
                )
            else:
                tool_statuses.append(
                    ToolExecutionStatus(
                        tool_name="public_dns",
                        status="FAILED",
                        detail=f"Tidak ada record A/AAAA/NS yang berhasil di-resolve untuk {domain}.",
                        duration_ms=dns_ms,
                    )
                )
            email_sec, dns_findings = self._evaluate_dns_posture(domain, dns_records)
            findings.extend(dns_findings)
            tech_hints.extend(self._infer_infra_from_dns(dns_records))
        else:
            tool_statuses.append(
                ToolExecutionStatus(tool_name="public_dns", status="SKIPPED", detail="Dinonaktifkan oleh operator (--no-dns).")
            )

        dangling_cnames: list[str] = []
        if query_ct:
            t_ct = time.perf_counter()
            ct_subs, ct_err = self._query_crt_sh(domain)
            ct_ms = round((time.perf_counter() - t_ct) * 1000, 1)
            if ct_err:
                ct_status = f"FAILED ({ct_err})"
                limitations.append(
                    f"Certificate Transparency (crt.sh) gagal diakses ({ct_err}); hasil CT berstatus TIDAK TERSEDIA, bukan 0 subdomain."
                )
                tool_statuses.append(
                    ToolExecutionStatus(tool_name="crt_sh", status="FAILED", detail=ct_err, duration_ms=ct_ms)
                )
            else:
                ct_status = f"OK ({len(ct_subs)} subdomain)"
                sources.append("Certificate Transparency (crt.sh)")
                tool_statuses.append(
                    ToolExecutionStatus(
                        tool_name="crt_sh",
                        status="OK",
                        detail=f"{len(ct_subs)} subdomain unik teramati.",
                        duration_ms=ct_ms,
                    )
                )
                # V9 Passive Dangling CNAME / Subdomain Takeover Check (bounded to first 12 subdomains)
                if query_dns and ct_subs:
                    cname_map = self._probe_subdomain_cnames(ct_subs[:12])
                    dangling_cnames, takeover_findings = evaluate_dangling_cnames(cname_map)
                    findings.extend(takeover_findings)
        else:
            ct_status = "SKIPPED (--no-ct)"
            tool_statuses.append(
                ToolExecutionStatus(tool_name="crt_sh", status="SKIPPED", detail="Dinonaktifkan oleh operator (--no-ct).")
            )

        return {
            "domain": domain,
            "audit_entry_hash": decision.audit_entry_hash,
            "dns_records": dns_records,
            "email_security": email_sec,
            "ct_subdomains": ct_subs,
            "ct_status": ct_status,
            "dangling_cnames": dangling_cnames,
            "tech_hints": tech_hints,
            "findings": findings,
            "sources": sources,
            "tool_statuses": tool_statuses,
            "limitations": limitations,
        }

    def _query_public_dns(self, domain: str) -> dict[str, list[str]]:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.timeout
        resolver.timeout = min(self.timeout, 4.0)
        records: dict[str, list[str]] = {}
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
            try:
                ans = resolver.resolve(domain, rtype)
                records[rtype] = [r.to_text().strip('"') for r in ans]
            except (dns.exception.DNSException, OSError):
                records[rtype] = []
        # Query DMARC, MTA-STS, TLS-RPT, and DNSSEC DNSKEY passively
        for key, qname, qtype in (
            ("DMARC_TXT", f"_dmarc.{domain}", "TXT"),
            ("MTA_STS_TXT", f"_mta-sts.{domain}", "TXT"),
            ("TLS_RPT_TXT", f"_smtp._tls.{domain}", "TXT"),
            ("DNSKEY", domain, "DNSKEY"),
        ):
            try:
                ans = resolver.resolve(qname, qtype)
                records[key] = [r.to_text().strip('"') for r in ans]
            except (dns.exception.DNSException, OSError):
                records[key] = []
        return records

    def _probe_subdomain_cnames(self, subdomains: list[str]) -> dict[str, tuple[str, bool]]:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = min(self.timeout, 3.0)
        resolver.timeout = 2.0
        cname_map: dict[str, tuple[str, bool]] = {}
        for sub in subdomains:
            try:
                c_ans = resolver.resolve(sub, "CNAME")
                if not c_ans:
                    continue
                cname_target = str(c_ans[0].target).rstrip(".")
                resolves = True
                try:
                    resolver.resolve(cname_target, "A")
                except dns.resolver.NXDOMAIN:
                    resolves = False
                except (dns.exception.DNSException, OSError):
                    resolves = True
                cname_map[sub] = (cname_target, resolves)
            except (dns.exception.DNSException, OSError):
                continue
        return cname_map

    def _evaluate_dns_posture(
        self, domain: str, records: dict[str, list[str]]
    ) -> tuple[dict[str, Any], list[AegisFinding]]:
        findings: list[AegisFinding] = []
        txts = records.get("TXT", [])
        spf_records = [t for t in txts if "v=spf1" in t.lower()]
        dmarc_records = [t for t in records.get("DMARC_TXT", []) if "v=dmarc1" in t.lower()]
        caa_records = records.get("CAA", [])

        spf_policy = "missing"
        if len(spf_records) > 1:
            spf_policy = "multiple_spf_permerror"
        elif spf_records:
            spf_text = spf_records[0].lower()
            if "+all" in spf_text:
                spf_policy = "permissive_plus_all"
            elif "~all" in spf_text:
                spf_policy = "softfail"
            elif "-all" in spf_text:
                spf_policy = "hardfail"
            else:
                spf_policy = "present_other"

        dmarc_policy = "missing"
        if dmarc_records:
            dm_low = dmarc_records[0].lower()
            if "p=reject" in dm_low:
                dmarc_policy = "reject"
            elif "p=quarantine" in dm_low:
                dmarc_policy = "quarantine"
            elif "p=none" in dm_low:
                dmarc_policy = "none_monitor_only"
            else:
                dmarc_policy = "present"

        spf_lookup_count = 0
        if len(spf_records) == 1:
            spf_lookup_count, _ = count_spf_mechanisms_static(spf_records[0])

        email_sec = {
            "mx_count": len(records.get("MX", [])),
            "spf_present": bool(spf_records),
            "spf_policy": spf_policy,
            "spf_raw": spf_records[0] if spf_records else None,
            "spf_records": spf_records,
            "spf_lookup_count": spf_lookup_count,
            "dmarc_present": bool(dmarc_records),
            "dmarc_policy": dmarc_policy,
            "dmarc_raw": dmarc_records[0] if dmarc_records else None,
            "caa_present": bool(caa_records),
            "mta_sts_present": any("v=stsv1" in t.lower() for t in records.get("MTA_STS_TXT", [])),
            "tls_rpt_present": any("v=tlsrptv1" in t.lower() for t in records.get("TLS_RPT_TXT", [])),
            "dnssec_present": bool(records.get("DNSKEY")),
        }

        # Only flag DNS email findings if the domain itself resolved (avoid false findings when offline)
        if not (records.get("A") or records.get("AAAA") or records.get("NS")):
            return email_sec, findings

        if len(spf_records) > 1:
            findings.append(
                AegisFinding(
                    finding_id="DNS-SPF-MULTIPLE-PERMERROR",
                    title=f"Konflik Record DNS SPF Ganda ({len(spf_records)} Record v=spf1 — RFC 7208 PermError)",
                    affected_component=f"DNS TXT {domain}",
                    sanitized_evidence=" | ".join(spf_records),
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.99,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-290",
                    cvss_score=5.3,
                    asvs_ref="RFC 7208 Section 3.2 / OWASP ASVS 5.0 V13.1",
                    root_cause="Domain mempublikasikan lebih dari satu record TXT `v=spf1` terpisah, yang melanggar RFC 7208 dan menyebabkan evaluasi SPF berakhir `PermError` di server email penerima.",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    root_cause_confidence=0.99,
                    user_impact="Email resmi (mis. verifikasi/notifikasi) berisiko masuk folder spam atau gagal verifikasi, sekaligus melemahkan proteksi anti-spoofing.",
                    business_impact="Gangguan deliverability email transaksi/bisnis dan kegagalan alignment DMARC.",
                    remediation="Gabungkan seluruh mekanisme `include:` ke dalam SATU record TXT `v=spf1` tunggal saja, lalu hapus record duplikatnya.",
                    retest_plan=f"Kueri DNS TXT `{domain}` dan pastikan hanya ada tepat 1 record `v=spf1` valid.",
                    source_capability=CAPABILITY_ID,
                )
            )
        elif not spf_records or spf_policy == "permissive_plus_all":
            findings.append(
                AegisFinding(
                    finding_id="DNS-SPF-MISSING-OR-WEAK",
                    title="Record DNS SPF Tidak Ditemukan atau Terlalu Permisif (+all)",
                    affected_component=f"DNS TXT {domain}",
                    sanitized_evidence=f"SPF status={spf_policy}; TXT records checked={len(txts)}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.95,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-290",
                    cvss_score=5.3,
                    asvs_ref="OWASP ASVS 5.0 V13.1",
                    root_cause="Zona DNS domain belum menetapkan daftar server pengirim email sah (SPF).",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    root_cause_confidence=0.95,
                    user_impact="Pelanggan dan mitra bisnis berisiko menerima email phishing yang memalsukan domain organisasi.",
                    business_impact="Kerusakan reputasi merek dan potensi penipuan bisnis (BEC/phishing).",
                    remediation="Tambahkan record TXT SPF yang hanya mengizinkan pengirim email sah dan akhiri dengan `~all` atau `-all`.",
                    retest_plan=f"Jalankan kueri DNS TXT untuk `{domain}` dan pastikan `v=spf1 ... -all` (atau `~all`) aktif.",
                    source_capability=CAPABILITY_ID,
                )
            )

        elif spf_lookup_count > 10:
            findings.append(
                AegisFinding(
                    finding_id="DNS-SPF-LOOKUP-LIMIT-EXCEEDED",
                    title=f"Record DNS SPF Melampaui Batas Maksimal 10 DNS Lookup RFC 7208 ({spf_lookup_count} mekanisme)",
                    affected_component=f"DNS TXT {domain}",
                    sanitized_evidence=f"SPF record memiliki {spf_lookup_count} mekanisme DNS lookup (>10): {spf_records[0][:200]}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.96,
                    severity=Severity.MEDIUM,
                    cwe_id="CWE-290",
                    cvss_score=5.3,
                    asvs_ref="RFC 7208 Section 4.6.4 / OWASP ASVS 5.0 V13.1",
                    root_cause="Terlalu banyak mekanisme `include:`/`a`/`mx`/`redirect=` dalam satu record SPF sehingga melampaui batas keras 10 DNS lookup RFC 7208 dan memicu `PermError`.",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    user_impact="Email resmi domain berisiko gagal verifikasi SPF (PermError) dan ditolak/masuk spam.",
                    business_impact="Gangguan deliverability email bisnis dan melemahnya efektivitas proteksi anti-spoofing.",
                    remediation="Pangkas layanan pengirim email yang sudah tidak dipakai dari record SPF atau terapkan SPF flattening / pemisahan subdomain pengirim agar total DNS lookup <= 10.",
                    retest_plan=f"Evaluasi ulang record TXT SPF `{domain}` dan pastikan jumlah mekanisme DNS lookup <= 10.",
                    external_verification_boundary="Jumlah lookup di atas merupakan batas bawah dari record tingkat puncak; nested include milik penyedia pihak ketiga dapat menambah total lookup lebih tinggi lagi.",
                    source_capability=CAPABILITY_ID,
                )
            )

        if not dmarc_records or dmarc_policy == "none_monitor_only":
            is_missing = not dmarc_records
            findings.append(
                AegisFinding(
                    finding_id="DNS-DMARC-MISSING-OR-NONE",
                    title=(
                        "Record DNS DMARC Tidak Ditemukan"
                        if is_missing
                        else "Kebijakan DMARC Masih Mode Monitoring (p=none)"
                    ),
                    affected_component=f"DNS TXT _dmarc.{domain}",
                    sanitized_evidence=f"DMARC status={dmarc_policy}; raw={dmarc_records[0] if dmarc_records else '<absent>'}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.95,
                    severity=Severity.MEDIUM if is_missing else Severity.LOW,
                    cwe_id="CWE-290",
                    cvss_score=5.3 if is_missing else 3.7,
                    asvs_ref="OWASP ASVS 5.0 V13.1",
                    root_cause="Kebijakan penegakan autentikasi email DMARC belum diterapkan pada DNS.",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    root_cause_confidence=0.95,
                    user_impact="Penerima email tidak mendapatkan instruksi menolak email palsu mengatasnamakan domain.",
                    business_impact="Meningkatkan keberhasilan kampanye phishing memakai nama domain perusahaan.",
                    remediation="Publikasikan `_dmarc.<domain>` bertahap dari `p=none; rua=mailto:...` menuju `p=quarantine` dan `p=reject` setelah DKIM/SPF terverifikasi.",
                    retest_plan=f"Kueri TXT `_dmarc.{domain}` dan verifikasi kebijakan `p=quarantine` atau `p=reject`.",
                    source_capability=CAPABILITY_ID,
                )
            )

        if not caa_records:
            findings.append(
                AegisFinding(
                    finding_id="DNS-CAA-MISSING",
                    title="Record DNS CAA (Certificate Authority Authorization) Tidak Dikonfigurasi",
                    affected_component=f"DNS CAA {domain}",
                    sanitized_evidence=f"DNS CAA untuk {domain} kosong.",
                    validation_status=FindingStatus.INFORMATIONAL,
                    confidence=0.95,
                    severity=Severity.INFO,
                    cwe_id="CWE-295",
                    asvs_ref="OWASP ASVS 5.0 V12.2",
                    root_cause="DNS belum membatasi Certificate Authority mana saja yang boleh menerbitkan sertifikat TLS domain.",
                    root_cause_category=RootCauseCategory.CONFIGURATION,
                    root_cause_confidence=0.95,
                    user_impact="Tidak berdampak langsung, namun mengurangi lapisan pertahanan terhadap penerbitan sertifikat tidak sah.",
                    business_impact="Risiko minor *defense-in-depth* pada manajemen sertifikat domain.",
                    remediation="Tambahkan record DNS CAA (mis. `0 issue \"letsencrypt.org\"` atau CA resmi yang dipakai).",
                    retest_plan=f"Kueri DNS CAA `{domain}` dan pastikan hanya CA resmi yang diizinkan.",
                    source_capability=CAPABILITY_ID,
                )
            )

        return email_sec, findings

    @staticmethod
    def _infer_infra_from_dns(records: dict[str, list[str]]) -> list[TechnologySignal]:
        hints: list[TechnologySignal] = []
        ns_blob = " ".join(records.get("NS", [])).lower()
        mx_blob = " ".join(records.get("MX", [])).lower()
        txt_blob = " ".join(records.get("TXT", [])).lower()

        if "cloudflare" in ns_blob:
            hints.append(
                TechnologySignal(
                    name="Cloudflare DNS/CDN",
                    category="CDN / DNS",
                    evidence=f"NS={records.get('NS', [])[:2]}",
                    confidence=0.98,
                )
            )
        if "awsdns" in ns_blob:
            hints.append(
                TechnologySignal(
                    name="AWS Route 53",
                    category="Cloud DNS",
                    evidence=f"NS={records.get('NS', [])[:2]}",
                    confidence=0.98,
                )
            )
        if "google.com" in mx_blob or "googlemail.com" in mx_blob:
            hints.append(
                TechnologySignal(
                    name="Google Workspace Email",
                    category="Email Infrastructure",
                    evidence=f"MX={records.get('MX', [])[:2]}",
                    confidence=0.95,
                )
            )
        if "protection.outlook.com" in mx_blob:
            hints.append(
                TechnologySignal(
                    name="Microsoft 365 Email",
                    category="Email Infrastructure",
                    evidence=f"MX={records.get('MX', [])[:2]}",
                    confidence=0.95,
                )
            )
        if "google-site-verification" in txt_blob:
            hints.append(
                TechnologySignal(
                    name="Google Search Console Verified",
                    category="Domain Verification",
                    evidence="TXT google-site-verification",
                    confidence=0.95,
                )
            )
        if "hosting-site=" in txt_blob or "199.36.158.100" in records.get("A", []) or "firebase" in txt_blob:
            hints.append(
                TechnologySignal(
                    name="Firebase Hosting",
                    category="Cloud Hosting / Edge CDN",
                    evidence="DNS A=199.36.158.100 / TXT firebase/hosting-site",
                    confidence=0.98,
                )
            )
        if "hostinger" in mx_blob or "dns-parking.com" in ns_blob:
            hints.append(
                TechnologySignal(
                    name="Hostinger DNS & Email",
                    category="DNS / Email Infrastructure",
                    evidence=f"NS={records.get('NS', [])[:2]}, MX={records.get('MX', [])[:2]}",
                    confidence=0.95,
                )
            )
        return hints

    def _query_crt_sh(self, domain: str) -> tuple[list[str], str | None]:
        try:
            with httpx.Client(
                timeout=min(self.timeout, 8.0),
                headers={"User-Agent": "AEGIS-V3-PassiveIntel/0.4"},
            ) as client:
                resp = client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
                if resp.status_code != 200:
                    return [], f"HTTP {resp.status_code}"
                rows = resp.json()
            subs: set[str] = set()
            for row in rows[:300]:
                nv = str(row.get("name_value") or "")
                for line in nv.splitlines():
                    h = line.strip().lower().lstrip("*.")
                    if h and h.endswith(domain):
                        subs.add(h)
            return sorted(subs), None
        except Exception as exc:
            return [], type(exc).__name__
