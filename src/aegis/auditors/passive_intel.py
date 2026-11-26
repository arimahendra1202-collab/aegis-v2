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
        # Query DMARC TXT explicitly
        try:
            dmarc_ans = resolver.resolve(f"_dmarc.{domain}", "TXT")
            records["DMARC_TXT"] = [r.to_text().strip('"') for r in dmarc_ans]
        except (dns.exception.DNSException, OSError):
            records["DMARC_TXT"] = []
        return records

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

        email_sec = {
            "mx_count": len(records.get("MX", [])),
            "spf_present": bool(spf_records),
            "spf_policy": spf_policy,
            "spf_raw": spf_records[0] if spf_records else None,
            "spf_records": spf_records,
            "dmarc_present": bool(dmarc_records),
            "dmarc_policy": dmarc_policy,
            "dmarc_raw": dmarc_records[0] if dmarc_records else None,
            "caa_present": bool(caa_records),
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
