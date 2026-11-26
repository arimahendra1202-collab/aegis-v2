"""Threat Intelligence Enricher (CISA KEV + FIRST EPSS) with SQLite Semantic Cache."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx

from aegis.memory.store import AegisMemoryStore
from aegis.models import AegisFinding, Severity

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"


@dataclass(frozen=True)
class CveRiskProfile:
    cve_id: str
    in_cisa_kev: bool
    epss_score: float | None
    epss_percentile: float | None
    composite_priority: str
    rationale: str


def compute_composite_priority(
    in_kev: bool, epss_score: float | None, cvss_score: float | None = None
) -> tuple[str, Severity, str]:
    """Combines active-exploitation ground truth (KEV), 30-day probability (EPSS), and CVSS."""
    if in_kev:
        return (
            "P0_IMMEDIATE_KEV",
            Severity.CRITICAL,
            "Terdaftar di CISA KEV (terbukti dieksploitasi aktif di alam liar).",
        )
    if epss_score is not None and epss_score >= 0.50:
        return (
            "P1_HIGH_EPSS",
            Severity.HIGH,
            f"Probabilitas eksploitasi 30 hari FIRST EPSS tinggi ({epss_score:.2%}).",
        )
    if (epss_score is not None and epss_score >= 0.10) or (cvss_score is not None and cvss_score >= 7.0):
        return (
            "P2_ELEVATED",
            Severity.HIGH if (cvss_score or 0.0) >= 7.0 else Severity.MEDIUM,
            "Memiliki tingkat risiko menengah-tinggi berdasarkan EPSS/CVSS.",
        )
    return (
        "P3_STANDARD",
        Severity.MEDIUM if (cvss_score or 0.0) >= 4.0 else Severity.LOW,
        "Tidak terdaftar di CISA KEV dan probabilitas eksploitasi EPSS rendah.",
    )


class ThreatIntelEnricher:
    """Enriches CVE-bearing findings with CISA KEV & FIRST EPSS, caching results in SQLite memory."""

    def __init__(self, memory: AegisMemoryStore | None = None, timeout: float = 10.0) -> None:
        self.memory = memory
        self.timeout = timeout
        self._kev_set: set[str] | None = None

    def load_kev_catalog(self, *, online: bool = True) -> set[str]:
        if self._kev_set is not None:
            return self._kev_set
        if not online:
            self._kev_set = set()
            return self._kev_set
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(CISA_KEV_URL)
                resp.raise_for_status()
                vulns = resp.json().get("vulnerabilities") or []
            self._kev_set = {str(v.get("cveID", "")).upper() for v in vulns if v.get("cveID")}
            if self.memory:
                self.memory.put(
                    "semantic",
                    "cisa-kev-catalog-summary",
                    f"CISA KEV catalog refreshed: {len(self._kev_set)} known exploited CVEs.",
                    CISA_KEV_URL,
                    confidence=0.98,
                    tags=["cisa-kev", "threat-intel"],
                )
        except Exception:
            self._kev_set = set()
        return self._kev_set

    def lookup_epss(self, cve_id: str, *, online: bool = True) -> tuple[float | None, float | None]:
        norm = cve_id.upper()
        if not online:
            return None, None
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(FIRST_EPSS_URL, params={"cve": norm})
                resp.raise_for_status()
                rows = resp.json().get("data") or []
            if rows:
                score = float(rows[0].get("epss", 0.0))
                pct = float(rows[0].get("percentile", 0.0))
                if self.memory:
                    self.memory.put(
                        "semantic",
                        f"epss:{norm}",
                        json.dumps({"cve": norm, "epss": score, "percentile": pct}),
                        FIRST_EPSS_URL,
                        confidence=0.95,
                        tags=["epss", norm],
                    )
                return score, pct
        except Exception:
            return None, None
        return None, None

    def enrich_cve(self, cve_id: str, *, online: bool = True, cvss_score: float | None = None) -> CveRiskProfile:
        norm = cve_id.upper()
        kev_set = self.load_kev_catalog(online=online)
        in_kev = norm in kev_set
        epss, pct = self.lookup_epss(norm, online=online)
        priority, _, rationale = compute_composite_priority(in_kev, epss, cvss_score)
        return CveRiskProfile(
            cve_id=norm,
            in_cisa_kev=in_kev,
            epss_score=epss,
            epss_percentile=pct,
            composite_priority=priority,
            rationale=rationale,
        )

    def enrich_findings(
        self, findings: list[AegisFinding], *, online: bool = False
    ) -> list[AegisFinding]:
        enriched: list[AegisFinding] = []
        for f in findings:
            if not f.cve_ids:
                enriched.append(f)
                continue
            profiles: list[dict[str, Any]] = []
            escalated_sev = f.severity
            for cve in f.cve_ids[:3]:
                prof = self.enrich_cve(cve, online=online, cvss_score=f.cvss_score)
                profiles.append(prof.__dict__)
                if prof.in_cisa_kev:
                    escalated_sev = Severity.CRITICAL
            meta = dict(f.metadata)
            meta["threat_intel"] = profiles
            enriched.append(f.model_copy(update={"severity": escalated_sev, "metadata": meta}))
        return enriched
