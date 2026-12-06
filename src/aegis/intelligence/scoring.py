"""Official FIRST.org CVSS v3.1 Base Score Calculator & Evidence Confidence Calibrator.

Pure-Python implementation of the open FIRST CVSS v3.1 specification (zero LGPL dependency),
producing deterministic vector strings, exact rounded Base Scores, and transparent calibration rationale.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from aegis.models import AegisFinding, ConfidenceCalibration, FindingStatus, Severity

# Official FIRST.org CVSS v3.1 Base Metric weights
AV_W = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_W = {"L": 0.77, "H": 0.44}
UI_W = {"N": 0.85, "R": 0.62}
CIA_W = {"N": 0.00, "L": 0.22, "H": 0.56}
PR_W_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_W_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}


def _roundup_cvss(value: float) -> float:
    """Official FIRST CVSS v3.1 Roundup function (integer arithmetic avoids FP drift)."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


@dataclass(frozen=True)
class CvssResult:
    vector: str
    score: float
    severity: Severity
    rationale: str


def calculate_cvss31(vector: str, rationale: str = "") -> CvssResult:
    """Computes exact FIRST.org CVSS v3.1 Base Score from a valid CVSS:3.1 vector string."""
    parts = vector.strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError(f"Invalid CVSS v3.1 vector prefix: {vector!r}")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        k, _, v = part.partition(":")
        metrics[k] = v
    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [m for m in required if m not in metrics]
    if missing:
        raise ValueError(f"Missing CVSS v3.1 metrics {missing} in {vector!r}")

    scope = metrics["S"]
    av = AV_W[metrics["AV"]]
    ac = AC_W[metrics["AC"]]
    pr = (PR_W_CHANGED if scope == "C" else PR_W_UNCHANGED)[metrics["PR"]]
    ui = UI_W[metrics["UI"]]
    c_val = CIA_W[metrics["C"]]
    i_val = CIA_W[metrics["I"]]
    a_val = CIA_W[metrics["A"]]

    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup_cvss(min(impact + exploitability, 10.0))
    else:
        score = _roundup_cvss(min(1.08 * (impact + exploitability), 10.0))

    if score >= 9.0:
        sev = Severity.CRITICAL
    elif score >= 7.0:
        sev = Severity.HIGH
    elif score >= 4.0:
        sev = Severity.MEDIUM
    elif score > 0.0:
        sev = Severity.LOW
    else:
        sev = Severity.INFO

    return CvssResult(
        vector=vector,
        score=round(score, 1),
        severity=sev,
        rationale=rationale or f"Dihitung deterministik sesuai spesifikasi FIRST CVSS v3.1 dari vektor {vector}.",
    )


# Evidence-backed CVSS v3.1 base vectors by finding prefix / CWE (defensive posture baselines)
FINDING_CVSS_VECTORS: dict[str, tuple[str, str]] = {
    "DNS-SPF-MULTIPLE-PERMERROR": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:L",
        "AV:N/AC:L (DNS publik tanpa auth), UI:R (penerima email tertipu / email sah gagal), I:L/A:L (integritas identitas pengirim & ketersediaan deliverability email).",
    ),
    "DNS-SPF-MISSING-OR-WEAK": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "AV:N/AC:L (DNS publik), UI:R (memerlukan interaksi penerima email), I:L (pemalsuan identitas pengirim).",
    ),
    "DNS-DMARC-MISSING-OR-NONE": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "AV:N/AC:H (bergantung pada SPF/DKIM & filter penerima), UI:R (interaksi korban), I:L (spoofing domain).",
    ),
    "WEB-HDR-CSP-MISSING": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H (hardening sekunder — butuh celah XSS/injeksi lain untuk terpicu), UI:R (interaksi browser korban), C:L/I:L.",
    ),
    "WEB-CSP-WEAK-DIRECTIVES": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H (hardening sekunder dilemahkan oleh unsafe-inline/unsafe-eval), UI:R, C:L/I:L.",
    ),
    "WEB-HDR-CLICKJACKING": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "AV:N/AC:L (embedding iframe publik), UI:R (korban perlu mengklik elemen), I:L (aksi UI tidak disengaja).",
    ),
    "WEB-HDR-XCTO-MISSING": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "AV:N/AC:H (butuh respons ambiguitas MIME & browser lama), UI:R, C:L.",
    ),
    "WEB-HDR-REFERRER-MISSING": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "AV:N/AC:H (hanya berdampak jika URL memuat parameter sensitif & klik tautan keluar), UI:R, C:L.",
    ),
    "WEB-HDR-HSTS-MISSING": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H (memerlukan posisi MitM pada koneksi awal), UI:R, C:L/I:L.",
    ),
    "WEB-HTTP-NO-HTTPS-REDIRECT": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "AV:N/AC:H (posisi MitM pada jaringan tidak tepercaya), UI:R (akses via http://), C:H/I:L.",
    ),
    "WEB-INFO-BANNER": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "AV:N/AC:L/PR:N/UI:N (header publik langsung terlihat), C:L (eksposur metadata versi).",
    ),
    "WEB-CORS-WILDCARD-CREDS": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "AV:N/AC:L/UI:R (permintaan lintas origin saat pengguna aktif), C:H/I:L.",
    ),
    "WEB-COOKIE-FLAGS-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H (butuh XSS/MitM/CSRF untuk menyalahgunakan cookie), UI:R, C:L/I:L.",
    ),
    "WEB-SUPPLYCHAIN-SRI-MISSING": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H (memerlukan kompromi pihak ketiga/CDN terlebih dahulu), UI:R, C:L/I:L.",
    ),
    "WEB-DEP-OUTDATED-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H (indikasi versi — memerlukan alur input rentan pada aplikasi), UI:R, C:L/I:L.",
    ),
    "WEB-JS-EXPOSED-SECRET-": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "AV:N/AC:L/PR:N (kredensial terbaca langsung dari JS bundle publik di browser), C:H/I:H.",
    ),
    "WEB-JS-SOURCEMAP-EXPOSED": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "AV:N/AC:L/PR:N (berkas .js.map dapat diunduh publik tanpa autentikasi), C:L.",
    ),
    "WEB-JS-TOKEN-IN-LOCALSTORAGE": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H/UI:R (memerlukan celah XSS pada origin yang sama untuk membaca localStorage), C:L/I:L.",
    ),
    "WEB-ERROR-STACKTRACE-LEAK": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "AV:N/AC:L/PR:N (stack trace/pesan internal tampil langsung pada respons error publik), C:L.",
    ),
    "WEB-API-PUBLIC-SPEC-EXPOSED": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "AV:N/AC:L/PR:N (spesifikasi OpenAPI/Swagger dapat diunduh langsung secara publik tanpa autentikasi), C:L.",
    ),
    "WEB-CONFIG-HEADER-DRIFT": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "AV:N/AC:H/UI:R (inkonsistensi penerapan security header antar-halaman membuat sub-rute sensitif kehilangan proteksi CSP/XFO/XCTO), C:L/I:L.",
    ),
    "DNS-SPF-LOOKUP-LIMIT-EXCEEDED": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "AV:N/AC:L/PR:N (pelanggaran batas 10 DNS lookup RFC 7208 menyebabkan SPF PermError), I:L.",
    ),
    "DNS-SUBDOMAIN-TAKEOVER-RISK-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "AV:N/AC:H/UI:R/S:C (indikasi dangling CNAME NXDOMAIN pada penyedia cloud berisiko), C:H/I:H.",
    ),
    "WEB-MIXED-CONTENT-SCRIPTS": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "AV:N/AC:H (MitM pada skrip aktif HTTP), UI:R, C:H/I:H (eksekusi JS penuh di origin).",
    ),
    "WEB-AUTH-FORM-PLAINTEXT-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "AV:N/AC:H (intersepsi jaringan saat login HTTP polos), UI:R, C:H (paparan kredensial).",
    ),
    "SAST-SEC-": (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "AV:N/AC:L/PR:L (akses baca repositori/artefak), C:H/I:H (penyalahgunaan kredensial layanan hilir).",
    ),
    "SAST-PY-DYNAMIC-EXEC-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "AV:N/AC:H (bergantung pada ketercapaian input tak tepercaya ke eval/exec), C:H/I:H/A:H.",
    ),
    "SAST-PY-SUBPROCESS-SHELL-": (
        "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "AV:N/AC:H/PR:L (bergantung pada input argumen ke shell=True), C:H/I:H/A:H.",
    ),
    "SAST-PY-TLS-VERIFY-OFF-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "AV:N/AC:H (posisi MitM pada koneksi keluar), C:H/I:L.",
    ),
    "SAST-PY-WEAK-HASH-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "AV:N/AC:H (bergantung pada konteks penggunaan hash), C:L/I:L.",
    ),
    "API-SPEC-HTTP-PLAINTEXT-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "AV:N/AC:H (intersepsi lalu lintas API tanpa TLS), C:H/I:L.",
    ),
    "API-SPEC-APIKEY-QUERY-": (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "AV:N/AC:L/PR:L (akses ke log proxy/CDN/browser history), C:H (paparan API key).",
    ),
    "API-SPEC-NO-AUTH-": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
        "AV:N/AC:L/PR:N (indikasi spec tanpa security scheme pada operasi mutasi), C:L/I:H.",
    ),
    "API-SPEC-MASS-ASSIGN-": (
        "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N",
        "AV:N/AC:H/PR:L (bergantung pada binding DTO backend), I:L.",
    ),
    "SAST-PY-SQLI-": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "AV:N/AC:L (query SQL dinamis berbasis string), C:H/I:H/A:L.",
    ),
    "SAST-PY-UNSAFE-DESER-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "AV:N/AC:H (bergantung pada ketercapaian input tak tepercaya ke pickle/yaml.load), C:H/I:H/A:H.",
    ),
    "SAST-PY-ROUTE-NO-AUTHZ-": (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
        "AV:N/AC:L/PR:L (endpoint mutasi berparameter ID tanpa guard AuthN/AuthZ eksplisit), C:L/I:H.",
    ),
    "SAST-JS-DOM-XSS-": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "AV:N/AC:L/UI:R/S:C (potensi eksekusi skrip di browser jika input tidak disanitasi), C:L/I:L.",
    ),
    "SAST-JS-CHILD-EXEC-": (
        "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "AV:N/AC:H/PR:L (interpolasi perintah shell Node.js), C:H/I:H/A:H.",
    ),
    "SAST-JS-DYNAMIC-EVAL-": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "AV:N/AC:H (eksekusi kode dinamis eval/Function), C:H/I:H/A:H.",
    ),
    "SAST-JS-ROUTE-NO-AUTHZ-": (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
        "AV:N/AC:L/PR:L (route mutasi Express berparameter ID tanpa middleware auth), C:L/I:H.",
    ),
    "ACTIVE-CORS-ORIGIN-REFLECTION": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "AV:N/AC:L/UI:R (Mode C mengonfirmasi refleksi Origin arbitrer pada respons HTTP), C:H/I:L.",
    ),
    "ACTIVE-HTTP-TRACE-ENABLED": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "AV:N/AC:H/UI:R (metode TRACE aktif di respons OPTIONS), C:L.",
    ),
    "ACTIVE-SENSITIVE-EXPOSURE-": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "AV:N/AC:L/PR:N (Mode C mengonfirmasi eksposur berkas/endpoint sensitif langsung via HTTP 200), C:H.",
    ),
    "ACTIVE-CACHE-SENSITIVE-ROUTE": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "AV:N/AC:H/UI:R (rute sensitif tanpa Cache-Control: no-store pada perangkat bersama), C:L.",
    ),
    "ACTIVE-UNAUTH-RESTRICTED-": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "AV:N/AC:L/PR:N (Mode C mengonfirmasi akses HTTP 200 tanpa token pada rute terbatas), C:H/I:L.",
    ),
}


def calibrate_finding_scoring(finding: AegisFinding) -> AegisFinding:
    """Applies deterministic FIRST CVSS v3.1 vector calculation and transparent confidence calibration."""
    updates: dict[str, object] = {}

    # 1. CVSS v3.1 Vector + Exact Score (for non-INFO findings)
    if finding.severity != Severity.INFO:
        matched = next(
            (val for prefix, val in FINDING_CVSS_VECTORS.items() if finding.finding_id.startswith(prefix)),
            None,
        )
        if matched:
            vec, rationale = matched
            cvss = calculate_cvss31(vec, rationale)
            updates["cvss_vector"] = cvss.vector
            updates["cvss_score"] = cvss.score
            updates["cvss_rationale"] = cvss.rationale
        elif finding.cvss_score is not None and not finding.cvss_vector:
            updates["cvss_rationale"] = (
                "Skor estimasi dari scanner sumber; vektor CVSS v3.1 penuh memerlukan verifikasi kontekstual."
            )
    else:
        updates["cvss_score"] = None
        updates["cvss_vector"] = None
        updates["cvss_rationale"] = "Temuan bersifat INFORMATIONAL (best practice / defense-in-depth); tidak diberi skor CVSS."

    # 2. Transparent Confidence Calibration Formula (no arbitrary magic numbers)
    if finding.finding_id.startswith(("WEB-HDR-", "WEB-CSP-", "WEB-COOKIE-", "WEB-HTTP-", "WEB-INFO-", "WEB-CORS-", "WEB-CONFIG-", "WEB-API-", "DNS-", "TLS-", "WEB-HYGIENE-", "WEB-SUPPLYCHAIN-", "WEB-MIXED-", "WEB-AUTH-FORM-", "WEB-JS-SOURCEMAP-", "WEB-JS-EXPOSED-SECRET-", "WEB-JS-BAAS-", "WEB-ERROR-STACKTRACE-", "ACTIVE-")):
        ev_type = "DIRECT_PROTOCOL_OR_DOM_OBSERVATION"
        base_score = 0.90
        fp_penalty = 0.02
    elif finding.finding_id.startswith(("SAST-SEC-", "SAST-PY-", "SAST-JS-", "BANDIT-", "SARIF-GITLEAKS", "PIPAUDIT-")):
        ev_type = "DIRECT_STATIC_AST_OR_ADVISORY_MATCH"
        base_score = 0.88
        fp_penalty = 0.04 if finding.validation_status == FindingStatus.POTENTIAL else 0.02
    elif finding.finding_id.startswith(("WEB-DEP-OUTDATED-", "WEB-JS-TOKEN-")):
        ev_type = "VERSION_SIGNATURE_HEURISTIC"
        base_score = 0.72
        fp_penalty = 0.12  # Version match != confirmed exploitability
    elif finding.finding_id.startswith("API-SPEC-"):
        ev_type = "STATIC_SPEC_CONTRACT_ANALYSIS"
        base_score = 0.85 if finding.validation_status == FindingStatus.CONFIRMED else 0.75
        fp_penalty = 0.08 if finding.validation_status == FindingStatus.POTENTIAL else 0.02
    else:
        ev_type = "HEURISTIC_OR_SECONDARY_SIGNAL"
        base_score = 0.75
        fp_penalty = 0.10

    corroboration_bonus = 0.05 if finding.related_finding_ids else 0.02
    if finding.validation_status == FindingStatus.CONFIRMED:
        corroboration_bonus += 0.03
    calibrated = round(max(0.30, min(0.99, base_score + corroboration_bonus - fp_penalty)), 2)

    cal_obj = ConfidenceCalibration(
        evidence_type=ev_type,
        base_score=base_score,
        corroboration_bonus=round(corroboration_bonus, 2),
        false_positive_penalty=fp_penalty,
        calibrated_score=calibrated,
        rationale=(
            f"Jenis bukti={ev_type} (base {base_score:.2f}) + bonus korelasi/konfirmasi ({corroboration_bonus:+.2f}) "
            f"- penalti risiko false positive ({fp_penalty:.2f}) = {calibrated:.2f}."
        ),
    )
    updates["confidence"] = calibrated
    updates["confidence_calibration"] = cal_obj
    return finding.model_copy(update=updates)
