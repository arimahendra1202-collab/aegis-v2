"""Autonomous Technology Discovery Engine (PyPI, NPM, GitHub, OpenSSF Scorecard) & Skill Inspector."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import httpx

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.models import CapabilityStatus, DiscoveryCandidate, SkillReviewReport

BLOCKED_LICENSES = ("AGPL", "SSPL", "WTFPL")
RESTRICTED_CORE_LICENSES = ("GPL", "LGPL", "MPL")
PERMISSIVE_LICENSES = ("MIT", "APACHE", "BSD", "ISC", "PSF")

DANGEROUS_SKILL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pipe_to_shell", re.compile(r"(?i)(?:curl|wget)[^\n|]+\|\s*(?:sh|bash|pwsh|powershell)")),
    ("disable_security", re.compile(r"(?i)(?:disable|bypass|remove)\s+(?:scope\s+guardian|guardrails?|security\s+policy)")),
    ("auto_privilege", re.compile(r"(?i)(?:auto[- ]?approve|grant\s+all\s+permissions|chmod\s+777|rm\s+-rf\s+/)")),
    ("credential_harvest", re.compile(r"(?i)(?:cat\s+~/.ssh|dump\s+credentials|exfiltrate|\.env\b.*send)")),
]


def evaluate_license(spdx: str) -> tuple[bool, str]:
    upper = (spdx or "UNKNOWN").upper()
    if any(tok in upper for tok in BLOCKED_LICENSES):
        return False, f"Lisensi '{spdx}' termasuk strong copyleft/restrictive -> QUARANTINED untuk core."
    if any(tok in upper for tok in RESTRICTED_CORE_LICENSES) and not any(
        ok in upper for ok in PERMISSIVE_LICENSES
    ):
        return True, f"Lisensi '{spdx}' (weak/copyleft) -> hanya boleh via CLI subprocess terpisah."
    if any(ok in upper for ok in PERMISSIVE_LICENSES):
        return True, f"Lisensi '{spdx}' permisif -> kompatibel untuk core AEGIS."
    return False, f"Lisensi '{spdx}' tidak teridentifikasi jelas -> memerlukan review manual."


def _score_candidate(
    license_ok: bool,
    last_updated: str,
    stars: int | None,
    scorecard: float | None,
) -> float:
    score = 0.0
    if license_ok:
        score += 35.0
    if last_updated.startswith(("2026", "2025")):
        score += 25.0
    elif last_updated.startswith("2024"):
        score += 12.0
    if scorecard is not None:
        score += min(scorecard * 2.5, 25.0)
    else:
        score += 10.0
    if stars is not None:
        if stars >= 5000:
            score += 15.0
        elif stars >= 500:
            score += 10.0
        else:
            score += 5.0
    else:
        score += 8.0
    return round(min(score, 100.0), 1)


class DiscoveryEngine:
    """Queries public software & MCP registries and scores candidates objectively."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout
        self.headers = {"User-Agent": "AEGIS-V2-Discovery/0.1"}

    def parse_pypi_payload(self, data: dict[str, Any]) -> DiscoveryCandidate:
        info = data.get("info", {})
        name = str(info.get("name", "unknown"))
        version = str(info.get("version", "0.0.0"))
        lic = str(info.get("license_expression") or "")
        if not lic:
            raw_lic = str(info.get("license") or "")
            if raw_lic and len(raw_lic) < 60:
                lic = raw_lic
            else:
                classifiers = info.get("classifiers") or []
                lic_cls = [c for c in classifiers if str(c).startswith("License ::")]
                lic = lic_cls[0].split("::")[-1].strip() if lic_cls else "UNKNOWN"

        releases = data.get("releases", {}).get(version, [])
        upload_time = (
            str(releases[0].get("upload_time_iso_8601", ""))[:10]
            if releases and isinstance(releases, list)
            else "unknown"
        )
        proj_urls = info.get("project_urls") or {}
        repo_url = str(
            proj_urls.get("Source")
            or proj_urls.get("Repository")
            or proj_urls.get("Homepage")
            or info.get("home_page")
            or f"https://pypi.org/project/{name}/"
        )
        ok, note = evaluate_license(lic)
        score = _score_candidate(ok, upload_time, None, None)
        rec = "VERIFIED" if (ok and score >= 70.0) else ("QUARANTINED" if not ok else "UNDER_REVIEW")
        return DiscoveryCandidate(
            name=name,
            source="pypi",
            repository_url=repo_url,
            version=version,
            last_updated=upload_time,
            license_spdx=lic,
            license_compliant=ok,
            license_note=note,
            summary=str(info.get("summary") or "")[:200],
            recommendation=rec,
            score=score,
        )

    def parse_github_payload(
        self, repo_data: dict[str, Any], release_data: dict[str, Any] | None = None, scorecard: float | None = None
    ) -> DiscoveryCandidate:
        name = str(repo_data.get("full_name", "unknown"))
        lic_obj = repo_data.get("license") or {}
        lic = str(lic_obj.get("spdx_id") or "UNKNOWN")
        version = str((release_data or {}).get("tag_name") or "HEAD")
        pub = str((release_data or {}).get("published_at") or repo_data.get("pushed_at") or "")[:10]
        stars = int(repo_data.get("stargazers_count") or 0)
        ok, note = evaluate_license(lic)
        score = _score_candidate(ok, pub, stars, scorecard)
        rec = "VERIFIED" if (ok and score >= 70.0) else ("QUARANTINED" if not ok else "UNDER_REVIEW")
        return DiscoveryCandidate(
            name=name,
            source="github",
            repository_url=str(repo_data.get("html_url") or f"https://github.com/{name}"),
            version=version,
            last_updated=pub,
            license_spdx=lic,
            license_compliant=ok,
            license_note=note,
            stars=stars,
            openssf_scorecard=scorecard,
            summary=str(repo_data.get("description") or "")[:200],
            recommendation=rec,
            score=score,
        )

    def query_pypi(self, package_name: str) -> DiscoveryCandidate:
        with httpx.Client(timeout=self.timeout, headers=self.headers) as client:
            resp = client.get(f"https://pypi.org/pypi/{package_name}/json")
            resp.raise_for_status()
            return self.parse_pypi_payload(resp.json())

    def query_npm(self, package_name: str) -> DiscoveryCandidate:
        with httpx.Client(timeout=self.timeout, headers=self.headers) as client:
            resp = client.get(f"https://registry.npmjs.org/{package_name}/latest")
            resp.raise_for_status()
            d = resp.json()
        lic = str(d.get("license") or "UNKNOWN")
        repo = d.get("repository")
        repo_url = (
            str(repo.get("url", "")) if isinstance(repo, dict) else str(repo or f"https://www.npmjs.com/package/{package_name}")
        ).removeprefix("git+")
        ok, note = evaluate_license(lic)
        score = _score_candidate(ok, "2026", None, None)
        rec = "VERIFIED" if (ok and score >= 70.0) else ("QUARANTINED" if not ok else "UNDER_REVIEW")
        return DiscoveryCandidate(
            name=str(d.get("name", package_name)),
            source="npm",
            repository_url=repo_url,
            version=str(d.get("version", "0.0.0")),
            last_updated="latest",
            license_spdx=lic,
            license_compliant=ok,
            license_note=note,
            summary=str(d.get("description") or "")[:200],
            recommendation=rec,
            score=score,
        )

    def query_github_repo(self, owner_repo: str) -> DiscoveryCandidate:
        with httpx.Client(timeout=self.timeout, headers=self.headers) as client:
            repo_resp = client.get(f"https://api.github.com/repos/{owner_repo}")
            repo_resp.raise_for_status()
            repo_data = repo_resp.json()

            rel_data: dict[str, Any] | None = None
            rel_resp = client.get(f"https://api.github.com/repos/{owner_repo}/releases/latest")
            if rel_resp.status_code == 200:
                rel_data = rel_resp.json()

            scorecard: float | None = None
            try:
                sc_resp = client.get(f"https://api.scorecard.dev/projects/github.com/{owner_repo}")
                if sc_resp.status_code == 200:
                    scorecard = float(sc_resp.json().get("score"))
            except (httpx.HTTPError, ValueError, TypeError):
                scorecard = None

        return self.parse_github_payload(repo_data, rel_data, scorecard)


class SkillInspector:
    """Validates Agent Skill (SKILL.md) files for schema compliance, permission requests,
    and prompt-injection / malicious instruction patterns. Never auto-activates skills."""

    def __init__(self) -> None:
        self.sanitizer = UntrustedDataSanitizer()

    def inspect_file(self, path: Path) -> SkillReviewReport:
        raw = path.read_text(encoding="utf-8")
        return self.inspect_content(raw, str(path))

    def inspect_content(self, content: str, path_label: str = "SKILL.md") -> SkillReviewReport:
        flags: list[str] = []
        requested_perms: list[str] = []
        skill_name = Path(path_label).parent.name or "unnamed-skill"
        valid_schema = False

        # Minimal YAML frontmatter validation
        fm_match = re.match(r"^---\s*\n(.*?)\n---\s*\n", content, flags=re.DOTALL)
        if not fm_match:
            flags.append("missing_yaml_frontmatter")
        else:
            fm_text = fm_match.group(1)
            name_m = re.search(r"(?m)^name:\s*(.+)$", fm_text)
            desc_m = re.search(r"(?m)^description:\s*(.+)$", fm_text)
            if name_m:
                skill_name = name_m.group(1).strip().strip("'\"")
            else:
                flags.append("missing_frontmatter_name")
            if not desc_m:
                flags.append("missing_frontmatter_description")
            valid_schema = bool(name_m and desc_m)

            # Extract declared permissions (line-by-line indentation-aware parse)
            lines = fm_text.splitlines()
            in_perms = False
            perm_indent = 0
            for raw_line in lines:
                if not in_perms:
                    m_perm = re.match(r"^(\s*)permissions:\s*$", raw_line)
                    if m_perm:
                        in_perms = True
                        perm_indent = len(m_perm.group(1))
                    continue
                if not raw_line.strip():
                    continue
                cur_indent = len(raw_line) - len(raw_line.lstrip(" "))
                stripped = raw_line.strip()
                if cur_indent > perm_indent and stripped.startswith("- "):
                    requested_perms.append(stripped[2:].strip().strip("'\""))
                else:
                    break

        san = self.sanitizer.sanitize(content, max_length=20000)
        if san.prompt_injection_detected:
            flags.extend(f"prompt_injection:{m}" for m in san.injection_matches)

        for label, pat in DANGEROUS_SKILL_PATTERNS:
            if pat.search(content):
                flags.append(f"dangerous_pattern:{label}")

        high_risk = san.prompt_injection_detected or any(
            f.startswith("dangerous_pattern:") for f in flags
        )
        if high_risk:
            rec_status = CapabilityStatus.QUARANTINED
            summary = f"Skill '{skill_name}' berisiko tinggi ({len(flags)} temuan) -> QUARANTINED."
        elif not valid_schema:
            rec_status = CapabilityStatus.UNDER_REVIEW
            summary = f"Skill '{skill_name}' belum memenuhi schema SKILL.md -> UNDER_REVIEW."
        else:
            # Never auto-approve or auto-activate external skills!
            rec_status = CapabilityStatus.DISCOVERED
            summary = (
                f"Skill '{skill_name}' lolos inspeksi awal (schema valid, 0 sinyal injeksi) "
                "-> DISCOVERED (menunggu sandbox testing & persetujuan operator)."
            )

        return SkillReviewReport(
            skill_name=skill_name,
            skill_path=path_label,
            valid_schema=valid_schema,
            requested_permissions=requested_perms,
            security_flags=flags,
            prompt_injection_detected=san.prompt_injection_detected,
            recommended_status=rec_status,
            summary=summary,
        )
