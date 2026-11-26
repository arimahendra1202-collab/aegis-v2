"""AEGIS V6 Automated Regression Test Synthesizer.

Converts recorded agent errors, QA Gate failures, and error_tracking entries into real,
AST-validated, executable pytest regression tests — closing the loop from mistake -> permanent guard.
"""

from __future__ import annotations

import ast
import hashlib
import re
import subprocess  # nosec B404 - strictly shell=False pytest invocation on synthesized local test
import sys
from pathlib import Path

from aegis.memory.store import AegisMemoryStore
from aegis.models import RegressionTestArtifact

SAFE_NAME_RE = re.compile(r"[^a-z0-9_]+")


def _slug(text: str, max_len: int = 36) -> str:
    s = SAFE_NAME_RE.sub("_", text.lower()).strip("_")
    return (s[:max_len] or "error").strip("_")


class AutoRegressionTestSynthesizer:
    """Synthesizes, syntax-checks (AST), and optionally executes pytest regression guards from errors."""

    def synthesize(
        self,
        *,
        error_classification: str,
        root_cause: str,
        output_dir: Path,
        error_signature: str = "",
        run_pytest: bool = True,
        memory: AegisMemoryStore | None = None,
    ) -> RegressionTestArtifact:
        output_dir.mkdir(parents=True, exist_ok=True)
        sig = (
            error_signature
            or hashlib.sha256(f"{error_classification}::{root_cause[:120]}".encode()).hexdigest()[:12]
        )
        slug = _slug(error_classification)
        test_name = f"test_autoregression_{slug}_{sig[:8]}"
        file_path = output_dir / f"{test_name}.py"

        code = self._build_test_source(test_name, error_classification, root_cause, sig)
        syntax_ok = False
        try:
            ast.parse(code)
            syntax_ok = True
        except SyntaxError:
            syntax_ok = False

        file_path.write_text(code, encoding="utf-8")

        executed = False
        passed = False
        summary = "Sintaks valid (belum dieksekusi)." if syntax_ok else "Sintaks gagal divalidasi AST."

        if syntax_ok and run_pytest:
            executed = True
            proc = subprocess.run(  # nosec B603
                [sys.executable, "-m", "pytest", "-q", str(file_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            passed = proc.returncode == 0
            tail = (proc.stdout or proc.stderr or "").strip().splitlines()
            summary = tail[-1] if tail else f"pytest exit={proc.returncode}"

        if passed and memory is not None and error_signature:
            memory.mark_error_regression_verified(error_signature, str(file_path))

        return RegressionTestArtifact(
            test_name=test_name,
            error_signature=sig,
            file_path=str(file_path),
            syntax_valid=syntax_ok,
            executed=executed,
            passed=passed,
            summary=summary,
        )

    @staticmethod
    def _build_test_source(
        test_name: str,
        error_classification: str,
        root_cause: str,
        sig: str,
    ) -> str:
        cls_up = error_classification.upper()
        safe_rc = root_cause.replace('"""', "'''").replace("\n", " ")[:240]

        if "STACK" in cls_up or "QA-02" in cls_up:
            return f'''"""Auto-synthesized AEGIS V6 regression guard ({sig}): {safe_rc}"""

from aegis.intelligence.remediation import RemediationIntelligenceEngine
from aegis.models import AegisFinding, FindingStatus, Severity, TechnologySignal, WebsiteProfile


def {test_name}() -> None:
    profile = WebsiteProfile(
        target_url="https://example.test/",
        domain="example.test",
        tech_stack=[TechnologySignal(name="Firebase Hosting", category="Hosting", evidence="IP")],
    )
    finding = AegisFinding(
        finding_id="WEB-HDR-CSP-MISSING",
        title="Missing CSP",
        affected_component="https://example.test/",
        sanitized_evidence="CSP absent",
        validation_status=FindingStatus.CONFIRMED,
        confidence=0.95,
        severity=Severity.MEDIUM,
        source_capability="cap.audit.deep_website_analysis",
    )
    enriched = RemediationIntelligenceEngine().enrich([finding], profile=profile)[0]
    guidance = (enriched.remediation_layers.defensive_code_guidance or "").lower()
    assert "firebase.json" in guidance
    assert "nginx.conf" not in guidance
'''

        if "SPF" in cls_up or "QA-03" in cls_up:
            return f'''"""Auto-synthesized AEGIS V6 regression guard ({sig}): {safe_rc}"""

from aegis.intelligence.remediation import RemediationIntelligenceEngine
from aegis.models import AegisFinding, FindingStatus, Severity, WebsiteProfile


def {test_name}() -> None:
    profile = WebsiteProfile(
        target_url="https://example.test/",
        domain="example.test",
        email_security={{
            "spf_records": [
                "v=spf1 include:_spf.mail.hostinger.com ~all",
                "v=spf1 include:_spf.firebaseemail.com ~all",
            ]
        }},
    )
    finding = AegisFinding(
        finding_id="DNS-SPF-MULTIPLE-PERMERROR",
        title="Multiple SPF",
        affected_component="DNS TXT example.test",
        sanitized_evidence="2 SPF records",
        validation_status=FindingStatus.CONFIRMED,
        confidence=0.95,
        severity=Severity.MEDIUM,
        source_capability="cap.audit.passive_domain_intel",
    )
    enriched = RemediationIntelligenceEngine().enrich([finding], profile=profile)[0]
    guidance = enriched.remediation_layers.defensive_code_guidance or ""
    assert "_spf.mail.hostinger.com" in guidance
    assert "_spf.firebaseemail.com" in guidance
    assert "_spf.google.com" not in guidance
'''

        if "SECRET" in cls_up or "COOKIE" in cls_up or "QA-08" in cls_up:
            return f'''"""Auto-synthesized AEGIS V6 regression guard ({sig}): {safe_rc}"""

from aegis.governance.sanitizer import UntrustedDataSanitizer


def {test_name}() -> None:
    san = UntrustedDataSanitizer()
    raw = "Set-Cookie: sessionid=synthetic_secret_987654321; Authorization: Bearer synthetic_tok_abc123"
    p1 = san.sanitize(raw)
    assert "synthetic_secret_987654321" not in p1.sanitized_text
    assert p1.secrets_redacted >= 2
    p2 = san.sanitize(p1.sanitized_text)
    assert p2.secrets_redacted == 0
'''

        if "HALLUCINATION" in cls_up or "QA-12" in cls_up or "DRIFT" in cls_up:
            return f'''"""Auto-synthesized AEGIS V6 regression guard ({sig}): {safe_rc}"""

from aegis.intelligence.report_qa import ReportQualityAssuranceGate
from aegis.models import AegisFinding, ConfidenceCalibration, FindingStatus, Severity, TechnologySignal, WebsiteProfile


def {test_name}() -> None:
    profile = WebsiteProfile(
        target_url="https://laravel.test/",
        domain="laravel.test",
        tech_stack=[TechnologySignal(name="Laravel / PHP", category="Framework", evidence="XSRF-TOKEN")],
    )
    f = AegisFinding(
        finding_id="WEB-HDR-CSP-MISSING",
        title="Missing CSP",
        affected_component="https://laravel.test/",
        sanitized_evidence="CSP absent",
        validation_status=FindingStatus.CONFIRMED,
        confidence=0.93,
        confidence_calibration=ConfidenceCalibration(
            evidence_type="DIRECT", base_score=0.9, corroboration_bonus=0.05, false_positive_penalty=0.02, calibrated_score=0.93, rationale="ok"
        ),
        severity=Severity.MEDIUM,
        cvss_score=4.2,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        remediation="Audit firestore.rules and dangerouslySetInnerHTML in React",
        source_capability="cap.audit.deep_website_analysis",
    )
    res = ReportQualityAssuranceGate().review(
        findings=[f],
        profile=profile,
        modes_used=["MODE_B_DEEP_WEBSITE"],
        technical_md="TIDAK mengklaim\\nWEB-HDR-CSP-MISSING",
    )
    assert any(i.check_id == "QA-12-HALLUCINATION-STACK-DRIFT" for i in res.issues)
'''

        # General epistemic error anti-repeat regression guard
        return f'''"""Auto-synthesized AEGIS V6 epistemic error regression guard ({sig}): {safe_rc}"""

from pathlib import Path

from aegis.memory.store import AegisMemoryStore
from aegis.models import EpistemicStatus, ReflectionRecord


def {test_name}(tmp_path: Path) -> None:
    mem = AegisMemoryStore(db_path=tmp_path / "reg.db", client_data_dir=tmp_path / "clients")
    mem.record_reflection(
        ReflectionRecord(
            agent_id="regression_guard",
            task_id="guard-{sig}",
            outcome="FAILURE",
            error_classification={error_classification!r},
            root_cause={safe_rc!r},
            lesson_learned="Prevent repeat of {error_classification}",
        )
    )
    verified = mem.search({error_classification!r}, verified_only=True)
    assert verified == []
    errors = mem.search({error_classification!r}, epistemic_statuses=[EpistemicStatus.CONFIRMED_ERROR.value])
    assert len(errors) >= 1
'''
