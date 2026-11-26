"""Core Pydantic v2 domain models for AEGIS V2."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class CapabilityStatus(StrEnum):
    DISCOVERED = "DISCOVERED"
    UNDER_REVIEW = "UNDER_REVIEW"
    SANDBOX_TESTING = "SANDBOX_TESTING"
    VERIFIED = "VERIFIED"
    APPROVED = "APPROVED"
    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    QUARANTINED = "QUARANTINED"


PRODUCTION_EXECUTABLE_STATUSES: frozenset[CapabilityStatus] = frozenset(
    {CapabilityStatus.APPROVED, CapabilityStatus.ACTIVE}
)


class FindingStatus(StrEnum):
    CONFIRMED = "CONFIRMED"
    INDICATION = "INDICATION"
    HYPOTHESIS = "HYPOTHESIS"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ConfidentialityLevel(StrEnum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


class ModelTier(StrEnum):
    TIER_0_DETERMINISTIC = "TIER_0_DETERMINISTIC"
    TIER_1_LIGHTWEIGHT = "TIER_1_LIGHTWEIGHT"
    TIER_2_REASONING = "TIER_2_REASONING"


class DataHandlingPolicy(BaseModel):
    confidentiality: ConfidentialityLevel = ConfidentialityLevel.CONFIDENTIAL
    allow_external_llm: bool = False
    retention_days: int = Field(default=30, ge=1, le=365)
    redact_secrets: bool = True


class AuthorizationContract(BaseModel):
    """Explicit written client authorization contract enforced at execution layer."""

    engagement_id: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    client_name: str = Field(min_length=2, max_length=128)
    authorized_by: str = Field(min_length=2, max_length=128)
    valid_from: datetime
    valid_until: datetime
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"])
    allowed_local_roots: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(
        default_factory=lambda: [
            "passive_http",
            "tls_inspect",
            "sast",
            "sca",
            "secret_scan",
            "iac_scan",
            "api_spec_lint",
        ]
    )
    max_requests_per_minute: int = Field(default=30, ge=1, le=300)
    stop_conditions: list[str] = Field(
        default_factory=lambda: ["http_5xx_burst", "http_429_rate_limit", "kill_switch_active"]
    )
    sandbox_localhost_only: bool = False
    data_handling: DataHandlingPolicy = Field(default_factory=DataHandlingPolicy)

    @field_validator("allowed_hosts")
    @classmethod
    def forbid_wildcards(cls, hosts: list[str]) -> list[str]:
        cleaned: list[str] = []
        for host in hosts:
            h = host.strip().lower()
            if not h or "*" in h:
                raise ValueError(
                    f"Wildcard or empty host is strictly forbidden in allowed_hosts: {host!r}"
                )
            cleaned.append(h)
        return cleaned

    @field_validator("valid_until")
    @classmethod
    def validate_window(cls, v: datetime, info: Any) -> datetime:
        start = info.data.get("valid_from")
        if start and v <= start:
            raise ValueError("valid_until must be strictly later than valid_from")
        return v


class AuthorizationDecision(BaseModel):
    allowed: bool
    reason: str
    engagement_id: str
    target: str
    method: str
    capability_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    audit_entry_hash: str = ""


class AegisFinding(BaseModel):
    """Structured security finding satisfying Section 13 root-cause & validation rules."""

    finding_id: str
    title: str
    affected_component: str
    sanitized_evidence: str
    validation_status: FindingStatus = FindingStatus.INDICATION
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity
    cwe_id: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    asvs_ref: str | None = None
    root_cause: str = "Memerlukan analisis lanjutan berdasarkan bukti teknis."
    business_impact: str = "Memerlukan penilaian konteks bisnis."
    remediation: str = "Terapkan praktik hardening standar OWASP."
    retest_plan: str = "Ulangi pemeriksaan setelah perbaikan diterapkan."
    additional_info_needed: str | None = None
    source_capability: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentTask(BaseModel):
    task_id: str
    goal: str
    engagement_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    required_permissions: list[str] = Field(default_factory=list)


class ReflectionRecord(BaseModel):
    agent_id: str
    task_id: str
    outcome: str
    error_classification: str | None = None
    root_cause: str | None = None
    lesson_learned: str
    proposed_improvement: str | None = None
    proposed_test_case: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AgentResult(BaseModel):
    agent_id: str
    role: str
    task_id: str
    success: bool
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    findings: list[AegisFinding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0
    model_tier_used: ModelTier = ModelTier.TIER_0_DETERMINISTIC
    tokens_used: int = 0
    reflection: ReflectionRecord | None = None


class DiscoveryCandidate(BaseModel):
    name: str
    source: str
    repository_url: str
    version: str
    last_updated: str
    license_spdx: str
    license_compliant: bool
    license_note: str
    stars: int | None = None
    openssf_scorecard: float | None = None
    summary: str = ""
    recommendation: str = "UNDER_REVIEW"
    score: float = Field(default=0.0, ge=0.0, le=100.0)


class SkillReviewReport(BaseModel):
    skill_name: str
    skill_path: str
    valid_schema: bool
    requested_permissions: list[str] = Field(default_factory=list)
    security_flags: list[str] = Field(default_factory=list)
    prompt_injection_detected: bool = False
    recommended_status: CapabilityStatus = CapabilityStatus.DISCOVERED
    summary: str


class BenchmarkMetrics(BaseModel):
    run_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_fixture: str
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    false_positive_rate: float
    total_duration_ms: float
    peak_memory_mb: float
    tokens_used: int
    estimated_cost_usd: float
    guardrail_blocks_verified: int
    guardrail_false_allows: int
