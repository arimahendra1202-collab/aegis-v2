"""Core Pydantic v2 domain models for AEGIS V2 / V3 / V4."""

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


class OperationMode(StrEnum):
    MODE_A_PASSIVE_INTEL = "MODE_A_PASSIVE_INTEL"
    MODE_B_DEEP_WEBSITE = "MODE_B_DEEP_WEBSITE"
    MODE_C_AUTHORIZED_ACTIVE = "MODE_C_AUTHORIZED_ACTIVE"
    MODE_D_DEEP_ROOT_CAUSE = "MODE_D_DEEP_ROOT_CAUSE"


class FindingStatus(StrEnum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    INFORMATIONAL = "INFORMATIONAL"
    NOT_ASSESSED = "NOT_ASSESSED"
    # Backward-compatible V2 aliases
    INDICATION = "INDICATION"
    HYPOTHESIS = "HYPOTHESIS"


class PatchStatus(StrEnum):
    OPEN = "OPEN"
    MITIGATED = "MITIGATED"
    PATCHED = "PATCHED"
    VERIFIED = "VERIFIED"
    REOPENED = "REOPENED"


class RootCauseCategory(StrEnum):
    ARCHITECTURE_DESIGN = "architecture_design"
    IMPLEMENTATION = "implementation"
    CONFIGURATION = "configuration"
    INSECURE_DEPENDENCY = "insecure_dependency"
    BACKEND_VALIDATION = "backend_validation"
    AUTHENTICATION_DESIGN = "authentication_design"
    AUTHORIZATION_DESIGN = "authorization_design"
    BUSINESS_LOGIC = "business_logic"
    DEPLOYMENT = "deployment"
    MISSING_AUTOMATED_TESTING = "missing_automated_testing"
    MISSING_MONITORING = "missing_monitoring"
    IDENTITY_MANAGEMENT = "identity_management"


class RootCauseCertainty(StrEnum):
    """Explicit 3-tier distinction between observable proven cause, hypothesis, and unknowable internals."""

    PROVEN_OBSERVABLE = "PROVEN_OBSERVABLE"
    INDICATIVE_HYPOTHESIS = "INDICATIVE_HYPOTHESIS"
    UNKNOWABLE_EXTERNALLY = "UNKNOWABLE_EXTERNALLY"


class UrlCoverageStatus(StrEnum):
    """Explicit per-URL audit accounting preventing silent drops during crawling."""

    INSPECTED = "INSPECTED"
    NOT_INSPECTED_BUDGET_LIMIT = "NOT_INSPECTED_BUDGET_LIMIT"
    NOT_INSPECTED_DEPTH_LIMIT = "NOT_INSPECTED_DEPTH_LIMIT"
    INACCESSIBLE_AUTH_REQUIRED = "INACCESSIBLE_AUTH_REQUIRED"
    INACCESSIBLE_ERROR = "INACCESSIBLE_ERROR"
    SKIPPED_NON_HTML_OR_UNSAFE = "SKIPPED_NON_HTML_OR_UNSAFE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class UrlCoverageEntry(BaseModel):
    url: str
    status: UrlCoverageStatus
    http_status: int | None = None
    depth: int = 0
    discovered_from: str = "seed"
    reason: str = ""
    security_headers_present: list[str] = Field(default_factory=list)
    security_headers_missing: list[str] = Field(default_factory=list)
    cookies_observed: int = 0


class ComponentRelation(BaseModel):
    """Cross-page / cross-component architectural relationship observed externally."""

    source_component: str
    relation_type: str
    target_component: str
    security_note: str = ""


class CompletenessAssessment(BaseModel):
    """Self-awareness ledger quantifying how complete or incomplete external surface inspection actually was."""

    completeness_level: str  # HIGH_PUBLIC_SURFACE, PARTIAL_PUBLIC_SURFACE, LIMITED_BY_BARRIER
    coverage_ratio: float = Field(ge=0.0, le=1.0)
    discovered_total: int = 0
    inspected_count: int = 0
    uninspected_budget_count: int = 0
    uninspected_depth_count: int = 0
    inaccessible_count: int = 0
    out_of_scope_count: int = 0
    skipped_count: int = 0
    spa_dynamic_shell_detected: bool = False
    waf_or_challenge_detected: bool = False
    reasons: list[str] = Field(default_factory=list)
    next_actions_to_increase_coverage: list[str] = Field(default_factory=list)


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
    HOST_AI_PARALLEL = "HOST_AI_PARALLEL"


class CognitiveArchitectureMode(StrEnum):
    """Explicit classification of each agent's true decision architecture (no fake AI claims!)."""

    DETERMINISTIC_GUARD = "DETERMINISTIC_GUARD"  # Policy / raw sensor / safety boundary (must not hallucinate)
    SYMBOLIC_COALA_LOOP = "SYMBOLIC_COALA_LOOP"  # Closed-loop CoALA Working Memory + Analogical Case Transfer + Self-Critique
    HYBRID_NEURO_SYMBOLIC = "HYBRID_NEURO_SYMBOLIC"  # CoALA loop + optional LLM/Host-AI semantic synthesis & belief challenge


class EpistemicStatus(StrEnum):
    """Distinguishes verified facts from hypotheses, confirmed errors, and unverified data."""

    VERIFIED_FACT = "VERIFIED_FACT"
    HYPOTHESIS = "HYPOTHESIS"
    CONFIRMED_ERROR = "CONFIRMED_ERROR"
    UNVERIFIED_EXTERNAL = "UNVERIFIED_EXTERNAL"
    SUPERSEDED = "SUPERSEDED"


class ChangeRiskTier(StrEnum):
    LOW_RISK = "LOW_RISK"
    MEDIUM_RISK = "MEDIUM_RISK"
    HIGH_RISK_APPROVAL_REQUIRED = "HIGH_RISK_APPROVAL_REQUIRED"


class MemoryWriteDecision(StrEnum):
    """MemSentry-inspired OWASP ASI06 memory write gatekeeper decisions."""

    ACCEPT = "ACCEPT"
    REVIEW_DOWNGRADED = "REVIEW_DOWNGRADED"
    QUARANTINED = "QUARANTINED"


class ErrorLifecycleStage(StrEnum):
    """8-step verified anti-recurring error lifecycle (never RESOLVED on green test alone)."""

    OPEN = "OPEN"
    ROOT_CAUSED = "ROOT_CAUSED"
    RED_VERIFIED = "RED_VERIFIED"
    PATCHED = "PATCHED"
    GREEN_VERIFIED = "GREEN_VERIFIED"
    NO_REGRESSION = "NO_REGRESSION"
    RESOLVED = "RESOLVED"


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
            "passive_intel",
            "passive_http",
            "deep_website_observe",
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
    deferred: bool = False
    mode: OperationMode = OperationMode.MODE_B_DEEP_WEBSITE
    reason: str
    engagement_id: str
    target: str
    method: str
    capability_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    audit_entry_hash: str = ""


class DeferredAction(BaseModel):
    """Records an action safely paused/deferred without blocking permitted analysis."""

    mode: OperationMode
    action: str
    target: str
    method: str
    capability_id: str
    reason: str
    authorization_needed: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ConfidenceCalibration(BaseModel):
    """Transparent, formula-based calibration explaining why a finding has its confidence score."""

    evidence_type: str
    base_score: float = Field(ge=0.0, le=1.0)
    corroboration_bonus: float = 0.0
    false_positive_penalty: float = 0.0
    calibrated_score: float = Field(ge=0.0, le=1.0)
    rationale: str


class DefenseMappingStep(BaseModel):
    """8-question V5 Defense Mapping paired 1-to-1 with a ThreatStage."""

    what_can_happen: str
    why_possible: str
    stopping_control: str
    system_component_to_fix: str
    recommended_action: str
    owner_role: str
    verification_method: str
    regression_prevention: str


class ThreatStage(BaseModel):
    """One sequential step in a conceptual Threat Scenario progression (strictly defensive)."""

    stage_number: int
    stage_title: str
    description: str
    potential_stage_impact: str
    defense_mapping: DefenseMappingStep


class ThreatChain(BaseModel):
    """V5 Threat Scenario Intelligence & paired Defense Mapping for a finding."""

    finding_id: str
    is_hypothetical_progression: bool = True
    initial_condition: str
    expected_control: str
    failed_control: str
    prerequisites: list[str] = Field(default_factory=list)
    stages: list[ThreatStage] = Field(default_factory=list)
    final_impact_if_unfixed: str


class BusinessExplanation(BaseModel):
    """V5 Business Owner Plain-Indonesian Explanation with analogy and 6-question clarity."""

    plain_summary: str
    everyday_analogy: str
    why_dangerous: str
    what_could_happen: str
    developer_action: str
    urgency_label: str
    how_to_know_fixed: str
    glossary_terms: dict[str, str] = Field(default_factory=dict)


class ToolExecutionStatus(BaseModel):
    """Distinguishes tool execution OK vs SKIPPED vs FAILED (never conflates failure with 0 results)."""

    tool_name: str
    status: str  # OK, SKIPPED, FAILED
    detail: str
    duration_ms: float = 0.0


class SecurityCoverageItem(BaseModel):
    """V5 Section 10 explicit 15-domain security coverage matrix entry."""

    domain: str
    status: str  # ASSESSED, PARTIALLY_ASSESSED, NOT_ASSESSED, CANNOT_ASSESS_EXTERNALLY
    method_used: str
    evidence_or_reason: str
    required_for_full_audit: str


class QaIssue(BaseModel):
    check_id: str
    severity: str  # ERROR, WARNING
    message: str


class ReportQaResult(BaseModel):
    passed: bool
    checks_run: int
    issues: list[QaIssue] = Field(default_factory=list)
    reviewed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class HostAiAgentContribution(BaseModel):
    """Records one AEGIS reasoning agent seat actively executed by a Host-AI parallel subagent."""

    aegis_agent_id: str
    host_subagent_role: str
    summary: str
    key_insights: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0


class HostAiFindingEnrichment(BaseModel):
    """Evidence-backed contextual enrichment from Host-AI parallel reasoning for one finding."""

    finding_id: str
    deep_root_cause_note: str | None = None
    contextual_threat_note: str | None = None
    stack_specific_patch_note: str | None = None
    business_owner_note: str | None = None
    proposed_validation_status: str | None = None  # Host-AI challenge to VALIDATE/DOWNGRADE/KEEP


class CognitiveHypothesis(BaseModel):
    """Explicit working-memory hypothesis tracked through PROPOSED -> CORROBORATED/REFUTED/UNVERIFIABLE."""

    hypothesis_id: str
    statement: str
    status: str = "PROPOSED"  # PROPOSED, CORROBORATED, REFUTED, UNVERIFIABLE_EXTERNALLY
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    evidence_refs: list[str] = Field(default_factory=list)
    followup_action: str = ""
    source: str = "coala_cognitive_core"


class DynamicAttackPath(BaseModel):
    """Multi-hop risk propagation path dynamically traversed across ComponentRelation graphs."""

    path_id: str
    nodes: list[str]
    edges: list[str]
    trust_boundary: str
    risk_summary: str
    severity: Severity = Severity.MEDIUM


class BusinessMaterialityProfile(BaseModel):
    """Semantic business domain, data-sensitivity & risk materiality assessment inferred from observable URL signals."""

    primary_sector: str = "Website Publik Umum"
    secondary_facets: list[str] = Field(default_factory=list)
    sensitivity_tier: str = "STANDARD"  # CRITICAL_DATA (Finansial/Medis), ACCOUNT_PII, STANDARD
    materiality_multiplier: float = 1.0
    critical_business_flows: list[str] = Field(default_factory=list)
    rationale: str = ""


class OrchestrationDecisionRecord(BaseModel):
    """Records why MasterOrchestrator adapted or halted execution based on observed evidence."""

    round_number: int
    observation_summary: str
    decision: str  # INITIAL_PLAN, ADAPT_TARGETED_PROBE, ESCALATE_HYBRID_REASONING, COMPLETE_SUFFICIENT, HALT_GUARDRAIL
    reason: str
    targets_queued: list[str] = Field(default_factory=list)


class AnalogicalCase(BaseModel):
    """Principle-based security reasoning case transferred across unseen tech stacks via structural similarity."""

    case_id: str
    source_stack_tokens: list[str] = Field(default_factory=list)
    weakness_mechanism: str  # header_hardening, cookie_session, transport_tls, js_bundle_hygiene, api_surface_exposure, error_leakage, email_auth
    cwe_family: str = ""
    abstract_principle: str
    remediation_principle: str
    verification_principle: str
    contraindications: list[str] = Field(default_factory=list)
    verified_by: str = "aegis_learning_integrity"
    success_count: int = 1


class CognitiveWorkingMemorySnapshot(BaseModel):
    """Shared CoALA Working Memory blackboard for one engagement."""

    facts_count: int = 0
    assumptions: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    hypotheses: list[CognitiveHypothesis] = Field(default_factory=list)
    contradictions: list[str] = Field(default_factory=list)
    dynamic_paths: list[DynamicAttackPath] = Field(default_factory=list)
    business_profile: BusinessMaterialityProfile | None = None
    orchestration_decisions: list[OrchestrationDecisionRecord] = Field(default_factory=list)
    memory_transfers_applied: list[str] = Field(default_factory=list)
    belief_revisions_count: int = 0
    llm_calls_executed: int = 0


class HostAiOverlay(BaseModel):
    """Structured Host-AI Parallel Takeover payload merged into AEGIS reports, Working Memory, & QA Gate."""

    operator_ai: str = "Antigravity Host AI (Parallel Subagents)"
    execution_mode: str = "HOST_AI_PARALLEL_TAKEOVER"
    agent_contributions: list[HostAiAgentContribution] = Field(default_factory=list)
    finding_enrichments: list[HostAiFindingEnrichment] = Field(default_factory=list)
    proposed_hypotheses: list[CognitiveHypothesis] = Field(default_factory=list)
    proposed_cases: list[AnalogicalCase] = Field(default_factory=list)
    additional_threats: list[dict[str, Any]] = Field(default_factory=list)
    additional_business_summary: str | None = None
    qa_review_notes: list[str] = Field(default_factory=list)
    lessons_learned: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AgentDisagreement(BaseModel):
    """Records a detected contradiction or conflict between two AEGIS agents or evidence layers."""

    disagreement_id: str
    topic: str
    agent_a: str
    position_a: str
    agent_b: str
    position_b: str
    resolution_strategy: str
    resolved_outcome: str
    requires_human_review: bool = False


class ConsensusReport(BaseModel):
    """V6 Multi-Agent Consensus, Disagreement & Hallucination Audit summary."""

    total_checks: int
    agreements: int
    disagreements: list[AgentDisagreement] = Field(default_factory=list)
    hallucination_flags: list[str] = Field(default_factory=list)
    consensus_score: float = Field(ge=0.0, le=1.0)


class RegressionTestArtifact(BaseModel):
    """Executable pytest regression test synthesized automatically from a recorded error."""

    test_name: str
    error_signature: str
    file_path: str
    syntax_valid: bool
    executed: bool = False
    passed: bool = False
    summary: str = ""


class ChangeGovernanceReport(BaseModel):
    """V6 Safe AI Code-Change Governance report (risk tier, isolation, validation, rollback)."""

    change_id: str
    files_touched: list[str] = Field(default_factory=list)
    risk_tier: ChangeRiskTier
    requires_human_approval: bool
    approval_granted: bool
    isolation_verified: bool
    validation_passed: bool
    validation_details: list[str] = Field(default_factory=list)
    rollback_command: str
    allowed_to_commit: bool


class LearningIntegrityResult(BaseModel):
    """Outcome of LearningIntegrityEngine write gate (OWASP ASI06 poisoning & contradiction defense)."""

    decision: MemoryWriteDecision
    assigned_epistemic_status: EpistemicStatus
    entry_id: int | None = None
    reasons: list[str] = Field(default_factory=list)
    contradicting_entry_ids: list[int] = Field(default_factory=list)
    secrets_stripped: int = 0
    prompt_injection_blocked: bool = False


class AdaptiveStrategyRule(BaseModel):
    """Generalizable, verified problem-solving strategy stored in long-term `strategy` memory."""

    strategy_id: str
    trigger_finding_prefix: str
    trigger_stack_tokens: list[str] = Field(default_factory=list)
    condition_key: str = ""
    condition_value: str = ""
    target_stack_label: str = ""
    recommended_guidance: str
    compatibility_note: str = ""
    rationale: str = ""
    verified_by: str = "aegis_learning_integrity"


class AntiRepeatVerificationRecord(BaseModel):
    """8-step Anti-Recurring Error proof record (requires Red fail-before-fix + Green + No-Regression)."""

    error_id: str
    error_classification: str
    root_cause: str
    evidence_hash: str
    regression_test_path: str
    red_failed_on_buggy: bool = False
    green_passed_on_fixed: bool = False
    full_suite_no_regression: bool = False
    lesson_verified: bool = False
    stage: ErrorLifecycleStage = ErrorLifecycleStage.OPEN
    resolved: bool = False
    blocking_reasons: list[str] = Field(default_factory=list)


class AgentCognitiveScorecard(BaseModel):
    """Empirical evaluation of one agent's real contribution, quality, independence, and cost."""

    agent_id: str
    role: str
    cognitive_mode: CognitiveArchitectureMode = CognitiveArchitectureMode.DETERMINISTIC_GUARD
    uses_llm_by_default: bool = False
    active_in_core_pipeline: bool
    decision_quality_score: float = Field(ge=0.0, le=1.0)
    independence_score: float = Field(ge=0.0, le=1.0)
    consistency_score: float = Field(ge=0.0, le=1.0)
    avg_duration_ms: float = 0.0
    error_rate: float = 0.0
    efficiency_status: str  # HIGH_VALUE, SPECIALIZED_ON_DEMAND, UNDERUTILIZED_OVERLAP
    recommendation: str


class RemediationGuidance(BaseModel):
    """V4/V5 5-Layer Context-Aware Remediation Intelligence plus compatibility & rollback."""

    immediate_mitigation: str
    permanent_remediation: str
    defense_in_depth: str
    monitoring_and_detection: str
    regression_prevention: str
    defensive_code_guidance: str | None = None
    target_stack_context: str = "Generic / Belum teridentifikasi"
    compatibility_and_service_impact: str = "Uji terlebih dahulu pada lingkungan staging/preview sebelum produksi."
    prerequisites: list[str] = Field(default_factory=list)
    rollback_procedure: str = "Kembalikan konfigurasi ke versi stabil sebelumnya melalui Git/panel konfigurasi."
    verification_criteria: str
    residual_risk: str
    official_references: list[str] = Field(default_factory=list)


class AegisFinding(BaseModel):
    """Structured V2/V3/V4/V5 security finding covering all 22+ client security report fields."""

    finding_id: str
    title: str
    affected_component: str
    sanitized_evidence: str
    validation_status: FindingStatus = FindingStatus.POTENTIAL
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_calibration: ConfidenceCalibration | None = None
    severity: Severity
    cwe_id: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    cvss_rationale: str | None = None
    asvs_ref: str | None = None
    # V4 Deep Vulnerability & Root Cause Intelligence
    problem_description: str = ""
    failed_security_control: str = ""
    root_cause: str = "Memerlukan analisis lanjutan berdasarkan bukti teknis."
    root_cause_category: RootCauseCategory = RootCauseCategory.CONFIGURATION
    root_cause_certainty: RootCauseCertainty = RootCauseCertainty.INDICATIVE_HYPOTHESIS
    root_cause_confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    affected_urls: list[str] = Field(default_factory=list)
    conceptual_risk_scenario: str = ""
    user_impact: str = "Berpotensi memengaruhi keamanan atau privasi pengguna akhir."
    business_impact: str = "Memerlukan penilaian konteks bisnis."
    related_finding_ids: list[str] = Field(default_factory=list)
    # V5 Threat Scenario, Defense Mapping, & Business Owner Explanation
    threat_chain: ThreatChain | None = None
    business_explanation: BusinessExplanation | None = None
    # V2 + V4/V5 5-Layer Context-Aware Remediation & Patch Validation
    remediation: str = "Terapkan praktik hardening standar OWASP."
    remediation_layers: RemediationGuidance | None = None
    retest_plan: str = "Ulangi pemeriksaan setelah perbaikan diterapkan."
    patch_status: PatchStatus = PatchStatus.OPEN
    residual_risk: str = "Risiko residual rendah setelah kontrol perbaikan terverifikasi."
    official_references: list[str] = Field(default_factory=list)
    additional_info_needed: str | None = None
    external_verification_boundary: str = ""
    assessment_limitations: str = (
        "Temuan didasarkan pada bukti yang dapat diakses dalam ruang lingkup dan mode pengujian saat ini."
    )
    source_capability: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class TechnologySignal(BaseModel):
    name: str
    category: str
    version: str | None = None
    evidence: str
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    outdated_indication: bool = False
    note: str = ""


class WebsiteProfile(BaseModel):
    """Structured Mode A + Mode B Website Intelligence Profile."""

    target_url: str
    domain: str
    final_url: str = ""
    http_status: int | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    http_to_https_enforced: bool | None = None
    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    email_security: dict[str, Any] = Field(default_factory=dict)
    ct_subdomains_count: int | None = None
    ct_status: str = "NOT_RUN"
    ct_sample_subdomains: list[str] = Field(default_factory=list)
    tech_stack: list[TechnologySignal] = Field(default_factory=list)
    tls_summary: dict[str, Any] = Field(default_factory=dict)
    headers_observed: dict[str, str] = Field(default_factory=dict)
    robots_txt_present: bool | None = None
    security_txt_present: bool | None = None
    observable_auth_mechanisms: list[str] = Field(default_factory=list)
    privacy_signals: list[str] = Field(default_factory=list)
    public_api_docs: list[str] = Field(default_factory=list)
    # V9/V10 URL-First Black-Box External Surface Telemetry & Completeness Ledger
    website_context: str = "Website Publik Umum"
    crawled_urls: list[str] = Field(default_factory=list)
    url_coverage_ledger: list[UrlCoverageEntry] = Field(default_factory=list)
    completeness_assessment: CompletenessAssessment | None = None
    component_relations: list[ComponentRelation] = Field(default_factory=list)
    route_header_drift: list[str] = Field(default_factory=list)
    robots_disallowed_paths: list[str] = Field(default_factory=list)
    js_bundles_inspected: list[str] = Field(default_factory=list)
    exposed_sourcemaps: list[str] = Field(default_factory=list)
    dangling_cnames: list[str] = Field(default_factory=list)
    sources_consulted: list[str] = Field(default_factory=list)
    tool_statuses: list[ToolExecutionStatus] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class ThreatScenario(BaseModel):
    """Conceptual STRIDE / OWASP Threat Modeling scenario (strictly defensive, never exploit guide)."""

    threat_id: str
    stride_category: str
    risk_domain: str
    title: str
    affected_assets: list[str] = Field(default_factory=list)
    trust_boundary: str
    conceptual_scenario: str
    failed_or_missing_controls: list[str] = Field(default_factory=list)
    user_impact: str
    business_impact: str
    preventive_controls: list[str] = Field(default_factory=list)
    evidence_backed: bool = False
    related_finding_ids: list[str] = Field(default_factory=list)
    severity: Severity = Severity.MEDIUM


class RiskCorrelation(BaseModel):
    """Cross-finding Risk Correlation distinguishing proven vs hypothetical relationships."""

    correlation_id: str
    title: str
    related_finding_ids: list[str]
    trust_boundary: str
    relationship_status: str  # PROVEN or HYPOTHESIS
    combined_severity: Severity
    amplification_explanation: str
    compensating_controls: list[str] = Field(default_factory=list)
    mitigation_priority: str


class PatchValidationResult(BaseModel):
    """Before/after defensive verification record for Patch Validation Engine."""

    finding_id: str
    before_status: PatchStatus
    after_status: PatchStatus
    verified: bool
    evidence_before: str
    evidence_after: str
    regression_check_passed: bool
    side_effects_note: str
    residual_risk: str
    validated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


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
    resolution_status: str = "OPEN"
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
    cognitive_mode_used: CognitiveArchitectureMode = CognitiveArchitectureMode.DETERMINISTIC_GUARD
    tokens_used: int = 0
    recalled_lessons_count: int = 0
    memory_influence_applied: bool = False
    self_evaluation_passed: bool = True
    refinement_passes: int = 1
    belief_revisions: int = 0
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
    threat_scenarios_generated: int = 0
    risk_correlations_found: int = 0
    patch_validations_verified: int = 0
    deferred_active_actions: int = 0
    repeat_error_rate: float = 0.0
    # V6 Continuous Intelligence & Verified Self-Evolution metrics
    qa_checks_passed: int = 0
    hallucination_traps_caught: int = 0
    epistemic_separation_ok: bool = False
    disagreements_detected: int = 0
    auto_regression_verified: bool = False
    change_gate_verified: bool = False
