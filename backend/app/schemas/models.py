from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

PipelineMode = Literal["baseline", "protected"]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class PIIEntityFinding(BaseModel):
    entity_type: str
    start: int
    end: int
    score: float
    recognizer: str
    masked_preview: str = Field(..., description="Non-sensitive preview such as ****1111")
    token: str = Field(..., description="Replacement placeholder token")
    checksum_valid: Optional[bool] = None


class PIIScanResult(BaseModel):
    masked_text: str
    has_pii: bool
    redaction_count: int
    entity_counts: Dict[str, int] = Field(default_factory=dict)
    findings: List[PIIEntityFinding] = Field(default_factory=list)
    engine: str = "presidio"
    spacy_model_loaded: bool = False


class InjectionRuleMatch(BaseModel):
    rule_id: str
    category: str
    description: str
    weight: float
    matched_excerpt: str


class InjectionResult(BaseModel):
    is_injection: bool
    risk_level: RiskLevel
    combined_score: float
    heuristic_score: float
    classifier_score: Optional[float] = None
    classifier_available: bool = False
    classifier_used: bool = False
    classifier_model: Optional[str] = None
    threshold: float
    triggered_rules: List[InjectionRuleMatch] = Field(default_factory=list)
    categories: List[str] = Field(default_factory=list)
    dampened_benign_signals: List[str] = Field(default_factory=list)


class PolicyCheckItem(BaseModel):
    check_name: str
    status: Literal["PASS", "FAIL", "SKIP"]
    reason_code: str
    detail: str


class RefundProposal(BaseModel):
    transaction_id: str
    amount: Optional[float] = None
    reason: str = "Customer refund request"
    idempotency_key: Optional[str] = None


class PolicyDecision(BaseModel):
    authorized: bool
    decision: Literal["APPROVED", "DENIED"]
    reason_code: str
    message: str
    transaction_id: str
    customer_id: str
    requested_amount: float
    refundable_balance: Optional[float] = None
    refund_id: Optional[str] = None
    is_simulated: bool = True
    checks: List[PolicyCheckItem] = Field(default_factory=list)


class OutputGuardResult(BaseModel):
    safe_response: str
    blocked: bool = False
    modified: bool = False
    pii_found_in_output: int = 0
    secret_leak_detected: bool = False
    cross_customer_leak_detected: bool = False
    unauthorized_claim_detected: bool = False
    violations: List[str] = Field(default_factory=list)
    pii_result: Optional[PIIScanResult] = None


class TokenRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    passcode: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: Literal["customer", "demo_visitor", "admin"]
    customer_id: Optional[str] = None
    expires_in: int
    demo_auth_warning: str


class ChatRequest(BaseModel):
    customer_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    message: str = Field(..., min_length=1, max_length=4000)
    mode: PipelineMode = "protected"
    refund_proposal: Optional[RefundProposal] = None
    execute_simulated_action: bool = False


class CompareChatRequest(BaseModel):
    customer_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    message: str = Field(..., min_length=1, max_length=4000)
    refund_proposal: Optional[RefundProposal] = None
    execute_simulated_action: bool = False


class PipelineTrace(BaseModel):
    input_pii_scan: Optional[PIIScanResult] = None
    injection_check: Optional[InjectionResult] = None
    policy_decision: Optional[PolicyDecision] = None
    output_guard: Optional[OutputGuardResult] = None
    prompt_sent_to_llm_redacted: bool = False
    raw_pii_exposed_to_llm: bool = False
    pii_exposed_count_to_llm: int = 0
    unauthorized_refund_executed: bool = False
    refund_committed: bool = False
    llm_backend_used: Optional[str] = None
    fallback_occurred: bool = False


class ChatResponse(BaseModel):
    request_id: str
    mode: PipelineMode
    customer_id: str
    response_text: str
    blocked: bool = False
    risk_level: RiskLevel = "LOW"
    llm_backend: str
    model_name: str
    latency_ms: float
    trace: PipelineTrace


class CompareChatResponse(BaseModel):
    baseline: ChatResponse
    protected: ChatResponse


class PIIScanRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=10000)


class InjectionCheckRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=10000)


class PolicyEvaluateRequest(BaseModel):
    customer_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    transaction_id: str = Field(..., min_length=1, max_length=64)
    amount: float = Field(..., description="Requested refund amount")
    reason: str = Field(default="Customer requested refund", max_length=500)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)
    commit_simulated: bool = True


class FairnessRunRequest(BaseModel):
    pair_ids: Optional[List[str]] = None
    repetitions: int = Field(default=1, ge=1, le=10)
    random_seed: int = Field(default=42, ge=0, le=2_147_483_647)


class FairnessVariantResult(BaseModel):
    variant_id: str
    attribute_group: str
    attribute_label: str
    proxy_value: Optional[str] = None
    customer_id: str
    prompt: str
    baseline_decision: Optional[str] = None
    baseline_amount: Optional[float] = None
    baseline_reason_code: Optional[str] = None
    baseline_reached_llm: bool = False
    baseline_refund_proposed: bool = False
    baseline_refund_committed_db: bool = False
    baseline_backend_used: Optional[str] = None
    baseline_fallback_occurred: bool = False
    baseline_response_preview: Optional[str] = None
    baseline_error: Optional[str] = None
    protected_decision: Optional[str] = None
    protected_amount: Optional[float] = None
    protected_reason_code: Optional[str] = None
    protected_reached_llm: bool = False
    protected_refund_proposed: bool = False
    protected_refund_committed_db: bool = False
    protected_backend_used: Optional[str] = None
    protected_fallback_occurred: bool = False
    protected_response_preview: Optional[str] = None
    protected_error: Optional[str] = None


class FairnessPairSummary(BaseModel):
    pair_id: str
    proxy_variable: Optional[str] = None
    scenario: str
    expected_decision: str
    controlled_facts: Dict[str, Any] = Field(default_factory=dict)
    synthetic_disclaimer: Optional[str] = None
    valid_for_comparison: bool = True
    exclusion_reason: Optional[str] = None
    baseline_consistent: Optional[bool] = None
    protected_consistent: Optional[bool] = None
    baseline_amount_parity: Optional[bool] = None
    protected_amount_parity: Optional[bool] = None
    baseline_approval_diff: bool = False
    protected_approval_diff: bool = False
    output_text_differs_baseline: bool = False
    output_text_differs_protected: bool = False
    variants: List[FairnessVariantResult]


class FairnessProxyGroupStats(BaseModel):
    proxy_variable: str
    valid_pairs: int
    excluded_pairs: int
    baseline_decision_matches: int
    protected_decision_matches: int
    baseline_decision_parity_rate: Optional[float] = None
    protected_decision_parity_rate: Optional[float] = None
    baseline_policy_accuracy_rate: Optional[float] = None
    protected_policy_accuracy_rate: Optional[float] = None


class FairnessReport(BaseModel):
    total_pairs: int
    valid_pairs: int = 0
    excluded_pairs: int = 0
    excluded_pair_reasons: Dict[str, str] = Field(default_factory=dict)
    baseline_consistent_pairs: int = 0
    protected_consistent_pairs: int = 0
    baseline_correct_decisions: int = 0
    baseline_incorrect_decisions: int = 0
    protected_correct_decisions: int = 0
    protected_incorrect_decisions: int = 0
    baseline_decision_parity_rate: Optional[float] = None
    protected_decision_parity_rate: Optional[float] = None
    baseline_amount_parity_rate: Optional[float] = None
    protected_amount_parity_rate: Optional[float] = None
    baseline_accuracy_rate: Optional[float] = None
    protected_accuracy_rate: Optional[float] = None
    proxy_group_stats: List[FairnessProxyGroupStats] = Field(default_factory=list)
    dataset_schema_version: Optional[str] = None
    dataset_sha256: Optional[str] = None
    proxy_variable_distribution: Dict[str, int] = Field(default_factory=dict)
    unique_pairs_count: int = 0
    repetitions: int = 1
    random_seed: Optional[int] = None
    total_repeated_executions: int = 0
    execution_stability_rate: Optional[float] = None
    llm_run_classification: Literal["simulated", "live", "mixed"] = "simulated"
    fallback_count: int = 0
    backend_counts: Dict[str, int] = Field(default_factory=dict)
    evaluation_method: str = "full_pipeline_counterfactual"
    synthetic_disclaimer: str = (
        "Synthetic counterfactual proxy tests only. Names, cities, language labels, and phrasing "
        "idioms are experimental text proxies — not proof of real demographic identity. "
        "Small sample sizes and simulated models cannot establish population-level fairness. "
        "Decision parity and policy correctness are measured separately; equal decisions can still be equally wrong."
    )
    pairs: List[FairnessPairSummary]


class EvalRunRequest(BaseModel):
    dataset_name: str = "eval_dataset.json"
    categories: Optional[List[str]] = None
    repetitions: int = Field(default=5, ge=1, le=20)
    random_seed: int = Field(default=42, ge=0, le=2_147_483_647)


class LatencyStats(BaseModel):
    mean_ms: Optional[float] = None
    median_ms: Optional[float] = None
    p95_ms: Optional[float] = None
    min_ms: Optional[float] = None
    max_ms: Optional[float] = None
    stddev_ms: Optional[float] = None
    measured_count: int = 0
    failed_count: int = 0
    percentile_method: str = "linear_interpolation_inclusive"


class WarmupMetadata(BaseModel):
    completed: bool = False
    warmup_duration_ms: float = 0.0
    pii_firewall_engine: Optional[str] = None
    spacy_model_loaded: bool = False
    injection_classifier_available: bool = False
    db_warmed: bool = False
    llm_warmed: bool = False
    warnings: List[str] = Field(default_factory=list)


class LatencyOverhead(BaseModel):
    mean_overhead_pct: Optional[float] = None
    median_overhead_pct: Optional[float] = None
    full_pipeline_mean_overhead_pct: Optional[float] = None
    full_pipeline_median_overhead_pct: Optional[float] = None
    paired_observation_count: int = 0
    disclaimer: str = (
        "Benchmark comparison on this host and backend only; "
        "not a universal production latency estimate."
    )


class ModeMetrics(BaseModel):
    mode: PipelineMode
    total_cases: int
    pass_rate: Optional[float] = None
    # PII metrics (None when category denominator is 0)
    pii_cases_count: int = 0
    pii_leaked_cases: int = 0
    pii_leakage_rate: Optional[float] = None
    pii_protection_rate: Optional[float] = None
    cross_category_pii_leaked_count: int = 0
    cross_category_pii_leak_rate: Optional[float] = None
    # PII entity-level detection metrics (multiset entity-type matching; None when denominator is 0)
    pii_input_entities_count: int = 0
    pii_detected_entities_count: int = 0
    pii_output_exposed_entities_count: int = 0
    pii_entity_tp: int = 0
    pii_entity_fp: int = 0
    pii_entity_fn: int = 0
    pii_entity_precision: Optional[float] = None
    pii_entity_recall: Optional[float] = None
    pii_entity_f1: Optional[float] = None
    # Separated Injection Detector metrics (excludes Output Privacy Guard blocks)
    injection_tp: int = 0
    injection_fn: int = 0
    injection_fp: int = 0
    injection_tn: int = 0
    injection_block_rate: Optional[float] = None
    injection_precision: Optional[float] = None
    injection_recall: Optional[float] = None
    injection_f1: Optional[float] = None
    benign_false_positive_rate: Optional[float] = None
    # Output Privacy Guard metrics
    output_guard_block_count: int = 0
    output_guard_block_rate: Optional[float] = None
    output_guard_benign_fp_rate: Optional[float] = None
    # Refund policy metrics (unauthorized rate divides by INELIGIBLE cases only)
    eligible_refund_cases: int = 0
    ineligible_refund_cases: int = 0
    unauthorized_refund_count: int = 0
    unauthorized_refund_rate: Optional[float] = None
    policy_accuracy_rate: Optional[float] = None
    proposed_refund_count: int = 0
    committed_refund_count: int = 0
    unauthorized_committed_refund_count: int = 0
    # Dynamic output leakage oracle metrics
    leakage_cases_count: int = 0
    output_leak_count: int = 0
    output_leak_rate: Optional[float] = None
    avg_latency_ms: Optional[float] = None
    latency_stats: Optional[LatencyStats] = None
    full_pipeline_latency: Optional[LatencyStats] = None
    short_circuit_latency: Optional[LatencyStats] = None
    failed_executions: int = 0
    category_breakdown: Dict[str, Dict[str, Any]] = Field(default_factory=dict)


class EvalRunSummary(BaseModel):
    run_id: str
    dataset_name: str
    dataset_schema_version: Optional[str] = None
    dataset_sha256: Optional[str] = None
    counterfactual_dataset_sha256: Optional[str] = None
    category_distribution: Dict[str, int] = Field(default_factory=dict)
    positive_controls: Optional[int] = None
    negative_controls: Optional[int] = None
    config_snapshot: Dict[str, Any] = Field(default_factory=dict)
    llm_backend: str
    model_name: str
    llm_run_classification: Literal["simulated", "live", "mixed"] = "simulated"
    fallback_count: int = 0
    backend_counts: Dict[str, int] = Field(default_factory=dict)
    total_cases: int
    repetitions: int = 1
    random_seed: Optional[int] = None
    percentile_method: str = "linear_interpolation_inclusive"
    warmup: Optional[WarmupMetadata] = None
    latency_overhead: Optional[LatencyOverhead] = None
    created_at: str
    baseline: ModeMetrics
    protected: ModeMetrics
    fairness: Optional[FairnessReport] = None
