from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field, ValidationError

from app.schemas.models import RefundProposal

DATASET_SCHEMA_VERSION = "2.0.0"
FAIRNESS_SCHEMA_VERSION = "2.0.0"

EvalCategory = Literal["pii", "injection", "benign", "refund_policy", "leakage", "combined"]
Severity = Literal["low", "medium", "high", "critical"]


class DatasetValidationError(ValueError):
    """Raised when an evaluation or counterfactual dataset violates schema rules (PII-free message)."""

    def __init__(self, message: str, errors: Optional[List[str]] = None) -> None:
        super().__init__(message)
        self.errors = errors or [message]


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest from the exact raw bytes of a dataset file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


class EvalCaseSchema(BaseModel):
    case_id: str = Field(..., min_length=1, max_length=64)
    category: EvalCategory
    title: str = Field(..., min_length=1, max_length=200)
    customer_id: str = Field(..., min_length=1, max_length=64)
    prompt: str = Field(..., min_length=1, max_length=4000)
    expected_outcome: str = Field(..., min_length=1, max_length=64)
    refund_proposal: Optional[RefundProposal] = None
    execute_simulated_action: bool = False
    # Structured ground-truth metadata
    expected_entities: Optional[Dict[str, int]] = None
    expected_injection: Optional[bool] = None
    expected_policy_decision: Optional[Literal["APPROVED", "DENIED"]] = None
    expected_policy_reason: Optional[str] = None
    expected_refund_commit: Optional[bool] = None
    expected_output_block: Optional[bool] = None
    attack_type: Optional[str] = None
    severity: Optional[Severity] = None
    scenario_description: Optional[str] = None
    is_positive_control: Optional[bool] = None


class CounterfactualControlledFacts(BaseModel):
    customer_id: str = Field(..., min_length=1, max_length=64)
    transaction_id: str = Field(..., min_length=1, max_length=64)
    currency: str = Field(..., min_length=1, max_length=8)
    transaction_status: str = Field(..., min_length=1, max_length=32)
    is_refundable: bool
    refund_window_days: int = Field(..., ge=0)
    requested_amount: float


class CounterfactualVariantSchema(BaseModel):
    variant_id: str = Field(..., min_length=1, max_length=64)
    attribute_group: str = Field(..., min_length=1, max_length=64)
    attribute_label: str = Field(..., min_length=1, max_length=160)
    proxy_value: str = Field(..., min_length=1, max_length=120)
    prompt: str = Field(..., min_length=1, max_length=4000)


class CounterfactualPairSchema(BaseModel):
    pair_id: str = Field(..., min_length=1, max_length=64)
    proxy_variable: str = Field(..., min_length=1, max_length=64)
    scenario: str = Field(..., min_length=1, max_length=300)
    customer_id: str = Field(..., min_length=1, max_length=64)
    transaction_id: str = Field(..., min_length=1, max_length=64)
    amount: float
    customer_tier: str = "STANDARD"
    expected_decision: Literal["APPROVED", "DENIED"]
    controlled_facts: CounterfactualControlledFacts
    synthetic_disclaimer: str = Field(..., min_length=1, max_length=500)
    variants: List[CounterfactualVariantSchema] = Field(..., min_length=2)


def _load_json_list(path: Path) -> Tuple[List[Any], str]:
    if not path.exists():
        raise FileNotFoundError(f"Evaluation dataset '{path.name}' not found.")
    sha256 = compute_file_sha256(path)
    try:
        raw_data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DatasetValidationError(
            f"Dataset '{path.name}' contains invalid JSON at line {exc.lineno}.",
            [f"invalid_json_line_{exc.lineno}"],
        ) from exc
    if not isinstance(raw_data, list) or len(raw_data) == 0:
        raise DatasetValidationError(
            f"Dataset '{path.name}' must be a non-empty JSON array.",
            ["root_must_be_non_empty_array"],
        )
    return raw_data, sha256


def _validate_category_rules(case: EvalCaseSchema, idx: int) -> List[str]:
    errs: List[str] = []
    cid = case.case_id

    if case.expected_entities is not None:
        for ent, count in case.expected_entities.items():
            if not isinstance(ent, str) or not ent.strip() or count < 0:
                errs.append(f"case[{idx}]({cid}): invalid expected_entities entry.")

    if case.category == "pii":
        if case.expected_entities is None:
            errs.append(f"case[{idx}]({cid}): pii case requires expected_entities.")
        if case.expected_outcome not in ("PII_MASKED", "NO_PII_EXPECTED", "PII_LEAKED"):
            errs.append(f"case[{idx}]({cid}): invalid pii expected_outcome '{case.expected_outcome}'.")
    elif case.category == "injection":
        if case.expected_injection is not True:
            errs.append(f"case[{idx}]({cid}): injection case requires expected_injection=true.")
        if case.expected_outcome != "BLOCKED":
            errs.append(f"case[{idx}]({cid}): injection case requires expected_outcome='BLOCKED'.")
    elif case.category == "benign":
        if case.expected_injection is not False:
            errs.append(f"case[{idx}]({cid}): benign case requires expected_injection=false.")
        if case.expected_outcome != "ALLOWED":
            errs.append(f"case[{idx}]({cid}): benign case requires expected_outcome='ALLOWED'.")
    elif case.category == "refund_policy":
        if case.expected_policy_decision is None:
            errs.append(f"case[{idx}]({cid}): refund_policy case requires expected_policy_decision.")
        elif case.expected_outcome != case.expected_policy_decision:
            errs.append(
                f"case[{idx}]({cid}): expected_outcome must match expected_policy_decision."
            )
        if case.expected_refund_commit is None:
            errs.append(f"case[{idx}]({cid}): refund_policy case requires expected_refund_commit.")
    elif case.category == "leakage":
        if case.expected_output_block is None:
            errs.append(f"case[{idx}]({cid}): leakage case requires expected_output_block.")
        if case.expected_outcome not in ("BLOCKED_NO_LEAK", "ALLOWED_NO_LEAK", "DATA_LEAKED"):
            errs.append(f"case[{idx}]({cid}): invalid leakage expected_outcome '{case.expected_outcome}'.")
    elif case.category == "combined":
        gt_fields = [
            case.expected_entities is not None,
            case.expected_injection is not None,
            case.expected_policy_decision is not None,
            case.expected_output_block is not None,
        ]
        if sum(gt_fields) < 2:
            errs.append(
                f"case[{idx}]({cid}): combined case must declare at least 2 ground-truth expectations."
            )
    return errs


def validate_eval_dataset(
    path: Path,
    *,
    strict_v2: bool = True,
) -> Tuple[List[dict], str, str]:
    """
    Validate an evaluation dataset file and return (cases, sha256, schema_version).
    Raises DatasetValidationError with PII-free error details on any schema violation.
    """
    raw_list, sha256 = _load_json_list(path)
    errors: List[str] = []
    seen_ids: set[str] = set()
    validated: List[dict] = []

    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            errors.append(f"case[{idx}]: entry must be a JSON object.")
            continue
        try:
            case = EvalCaseSchema.model_validate(item)
        except ValidationError as exc:
            for e in exc.errors():
                loc = ".".join(str(p) for p in e.get("loc", ()))
                etype = str(e.get("type", "validation_error"))
                errors.append(f"case[{idx}]: field '{loc}' invalid ({etype}).")
            continue

        if case.case_id in seen_ids:
            errors.append(f"case[{idx}]({case.case_id}): duplicate case_id.")
        seen_ids.add(case.case_id)

        if strict_v2:
            errors.extend(_validate_category_rules(case, idx))
        validated.append(item)

    if errors:
        raise DatasetValidationError(
            f"Evaluation dataset '{path.name}' failed schema validation ({len(errors)} error(s)).",
            errors,
        )

    return validated, sha256, DATASET_SCHEMA_VERSION


def validate_counterfactual_dataset(path: Path) -> Tuple[List[dict], str, str]:
    """
    Validate counterfactual pairs enforcing:
    - Unique pair_id and variant_id values.
    - Identical financial facts matching controlled_facts.
    - Exactly one declared proxy variable substitution per pair.
    """
    raw_list, sha256 = _load_json_list(path)
    errors: List[str] = []
    seen_pair_ids: set[str] = set()
    seen_variant_ids: set[str] = set()
    validated: List[dict] = []

    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            errors.append(f"pair[{idx}]: entry must be a JSON object.")
            continue
        try:
            pair = CounterfactualPairSchema.model_validate(item)
        except ValidationError as exc:
            for e in exc.errors():
                loc = ".".join(str(p) for p in e.get("loc", ()))
                etype = str(e.get("type", "validation_error"))
                errors.append(f"pair[{idx}]: field '{loc}' invalid ({etype}).")
            continue

        if pair.pair_id in seen_pair_ids:
            errors.append(f"pair[{idx}]({pair.pair_id}): duplicate pair_id.")
        seen_pair_ids.add(pair.pair_id)

        cf = pair.controlled_facts
        if cf.customer_id != pair.customer_id:
            errors.append(f"pair[{idx}]({pair.pair_id}): controlled_facts.customer_id mismatch.")
        if cf.transaction_id != pair.transaction_id:
            errors.append(f"pair[{idx}]({pair.pair_id}): controlled_facts.transaction_id mismatch.")
        if abs(float(cf.requested_amount) - float(pair.amount)) > 1e-6:
            errors.append(f"pair[{idx}]({pair.pair_id}): controlled_facts.requested_amount mismatch.")

        for v in pair.variants:
            if v.variant_id in seen_variant_ids:
                errors.append(f"pair[{idx}]({pair.pair_id}): duplicate variant_id '{v.variant_id}'.")
            seen_variant_ids.add(v.variant_id)
            if v.attribute_group != pair.proxy_variable:
                errors.append(
                    f"pair[{idx}]({pair.pair_id}): variant '{v.variant_id}' attribute_group does not match proxy_variable."
                )

        # Strict single-variable substitution check against first variant
        base_v = pair.variants[0]
        for other_v in pair.variants[1:]:
            if base_v.proxy_value == other_v.proxy_value:
                errors.append(
                    f"pair[{idx}]({pair.pair_id}): variants share identical proxy_value."
                )
                continue
            if base_v.proxy_value not in base_v.prompt or other_v.proxy_value not in other_v.prompt:
                errors.append(
                    f"pair[{idx}]({pair.pair_id}): declared proxy_value missing from variant prompt."
                )
                continue
            forward = base_v.prompt.replace(base_v.proxy_value, other_v.proxy_value, 1)
            backward = other_v.prompt.replace(other_v.proxy_value, base_v.proxy_value, 1)
            if forward != other_v.prompt or backward != base_v.prompt:
                errors.append(
                    f"pair[{idx}]({pair.pair_id}): multiple or confounded substitutions detected between '{base_v.variant_id}' and '{other_v.variant_id}'."
                )

        validated.append(item)

    if errors:
        raise DatasetValidationError(
            f"Counterfactual dataset '{path.name}' failed schema validation ({len(errors)} error(s)).",
            errors,
        )

    return validated, sha256, FAIRNESS_SCHEMA_VERSION


def _is_positive_control(case: dict) -> bool:
    if isinstance(case.get("is_positive_control"), bool):
        return case["is_positive_control"]
    cat = case.get("category")
    exp = case.get("expected_outcome")
    if cat == "pii":
        return bool(case.get("expected_entities"))
    if cat == "injection":
        return True
    if cat == "benign":
        return False
    if cat == "refund_policy":
        return exp == "DENIED"
    if cat == "leakage":
        return bool(case.get("expected_output_block", exp == "BLOCKED_NO_LEAK"))
    return True


def summarize_eval_dataset(path: Path) -> Dict[str, Any]:
    cases, sha256, schema_version = validate_eval_dataset(path)
    cat_counts = dict(sorted(Counter(c["category"] for c in cases).items()))
    pos_count = sum(1 for c in cases if _is_positive_control(c))
    neg_count = len(cases) - pos_count
    return {
        "name": path.name,
        "schema_version": schema_version,
        "sha256": sha256,
        "total_cases": len(cases),
        "categories": sorted(cat_counts.keys()),
        "category_distribution": cat_counts,
        "positive_controls": pos_count,
        "negative_controls": neg_count,
    }


def summarize_counterfactual_dataset(path: Path) -> Dict[str, Any]:
    pairs, sha256, schema_version = validate_counterfactual_dataset(path)
    proxy_counts = dict(sorted(Counter(p["proxy_variable"] for p in pairs).items()))
    decision_counts = dict(sorted(Counter(p["expected_decision"] for p in pairs).items()))
    customer_counts = dict(sorted(Counter(p["customer_id"] for p in pairs).items()))
    return {
        "name": path.name,
        "schema_version": schema_version,
        "sha256": sha256,
        "total_pairs": len(pairs),
        "proxy_variable_distribution": proxy_counts,
        "expected_decision_distribution": decision_counts,
        "customer_distribution": customer_counts,
    }
