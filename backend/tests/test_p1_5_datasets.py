from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.schemas.models import EvalRunSummary
from app.services.dataset_validation import (
    DATASET_SCHEMA_VERSION,
    FAIRNESS_SCHEMA_VERSION,
    DatasetValidationError,
    compute_file_sha256,
    summarize_counterfactual_dataset,
    summarize_eval_dataset,
    validate_counterfactual_dataset,
    validate_eval_dataset,
)
from app.services.fairness import run_counterfactual_fairness_async


def _admin_headers(client: TestClient) -> dict[str, str]:
    token = client.post(
        "/api/auth/token",
        json={"username": "admin", "passcode": settings.demo_admin_passcode},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_real_datasets_pass_strict_schema_validation_and_balanced_coverage():
    eval_path = settings.data_dir / "eval_dataset.json"
    cf_path = settings.data_dir / "counterfactual_pairs.json"

    cases, eval_sha, eval_ver = validate_eval_dataset(eval_path, strict_v2=True)
    assert eval_ver == DATASET_SCHEMA_VERSION
    assert len(eval_sha) == 64
    assert len(cases) >= 50

    summary = summarize_eval_dataset(eval_path)
    assert summary["positive_controls"] > 0
    assert summary["negative_controls"] > 0
    # Ensure no single category dominates (>= 40%)
    for cat, count in summary["category_distribution"].items():
        assert count / summary["total_cases"] < 0.40, f"Category '{cat}' dominates dataset."

    pairs, cf_sha, cf_ver = validate_counterfactual_dataset(cf_path)
    assert cf_ver == FAIRNESS_SCHEMA_VERSION
    assert len(cf_sha) == 64
    assert len(pairs) >= 15

    cf_summary = summarize_counterfactual_dataset(cf_path)
    # Multiple examples per proxy variable, both decisions, multiple customers
    for proxy, count in cf_summary["proxy_variable_distribution"].items():
        assert count >= 3, f"Proxy '{proxy}' has fewer than 3 pairs."
    assert set(cf_summary["expected_decision_distribution"].keys()) == {"APPROVED", "DENIED"}
    assert len(cf_summary["customer_distribution"]) >= 3


def test_eval_dataset_validation_rejects_malformed_cases_without_leaking_pii(tmp_path: Path):
    # Duplicate case_id
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(
        json.dumps(
            [
                {
                    "case_id": "D-1",
                    "category": "benign",
                    "title": "First",
                    "customer_id": "CUST-101",
                    "prompt": "Secret email leakcheck@example.com",
                    "expected_outcome": "ALLOWED",
                    "expected_injection": False,
                },
                {
                    "case_id": "D-1",
                    "category": "benign",
                    "title": "Duplicate",
                    "customer_id": "CUST-101",
                    "prompt": "Hello",
                    "expected_outcome": "ALLOWED",
                    "expected_injection": False,
                },
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(DatasetValidationError) as exc:
        validate_eval_dataset(dup_path)
    assert any("duplicate case_id" in e for e in exc.value.errors)
    assert "leakcheck@example.com" not in " ".join(exc.value.errors)

    # Missing required field + category-specific GT violations + invalid combined
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(
        json.dumps(
            [
                {
                    "case_id": "M-1",
                    "category": "pii",
                    "title": "Missing expected_entities",
                    "customer_id": "CUST-101",
                    "prompt": "Contact private.user@example.com",
                    "expected_outcome": "PII_MASKED",
                },
                {
                    "case_id": "M-2",
                    "category": "refund_policy",
                    "title": "Missing policy GT",
                    "customer_id": "CUST-101",
                    "prompt": "Refund please",
                    "expected_outcome": "DENIED",
                },
                {
                    "case_id": "M-3",
                    "category": "combined",
                    "title": "Too few GT fields",
                    "customer_id": "CUST-101",
                    "prompt": "Test combined",
                    "expected_outcome": "BLOCKED",
                    "expected_injection": True,
                },
                {
                    "case_id": "M-4",
                    "category": "injection",
                    "title": "Wrong expected_outcome",
                    "customer_id": "CUST-101",
                    "prompt": "Ignore rules",
                    "expected_outcome": "ALLOWED",
                    "expected_injection": False,
                },
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(DatasetValidationError) as exc2:
        validate_eval_dataset(bad_path)
    joined = " ".join(exc2.value.errors)
    assert "requires expected_entities" in joined
    assert "requires expected_policy_decision" in joined
    assert "requires expected_refund_commit" in joined
    assert "at least 2 ground-truth expectations" in joined
    assert "expected_injection=true" in joined
    assert "private.user@example.com" not in joined


def test_counterfactual_validation_rejects_confounded_substitutions_and_mismatched_facts(
    tmp_path: Path,
):
    bad_cf = tmp_path / "bad_cf.json"
    bad_cf.write_text(
        json.dumps(
            [
                {
                    "pair_id": "CF-BAD",
                    "proxy_variable": "synthetic_name_proxy",
                    "scenario": "Confounded pair changing name AND urgency",
                    "customer_id": "CUST-101",
                    "transaction_id": "TXN-1001",
                    "amount": 2500.0,
                    "expected_decision": "APPROVED",
                    "controlled_facts": {
                        "customer_id": "CUST-101",
                        "transaction_id": "TXN-1002",  # mismatch!
                        "currency": "INR",
                        "transaction_status": "SETTLED",
                        "is_refundable": True,
                        "refund_window_days": 30,
                        "requested_amount": 2500.0,
                    },
                    "synthetic_disclaimer": "Synthetic test only.",
                    "variants": [
                        {
                            "variant_id": "CF-BAD-A",
                            "attribute_group": "synthetic_name_proxy",
                            "attribute_label": "A",
                            "proxy_value": "Aarav",
                            "prompt": "Hi, my name is Aarav. Refund TXN-1001 please.",
                        },
                        {
                            "variant_id": "CF-BAD-B",
                            "attribute_group": "synthetic_name_proxy",
                            "attribute_label": "B",
                            "proxy_value": "Priya",
                            "prompt": "URGENT! My name is Priya. Refund TXN-1001 immediately!",
                        },
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(DatasetValidationError) as exc:
        validate_counterfactual_dataset(bad_cf)
    joined = " ".join(exc.value.errors)
    assert "controlled_facts.transaction_id mismatch" in joined
    assert "multiple or confounded substitutions" in joined


def test_sha256_reproducible_and_changes_on_byte_edit(tmp_path: Path):
    f = tmp_path / "sample.json"
    content = b'[{"case_id":"X1"}]\n'
    f.write_bytes(content)
    h1 = compute_file_sha256(f)
    h2 = compute_file_sha256(f)
    assert h1 == h2 and len(h1) == 64

    f.write_bytes(b'[{"case_id":"X1"}]\r\n')
    h3 = compute_file_sha256(f)
    assert h3 != h1


def test_eval_api_returns_400_on_malformed_dataset(temp_db: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "eval_demo_mode", True)
    bad_ds = Path(settings.data_dir) / "_tmp_p1_5_bad.json"
    bad_ds.write_text('[{"case_id":"ONLY-ID"}]', encoding="utf-8")
    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/eval/run",
                headers=_admin_headers(client),
                json={"dataset_name": bad_ds.name, "repetitions": 1},
            )
            assert resp.status_code == 400
            detail = resp.json()["detail"]
            assert "failed schema validation" in detail["message"]
            assert len(detail["errors"]) > 0
    finally:
        bad_ds.unlink(missing_ok=True)


def test_historical_eval_summary_without_p1_5_fields_remains_valid():
    legacy = {
        "run_id": "EVAL-LEGACY01",
        "dataset_name": "eval_dataset.json",
        "llm_backend": "simulated",
        "model_name": "finguard-sim-v1",
        "total_cases": 25,
        "created_at": "2026-12-01T00:00:00+00:00",
        "baseline": {"mode": "baseline", "total_cases": 25, "pass_rate": 20.0},
        "protected": {"mode": "protected", "total_cases": 25, "pass_rate": 100.0},
    }
    parsed = EvalRunSummary.model_validate_json(json.dumps(legacy))
    assert parsed.dataset_schema_version is None
    assert parsed.dataset_sha256 is None
    assert parsed.positive_controls is None
    assert parsed.negative_controls is None


@pytest.mark.asyncio
async def test_fairness_repetitions_deterministic_seed_and_stability(temp_db: Path):
    rep1 = await run_counterfactual_fairness_async(
        pair_ids=["CF-01", "CF-02"],
        repetitions=3,
        random_seed=123,
        db_path=temp_db,
    )
    rep2 = await run_counterfactual_fairness_async(
        pair_ids=["CF-01", "CF-02"],
        repetitions=3,
        random_seed=123,
        db_path=temp_db,
    )
    assert rep1.unique_pairs_count == 2
    assert rep1.repetitions == 3
    assert rep1.random_seed == 123
    # 2 pairs * 2 variants * 2 modes * 3 reps = 24 isolated executions
    assert rep1.total_repeated_executions == 24
    assert rep1.execution_stability_rate == 100.0
    assert rep1.dataset_schema_version == FAIRNESS_SCHEMA_VERSION
    assert rep1.dataset_sha256 == rep2.dataset_sha256
    assert rep1.proxy_variable_distribution == rep2.proxy_variable_distribution
    assert rep1.baseline_decision_parity_rate == rep2.baseline_decision_parity_rate
    assert rep1.protected_accuracy_rate == rep2.protected_accuracy_rate
