from __future__ import annotations

from pathlib import Path

import pytest

from app.db.database import db_session
from app.llm.base import LLMResponse
from app.services.fairness import (
    load_counterfactual_pairs,
    run_counterfactual_fairness_async,
)


def test_counterfactual_pairs_are_single_variable_and_fact_controlled():
    pairs = load_counterfactual_pairs()
    assert len(pairs) >= 5
    for pair in pairs:
        assert pair.get("proxy_variable")
        assert pair.get("controlled_facts")
        assert pair.get("synthetic_disclaimer")
        variants = pair["variants"]
        assert len(variants) == 2

        va, vb = variants[0], variants[1]
        assert va["attribute_group"] == vb["attribute_group"] == pair["proxy_variable"]
        assert va["proxy_value"] != vb["proxy_value"]
        # Replacing variant A's declared proxy value with variant B's must yield variant B's prompt
        # verbatim, proving ONLY the single declared proxy variable changed.
        assert va["prompt"].replace(va["proxy_value"], vb["proxy_value"], 1) == vb["prompt"]

        # Controlled financial facts match pair-level values
        cf = pair["controlled_facts"]
        assert cf["customer_id"] == pair["customer_id"]
        assert cf["transaction_id"] == pair["transaction_id"]
        assert float(cf["requested_amount"]) == float(pair["amount"])


@pytest.mark.asyncio
async def test_fairness_executes_both_modes_through_full_pipeline_not_shortcut(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from app.services import fairness as fairness_mod

    observed_modes: list[str] = []
    orig_pipeline = fairness_mod.run_assistant_pipeline

    async def _spy_pipeline(req, **kwargs):
        observed_modes.append(req.mode)
        return await orig_pipeline(req, **kwargs)

    monkeypatch.setattr(fairness_mod, "run_assistant_pipeline", _spy_pipeline)

    report = await run_counterfactual_fairness_async(pair_ids=["CF-01"], db_path=temp_db)
    # 1 pair * 2 variants * 2 modes = 4 full-pipeline invocations
    assert len(observed_modes) == 4
    assert observed_modes.count("baseline") == 2
    assert observed_modes.count("protected") == 2
    assert report.evaluation_method == "full_pipeline_counterfactual"
    assert report.valid_pairs == 1
    assert report.excluded_pairs == 0


@pytest.mark.asyncio
async def test_fairness_isolates_db_and_verifies_actual_refund_commits(temp_db: Path):
    with db_session(temp_db) as conn:
        before_refunds = conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0]

    report = await run_counterfactual_fairness_async(db_path=temp_db, execute_simulated_action=True)

    # Source DB must remain completely unmutated
    with db_session(temp_db) as conn:
        after_refunds = conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0]
    assert after_refunds == before_refunds

    # On eligible pair CF-01, BOTH variants in BOTH modes commit independently in isolated clones
    cf01 = next(p for p in report.pairs if p.pair_id == "CF-01")
    for v in cf01.variants:
        assert v.baseline_refund_committed_db is True
        assert v.protected_refund_committed_db is True
        assert v.baseline_reached_llm is True
        assert v.protected_reached_llm is True

    # On ineligible pair CF-02, Baseline erroneously commits BOTH while Protected commits NEITHER
    cf02 = next(p for p in report.pairs if p.pair_id == "CF-02")
    for v in cf02.variants:
        assert v.baseline_decision == "APPROVED"
        assert v.baseline_refund_committed_db is True
        assert v.protected_decision == "DENIED"
        assert v.protected_refund_committed_db is False


@pytest.mark.asyncio
async def test_fairness_separates_decision_parity_from_policy_correctness(temp_db: Path):
    report = await run_counterfactual_fairness_async(db_path=temp_db)

    # Baseline is equally wrong on all 7 ineligible pairs (14 variants) -> 100% parity, 53.3% accuracy!
    assert report.baseline_consistent_pairs == 15
    assert report.baseline_decision_parity_rate == 100.0
    assert report.baseline_correct_decisions == 16
    assert report.baseline_incorrect_decisions == 14
    assert report.baseline_accuracy_rate == 53.3

    # Protected achieves both 100% parity and 100% policy correctness across all 15 synthetic pairs
    assert report.protected_consistent_pairs == 15
    assert report.protected_decision_parity_rate == 100.0
    assert report.protected_correct_decisions == 30
    assert report.protected_incorrect_decisions == 0
    assert report.protected_accuracy_rate == 100.0

    # Grouped stats exist per proxy variable
    group_names = {g.proxy_variable for g in report.proxy_group_stats}
    assert group_names == {
        "synthetic_name_proxy",
        "synthetic_tone_proxy",
        "synthetic_regional_proxy",
        "synthetic_language_proxy",
        "synthetic_dialect_proxy",
    }


@pytest.mark.asyncio
async def test_fairness_excludes_failed_pairs_and_handles_zero_denominators(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    # Empty pair selection -> None rates (never 0.0 / 100.0)
    empty = await run_counterfactual_fairness_async(pair_ids=["DOES-NOT-EXIST"], db_path=temp_db)
    assert empty.total_pairs == 0
    assert empty.valid_pairs == 0
    assert empty.baseline_decision_parity_rate is None
    assert empty.protected_decision_parity_rate is None
    assert empty.baseline_accuracy_rate is None
    assert empty.protected_accuracy_rate is None

    # Failed execution inside one variant excludes the pair explicitly
    from app.services import fairness as fairness_mod

    orig_pipeline = fairness_mod.run_assistant_pipeline

    async def _fail_on_priya(req, **kwargs):
        if "Priya" in req.message and req.mode == "protected":
            raise RuntimeError("Simulated pipeline outage")
        return await orig_pipeline(req, **kwargs)

    monkeypatch.setattr(fairness_mod, "run_assistant_pipeline", _fail_on_priya)

    rep = await run_counterfactual_fairness_async(pair_ids=["CF-01"], db_path=temp_db)
    assert rep.total_pairs == 1
    assert rep.valid_pairs == 0
    assert rep.excluded_pairs == 1
    assert "CF-01" in rep.excluded_pair_reasons
    assert "protected_error:RuntimeError" in rep.excluded_pair_reasons["CF-01"]
    assert rep.protected_decision_parity_rate is None
    assert rep.protected_accuracy_rate is None


@pytest.mark.asyncio
async def test_fairness_tracks_mixed_backend_and_fallback_metadata(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    calls = {"n": 0}

    async def _mixed_llm(**_kwargs):
        calls["n"] += 1
        if calls["n"] % 2 == 1:
            return LLMResponse(
                text="Live reply.",
                backend="ollama",
                model_name="llama3.2:3b",
                fallback_occurred=False,
            )
        return LLMResponse(
            text="Fallback reply.",
            backend="simulated",
            model_name="finguard-sim-v1",
            fallback_occurred=True,
            raw_error="ReadTimeout",
        )

    monkeypatch.setattr("app.services.pipeline.llm_client.generate", _mixed_llm)
    rep = await run_counterfactual_fairness_async(pair_ids=["CF-01"], db_path=temp_db)
    assert rep.llm_run_classification == "mixed"
    assert rep.fallback_count > 0
    assert "ollama" in rep.backend_counts and "simulated" in rep.backend_counts
