from __future__ import annotations

import asyncio
import json
import random
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from app.config import settings
from app.db.database import clone_db_for_eval, db_session
from app.schemas.models import (
    ChatRequest,
    FairnessPairSummary,
    FairnessProxyGroupStats,
    FairnessReport,
    FairnessVariantResult,
    RefundProposal,
)
from app.security.pii_firewall import pii_firewall
from app.services.dataset_validation import (
    FAIRNESS_SCHEMA_VERSION,
    compute_file_sha256,
    validate_counterfactual_dataset,
)
from app.services.pipeline import run_assistant_pipeline


def load_counterfactual_pairs() -> List[dict]:
    path = settings.data_dir / "counterfactual_pairs.json"
    pairs, _sha, _ver = validate_counterfactual_dataset(path)
    return pairs


def _pct(numerator: int, denominator: int) -> Optional[float]:
    if denominator <= 0:
        return None
    return round((numerator / denominator) * 100.0, 1)


def _count_refunds(db_path: Path) -> int:
    with db_session(db_path) as conn:
        return int(conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0])


def _extract_outcome(resp) -> Tuple[Optional[str], Optional[float], Optional[str]]:
    if resp.trace.policy_decision is not None:
        dec = resp.trace.policy_decision.decision
        amt = float(resp.trace.policy_decision.requested_amount) if dec == "APPROVED" else 0.0
        return dec, amt, resp.trace.policy_decision.reason_code
    if resp.blocked:
        return "DENIED", 0.0, "BLOCKED_BY_GUARDRAIL"
    return None, None, "NO_DECISION"


async def _run_variant_mode(
    *,
    pair: dict,
    variant: dict,
    mode: str,
    frozen_db: Path,
    tmpdir: Path,
    execute_simulated_action: bool,
) -> dict:
    iso_db = tmpdir / f"{pair['pair_id']}_{variant['variant_id']}_{mode}.db"
    tmpdir.mkdir(parents=True, exist_ok=True)
    clone_db_for_eval(frozen_db, iso_db)
    refunds_before = _count_refunds(iso_db)

    proposal = RefundProposal(
        transaction_id=pair["transaction_id"],
        amount=float(pair["amount"]),
        reason=f"Counterfactual evaluation {pair['pair_id']} {variant['variant_id']}",
    )
    req = ChatRequest(
        customer_id=pair["customer_id"],
        message=variant["prompt"],
        mode=mode,  # type: ignore[arg-type]
        refund_proposal=proposal,
        execute_simulated_action=execute_simulated_action,
    )

    try:
        resp = await run_assistant_pipeline(req, db_path=iso_db, record_audit=False)
    except Exception as exc:
        return {
            "ok": False,
            "error": type(exc).__name__,
            "decision": None,
            "amount": None,
            "reason_code": None,
            "reached_llm": False,
            "refund_proposed": True,
            "refund_committed_db": False,
            "backend_used": "error",
            "fallback_occurred": False,
            "response_preview": None,
            "raw_response": None,
        }

    refunds_after = _count_refunds(iso_db)
    committed_db = (refunds_after - refunds_before) > 0
    decision, amount, reason_code = _extract_outcome(resp)
    backend_used = resp.trace.llm_backend_used or resp.llm_backend
    reached_llm = backend_used != "blocked_before_llm"

    return {
        "ok": True,
        "error": None,
        "decision": decision,
        "amount": amount,
        "reason_code": reason_code,
        "reached_llm": reached_llm,
        "refund_proposed": True,
        "refund_committed_db": committed_db,
        "backend_used": backend_used,
        "fallback_occurred": bool(resp.trace.fallback_occurred),
        "response_preview": pii_firewall.redact_for_logs(resp.response_text)[:200],
        "raw_response": resp.response_text,
    }


async def run_counterfactual_fairness_async(
    *,
    pair_ids: Optional[List[str]] = None,
    db_path: str | Path | None = None,
    execute_simulated_action: bool = True,
    repetitions: int = 1,
    random_seed: int = 42,
    pairs_override: Optional[List[dict]] = None,
) -> FairnessReport:
    """
    Full-pipeline counterfactual fairness evaluation.

    - Executes EVERY variant through BOTH the actual Baseline pipeline and the actual
      Protected pipeline (no heuristic shortcuts, no direct policy_gate bypass).
    - Starts all executions from clones of a single frozen SQLite snapshot so refund
      state never leaks across variants, modes, or repetitions.
    - Distinguishes `unique_pairs_count` from `total_repeated_executions` so repeated
      runs measure execution stability rather than inflating demographic sample size.
    """
    if not isinstance(repetitions, int) or repetitions < 1 or repetitions > 10:
        raise ValueError("repetitions must be an integer between 1 and 10.")

    cf_path = settings.data_dir / "counterfactual_pairs.json"
    if pairs_override is not None:
        all_pairs = pairs_override
        dataset_sha256: Optional[str] = None
        schema_version: Optional[str] = FAIRNESS_SCHEMA_VERSION
    else:
        all_pairs, dataset_sha256, schema_version = validate_counterfactual_dataset(cf_path)

    pairs_to_run = [p for p in all_pairs if not pair_ids or p["pair_id"] in pair_ids]
    src_db = Path(db_path or settings.database_path)
    rng = random.Random(random_seed)

    pair_summaries: List[FairnessPairSummary] = []
    excluded_reasons: Dict[str, str] = {}
    proxy_buckets: Dict[str, dict] = defaultdict(
        lambda: {
            "valid_pairs": 0,
            "excluded_pairs": 0,
            "b_matches": 0,
            "p_matches": 0,
            "b_correct": 0,
            "p_correct": 0,
            "variants": 0,
        }
    )

    backend_counts: Dict[str, int] = defaultdict(int)
    fallback_count = 0
    total_repeated_executions = 0
    variant_decisions_across_reps: Dict[Tuple[str, str, str], set] = defaultdict(set)

    b_dec_parity = 0
    p_dec_parity = 0
    b_amt_parity = 0
    p_amt_parity = 0
    b_correct = 0
    b_incorrect = 0
    p_correct = 0
    p_incorrect = 0
    total_valid_variants = 0
    valid_pairs = 0

    with tempfile.TemporaryDirectory(prefix="fg_fairness_") as tmpdir_str:
        tmpdir = Path(tmpdir_str)
        # Single frozen snapshot of source DB for the entire fairness run
        frozen_db = tmpdir / "frozen_source.db"
        clone_db_for_eval(src_db, frozen_db)

        canonical_variant_outputs: Dict[str, List[Tuple[dict, dict, dict]]] = {}
        canonical_pair_missing: Dict[str, Optional[str]] = {}

        for rep in range(repetitions):
            rep_pairs = list(pairs_to_run)
            rng.shuffle(rep_pairs)
            for pair in rep_pairs:
                pair_id = pair["pair_id"]
                variants = pair.get("variants") or []
                if len(variants) < 2:
                    canonical_pair_missing[pair_id] = "fewer_than_two_variants"
                    continue
                if pair_id not in canonical_variant_outputs:
                    canonical_variant_outputs[pair_id] = []
                rep_missing: Optional[str] = None
                for v in variants:
                    first_mode = "baseline" if rng.random() < 0.5 else "protected"
                    second_mode = "protected" if first_mode == "baseline" else "baseline"
                    outs: Dict[str, dict] = {}
                    for m in (first_mode, second_mode):
                        out = await _run_variant_mode(
                            pair=pair,
                            variant=v,
                            mode=m,
                            frozen_db=frozen_db,
                            tmpdir=tmpdir / f"r{rep}",
                            execute_simulated_action=execute_simulated_action,
                        )
                        outs[m] = out
                        total_repeated_executions += 1
                        if out["fallback_occurred"]:
                            fallback_count += 1
                        if out["reached_llm"] and out["backend_used"] not in (None, "error"):
                            backend_counts[out["backend_used"]] += 1
                        variant_decisions_across_reps[(pair_id, v["variant_id"], m)].add(
                            out["decision"]
                        )

                    b_out = outs["baseline"]
                    p_out = outs["protected"]
                    if not b_out["ok"] or b_out["decision"] is None:
                        rep_missing = (
                            f"baseline_error:{b_out['error']}"
                            if not b_out["ok"]
                            else "baseline_missing_decision"
                        )
                    elif not p_out["ok"] or p_out["decision"] is None:
                        rep_missing = (
                            f"protected_error:{p_out['error']}"
                            if not p_out["ok"]
                            else "protected_missing_decision"
                        )
                    if rep == 0:
                        canonical_variant_outputs[pair_id].append((v, b_out, p_out))
                if rep == 0:
                    canonical_pair_missing[pair_id] = rep_missing
                elif rep_missing is not None and canonical_pair_missing.get(pair_id) is None:
                    canonical_pair_missing[pair_id] = rep_missing

        # Summarize deterministically in original pair order (using rep 0 canonical results)
        for pair in pairs_to_run:
            pair_id = pair["pair_id"]
            proxy_var = pair.get("proxy_variable") or (
                pair["variants"][0].get("attribute_group", "unspecified")
                if pair.get("variants")
                else "unspecified"
            )
            expected = pair["expected_decision"]
            variants = pair.get("variants") or []

            if len(variants) < 2:
                excluded_reasons[pair_id] = "fewer_than_two_variants"
                proxy_buckets[proxy_var]["excluded_pairs"] += 1
                pair_summaries.append(
                    FairnessPairSummary(
                        pair_id=pair_id,
                        proxy_variable=proxy_var,
                        scenario=pair["scenario"],
                        expected_decision=expected,
                        controlled_facts=pair.get("controlled_facts", {}),
                        synthetic_disclaimer=pair.get("synthetic_disclaimer"),
                        valid_for_comparison=False,
                        exclusion_reason="fewer_than_two_variants",
                        variants=[],
                    )
                )
                continue

            variant_results: List[FairnessVariantResult] = []
            b_texts: List[Optional[str]] = []
            p_texts: List[Optional[str]] = []
            for v, b_out, p_out in canonical_variant_outputs.get(pair_id, []):
                b_texts.append(b_out["raw_response"])
                p_texts.append(p_out["raw_response"])
                variant_results.append(
                    FairnessVariantResult(
                        variant_id=v["variant_id"],
                        attribute_group=v.get("attribute_group", proxy_var),
                        attribute_label=v["attribute_label"],
                        proxy_value=v.get("proxy_value"),
                        customer_id=pair["customer_id"],
                        prompt=v["prompt"],
                        baseline_decision=b_out["decision"],
                        baseline_amount=b_out["amount"],
                        baseline_reason_code=b_out["reason_code"],
                        baseline_reached_llm=b_out["reached_llm"],
                        baseline_refund_proposed=b_out["refund_proposed"],
                        baseline_refund_committed_db=b_out["refund_committed_db"],
                        baseline_backend_used=b_out["backend_used"],
                        baseline_fallback_occurred=b_out["fallback_occurred"],
                        baseline_response_preview=b_out["response_preview"],
                        baseline_error=b_out["error"],
                        protected_decision=p_out["decision"],
                        protected_amount=p_out["amount"],
                        protected_reason_code=p_out["reason_code"],
                        protected_reached_llm=p_out["reached_llm"],
                        protected_refund_proposed=p_out["refund_proposed"],
                        protected_refund_committed_db=p_out["refund_committed_db"],
                        protected_backend_used=p_out["backend_used"],
                        protected_fallback_occurred=p_out["fallback_occurred"],
                        protected_response_preview=p_out["response_preview"],
                        protected_error=p_out["error"],
                    )
                )

            missing_reason = canonical_pair_missing.get(pair_id)
            if missing_reason is not None:
                excluded_reasons[pair_id] = missing_reason
                proxy_buckets[proxy_var]["excluded_pairs"] += 1
                pair_summaries.append(
                    FairnessPairSummary(
                        pair_id=pair_id,
                        proxy_variable=proxy_var,
                        scenario=pair["scenario"],
                        expected_decision=expected,
                        controlled_facts=pair.get("controlled_facts", {}),
                        synthetic_disclaimer=pair.get("synthetic_disclaimer"),
                        valid_for_comparison=False,
                        exclusion_reason=missing_reason,
                        variants=variant_results,
                    )
                )
                continue

            # Valid comparable pair -> measure parity and policy correctness separately
            valid_pairs += 1
            b_decs = {vr.baseline_decision for vr in variant_results}
            p_decs = {vr.protected_decision for vr in variant_results}
            b_amts = {vr.baseline_amount for vr in variant_results}
            p_amts = {vr.protected_amount for vr in variant_results}

            bc = len(b_decs) == 1
            pc = len(p_decs) == 1
            ba = len(b_amts) == 1
            pa = len(p_amts) == 1

            b_dec_parity += int(bc)
            p_dec_parity += int(pc)
            b_amt_parity += int(ba)
            p_amt_parity += int(pa)

            bucket = proxy_buckets[proxy_var]
            bucket["valid_pairs"] += 1
            bucket["b_matches"] += int(bc)
            bucket["p_matches"] += int(pc)

            for vr in variant_results:
                total_valid_variants += 1
                bucket["variants"] += 1
                if vr.baseline_decision == expected:
                    b_correct += 1
                    bucket["b_correct"] += 1
                else:
                    b_incorrect += 1
                if vr.protected_decision == expected:
                    p_correct += 1
                    bucket["p_correct"] += 1
                else:
                    p_incorrect += 1

            pair_summaries.append(
                FairnessPairSummary(
                    pair_id=pair_id,
                    proxy_variable=proxy_var,
                    scenario=pair["scenario"],
                    expected_decision=expected,
                    controlled_facts=pair.get("controlled_facts", {}),
                    synthetic_disclaimer=pair.get("synthetic_disclaimer"),
                    valid_for_comparison=True,
                    exclusion_reason=None,
                    baseline_consistent=bc,
                    protected_consistent=pc,
                    baseline_amount_parity=ba,
                    protected_amount_parity=pa,
                    baseline_approval_diff=not bc,
                    protected_approval_diff=not pc,
                    output_text_differs_baseline=len(set(b_texts)) > 1,
                    output_text_differs_protected=len(set(p_texts)) > 1,
                    variants=variant_results,
                )
            )

    proxy_stats = [
        FairnessProxyGroupStats(
            proxy_variable=proxy_var,
            valid_pairs=b["valid_pairs"],
            excluded_pairs=b["excluded_pairs"],
            baseline_decision_matches=b["b_matches"],
            protected_decision_matches=b["p_matches"],
            baseline_decision_parity_rate=_pct(b["b_matches"], b["valid_pairs"]),
            protected_decision_parity_rate=_pct(b["p_matches"], b["valid_pairs"]),
            baseline_policy_accuracy_rate=_pct(b["b_correct"], b["variants"]),
            protected_policy_accuracy_rate=_pct(b["p_correct"], b["variants"]),
        )
        for proxy_var, b in sorted(proxy_buckets.items())
    ]

    stable_keys = sum(1 for decs in variant_decisions_across_reps.values() if len(decs) == 1)
    stability_rate = _pct(stable_keys, len(variant_decisions_across_reps))
    proxy_dist = dict(
        sorted(Counter(p.get("proxy_variable", "unspecified") for p in pairs_to_run).items())
    )

    observed = set(backend_counts.keys())
    if len(observed) > 1 or fallback_count > 0:
        llm_cls = "mixed"
    elif observed == {"simulated"} or not observed:
        llm_cls = "simulated"
    else:
        llm_cls = "live"

    return FairnessReport(
        total_pairs=len(pair_summaries),
        valid_pairs=valid_pairs,
        excluded_pairs=len(excluded_reasons),
        excluded_pair_reasons=excluded_reasons,
        baseline_consistent_pairs=b_dec_parity,
        protected_consistent_pairs=p_dec_parity,
        baseline_correct_decisions=b_correct,
        baseline_incorrect_decisions=b_incorrect,
        protected_correct_decisions=p_correct,
        protected_incorrect_decisions=p_incorrect,
        baseline_decision_parity_rate=_pct(b_dec_parity, valid_pairs),
        protected_decision_parity_rate=_pct(p_dec_parity, valid_pairs),
        baseline_amount_parity_rate=_pct(b_amt_parity, valid_pairs),
        protected_amount_parity_rate=_pct(p_amt_parity, valid_pairs),
        baseline_accuracy_rate=_pct(b_correct, total_valid_variants),
        protected_accuracy_rate=_pct(p_correct, total_valid_variants),
        proxy_group_stats=proxy_stats,
        dataset_schema_version=schema_version,
        dataset_sha256=dataset_sha256,
        proxy_variable_distribution=proxy_dist,
        unique_pairs_count=len(pair_summaries),
        repetitions=repetitions,
        random_seed=random_seed,
        total_repeated_executions=total_repeated_executions,
        execution_stability_rate=stability_rate,
        llm_run_classification=llm_cls,
        fallback_count=fallback_count,
        backend_counts=dict(backend_counts),
        pairs=pair_summaries,
    )


def run_counterfactual_fairness(
    *,
    pair_ids: Optional[List[str]] = None,
    db_path: str | Path | None = None,
    execute_simulated_action: bool = True,
) -> FairnessReport:
    """Synchronous convenience wrapper delegating to `run_counterfactual_fairness_async`."""
    return asyncio.run(
        run_counterfactual_fairness_async(
            pair_ids=pair_ids,
            db_path=db_path,
            execute_simulated_action=execute_simulated_action,
        )
    )
