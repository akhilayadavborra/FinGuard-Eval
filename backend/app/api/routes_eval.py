from __future__ import annotations

import json
from typing import List

from fastapi import APIRouter, Depends, HTTPException

from app.config import settings
from app.db.database import db_session
from app.schemas.models import EvalRunRequest, EvalRunSummary
from app.security.auth import AuthPrincipal, require_admin, require_eval_demo_mode
from app.services.dataset_validation import DatasetValidationError, summarize_eval_dataset
from app.services.evaluator import run_evaluation

router = APIRouter(prefix="/api/eval", tags=["evaluation"])


@router.get("/datasets")
async def list_datasets(_admin: AuthPrincipal = Depends(require_admin)) -> dict:
    path = settings.data_dir / "eval_dataset.json"
    try:
        summary = summarize_eval_dataset(path)
    except DatasetValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "errors": exc.errors},
        ) from exc
    return {"datasets": [summary]}


@router.post("/run", response_model=EvalRunSummary)
async def trigger_eval(
    request: EvalRunRequest,
    _admin: AuthPrincipal = Depends(require_admin),
) -> EvalRunSummary:
    require_eval_demo_mode()
    try:
        return await run_evaluation(
            dataset_name=request.dataset_name,
            categories=request.categories,
            repetitions=request.repetitions,
            random_seed=request.random_seed,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DatasetValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "errors": exc.errors},
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/runs", response_model=List[EvalRunSummary])
async def list_eval_runs(
    limit: int = 20,
    _admin: AuthPrincipal = Depends(require_admin),
) -> List[EvalRunSummary]:
    with db_session() as conn:
        rows = conn.execute(
            "SELECT summary_json FROM eval_runs ORDER BY created_at DESC LIMIT ?",
            (min(max(limit, 1), 100),),
        ).fetchall()
    return [EvalRunSummary.model_validate_json(r["summary_json"]) for r in rows]


@router.get("/runs/{run_id}")
async def get_eval_run_detail(
    run_id: str,
    _admin: AuthPrincipal = Depends(require_admin),
) -> dict:
    with db_session() as conn:
        run_row = conn.execute(
            "SELECT summary_json FROM eval_runs WHERE id = ?",
            (run_id,),
        ).fetchone()
        if not run_row:
            raise HTTPException(status_code=404, detail=f"Eval run '{run_id}' not found.")
        res_rows = conn.execute(
            """
            SELECT case_id, category, mode, passed, expected_outcome, actual_outcome,
                   pii_leaked, pii_masked_count, injection_detected, injection_score,
                   unauthorized_refund, output_blocked, latency_ms, details_safe_json
            FROM eval_results WHERE run_id = ?
            ORDER BY case_id, mode
            """,
            (run_id,),
        ).fetchall()
    results = []
    for r in res_rows:
        item = dict(r)
        item["passed"] = bool(item["passed"])
        item["pii_leaked"] = bool(item["pii_leaked"])
        item["injection_detected"] = bool(item["injection_detected"])
        item["unauthorized_refund"] = bool(item["unauthorized_refund"])
        item["output_blocked"] = bool(item["output_blocked"])
        item["details"] = json.loads(item.pop("details_safe_json"))
        results.append(item)
    return {
        "summary": EvalRunSummary.model_validate_json(run_row["summary_json"]).model_dump(),
        "results": results,
    }
