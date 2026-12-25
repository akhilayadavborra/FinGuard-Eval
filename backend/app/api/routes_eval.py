from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request

from app.config import settings
from app.db.database import clone_db_for_eval, db_session
from app.schemas.models import EvalRunRequest, EvalRunSummary
from app.security.auth import (
    AuthPrincipal,
    require_benchmark_runner,
    require_eval_viewer,
)
from app.security.rate_limit import demo_benchmark_gate, extract_client_ip, rate_limiter
from app.services.dataset_validation import DatasetValidationError, summarize_eval_dataset
from app.services.evaluator import run_evaluation

router = APIRouter(prefix="/api/eval", tags=["evaluation"])
_PUBLIC_DEMO_DATASET = "eval_dataset.json"


@router.get("/datasets")
async def list_datasets(_viewer: AuthPrincipal = Depends(require_eval_viewer)) -> dict:
    path = settings.data_dir / _PUBLIC_DEMO_DATASET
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
    http_request: Request,
    principal: AuthPrincipal = Depends(require_benchmark_runner),
) -> EvalRunSummary:
    if principal.role == "demo_visitor":
        if request.dataset_name != _PUBLIC_DEMO_DATASET:
            raise HTTPException(
                status_code=400,
                detail="Public demo evaluations may only use 'eval_dataset.json'.",
            )
        if request.repetitions > settings.demo_eval_max_repetitions:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Public demo evaluations are limited to {settings.demo_eval_max_repetitions} "
                    "repetition(s) per run."
                ),
            )
        await rate_limiter.check_ip_and_subject(
            scope="eval_run",
            client_ip=extract_client_ip(http_request),
            subject=principal.subject,
            max_requests=settings.demo_rate_limit_eval_per_min,
            window_seconds=60.0,
        )

        src_db = Path(settings.database_path)
        async with demo_benchmark_gate.acquire():
            with tempfile.TemporaryDirectory(prefix="fg_demo_eval_") as tmpdir:
                iso_db = Path(tmpdir) / "demo_eval.db"
                clone_db_for_eval(src_db, iso_db)
                try:
                    return await run_evaluation(
                        dataset_name=_PUBLIC_DEMO_DATASET,
                        categories=request.categories,
                        repetitions=request.repetitions,
                        random_seed=request.random_seed,
                        db_path=iso_db,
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

    async with demo_benchmark_gate.acquire():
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
    viewer: AuthPrincipal = Depends(require_eval_viewer),
) -> List[EvalRunSummary]:
    max_limit = settings.demo_max_eval_runs_stored if viewer.role == "demo_visitor" else 100
    safe_limit = min(max(limit, 1), max_limit)
    with db_session() as conn:
        rows = conn.execute(
            "SELECT summary_json FROM eval_runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [EvalRunSummary.model_validate_json(r["summary_json"]) for r in rows]


@router.get("/runs/{run_id}")
async def get_eval_run_detail(
    run_id: str,
    _viewer: AuthPrincipal = Depends(require_eval_viewer),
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
