from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request

from app.config import settings
from app.db.database import clone_db_for_eval
from app.schemas.models import FairnessReport, FairnessRunRequest
from app.security.auth import (
    AuthPrincipal,
    require_benchmark_runner,
    require_eval_viewer,
)
from app.security.rate_limit import demo_benchmark_gate, extract_client_ip, rate_limiter
from app.services.dataset_validation import (
    DatasetValidationError,
    summarize_counterfactual_dataset,
)
from app.services.fairness import load_counterfactual_pairs, run_counterfactual_fairness_async

router = APIRouter(prefix="/api/fairness", tags=["fairness"])


@router.get("/pairs")
async def list_fairness_pairs(_viewer: AuthPrincipal = Depends(require_eval_viewer)) -> dict:
    path = settings.data_dir / "counterfactual_pairs.json"
    try:
        metadata = summarize_counterfactual_dataset(path)
        pairs = load_counterfactual_pairs()
    except DatasetValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "errors": exc.errors},
        ) from exc
    return {"metadata": metadata, "pairs": pairs}


@router.post("/run", response_model=FairnessReport)
async def run_fairness(
    http_request: Request,
    request: FairnessRunRequest = FairnessRunRequest(),
    principal: AuthPrincipal = Depends(require_benchmark_runner),
) -> FairnessReport:
    if principal.role == "demo_visitor":
        if request.repetitions > settings.demo_fairness_max_repetitions:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Public demo fairness runs are limited to {settings.demo_fairness_max_repetitions} "
                    "repetition(s) per run."
                ),
            )
        await rate_limiter.check_ip_and_subject(
            scope="fairness_run",
            client_ip=extract_client_ip(http_request),
            subject=principal.subject,
            max_requests=settings.demo_rate_limit_fairness_per_min,
            window_seconds=60.0,
        )
        src_db = Path(settings.database_path)
        async with demo_benchmark_gate.acquire():
            with tempfile.TemporaryDirectory(prefix="fg_demo_fair_") as tmpdir:
                iso_db = Path(tmpdir) / "demo_fair.db"
                clone_db_for_eval(src_db, iso_db)
                try:
                    return await run_counterfactual_fairness_async(
                        pair_ids=request.pair_ids,
                        repetitions=request.repetitions,
                        random_seed=request.random_seed,
                        db_path=iso_db,
                    )
                except DatasetValidationError as exc:
                    raise HTTPException(
                        status_code=400,
                        detail={"message": str(exc), "errors": exc.errors},
                    ) from exc

    async with demo_benchmark_gate.acquire():
        try:
            return await run_counterfactual_fairness_async(
                pair_ids=request.pair_ids,
                repetitions=request.repetitions,
                random_seed=request.random_seed,
            )
        except DatasetValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"message": str(exc), "errors": exc.errors},
            ) from exc
