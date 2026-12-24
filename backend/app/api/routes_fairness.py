from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.config import settings
from app.schemas.models import FairnessReport, FairnessRunRequest
from app.security.auth import AuthPrincipal, require_admin
from app.services.dataset_validation import (
    DatasetValidationError,
    summarize_counterfactual_dataset,
)
from app.services.fairness import load_counterfactual_pairs, run_counterfactual_fairness_async

router = APIRouter(prefix="/api/fairness", tags=["fairness"])


@router.get("/pairs")
async def list_fairness_pairs(_admin: AuthPrincipal = Depends(require_admin)) -> dict:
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
    request: FairnessRunRequest = FairnessRunRequest(),
    _admin: AuthPrincipal = Depends(require_admin),
) -> FairnessReport:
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
