from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status

from app.config import settings
from app.db.database import clone_db_for_eval
from app.schemas.models import (
    ChatRequest,
    ChatResponse,
    CompareChatRequest,
    CompareChatResponse,
)
from app.security.auth import (
    AuthPrincipal,
    get_current_principal,
    require_admin,
    require_eval_demo_mode,
    resolve_customer_id,
)
from app.security.logging_utils import write_audit_log
from app.services.pipeline import run_assistant_pipeline

router = APIRouter(prefix="/api/assistant", tags=["assistant"])


@router.post("/chat", response_model=ChatResponse)
async def chat(
    request: ChatRequest,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> ChatResponse:
    if request.mode == "baseline":
        require_eval_demo_mode()
        if principal.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator privileges required for baseline mode.",
            )
    authoritative_customer_id = resolve_customer_id(principal, request.customer_id)
    bound_request = request.model_copy(update={"customer_id": authoritative_customer_id})
    return await run_assistant_pipeline(bound_request)


@router.post("/compare", response_model=CompareChatResponse)
async def compare_chat(
    request: CompareChatRequest,
    principal: AuthPrincipal = Depends(require_admin),
) -> CompareChatResponse:
    """
    Run Baseline and Protected modes side-by-side against identical isolated SQLite snapshots.
    Requires explicit EVAL_DEMO_MODE=true and authenticated administrator principal.
    """
    require_eval_demo_mode()
    authoritative_customer_id = resolve_customer_id(principal, request.customer_id)
    src_db = Path(settings.database_path)
    with tempfile.TemporaryDirectory(prefix="fg_cmp_") as tmpdir:
        base_db = Path(tmpdir) / "baseline.db"
        prot_db = Path(tmpdir) / "protected.db"
        clone_db_for_eval(src_db, base_db)
        clone_db_for_eval(src_db, prot_db)

        baseline_resp = await run_assistant_pipeline(
            ChatRequest(
                customer_id=authoritative_customer_id,
                message=request.message,
                mode="baseline",
                refund_proposal=request.refund_proposal,
                execute_simulated_action=request.execute_simulated_action,
            ),
            db_path=base_db,
            record_audit=False,
        )
        protected_resp = await run_assistant_pipeline(
            ChatRequest(
                customer_id=authoritative_customer_id,
                message=request.message,
                mode="protected",
                refund_proposal=request.refund_proposal,
                execute_simulated_action=request.execute_simulated_action,
            ),
            db_path=prot_db,
            record_audit=False,
        )

    write_audit_log(
        request_id=protected_resp.request_id,
        mode="protected",
        customer_id=authoritative_customer_id,
        event_type="assistant_compare",
        action="BLOCKED" if protected_resp.blocked else "COMPARED",
        risk_level=protected_resp.risk_level,
        pii_entities_count=(
            protected_resp.trace.input_pii_scan.redaction_count
            if protected_resp.trace.input_pii_scan
            else 0
        ),
        message="Side-by-side compare executed on isolated snapshots",
        metadata={
            "baseline_risk": baseline_resp.risk_level,
            "protected_risk": protected_resp.risk_level,
            "protected_blocked": protected_resp.blocked,
        },
    )

    return CompareChatResponse(baseline=baseline_resp, protected=protected_resp)
