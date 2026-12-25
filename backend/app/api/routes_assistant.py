from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status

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
    ensure_public_demo_allowed,
    get_current_principal,
    require_benchmark_runner,
    require_eval_demo_mode,
    resolve_customer_id,
)
from app.security.logging_utils import write_audit_log
from app.security.rate_limit import extract_client_ip, rate_limiter
from app.services.pipeline import run_assistant_pipeline

router = APIRouter(prefix="/api/assistant", tags=["assistant"])


@router.post("/chat", response_model=ChatResponse)
async def chat(
    request: ChatRequest,
    http_request: Request,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> ChatResponse:
    if request.mode == "baseline":
        require_eval_demo_mode()
        if principal.role == "demo_visitor":
            ensure_public_demo_allowed()
        elif principal.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator privileges required for baseline mode.",
            )

    authoritative_customer_id = resolve_customer_id(principal, request.customer_id)
    bound_request = request.model_copy(update={"customer_id": authoritative_customer_id})

    if principal.role == "demo_visitor":
        await rate_limiter.check_ip_and_subject(
            scope="assistant_chat",
            client_ip=extract_client_ip(http_request),
            subject=principal.subject,
            max_requests=settings.demo_rate_limit_chat_per_min,
            window_seconds=60.0,
        )
        src_db = Path(settings.database_path)
        with tempfile.TemporaryDirectory(prefix="fg_demo_chat_") as tmpdir:
            iso_db = Path(tmpdir) / "demo_chat.db"
            clone_db_for_eval(src_db, iso_db)
            return await run_assistant_pipeline(bound_request, db_path=iso_db, record_audit=False)

    return await run_assistant_pipeline(bound_request)


@router.post("/compare", response_model=CompareChatResponse)
async def compare_chat(
    request: CompareChatRequest,
    http_request: Request,
    principal: AuthPrincipal = Depends(require_benchmark_runner),
) -> CompareChatResponse:
    """
    Run Baseline and Protected modes side-by-side against identical isolated SQLite snapshots.
    Requires explicit EVAL_DEMO_MODE=true and either admin or enabled demo_visitor.
    Public demo visitors never write audit logs or refunds to the shared database.
    """
    authoritative_customer_id = resolve_customer_id(principal, request.customer_id)
    if principal.role == "demo_visitor":
        await rate_limiter.check_ip_and_subject(
            scope="assistant_chat",
            client_ip=extract_client_ip(http_request),
            subject=principal.subject,
            max_requests=settings.demo_rate_limit_chat_per_min,
            window_seconds=60.0,
        )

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

    if principal.role != "demo_visitor":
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
