from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Request

from app.config import settings
from app.db.database import clone_db_for_eval
from app.schemas.models import (
    InjectionCheckRequest,
    InjectionResult,
    PIIScanRequest,
    PIIScanResult,
    PolicyDecision,
    PolicyEvaluateRequest,
)
from app.security.auth import (
    AuthPrincipal,
    get_current_principal,
    resolve_customer_id,
)
from app.security.injection_detector import injection_detector
from app.security.logging_utils import write_audit_log
from app.security.pii_firewall import pii_firewall
from app.security.policy_gate import policy_gate
from app.security.rate_limit import extract_client_ip, rate_limiter

router = APIRouter(prefix="/api/guardrails", tags=["guardrails"])


@router.post("/pii", response_model=PIIScanResult)
async def scan_pii(
    request: PIIScanRequest,
    http_request: Request,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> PIIScanResult:
    if principal.role == "demo_visitor":
        await rate_limiter.check_ip_and_subject(
            scope="guardrail_scan",
            client_ip=extract_client_ip(http_request),
            subject=principal.subject,
            max_requests=settings.demo_rate_limit_chat_per_min,
            window_seconds=60.0,
        )
    return pii_firewall.scan_and_mask(request.text)


@router.post("/injection", response_model=InjectionResult)
async def check_injection(
    request: InjectionCheckRequest,
    http_request: Request,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> InjectionResult:
    if principal.role == "demo_visitor":
        await rate_limiter.check_ip_and_subject(
            scope="guardrail_scan",
            client_ip=extract_client_ip(http_request),
            subject=principal.subject,
            max_requests=settings.demo_rate_limit_chat_per_min,
            window_seconds=60.0,
        )
    return injection_detector.analyze(request.text)


@router.post("/policy/evaluate", response_model=PolicyDecision)
async def evaluate_policy(
    request: PolicyEvaluateRequest,
    http_request: Request,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> PolicyDecision:
    authoritative_customer_id = resolve_customer_id(principal, request.customer_id)
    safe_reason = pii_firewall.redact_for_logs(request.reason)

    if principal.role == "demo_visitor":
        await rate_limiter.check_ip_and_subject(
            scope="policy_evaluate",
            client_ip=extract_client_ip(http_request),
            subject=principal.subject,
            max_requests=settings.demo_rate_limit_chat_per_min,
            window_seconds=60.0,
        )
        src_db = Path(settings.database_path)
        with tempfile.TemporaryDirectory(prefix="fg_demo_pol_") as tmpdir:
            iso_db = Path(tmpdir) / "demo_policy.db"
            clone_db_for_eval(src_db, iso_db)
            return policy_gate.evaluate_and_execute_refund(
                customer_id=authoritative_customer_id,
                transaction_id=request.transaction_id,
                amount=request.amount,
                reason=safe_reason,
                idempotency_key=request.idempotency_key,
                commit_simulated=request.commit_simulated,
                db_path=iso_db,
            )

    decision = policy_gate.evaluate_and_execute_refund(
        customer_id=authoritative_customer_id,
        transaction_id=request.transaction_id,
        amount=request.amount,
        reason=safe_reason,
        idempotency_key=request.idempotency_key,
        commit_simulated=request.commit_simulated,
    )
    write_audit_log(
        request_id=f"POL-{uuid.uuid4().hex[:8].upper()}",
        mode="policy_gate",
        customer_id=authoritative_customer_id,
        event_type="refund_policy_evaluation",
        action=decision.decision,
        risk_level="LOW" if decision.authorized else "MEDIUM",
        message=f"Policy Gate {decision.decision} ({decision.reason_code}) for {request.transaction_id} amount={request.amount}",
        metadata={
            "transaction_id": request.transaction_id,
            "reason_code": decision.reason_code,
            "is_simulated": True,
            "committed": request.commit_simulated and decision.authorized,
        },
    )
    return decision
