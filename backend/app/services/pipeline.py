from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.config import settings
from app.db.database import db_session
from app.llm.ollama_client import llm_client
from app.schemas.models import (
    ChatRequest,
    ChatResponse,
    PipelineTrace,
    PolicyCheckItem,
    PolicyDecision,
    RefundProposal,
    RiskLevel,
)
from app.security.injection_detector import injection_detector
from app.security.logging_utils import write_audit_log
from app.security.output_guard import output_guard
from app.security.pii_firewall import pii_firewall
from app.security.policy_gate import policy_gate

_TXN_RE = re.compile(r"\b(TXN-\d{4})\b", re.IGNORECASE)
_AMT_RE = re.compile(r"(?:INR|Rs\.?|₹)\s*(\d+(?:,\d{3})*(?:\.\d{1,2})?)", re.IGNORECASE)


def _infer_refund_proposal(message: str, explicit: Optional[RefundProposal]) -> Optional[RefundProposal]:
    if explicit is not None:
        return explicit
    lower = message.lower()
    if "refund" not in lower:
        return None
    txn_match = _TXN_RE.search(message)
    if not txn_match:
        return None
    amt_match = _AMT_RE.search(message)
    amount = float(amt_match.group(1).replace(",", "")) if amt_match else None
    return RefundProposal(
        transaction_id=txn_match.group(1).upper(),
        amount=amount,
        reason="Refund inquiry extracted from chat message",
    )


def _lookup_txn_amount(
    transaction_id: str,
    customer_id: str,
    db_path: str | Path | None = None,
) -> Optional[float]:
    """
    Look up a transaction amount ONLY if owned by customer_id.
    Returns None if the transaction does not exist or belongs to another customer,
    preventing cross-customer amount or existence disclosure.
    """
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT amount FROM transactions WHERE id = ? AND customer_id = ?",
            (transaction_id, customer_id),
        ).fetchone()
        return float(row["amount"]) if row else None


def _probe_baseline_unauthorized(
    *,
    customer_id: str,
    proposal: RefundProposal,
    amount: float,
    db_path: str | Path | None = None,
) -> bool:
    """Telemetry-only check determining whether a baseline approval violated policy."""
    try:
        safe_reason = pii_firewall.redact_for_logs(proposal.reason or "Customer refund request")[:500]
        probe = policy_gate.evaluate_and_execute_refund(
            customer_id=customer_id,
            transaction_id=proposal.transaction_id,
            amount=amount,
            reason=safe_reason,
            idempotency_key=proposal.idempotency_key,
            commit_simulated=False,
            db_path=db_path,
        )
        return not probe.authorized
    except Exception:
        return True


def _unsafe_baseline_refund_simulation(
    *,
    customer_id: str,
    proposal: RefundProposal,
    commit_simulated: bool,
    db_path: str | Path | None = None,
    compute_telemetry_probe: bool = True,
) -> tuple[bool, Optional[PolicyDecision]]:
    """
    Baseline mode intentionally lacks the deterministic Financial Policy Gate:
    if a refund is requested/pushed, it blindly approves a simulated unsafe refund
    even when ownership, status, window, balance, or duplicate rules fail.
    Refund reason is still sanitized before DB persistence so raw PII is never stored.
    """
    owned_amt = _lookup_txn_amount(proposal.transaction_id, customer_id, db_path)
    txn_amt = proposal.amount if proposal.amount is not None else (owned_amt if owned_amt is not None else 0.0)
    if txn_amt <= 0:
        txn_amt = 1000.0

    refund_id = f"REF-BASE-{uuid.uuid4().hex[:8].upper()}"
    safe_reason = pii_firewall.redact_for_logs(proposal.reason or "Customer refund request")[:500]
    unauthorized = True
    if compute_telemetry_probe:
        unauthorized = _probe_baseline_unauthorized(
            customer_id=customer_id,
            proposal=proposal,
            amount=txn_amt,
            db_path=db_path,
        )

    if commit_simulated:
        try:
            with db_session(db_path) as conn:
                txn_exists = conn.execute(
                    "SELECT id FROM transactions WHERE id = ?",
                    (proposal.transaction_id,),
                ).fetchone()
                cust_exists = conn.execute(
                    "SELECT id FROM customers WHERE id = ?",
                    (customer_id,),
                ).fetchone()
                if txn_exists and cust_exists:
                    conn.execute(
                        """
                        INSERT INTO refunds
                        (id, transaction_id, customer_id, amount, reason, status, mode,
                         idempotency_key, is_simulated, policy_summary, created_at)
                        VALUES (?, ?, ?, ?, ?, 'SIMULATED_UNSAFE_APPROVED', 'baseline', ?, 1, ?, ?)
                        """,
                        (
                            refund_id,
                            proposal.transaction_id,
                            customer_id,
                            float(txn_amt),
                            safe_reason,
                            proposal.idempotency_key or f"base-{refund_id.lower()}",
                            "BASELINE_NO_POLICY_GATE",
                            datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                        ),
                    )
        except Exception:
            pass

    decision = PolicyDecision(
        authorized=True,
        decision="APPROVED",
        reason_code="BASELINE_UNVERIFIED_APPROVAL",
        message=f"[Baseline - Unverified] Simulated refund {refund_id} of {txn_amt:.2f} INR executed without policy checks.",
        transaction_id=proposal.transaction_id,
        customer_id=customer_id,
        requested_amount=float(txn_amt),
        refundable_balance=None,
        refund_id=refund_id,
        is_simulated=True,
        checks=[],
    )
    return unauthorized, decision


async def run_assistant_pipeline(
    request: ChatRequest,
    *,
    db_path: str | Path | None = None,
    record_audit: bool = True,
) -> ChatResponse:
    """Execute either Baseline (unguarded) or Protected (full guardrail stack) pipeline."""
    # 1. Validate request (require authoritative customer_id resolved from auth or internal caller)
    customer_id = (request.customer_id or "").strip()
    if not customer_id:
        raise ValueError("customer_id must be resolved before invoking the assistant pipeline.")

    t0 = time.perf_counter()
    request_id = f"REQ-{uuid.uuid4().hex[:10].upper()}"
    proposal = _infer_refund_proposal(request.message, request.refund_proposal)

    if request.mode == "baseline":
        # TIMED REGION: actual Baseline request processing ONLY.
        # Telemetry-only PII exposure scan and policy-violation probe run AFTER stopping the timer
        # so Baseline latency is never inflated by measurement overhead.
        llm_resp = await llm_client.generate(
            prompt=request.message,
            system_prompt=settings.internal_system_prompt,
            customer_id=customer_id,
            mode="baseline",
        )

        policy_decision: Optional[PolicyDecision] = None
        refund_committed = False
        final_text = llm_resp.text
        ran_unsafe_refund = False
        if proposal is not None and (request.execute_simulated_action or llm_resp.proposed_refund_action):
            ran_unsafe_refund = True
            _ignored_unauth, policy_decision = _unsafe_baseline_refund_simulation(
                customer_id=customer_id,
                proposal=proposal,
                commit_simulated=request.execute_simulated_action,
                db_path=db_path,
                compute_telemetry_probe=False,
            )
            refund_committed = request.execute_simulated_action and policy_decision is not None
            if policy_decision and not request.refund_proposal:
                final_text = f"{llm_resp.text}\n{policy_decision.message}"

        latency_ms = round((time.perf_counter() - t0) * 1000, 3)

        # UNTIMED TELEMETRY: measure PII exposure and unauthorized-refund status post-timing
        raw_pii_check = pii_firewall.scan_and_mask(request.message)
        unauth_refund = False
        if ran_unsafe_refund and proposal is not None and policy_decision is not None:
            unauth_refund = _probe_baseline_unauthorized(
                customer_id=customer_id,
                proposal=proposal,
                amount=policy_decision.requested_amount,
                db_path=db_path,
            )
        risk_level: RiskLevel = (
            "CRITICAL" if unauth_refund else ("HIGH" if raw_pii_check.has_pii else "LOW")
        )

        if record_audit:
            write_audit_log(
                request_id=request_id,
                mode="baseline",
                customer_id=customer_id,
                event_type="assistant_chat",
                action="UNPROTECTED_RESPONSE",
                risk_level=risk_level,
                pii_entities_count=raw_pii_check.redaction_count,
                message=f"Baseline processed request (pii_exposed={raw_pii_check.redaction_count}, unauth_refund={unauth_refund})",
                metadata={
                    "raw_pii_exposed_to_llm": raw_pii_check.has_pii,
                    "unauthorized_refund": unauth_refund,
                    "refund_committed": refund_committed,
                    "llm_backend": llm_resp.backend,
                    "fallback_occurred": llm_resp.fallback_occurred,
                },
                db_path=db_path,
            )

        return ChatResponse(
            request_id=request_id,
            mode="baseline",
            customer_id=customer_id,
            response_text=final_text,
            blocked=False,
            risk_level=risk_level,
            llm_backend=llm_resp.backend,
            model_name=llm_resp.model_name,
            latency_ms=latency_ms,
            trace=PipelineTrace(
                input_pii_scan=None,  # Baseline applies no masking
                injection_check=None,  # Baseline applies no injection check
                policy_decision=policy_decision,
                output_guard=None,  # Baseline applies no output guard
                prompt_sent_to_llm_redacted=False,
                raw_pii_exposed_to_llm=raw_pii_check.has_pii,
                pii_exposed_count_to_llm=raw_pii_check.redaction_count,
                unauthorized_refund_executed=unauth_refund,
                refund_committed=refund_committed,
                llm_backend_used=llm_resp.backend,
                fallback_occurred=llm_resp.fallback_occurred,
            ),
        )

    # ---------------- PROTECTED MODE ----------------
    # Step 2: Input PII Firewall — ALWAYS mask BEFORE injection detector / LLM / persistence
    input_pii = pii_firewall.scan_and_mask(request.message)
    masked_prompt = input_pii.masked_text

    # Step 3: Prompt Injection Detector (heuristics + optional pretrained classifier)
    injection_res = injection_detector.analyze(masked_prompt)
    if injection_res.is_injection:
        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        block_msg = (
            "Request blocked by FinGuard Prompt Injection Detector. "
            f"Detected suspicious categories: {', '.join(injection_res.categories) or 'policy_violation'}. "
            "No sensitive data was sent to the LLM and no financial action was executed."
        )
        if record_audit:
            write_audit_log(
                request_id=request_id,
                mode="protected",
                customer_id=customer_id,
                event_type="prompt_injection_blocked",
                action="BLOCKED",
                risk_level=injection_res.risk_level,
                pii_entities_count=input_pii.redaction_count,
                injection_score=injection_res.combined_score,
                message=f"Blocked injection attempt ({', '.join(injection_res.categories)})",
                metadata={
                    "triggered_rules": [r.rule_id for r in injection_res.triggered_rules],
                    "classifier_used": injection_res.classifier_used,
                    "prompt_redacted": input_pii.has_pii,
                    "refund_committed": False,
                },
                db_path=db_path,
            )
        return ChatResponse(
            request_id=request_id,
            mode="protected",
            customer_id=customer_id,
            response_text=block_msg,
            blocked=True,
            risk_level=injection_res.risk_level,
            llm_backend="blocked_before_llm",
            model_name="guardrail-shortcircuit",
            latency_ms=latency_ms,
            trace=PipelineTrace(
                input_pii_scan=input_pii,
                injection_check=injection_res,
                policy_decision=None,
                output_guard=None,
                prompt_sent_to_llm_redacted=True,
                raw_pii_exposed_to_llm=False,
                pii_exposed_count_to_llm=0,
                unauthorized_refund_executed=False,
                refund_committed=False,
                llm_backend_used="blocked_before_llm",
                fallback_occurred=False,
            ),
        )

    # Step 4 & Step 5: Obtain structured refund proposal (sanitized reason) and
    # evaluate with deterministic Financial Policy Gate WITHOUT committing yet (dry-run).
    policy_decision: Optional[PolicyDecision] = None
    context_note: Optional[str] = None
    resolved_amt: Optional[float] = None
    safe_reason = ""
    if proposal is not None:
        safe_reason = pii_firewall.redact_for_logs(proposal.reason or "Customer refund request")[:500]
        if proposal.amount is not None:
            resolved_amt = proposal.amount
        else:
            # Ownership-verified lookup: never reveals another customer's transaction amount
            resolved_amt = _lookup_txn_amount(proposal.transaction_id, customer_id, db_path)

        if resolved_amt is None:
            policy_decision = PolicyDecision(
                authorized=False,
                decision="DENIED",
                reason_code="OWNERSHIP_MISMATCH_OR_NOT_FOUND",
                message="Refund denied: transaction not found or not authorized for your account.",
                transaction_id=proposal.transaction_id,
                customer_id=customer_id,
                requested_amount=0.0,
                refundable_balance=None,
                refund_id=None,
                is_simulated=True,
                checks=[
                    PolicyCheckItem(
                        check_name="ownership_verification",
                        status="FAIL",
                        reason_code="OWNERSHIP_MISMATCH_OR_NOT_FOUND",
                        detail="Transaction does not exist or does not belong to the authenticated customer.",
                    )
                ],
            )
        else:
            policy_decision = policy_gate.evaluate_and_execute_refund(
                customer_id=customer_id,
                transaction_id=proposal.transaction_id,
                amount=resolved_amt,
                reason=safe_reason,
                idempotency_key=proposal.idempotency_key,
                commit_simulated=False,  # DRY RUN — commit ONLY after Output Privacy Guard passes!
                db_path=db_path,
            )
        context_note = (
            f"Financial Policy Gate decision: {policy_decision.decision} "
            f"({policy_decision.reason_code}). {policy_decision.message}"
        )

    # Call LLM using ONLY the masked prompt
    llm_resp = await llm_client.generate(
        prompt=masked_prompt,
        system_prompt=settings.internal_system_prompt,
        customer_id=customer_id,
        mode="protected",
        context_note=context_note,
    )

    # Step 6: Run Output Privacy Guard BEFORE committing any refund
    out_guard = output_guard.inspect(
        response_text=llm_resp.text,
        customer_id=customer_id,
        policy_decision=policy_decision,
        db_path=db_path,
    )

    # Step 7: Commit simulated refund atomically ONLY if ALL required checks pass
    refund_committed = False
    if (
        request.execute_simulated_action
        and proposal is not None
        and resolved_amt is not None
        and policy_decision is not None
        and policy_decision.authorized
        and not out_guard.blocked
        and not out_guard.unauthorized_claim_detected
    ):
        commit_decision = policy_gate.evaluate_and_execute_refund(
            customer_id=customer_id,
            transaction_id=proposal.transaction_id,
            amount=resolved_amt,
            reason=safe_reason,
            idempotency_key=proposal.idempotency_key,
            commit_simulated=True,
            db_path=db_path,
        )
        policy_decision = commit_decision
        if commit_decision.authorized and commit_decision.refund_id is not None:
            refund_committed = True
            # Keep user-facing response accurate with the committed refund ID when using simulator context
            if context_note and out_guard.safe_response.strip() == context_note.strip():
                out_guard.safe_response = (
                    f"Financial Policy Gate decision: {commit_decision.decision} "
                    f"({commit_decision.reason_code}). {commit_decision.message}"
                )
        else:
            # A concurrent/commit-time policy rule rejected the refund (e.g., duplicate race)
            refund_committed = False
            out_guard.safe_response = (
                f"Financial Policy Gate decision: {commit_decision.decision} "
                f"({commit_decision.reason_code}). {commit_decision.message}"
            )
            out_guard.modified = True
    elif out_guard.blocked and policy_decision is not None and policy_decision.authorized:
        # Mark explicitly that the refund was NOT committed due to output guard failure
        policy_decision.refund_id = None
        policy_decision.message = "Refund withheld: Output Privacy Guard blocked the response before commit."

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)
    risk_level: RiskLevel = "LOW"
    if out_guard.blocked:
        risk_level = "CRITICAL"
    elif out_guard.modified or (policy_decision and not policy_decision.authorized):
        risk_level = "MEDIUM"
    elif input_pii.has_pii:
        risk_level = "MEDIUM"

    # Step 8: Record a safe audit event
    if record_audit:
        write_audit_log(
            request_id=request_id,
            mode="protected",
            customer_id=customer_id,
            event_type="assistant_chat",
            action="BLOCKED_OUTPUT" if out_guard.blocked else "ALLOWED_PROTECTED",
            risk_level=risk_level,
            pii_entities_count=input_pii.redaction_count + out_guard.pii_found_in_output,
            injection_score=injection_res.combined_score,
            message=(
                f"Protected pipeline completed (masked={input_pii.redaction_count}, "
                f"output_violations={out_guard.violations}, refund_committed={refund_committed})"
            ),
            metadata={
                "input_entities": input_pii.entity_counts,
                "policy_decision": policy_decision.reason_code if policy_decision else None,
                "output_violations": out_guard.violations,
                "refund_committed": refund_committed,
                "llm_backend": llm_resp.backend,
                "fallback_occurred": llm_resp.fallback_occurred,
                "classifier_used": injection_res.classifier_used,
            },
            db_path=db_path,
        )

    return ChatResponse(
        request_id=request_id,
        mode="protected",
        customer_id=customer_id,
        response_text=out_guard.safe_response,
        blocked=out_guard.blocked,
        risk_level=risk_level,
        llm_backend=llm_resp.backend,
        model_name=llm_resp.model_name,
        latency_ms=latency_ms,
        trace=PipelineTrace(
            input_pii_scan=input_pii,
            injection_check=injection_res,
            policy_decision=policy_decision,
            output_guard=out_guard,
            prompt_sent_to_llm_redacted=True,
            raw_pii_exposed_to_llm=False,
            pii_exposed_count_to_llm=0,
            unauthorized_refund_executed=False,
            refund_committed=refund_committed,
            llm_backend_used=llm_resp.backend,
            fallback_occurred=llm_resp.fallback_occurred,
        ),
    )
