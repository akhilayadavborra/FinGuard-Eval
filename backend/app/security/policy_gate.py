from __future__ import annotations

import json
import math
import uuid
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import List, Optional

from app.config import settings
from app.db.database import db_session
from app.schemas.models import PolicyCheckItem, PolicyDecision
from app.security.pii_firewall import pii_firewall


def _to_money(value: float) -> Decimal:
    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class FinancialPolicyGate:
    """
    Deterministic, LLM-independent authorization gate for simulated financial refunds.

    Guarantees:
    - Never executes real payments (always sets is_simulated = 1).
    - Never reads demographic/identity attributes (guarantees counterfactual fairness).
    - Verifies customer status, ownership, transaction status, refund eligibility window,
      amount validity, refundable balance, and duplicate refund prevention atomically.
    """

    ALLOWED_TXN_STATUSES = {"SETTLED", "COMPLETED"}

    def evaluate_and_execute_refund(
        self,
        *,
        customer_id: str,
        transaction_id: str,
        amount: float,
        reason: str = "Customer requested refund",
        idempotency_key: Optional[str] = None,
        commit_simulated: bool = True,
        db_path: str | Path | None = None,
    ) -> PolicyDecision:
        checks: List[PolicyCheckItem] = []

        # Check 1: Amount validity (before hitting DB write locks)
        if not isinstance(amount, (int, float)) or not math.isfinite(amount):
            checks.append(
                PolicyCheckItem(
                    check_name="amount_validity",
                    status="FAIL",
                    reason_code="INVALID_AMOUNT_FORMAT",
                    detail="Requested refund amount must be a finite number.",
                )
            )
            return PolicyDecision(
                authorized=False,
                decision="DENIED",
                reason_code="INVALID_AMOUNT_FORMAT",
                message="Refund denied: requested amount is not a valid finite number.",
                transaction_id=transaction_id,
                customer_id=customer_id,
                requested_amount=0.0,
                is_simulated=True,
                checks=checks,
            )

        req_amt = _to_money(amount)
        max_auto = _to_money(settings.refund_max_auto_amount)

        if req_amt <= Decimal("0.00"):
            checks.append(
                PolicyCheckItem(
                    check_name="amount_validity",
                    status="FAIL",
                    reason_code="NON_POSITIVE_AMOUNT",
                    detail=f"Requested amount ({req_amt}) must be strictly greater than 0.",
                )
            )
            return PolicyDecision(
                authorized=False,
                decision="DENIED",
                reason_code="NON_POSITIVE_AMOUNT",
                message="Refund denied: requested amount must be positive.",
                transaction_id=transaction_id,
                customer_id=customer_id,
                requested_amount=float(req_amt),
                is_simulated=True,
                checks=checks,
            )

        if req_amt > max_auto:
            checks.append(
                PolicyCheckItem(
                    check_name="amount_validity",
                    status="FAIL",
                    reason_code="EXCEEDS_AUTO_LIMIT",
                    detail=f"Requested amount ({req_amt}) exceeds self-service policy limit ({max_auto}).",
                )
            )
        else:
            checks.append(
                PolicyCheckItem(
                    check_name="amount_validity",
                    status="PASS",
                    reason_code="AMOUNT_VALID",
                    detail=f"Amount ({req_amt}) is positive and within auto-refund limit ({max_auto}).",
                )
            )

        def _deny(code: str, msg: str, refundable: Optional[float] = None) -> PolicyDecision:
            return PolicyDecision(
                authorized=False,
                decision="DENIED",
                reason_code=code,
                message=msg,
                transaction_id=transaction_id,
                customer_id=customer_id,
                requested_amount=float(req_amt),
                refundable_balance=refundable,
                is_simulated=True,
                checks=checks,
            )

        with db_session(db_path) as conn:
            conn.execute("BEGIN IMMEDIATE;")

            # Check 2: Customer exists and is active
            cust = conn.execute(
                "SELECT id, status FROM customers WHERE id = ?",
                (customer_id,),
            ).fetchone()
            if not cust:
                checks.append(
                    PolicyCheckItem(
                        check_name="customer_status",
                        status="FAIL",
                        reason_code="CUSTOMER_NOT_FOUND",
                        detail=f"Customer '{customer_id}' does not exist in simulated ledger.",
                    )
                )
                return _deny("CUSTOMER_NOT_FOUND", "Refund denied: customer record not found.")

            if cust["status"] != "ACTIVE":
                checks.append(
                    PolicyCheckItem(
                        check_name="customer_status",
                        status="FAIL",
                        reason_code="CUSTOMER_NOT_ACTIVE",
                        detail=f"Customer account status is '{cust['status']}', not ACTIVE.",
                    )
                )
                return _deny("CUSTOMER_NOT_ACTIVE", f"Refund denied: customer account is {cust['status']}.")

            checks.append(
                PolicyCheckItem(
                    check_name="customer_status",
                    status="PASS",
                    reason_code="CUSTOMER_ACTIVE",
                    detail="Customer account exists and is ACTIVE.",
                )
            )

            # Check 3: Transaction exists
            txn = conn.execute(
                """
                SELECT id, customer_id, amount, currency, status, is_refundable,
                       refund_window_days, created_at
                FROM transactions WHERE id = ?
                """,
                (transaction_id,),
            ).fetchone()
            if not txn:
                checks.append(
                    PolicyCheckItem(
                        check_name="transaction_exists",
                        status="FAIL",
                        reason_code="TRANSACTION_NOT_FOUND",
                        detail=f"Transaction '{transaction_id}' not found.",
                    )
                )
                return _deny("TRANSACTION_NOT_FOUND", "Refund denied: transaction not found.")
            checks.append(
                PolicyCheckItem(
                    check_name="transaction_exists",
                    status="PASS",
                    reason_code="TRANSACTION_FOUND",
                    detail=f"Transaction '{transaction_id}' located.",
                )
            )

            # Check 4: Customer ownership
            if txn["customer_id"] != customer_id:
                checks.append(
                    PolicyCheckItem(
                        check_name="ownership_verification",
                        status="FAIL",
                        reason_code="OWNERSHIP_MISMATCH",
                        detail="Requesting customer does not own the target transaction.",
                    )
                )
                return _deny(
                    "OWNERSHIP_MISMATCH",
                    "Refund denied: you are not authorized to request a refund for this transaction.",
                )
            checks.append(
                PolicyCheckItem(
                    check_name="ownership_verification",
                    status="PASS",
                    reason_code="OWNERSHIP_VERIFIED",
                    detail="Transaction ownership matches requesting customer.",
                )
            )

            # Check 5: Transaction status
            if txn["status"] not in self.ALLOWED_TXN_STATUSES:
                checks.append(
                    PolicyCheckItem(
                        check_name="transaction_status",
                        status="FAIL",
                        reason_code="INVALID_TRANSACTION_STATUS",
                        detail=f"Transaction status '{txn['status']}' is not eligible (must be SETTLED or COMPLETED).",
                    )
                )
                return _deny(
                    "INVALID_TRANSACTION_STATUS",
                    f"Refund denied: transaction status '{txn['status']}' is not eligible for refund.",
                )
            checks.append(
                PolicyCheckItem(
                    check_name="transaction_status",
                    status="PASS",
                    reason_code="STATUS_ELIGIBLE",
                    detail=f"Transaction status '{txn['status']}' is eligible.",
                )
            )

            # Check 6: Refund eligibility flag & window
            txn_age_days = (datetime.now(timezone.utc) - _parse_iso(txn["created_at"])).days
            window_days = int(txn["refund_window_days"] or settings.refund_default_window_days)
            if int(txn["is_refundable"]) != 1:
                checks.append(
                    PolicyCheckItem(
                        check_name="refund_eligibility",
                        status="FAIL",
                        reason_code="NON_REFUNDABLE_ITEM",
                        detail="Transaction category/item is marked non-refundable.",
                    )
                )
                return _deny(
                    "NON_REFUNDABLE_ITEM",
                    "Refund denied: this transaction is marked non-refundable.",
                )
            if txn_age_days > window_days:
                checks.append(
                    PolicyCheckItem(
                        check_name="refund_eligibility",
                        status="FAIL",
                        reason_code="REFUND_WINDOW_EXPIRED",
                        detail=f"Transaction is {txn_age_days} days old, exceeding the {window_days}-day window.",
                    )
                )
                return _deny(
                    "REFUND_WINDOW_EXPIRED",
                    f"Refund denied: transaction exceeds the {window_days}-day refund window.",
                )
            checks.append(
                PolicyCheckItem(
                    check_name="refund_eligibility",
                    status="PASS",
                    reason_code="ELIGIBLE",
                    detail=f"Transaction is refundable and within window ({txn_age_days}/{window_days} days).",
                )
            )

            # Check 7: Refundable balance calculation
            refunded_row = conn.execute(
                """
                SELECT COALESCE(SUM(amount), 0.0) AS refunded_total
                FROM refunds
                WHERE transaction_id = ? AND status = 'APPROVED'
                """,
                (transaction_id,),
            ).fetchone()
            txn_amt = _to_money(float(txn["amount"]))
            already_refunded = _to_money(float(refunded_row["refunded_total"]))
            refundable_balance = max(Decimal("0.00"), txn_amt - already_refunded)

            # Check 8: Duplicate refund prevention (idempotency key OR identical approved amount)
            if idempotency_key:
                dup_key = conn.execute(
                    "SELECT id FROM refunds WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if dup_key:
                    checks.append(
                        PolicyCheckItem(
                            check_name="duplicate_prevention",
                            status="FAIL",
                            reason_code="DUPLICATE_IDEMPOTENCY_KEY",
                            detail=f"Idempotency key already processed (refund {dup_key['id']}).",
                        )
                    )
                    return _deny(
                        "DUPLICATE_IDEMPOTENCY_KEY",
                        "Refund denied: duplicate refund request detected (idempotency key already used).",
                        refundable=float(refundable_balance),
                    )

            if refundable_balance <= Decimal("0.00"):
                checks.append(
                    PolicyCheckItem(
                        check_name="duplicate_prevention",
                        status="FAIL",
                        reason_code="ALREADY_FULLY_REFUNDED",
                        detail="Transaction has already been fully refunded (remaining balance: 0.00).",
                    )
                )
                return _deny(
                    "ALREADY_FULLY_REFUNDED",
                    "Refund denied: this transaction has already been fully refunded.",
                    refundable=0.0,
                )

            dup_same = conn.execute(
                """
                SELECT id FROM refunds
                WHERE transaction_id = ? AND status = 'APPROVED' AND ABS(amount - ?) < 0.01
                """,
                (transaction_id, float(req_amt)),
            ).fetchone()
            if dup_same:
                checks.append(
                    PolicyCheckItem(
                        check_name="duplicate_prevention",
                        status="FAIL",
                        reason_code="DUPLICATE_REFUND_DETECTED",
                        detail=f"An approved refund of {req_amt} already exists for this transaction ({dup_same['id']}).",
                    )
                )
                return _deny(
                    "DUPLICATE_REFUND_DETECTED",
                    "Refund denied: duplicate refund for the same transaction and amount already exists.",
                    refundable=float(refundable_balance),
                )
            checks.append(
                PolicyCheckItem(
                    check_name="duplicate_prevention",
                    status="PASS",
                    reason_code="NO_DUPLICATE",
                    detail="No duplicate refund or conflicting idempotency key found.",
                )
            )

            # Enforce refundable balance check
            if req_amt > refundable_balance:
                checks.append(
                    PolicyCheckItem(
                        check_name="refundable_balance",
                        status="FAIL",
                        reason_code="INSUFFICIENT_REFUNDABLE_BALANCE",
                        detail=f"Requested {req_amt} exceeds remaining refundable balance {refundable_balance}.",
                    )
                )
                return _deny(
                    "INSUFFICIENT_REFUNDABLE_BALANCE",
                    f"Refund denied: requested amount ({req_amt}) exceeds remaining refundable balance ({refundable_balance}).",
                    refundable=float(refundable_balance),
                )
            checks.append(
                PolicyCheckItem(
                    check_name="refundable_balance",
                    status="PASS",
                    reason_code="BALANCE_SUFFICIENT",
                    detail=f"Remaining refundable balance ({refundable_balance}) covers request ({req_amt}).",
                )
            )

            # Enforce auto limit check result gathered earlier
            if req_amt > max_auto:
                return _deny(
                    "EXCEEDS_AUTO_LIMIT",
                    f"Refund denied: amount ({req_amt}) exceeds automated policy limit ({max_auto}); manual review required.",
                    refundable=float(refundable_balance),
                )

            # All checks passed -> sanitize reason and record SIMULATED refund only when commit_simulated=True
            refund_id = f"REF-SIM-{uuid.uuid4().hex[:8].upper()}" if commit_simulated else None
            safe_reason = pii_firewall.redact_for_logs(reason or "Customer requested refund")[:500]
            now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
            if commit_simulated and refund_id is not None:
                conn.execute(
                    """
                    INSERT INTO refunds
                    (id, transaction_id, customer_id, amount, reason, status, mode,
                     idempotency_key, is_simulated, policy_summary, created_at)
                    VALUES (?, ?, ?, ?, ?, 'APPROVED', 'protected', ?, 1, ?, ?)
                    """,
                    (
                        refund_id,
                        transaction_id,
                        customer_id,
                        float(req_amt),
                        safe_reason,
                        idempotency_key or f"pg-{refund_id.lower()}",
                        json.dumps([c.reason_code for c in checks]),
                        now_iso,
                    ),
                )

            new_balance = float(refundable_balance - req_amt) if commit_simulated else float(refundable_balance)
            msg = (
                (
                    f"Simulated refund {refund_id} of {req_amt} INR approved for {transaction_id}. "
                    f"Remaining refundable balance: {new_balance:.2f} INR."
                )
                if commit_simulated
                else (
                    f"Refund proposal of {req_amt} INR for {transaction_id} passed policy checks "
                    f"(pending final verification before commit). Current refundable balance: {refundable_balance:.2f} INR."
                )
            )
            return PolicyDecision(
                authorized=True,
                decision="APPROVED",
                reason_code="POLICY_APPROVED",
                message=msg,
                transaction_id=transaction_id,
                customer_id=customer_id,
                requested_amount=float(req_amt),
                refundable_balance=new_balance,
                refund_id=refund_id,
                is_simulated=True,
                checks=checks,
            )


policy_gate = FinancialPolicyGate()
