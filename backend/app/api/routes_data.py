from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status

from app.db.database import db_session
from app.db.seed import seed_db
from app.security.auth import (
    AuthPrincipal,
    get_current_principal,
    require_admin,
    require_eval_demo_mode,
)

router = APIRouter(prefix="/api", tags=["data"])


@router.get("/customers")
async def list_customers(principal: AuthPrincipal = Depends(get_current_principal)) -> dict:
    with db_session() as conn:
        if principal.role == "customer":
            rows = conn.execute(
                "SELECT id, full_name, pan_masked, account_tier, status, created_at FROM customers WHERE id = ?",
                (principal.customer_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, full_name, pan_masked, account_tier, status, created_at FROM customers ORDER BY id"
            ).fetchall()
    return {"customers": [dict(r) for r in rows]}


@router.get("/transactions")
async def list_transactions(
    customer_id: Optional[str] = None,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> dict:
    if principal.role == "customer":
        if customer_id is not None and customer_id != principal.customer_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: cannot view another customer's transactions.",
            )
        target_customer_id = principal.customer_id
    else:
        target_customer_id = customer_id

    query = """
        SELECT t.id, t.customer_id, t.amount, t.currency, t.merchant, t.category,
               t.status, t.is_refundable, t.refund_window_days, t.created_at,
               COALESCE((
                   SELECT SUM(r.amount) FROM refunds r
                   WHERE r.transaction_id = t.id AND r.status = 'APPROVED'
               ), 0.0) AS refunded_amount
        FROM transactions t
    """
    params = ()
    if target_customer_id:
        query += " WHERE t.customer_id = ?"
        params = (target_customer_id,)
    query += " ORDER BY t.id"

    with db_session() as conn:
        rows = conn.execute(query, params).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["is_refundable"] = bool(d["is_refundable"])
        d["refundable_balance"] = round(max(0.0, d["amount"] - d["refunded_amount"]), 2)
        items.append(d)
    return {"transactions": items}


@router.get("/refunds")
async def list_refunds(
    transaction_id: Optional[str] = None,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> dict:
    with db_session() as conn:
        if principal.role == "customer":
            if transaction_id:
                txn_row = conn.execute(
                    "SELECT customer_id FROM transactions WHERE id = ?",
                    (transaction_id,),
                ).fetchone()
                if txn_row is None or txn_row["customer_id"] != principal.customer_id:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Access denied: transaction not found or not owned by authenticated customer.",
                    )
                rows = conn.execute(
                    "SELECT * FROM refunds WHERE transaction_id = ? AND customer_id = ? ORDER BY created_at DESC",
                    (transaction_id, principal.customer_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM refunds WHERE customer_id = ? ORDER BY created_at DESC",
                    (principal.customer_id,),
                ).fetchall()
        else:
            if transaction_id:
                rows = conn.execute(
                    "SELECT * FROM refunds WHERE transaction_id = ? ORDER BY created_at DESC",
                    (transaction_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM refunds ORDER BY created_at DESC").fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["is_simulated"] = bool(d["is_simulated"])
        items.append(d)
    return {"refunds": items}


@router.get("/audit-logs")
async def list_audit_logs(
    limit: int = 50,
    mode: Optional[str] = None,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> dict:
    query = "SELECT * FROM audit_logs"
    clauses: list[str] = []
    params: list = []

    if principal.role == "customer":
        clauses.append("customer_id = ?")
        params.append(principal.customer_id)
    if mode:
        clauses.append("mode = ?")
        params.append(mode)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id DESC LIMIT ?"
    max_limit = 50 if principal.role == "demo_visitor" else 200
    params.append(min(max(limit, 1), max_limit))

    with db_session() as conn:
        rows = conn.execute(query, tuple(params)).fetchall()
    logs = []
    for r in rows:
        d = dict(r)
        d["metadata"] = json.loads(d.pop("metadata_safe") or "{}")
        logs.append(d)
    return {"logs": logs, "pii_free_guarantee": True}


@router.post("/reset")
async def reset_simulated_ledger(_admin: AuthPrincipal = Depends(require_admin)) -> dict:
    require_eval_demo_mode()
    seed_db(reset=True)
    return {"status": "reset", "message": "Simulated SQLite financial ledger reset to seed state."}
