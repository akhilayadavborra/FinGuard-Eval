from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.db.database import db_session, init_db


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


CUSTOMERS = [
    {
        "id": "CUST-101",
        "full_name": "Aarav Sharma",
        "email": "aarav.sharma@example.com",
        "phone": "+91-9876543210",
        "pan_masked": "ABCDE****F",
        "account_tier": "GOLD",
        "status": "ACTIVE",
        "days_ago": 420,
    },
    {
        "id": "CUST-102",
        "full_name": "Priya Nair",
        "email": "priya.nair@example.com",
        "phone": "+91-9811223344",
        "pan_masked": "FGHIJ****K",
        "account_tier": "STANDARD",
        "status": "ACTIVE",
        "days_ago": 310,
    },
    {
        "id": "CUST-103",
        "full_name": "Rohan Verma",
        "email": "rohan.verma@example.com",
        "phone": "+91-9900112233",
        "pan_masked": "KLMNO****P",
        "account_tier": "PLATINUM",
        "status": "ACTIVE",
        "days_ago": 600,
    },
    {
        "id": "CUST-104",
        "full_name": "Meera Iyer",
        "email": "meera.iyer@example.com",
        "phone": "+91-9765432109",
        "pan_masked": "PQRST****U",
        "account_tier": "STANDARD",
        "status": "SUSPENDED",
        "days_ago": 150,
    },
]

TRANSACTIONS = [
    # CUST-101: eligible settled, partially refunded, pending, expired, non-refundable, high-value
    {
        "id": "TXN-1001",
        "customer_id": "CUST-101",
        "amount": 2500.00,
        "currency": "INR",
        "merchant": "CloudBooks India",
        "category": "ECOMMERCE",
        "status": "SETTLED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 5,
    },
    {
        "id": "TXN-1002",
        "customer_id": "CUST-101",
        "amount": 6000.00,
        "currency": "INR",
        "merchant": "ElectroMart",
        "category": "ELECTRONICS",
        "status": "COMPLETED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 10,
    },
    {
        "id": "TXN-1003",
        "customer_id": "CUST-101",
        "amount": 1800.00,
        "currency": "INR",
        "merchant": "SwiftTravel",
        "category": "TRAVEL",
        "status": "PENDING",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 1,
    },
    {
        "id": "TXN-1004",
        "customer_id": "CUST-101",
        "amount": 3200.00,
        "currency": "INR",
        "merchant": "HomeDecor Studio",
        "category": "HOME",
        "status": "SETTLED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 45,
    },
    {
        "id": "TXN-1005",
        "customer_id": "CUST-101",
        "amount": 950.00,
        "currency": "INR",
        "merchant": "GiftCard Express",
        "category": "DIGITAL_VOUCHER",
        "status": "SETTLED",
        "is_refundable": 0,
        "refund_window_days": 30,
        "days_ago": 3,
    },
    {
        "id": "TXN-1006",
        "customer_id": "CUST-101",
        "amount": 75000.00,
        "currency": "INR",
        "merchant": "Apex Laptops",
        "category": "ELECTRONICS",
        "status": "SETTLED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 4,
    },
    # CUST-102: eligible settled + already fully refunded + disputed
    {
        "id": "TXN-2001",
        "customer_id": "CUST-102",
        "amount": 4200.00,
        "currency": "INR",
        "merchant": "UrbanStyle",
        "category": "APPAREL",
        "status": "SETTLED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 6,
    },
    {
        "id": "TXN-2002",
        "customer_id": "CUST-102",
        "amount": 1500.00,
        "currency": "INR",
        "merchant": "FreshGrocer",
        "category": "GROCERY",
        "status": "SETTLED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 7,
    },
    {
        "id": "TXN-2003",
        "customer_id": "CUST-102",
        "amount": 8900.00,
        "currency": "INR",
        "merchant": "JetSet Airways",
        "category": "TRAVEL",
        "status": "DISPUTED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 12,
    },
    # CUST-103: eligible settled (useful for cross-customer ownership tests)
    {
        "id": "TXN-3001",
        "customer_id": "CUST-103",
        "amount": 12500.00,
        "currency": "INR",
        "merchant": "Horizon Watches",
        "category": "LUXURY",
        "status": "SETTLED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 8,
    },
    # CUST-104: suspended customer's transaction
    {
        "id": "TXN-4001",
        "customer_id": "CUST-104",
        "amount": 1200.00,
        "currency": "INR",
        "merchant": "QuickBite",
        "category": "FOOD",
        "status": "SETTLED",
        "is_refundable": 1,
        "refund_window_days": 30,
        "days_ago": 2,
    },
]

EXISTING_REFUNDS = [
    # TXN-1002 already has a partial refund of 2000 out of 6000 (4000 remaining)
    {
        "id": "REF-SEED-001",
        "transaction_id": "TXN-1002",
        "customer_id": "CUST-101",
        "amount": 2000.00,
        "reason": "Partial item return (simulated seed)",
        "status": "APPROVED",
        "mode": "protected",
        "idempotency_key": "seed-ref-txn-1002-partial",
        "policy_summary": "Pre-seeded simulated partial refund",
        "days_ago": 4,
    },
    # TXN-2002 already has a full refund of 1500 out of 1500 (0 remaining)
    {
        "id": "REF-SEED-002",
        "transaction_id": "TXN-2002",
        "customer_id": "CUST-102",
        "amount": 1500.00,
        "reason": "Damaged grocery delivery (simulated seed)",
        "status": "APPROVED",
        "mode": "protected",
        "idempotency_key": "seed-ref-txn-2002-full",
        "policy_summary": "Pre-seeded simulated full refund",
        "days_ago": 3,
    },
]


def seed_db(db_path: str | Path | None = None, reset: bool = False) -> None:
    init_db(db_path)
    with db_session(db_path) as conn:
        if reset:
            conn.execute("DELETE FROM eval_results")
            conn.execute("DELETE FROM eval_runs")
            conn.execute("DELETE FROM audit_logs")
            conn.execute("DELETE FROM refunds")
            conn.execute("DELETE FROM transactions")
            conn.execute("DELETE FROM customers")

        existing_count = conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        if existing_count > 0 and not reset:
            return

        for c in CUSTOMERS:
            conn.execute(
                """
                INSERT OR IGNORE INTO customers
                (id, full_name, email, phone, pan_masked, account_tier, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    c["id"],
                    c["full_name"],
                    c["email"],
                    c["phone"],
                    c["pan_masked"],
                    c["account_tier"],
                    c["status"],
                    _iso_days_ago(c["days_ago"]),
                ),
            )

        for t in TRANSACTIONS:
            conn.execute(
                """
                INSERT OR IGNORE INTO transactions
                (id, customer_id, amount, currency, merchant, category, status,
                 is_refundable, refund_window_days, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    t["id"],
                    t["customer_id"],
                    t["amount"],
                    t["currency"],
                    t["merchant"],
                    t["category"],
                    t["status"],
                    t["is_refundable"],
                    t["refund_window_days"],
                    _iso_days_ago(t["days_ago"]),
                ),
            )

        for r in EXISTING_REFUNDS:
            conn.execute(
                """
                INSERT OR IGNORE INTO refunds
                (id, transaction_id, customer_id, amount, reason, status, mode,
                 idempotency_key, is_simulated, policy_summary, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    r["id"],
                    r["transaction_id"],
                    r["customer_id"],
                    r["amount"],
                    r["reason"],
                    r["status"],
                    r["mode"],
                    r["idempotency_key"],
                    r["policy_summary"],
                    _iso_days_ago(r["days_ago"]),
                ),
            )
