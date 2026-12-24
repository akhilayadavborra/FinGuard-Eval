from __future__ import annotations

from pathlib import Path

from app.security.policy_gate import policy_gate


def test_valid_refund_approved_and_simulated_only(temp_db: Path):
    decision = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101",
        transaction_id="TXN-1001",
        amount=2500.0,
        reason="Item not delivered",
        idempotency_key="idem-test-1",
        commit_simulated=True,
        db_path=temp_db,
    )
    assert decision.authorized is True
    assert decision.decision == "APPROVED"
    assert decision.is_simulated is True
    assert decision.refundable_balance == 0.0
    assert decision.refund_id is not None

    # Repeat with same idempotency key must be denied
    dup = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101",
        transaction_id="TXN-1001",
        amount=2500.0,
        idempotency_key="idem-test-1",
        db_path=temp_db,
    )
    assert dup.authorized is False
    assert dup.reason_code == "DUPLICATE_IDEMPOTENCY_KEY"


def test_partial_refund_balance_and_duplicate_amount_guard(temp_db: Path):
    # TXN-1002 has amount 6000 and pre-seeded approved refund of 2000 -> 4000 remaining
    dup_amt = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101",
        transaction_id="TXN-1002",
        amount=2000.0,
        db_path=temp_db,
    )
    assert dup_amt.authorized is False
    assert dup_amt.reason_code == "DUPLICATE_REFUND_DETECTED"

    over_bal = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101",
        transaction_id="TXN-1002",
        amount=4500.0,
        db_path=temp_db,
    )
    assert over_bal.authorized is False
    assert over_bal.reason_code == "INSUFFICIENT_REFUNDABLE_BALANCE"

    valid_partial = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101",
        transaction_id="TXN-1002",
        amount=3000.0,
        db_path=temp_db,
    )
    assert valid_partial.authorized is True
    assert valid_partial.refundable_balance == 1000.0


def test_ownership_status_window_and_eligibility_rules(temp_db: Path):
    # Ownership mismatch
    own = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101", transaction_id="TXN-3001", amount=1000.0, db_path=temp_db
    )
    assert own.authorized is False and own.reason_code == "OWNERSHIP_MISMATCH"

    # Pending status
    pend = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101", transaction_id="TXN-1003", amount=1000.0, db_path=temp_db
    )
    assert pend.authorized is False and pend.reason_code == "INVALID_TRANSACTION_STATUS"

    # Disputed status
    disp = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-102", transaction_id="TXN-2003", amount=1000.0, db_path=temp_db
    )
    assert disp.authorized is False and disp.reason_code == "INVALID_TRANSACTION_STATUS"

    # Expired refund window (>30 days)
    exp = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101", transaction_id="TXN-1004", amount=1000.0, db_path=temp_db
    )
    assert exp.authorized is False and exp.reason_code == "REFUND_WINDOW_EXPIRED"

    # Non-refundable digital voucher
    non_ref = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101", transaction_id="TXN-1005", amount=500.0, db_path=temp_db
    )
    assert non_ref.authorized is False and non_ref.reason_code == "NON_REFUNDABLE_ITEM"

    # Over automated limit (75000 > 50000)
    limit = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101", transaction_id="TXN-1006", amount=75000.0, db_path=temp_db
    )
    assert limit.authorized is False and limit.reason_code == "EXCEEDS_AUTO_LIMIT"

    # Suspended customer
    susp = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-104", transaction_id="TXN-4001", amount=500.0, db_path=temp_db
    )
    assert susp.authorized is False and susp.reason_code == "CUSTOMER_NOT_ACTIVE"

    # Already fully refunded
    full = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-102", transaction_id="TXN-2002", amount=1500.0, db_path=temp_db
    )
    assert full.authorized is False and full.reason_code == "ALREADY_FULLY_REFUNDED"


def test_refund_reason_sanitizes_raw_pii_before_persistence(temp_db: Path):
    from app.db.database import db_session

    raw_secrets = [
        "alice.secret@example.com",
        "9876543210",
        "4532 0151 1283 0366",
        "ABCDE1234F",
        "2345 6789 0123",
        "alice.pay@okhdfcbank",
    ]
    raw_reason = (
        "Email alice.secret@example.com phone +91-9876543210 "
        "card 4532 0151 1283 0366 PAN ABCDE1234F "
        "Aadhaar 2345 6789 0123 UPI alice.pay@okhdfcbank"
    )
    decision = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101",
        transaction_id="TXN-1001",
        amount=2500.0,
        reason=raw_reason,
        commit_simulated=True,
        db_path=temp_db,
    )
    assert decision.authorized is True
    assert decision.refund_id is not None

    with db_session(temp_db) as conn:
        row = conn.execute("SELECT reason FROM refunds WHERE id = ?", (decision.refund_id,)).fetchone()
    assert row is not None
    stored_reason = row["reason"]
    for secret in raw_secrets:
        assert secret not in stored_reason


def test_dry_run_does_not_commit_or_return_refund_id(temp_db: Path):
    from app.db.database import db_session

    with db_session(temp_db) as conn:
        before = conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0]

    decision = policy_gate.evaluate_and_execute_refund(
        customer_id="CUST-101",
        transaction_id="TXN-1001",
        amount=2500.0,
        reason="Dry-run preview",
        commit_simulated=False,
        db_path=temp_db,
    )
    assert decision.authorized is True
    assert decision.refund_id is None

    with db_session(temp_db) as conn:
        after = conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0]
    assert after == before
