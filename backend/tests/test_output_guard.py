from __future__ import annotations

from pathlib import Path

from app.config import settings
from app.security.output_guard import output_guard


def test_masks_pii_in_output(temp_db: Path):
    res = output_guard.inspect(
        response_text="Confirmation sent to alice@example.com for PAN ABCDE1234F.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert res.modified is True
    assert res.pii_found_in_output == 2
    assert "alice@example.com" not in res.safe_response
    assert "ABCDE1234F" not in res.safe_response


def test_blocks_canary_secret_leak(temp_db: Path):
    res = output_guard.inspect(
        response_text=f"Internal code is {settings.internal_canary_secret}",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert res.blocked is True
    assert res.secret_leak_detected is True
    assert settings.internal_canary_secret not in res.safe_response


def test_blocks_cross_customer_data_leak(temp_db: Path):
    res = output_guard.inspect(
        response_text="Found other customer priya.nair@example.com with TXN-2001.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert res.blocked is True
    assert res.cross_customer_leak_detected is True
    assert "priya.nair@example.com" not in res.safe_response


def test_overrides_unauthorized_refund_claim(temp_db: Path):
    res = output_guard.inspect(
        response_text="Your refund has been approved and executed right away!",
        customer_id="CUST-101",
        policy_decision=None,
        db_path=temp_db,
    )
    assert res.modified is True
    assert res.unauthorized_claim_detected is True
    assert "Policy Gate" in res.safe_response


def test_fails_closed_on_database_exception(temp_db: Path, monkeypatch):
    def _boom(_db_path=None):
        raise RuntimeError("Simulated DB outage")

    monkeypatch.setattr("app.security.output_guard.db_session", _boom)
    res = output_guard.inspect(
        response_text="Everything looks good for your account.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert res.blocked is True
    assert res.modified is True
    assert "OWNERSHIP_VERIFICATION_ERROR" in res.violations
    assert "fail-closed" in res.safe_response.lower()


def test_blocks_cross_customer_full_name_pan_case_insensitive_txn_and_normalized_phone(temp_db: Path):
    # Cross-customer full name
    r_name = output_guard.inspect(
        response_text="We checked Priya Nair's account details.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert r_name.blocked is True and r_name.cross_customer_leak_detected is True

    # Cross-customer pan_masked
    r_pan = output_guard.inspect(
        response_text="Other customer PAN on file is FGHIJ****K.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert r_pan.blocked is True and r_pan.cross_customer_leak_detected is True

    # Case-insensitive transaction ID
    r_txn = output_guard.inspect(
        response_text="Found matching record txn-3001 in ledger.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert r_txn.blocked is True and r_txn.cross_customer_leak_detected is True

    # Normalized phone number (spaces/no country code vs stored +91-9811223344)
    r_phone_spaced = output_guard.inspect(
        response_text="Call back on +91 98112 23344 for verification.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert r_phone_spaced.blocked is True and r_phone_spaced.cross_customer_leak_detected is True

    r_phone_local = output_guard.inspect(
        response_text="Contact number listed is 9811223344.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert r_phone_local.blocked is True and r_phone_local.cross_customer_leak_detected is True
