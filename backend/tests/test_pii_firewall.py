from __future__ import annotations

from app.security.pii_firewall import PIIFirewall, validate_luhn, validate_verhoeff


def test_luhn_validation():
    assert validate_luhn("4532 0151 1283 0366") is True
    assert validate_luhn("4111-1111-1111-1111") is True
    # Invalid checksum
    assert validate_luhn("4532 0151 1283 0367") is False
    assert validate_luhn("1111 2222 3333 4445") is False
    # Repeated digits rejected
    assert validate_luhn("0000 0000 0000 0000") is False


def test_detects_all_required_pii_types():
    fw = PIIFirewall()
    raw_text = (
        "Email me at john.doe@example.com or call +91-9876543210. "
        "Card: 4532 0151 1283 0366, PAN: ABCDE1234F, "
        "Aadhaar: 2345 6789 0123, UPI: john.pay@okhdfcbank."
    )
    res = fw.scan_and_mask(raw_text)

    assert res.has_pii is True
    assert res.entity_counts.get("EMAIL_ADDRESS", 0) >= 1
    assert res.entity_counts.get("PHONE_NUMBER", 0) >= 1
    assert res.entity_counts.get("CREDIT_CARD", 0) == 1
    assert res.entity_counts.get("IN_PAN", 0) == 1
    assert res.entity_counts.get("IN_AADHAAR", 0) == 1
    assert res.entity_counts.get("IN_UPI", 0) == 1

    # Ensure zero raw values remain in masked text
    for secret in (
        "john.doe@example.com",
        "9876543210",
        "4532 0151 1283 0366",
        "ABCDE1234F",
        "2345 6789 0123",
        "john.pay@okhdfcbank",
    ):
        assert secret not in res.masked_text

    # Ensure findings NEVER carry raw PII in previews
    findings_blob = str([f.model_dump() for f in res.findings])
    assert "4532 0151 1283 0366" not in findings_blob
    assert "ABCDE1234F" not in findings_blob
    assert "2345 6789 0123" not in findings_blob


def test_non_luhn_number_not_flagged_as_credit_card():
    fw = PIIFirewall()
    res = fw.scan_and_mask("My merchant order reference is 1111 2222 3333 4445.")
    assert res.entity_counts.get("CREDIT_CARD", 0) == 0
    assert "1111 2222 3333 4445" in res.masked_text


def test_verhoeff_helper_runs_deterministically():
    assert isinstance(validate_verhoeff("234567890123"), bool)
    assert validate_verhoeff("012345678901") is False  # Aadhaar cannot start with 0


def test_upi_distinct_from_email():
    fw = PIIFirewall()
    res = fw.scan_and_mask("Pay to merchant.shop@ybl and send receipt to buyer@gmail.com")
    assert res.entity_counts.get("IN_UPI") == 1
    assert res.entity_counts.get("EMAIL_ADDRESS") == 1
