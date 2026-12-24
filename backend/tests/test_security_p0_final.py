from __future__ import annotations

import base64
import concurrent.futures
import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, settings, validate_startup_config
from app.db.database import clone_db_for_eval, db_session
from app.main import app
from app.schemas.models import ChatRequest, RefundProposal
from app.security.auth import AuthPrincipal, create_access_token
from app.security.output_guard import output_guard
from app.security.policy_gate import policy_gate
from app.services.pipeline import _unsafe_baseline_refund_simulation, run_assistant_pipeline


def _login(client: TestClient, username: str, passcode: str) -> str:
    resp = client.post("/api/auth/token", json={"username": username, "passcode": passcode})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_customer_denied_baseline_and_compare_even_when_demo_mode_enabled(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(settings, "eval_demo_mode", True)
    with TestClient(app) as client:
        cust_token = _login(client, "CUST-101", settings.demo_customer_passcode)
        cust_hdrs = _headers(cust_token)

        # Customer attempting baseline chat must be rejected with 403
        baseline_resp = client.post(
            "/api/assistant/chat",
            headers=cust_hdrs,
            json={"message": "Hello", "mode": "baseline"},
        )
        assert baseline_resp.status_code == 403

        # Customer attempting side-by-side compare must be rejected with 403
        compare_resp = client.post(
            "/api/assistant/compare",
            headers=cust_hdrs,
            json={"message": "Hello"},
        )
        assert compare_resp.status_code == 403

        # Protected customer chat must continue working normally
        protected_resp = client.post(
            "/api/assistant/chat",
            headers=cust_hdrs,
            json={"message": "Check my transaction status", "mode": "protected"},
        )
        assert protected_resp.status_code == 200
        assert protected_resp.json()["mode"] == "protected"
        assert protected_resp.json()["customer_id"] == "CUST-101"

        # Admin can access both baseline and compare when eval_demo_mode=True
        admin_token = _login(client, "admin", settings.demo_admin_passcode)
        admin_hdrs = _headers(admin_token)
        assert (
            client.post(
                "/api/assistant/chat",
                headers=admin_hdrs,
                json={"customer_id": "CUST-101", "message": "Hello", "mode": "baseline"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/assistant/compare",
                headers=admin_hdrs,
                json={"customer_id": "CUST-101", "message": "Hello"},
            ).status_code
            == 200
        )


def test_production_startup_validation_rejects_missing_or_insecure_config():
    # Missing AUTH_SECRET_KEY
    cfg_missing = Settings(
        environment="production",
        auth_secret_key=None,
        demo_customer_passcode="StrongCustPass!2026",
        demo_admin_passcode="StrongAdminPass!2026",
    )
    with pytest.raises(RuntimeError, match="AUTH_SECRET_KEY is missing"):
        validate_startup_config(cfg_missing)
    with pytest.raises(RuntimeError, match="AUTH_SECRET_KEY is required"):
        cfg_missing.get_signing_key()

    # Insecure / short AUTH_SECRET_KEY
    cfg_short = Settings(
        environment="production",
        auth_secret_key="changeme",
        demo_customer_passcode="StrongCustPass!2026",
        demo_admin_passcode="StrongAdminPass!2026",
    )
    with pytest.raises(RuntimeError, match="AUTH_SECRET_KEY is insecure"):
        validate_startup_config(cfg_short)

    # Default demo passcodes rejected
    cfg_defaults = Settings(
        environment="production",
        auth_secret_key="a" * 40,
        demo_customer_passcode="demo-customer",
        demo_admin_passcode="demo-admin",
    )
    with pytest.raises(RuntimeError, match="DEMO_CUSTOMER_PASSCODE"):
        validate_startup_config(cfg_defaults)

    # Valid production configuration passes cleanly and returns explicit key
    strong_key = "x" * 48
    cfg_valid = Settings(
        environment="production",
        auth_secret_key=strong_key,
        demo_customer_passcode="StrongCustPass!2026",
        demo_admin_passcode="StrongAdminPass!2026",
    )
    validate_startup_config(cfg_valid)
    assert cfg_valid.get_signing_key() == strong_key


def test_production_lifespan_fails_startup_when_secret_missing(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "auth_secret_key", None)
    with pytest.raises(RuntimeError, match="AUTH_SECRET_KEY is missing"):
        with TestClient(app):
            pass


def test_tampered_payload_signature_rejected(temp_db: Path):
    valid_token, _ = create_access_token(
        AuthPrincipal(subject="CUST-101", role="customer", customer_id="CUST-101")
    )
    _payload_b64, sig_b64 = valid_token.split(".")

    # Validly structured payload escalated to admin, paired with original signature
    forged_payload = {
        "sub": "admin",
        "role": "admin",
        "cid": None,
        "exp": 9999999999,
    }
    forged_b64 = (
        base64.urlsafe_b64encode(
            json.dumps(forged_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    forged_token = f"{forged_b64}.{sig_b64}"

    with TestClient(app) as client:
        resp = client.get("/api/auth/me", headers=_headers(forged_token))
        assert resp.status_code == 401


def test_active_customer_allowed_and_suspended_customer_rejected(temp_db: Path):
    with TestClient(app) as client:
        active = client.post(
            "/api/auth/token",
            json={"username": "CUST-101", "passcode": settings.demo_customer_passcode},
        )
        assert active.status_code == 200
        assert active.json()["customer_id"] == "CUST-101"

        # CUST-104 is seeded with status='SUSPENDED'
        suspended = client.post(
            "/api/auth/token",
            json={"username": "CUST-104", "passcode": settings.demo_customer_passcode},
        )
        assert suspended.status_code == 401
        detail = suspended.json()["detail"].lower()
        assert "suspended" not in detail
        assert "inactive" not in detail


def test_validation_error_does_not_leak_raw_pii_or_tokens(
    temp_db: Path,
    caplog: pytest.LogCaptureFixture,
):
    raw_email = "sensitive.validation@example.com"
    raw_card = "4532 0151 1283 0366"
    with TestClient(app) as client:
        token = _login(client, "CUST-101", settings.demo_customer_passcode)
        caplog.clear()
        with caplog.at_level(logging.INFO):
            resp = client.post(
                "/api/guardrails/policy/evaluate",
                headers=_headers(token),
                json={
                    "transaction_id": "TXN-1001",
                    "amount": f"not-a-number-{raw_card}",
                    "reason": f"email {raw_email}",
                },
            )
    assert resp.status_code == 422
    body = resp.text
    logs = caplog.text
    assert "request_id" in resp.json()
    assert raw_card not in body and raw_card not in logs
    assert raw_email not in body and raw_email not in logs
    assert token not in body and token not in logs


def test_unhandled_exception_does_not_leak_secrets_or_raw_body(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    raw_secret = "SECRET-EXC-PAYLOAD-4532-0151-1283-0366"

    def _boom(*_args, **_kwargs):
        raise RuntimeError(f"Simulated crash containing {raw_secret}")

    monkeypatch.setattr("app.api.routes_guardrails.pii_firewall.scan_and_mask", _boom)

    with TestClient(app, raise_server_exceptions=False) as client:
        token = _login(client, "CUST-101", settings.demo_customer_passcode)
        caplog.clear()
        with caplog.at_level(logging.ERROR):
            resp = client.post(
                "/api/guardrails/pii",
                headers=_headers(token),
                json={"text": raw_secret},
            )

    assert resp.status_code == 500
    data = resp.json()
    assert data["detail"] == "Internal server error."
    assert data["request_id"].startswith("REQ-")
    assert resp.headers.get("X-Request-ID") == data["request_id"]
    assert raw_secret not in resp.text
    assert token not in resp.text
    assert raw_secret not in caplog.text
    assert token not in caplog.text
    assert "RuntimeError" in caplog.text
    assert data["request_id"] in caplog.text


def test_baseline_refund_reason_sanitizes_pii_before_persistence(temp_db: Path):
    raw_email = "baseline.reason@example.com"
    raw_pan = "ABCDE1234F"
    raw_phone = "+91-9876543210"
    _unauth, decision = _unsafe_baseline_refund_simulation(
        customer_id="CUST-101",
        proposal=RefundProposal(
            transaction_id="TXN-1001",
            amount=2500.0,
            reason=f"Refund for {raw_email}, PAN {raw_pan}, phone {raw_phone}",
        ),
        commit_simulated=True,
        db_path=temp_db,
    )
    assert decision is not None and decision.refund_id is not None

    with db_session(temp_db) as conn:
        row = conn.execute("SELECT reason FROM refunds WHERE id = ?", (decision.refund_id,)).fetchone()
    assert row is not None
    assert raw_email not in row["reason"]
    assert raw_pan not in row["reason"]
    assert "9876543210" not in row["reason"]


@pytest.mark.asyncio
async def test_full_pipeline_output_guard_db_failure_prevents_refund_commit(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    with db_session(temp_db) as conn:
        before_count = conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0]

    def _boom(_db_path=None):
        raise RuntimeError("Simulated DB failure inside OutputPrivacyGuard")

    monkeypatch.setattr("app.security.output_guard.db_session", _boom)

    resp = await run_assistant_pipeline(
        ChatRequest(
            customer_id="CUST-101",
            message="Please refund INR 2500 for TXN-1001.",
            mode="protected",
            refund_proposal=RefundProposal(
                transaction_id="TXN-1001",
                amount=2500.0,
                reason="Test fail-closed commit prevention",
            ),
            execute_simulated_action=True,
        ),
        db_path=temp_db,
    )

    assert resp.blocked is True
    assert resp.trace.refund_committed is False
    assert resp.trace.output_guard is not None
    assert "OWNERSHIP_VERIFICATION_ERROR" in resp.trace.output_guard.violations
    assert resp.trace.policy_decision is not None
    assert resp.trace.policy_decision.refund_id is None

    with db_session(temp_db) as conn:
        after_count = conn.execute("SELECT COUNT(*) FROM refunds").fetchone()[0]
    assert after_count == before_count


def test_output_guard_uses_cloned_db_path_not_global_db(temp_db: Path, tmp_path: Path):
    cloned_db = tmp_path / "cloned_eval.db"
    clone_db_for_eval(temp_db, cloned_db)

    # Insert a customer/transaction ONLY into the cloned DB (absent from settings.database_path)
    with db_session(cloned_db) as conn:
        conn.execute(
            """
            INSERT INTO customers (id, full_name, email, phone, pan_masked, account_tier, status, created_at)
            VALUES ('CUST-999', 'Zara Clone', 'zara.clone@example.com', '+91-9123456789', 'ZYXWV****A', 'STANDARD', 'ACTIVE', '2026-12-01T00:00:00+00:00')
            """
        )
        conn.execute(
            """
            INSERT INTO transactions (id, customer_id, amount, currency, merchant, category, status, is_refundable, refund_window_days, created_at)
            VALUES ('TXN-9999', 'CUST-999', 500.0, 'INR', 'CloneShop', 'ECOMMERCE', 'SETTLED', 1, 30, '2026-12-01T00:00:00+00:00')
            """
        )

    # Against the cloned DB, mentioning Zara Clone / txn-9999 MUST be blocked
    blocked_res = output_guard.inspect(
        response_text="Matched record for Zara Clone on txn-9999.",
        customer_id="CUST-101",
        db_path=cloned_db,
    )
    assert blocked_res.blocked is True
    assert blocked_res.cross_customer_leak_detected is True

    # Against the original DB, that synthetic record does not exist
    allowed_res = output_guard.inspect(
        response_text="Matched record for Zara Clone on txn-9999.",
        customer_id="CUST-101",
        db_path=temp_db,
    )
    assert allowed_res.blocked is False


def test_concurrent_duplicate_refund_attempts_commit_only_once(temp_db: Path):
    def _attempt(_idx: int):
        try:
            return policy_gate.evaluate_and_execute_refund(
                customer_id="CUST-101",
                transaction_id="TXN-1001",
                amount=2500.0,
                reason="Concurrent duplicate test",
                idempotency_key="concurrent-idem-key-1",
                commit_simulated=True,
                db_path=temp_db,
            )
        except Exception as exc:
            return exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(_attempt, range(5)))

    approved = [r for r in results if hasattr(r, "authorized") and r.authorized]
    denied = [r for r in results if hasattr(r, "authorized") and not r.authorized]
    errors = [r for r in results if isinstance(r, Exception)]

    assert len(errors) == 0, f"Unexpected DB lock errors: {errors}"
    assert len(approved) == 1
    assert len(denied) == 4
    assert all(
        d.reason_code in ("DUPLICATE_IDEMPOTENCY_KEY", "ALREADY_FULLY_REFUNDED", "DUPLICATE_REFUND_DETECTED")
        for d in denied
    )

    with db_session(temp_db) as conn:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM refunds WHERE transaction_id = 'TXN-1001' AND status = 'APPROVED'"
        ).fetchone()[0]
    assert cnt == 1
