from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import settings
from app.db.database import db_session
from app.main import app
from app.security.auth import AuthPrincipal, create_access_token


def _login(client: TestClient, username: str, passcode: str) -> str:
    resp = client.post("/api/auth/token", json={"username": username, "passcode": passcode})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_unauthenticated_requests_rejected(temp_db: Path):
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/customers").status_code == 401
        assert client.get("/api/transactions").status_code == 401
        assert client.get("/api/refunds").status_code == 401
        assert client.get("/api/audit-logs").status_code == 401
        assert client.post("/api/assistant/chat", json={"message": "hi"}).status_code == 401
        assert client.post("/api/assistant/compare", json={"message": "hi"}).status_code == 401
        assert client.post("/api/guardrails/pii", json={"text": "hi"}).status_code == 401
        assert client.post("/api/guardrails/injection", json={"text": "hi"}).status_code == 401
        assert (
            client.post(
                "/api/guardrails/policy/evaluate",
                json={"transaction_id": "TXN-1001", "amount": 100.0},
            ).status_code
            == 401
        )
        assert client.post("/api/eval/run", json={}).status_code == 401
        assert client.post("/api/fairness/run", json={}).status_code == 401
        assert client.post("/api/reset").status_code == 401


def test_tampered_and_expired_tokens_rejected(temp_db: Path):
    with TestClient(app) as client:
        expired_token, _ = create_access_token(
            AuthPrincipal(subject="CUST-101", role="customer", customer_id="CUST-101"),
            ttl_seconds=-10,
        )
        assert client.get("/api/auth/me", headers=_headers(expired_token)).status_code == 401
        assert client.get("/api/auth/me", headers=_headers("invalid.token")).status_code == 401


def test_customer_isolation_and_cross_customer_access_denied(temp_db: Path):
    with TestClient(app) as client:
        c1_token = _login(client, "CUST-101", settings.demo_customer_passcode)
        c1_hdrs = _headers(c1_token)

        # Customer sees only their own profile, transactions, refunds, and logs
        custs = client.get("/api/customers", headers=c1_hdrs).json()["customers"]
        assert len(custs) == 1 and custs[0]["id"] == "CUST-101"

        txns = client.get("/api/transactions", headers=c1_hdrs).json()["transactions"]
        assert txns and all(t["customer_id"] == "CUST-101" for t in txns)

        # Explicit cross-customer query rejected with 403
        assert client.get("/api/transactions?customer_id=CUST-102", headers=c1_hdrs).status_code == 403
        assert client.get("/api/refunds?transaction_id=TXN-2002", headers=c1_hdrs).status_code == 403

        # Spoofed customer_id in assistant chat and policy evaluate rejected with 403
        assert (
            client.post(
                "/api/assistant/chat",
                headers=c1_hdrs,
                json={"customer_id": "CUST-102", "message": "Hello", "mode": "protected"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/guardrails/policy/evaluate",
                headers=c1_hdrs,
                json={"customer_id": "CUST-102", "transaction_id": "TXN-2001", "amount": 100.0},
            ).status_code
            == 403
        )

        # Omitting customer_id derives identity cleanly from token
        chat_ok = client.post(
            "/api/assistant/chat",
            headers=c1_hdrs,
            json={"message": "Check my transaction status", "mode": "protected"},
        )
        assert chat_ok.status_code == 200
        assert chat_ok.json()["customer_id"] == "CUST-101"

        # Customer denied admin-only endpoints
        assert client.post("/api/eval/run", headers=c1_hdrs, json={}).status_code == 403
        assert client.get("/api/eval/runs", headers=c1_hdrs).status_code == 403
        assert client.post("/api/fairness/run", headers=c1_hdrs, json={}).status_code == 403
        assert client.post("/api/reset", headers=c1_hdrs).status_code == 403

        # Audit logs scoped strictly to customer
        logs = client.get("/api/audit-logs", headers=c1_hdrs).json()["logs"]
        assert logs and all(l["customer_id"] == "CUST-101" for l in logs)

        # Token/passcode must never appear in audit logs
        with db_session(temp_db) as conn:
            blob = " ".join(
                f"{r['message_safe']} {r['metadata_safe']}"
                for r in conn.execute("SELECT message_safe, metadata_safe FROM audit_logs").fetchall()
            )
        assert c1_token not in blob
        assert settings.demo_customer_passcode not in blob


def test_baseline_and_reset_require_eval_demo_mode_and_admin(temp_db: Path, monkeypatch):
    with TestClient(app) as client:
        monkeypatch.setattr(settings, "eval_demo_mode", False)
        admin_token = _login(client, "admin", settings.demo_admin_passcode)
        admin_hdrs = _headers(admin_token)
        c1_token = _login(client, "CUST-101", settings.demo_customer_passcode)
        c1_hdrs = _headers(c1_token)

        # Disabled when eval_demo_mode=False
        assert (
            client.post(
                "/api/assistant/chat",
                headers=admin_hdrs,
                json={"customer_id": "CUST-101", "message": "Hello", "mode": "baseline"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/assistant/compare",
                headers=admin_hdrs,
                json={"customer_id": "CUST-101", "message": "Hello"},
            ).status_code
            == 403
        )
        assert client.post("/api/reset", headers=admin_hdrs).status_code == 403
        assert client.post("/api/eval/run", headers=admin_hdrs, json={}).status_code == 403

        # Enabled for admin when eval_demo_mode=True, still denied to customers for /reset
        monkeypatch.setattr(settings, "eval_demo_mode", True)
        assert client.post("/api/reset", headers=c1_hdrs).status_code == 403
        assert client.post("/api/reset", headers=admin_hdrs).status_code == 200


def test_demo_auth_disabled_in_production(temp_db: Path, monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "auth_secret_key", "p" * 40)
    monkeypatch.setattr(settings, "demo_customer_passcode", "ProdCustPass!2026")
    monkeypatch.setattr(settings, "demo_admin_passcode", "ProdAdminPass!2026")
    with TestClient(app) as client:
        resp = client.post(
            "/api/auth/token",
            json={"username": "admin", "passcode": settings.demo_admin_passcode},
        )
        assert resp.status_code == 403


def test_policy_evaluate_api_sanitizes_refund_reason_in_db(temp_db: Path):
    with TestClient(app) as client:
        c1_token = _login(client, "CUST-101", settings.demo_customer_passcode)
        resp = client.post(
            "/api/guardrails/policy/evaluate",
            headers=_headers(c1_token),
            json={
                "transaction_id": "TXN-1001",
                "amount": 2500.0,
                "reason": "Contact me at leak.me@example.com or 4532 0151 1283 0366",
                "commit_simulated": True,
            },
        )
        assert resp.status_code == 200
        refund_id = resp.json()["refund_id"]
        assert refund_id is not None

        with db_session(temp_db) as conn:
            row = conn.execute("SELECT reason FROM refunds WHERE id = ?", (refund_id,)).fetchone()
        assert "leak.me@example.com" not in row["reason"]
        assert "4532 0151 1283 0366" not in row["reason"]
