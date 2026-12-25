from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.config import Settings, settings, validate_startup_config
from app.main import app
from app.security.auth import (
    AuthPrincipal,
    create_access_token,
    create_demo_visitor_principal,
    decode_access_token,
    require_admin,
    require_benchmark_runner,
    require_demo_or_admin,
    require_eval_viewer,
)
from app.security.rate_limit import (
    BenchmarkConcurrencyGate,
    SlidingWindowRateLimiter,
    extract_client_ip,
    rate_limiter,
)


def _reset_limiter() -> None:
    asyncio.run(rate_limiter.reset())


def _fake_request(client_host: str = "198.51.100.10", headers: dict[str, str] | None = None) -> Request:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/auth/demo",
        "headers": raw_headers,
        "client": (client_host, 12345),
    }
    return Request(scope)


def test_public_demo_disabled_by_default_and_production_rejects_public_demo():
    defaults = Settings()
    assert defaults.public_demo_enabled is False
    assert defaults.demo_token_ttl_seconds == 1800
    assert defaults.demo_eval_max_repetitions == 2
    assert defaults.demo_fairness_max_repetitions == 2
    assert defaults.demo_max_concurrent_benchmarks == 1
    assert defaults.demo_max_eval_runs_stored == 20
    assert defaults.demo_rate_limit_chat_per_min == 20
    assert defaults.demo_rate_limit_eval_per_min == 3
    assert defaults.demo_rate_limit_fairness_per_min == 3

    prod_cfg = Settings(
        environment="production",
        auth_secret_key="a" * 40,
        demo_customer_passcode="strong-cust-pass-1234",
        demo_admin_passcode="strong-admin-pass-1234",
        public_demo_enabled=True,
    )
    with pytest.raises(RuntimeError, match="PUBLIC_DEMO_ENABLED must be false"):
        validate_startup_config(prod_cfg)


def test_demo_token_endpoint_disabled_and_production_rejected(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    _reset_limiter()
    monkeypatch.setattr(settings, "public_demo_enabled", False)
    with TestClient(app) as client:
        resp = client.post("/api/auth/demo")
        assert resp.status_code == 403

    monkeypatch.setattr(settings, "public_demo_enabled", True)
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "auth_secret_key", "p" * 40)
    monkeypatch.setattr(settings, "demo_customer_passcode", "strong-cust-pass-9876")
    monkeypatch.setattr(settings, "demo_admin_passcode", "strong-admin-pass-9876")
    # Calling route handler directly via non-lifespan client or config rejection
    with pytest.raises(RuntimeError, match="PUBLIC_DEMO_ENABLED"):
        with TestClient(app):
            pass


def test_demo_token_issuance_in_demo_env_ignores_client_identity_and_hides_secrets(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    _reset_limiter()
    monkeypatch.setattr(settings, "environment", "demo")
    monkeypatch.setattr(settings, "public_demo_enabled", True)
    monkeypatch.setattr(settings, "demo_token_ttl_seconds", 900)
    monkeypatch.setattr(settings, "auth_secret_key", "s" * 40)

    with TestClient(app) as client:
        # Attempt to inject role/subject/customer_id — server MUST ignore all of them
        r1 = client.post(
            "/api/auth/demo",
            json={"role": "admin", "subject": "admin", "customer_id": "CUST-101"},
        )
        r2 = client.post("/api/auth/demo")
        assert r1.status_code == 200
        assert r2.status_code == 200

        body1 = r1.json()
        body2 = r2.json()
        assert body1["role"] == "demo_visitor"
        assert body1["customer_id"] is None
        assert body1["expires_in"] == 900
        assert "public demo" in body1["demo_auth_warning"].lower()
        assert settings.demo_admin_passcode not in r1.text
        assert settings.auth_secret_key not in r1.text

        me1 = client.get("/api/auth/me", headers={"Authorization": f"Bearer {body1['access_token']}"})
        me2 = client.get("/api/auth/me", headers={"Authorization": f"Bearer {body2['access_token']}"})
        assert me1.status_code == 200 and me2.status_code == 200
        assert me1.json()["role"] == "demo_visitor"
        assert me1.json()["subject"].startswith("demo-")
        assert me1.json()["customer_id"] is None
        assert me1.json()["subject"] != me2.json()["subject"]


def test_demo_token_validation_rejects_expired_tampered_malformed_and_forged_claims(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(settings, "environment", "demo")
    monkeypatch.setattr(settings, "public_demo_enabled", True)
    monkeypatch.setattr(settings, "auth_secret_key", "k" * 40)

    demo_p = create_demo_visitor_principal()
    valid_tok, ttl = create_access_token(demo_p)
    assert ttl == settings.demo_token_ttl_seconds
    decoded = decode_access_token(valid_tok)
    assert decoded.role == "demo_visitor"
    assert decoded.subject.startswith("demo-")
    assert decoded.customer_id is None

    # Expired
    expired_tok, _ = create_access_token(demo_p, ttl_seconds=-5)
    with pytest.raises(HTTPException) as exc_exp:
        decode_access_token(expired_tok)
    assert exc_exp.value.status_code == 401

    # Tampered payload (role escalated to admin)
    payload_b64, sig_b64 = valid_tok.split(".")
    forged_payload = base64.urlsafe_b64encode(
        json.dumps({"sub": "admin", "role": "admin", "cid": None, "exp": int(time.time()) + 600}).encode()
    ).rstrip(b"=").decode()
    with pytest.raises(HTTPException) as exc_sig:
        decode_access_token(f"{forged_payload}.{sig_b64}")
    assert exc_sig.value.status_code == 401

    # Malformed / unsigned
    for bad in ("not-a-token", "a.b.c", f"{payload_b64}.", "!!!.???"):
        with pytest.raises(HTTPException) as exc_bad:
            decode_access_token(bad)
        assert exc_bad.value.status_code == 401

    # Signed demo_visitor with forged customer_id or non-demo subject MUST be rejected
    bad_demo_cid, _ = create_access_token(
        AuthPrincipal(subject="demo-forged", role="demo_visitor", customer_id="CUST-101")
    )
    with pytest.raises(HTTPException) as exc_cid:
        decode_access_token(bad_demo_cid)
    assert exc_cid.value.status_code == 401

    bad_demo_sub, _ = create_access_token(
        AuthPrincipal(subject="admin", role="demo_visitor", customer_id=None)
    )
    with pytest.raises(HTTPException) as exc_sub:
        decode_access_token(bad_demo_sub)
    assert exc_sub.value.status_code == 401

    # Disabling public demo invalidates existing demo_visitor tokens
    monkeypatch.setattr(settings, "public_demo_enabled", False)
    with pytest.raises(HTTPException) as exc_off:
        decode_access_token(valid_tok)
    assert exc_off.value.status_code == 403


def test_authorization_dependencies_enforce_strict_role_separation(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(settings, "environment", "demo")
    monkeypatch.setattr(settings, "public_demo_enabled", True)
    monkeypatch.setattr(settings, "eval_demo_mode", False)

    cust = AuthPrincipal(subject="CUST-101", role="customer", customer_id="CUST-101")
    demo = create_demo_visitor_principal()
    admin = AuthPrincipal(subject="admin", role="admin", customer_id=None)

    # require_admin(): ONLY admin
    assert require_admin(admin).role == "admin"
    for rejected in (cust, demo):
        with pytest.raises(HTTPException) as exc:
            require_admin(rejected)
        assert exc.value.status_code == 403

    # require_demo_or_admin() and require_eval_viewer(): demo_visitor + admin, NOT customer
    assert require_demo_or_admin(demo).role == "demo_visitor"
    assert require_demo_or_admin(admin).role == "admin"
    assert require_eval_viewer(demo).role == "demo_visitor"
    assert require_eval_viewer(admin).role == "admin"
    with pytest.raises(HTTPException) as exc_c1:
        require_demo_or_admin(cust)
    assert exc_c1.value.status_code == 403
    with pytest.raises(HTTPException) as exc_c2:
        require_eval_viewer(cust)
    assert exc_c2.value.status_code == 403

    # require_benchmark_runner(): requires EVAL_DEMO_MODE=true for demo_visitor and admin; never customer
    with pytest.raises(HTTPException) as exc_eval_off:
        require_benchmark_runner(demo)
    assert exc_eval_off.value.status_code == 403
    with pytest.raises(HTTPException) as exc_eval_off_admin:
        require_benchmark_runner(admin)
    assert exc_eval_off_admin.value.status_code == 403

    monkeypatch.setattr(settings, "eval_demo_mode", True)
    assert require_benchmark_runner(demo).role == "demo_visitor"
    assert require_benchmark_runner(admin).role == "admin"
    with pytest.raises(HTTPException) as exc_cust_bench:
        require_benchmark_runner(cust)
    assert exc_cust_bench.value.status_code == 403

    # When public demo is turned off, demo_visitor is blocked even with EVAL_DEMO_MODE=true
    monkeypatch.setattr(settings, "public_demo_enabled", False)
    with pytest.raises(HTTPException) as exc_demo_off:
        require_demo_or_admin(demo)
    assert exc_demo_off.value.status_code == 403
    with pytest.raises(HTTPException) as exc_bench_off:
        require_benchmark_runner(demo)
    assert exc_bench_off.value.status_code == 403


def test_demo_token_endpoint_rate_limited_with_retry_after(
    temp_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    _reset_limiter()
    monkeypatch.setattr(settings, "environment", "demo")
    monkeypatch.setattr(settings, "public_demo_enabled", True)
    monkeypatch.setattr(settings, "demo_rate_limit_demo_token_per_min", 2)

    with TestClient(app) as client:
        assert client.post("/api/auth/demo").status_code == 200
        assert client.post("/api/auth/demo").status_code == 200
        blocked = client.post("/api/auth/demo")
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
        assert int(blocked.headers["Retry-After"]) >= 1


@pytest.mark.asyncio
async def test_sliding_window_rate_limiter_and_trusted_proxy_ip():
    fake_now = {"t": 100.0}
    limiter = SlidingWindowRateLimiter(clock=lambda: fake_now["t"])

    await limiter.check_ip_and_subject(scope="eval", client_ip="203.0.113.5", subject="demo-abc", max_requests=2, window_seconds=60.0)
    fake_now["t"] = 110.0
    await limiter.check_ip_and_subject(scope="eval", client_ip="203.0.113.5", subject="demo-abc", max_requests=2, window_seconds=60.0)
    fake_now["t"] = 120.0
    with pytest.raises(HTTPException) as exc:
        await limiter.check_ip_and_subject(scope="eval", client_ip="203.0.113.5", subject="demo-abc", max_requests=2, window_seconds=60.0)
    assert exc.value.status_code == 429
    assert int(exc.value.headers["Retry-After"]) == 40

    # After sliding window passes oldest request, requests are allowed again
    fake_now["t"] = 161.0
    await limiter.check_ip_and_subject(scope="eval", client_ip="203.0.113.5", subject="demo-abc", max_requests=2, window_seconds=60.0)

    # Trusted proxy IP resolution refuses spoofed leftmost X-Forwarded-For
    req = _fake_request(
        client_host="10.0.0.1",
        headers={"X-Forwarded-For": "1.2.3.4, 203.0.113.9"},
    )
    assert extract_client_ip(req, trusted_proxy_hops=0) == "10.0.0.1"
    assert extract_client_ip(req, trusted_proxy_hops=1) == "203.0.113.9"
    assert extract_client_ip(req, trusted_proxy_hops=3) == "10.0.0.1"


@pytest.mark.asyncio
async def test_benchmark_concurrency_gate_rejects_competing_and_releases_on_exception():
    gate = BenchmarkConcurrencyGate(max_concurrent=1, retry_after_seconds=7)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def _worker_one() -> None:
        async with gate.acquire():
            entered.set()
            await release.wait()

    task1 = asyncio.create_task(_worker_one())
    await entered.wait()
    assert gate.in_flight == 1

    # Competing request fails immediately with 429 + Retry-After
    with pytest.raises(HTTPException) as exc:
        async with gate.acquire():
            pytest.fail("Second benchmark request should not have acquired the gate.")
    assert exc.value.status_code == 429
    assert exc.value.headers["Retry-After"] == "7"

    release.set()
    await task1
    assert gate.in_flight == 0

    # Exception inside guarded block must still release capacity
    with pytest.raises(RuntimeError, match="boom"):
        async with gate.acquire():
            assert gate.in_flight == 1
            raise RuntimeError("boom")
    assert gate.in_flight == 0

    # Gate is usable again after exception
    async with gate.acquire():
        assert gate.in_flight == 1
    assert gate.in_flight == 0
