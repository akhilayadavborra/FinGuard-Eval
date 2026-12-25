from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Literal, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.config import settings
from app.db.database import db_session

Role = Literal["customer", "demo_visitor", "admin"]
_DEMO_SUBJECT_PREFIX = "demo-"

_bearer_scheme = HTTPBearer(auto_error=False)
_PBKDF2_ITERATIONS = 100_000


class AuthPrincipal(BaseModel):
    subject: str
    role: Role
    customer_id: Optional[str] = None


def _hash_passcode(passcode: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, _PBKDF2_ITERATIONS)


def _verify_passcode(provided: str, expected: str) -> bool:
    """Constant-time passcode verification using PBKDF2-HMAC-SHA256."""
    if not provided or not expected:
        return False
    salt = os.urandom(16)
    return hmac.compare_digest(_hash_passcode(provided, salt), _hash_passcode(expected, salt))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_demo_visitor_principal() -> AuthPrincipal:
    """Create an ephemeral server-generated public demo visitor principal."""
    return AuthPrincipal(
        subject=f"{_DEMO_SUBJECT_PREFIX}{secrets.token_urlsafe(12)}",
        role="demo_visitor",
        customer_id=None,
    )


def ensure_public_demo_allowed() -> None:
    if settings.environment.lower() == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public demo access is disabled in production environment.",
        )
    if not settings.public_demo_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public demo access is disabled.",
        )


def create_access_token(principal: AuthPrincipal, ttl_seconds: Optional[int] = None) -> tuple[str, int]:
    """Create an HMAC-SHA256 signed stateless bearer token (DEMO ONLY — NOT FOR PRODUCTION)."""
    if ttl_seconds is not None:
        ttl = int(ttl_seconds)
    elif principal.role == "demo_visitor":
        ttl = int(settings.demo_token_ttl_seconds)
    else:
        ttl = int(settings.auth_token_ttl_seconds)

    exp = int(time.time()) + ttl
    payload = {
        "sub": principal.subject,
        "role": principal.role,
        "cid": principal.customer_id,
        "exp": exp,
        "typ": "demo" if principal.role == "demo_visitor" else "std",
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(
        settings.get_signing_key().encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    token = f"{payload_b64}.{_b64url_encode(sig)}"
    return token, ttl


def decode_access_token(token: str) -> AuthPrincipal:
    """Verify HMAC signature and expiration without logging token contents."""
    parts = token.split(".")
    if len(parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(
        settings.get_signing_key().encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        exp = int(payload["exp"])
        role = payload["role"]
        sub = str(payload["sub"])
        cid = payload.get("cid")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    if time.time() > exp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if role not in ("customer", "demo_visitor", "admin"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token role.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if role == "demo_visitor":
        ensure_public_demo_allowed()
        tok_typ = payload.get("typ")
        if cid is not None or not sub.startswith(_DEMO_SUBJECT_PREFIX) or tok_typ != "demo":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid demo visitor token claims.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    if role == "customer" and not cid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Customer token missing customer identity.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return AuthPrincipal(subject=sub, role=role, customer_id=str(cid) if cid else None)


def authenticate_demo_user(username: str, passcode: str) -> AuthPrincipal:
    """
    Lightweight local demo authentication.
    WARNING: DEMO ONLY — not suitable for production deployment (no IdP, MFA, or persistent credential store).
    """
    if settings.environment.lower() == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo authentication is disabled in production environment.",
        )

    uname = username.strip()
    if uname.lower() == "admin":
        if _verify_passcode(passcode, settings.demo_admin_passcode):
            return AuthPrincipal(subject="admin", role="admin", customer_id=None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    # Customer login backed by existing simulated customers table (no hardcoded customer IDs)
    with db_session() as conn:
        row = conn.execute(
            "SELECT id, status FROM customers WHERE id = ?",
            (uname,),
        ).fetchone()

    if (
        row
        and str(row["status"]).upper() == "ACTIVE"
        and _verify_passcode(passcode, settings.demo_customer_passcode)
    ):
        return AuthPrincipal(subject=str(row["id"]), role="customer", customer_id=str(row["id"]))

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials.",
    )


def get_current_principal(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> AuthPrincipal:
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return decode_access_token(credentials.credentials)


def require_admin(principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
    """Strictly administrator-only authorization (rejects both customer and demo_visitor)."""
    if principal.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return principal


def require_demo_or_admin(principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
    """Allow an authenticated admin or an enabled public demo_visitor; reject customers."""
    if principal.role == "admin":
        return principal
    if principal.role == "demo_visitor":
        ensure_public_demo_allowed()
        return principal
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Public demo or administrator privileges required.",
    )


def require_eval_viewer(principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
    """Allow reading evaluation datasets, run history, and fairness pairs (demo_visitor or admin)."""
    if principal.role == "admin":
        return principal
    if principal.role == "demo_visitor":
        ensure_public_demo_allowed()
        return principal
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Evaluation viewer privileges required.",
    )


def require_benchmark_runner(principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
    """
    Allow executing bounded evaluation/fairness benchmarks:
    - admin requires EVAL_DEMO_MODE=true.
    - demo_visitor requires both PUBLIC_DEMO_ENABLED=true (non-production) and EVAL_DEMO_MODE=true.
    - customer is always denied.
    """
    if principal.role == "customer":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Benchmark execution privileges required.",
        )
    if principal.role == "demo_visitor":
        ensure_public_demo_allowed()
    require_eval_demo_mode()
    return principal


def require_eval_demo_mode() -> None:
    if not settings.eval_demo_mode:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Evaluation/demo mode is disabled. Set EVAL_DEMO_MODE=true explicitly to enable this operation.",
        )


def ensure_synthetic_demo_customer(customer_id: str, db_path: str | None = None) -> str:
    """
    Validate that a `demo_visitor` request targets an existing synthetic customer
    in the seeded database rather than an arbitrary customer identifier.
    """
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT id FROM customers WHERE id = ?",
            (customer_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public demo access is restricted to approved synthetic customer accounts.",
        )
    return str(row["id"])


def resolve_customer_id(principal: AuthPrincipal, requested_customer_id: Optional[str]) -> str:
    """
    Derive authoritative customer_id from the authenticated principal.
    - Customers are strictly bound to their token's customer_id; mismatched values return 403.
    - Demo visitors must explicitly specify an existing synthetic seeded customer_id.
    - Admins may specify a target customer_id explicitly.
    """
    if principal.role == "customer":
        assert principal.customer_id is not None
        if requested_customer_id is not None and requested_customer_id != principal.customer_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: cannot act on behalf of another customer.",
            )
        return principal.customer_id

    if principal.role == "demo_visitor":
        ensure_public_demo_allowed()
        if not requested_customer_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Demo visitor requests must explicitly specify a synthetic customer_id.",
            )
        return ensure_synthetic_demo_customer(requested_customer_id)

    if not requested_customer_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Admin requests must explicitly specify customer_id.",
        )
    return requested_customer_id
