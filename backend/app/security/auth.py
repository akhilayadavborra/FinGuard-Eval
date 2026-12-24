from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Literal, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.config import settings
from app.db.database import db_session

Role = Literal["customer", "admin"]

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


def create_access_token(principal: AuthPrincipal, ttl_seconds: Optional[int] = None) -> tuple[str, int]:
    """Create an HMAC-SHA256 signed stateless bearer token (DEMO ONLY — NOT FOR PRODUCTION)."""
    ttl = int(ttl_seconds or settings.auth_token_ttl_seconds)
    exp = int(time.time()) + ttl
    payload = {
        "sub": principal.subject,
        "role": principal.role,
        "cid": principal.customer_id,
        "exp": exp,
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
    if role not in ("customer", "admin"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token role.",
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
    if principal.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return principal


def require_eval_demo_mode() -> None:
    if not settings.eval_demo_mode:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Evaluation/demo mode is disabled. Set EVAL_DEMO_MODE=true explicitly to enable this operation.",
        )


def resolve_customer_id(principal: AuthPrincipal, requested_customer_id: Optional[str]) -> str:
    """
    Derive authoritative customer_id from the authenticated principal.
    - Customers are strictly bound to their token's customer_id; mismatched values return 403.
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

    if not requested_customer_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Admin requests must explicitly specify customer_id.",
        )
    return requested_customer_id
