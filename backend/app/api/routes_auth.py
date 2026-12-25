from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.config import settings
from app.schemas.models import TokenRequest, TokenResponse
from app.security.auth import (
    AuthPrincipal,
    authenticate_demo_user,
    create_access_token,
    create_demo_visitor_principal,
    ensure_public_demo_allowed,
    get_current_principal,
)
from app.security.rate_limit import extract_client_ip, hash_bucket_identifier, rate_limiter

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/token", response_model=TokenResponse)
async def issue_demo_token(request: TokenRequest) -> TokenResponse:
    """Issue a local DEMO bearer token (never logs credentials or token values)."""
    principal = authenticate_demo_user(request.username, request.passcode)
    token, expires_in = create_access_token(principal)
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        role=principal.role,
        customer_id=principal.customer_id,
        expires_in=expires_in,
        demo_auth_warning="Local demo authentication only; do not use in production.",
    )


@router.post("/demo", response_model=TokenResponse)
async def issue_public_demo_session(request: Request) -> TokenResponse:
    """
    Issue a short-lived, server-generated `demo_visitor` bearer token for the
    restricted public interactive demo. Ignores any client-supplied role, subject,
    or customer identity and never exposes administrator passcodes or secrets.
    """
    ensure_public_demo_allowed()
    client_ip = extract_client_ip(request)
    await rate_limiter.check_and_record(
        f"auth_demo:ip:{hash_bucket_identifier(client_ip)}",
        max_requests=settings.demo_rate_limit_demo_token_per_min,
        window_seconds=60.0,
    )
    principal = create_demo_visitor_principal()
    token, expires_in = create_access_token(principal)
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        role=principal.role,
        customer_id=None,
        expires_in=expires_in,
        demo_auth_warning=(
            "Restricted public demo session only — synthetic data and simulated ledger; "
            "administrative reset and privileged settings are disabled."
        ),
    )


@router.get("/me")
async def whoami(principal: AuthPrincipal = Depends(get_current_principal)) -> dict:
    return {
        "subject": principal.subject,
        "role": principal.role,
        "customer_id": principal.customer_id,
    }
