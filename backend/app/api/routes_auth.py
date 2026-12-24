from __future__ import annotations

from fastapi import APIRouter, Depends

from app.schemas.models import TokenRequest, TokenResponse
from app.security.auth import (
    AuthPrincipal,
    authenticate_demo_user,
    create_access_token,
    get_current_principal,
)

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


@router.get("/me")
async def whoami(principal: AuthPrincipal = Depends(get_current_principal)) -> dict:
    return {
        "subject": principal.subject,
        "role": principal.role,
        "customer_id": principal.customer_id,
    }
