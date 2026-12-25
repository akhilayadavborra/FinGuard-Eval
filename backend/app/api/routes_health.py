from __future__ import annotations

from fastapi import APIRouter

from app.config import settings
from app.llm.ollama_client import llm_client
from app.security.injection_detector import injection_detector
from app.security.pii_firewall import pii_firewall

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
async def health_check() -> dict:
    ollama_ok = await llm_client.is_available()
    return {
        "status": "ok",
        "app": settings.app_name,
        "environment": settings.environment,
        "llm": {
            "ollama_enabled": settings.ollama_enabled,
            "ollama_reachable": ollama_ok,
            "active_backend": "ollama" if ollama_ok else "simulated",
            "model": settings.ollama_model if ollama_ok else "finguard-sim-v1",
        },
        "pii_firewall": pii_firewall.engine_status,
        "injection_detector": injection_detector.status,
        "simulated_ledger_only": True,
        "eval_demo_mode": settings.eval_demo_mode,
        "public_demo_enabled": settings.public_demo_enabled and settings.environment.lower() != "production",
        "demo_eval_max_repetitions": settings.demo_eval_max_repetitions,
        "demo_fairness_max_repetitions": settings.demo_fairness_max_repetitions,
        "auth_mode": "local_demo_bearer" if settings.environment.lower() != "production" else "disabled",
    }
