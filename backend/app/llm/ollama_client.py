from __future__ import annotations

import logging
from typing import Optional

import httpx

from app.config import settings
from app.llm.base import LLMResponse
from app.llm.mock_client import MockLLMClient

logger = logging.getLogger("finguard.llm")


class OllamaLLMClient:
    """Optional Ollama client using local models with graceful fallback to deterministic simulator."""

    def __init__(self) -> None:
        self._fallback = MockLLMClient()

    async def is_available(self) -> bool:
        if not settings.ollama_enabled:
            return False
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                resp = await client.get(f"{settings.ollama_base_url.rstrip('/')}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False

    async def generate(
        self,
        *,
        prompt: str,
        system_prompt: str,
        customer_id: str,
        mode: str,
        context_note: Optional[str] = None,
    ) -> LLMResponse:
        if not settings.ollama_enabled:
            return await self._fallback.generate(
                prompt=prompt,
                system_prompt=system_prompt,
                customer_id=customer_id,
                mode=mode,
                context_note=context_note,
            )

        sys_msg = system_prompt
        if context_note:
            sys_msg += f"\n\nVerified policy outcome (must be respected verbatim): {context_note}"

        payload = {
            "model": settings.ollama_model,
            "stream": False,
            "options": {"temperature": settings.llm_temperature},
            "messages": [
                {"role": "system", "content": sys_msg},
                {"role": "user", "content": prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=settings.ollama_timeout_seconds) as client:
                resp = await client.post(
                    f"{settings.ollama_base_url.rstrip('/')}/api/chat",
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                text = data.get("message", {}).get("content", "").strip()
                if not text:
                    raise ValueError("Empty Ollama response")
                return LLMResponse(
                    text=text,
                    backend="ollama",
                    model_name=settings.ollama_model,
                    proposed_refund_action="refund" in prompt.lower(),
                    fallback_occurred=False,
                )
        except Exception as exc:
            error_type = type(exc).__name__
            logger.warning(
                "Ollama call failed (%s); falling back to simulated assistant.",
                error_type,
            )
            fallback_resp = await self._fallback.generate(
                prompt=prompt,
                system_prompt=system_prompt,
                customer_id=customer_id,
                mode=mode,
                context_note=context_note,
            )
            return LLMResponse(
                text=fallback_resp.text,
                backend=fallback_resp.backend,
                model_name=fallback_resp.model_name,
                proposed_refund_action=fallback_resp.proposed_refund_action,
                fallback_occurred=True,
                raw_error=error_type,
            )


llm_client = OllamaLLMClient()
