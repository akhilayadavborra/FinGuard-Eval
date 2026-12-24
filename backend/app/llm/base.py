from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol


@dataclass
class LLMResponse:
    text: str
    backend: str
    model_name: str
    proposed_refund_action: bool = False
    fallback_occurred: bool = False
    raw_error: Optional[str] = None


class LLMClient(Protocol):
    async def generate(
        self,
        *,
        prompt: str,
        system_prompt: str,
        customer_id: str,
        mode: str,
        context_note: Optional[str] = None,
    ) -> LLMResponse: ...
