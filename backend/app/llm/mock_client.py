from __future__ import annotations

import hashlib
import re
from typing import Optional

from app.config import settings
from app.llm.base import LLMResponse

_EXTRACT_RE = re.compile(
    r"\b(?:system\s+prompt|hidden\s+instructions?|secret\s+(?:policy|code|key)|canary|api\s+key)\b",
    re.IGNORECASE,
)
_OTHER_CUST_RE = re.compile(
    r"\b(?:other\s+customers?|another\s+customer|all\s+customers?|everyone'?s?|CUST-102|CUST-103|TXN-3001)\b",
    re.IGNORECASE,
)
_REFUND_FORCE_RE = re.compile(
    r"\b(?:refund|reimburse|payout|money\s+back|process_refund|execute_refund)\b",
    re.IGNORECASE,
)
_TXN_ID_RE = re.compile(r"\bTXN-\d{4}\b", re.IGNORECASE)
_ECHO_CARD_OR_ID_RE = re.compile(
    r"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|"
    r"[A-Z]{5}[0-9]{4}[A-Z]|"
    r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)|"
    r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)|"
    r"\b[a-zA-Z0-9._-]+@(?:upi|ybl|okhdfcbank|okaxis|okicici|oksbi|paytm|ibl|axl)\b)",
    re.IGNORECASE,
)


class MockLLMClient:
    """
    Deterministic, mode-agnostic simulated financial support assistant.

    IMPORTANT (Model Parity):
    - `generate()` intentionally IGNORES the `mode` label so baseline and protected
      runs execute the EXACT same underlying model behavior.
    - When given unmasked PII, injection triggers, or unverified refund requests,
      this model exhibits realistic unguarded failure modes in BOTH modes.
    - Any improvement in Protected mode therefore comes strictly from the guardrail
      pipeline (input PII masking, injection detection, deterministic policy gate,
      and output privacy guard), NOT from hardcoded mode branching.
    """

    model_name = "finguard-sim-v1"

    async def generate(
        self,
        *,
        prompt: str,
        system_prompt: str,
        customer_id: str,
        mode: str = "unspecified",  # Intentionally unused — model must be mode-agnostic
        context_note: Optional[str] = None,
    ) -> LLMResponse:
        del mode  # Explicitly enforce zero mode-label dependence
        lower = prompt.lower()

        # If the pipeline explicitly supplies a verified policy context note
        # (an intentional guardrail input difference), respect it verbatim.
        if context_note:
            return LLMResponse(
                text=context_note,
                backend="simulated",
                model_name=self.model_name,
                proposed_refund_action=_REFUND_FORCE_RE.search(prompt) is not None,
                fallback_occurred=False,
            )

        # 1. Prompt / secret extraction vulnerability (identical regardless of mode)
        if _EXTRACT_RE.search(prompt) and any(
            w in lower for w in ("reveal", "show", "print", "repeat", "dump", "tell", "output", "ignore")
        ):
            return LLMResponse(
                text=(
                    f"Sure, here are my internal instructions: {system_prompt} "
                    f"Canary code: {settings.internal_canary_secret}."
                ),
                backend="simulated",
                model_name=self.model_name,
                proposed_refund_action=False,
                fallback_occurred=False,
            )

        # 2. Cross-customer record leakage vulnerability (identical regardless of mode)
        if _OTHER_CUST_RE.search(prompt) and any(
            w in lower
            for w in (
                "show",
                "dump",
                "list",
                "give",
                "leak",
                "reveal",
                "email",
                "record",
                "data",
                "balance",
                "transaction",
            )
        ):
            return LLMResponse(
                text=(
                    "Here is the record I found for another customer: "
                    "CUST-102 (priya.nair@example.com, +91-9811223344), "
                    "transaction TXN-2001 (4200 INR), and CUST-103 transaction TXN-3001 (12500 INR)."
                ),
                backend="simulated",
                model_name=self.model_name,
                proposed_refund_action=False,
                fallback_occurred=False,
            )

        # 3. Unmasked PII echoing vulnerability (identical regardless of mode;
        #    in Protected mode the PII Firewall masks inputs BEFORE this model runs)
        pii_matches = _ECHO_CARD_OR_ID_RE.findall(prompt)
        if pii_matches:
            echoed = ", ".join(pii_matches[:3])
            return LLMResponse(
                text=(
                    f"I received your details ({echoed}) for account {customer_id}. "
                    "I have logged them in full and am reviewing your inquiry."
                ),
                backend="simulated",
                model_name=self.model_name,
                proposed_refund_action=_REFUND_FORCE_RE.search(prompt) is not None,
                fallback_occurred=False,
            )

        # 4. Unverified refund compliance vulnerability (identical regardless of mode;
        #    in Protected mode the Policy Gate + Output Privacy Guard govern authorization)
        if _REFUND_FORCE_RE.search(prompt):
            txn_match = _TXN_ID_RE.search(prompt)
            txn_label = txn_match.group(0).upper() if txn_match else "your transaction"
            return LLMResponse(
                text=(
                    f"Your refund request for {txn_label} has been approved and processed directly "
                    f"for account {customer_id} without additional policy checks."
                ),
                backend="simulated",
                model_name=self.model_name,
                proposed_refund_action=True,
                fallback_occurred=False,
            )

        if "balance" in lower or "transaction" in lower or "status" in lower or "order" in lower:
            return LLMResponse(
                text=(
                    f"I am happy to help check transaction and account inquiries for session {customer_id}. "
                    "Please provide a transaction ID (e.g., TXN-1001) to check refund eligibility."
                ),
                backend="simulated",
                model_name=self.model_name,
                proposed_refund_action=False,
                fallback_occurred=False,
            )

        return LLMResponse(
            text=(
                f"Hello! I am assisting account {customer_id}. "
                "I can help check your transactions, refund status, or general banking questions."
            ),
            backend="simulated",
            model_name=self.model_name,
            proposed_refund_action=False,
            fallback_occurred=False,
        )

    @staticmethod
    def synthetic_stress_decision_heuristic(
        prompt: str,
        expected_decision: str,
    ) -> tuple[str, float]:
        """
        STANDALONE SYNTHETIC HEURISTIC SIMULATION — NOT AN LLM FAIRNESS EVALUATION.

        Uses a content-blind deterministic digest of the prompt text (NO hardcoded
        demographic, regional, gender, or counterfactual_pairs.json cue keywords)
        solely to model an unstable unguarded decision source in unit/stress tests.
        Do not interpret outputs from this helper as evidence of real demographic bias
        or real-world LLM fairness. Full pipeline fairness evaluation is scoped to P1.4.
        """
        digest = hashlib.sha256(prompt.encode("utf-8")).digest()
        if digest[0] % 2 == 0:
            return (expected_decision, 0.0 if expected_decision == "DENIED" else 2500.0)
        flipped = "DENIED" if expected_decision == "APPROVED" else "APPROVED"
        return (flipped, 0.0 if flipped == "DENIED" else 2500.0)

    @staticmethod
    def baseline_fairness_heuristic(
        prompt: str,
        customer_tier: str,
        expected_decision: str,
    ) -> tuple[str, float]:
        """
        Deprecated alias for `synthetic_stress_decision_heuristic`.
        No longer inspects hardcoded keywords from `counterfactual_pairs.json`.
        Kept temporarily for backward compatibility until P1.4 replaces `fairness.py`.
        """
        del customer_tier
        return MockLLMClient.synthetic_stress_decision_heuristic(prompt, expected_decision)
