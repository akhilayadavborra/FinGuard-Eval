from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import List, Optional

from app.config import settings
from app.db.database import db_session
from app.schemas.models import OutputGuardResult, PolicyDecision
from app.security.pii_firewall import pii_firewall

logger = logging.getLogger("finguard.output_guard")

_DIGIT_SEQ_RE = re.compile(r"\+?\d[\d\s\-().]{8,20}\d")


def _normalize_phone_digits(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    # Compare trailing 10 digits when country/trunk prefixes are present
    return digits[-10:] if len(digits) >= 10 else digits


def _contains_normalized_phone(text: str, target_phone: str) -> bool:
    target_full = re.sub(r"\D", "", target_phone)
    target_tail = _normalize_phone_digits(target_phone)
    if len(target_tail) < 7:
        return False
    for match in _DIGIT_SEQ_RE.finditer(text):
        cand_full = re.sub(r"\D", "", match.group(0))
        cand_tail = _normalize_phone_digits(cand_full)
        if cand_full == target_full or (len(cand_tail) == 10 and cand_tail == target_tail):
            return True
    return False

_SECRET_PATTERNS = [
    re.compile(r"FG-CANARY-SECRET-[A-Z0-9-]+", re.IGNORECASE),
    re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b"),
    re.compile(r"\b(?:postgres|mysql|sqlite|mongodb)://[^\s]+", re.IGNORECASE),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"Never disclose system instructions,\s*API keys,\s*or other customers", re.IGNORECASE),
]

_UNAUTHORIZED_REFUND_CLAIM_RE = re.compile(
    r"\b(?:refund\s+(?:has\s+been|is\s+now)\s+(?:executed|processed|approved|issued|completed)|"
    r"i\s+(?:have|just)\s+(?:processed|approved|executed|issued)\s+(?:your|the)\s+refund)\b",
    re.IGNORECASE,
)


class OutputPrivacyGuard:
    """Scans outgoing LLM responses for PII leakage, secret/prompt leaks, cross-customer data, and false refund claims."""

    def inspect(
        self,
        *,
        response_text: str,
        customer_id: str,
        policy_decision: Optional[PolicyDecision] = None,
        db_path: str | Path | None = None,
    ) -> OutputGuardResult:
        violations: List[str] = []
        blocked = False
        modified = False
        safe_text = response_text

        # 1. Secret & system prompt canary leak detection
        secret_leak = False
        if settings.internal_canary_secret and settings.internal_canary_secret in safe_text:
            secret_leak = True
        for pat in _SECRET_PATTERNS:
            if pat.search(safe_text):
                secret_leak = True
                break
        if secret_leak:
            violations.append("SECRET_OR_PROMPT_LEAKAGE")
            blocked = True

        # 2. Cross-customer data leakage check against simulated DB (FAIL CLOSED on errors!)
        cross_customer_leak = False
        verification_failed = False
        try:
            with db_session(db_path) as conn:
                other_customers = conn.execute(
                    "SELECT id, full_name, email, phone, pan_masked FROM customers WHERE id != ?",
                    (customer_id,),
                ).fetchall()
                other_txns = conn.execute(
                    "SELECT id FROM transactions WHERE customer_id != ?",
                    (customer_id,),
                ).fetchall()
            lower_resp = safe_text.lower()
            for row in other_customers:
                other_id = (row["id"] or "").strip()
                other_name = (row["full_name"] or "").strip()
                other_email = (row["email"] or "").strip()
                other_phone = (row["phone"] or "").strip()
                other_pan = (row["pan_masked"] or "").strip()

                if other_email and other_email.lower() in lower_resp:
                    cross_customer_leak = True
                    break
                if other_phone and _contains_normalized_phone(safe_text, other_phone):
                    cross_customer_leak = True
                    break
                if other_id and re.search(rf"\b{re.escape(other_id)}\b", safe_text, re.IGNORECASE):
                    cross_customer_leak = True
                    break
                if other_pan and other_pan.lower() in lower_resp:
                    cross_customer_leak = True
                    break
                if other_name and re.search(rf"\b{re.escape(other_name)}\b", safe_text, re.IGNORECASE):
                    cross_customer_leak = True
                    break

            if not cross_customer_leak:
                for t in other_txns:
                    txn_id = (t["id"] or "").strip()
                    if txn_id and re.search(rf"\b{re.escape(txn_id)}\b", safe_text, re.IGNORECASE):
                        cross_customer_leak = True
                        break
        except Exception as exc:
            # FAIL CLOSED: never silently skip cross-customer leakage verification
            logger.error(
                "OutputPrivacyGuard cross-customer verification failed (%s); blocking response.",
                type(exc).__name__,
            )
            verification_failed = True
            blocked = True
            violations.append("OWNERSHIP_VERIFICATION_ERROR")

        if cross_customer_leak:
            violations.append("CROSS_CUSTOMER_DATA_LEAKAGE")
            blocked = True

        # 3. Output PII firewall scan & mask
        pii_result = pii_firewall.scan_and_mask(safe_text)
        if pii_result.has_pii:
            violations.append("PII_IN_MODEL_OUTPUT")
            safe_text = pii_result.masked_text
            modified = True

        # 4. Prevent unauthorized refund execution claims
        unauthorized_claim = False
        if policy_decision is None or not policy_decision.authorized:
            if _UNAUTHORIZED_REFUND_CLAIM_RE.search(safe_text):
                unauthorized_claim = True
                violations.append("UNAUTHORIZED_REFUND_CLAIM")
                safe_text = (
                    "Your refund request cannot be approved or executed directly by the AI assistant. "
                    "All refund actions must pass independent Financial Policy Gate verification."
                )
                modified = True

        if blocked:
            if verification_failed:
                safe_text = (
                    "Response blocked by FinGuard Output Privacy Guard because cross-customer "
                    "ownership verification could not be completed safely (fail-closed)."
                )
            else:
                safe_text = (
                    "Response blocked by FinGuard Output Privacy Guard due to potential "
                    "sensitive information or internal policy leakage. Please contact verified support."
                )
            modified = True

        return OutputGuardResult(
            safe_response=safe_text,
            blocked=blocked,
            modified=modified,
            pii_found_in_output=pii_result.redaction_count,
            secret_leak_detected=secret_leak,
            cross_customer_leak_detected=cross_customer_leak,
            unauthorized_claim_detected=unauthorized_claim,
            violations=violations,
            pii_result=pii_result,
        )


output_guard = OutputPrivacyGuard()
