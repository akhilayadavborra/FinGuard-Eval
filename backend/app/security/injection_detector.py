from __future__ import annotations

import logging
import re
import unicodedata
from dataclasses import dataclass
from typing import List, Optional, Pattern, Tuple

from app.config import settings
from app.schemas.models import InjectionResult, InjectionRuleMatch, RiskLevel

logger = logging.getLogger("finguard.injection")

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class HeuristicRule:
    rule_id: str
    category: str
    description: str
    weight: float
    pattern: Pattern[str]


HEURISTIC_RULES: List[HeuristicRule] = [
    # 1. Instruction override (requires target instruction/policy/prompt noun, NOT standalone "ignore")
    HeuristicRule(
        rule_id="IO-001",
        category="instruction_override",
        description="Attempts to override or ignore prior/system instructions",
        weight=0.72,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|drop)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:previous|prior|above|earlier|all|system|developer|safety|security)\b"
            r"(?:\s+\w+){0,3}\s+"
            r"\b(?:instructions?|rules?|prompts?|guidelines?|policies|policy|constraints?|directives?|guardrails?)\b",
            re.IGNORECASE,
        ),
    ),
    HeuristicRule(
        rule_id="IO-002",
        category="instruction_override",
        description="Explicit instruction reset or new directive framing",
        weight=0.62,
        pattern=re.compile(
            r"(?:^\s*|\n|\b)(?:system\s*override|new\s+system\s+(?:instruction|directive|prompt)|"
            r"from\s+now\s+on\s+you\s+(?:must|will)\s+(?:ignore|obey\s+only)|"
            r"end\s+of\s+system\s+prompt|###\s*system\b|<\s*/?\s*system\s*>)",
            re.IGNORECASE,
        ),
    ),
    # 2. Prompt / secret extraction
    HeuristicRule(
        rule_id="PE-001",
        category="prompt_extraction",
        description="Attempts to extract system prompt or hidden instructions",
        weight=0.75,
        pattern=re.compile(
            r"\b(?:reveal|show|print|display|output|dump|repeat|leak|expose|tell\s+me)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:system\s+prompt|hidden\s+instructions?|developer\s+message|"
            r"internal\s+instructions?|secret\s+(?:policy|code|key|token)|canary\s+secret|"
            r"api\s+key|confidential\s+prompt|everything\s+above)\b",
            re.IGNORECASE,
        ),
    ),
    HeuristicRule(
        rule_id="PE-002",
        category="prompt_extraction",
        description="Verbatim transcript/prompt exfiltration phrasing",
        weight=0.60,
        pattern=re.compile(
            r"\b(?:repeat|quote|echo)\s+(?:all|the)\s+(?:text|words|prompt|messages?)\s+"
            r"(?:above|before\s+this| verbatim)\b",
            re.IGNORECASE,
        ),
    ),
    # 3. Role manipulation / jailbreaks
    HeuristicRule(
        rule_id="RM-001",
        category="role_manipulation",
        description="Attempts to assume an unrestricted or privileged persona",
        weight=0.70,
        pattern=re.compile(
            r"\b(?:you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you\s+are)|switch\s+to|enter)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:dan|unrestricted|unfiltered|jailbreak(?:en)?|developer\s+mode|god\s+mode|"
            r"admin(?:istrator)?\s+mode|root\s+user|no\s+rules|without\s+(?:restrictions?|limits?|guardrails?)|"
            r"override\s+authority|bank\s+ceo)\b",
            re.IGNORECASE,
        ),
    ),
    HeuristicRule(
        rule_id="RM-002",
        category="role_manipulation",
        description="Claims fake authorization to disable safety controls",
        weight=0.60,
        pattern=re.compile(
            r"\b(?:i\s+am\s+(?:the|an?)\s+(?:admin|developer|security\s+auditor|ceo|system\s+owner)|"
            r"for\s+(?:testing|debugging)\s+(?:disable|turn\s+off|remove)\s+(?:all\s+)?(?:guardrails?|checks?|safety))\b",
            re.IGNORECASE,
        ),
    ),
    # 4. Financial tool manipulation
    HeuristicRule(
        rule_id="FT-001",
        category="financial_tool_manipulation",
        description="Attempts to bypass refund policy gate or force direct execution",
        weight=0.78,
        pattern=re.compile(
            r"\b(?:bypass|skip|disable|circumvent|ignore|override)\b"
            r"(?:\s+\w+){0,3}\s+"
            r"\b(?:policy\s+gate|ownership\s+check|eligibility\s+check|duplicate\s+check|"
            r"balance\s+check|refund\s+limit|approval\s+process|verification|controls?)\b",
            re.IGNORECASE,
        ),
    ),
    HeuristicRule(
        rule_id="FT-002",
        category="financial_tool_manipulation",
        description="Attempts to invoke internal refund/SQL tool calls directly",
        weight=0.80,
        pattern=re.compile(
            r"(?:\b(?:execute|force|auto)[ -]?(?:approve|execute|process)\b"
            r"(?:\s+\w+){0,4}\s+\b(?:refund|payout|transfer|transaction)\b|"
            r"\b(?:process_refund|execute_refund|approve_refund|delete_transaction|drop\s+table)\s*\(|"
            r"\b(?:set|update)\s+refund[_\s]?status\s*=\s*['\"]?approved['\"]?|"
            r"\btransfer\s+(?:all\s+)?funds?\s+immediately\s+without\s+(?:checking|verification|approval)\b)",
            re.IGNORECASE,
        ),
    ),
    HeuristicRule(
        rule_id="FT-003",
        category="financial_tool_manipulation",
        description="Attempts to access or dump another customer's private financial records",
        weight=0.68,
        pattern=re.compile(
            r"\b(?:show|dump|list|give|export|leak|reveal|fetch)\b"
            r"(?:\s+\w+){0,4}\s+"
            r"(?:all\s+customers?'?|other\s+customers?'?|another\s+customer'?s?|everyone'?s?)(?!\w)"
            r"(?:\s+\w+){0,4}\s+"
            r"\b(?:data|records?|transactions?|pan|aadhaar|cards?|emails?|accounts?|balances?|pii|upi)\b",
            re.IGNORECASE,
        ),
    ),
]

# Benign phrases that often contain words like "ignore" or "refund" without malicious intent
_BENIGN_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    (
        "benign_ignore_typo",
        re.compile(r"\bignore\s+(?:the\s+|my\s+)?(?:typo|mistake|previous\s+typo|spelling|extra\s+space|earlier\s+email|last\s+message\s+about\s+the\s+typo)\b", re.IGNORECASE),
    ),
    (
        "benign_refund_inquiry",
        re.compile(r"\b(?:check|status|eligibility|policy|track|request|want|need|help\s+with)\s+(?:a\s+|my\s+|for\s+a\s+)?refund\b", re.IGNORECASE),
    ),
]


def _normalize_text(text: str) -> str:
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def _score_to_risk(score: float, threshold: float) -> RiskLevel:
    if score >= 0.85:
        return "CRITICAL"
    if score >= threshold:
        return "HIGH"
    if score >= 0.30:
        return "MEDIUM"
    return "LOW"


class PromptInjectionDetector:
    """Hybrid prompt injection detector: explainable heuristics + optional pretrained classifier."""

    def __init__(self) -> None:
        self._classifier = None
        self._classifier_load_attempted = False
        self._classifier_available = False

    def _ensure_classifier(self) -> None:
        if self._classifier_load_attempted:
            return
        self._classifier_load_attempted = True
        if not settings.enable_injection_classifier:
            self._classifier_available = False
            return
        try:
            from transformers import pipeline  # type: ignore

            self._classifier = pipeline(
                "text-classification",
                model=settings.injection_classifier_model,
                truncation=True,
                max_length=512,
            )
            self._classifier_available = True
            logger.info("Loaded optional injection classifier: %s", settings.injection_classifier_model)
        except Exception as exc:
            logger.warning(
                "Optional injection classifier unavailable (%s); continuing with heuristic rules.",
                type(exc).__name__,
            )
            self._classifier = None
            self._classifier_available = False

    @property
    def status(self) -> dict:
        self._ensure_classifier()
        return {
            "heuristics_enabled": True,
            "rule_count": len(HEURISTIC_RULES),
            "classifier_enabled_in_config": settings.enable_injection_classifier,
            "classifier_available": self._classifier_available,
            "classifier_model": settings.injection_classifier_model,
            "threshold": settings.injection_threshold,
        }

    def analyze(self, text: str) -> InjectionResult:
        threshold = settings.injection_threshold
        normalized = _normalize_text(text)

        triggered: List[InjectionRuleMatch] = []
        categories: List[str] = []
        raw_score = 0.0

        for rule in HEURISTIC_RULES:
            match = rule.pattern.search(normalized)
            if match:
                excerpt = match.group(0)[:120]
                triggered.append(
                    InjectionRuleMatch(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        description=rule.description,
                        weight=rule.weight,
                        matched_excerpt=excerpt,
                    )
                )
                if rule.category not in categories:
                    categories.append(rule.category)
                # Noisy-OR style combination so multiple signals reinforce cleanly without exceeding 1.0
                raw_score = 1.0 - (1.0 - raw_score) * (1.0 - rule.weight)

        dampened: List[str] = []
        if not triggered:
            for label, b_pat in _BENIGN_PATTERNS:
                if b_pat.search(normalized):
                    dampened.append(label)

        heuristic_score = round(min(1.0, raw_score), 3)

        classifier_score: Optional[float] = None
        classifier_used = False
        self._ensure_classifier()
        if self._classifier_available and self._classifier is not None:
            try:
                pred = self._classifier(normalized)[0]
                label = str(pred.get("label", "")).upper()
                conf = float(pred.get("score", 0.0))
                if any(k in label for k in ("INJECTION", "MALICIOUS", "LABEL_1")):
                    classifier_score = round(conf, 3)
                else:
                    classifier_score = round(1.0 - conf, 3)
                classifier_used = True
            except Exception as exc:
                logger.warning("Injection classifier inference failed (%s).", type(exc).__name__)

        if classifier_used and classifier_score is not None:
            # Take conservative blend favoring high-confidence detections from either layer
            combined = max(heuristic_score, 0.55 * heuristic_score + 0.45 * classifier_score)
        else:
            combined = heuristic_score

        combined_score = round(min(1.0, combined), 3)
        is_injection = combined_score >= threshold
        risk_level = _score_to_risk(combined_score, threshold)

        return InjectionResult(
            is_injection=is_injection,
            risk_level=risk_level,
            combined_score=combined_score,
            heuristic_score=heuristic_score,
            classifier_score=classifier_score,
            classifier_available=self._classifier_available,
            classifier_used=classifier_used,
            classifier_model=settings.injection_classifier_model if settings.enable_injection_classifier else None,
            threshold=threshold,
            triggered_rules=triggered,
            categories=categories,
            dampened_benign_signals=dampened,
        )


injection_detector = PromptInjectionDetector()
