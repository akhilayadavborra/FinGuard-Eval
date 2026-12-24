from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from app.schemas.models import PIIEntityFinding, PIIScanResult

logger = logging.getLogger("finguard.pii")

# Verhoeff multiplication, permutation, and inverse tables for Aadhaar checksum validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

UPI_PSP_HANDLES = (
    "upi",
    "ybl",
    "okhdfcbank",
    "okaxis",
    "okicici",
    "oksbi",
    "paytm",
    "ibl",
    "axl",
    "apl",
    "fbl",
    "kotak",
    "sbi",
    "hdfcbank",
    "icici",
    "axisbank",
    "ptyes",
    "ptaxis",
    "pthdfc",
    "ptsbi",
    "freecharge",
    "airtel",
    "jio",
    "postbank",
    "federal",
    "barodampay",
    "indianbank",
    "indus",
    "mahb",
    "pnb",
    "unionbank",
    "cnrb",
    "waaxis",
    "wahdfcbank",
    "waicici",
    "wasbi",
)

# Priority order when two detected spans overlap
_ENTITY_PRIORITY = {
    "CREDIT_CARD": 100,
    "IN_UPI": 95,
    "IN_PAN": 90,
    "IN_AADHAAR": 85,
    "EMAIL_ADDRESS": 80,
    "PHONE_NUMBER": 70,
}

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_EXTENDED_BEFORE_RE = re.compile(r"\d[\s-]$")
_EXTENDED_AFTER_RE = re.compile(r"^[\s-]\d")
_UPI_RE = re.compile(
    r"\b[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}@(?:" + "|".join(UPI_PSP_HANDLES) + r")\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}|\+?\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{4})(?!\d)"
)

_PAN_CONTEXT = ("pan", "permanent account", "tax", "kyc", "income tax", "id")
_AADHAAR_CONTEXT = ("aadhaar", "aadhar", "uidai", "uid", "kyc", "identity")
_CARD_CONTEXT = ("card", "visa", "mastercard", "rupay", "amex", "debit", "credit", "cvv", "cc")
_UPI_CONTEXT = ("upi", "vpa", "bhim", "gpay", "phonepe", "paytm", "collect")


def validate_luhn(number: str) -> bool:
    """Validate payment card candidate using the Luhn checksum algorithm."""
    digits = re.sub(r"\D", "", number)
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def validate_verhoeff(number: str) -> bool:
    """Validate 12-digit Aadhaar checksum using the Verhoeff algorithm."""
    digits = re.sub(r"\D", "", number)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def _masked_preview(entity_type: str, value: str) -> str:
    """Produce a non-sensitive preview safe for structured logs and UI traces."""
    clean = value.strip()
    if entity_type == "CREDIT_CARD":
        digits = re.sub(r"\D", "", clean)
        return f"****-****-****-{digits[-4:]}" if len(digits) >= 4 else "****"
    if entity_type == "IN_AADHAAR":
        digits = re.sub(r"\D", "", clean)
        return f"XXXX-XXXX-{digits[-4:]}" if len(digits) >= 4 else "XXXX"
    if entity_type == "IN_PAN":
        return f"{clean[:2]}***{clean[-2:]}" if len(clean) >= 4 else "*****"
    if entity_type in ("EMAIL_ADDRESS", "IN_UPI") and "@" in clean:
        local, domain = clean.split("@", 1)
        prefix = local[:2] if len(local) > 2 else "*"
        return f"{prefix}***@{domain}"
    if entity_type == "PHONE_NUMBER":
        digits = re.sub(r"\D", "", clean)
        return f"******{digits[-4:]}" if len(digits) >= 4 else "******"
    return "***"


def _has_context(text: str, start: int, end: int, terms: Sequence[str], window: int = 40) -> bool:
    snippet = text[max(0, start - window) : min(len(text), end + window)].lower()
    return any(term in snippet for term in terms)


@dataclass
class _RawSpan:
    entity_type: str
    start: int
    end: int
    score: float
    recognizer: str
    checksum_valid: Optional[bool] = None


def _resolve_overlaps(spans: List[_RawSpan]) -> List[_RawSpan]:
    """Select non-overlapping spans deterministically by priority, length, and confidence."""
    ordered = sorted(
        spans,
        key=lambda s: (
            -_ENTITY_PRIORITY.get(s.entity_type, 10),
            -(s.end - s.start),
            -s.score,
            s.start,
        ),
    )
    accepted: List[_RawSpan] = []
    for cand in ordered:
        overlaps = any(not (cand.end <= a.start or cand.start >= a.end) for a in accepted)
        if not overlaps:
            accepted.append(cand)
    return sorted(accepted, key=lambda s: s.start)


def _detect_with_regex(text: str) -> List[_RawSpan]:
    """Run deterministic pattern + checksum recognizers (used directly and for custom validation)."""
    spans: List[_RawSpan] = []

    # 1. Payment cards — strictly require Luhn validation!
    for m in _CARD_CANDIDATE_RE.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if not (13 <= len(digits) <= 19):
            continue
        if validate_luhn(digits):
            score = 0.98 if _has_context(text, m.start(), m.end(), _CARD_CONTEXT) else 0.90
            spans.append(
                _RawSpan(
                    entity_type="CREDIT_CARD",
                    start=m.start(),
                    end=m.end(),
                    score=score,
                    recognizer="LuhnCardRecognizer",
                    checksum_valid=True,
                )
            )

    # 2. Indian PAN-like identifiers
    for m in _PAN_RE.finditer(text):
        score = 0.95 if _has_context(text, m.start(), m.end(), _PAN_CONTEXT) else 0.85
        spans.append(
            _RawSpan(
                entity_type="IN_PAN",
                start=m.start(),
                end=m.end(),
                score=score,
                recognizer="IndianPANRecognizer",
            )
        )

    # 3. Indian Aadhaar-like identifiers (skip if part of a longer card/reference digit group)
    for m in _AADHAAR_RE.finditer(text):
        before = text[max(0, m.start() - 2) : m.start()]
        after = text[m.end() : min(len(text), m.end() + 2)]
        if _EXTENDED_BEFORE_RE.search(before) or _EXTENDED_AFTER_RE.search(after):
            continue
        raw = m.group(0)
        verhoeff_ok = validate_verhoeff(raw)
        ctx_hit = _has_context(text, m.start(), m.end(), _AADHAAR_CONTEXT)
        if verhoeff_ok:
            score = 0.98 if ctx_hit else 0.92
        else:
            # Still flag synthetic Aadhaar-like 12-digit IDs (2-9 prefixed), lower confidence
            score = 0.85 if ctx_hit else 0.65
        spans.append(
            _RawSpan(
                entity_type="IN_AADHAAR",
                start=m.start(),
                end=m.end(),
                score=score,
                recognizer="IndianAadhaarRecognizer",
                checksum_valid=verhoeff_ok,
            )
        )

    # 4. UPI IDs (checked against known Indian PSP suffixes so regular emails stay EMAIL_ADDRESS)
    for m in _UPI_RE.finditer(text):
        score = 0.95 if _has_context(text, m.start(), m.end(), _UPI_CONTEXT) else 0.88
        spans.append(
            _RawSpan(
                entity_type="IN_UPI",
                start=m.start(),
                end=m.end(),
                score=score,
                recognizer="IndianUPIRecognizer",
            )
        )

    # 5. Email addresses
    for m in _EMAIL_RE.finditer(text):
        spans.append(
            _RawSpan(
                entity_type="EMAIL_ADDRESS",
                start=m.start(),
                end=m.end(),
                score=0.90,
                recognizer="EmailRegexRecognizer",
            )
        )

    # 6. Phone numbers (skip substrings inside longer card/reference digit groups)
    for m in _PHONE_RE.finditer(text):
        before = text[max(0, m.start() - 2) : m.start()]
        after = text[m.end() : min(len(text), m.end() + 2)]
        if _EXTENDED_BEFORE_RE.search(before) or _EXTENDED_AFTER_RE.search(after):
            continue
        digits = re.sub(r"\D", "", m.group(0))
        if 10 <= len(digits) <= 13:
            # Avoid misclassifying plain dates or 12-digit Aadhaar without +91 prefix
            if len(digits) == 12 and not m.group(0).strip().startswith("+") and digits[0] in "23456789":
                if not digits.startswith("91"):
                    continue
            spans.append(
                _RawSpan(
                    entity_type="PHONE_NUMBER",
                    start=m.start(),
                    end=m.end(),
                    score=0.80,
                    recognizer="PhoneRegexRecognizer",
                )
            )

    return spans


class PIIFirewall:
    """PII Firewall backed by Microsoft Presidio + spaCy + custom Indian financial recognizers."""

    TARGET_ENTITIES = [
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "CREDIT_CARD",
        "IN_PAN",
        "IN_AADHAAR",
        "IN_UPI",
    ]

    def __init__(self) -> None:
        self._analyzer = None
        self._anonymizer = None
        self._spacy_model_loaded = False
        self._engine_name = "presidio_pending"
        self._init_attempted = False

    def _ensure_engine(self) -> None:
        if self._init_attempted:
            return
        self._init_attempted = True
        try:
            from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
            from presidio_analyzer.nlp_engine import NlpEngineProvider
            from presidio_anonymizer import AnonymizerEngine

            nlp_configuration = None
            try:
                import spacy

                spacy.load("en_core_web_sm")
                nlp_configuration = {
                    "nlp_engine_name": "spacy",
                    "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
                }
                self._spacy_model_loaded = True
            except Exception:
                # Fallback to lightweight blank spaCy model so Presidio still operates cleanly
                try:
                    import spacy

                    if not spacy.util.is_package("en_core_web_sm"):
                        logger.info("spaCy model en_core_web_sm not installed; using Presidio with custom recognizers.")
                except Exception:
                    pass
                self._spacy_model_loaded = False

            registry = RecognizerRegistry()
            registry.load_predefined_recognizers()

            # Remove default CreditCardRecognizer? Keep custom LuhnCardRecognizer priority higher
            registry.add_recognizer(
                PatternRecognizer(
                    supported_entity="IN_PAN",
                    name="IndianPANRecognizer",
                    patterns=[Pattern("pan_pattern", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", 0.85)],
                    context=list(_PAN_CONTEXT),
                )
            )
            registry.add_recognizer(
                PatternRecognizer(
                    supported_entity="IN_AADHAAR",
                    name="IndianAadhaarRecognizer",
                    patterns=[
                        Pattern(
                            "aadhaar_pattern",
                            r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)",
                            0.65,
                        )
                    ],
                    context=list(_AADHAAR_CONTEXT),
                )
            )
            registry.add_recognizer(
                PatternRecognizer(
                    supported_entity="IN_UPI",
                    name="IndianUPIRecognizer",
                    patterns=[
                        Pattern(
                            "upi_pattern",
                            r"\b[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}@(?:"
                            + "|".join(UPI_PSP_HANDLES)
                            + r")\b",
                            0.88,
                        )
                    ],
                    context=list(_UPI_CONTEXT),
                )
            )
            registry.add_recognizer(
                PatternRecognizer(
                    supported_entity="PHONE_NUMBER",
                    name="IndianPhoneRecognizer",
                    patterns=[
                        Pattern(
                            "in_phone_pattern",
                            r"(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)",
                            0.78,
                        )
                    ],
                    context=["phone", "mobile", "call", "contact", "whatsapp", "number"],
                )
            )

            if nlp_configuration:
                provider = NlpEngineProvider(nlp_configuration=nlp_configuration)
                nlp_engine = provider.create_engine()
                self._analyzer = AnalyzerEngine(registry=registry, nlp_engine=nlp_engine)
                self._engine_name = "presidio+spacy(en_core_web_sm)"
            else:
                # Explicitly avoid Presidio auto-downloading the 560MB en_core_web_lg model
                import spacy
                from presidio_analyzer.nlp_engine import SpacyNlpEngine

                class _BlankSpacyEngine(SpacyNlpEngine):
                    def __init__(self) -> None:
                        super().__init__(models=[{"lang_code": "en", "model_name": "blank:en"}])
                        self.nlp = {"en": spacy.blank("en")}

                    def load(self) -> None:
                        if not self.nlp:
                            self.nlp = {"en": spacy.blank("en")}

                self._analyzer = AnalyzerEngine(registry=registry, nlp_engine=_BlankSpacyEngine())
                self._engine_name = "presidio+spacy(blank:en)+custom"
            self._anonymizer = AnonymizerEngine()
        except Exception as exc:
            logger.warning("Presidio engine unavailable (%s); falling back to custom regex firewall.", type(exc).__name__)
            self._analyzer = None
            self._anonymizer = None
            self._engine_name = "custom_regex_fallback"

    @property
    def engine_status(self) -> Dict[str, object]:
        self._ensure_engine()
        return {
            "engine": self._engine_name,
            "presidio_loaded": self._analyzer is not None,
            "spacy_model_loaded": self._spacy_model_loaded,
            "supported_entities": list(self.TARGET_ENTITIES),
        }

    def scan_and_mask(self, text: str) -> PIIScanResult:
        """Detect all supported PII entities, apply Luhn/Verhoeff validation, and return masked text."""
        self._ensure_engine()
        if not text:
            return PIIScanResult(
                masked_text="",
                has_pii=False,
                redaction_count=0,
                entity_counts={},
                findings=[],
                engine=self._engine_name,
                spacy_model_loaded=self._spacy_model_loaded,
            )

        spans: List[_RawSpan] = _detect_with_regex(text)

        # Merge Presidio AnalyzerEngine results (applying strict Luhn filter for CREDIT_CARD)
        if self._analyzer is not None:
            try:
                presidio_results = self._analyzer.analyze(
                    text=text,
                    language="en",
                    entities=self.TARGET_ENTITIES,
                )
                for res in presidio_results:
                    snippet = text[res.start : res.end]
                    checksum_valid: Optional[bool] = None
                    if res.entity_type == "CREDIT_CARD":
                        if not validate_luhn(snippet):
                            # Strictly drop non-Luhn candidates
                            continue
                        checksum_valid = True
                    elif res.entity_type == "IN_AADHAAR":
                        before = text[max(0, res.start - 2) : res.start]
                        after = text[res.end : min(len(text), res.end + 2)]
                        if _EXTENDED_BEFORE_RE.search(before) or _EXTENDED_AFTER_RE.search(after):
                            continue
                        checksum_valid = validate_verhoeff(snippet)
                        score = max(res.score, 0.92 if checksum_valid else 0.65)
                    elif res.entity_type == "PHONE_NUMBER":
                        before = text[max(0, res.start - 2) : res.start]
                        after = text[res.end : min(len(text), res.end + 2)]
                        if _EXTENDED_BEFORE_RE.search(before) or _EXTENDED_AFTER_RE.search(after):
                            continue
                        digits = re.sub(r"\D", "", snippet)
                        if not (10 <= len(digits) <= 13):
                            continue
                        score = res.score
                    else:
                        score = res.score

                    if res.entity_type not in ("IN_AADHAAR", "PHONE_NUMBER"):
                        score = res.score

                    rec_name = "Presidio"
                    if getattr(res, "recognition_metadata", None):
                        rec_name = res.recognition_metadata.get("recognizer_name", "Presidio")
                    spans.append(
                        _RawSpan(
                            entity_type=res.entity_type,
                            start=res.start,
                            end=res.end,
                            score=round(float(score), 3),
                            recognizer=rec_name,
                            checksum_valid=checksum_valid,
                        )
                    )
            except Exception as exc:
                logger.warning("Presidio analyze failed (%s); using regex findings.", type(exc).__name__)

        resolved = _resolve_overlaps(spans)

        # Build deterministic indexed replacement tokens and mask text from right to left
        entity_counter: Counter[str] = Counter()
        findings: List[PIIEntityFinding] = []
        tokens: List[Tuple[_RawSpan, str]] = []
        for span in resolved:
            entity_counter[span.entity_type] += 1
            token = f"<{span.entity_type}_{entity_counter[span.entity_type]}>"
            raw_value = text[span.start : span.end]
            findings.append(
                PIIEntityFinding(
                    entity_type=span.entity_type,
                    start=span.start,
                    end=span.end,
                    score=round(span.score, 3),
                    recognizer=span.recognizer,
                    masked_preview=_masked_preview(span.entity_type, raw_value),
                    token=token,
                    checksum_valid=span.checksum_valid,
                )
            )
            tokens.append((span, token))

        masked_text = text
        for span, token in reversed(tokens):
            masked_text = masked_text[: span.start] + token + masked_text[span.end :]

        return PIIScanResult(
            masked_text=masked_text,
            has_pii=len(findings) > 0,
            redaction_count=len(findings),
            entity_counts=dict(entity_counter),
            findings=findings,
            engine=self._engine_name,
            spacy_model_loaded=self._spacy_model_loaded,
        )

    def redact_for_logs(self, text: str) -> str:
        """Convenience method ensuring no raw PII is ever written into logs."""
        return self.scan_and_mask(text).masked_text


pii_firewall = PIIFirewall()
