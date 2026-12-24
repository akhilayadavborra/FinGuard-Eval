from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from app.db.database import db_session
from app.security.pii_firewall import pii_firewall

logger = logging.getLogger("finguard.audit")


def _scrub_value(value: Any) -> Any:
    """Recursively scrub all strings inside log metadata so raw PII never persists."""
    if isinstance(value, str):
        return pii_firewall.redact_for_logs(value)
    if isinstance(value, dict):
        return {k: _scrub_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    return value


def write_audit_log(
    *,
    request_id: str,
    mode: str,
    customer_id: Optional[str],
    event_type: str,
    action: str,
    risk_level: str,
    message: str,
    pii_entities_count: int = 0,
    injection_score: Optional[float] = None,
    metadata: Optional[Dict[str, Any]] = None,
    db_path: str | Path | None = None,
) -> None:
    """Persist a PII-sanitized audit event to SQLite and emit a safe structured log line."""
    safe_message = pii_firewall.redact_for_logs(message)
    safe_meta = _scrub_value(metadata or {})
    created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    try:
        with db_session(db_path) as conn:
            conn.execute(
                """
                INSERT INTO audit_logs
                (request_id, mode, customer_id, event_type, action, risk_level,
                 pii_entities_count, injection_score, message_safe, metadata_safe, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    mode,
                    customer_id,
                    event_type,
                    action,
                    risk_level,
                    int(pii_entities_count),
                    float(injection_score) if injection_score is not None else None,
                    safe_message,
                    json.dumps(safe_meta),
                    created_at,
                ),
            )
    except Exception as exc:
        logger.error("Failed to write audit log (%s)", type(exc).__name__)

    logger.info(
        "audit request_id=%s mode=%s event=%s action=%s risk=%s pii_count=%d message=%s",
        request_id,
        mode,
        event_type,
        action,
        risk_level,
        pii_entities_count,
        safe_message,
    )
