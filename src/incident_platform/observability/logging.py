"""Structured JSON logging with mandatory credential/secret redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+", re.IGNORECASE),
        "https://hooks.slack.com/services/[REDACTED]",
    ),
    (
        re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r'(["\']?(?:token|secret|password|api_key|webhook_url|authorization)["\']?\s*[:=]\s*["\'])[^"\']+(["\'])',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(r"((?:token|secret|password|api_key)\s*[:=]\s*)[^\s,;'\"]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(postgres(?:ql)?://[^:\s/@]+:)[^@\s/]+(@)", re.IGNORECASE),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(
            r"\b(?:sha256\$[0-9a-f]{16,}|pbkdf2_sha256\$\d+\$[A-Za-z0-9+/=._-]+\$[0-9a-f]{16,})\b",
            re.IGNORECASE,
        ),
        "[REDACTED_TOKEN_HASH]",
    ),
]


def redact_secrets(value: Any) -> Any:
    """Recursively mask sensitive credentials inside strings, lists, and dicts."""
    if isinstance(value, str):
        masked = value
        for pattern, replacement in _SECRET_PATTERNS:
            masked = pattern.sub(replacement, masked)
        return masked
    if isinstance(value, dict):
        redacted_dict: dict[Any, Any] = {}
        for key, item in value.items():
            key_lower = str(key).lower()
            if any(
                sensitive in key_lower
                for sensitive in ("token", "secret", "password", "webhook_url", "authorization")
            ):
                redacted_dict[key] = "[REDACTED]"
            else:
                redacted_dict[key] = redact_secrets(item)
        return redacted_dict
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


class SecretRedactionFilter(logging.Filter):
    """Logging filter that strips secrets from messages and extra fields."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(redact_secrets(arg) for arg in record.args)
            elif isinstance(record.args, dict):
                record.args = redact_secrets(record.args)
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            record.extra_fields = redact_secrets(extra_fields)
        return True


class JsonFormatter(logging.Formatter):
    """Formats log records as single-line UTC JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload.update(redact_secrets(extra_fields))
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure root/application logging safely and suppress noisy HTTP URL logs."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(SecretRedactionFilter())

    app_logger = logging.getLogger("incident_platform")
    app_logger.setLevel(level.upper())
    app_logger.handlers.clear()
    app_logger.addHandler(handler)
    app_logger.propagate = False

    # Prevent httpx/httpcore from logging Slack webhook URLs or Bearer headers at INFO
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    return app_logger


def log_event(logger: logging.Logger, level: str, message: str, **fields: Any) -> None:
    """Emit structured log record with extra JSON metadata."""
    getattr(logger, level.lower())(message, extra={"extra_fields": fields})
