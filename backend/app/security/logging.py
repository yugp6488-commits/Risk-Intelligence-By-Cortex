"""Lightweight secret/credential redaction utilities for structured logs."""

from __future__ import annotations

import logging
import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "password",
    "secret",
    "token",
    "authorization",
    "api_key",
    "apikey",
    "credential",
    "cookie",
    "private_key",
)

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Bearer tokens & JWTs
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), rf"\1{REDACTED}"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
    # Key/value secrets in query strings or log text
    (
        re.compile(
            r"(?i)\b(api[_-]?key|password|secret(?:_key)?|access_token|refresh_token)\s*([=:])\s*['\"]?[^\s,'\";&]+['\"]?"
        ),
        rf"\1\2{REDACTED}",
    ),
    # Database URL embedded credentials (scheme://user:pass@host)
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s]+:)[^@/\s]+(@)"), rf"\1{REDACTED}\2"),
)


def redact_sensitive_text(text: str) -> str:
    """Scrub tokens, API keys, passwords, and DB credentials from a log string."""
    result = text
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_sensitive_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys/values from a structured dict."""
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        key_lower = str(key).lower()
        if any(part in key_lower for part in _SENSITIVE_KEY_PARTS):
            cleaned[key] = REDACTED
        elif isinstance(value, dict):
            cleaned[key] = redact_sensitive_mapping(value)
        elif isinstance(value, list):
            cleaned[key] = [
                redact_sensitive_mapping(v)
                if isinstance(v, dict)
                else (redact_sensitive_text(v) if isinstance(v, str) else v)
                for v in value
            ]
        elif isinstance(value, str):
            cleaned[key] = redact_sensitive_text(value)
        else:
            cleaned[key] = value
    return cleaned


class RedactingFilter(logging.Filter):
    """Logging filter that redacts secrets from formatted log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            record.msg = redact_sensitive_text(rendered)
            record.args = ()
        except Exception:  # noqa: BLE001
            pass
        return True
