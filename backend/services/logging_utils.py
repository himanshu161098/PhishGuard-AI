"""
PhishGuard AI — Secret-Redacting Logging Configuration
======================================================

Configures structured application logging while redacting API keys, tokens,
Authorization Bearer headers, and Redis credentials from all log records.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
from typing import Iterable

from config import settings

SENSITIVE_ENV_VARS = (
    "SECRET_KEY",
    "API_AUTH_TOKEN",
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "URLHAUS_AUTH_KEY",
    "ADMIN_PASSWORD_HASH",
    "REDIS_PASSWORD",
)

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE)
_HEADER_KEY_RE = re.compile(
    r"((?:X-Goog-Api-Key|Auth-Key|x-apikey)\s*[:=]\s*)['\"]?[A-Za-z0-9._\-]{8,}['\"]?",
    re.IGNORECASE,
)
_QUERY_KEY_RE = re.compile(r"([?&](?:key|api_key|token)=)[^&\s]+", re.IGNORECASE)
_REDIS_CRED_RE = re.compile(r"(rediss?://)[^/@\s]+@", re.IGNORECASE)
_AIZA_RE = re.compile(r"AIza[0-9A-Za-z\-_]{20,}")


def redact_sensitive_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub secret values, auth headers, and Redis URL passwords from *text*."""
    out = _BEARER_RE.sub(r"\1[REDACTED]", text)
    out = _HEADER_KEY_RE.sub(r"\1[REDACTED]", out)
    out = _QUERY_KEY_RE.sub(r"\1[REDACTED]", out)
    out = _REDIS_CRED_RE.sub(r"\1[REDACTED]@", out)
    out = _AIZA_RE.sub("[REDACTED_GOOGLE_KEY]", out)

    candidates: list[str] = list(extra_secrets)
    for key_name in SENSITIVE_ENV_VARS:
        val = (os.environ.get(key_name) or getattr(settings, key_name, "") or "").strip()
        if len(val) >= 8:
            candidates.append(val)

    for sec in candidates:
        if sec and sec in out:
            out = out.replace(sec, "[REDACTED]")
    return out


class SecretRedactionFilter(logging.Filter):
    """Logging filter that prevents credential leakage in emitted log lines."""

    def __init__(self, extra_secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._extra = [s for s in extra_secrets if s and len(s) >= 8]

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = redact_sensitive_text(rendered, self._extra)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
        except Exception:
            pass
        return True


def configure_logging(app) -> None:
    """Attach SecretRedactionFilter and rotating file logging (non-TESTING)."""
    extra = [
        str(app.config.get("SECRET_KEY") or ""),
        str(app.config.get("API_AUTH_TOKEN") or ""),
        str(app.config.get("ADMIN_PASSWORD_HASH") or ""),
    ]
    redact_filter = SecretRedactionFilter(extra_secrets=extra)

    level_name = str(app.config.get("LOG_LEVEL", settings.LOG_LEVEL) or "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)

    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    for h in root_logger.handlers:
        if not any(isinstance(f, SecretRedactionFilter) for f in h.filters):
            h.addFilter(redact_filter)

    if app.config.get("TESTING"):
        return

    log_file = Path(str(app.config.get("LOG_FILE", settings.LOG_FILE) or "phishguard.log"))
    if not log_file.is_absolute():
        log_file = settings.BASE_DIR / log_file
    log_file.parent.mkdir(parents=True, exist_ok=True)

    existing_paths = {
        getattr(h, "baseFilename", None)
        for h in app.logger.handlers
    }
    if str(log_file.resolve()) not in existing_paths:
        handler = RotatingFileHandler(
            str(log_file),
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setLevel(level)
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        handler.addFilter(redact_filter)
        app.logger.addHandler(handler)
        root_logger.addHandler(handler)
