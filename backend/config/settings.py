"""
PhishGuard AI — Configuration Settings
=======================================

Loads configuration from environment variables (via ``.env`` file or
system environment) with safe defaults for local development.

Security notes
--------------
- SECRET_KEY and API_AUTH_TOKEN **must** be changed from defaults in any
  non-development deployment.
- All TI API keys are loaded here and NEVER exposed to frontend clients.
- SSRF-protection IP ranges are defined here and enforced by the URL
  validator service.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

# ── Paths ─────────────────────────────────────────────────────

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
PROJECT_ROOT = BASE_DIR.parent                      # Project/
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"


# ── Helper ────────────────────────────────────────────────────

def _env(key: str, default: str = "") -> str:
    """Read an environment variable with a fallback default."""
    return os.environ.get(key, default)


def _env_bool(key: str, default: bool = False) -> bool:
    return _env(key, str(default)).lower() in ("true", "1", "yes")


def _env_int(key: str, default: int = 0) -> int:
    try:
        return int(_env(key, str(default)))
    except ValueError:
        return default


# ── Flask ─────────────────────────────────────────────────────

FLASK_ENV = _env("FLASK_ENV", "development")
FLASK_DEBUG = _env_bool("FLASK_DEBUG", True)
FLASK_HOST = _env("FLASK_HOST", "127.0.0.1")
FLASK_PORT = _env_int("FLASK_PORT", 5000)
SECRET_KEY = _env("SECRET_KEY", "change-me-to-a-random-secret")
API_AUTH_TOKEN = _env("API_AUTH_TOKEN", "change-me-to-a-random-token")


# ── Rate Limiting ─────────────────────────────────────────────

RATE_LIMIT_DEFAULT = _env("RATE_LIMIT_DEFAULT", "60/minute")
RATE_LIMIT_SCAN = _env("RATE_LIMIT_SCAN", "30/minute")
RATE_LIMIT_STORAGE_URI = _env("RATE_LIMIT_STORAGE_URI", "memory://")
RATE_LIMIT_ALLOW_MEMORY_FALLBACK = _env_bool("RATE_LIMIT_ALLOW_MEMORY_FALLBACK", False)
THREAT_CACHE_REDIS_URL = _env("THREAT_CACHE_REDIS_URL", "")
THREAT_CACHE_ALLOW_MEMORY_FALLBACK = _env_bool("THREAT_CACHE_ALLOW_MEMORY_FALLBACK", False)

PLACEHOLDER_SECRETS = {
    "",
    "change-me-to-a-random-secret",
    "change-me-to-a-random-token",
    "dev-secret-key",
    "test-secret",
    "test-token",
    "secret",
    "token",
}


def validate_production_config(
    secret_key: str,
    api_auth_token: str,
    rate_limit_storage_uri: str = "memory://",
    allow_memory_fallback: bool = False,
    threat_cache_redis_url: str = "",
    allow_cache_memory_fallback: bool = False,
) -> None:
    """
    Fail-fast validation for production deployments.
    Rejects missing, weak (< 24 chars), or development placeholder secrets,
    and requires Redis for rate limiting and ThreatCache unless explicit
    single-process fallback flags are set (multi-worker cache sharing is not
    guaranteed in fallback mode).
    """
    sk = (secret_key or "").strip()
    tok = (api_auth_token or "").strip()

    if sk.lower() in PLACEHOLDER_SECRETS or len(sk) < 24:
        raise RuntimeError(
            "Production startup blocked: SECRET_KEY is missing, weak (<24 chars), or uses a development placeholder."
        )
    if tok.lower() in PLACEHOLDER_SECRETS or len(tok) < 24:
        raise RuntimeError(
            "Production startup blocked: API_AUTH_TOKEN is missing, weak (<24 chars), or uses a development placeholder."
        )
    if (rate_limit_storage_uri or "").strip() == "memory://" and not allow_memory_fallback:
        raise RuntimeError(
            "Production startup blocked: RATE_LIMIT_STORAGE_URI must use Redis (e.g., redis://...) "
            "unless RATE_LIMIT_ALLOW_MEMORY_FALLBACK=true is explicitly set."
        )
    if (
        not (threat_cache_redis_url or "").strip().startswith(("redis://", "rediss://"))
        and not allow_cache_memory_fallback
    ):
        raise RuntimeError(
            "Production startup blocked: THREAT_CACHE_REDIS_URL must use redis:// or rediss:// "
            "unless THREAT_CACHE_ALLOW_MEMORY_FALLBACK=true is explicitly set "
            "(multi-worker cache sharing is not guaranteed in fallback mode)."
        )


# ── ML Model ─────────────────────────────────────────────────

MODEL_PATH = MODELS_DIR / _env("MODEL_PATH", "phishing_model.joblib")
MODEL_VERSION = _env("MODEL_VERSION", "rf-v1")


# ── Threat Intelligence API Keys (BACKEND-ONLY) ──────────────

GOOGLE_SAFE_BROWSING_API_KEY = _env("GOOGLE_SAFE_BROWSING_API_KEY")
VIRUSTOTAL_API_KEY = _env("VIRUSTOTAL_API_KEY")
URLHAUS_ENABLED = _env_bool("URLHAUS_ENABLED", True)


# ── Timeouts (seconds) ───────────────────────────────────────

DNS_LOOKUP_TIMEOUT = _env_int("DNS_LOOKUP_TIMEOUT", 5)
TLS_CONNECT_TIMEOUT = _env_int("TLS_CONNECT_TIMEOUT", 5)
RDAP_LOOKUP_TIMEOUT = _env_int("RDAP_LOOKUP_TIMEOUT", 10)
TI_EXTERNAL_TIMEOUT = _env_int("TI_EXTERNAL_TIMEOUT", 10)


# ── Database ──────────────────────────────────────────────────

DATABASE_URL = _env("DATABASE_URL", f"sqlite:///{BASE_DIR / 'phishguard.db'}")


# ── Logging ───────────────────────────────────────────────────

LOG_LEVEL = _env("LOG_LEVEL", "INFO")
LOG_FILE = _env("LOG_FILE", "phishguard.log")


# ── Privacy ───────────────────────────────────────────────────

SCAN_HISTORY_ENABLED = _env_bool("SCAN_HISTORY_ENABLED", True)
SCAN_HISTORY_RETENTION_DAYS = _env_int("SCAN_HISTORY_RETENTION_DAYS", 30)


# ── Runtime Reload / Credential Rotation Support ─────────────

def reload_settings(env_path: Optional[Path] = None, override_env: bool = True) -> None:
    """
    Reload configuration and credentials from ``os.environ`` (and optionally
    an updated ``.env`` file) so rotated secrets/keys take effect cleanly.
    """
    global FLASK_ENV, FLASK_DEBUG, FLASK_HOST, FLASK_PORT
    global SECRET_KEY, API_AUTH_TOKEN
    global RATE_LIMIT_DEFAULT, RATE_LIMIT_SCAN, RATE_LIMIT_STORAGE_URI, RATE_LIMIT_ALLOW_MEMORY_FALLBACK
    global THREAT_CACHE_REDIS_URL, THREAT_CACHE_ALLOW_MEMORY_FALLBACK
    global MODEL_PATH, MODEL_VERSION
    global GOOGLE_SAFE_BROWSING_API_KEY, VIRUSTOTAL_API_KEY, URLHAUS_ENABLED
    global DNS_LOOKUP_TIMEOUT, TLS_CONNECT_TIMEOUT, RDAP_LOOKUP_TIMEOUT, TI_EXTERNAL_TIMEOUT
    global DATABASE_URL, LOG_LEVEL, LOG_FILE
    global SCAN_HISTORY_ENABLED, SCAN_HISTORY_RETENTION_DAYS

    target_env = env_path or (PROJECT_ROOT / ".env")
    if Path(target_env).exists():
        load_dotenv(target_env, override=override_env)

    FLASK_ENV = _env("FLASK_ENV", "development")
    FLASK_DEBUG = _env_bool("FLASK_DEBUG", True)
    FLASK_HOST = _env("FLASK_HOST", "127.0.0.1")
    FLASK_PORT = _env_int("FLASK_PORT", 5000)
    SECRET_KEY = _env("SECRET_KEY", "change-me-to-a-random-secret")
    API_AUTH_TOKEN = _env("API_AUTH_TOKEN", "change-me-to-a-random-token")

    RATE_LIMIT_DEFAULT = _env("RATE_LIMIT_DEFAULT", "60/minute")
    RATE_LIMIT_SCAN = _env("RATE_LIMIT_SCAN", "30/minute")
    RATE_LIMIT_STORAGE_URI = _env("RATE_LIMIT_STORAGE_URI", "memory://")
    RATE_LIMIT_ALLOW_MEMORY_FALLBACK = _env_bool("RATE_LIMIT_ALLOW_MEMORY_FALLBACK", False)
    THREAT_CACHE_REDIS_URL = _env("THREAT_CACHE_REDIS_URL", "")
    THREAT_CACHE_ALLOW_MEMORY_FALLBACK = _env_bool("THREAT_CACHE_ALLOW_MEMORY_FALLBACK", False)

    MODEL_PATH = MODELS_DIR / _env("MODEL_PATH", "phishing_model.joblib")
    MODEL_VERSION = _env("MODEL_VERSION", "rf-v1")

    GOOGLE_SAFE_BROWSING_API_KEY = _env("GOOGLE_SAFE_BROWSING_API_KEY")
    VIRUSTOTAL_API_KEY = _env("VIRUSTOTAL_API_KEY")
    URLHAUS_ENABLED = _env_bool("URLHAUS_ENABLED", True)

    DNS_LOOKUP_TIMEOUT = _env_int("DNS_LOOKUP_TIMEOUT", 5)
    TLS_CONNECT_TIMEOUT = _env_int("TLS_CONNECT_TIMEOUT", 5)
    RDAP_LOOKUP_TIMEOUT = _env_int("RDAP_LOOKUP_TIMEOUT", 10)
    TI_EXTERNAL_TIMEOUT = _env_int("TI_EXTERNAL_TIMEOUT", 10)

    DATABASE_URL = _env("DATABASE_URL", f"sqlite:///{BASE_DIR / 'phishguard.db'}")
    LOG_LEVEL = _env("LOG_LEVEL", "INFO")
    LOG_FILE = _env("LOG_FILE", "phishguard.log")

    SCAN_HISTORY_ENABLED = _env_bool("SCAN_HISTORY_ENABLED", True)
    SCAN_HISTORY_RETENTION_DAYS = _env_int("SCAN_HISTORY_RETENTION_DAYS", 30)


# ── URL Validation & SSRF Protection ─────────────────────────

ALLOWED_URL_SCHEMES = {"http", "https"}
MAX_URL_LENGTH = 2048

# Private / reserved IPv4 and IPv6 networks whose resolved IPs must
# be rejected BEFORE any outbound connection (DNS, TLS, HTTP).
SSRF_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),          # "This" network
    ipaddress.ip_network("10.0.0.0/8"),          # RFC 1918 private
    ipaddress.ip_network("100.64.0.0/10"),       # Shared address space
    ipaddress.ip_network("127.0.0.0/8"),         # Loopback
    ipaddress.ip_network("169.254.0.0/16"),      # Link-local
    ipaddress.ip_network("172.16.0.0/12"),       # RFC 1918 private
    ipaddress.ip_network("192.0.0.0/24"),        # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),        # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),      # RFC 1918 private
    ipaddress.ip_network("198.18.0.0/15"),       # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),     # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),      # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),         # Multicast
    ipaddress.ip_network("240.0.0.0/4"),         # Reserved
    ipaddress.ip_network("255.255.255.255/32"),  # Broadcast
    ipaddress.ip_network("::1/128"),             # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),            # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
    ipaddress.ip_network("::ffff:0:0/96"),       # IPv4-mapped IPv6
]
