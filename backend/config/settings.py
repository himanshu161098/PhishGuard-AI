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
from urllib.parse import urlparse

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
REDIS_SSL_CA_CERTS = _env("REDIS_SSL_CA_CERTS", "")

TRUST_PROXY_COUNT = _env_int("TRUST_PROXY_COUNT", 0)
CORS_ALLOWED_ORIGINS = _env("CORS_ALLOWED_ORIGINS", "")
ADMIN_USERNAME = _env("ADMIN_USERNAME")
ADMIN_PASSWORD_HASH = _env("ADMIN_PASSWORD_HASH")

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


LOOPBACK_REDIS_HOSTS = {"127.0.0.1", "localhost", "::1"}


def validate_redis_url(uri: str, env_name: str, allow_memory_fallback: bool = False) -> None:
    """
    Enforce TLS (`rediss://`) for non-loopback production Redis endpoints.
    Plaintext `redis://` is permitted only for loopback hosts (`127.0.0.1`,
    `localhost`, `::1`), and `memory://` only when explicit fallback is enabled.
    """
    cleaned = (uri or "").strip()
    if not cleaned:
        if allow_memory_fallback:
            return
        raise RuntimeError(
            f"Production startup blocked: {env_name} must use rediss:// (TLS) for remote Redis "
            "or redis:// on localhost unless memory fallback is explicitly enabled."
        )

    if cleaned == "memory://":
        if allow_memory_fallback:
            return
        raise RuntimeError(
            f"Production startup blocked: {env_name} cannot use memory:// without explicit fallback."
        )

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().strip("[]")

    if scheme == "rediss":
        if not host:
            raise RuntimeError(f"Production startup blocked: {env_name} has an invalid rediss:// host.")
        return

    if scheme == "redis":
        if host in LOOPBACK_REDIS_HOSTS:
            return
        raise RuntimeError(
            f"Production startup blocked: {env_name} must use rediss:// (TLS) for non-loopback Redis hosts."
        )

    raise RuntimeError(
        f"Production startup blocked: {env_name} uses unsupported URI scheme '{scheme or 'empty'}'; "
        "use rediss:// (or redis:// on loopback)."
    )


def parse_production_cors_origins(raw_origins: str) -> list[str]:
    """
    Parse comma-separated HTTPS origins allowed in production.
    Plaintext http:// origins are rejected for credentialed production CORS.
    """
    origins: list[str] = []
    for item in (raw_origins or "").split(","):
        origin = item.strip().rstrip("/")
        if not origin:
            continue
        parsed = urlparse(origin)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise RuntimeError(
                "Production startup blocked: CORS_ALLOWED_ORIGINS entries must use https://."
            )
        origins.append(origin)
    return origins


def validate_redis_ca_cert_file(ca_path: str) -> str:
    """
    Validate an optional custom PEM CA bundle path for ``rediss://`` TLS.
    Returns the normalized path (or ``""`` when unset) and raises RuntimeError
    if a configured path does not exist, is unreadable, or lacks a PEM cert.
    """
    cleaned = (ca_path or "").strip()
    if not cleaned:
        return ""

    p = Path(cleaned)
    if not p.is_file():
        raise RuntimeError(
            f"Production startup blocked: REDIS_SSL_CA_CERTS path does not exist or is not a file: {cleaned}"
        )
    if not os.access(p, os.R_OK):
        raise RuntimeError(
            f"Production startup blocked: REDIS_SSL_CA_CERTS file is not readable: {cleaned}"
        )
    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise RuntimeError(
            f"Production startup blocked: unable to read REDIS_SSL_CA_CERTS file ({type(exc).__name__})."
        ) from exc

    if "-----BEGIN CERTIFICATE-----" not in content:
        raise RuntimeError(
            f"Production startup blocked: REDIS_SSL_CA_CERTS does not contain a PEM certificate: {cleaned}"
        )
    return cleaned


def build_redis_tls_kwargs(uri: str, ssl_ca_certs: str = "") -> dict[str, str]:
    """
    Build explicit TLS keyword arguments for ``redis-py`` / ``limits`` when
    connecting via ``rediss://``. Certificate verification always remains required.
    """
    cleaned_uri = (uri or "").strip().lower()
    if not cleaned_uri.startswith("rediss://"):
        return {}

    kwargs: dict[str, str] = {"ssl_cert_reqs": "required"}
    cleaned_ca = (ssl_ca_certs or "").strip()
    if cleaned_ca:
        kwargs["ssl_ca_certs"] = cleaned_ca
    return kwargs


def validate_production_config(
    secret_key: str,
    api_auth_token: str,
    rate_limit_storage_uri: str = "memory://",
    allow_memory_fallback: bool = False,
    threat_cache_redis_url: str = "",
    allow_cache_memory_fallback: bool = False,
    flask_debug: bool = False,
    cors_allowed_origins: str = "",
    redis_ssl_ca_certs: str = "",
) -> None:
    """
    Fail-fast validation for production deployments.
    Rejects debug mode, missing/weak/placeholder secrets, plaintext remote
    Redis URIs, non-HTTPS CORS origins, invalid Redis CA paths, and missing
    Redis unless explicit single-process fallback flags are set.
    """
    if flask_debug:
        raise RuntimeError(
            "Production startup blocked: FLASK_DEBUG must be disabled (0/false) in production."
        )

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

    validate_redis_url(
        rate_limit_storage_uri,
        "RATE_LIMIT_STORAGE_URI",
        allow_memory_fallback=allow_memory_fallback,
    )
    validate_redis_url(
        threat_cache_redis_url,
        "THREAT_CACHE_REDIS_URL",
        allow_memory_fallback=allow_cache_memory_fallback,
    )
    validate_redis_ca_cert_file(redis_ssl_ca_certs)
    parse_production_cors_origins(cors_allowed_origins)


# ── ML Model ─────────────────────────────────────────────────

MODEL_PATH = MODELS_DIR / _env("MODEL_PATH", "phishing_model.joblib")
MODEL_VERSION = _env("MODEL_VERSION", "rf-v1")


# ── Threat Intelligence API Keys (BACKEND-ONLY) ──────────────

GOOGLE_SAFE_BROWSING_API_KEY = _env("GOOGLE_SAFE_BROWSING_API_KEY")
VIRUSTOTAL_API_KEY = _env("VIRUSTOTAL_API_KEY")
URLHAUS_ENABLED = _env_bool("URLHAUS_ENABLED", True)
URLHAUS_AUTH_KEY = _env("URLHAUS_AUTH_KEY")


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
    global THREAT_CACHE_REDIS_URL, THREAT_CACHE_ALLOW_MEMORY_FALLBACK, REDIS_SSL_CA_CERTS
    global TRUST_PROXY_COUNT, CORS_ALLOWED_ORIGINS, ADMIN_USERNAME, ADMIN_PASSWORD_HASH
    global MODEL_PATH, MODEL_VERSION
    global GOOGLE_SAFE_BROWSING_API_KEY, VIRUSTOTAL_API_KEY, URLHAUS_ENABLED, URLHAUS_AUTH_KEY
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
    REDIS_SSL_CA_CERTS = _env("REDIS_SSL_CA_CERTS", "")
    TRUST_PROXY_COUNT = _env_int("TRUST_PROXY_COUNT", 0)
    CORS_ALLOWED_ORIGINS = _env("CORS_ALLOWED_ORIGINS", "")
    ADMIN_USERNAME = _env("ADMIN_USERNAME")
    ADMIN_PASSWORD_HASH = _env("ADMIN_PASSWORD_HASH")

    MODEL_PATH = MODELS_DIR / _env("MODEL_PATH", "phishing_model.joblib")
    MODEL_VERSION = _env("MODEL_VERSION", "rf-v1")

    GOOGLE_SAFE_BROWSING_API_KEY = _env("GOOGLE_SAFE_BROWSING_API_KEY")
    VIRUSTOTAL_API_KEY = _env("VIRUSTOTAL_API_KEY")
    URLHAUS_ENABLED = _env_bool("URLHAUS_ENABLED", True)
    URLHAUS_AUTH_KEY = _env("URLHAUS_AUTH_KEY")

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
