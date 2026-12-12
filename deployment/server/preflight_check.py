"""
PhishGuard AI — Production / Staging Pre-Flight Configuration Validator
======================================================================

Validates environment configuration, secret hygiene, Redis variable contracts,
Redis TLS and custom CA settings, admin login setup, proxy configuration, ML
artifact availability, and Docker Compose / Nginx upstream consistency without
ever printing secret values.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
DEFAULT_SERVER_DIR = PROJECT_ROOT / "deployment" / "server"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import settings  # noqa: E402


def _parse_compose_services_ports(compose_text: str) -> dict[str, bool]:
    """
    Detect whether any service inside ``docker-compose.staging.yml`` declares
    ``ports:``. Uses PyYAML when available and falls back to indentation scan
    so stdlib-only environments work identically.
    """
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(compose_text)
        if isinstance(loaded, dict) and isinstance(loaded.get("services"), dict):
            return {
                name: bool(isinstance(svc, dict) and svc.get("ports"))
                for name, svc in loaded["services"].items()
            }
    except Exception:
        pass

    has_ports: dict[str, bool] = {}
    in_services = False
    current_service: Optional[str] = None
    for raw_line in compose_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_services = stripped == "services:"
            current_service = None
            continue
        if in_services and indent == 2 and stripped.endswith(":"):
            current_service = stripped[:-1].strip()
            has_ports[current_service] = False
        elif in_services and current_service and indent == 4 and stripped.startswith("ports:"):
            has_ports[current_service] = True
    return has_ports


def _get_service_block(compose_text: str, service_name: str) -> str:
    """Extract raw YAML text belonging only to *service_name* under ``services:``."""
    lines: list[str] = []
    in_services = False
    in_target = False
    for raw_line in compose_text.splitlines():
        stripped = raw_line.strip()
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if stripped and not stripped.startswith("#"):
            if indent == 0:
                in_services = stripped == "services:"
                if in_target:
                    break
            elif in_services and indent == 2 and stripped.endswith(":"):
                current = stripped[:-1].strip()
                if in_target:
                    break
                in_target = current == service_name
        if in_target:
            lines.append(raw_line)
    return "\n".join(lines)


def _validate_nginx_file(
    conf_path: Path,
    expected_server: str,
    forbidden_server: str,
    label: str,
) -> tuple[bool, list[str]]:
    """Statically validate brace balance, security directives, and active upstream target."""
    if not conf_path.is_file():
        return False, [f"FAIL: {label} not found at {conf_path.name}."]

    raw_text = conf_path.read_text(encoding="utf-8", errors="replace")
    active_lines = [
        line.split("#", 1)[0]
        for line in raw_text.splitlines()
    ]
    text = "\n".join(active_lines)

    if text.count("{") == 0 or text.count("{") != text.count("}"):
        return False, [f"FAIL: {label} has unbalanced '{{}}' braces."]

    required_directives = (
        "TLSv1.2 TLSv1.3",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "proxy_pass",
    )
    missing = [d for d in required_directives if d not in text]
    if missing:
        return False, [f"FAIL: {label} missing required directives: {', '.join(missing)}."]

    if expected_server not in text:
        return False, [f"FAIL: {label} does not target expected upstream '{expected_server}'."]
    if forbidden_server in text:
        return False, [
            f"FAIL: {label} references mismatched topology upstream '{forbidden_server}'."
        ]

    return True, [f"PASS: {label} static syntax and upstream ({expected_server}) verified."]


def validate_staging_artifacts(
    server_dir: Path,
    verify_tls_files: bool = False,
) -> tuple[bool, list[str]]:
    """
    Validate Docker Compose, Nginx upstream configs, and optional staging TLS files
    without requiring live Docker or Nginx processes on the local workstation.
    """
    messages: list[str] = []
    ok = True

    compose_file = server_dir / "docker-compose.staging.yml"
    if not compose_file.is_file():
        return False, [f"FAIL: Staging Compose file not found: {compose_file}"]

    compose_text = compose_file.read_text(encoding="utf-8", errors="replace")

    if "THREAT_CACHE_TEST_REDIS_URL" in compose_text:
        ok = False
        messages.append(
            "FAIL: docker-compose.staging.yml still references deprecated THREAT_CACHE_TEST_REDIS_URL."
        )
    elif "PHISHGUARD_REAL_REDIS_URL" not in compose_text:
        ok = False
        messages.append(
            "FAIL: docker-compose.staging.yml missing standardized PHISHGUARD_REAL_REDIS_URL command hint."
        )
    else:
        messages.append("PASS: docker-compose.staging.yml uses PHISHGUARD_REAL_REDIS_URL contract.")

    if "./nginx_phishguard.docker.conf:/etc/nginx/conf.d/default.conf:ro" not in compose_text:
        ok = False
        messages.append(
            "FAIL: docker-compose.staging.yml must mount ./nginx_phishguard.docker.conf for nginx-proxy."
        )
    else:
        messages.append("PASS: docker-compose.staging.yml mounts Docker Compose Nginx config.")

    api_block = _get_service_block(compose_text, "phishguard-api")
    if (
        "REDIS_SSL_CA_CERTS" not in api_block
        or "./certs/redis/ca.crt:/certs/redis-ca.crt:ro" not in api_block
    ):
        ok = False
        messages.append(
            "FAIL: phishguard-api must mount ./certs/redis/ca.crt:/certs/redis-ca.crt:ro and set REDIS_SSL_CA_CERTS."
        )
    elif re.search(r"^\s*-\s*\./certs/redis:/certs\b", api_block, re.MULTILINE):
        ok = False
        messages.append(
            "FAIL: phishguard-api must mount only ca.crt (:ro), never the full ./certs/redis directory with redis.key."
        )
    else:
        messages.append("PASS: phishguard-api mounts only public Redis CA cert and sets REDIS_SSL_CA_CERTS.")

    if "--tls-port 6379" not in compose_text or "--port 0" not in compose_text or "--tls-ca-cert-file" not in compose_text:
        ok = False
        messages.append("FAIL: redis-staging must enforce TLS-only port 6379 with CA verification.")

    ports_map = _parse_compose_services_ports(compose_text)
    if ports_map.get("redis-staging"):
        ok = False
        messages.append("FAIL: redis-staging must NOT publish host ports in docker-compose.staging.yml.")
    if ports_map.get("phishguard-api"):
        ok = False
        messages.append("FAIL: phishguard-api must NOT publish host ports in docker-compose.staging.yml.")
    if not ports_map.get("nginx-proxy"):
        ok = False
        messages.append("FAIL: nginx-proxy must publish ingress ports (80/443).")

    for conf_name, exp, forb, lbl in (
        ("nginx_phishguard.docker.conf", "phishguard-api:8000", "127.0.0.1:8000", "Docker Nginx config"),
        ("nginx_phishguard.conf", "127.0.0.1:8000", "phishguard-api:8000", "Host VM Nginx config"),
    ):
        conf_ok, conf_msgs = _validate_nginx_file(server_dir / conf_name, exp, forb, lbl)
        if not conf_ok:
            ok = False
        messages.extend(conf_msgs)

    if verify_tls_files:
        cert_checks = (
            (server_dir / "certs" / "redis" / "ca.crt", True),
            (server_dir / "certs" / "redis" / "redis.crt", True),
            (server_dir / "certs" / "redis" / "redis.key", False),
            (server_dir / "certs" / "nginx" / "fullchain.pem", True),
            (server_dir / "certs" / "nginx" / "privkey.pem", False),
        )
        for path, require_cert_pem in cert_checks:
            if not path.is_file() or not os.access(path, os.R_OK) or path.stat().st_size == 0:
                ok = False
                messages.append(
                    f"FAIL: Required TLS file missing, directory, empty, or unreadable: {path.relative_to(server_dir).as_posix()}"
                )
            elif require_cert_pem:
                pem_text = path.read_text(encoding="utf-8", errors="replace")
                if "-----BEGIN CERTIFICATE-----" not in pem_text:
                    ok = False
                    messages.append(
                        f"FAIL: Certificate file lacks PEM header: {path.relative_to(server_dir).as_posix()}"
                    )
        if ok:
            messages.append("PASS: Staging Redis and Nginx TLS certificate files exist on disk.")

    return ok, messages


def run_preflight(
    check_redis_ping: bool = False,
    verify_tls_files: bool = False,
    server_dir: Optional[Path] = None,
) -> tuple[bool, list[str]]:
    """Run all staging/production checks and return (ok, safe_messages)."""
    messages: list[str] = []
    ok = True
    target_server_dir = server_dir or DEFAULT_SERVER_DIR

    settings.reload_settings(override_env=False)
    env = os.environ.get("FLASK_ENV", settings.FLASK_ENV).strip().lower()
    if env != "production":
        ok = False
        messages.append(f"FAIL: FLASK_ENV is '{env}' (expected 'production').")
    else:
        messages.append("PASS: FLASK_ENV=production.")

    if os.environ.get("THREAT_CACHE_TEST_REDIS_URL", "").strip():
        ok = False
        messages.append(
            "FAIL: Deprecated THREAT_CACHE_TEST_REDIS_URL is set; use PHISHGUARD_REAL_REDIS_URL for integration tests."
        )

    raw_proxy = os.environ.get("TRUST_PROXY_COUNT", str(settings.TRUST_PROXY_COUNT)).strip()
    try:
        proxy_count = int(raw_proxy)
        if proxy_count < 0 or proxy_count > 2:
            ok = False
            messages.append(f"FAIL: TRUST_PROXY_COUNT={proxy_count} out of safe range (0..2).")
        else:
            messages.append(f"PASS: TRUST_PROXY_COUNT={proxy_count} validated.")
    except ValueError:
        ok = False
        messages.append(f"FAIL: TRUST_PROXY_COUNT must be an integer (got '{raw_proxy}').")

    raw_debug = os.environ.get("FLASK_DEBUG", str(settings.FLASK_DEBUG))
    flask_debug = raw_debug.strip().lower() in ("true", "1", "yes")
    redis_ca_certs = os.environ.get("REDIS_SSL_CA_CERTS", settings.REDIS_SSL_CA_CERTS).strip()
    rate_limit_uri = os.environ.get("RATE_LIMIT_STORAGE_URI", settings.RATE_LIMIT_STORAGE_URI).strip()
    threat_cache_url = os.environ.get("THREAT_CACHE_REDIS_URL", settings.THREAT_CACHE_REDIS_URL).strip()

    try:
        settings.validate_production_config(
            secret_key=os.environ.get("SECRET_KEY", settings.SECRET_KEY),
            api_auth_token=os.environ.get("API_AUTH_TOKEN", settings.API_AUTH_TOKEN),
            rate_limit_storage_uri=rate_limit_uri,
            allow_memory_fallback=(
                os.environ.get(
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK",
                    str(settings.RATE_LIMIT_ALLOW_MEMORY_FALLBACK),
                ).lower()
                in ("true", "1", "yes")
            ),
            threat_cache_redis_url=threat_cache_url,
            allow_cache_memory_fallback=(
                os.environ.get(
                    "THREAT_CACHE_ALLOW_MEMORY_FALLBACK",
                    str(settings.THREAT_CACHE_ALLOW_MEMORY_FALLBACK),
                ).lower()
                in ("true", "1", "yes")
            ),
            flask_debug=flask_debug,
            cors_allowed_origins=os.environ.get(
                "CORS_ALLOWED_ORIGINS", settings.CORS_ALLOWED_ORIGINS
            ),
            redis_ssl_ca_certs=redis_ca_certs,
        )
        messages.append("PASS: Production secrets, FLASK_DEBUG=0, Redis TLS/fallback, and CORS validated.")
        if redis_ca_certs:
            messages.append(f"PASS: Custom Redis CA PEM bundle validated ({redis_ca_certs}).")
    except RuntimeError as exc:
        ok = False
        messages.append(f"FAIL: {exc}")

    admin_user = os.environ.get("ADMIN_USERNAME", settings.ADMIN_USERNAME).strip()
    admin_hash = os.environ.get("ADMIN_PASSWORD_HASH", settings.ADMIN_PASSWORD_HASH).strip()
    if admin_user and admin_hash.startswith(("scrypt:", "pbkdf2:")):
        messages.append("PASS: Production dashboard ADMIN_USERNAME and hashed ADMIN_PASSWORD_HASH configured.")
    else:
        ok = False
        messages.append("FAIL: ADMIN_USERNAME or valid scrypt/pbkdf2 ADMIN_PASSWORD_HASH missing.")

    model_file = settings.MODELS_DIR / "phishing_rf_9_live.joblib"
    if model_file.exists():
        messages.append("PASS: Live ML model artifact phishing_rf_9_live.joblib present.")
    else:
        ok = False
        messages.append("FAIL: phishing_rf_9_live.joblib not found under backend/models/.")

    artifacts_ok, artifact_msgs = validate_staging_artifacts(
        target_server_dir, verify_tls_files=verify_tls_files
    )
    if not artifacts_ok:
        ok = False
    messages.extend(artifact_msgs)

    redis_targets: list[tuple[str, str]] = []
    if threat_cache_url.lower().startswith(("redis://", "rediss://")):
        redis_targets.append(("THREAT_CACHE_REDIS_URL", threat_cache_url))
    if rate_limit_uri.lower().startswith(("redis://", "rediss://")) and rate_limit_uri != threat_cache_url:
        redis_targets.append(("RATE_LIMIT_STORAGE_URI", rate_limit_uri))

    if check_redis_ping and redis_targets:
        try:
            import redis  # type: ignore
        except ImportError:
            ok = False
            messages.append("FAIL: Redis dependency not installed; cannot perform live PING check.")
        else:
            for env_label, target_uri in redis_targets:
                try:
                    tls_kwargs = settings.build_redis_tls_kwargs(target_uri, redis_ca_certs)
                    client = redis.Redis.from_url(
                        target_uri,
                        socket_connect_timeout=3,
                        socket_timeout=3,
                        **tls_kwargs,
                    )
                    client.ping()
                    messages.append(f"PASS: Live Redis PING succeeded for {env_label}.")
                except Exception as exc:
                    ok = False
                    messages.append(
                        f"FAIL: Live Redis connectivity check failed for {env_label} ({type(exc).__name__})."
                    )

    return ok, messages


def main() -> int:
    parser = argparse.ArgumentParser(description="PhishGuard AI Staging/Production Pre-Flight Validator")
    parser.add_argument("--check-redis", action="store_true", help="Attempt live Redis PING if URL set.")
    parser.add_argument(
        "--verify-tls-files",
        action="store_true",
        help="Verify staging TLS cert/key files exist under deployment/server/certs/.",
    )
    args = parser.parse_args()

    ok, msgs = run_preflight(
        check_redis_ping=args.check_redis,
        verify_tls_files=args.verify_tls_files,
    )
    for m in msgs:
        print(m)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
