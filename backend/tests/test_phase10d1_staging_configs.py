"""
PhishGuard AI — Phase 10D.1 Staging Configuration, CA Trust & Topology Tests
===========================================================================

Static validation and unit tests covering:
1. Redis environment variable contract consistency (PHISHGUARD_REAL_REDIS_URL
   vs runtime THREAT_CACHE_REDIS_URL / RATE_LIMIT_STORAGE_URI; no deprecated alias).
2. Separate Docker Compose (`phishguard-api:8000`) and Host VM (`127.0.0.1:8000`)
   Nginx upstream topologies, internal network isolation, and least-privilege certs.
3. Custom Redis CA certificate trust (`REDIS_SSL_CA_CERTS`) with strict TLS
   verification (`ssl_cert_reqs="required"`), missing/invalid CA handling,
   ThreatCache + Flask-Limiter forwarding.
4. Preflight validation pass/fail cases (`preflight_check.py`) and zero secret
   leakage across preflight messages and SecretRedactionFilter logs.

NOTE: These are static and unit/mocked tests; live Linux Docker/Nginx/Redis TLS
verification remains tracked separately until executed on a staging host.
"""

from __future__ import annotations

import logging
from pathlib import Path
import shutil
import sys
import types

import pytest
from werkzeug.security import generate_password_hash

from config import settings
from services.logging_utils import SecretRedactionFilter
from services.threat_cache import ThreatCache

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
SERVER_DIR = PROJECT_ROOT / "deployment" / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from preflight_check import run_preflight, validate_staging_artifacts  # noqa: E402

STRONG_SECRET = "phase10d1-prod-secret-key-at-least-32-chars"
STRONG_TOKEN = "phase10d1-prod-api-token-at-least-32-chars"

_SETTINGS_KEYS = (
    "FLASK_ENV",
    "FLASK_DEBUG",
    "SECRET_KEY",
    "API_AUTH_TOKEN",
    "RATE_LIMIT_STORAGE_URI",
    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK",
    "THREAT_CACHE_REDIS_URL",
    "THREAT_CACHE_ALLOW_MEMORY_FALLBACK",
    "REDIS_SSL_CA_CERTS",
    "TRUST_PROXY_COUNT",
    "CORS_ALLOWED_ORIGINS",
    "ADMIN_USERNAME",
    "ADMIN_PASSWORD_HASH",
)


@pytest.fixture(autouse=True)
def _isolate_settings_globals():
    snapshot = {k: getattr(settings, k) for k in _SETTINGS_KEYS}
    try:
        yield
    finally:
        for k, v in snapshot.items():
            setattr(settings, k, v)


def _write_dummy_pem_cert(path: Path) -> Path:
    """Write a minimal syntactic PEM certificate header/footer for non-network validation tests."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtTestCertPlaceholder\n"
        "-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    return path


class TestRedisEnvContractAndTopologies:
    """Verify Compose, Nginx, and integration-test contracts are unambiguous."""

    def test_no_deprecated_redis_test_var_in_deployment_configs_or_docs(self):
        for rel in (
            "deployment/server/docker-compose.staging.yml",
            "deployment/server/OPERATIONS.md",
            "deployment/server/README.md",
            ".env.example",
            "backend/tests/integration/test_redis_multiprocess.py",
        ):
            content = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
            assert "THREAT_CACHE_TEST_REDIS_URL" not in content, f"Deprecated var found in {rel}"

        assert "PHISHGUARD_REAL_REDIS_URL" in (
            PROJECT_ROOT / "deployment/server/docker-compose.staging.yml"
        ).read_text(encoding="utf-8")
        assert "REDIS_SSL_CA_CERTS" in (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")

    def test_staging_artifacts_pass_static_validation_for_docker_and_host_topologies(self):
        ok, msgs = validate_staging_artifacts(SERVER_DIR, verify_tls_files=False)
        assert ok is True, "\n".join(msgs)

        docker_nginx = "\n".join(
            line.split("#", 1)[0]
            for line in (SERVER_DIR / "nginx_phishguard.docker.conf").read_text(encoding="utf-8").splitlines()
        )
        host_nginx = "\n".join(
            line.split("#", 1)[0]
            for line in (SERVER_DIR / "nginx_phishguard.conf").read_text(encoding="utf-8").splitlines()
        )

        assert "server phishguard-api:8000;" in docker_nginx
        assert "127.0.0.1:8000" not in docker_nginx
        assert "server 127.0.0.1:8000;" in host_nginx
        assert "phishguard-api:8000" not in host_nginx

    def test_validate_staging_artifacts_rejects_mismatched_upstream_and_exposed_ports(self, tmp_path):
        synthetic = tmp_path / "server"
        synthetic.mkdir()
        for fname in ("docker-compose.staging.yml", "nginx_phishguard.docker.conf", "nginx_phishguard.conf"):
            shutil.copy2(SERVER_DIR / fname, synthetic / fname)

        # Case 1: Docker Compose accidentally mounts host Nginx config
        bad_compose = (synthetic / "docker-compose.staging.yml").read_text(encoding="utf-8").replace(
            "./nginx_phishguard.docker.conf:/etc/nginx/conf.d/default.conf:ro",
            "./nginx_phishguard.conf:/etc/nginx/conf.d/default.conf:ro",
        )
        (synthetic / "docker-compose.staging.yml").write_text(bad_compose, encoding="utf-8")
        ok, msgs = validate_staging_artifacts(synthetic)
        assert ok is False
        assert any("nginx_phishguard.docker.conf" in m for m in msgs)

        # Restore Compose, break Redis internal-only exposure and mount full redis cert dir into API
        shutil.copy2(SERVER_DIR / "docker-compose.staging.yml", synthetic / "docker-compose.staging.yml")
        leaky_compose = (synthetic / "docker-compose.staging.yml").read_text(encoding="utf-8").replace(
            "./certs/redis/ca.crt:/certs/redis-ca.crt:ro",
            "./certs/redis:/certs:ro",
        ).replace(
            '    expose:\n      - "6379"',
            '    ports:\n      - "6379:6379"',
        )
        (synthetic / "docker-compose.staging.yml").write_text(leaky_compose, encoding="utf-8")
        ok2, msgs2 = validate_staging_artifacts(synthetic)
        assert ok2 is False
        assert any("redis-staging must NOT publish host ports" in m for m in msgs2)

        # Break Docker Nginx upstream to loopback
        shutil.copy2(SERVER_DIR / "docker-compose.staging.yml", synthetic / "docker-compose.staging.yml")
        bad_docker_nginx = (synthetic / "nginx_phishguard.docker.conf").read_text(encoding="utf-8").replace(
            "server phishguard-api:8000;",
            "server 127.0.0.1:8000;",
        )
        (synthetic / "nginx_phishguard.docker.conf").write_text(bad_docker_nginx, encoding="utf-8")
        ok3, msgs3 = validate_staging_artifacts(synthetic)
        assert ok3 is False
        assert any("Docker Nginx config" in m for m in msgs3)

        # Commented-out upstream must not pass static validation
        commented_nginx = (SERVER_DIR / "nginx_phishguard.docker.conf").read_text(encoding="utf-8").replace(
            "server phishguard-api:8000;",
            "# server phishguard-api:8000;\n    server 127.0.0.1:9999;",
        )
        (synthetic / "nginx_phishguard.docker.conf").write_text(commented_nginx, encoding="utf-8")
        ok4, msgs4 = validate_staging_artifacts(synthetic)
        assert ok4 is False
        assert any("Docker Nginx config" in m for m in msgs4)


class TestRedisCustomCATrust:
    """Verify custom CA configuration preserves strict verification and fails closed."""

    def test_build_redis_tls_kwargs_requires_verification_for_rediss_only(self):
        assert settings.build_redis_tls_kwargs("memory://", "/certs/ca.crt") == {}
        assert settings.build_redis_tls_kwargs("redis://127.0.0.1:6379/0", "/certs/ca.crt") == {}
        assert settings.build_redis_tls_kwargs("rediss://redis-staging:6379/1", "") == {
            "ssl_cert_reqs": "required"
        }
        assert settings.build_redis_tls_kwargs("rediss://redis-staging:6379/1", "/certs/redis-ca.crt") == {
            "ssl_cert_reqs": "required",
            "ssl_ca_certs": "/certs/redis-ca.crt",
        }

    def test_validate_redis_ca_cert_file_rejects_missing_dir_or_non_pem(self, tmp_path):
        missing = tmp_path / "does-not-exist.crt"
        with pytest.raises(RuntimeError, match="REDIS_SSL_CA_CERTS"):
            settings.validate_redis_ca_cert_file(str(missing))

        # Simulate Docker's accidental directory creation when host file was absent
        dir_stub = tmp_path / "ca.crt"
        dir_stub.mkdir()
        with pytest.raises(RuntimeError, match="does not exist or is not a file"):
            settings.validate_redis_ca_cert_file(str(dir_stub))

        bad_pem = tmp_path / "not-a-cert.crt"
        bad_pem.write_text("not a pem certificate", encoding="utf-8")
        with pytest.raises(RuntimeError, match="does not contain a PEM certificate"):
            settings.validate_redis_ca_cert_file(str(bad_pem))

        valid_pem = _write_dummy_pem_cert(tmp_path / "valid-ca.crt")
        assert settings.validate_redis_ca_cert_file(str(valid_pem)) == str(valid_pem)

    def test_threat_cache_degrades_safely_on_missing_ca_and_forwards_valid_ca_to_redis_from_url(
        self, tmp_path, monkeypatch
    ):
        missing_ca = tmp_path / "missing-ca.crt"
        degraded_cache = ThreatCache(
            redis_url="rediss://:pw@redis-staging:6379/1",
            ssl_ca_certs=str(missing_ca),
        )
        assert degraded_cache.is_shared is False
        assert degraded_cache.cache_mode == "memory_fallback"
        assert degraded_cache.lookup("https://unknown-phish.invalid") is None

        valid_ca = _write_dummy_pem_cert(tmp_path / "redis-ca.crt")
        captured: dict[str, object] = {}

        class _StubRedisClient:
            def ping(self):
                return True

        class _StubRedisModule:
            class Redis:
                @staticmethod
                def from_url(url, **kwargs):
                    captured["url"] = url
                    captured["kwargs"] = kwargs
                    return _StubRedisClient()

        monkeypatch.setitem(sys.modules, "redis", _StubRedisModule())

        ok_cache = ThreatCache(
            redis_url="rediss://:pw@redis-staging:6379/1",
            ssl_ca_certs=str(valid_ca),
        )
        assert ok_cache.is_shared is True
        assert ok_cache.cache_mode == "redis"
        assert captured["url"] == "rediss://:pw@redis-staging:6379/1"
        assert captured["kwargs"]["ssl_cert_reqs"] == "required"
        assert captured["kwargs"]["ssl_ca_certs"] == str(valid_ca)

    def test_create_app_forwards_redis_ca_to_limiter_and_blocks_missing_ca_in_production(
        self, tmp_path, monkeypatch
    ):
        from app import create_app

        missing_ca = tmp_path / "missing-prod-ca.crt"
        with pytest.raises(RuntimeError, match="REDIS_SSL_CA_CERTS"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": STRONG_SECRET,
                    "API_AUTH_TOKEN": STRONG_TOKEN,
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                    "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                    "REDIS_SSL_CA_CERTS": str(missing_ca),
                    "HISTORY_DB_PATH": str(tmp_path / "missing_ca.db"),
                }
            )

        valid_ca = _write_dummy_pem_cert(tmp_path / "prod-ca.crt")
        recorded_limiter: dict[str, object] = {}

        class _StubLimiter:
            def __init__(self, *args, **kwargs):
                recorded_limiter.update(kwargs)

            def limit(self, *_args, **_kwargs):
                return lambda fn: fn

            def exempt(self, fn):
                return fn

        import app as app_module

        monkeypatch.setattr(app_module, "Limiter", _StubLimiter)

        class _StubRedisClient:
            def ping(self):
                return True

        fake_redis_mod = types.ModuleType("redis")
        fake_redis_mod.Redis = types.SimpleNamespace(from_url=lambda *_a, **_k: _StubRedisClient())
        monkeypatch.setitem(sys.modules, "redis", fake_redis_mod)

        prod_app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_STORAGE_URI": "rediss://:testpw@redis-staging:6379/0",
                "THREAT_CACHE_REDIS_URL": "rediss://:testpw@redis-staging:6379/1",
                "REDIS_SSL_CA_CERTS": str(valid_ca),
                "HISTORY_DB_PATH": str(tmp_path / "valid_ca.db"),
            }
        )
        assert prod_app is not None
        assert recorded_limiter["storage_uri"] == "rediss://:testpw@redis-staging:6379/0"
        assert recorded_limiter["storage_options"] == {
            "ssl_cert_reqs": "required",
            "ssl_ca_certs": str(valid_ca),
        }

    def test_integration_helper_passes_ca_cert_to_real_redis_url_resolution(
        self, tmp_path, monkeypatch
    ):
        from tests.integration import test_redis_multiprocess as it_mod

        valid_ca = _write_dummy_pem_cert(tmp_path / "it-ca.crt")
        captured: dict[str, object] = {}

        class _StubClient:
            def ping(self):
                return True

        fake_redis_mod = types.ModuleType("redis")

        def _from_url(url, **kwargs):
            captured["url"] = url
            captured["kwargs"] = kwargs
            return _StubClient()

        fake_redis_mod.Redis = types.SimpleNamespace(from_url=_from_url)
        monkeypatch.setitem(sys.modules, "redis", fake_redis_mod)
        monkeypatch.setenv("PHISHGUARD_REAL_REDIS_URL", "rediss://:itsecret@redis-staging:6379/15")
        monkeypatch.setenv("REDIS_SSL_CA_CERTS", str(valid_ca))

        resolved = it_mod._resolve_live_redis_config()
        assert resolved == ("rediss://:itsecret@redis-staging:6379/15", str(valid_ca))
        assert captured["kwargs"]["ssl_cert_reqs"] == "required"
        assert captured["kwargs"]["ssl_ca_certs"] == str(valid_ca)


class TestPreflightAndSecretRedaction:
    """Verify preflight catches staging errors cleanly and never prints secrets."""

    def test_preflight_blocks_deprecated_env_var_invalid_proxy_and_missing_tls_files(
        self, tmp_path, monkeypatch
    ):
        valid_ca = _write_dummy_pem_cert(tmp_path / "ca.crt")
        secret_redis_pw = "SuperSecretRedisStagingPass123!"

        monkeypatch.setenv("FLASK_ENV", "production")
        monkeypatch.setenv("FLASK_DEBUG", "0")
        monkeypatch.setenv("SECRET_KEY", STRONG_SECRET)
        monkeypatch.setenv("API_AUTH_TOKEN", STRONG_TOKEN)
        monkeypatch.setenv("ADMIN_USERNAME", "staging-admin")
        monkeypatch.setenv("ADMIN_PASSWORD_HASH", generate_password_hash("AdminPass-2026!"))
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://staging.phishguard.example")
        monkeypatch.setenv("TRUST_PROXY_COUNT", "1")
        monkeypatch.setenv("RATE_LIMIT_STORAGE_URI", f"rediss://:{secret_redis_pw}@redis-staging:6379/0")
        monkeypatch.setenv("THREAT_CACHE_REDIS_URL", f"rediss://:{secret_redis_pw}@redis-staging:6379/1")
        monkeypatch.setenv("REDIS_SSL_CA_CERTS", str(valid_ca))

        # 1. Valid production config with real repo Compose/Nginx passes static validation
        ok, msgs = run_preflight(check_redis_ping=False, verify_tls_files=False)
        assert ok is True, "\n".join(msgs)
        joined = "\n".join(msgs)
        assert STRONG_SECRET not in joined
        assert STRONG_TOKEN not in joined
        assert secret_redis_pw not in joined
        assert "AdminPass-2026!" not in joined

        # 2. Deprecated THREAT_CACHE_TEST_REDIS_URL fails loudly
        monkeypatch.setenv("THREAT_CACHE_TEST_REDIS_URL", "rediss://:x@redis:6379/15")
        ok_dep, msgs_dep = run_preflight(check_redis_ping=False)
        assert ok_dep is False
        assert any("THREAT_CACHE_TEST_REDIS_URL" in m for m in msgs_dep)
        monkeypatch.delenv("THREAT_CACHE_TEST_REDIS_URL")

        # 3. Invalid TRUST_PROXY_COUNT fails
        monkeypatch.setenv("TRUST_PROXY_COUNT", "9")
        ok_proxy, msgs_proxy = run_preflight(check_redis_ping=False)
        assert ok_proxy is False
        assert any("TRUST_PROXY_COUNT" in m for m in msgs_proxy)
        monkeypatch.setenv("TRUST_PROXY_COUNT", "1")

        # 4. --verify-tls-files passes only when all 5 staging cert/key files exist
        synth_server = tmp_path / "server_tls"
        synth_server.mkdir()
        for fname in ("docker-compose.staging.yml", "nginx_phishguard.docker.conf", "nginx_phishguard.conf"):
            shutil.copy2(SERVER_DIR / fname, synth_server / fname)

        ok_missing_tls, msgs_missing_tls = run_preflight(
            check_redis_ping=False, verify_tls_files=True, server_dir=synth_server
        )
        assert ok_missing_tls is False
        assert any("Required TLS file missing" in m for m in msgs_missing_tls)

        _write_dummy_pem_cert(synth_server / "certs" / "redis" / "ca.crt")
        _write_dummy_pem_cert(synth_server / "certs" / "redis" / "redis.crt")
        (synth_server / "certs" / "redis" / "redis.key").write_text("KEY-PLACEHOLDER", encoding="utf-8")
        _write_dummy_pem_cert(synth_server / "certs" / "nginx" / "fullchain.pem")
        (synth_server / "certs" / "nginx" / "privkey.pem").write_text("KEY-PLACEHOLDER", encoding="utf-8")

        ok_tls, msgs_tls = run_preflight(
            check_redis_ping=False, verify_tls_files=True, server_dir=synth_server
        )
        assert ok_tls is True, "\n".join(msgs_tls)
        assert "KEY-PLACEHOLDER" not in "\n".join(msgs_tls)

    def test_preflight_redis_ping_sanitizes_failures_and_uses_custom_ca(self, tmp_path, monkeypatch):
        valid_ca = _write_dummy_pem_cert(tmp_path / "ping-ca.crt")
        secret_pw = "TopSecretRedisPingPW999!"
        seen_urls: list[dict[str, object]] = []

        class _FailingClient:
            def ping(self):
                raise ConnectionRefusedError(f"failed connecting with {secret_pw}")

        fake_redis_mod = types.ModuleType("redis")

        def _from_url(url, **kwargs):
            seen_urls.append({"url": url, "kwargs": kwargs})
            return _FailingClient()

        fake_redis_mod.Redis = types.SimpleNamespace(from_url=_from_url)
        monkeypatch.setitem(sys.modules, "redis", fake_redis_mod)

        monkeypatch.setenv("FLASK_ENV", "production")
        monkeypatch.setenv("FLASK_DEBUG", "0")
        monkeypatch.setenv("SECRET_KEY", STRONG_SECRET)
        monkeypatch.setenv("API_AUTH_TOKEN", STRONG_TOKEN)
        monkeypatch.setenv("ADMIN_USERNAME", "staging-admin")
        monkeypatch.setenv("ADMIN_PASSWORD_HASH", generate_password_hash("AdminPass-2026!"))
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://staging.phishguard.example")
        monkeypatch.setenv("RATE_LIMIT_STORAGE_URI", f"rediss://:{secret_pw}@redis-staging:6379/0")
        monkeypatch.setenv("THREAT_CACHE_REDIS_URL", f"rediss://:{secret_pw}@redis-staging:6379/1")
        monkeypatch.setenv("REDIS_SSL_CA_CERTS", str(valid_ca))

        ok, msgs = run_preflight(check_redis_ping=True)
        assert ok is False
        joined = "\n".join(msgs)
        assert secret_pw not in joined
        assert "FAIL: Live Redis connectivity check failed for THREAT_CACHE_REDIS_URL (ConnectionRefusedError)." in msgs
        assert "FAIL: Live Redis connectivity check failed for RATE_LIMIT_STORAGE_URI (ConnectionRefusedError)." in msgs
        assert len(seen_urls) == 2
        assert all(call["kwargs"]["ssl_ca_certs"] == str(valid_ca) for call in seen_urls)

    def test_logging_filter_redacts_redis_password_env(self, monkeypatch, caplog):
        monkeypatch.setenv("REDIS_PASSWORD", "ComposeSecretRedis987!")
        flt = SecretRedactionFilter()
        logger = logging.getLogger("phishguard.test.phase10d1.redact")
        logger.addFilter(flt)
        try:
            with caplog.at_level(logging.WARNING):
                logger.warning("Failed redis auth using ComposeSecretRedis987! on staging")
            assert "ComposeSecretRedis987!" not in caplog.text
            assert "[REDACTED]" in caplog.text
        finally:
            logger.removeFilter(flt)
