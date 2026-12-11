"""
PhishGuard AI — Settings Configuration Tests
=============================================

Tests for the configuration module in ``backend/config/settings.py``.

Verifies:
- SSRF-blocked network ranges are correctly defined
- Default values are safe
- Path definitions are valid
"""

import ipaddress

import pytest

from config.settings import (
    ALLOWED_URL_SCHEMES,
    BASE_DIR,
    DATA_DIR,
    FLASK_HOST,
    MAX_URL_LENGTH,
    MODELS_DIR,
    PROJECT_ROOT,
    REPORTS_DIR,
    SSRF_BLOCKED_NETWORKS,
)


class TestSSRFProtection:
    """Verify SSRF-blocked IP ranges cover all required networks."""

    def _is_blocked(self, ip_str: str) -> bool:
        """Check if an IP address falls in any blocked network."""
        ip = ipaddress.ip_address(ip_str)
        return any(ip in network for network in SSRF_BLOCKED_NETWORKS)

    def test_loopback_blocked(self):
        assert self._is_blocked("127.0.0.1")
        assert self._is_blocked("127.255.255.255")

    def test_private_10_blocked(self):
        assert self._is_blocked("10.0.0.1")
        assert self._is_blocked("10.255.255.255")

    def test_private_172_blocked(self):
        assert self._is_blocked("172.16.0.1")
        assert self._is_blocked("172.31.255.255")

    def test_private_192_blocked(self):
        assert self._is_blocked("192.168.0.1")
        assert self._is_blocked("192.168.255.255")

    def test_link_local_blocked(self):
        assert self._is_blocked("169.254.0.1")
        assert self._is_blocked("169.254.169.254")  # Cloud metadata

    def test_ipv6_loopback_blocked(self):
        assert self._is_blocked("::1")

    def test_ipv6_ula_blocked(self):
        assert self._is_blocked("fc00::1")
        assert self._is_blocked("fd00::1")

    def test_ipv6_link_local_blocked(self):
        assert self._is_blocked("fe80::1")

    def test_multicast_blocked(self):
        assert self._is_blocked("224.0.0.1")
        assert self._is_blocked("239.255.255.255")

    def test_public_ip_not_blocked(self):
        """Legitimate public IPs must NOT be blocked."""
        assert not self._is_blocked("8.8.8.8")       # Google DNS
        assert not self._is_blocked("1.1.1.1")       # Cloudflare
        assert not self._is_blocked("93.184.216.34")  # example.com

    def test_test_nets_blocked(self):
        assert self._is_blocked("192.0.2.1")    # TEST-NET-1
        assert self._is_blocked("198.51.100.1")  # TEST-NET-2
        assert self._is_blocked("203.0.113.1")   # TEST-NET-3


class TestURLValidationConfig:
    """Verify URL validation defaults."""

    def test_allowed_schemes(self):
        """Only http and https are allowed."""
        assert ALLOWED_URL_SCHEMES == {"http", "https"}

    def test_max_url_length(self):
        """URL length limit should be reasonable."""
        assert MAX_URL_LENGTH == 2048


class TestDefaultSecurity:
    """Verify security-sensitive defaults."""

    def test_flask_binds_to_loopback(self):
        """Default FLASK_HOST must be loopback for security."""
        assert FLASK_HOST == "127.0.0.1"


class TestPaths:
    """Verify project path definitions resolve correctly."""

    def test_base_dir_exists(self):
        assert BASE_DIR.exists()

    def test_project_root_is_parent(self):
        assert PROJECT_ROOT == BASE_DIR.parent

    def test_data_dir_is_under_backend(self):
        assert DATA_DIR.parent == BASE_DIR

    def test_models_dir_is_under_backend(self):
        assert MODELS_DIR.parent == BASE_DIR

    def test_reports_dir_is_under_backend(self):
        assert REPORTS_DIR.parent == BASE_DIR
