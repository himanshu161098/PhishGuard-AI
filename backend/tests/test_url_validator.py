"""
PhishGuard AI — URL Validator & SSRF Guard Tests
=================================================
"""

from services.url_validator import validate_and_normalize_url


class TestURLValidator:
    """Verify syntax validation, normalisation, and SSRF protection."""

    def test_valid_https_url_normalized(self):
        res = validate_and_normalize_url("HTTPS://Example.COM/login#frag")
        assert res.is_valid is True
        assert res.ssrf_blocked is False
        assert res.normalized_url == "https://example.com/login"

    def test_default_port_stripped(self):
        res = validate_and_normalize_url("https://example.com:443/path")
        assert res.normalized_url == "https://example.com/path"

    def test_invalid_schemes_rejected(self):
        for bad in ["file:///etc/passwd", "javascript:alert(1)", "ftp://example.com", ""]:
            res = validate_and_normalize_url(bad)
            assert res.is_valid is False

    def test_too_long_url_rejected(self):
        res = validate_and_normalize_url("https://example.com/" + "a" * 2100)
        assert res.is_valid is False

    def test_ssrf_localhost_and_private_ips_blocked(self):
        for target in [
            "http://localhost/admin",
            "http://127.0.0.1:5000/api/v1/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://[::1]/",
        ]:
            res = validate_and_normalize_url(target)
            assert res.ssrf_blocked is True

    def test_public_ip_allowed(self):
        res = validate_and_normalize_url("https://93.184.216.34/index.html")
        assert res.is_valid is True
        assert res.ssrf_blocked is False
