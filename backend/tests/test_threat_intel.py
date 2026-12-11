"""
PhishGuard AI — Threat Intelligence Provider & Security Tests
==============================================================

Uses mocked network/provider responses (no live external dependency)
to verify DNS, SSRF, DNS rebinding, redirect validation, timeouts,
oversized/invalid responses, missing API keys, and malicious matches.
"""

from unittest.mock import MagicMock, patch

import requests

from services import ti_providers
from services.ti_providers import (
    GoogleSafeBrowsingProvider,
    IPGeoASNProvider,
    PassiveDNSProvider,
    RDAPProvider,
    TLSCertProvider,
    URLhausProvider,
    VirusTotalProvider,
)
from services.url_validator import resolve_and_validate_host, validate_redirect_target


class TestSSRFAndDNSRebinding:
    """Verify DNS resolution, IPv4/IPv6 SSRF, DNS rebinding, and redirects."""

    def test_dns_rebinding_to_loopback_blocked(self):
        with patch("services.url_validator.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [(2, 1, 6, "", ("127.0.0.1", 0))]
            ips, blocked = resolve_and_validate_host("rebind.example.com")
            assert blocked is True
            assert "127.0.0.1" in ips

    def test_dns_rebinding_to_ipv6_loopback_blocked(self):
        with patch("services.url_validator.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [(10, 1, 6, "", ("::1", 0, 0, 0))]
            ips, blocked = resolve_and_validate_host("rebind6.example.com")
            assert blocked is True
            assert "::1" in ips

    def test_public_ipv4_and_ipv6_allowed(self):
        with patch("services.url_validator.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [
                (2, 1, 6, "", ("93.184.216.34", 0)),
                (10, 1, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            ]
            ips, blocked = resolve_and_validate_host("example.com")
            assert blocked is False
            assert "93.184.216.34" in ips

    def test_redirect_to_metadata_ip_blocked(self):
        res = validate_redirect_target("http://169.254.169.254/latest/meta-data/", resolve_dns=False)
        assert res.ssrf_blocked is True

    def test_redirect_to_file_scheme_rejected(self):
        res = validate_redirect_target("file:///etc/passwd", resolve_dns=False)
        assert res.is_valid is False

    def test_safe_fetch_blocks_unsafe_redirect(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 302
        mock_resp.headers = {"Location": "http://127.0.0.1/internal"}
        with patch("services.ti_providers.requests.request", return_value=mock_resp):
            data, status = ti_providers._safe_fetch_json("https://example.com/api")
            assert data is None
            assert status == "error:unsafe_redirect_blocked"

    def test_safe_fetch_timeout_handled(self):
        with patch("services.ti_providers.requests.request", side_effect=requests.Timeout):
            data, status = ti_providers._safe_fetch_json("https://example.com/api", timeout=1)
            assert data is None
            assert status == "timeout"

    def test_safe_fetch_oversized_response_rejected(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.iter_content.return_value = [b"x" * (600 * 1024)]
        with patch("services.ti_providers.requests.request", return_value=mock_resp):
            data, status = ti_providers._safe_fetch_json("https://example.com/api", max_bytes=1024)
            assert data is None
            assert status == "error:response_too_large"

    def test_safe_fetch_invalid_json_handled(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.iter_content.return_value = [b"not-json"]
        with patch("services.ti_providers.requests.request", return_value=mock_resp):
            data, status = ti_providers._safe_fetch_json("https://example.com/api")
            assert data is None
            assert status == "error:invalid_json"


class TestProviderAdapters:
    """Verify individual TI provider adapters with mocked responses."""

    def test_missing_api_keys_return_disabled(self, monkeypatch):
        monkeypatch.setattr(ti_providers.settings, "GOOGLE_SAFE_BROWSING_API_KEY", "")
        monkeypatch.setattr(ti_providers.settings, "VIRUSTOTAL_API_KEY", "")

        gsb = GoogleSafeBrowsingProvider()
        vt = VirusTotalProvider()
        assert gsb.is_configured is False
        assert vt.is_configured is False

        gsb_res = gsb.lookup("https://example.com", "example.com")
        vt_res = vt.lookup("https://example.com", "example.com")
        assert gsb_res.status == "disabled"
        assert vt_res.status == "disabled"
        assert gsb_res.verdict == "unknown"
        assert vt_res.verdict == "unknown"

    def test_urlhaus_malicious_match(self, monkeypatch):
        monkeypatch.setattr(ti_providers.settings, "URLHAUS_ENABLED", True)
        monkeypatch.setattr(ti_providers.settings, "URLHAUS_AUTH_KEY", "dummy-urlhaus-key")
        captured_headers = {}

        def _fake_fetch(url, method="GET", headers=None, **kwargs):
            captured_headers.update(headers or {})
            return ({"query_status": "ok", "threat": "malware_download", "url_status": "online"}, "ok")

        with patch("services.ti_providers._safe_fetch_json", side_effect=_fake_fetch):
            res = URLhausProvider().lookup("https://evil.example/payload", "evil.example")
            assert res.status == "available"
            assert res.verdict == "malicious"
            assert res.confidence == "high"
            assert captured_headers.get("Auth-Key") == "dummy-urlhaus-key"

    def test_urlhaus_missing_key_returns_unavailable_never_safe(self, monkeypatch):
        monkeypatch.setattr(ti_providers.settings, "URLHAUS_ENABLED", True)
        monkeypatch.setattr(ti_providers.settings, "URLHAUS_AUTH_KEY", "")
        prov = URLhausProvider()
        assert prov.status_label() == "unavailable"
        res = prov.lookup("https://example.com", "example.com")
        assert res.status == "unavailable"
        assert res.verdict == "unknown"

    def test_urlhaus_http_401_and_clean_handling(self, monkeypatch):
        monkeypatch.setattr(ti_providers.settings, "URLHAUS_ENABLED", True)
        monkeypatch.setattr(ti_providers.settings, "URLHAUS_AUTH_KEY", "bad-key")
        with patch("services.ti_providers._safe_fetch_json", return_value=(None, "http_401")):
            res = URLhausProvider().lookup("https://example.com", "example.com")
            assert res.status == "unavailable"
            assert res.verdict == "unknown"
            assert "401" in res.reason
            assert "bad-key" not in res.reason

        with patch("services.ti_providers._safe_fetch_json", return_value=({"query_status": "no_results"}, "ok")):
            res_clean = URLhausProvider().lookup("https://example.com", "example.com")
            assert res_clean.status == "available"
            assert res_clean.verdict == "clean"

        with patch("services.ti_providers._safe_fetch_json", return_value=({"query_status": "invalid_auth_key"}, "ok")):
            res_inv = URLhausProvider().lookup("https://example.com", "example.com")
            assert res_inv.status == "unavailable"
            assert res_inv.verdict == "unknown"

    def test_gsb_http_403_returns_unavailable_never_safe(self, monkeypatch):
        monkeypatch.setattr(ti_providers.settings, "GOOGLE_SAFE_BROWSING_API_KEY", "dummy-gsb-key")
        with patch(
            "services.ti_providers._safe_fetch_json",
            return_value=(None, "http_403:PERMISSION_DENIED"),
        ):
            res = GoogleSafeBrowsingProvider().lookup("https://example.com", "example.com")
            assert res.status == "unavailable"
            assert res.verdict == "unknown"
            assert "403" in res.reason
            assert "dummy-gsb-key" not in res.reason

    def test_gsb_malicious_match_when_key_present(self, monkeypatch):
        monkeypatch.setattr(ti_providers.settings, "GOOGLE_SAFE_BROWSING_API_KEY", "dummy-key")
        with patch(
            "services.ti_providers._safe_fetch_json",
            return_value=({"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}, "ok"),
        ):
            res = GoogleSafeBrowsingProvider().lookup("https://phish.example", "phish.example")
            assert res.verdict == "malicious"
            assert res.confidence == "high"

    def test_virustotal_malicious_match_when_key_present(self, monkeypatch):
        monkeypatch.setattr(ti_providers.settings, "VIRUSTOTAL_API_KEY", "dummy-key")
        with patch(
            "services.ti_providers._safe_fetch_json",
            return_value=({"data": {"attributes": {"last_analysis_stats": {"malicious": 4, "suspicious": 1}}}}, "ok"),
        ):
            res = VirusTotalProvider().lookup("https://phish.example", "phish.example")
            assert res.verdict == "malicious"
            assert res.confidence == "high"

    def test_ip_geo_asn_parsing(self):
        with patch(
            "services.ti_providers._safe_fetch_json",
            return_value=({"org": "AS15169 Example Hosting", "country": "US", "region": "California"}, "ok"),
        ):
            res = IPGeoASNProvider().lookup("https://example.com", "example.com", destination_ip="93.184.216.34")
            assert res.status == "available"
            assert res.data["asn"] == "AS15169"
            assert res.data["asn_org"] == "Example Hosting"
            assert "Region-level only" in res.data["approximate_location"]

    def test_rdap_young_domain_flagged_suspicious(self):
        from datetime import datetime, timedelta, timezone
        recent = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        with patch(
            "services.ti_providers._safe_fetch_json",
            return_value=({"events": [{"eventAction": "registration", "eventDate": recent}], "entities": []}, "ok"),
        ):
            res = RDAPProvider().lookup("https://brandnew.example", "brandnew.example")
            assert res.status == "available"
            assert res.verdict == "suspicious"
            assert res.data["domain_age_days"] <= 6

    def test_passive_dns_mocked(self):
        fake_ans = [MagicMock(to_text=lambda: "93.184.216.34")]
        with patch("services.ti_providers.dns.resolver.Resolver") as mock_cls:
            inst = mock_cls.return_value
            inst.resolve.return_value = fake_ans
            res = PassiveDNSProvider().lookup("https://example.com", "example.com")
            assert res.status == "available"
            assert "93.184.216.34" in res.data["A"]

    def test_tls_cert_timeout_handled(self):
        with patch("services.ti_providers.socket.create_connection", side_effect=TimeoutError):
            res = TLSCertProvider().lookup("https://example.com", "example.com", destination_ip="93.184.216.34")
            assert res.status == "timeout"
            assert res.verdict == "unknown"
