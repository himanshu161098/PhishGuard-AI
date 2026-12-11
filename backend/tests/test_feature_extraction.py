"""
PhishGuard AI — Honest Live Feature Extraction Tests
=====================================================
"""

from ml.feature_extraction import (
    LIVE_LEXICAL_FEATURES,
    extract_live_features,
)


class TestLiveFeatureExtraction:
    """Verify lexical extraction, SSRF blocking, and honest missing-feature handling."""

    def test_clean_https_url_lexical(self):
        res = extract_live_features("https://example.com/login", enable_network_checks=False)
        assert res.valid_url is True
        assert res.ssrf_blocked is False
        assert res.is_sufficient_for_prediction is True
        assert res.features["having_IP_Address"] == 1
        assert res.features["URL_Length"] == 1
        assert res.features["having_At_Symbol"] == 1
        assert res.features["Prefix_Suffix"] == 1
        # Unavailable features must remain None (never fabricated)
        assert res.features["Page_Rank"] is None
        assert res.features["web_traffic"] is None
        assert res.to_vector(["having_IP_Address", "Page_Rank"]) is None

    def test_suspicious_lexical_indicators(self):
        url = "http://93.184.216.34:8080/login@evil.com/a/b//redirect"
        res = extract_live_features(url, enable_network_checks=False)
        assert res.valid_url is True
        assert res.features["having_IP_Address"] == -1
        assert res.features["having_At_Symbol"] == -1
        assert res.features["double_slash_redirecting"] == -1
        assert res.features["port"] == -1

    def test_https_token_in_domain_detected(self):
        res = extract_live_features("http://https-verify-account.example.com/login", enable_network_checks=False)
        assert res.features["HTTPS_token"] == -1

    def test_shortener_detected(self):
        res = extract_live_features("https://bit.ly/3xyz", enable_network_checks=False)
        assert res.features["Shortining_Service"] == -1

    def test_ssrf_private_ip_blocked(self):
        for bad_url in [
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
        ]:
            res = extract_live_features(bad_url, enable_network_checks=False)
            assert res.ssrf_blocked is True
            assert res.is_sufficient_for_prediction is False

    def test_invalid_schemes_rejected(self):
        for bad_url in ["file:///etc/passwd", "javascript:alert(1)", ""]:
            res = extract_live_features(bad_url, enable_network_checks=False)
            assert res.valid_url is False
            assert res.is_sufficient_for_prediction is False

    def test_lexical_vector_ordered_correctly(self):
        res = extract_live_features("https://www.google.com", enable_network_checks=False)
        vec = res.to_vector(LIVE_LEXICAL_FEATURES)
        assert vec is not None
        assert len(vec) == len(LIVE_LEXICAL_FEATURES)
