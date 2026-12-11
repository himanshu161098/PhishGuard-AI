"""
PhishGuard AI — Layered Policy Engine Tests
============================================
"""

from pathlib import Path

from ml.prediction import PhishingModelPredictor
from policy.policy_engine import PolicyEngine, ThreatIntelSignal
from services.threat_cache import ThreatCache


LIVE_MODEL = Path(__file__).resolve().parent.parent / "models" / "phishing_rf_9_live.joblib"


class FakeHighRiskPredictor(PhishingModelPredictor):
    """Test double that returns phishing for rf-9-live-v1."""

    def __init__(self, version="rf-9-live-v1"):
        super().__init__(LIVE_MODEL)
        self.is_loaded = True
        self.model_version = version
        self.model = object()

    def predict_from_extraction(self, extraction, **kwargs):
        from ml.prediction import ModelPrediction
        return ModelPrediction(
            status="phishing",
            model_version=self.model_version,
            phishing_probability=0.92,
            reason="Test high risk",
        )


class FakeSafePredictor(PhishingModelPredictor):
    """Test double that returns safe."""

    def __init__(self, version="rf-9-live-v1"):
        super().__init__(LIVE_MODEL)
        self.is_loaded = True
        self.model_version = version
        self.model = object()

    def predict_from_extraction(self, extraction, **kwargs):
        from ml.prediction import ModelPrediction
        return ModelPrediction(
            status="safe",
            model_version=self.model_version,
            phishing_probability=0.05,
            reason="Test low risk",
        )


class TestPolicyEngine:
    """Verify layered precedence and advisory-only live ML safety."""

    def test_advisory_live_model_never_auto_blocks(self):
        engine = PolicyEngine(predictor=FakeHighRiskPredictor("rf-9-live-v1"))
        res = engine.evaluate_url("https://example-unconfirmed.com/login")
        # Must warn (uncertain), NEVER block on rf-9-live-v1 alone
        assert res.classification == "uncertain"
        assert res.decision == "warn"
        assert "advisory" in res.user_message.lower()

    def test_ti_malicious_overrides_ml_safe(self):
        engine = PolicyEngine(predictor=FakeSafePredictor("rf-9-live-v1"))
        ti = ThreatIntelSignal(verdict="malicious", provider="test_ti", reason="Known phish")
        res = engine.evaluate_url("https://confirmed-phish.example/login", ti_signal=ti)
        assert res.classification == "phishing"
        assert res.decision == "block"
        assert "ti_malicious" in res.reason_codes

    def test_cache_malicious_blocks_immediately(self):
        cache = ThreatCache()
        cache.set("evil.example.org", verdict="malicious", source="test_blocklist", reason="Verified test phish")
        engine = PolicyEngine(predictor=FakeSafePredictor("rf-9-live-v1"), threat_cache=cache)
        res = engine.evaluate_url("https://evil.example.org/signin")
        assert res.classification == "phishing"
        assert res.decision == "block"
        assert "known_threat_match" in res.reason_codes

    def test_ssrf_url_not_checked(self):
        engine = PolicyEngine(predictor=FakeSafePredictor("rf-9-live-v1"))
        res = engine.evaluate_url("http://169.254.169.254/latest/meta-data/")
        assert res.classification == "unavailable"
        assert res.decision == "not_checked"
        assert "ssrf_blocked" in res.reason_codes

    def test_unavailable_when_no_model_and_no_ti(self):
        engine = PolicyEngine(predictor=None)
        res = engine.evaluate_url("https://example.com")
        assert res.classification == "unavailable"
        assert res.decision == "not_checked"
