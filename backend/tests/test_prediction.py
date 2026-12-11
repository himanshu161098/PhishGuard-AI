"""
PhishGuard AI — Model Loading & Honest Prediction Tests
=======================================================
"""

from pathlib import Path
import pytest

from ml.feature_extraction import extract_live_features
from ml.prediction import PhishingModelPredictor


MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
LIVE_MODEL = MODELS_DIR / "phishing_rf_9_live.joblib"
BENCHMARK_MODEL = MODELS_DIR / "phishing_rf_30_benchmark.joblib"


class TestPhishingModelPredictor:
    """Verify model loading, validation, and honest uncertainty handling."""

    def test_unloaded_model_returns_unavailable(self):
        predictor = PhishingModelPredictor(LIVE_MODEL)
        ext = extract_live_features("https://example.com", enable_network_checks=False)
        pred = predictor.predict_from_extraction(ext)
        assert pred.status == "unavailable"
        assert pred.model_version == "none"

    def test_missing_model_file_raises(self, tmp_path):
        predictor = PhishingModelPredictor(tmp_path / "missing.joblib")
        with pytest.raises(FileNotFoundError):
            predictor.load()

    @pytest.mark.skipif(not LIVE_MODEL.exists(), reason="Live model not trained yet")
    def test_live_model_load_and_predict(self):
        predictor = PhishingModelPredictor(LIVE_MODEL)
        predictor.load()
        assert predictor.is_loaded is True
        assert predictor.model_version == "rf-9-live-v1"
        assert len(predictor.feature_names) == 9

        ext = extract_live_features("https://example.com", enable_network_checks=False)
        pred = predictor.predict_from_extraction(ext)
        assert pred.status in ("safe", "phishing", "uncertain")
        assert pred.phishing_probability is not None
        assert 0.0 <= pred.phishing_probability <= 1.0

    @pytest.mark.skipif(not LIVE_MODEL.exists(), reason="Live model not trained yet")
    def test_ssrf_url_returns_unavailable(self):
        predictor = PhishingModelPredictor(LIVE_MODEL)
        predictor.load()
        ext = extract_live_features("http://127.0.0.1/login", enable_network_checks=False)
        pred = predictor.predict_from_extraction(ext)
        assert pred.status == "unavailable"

    @pytest.mark.skipif(not BENCHMARK_MODEL.exists(), reason="Benchmark model not trained yet")
    def test_30_feature_model_returns_uncertain_on_live_url(self):
        """When a 30-feature model is given a live URL with missing features,
        it must honestly return 'uncertain' instead of fabricating dummy values."""
        predictor = PhishingModelPredictor(BENCHMARK_MODEL)
        predictor.load()
        ext = extract_live_features("https://example.com", enable_network_checks=False)
        pred = predictor.predict_from_extraction(ext)
        assert pred.status == "uncertain"
        assert pred.missing_features is not None
        assert len(pred.missing_features) == 21  # 30 - 9 lexical features
