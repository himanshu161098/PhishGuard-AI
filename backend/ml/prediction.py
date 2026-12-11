"""
PhishGuard AI — Model Loading & Honest Prediction Service
==========================================================

Loads a serialized Joblib Random Forest artifact, validates its feature
schema, and runs inference on a ``FeatureExtractionResult``.

If required features are unavailable, or no model is loaded, returns an
honest ``uncertain`` or ``unavailable`` prediction rather than fabricating
missing feature values.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import joblib
import numpy as np

from ml.feature_extraction import FeatureExtractionResult


@dataclass
class ModelPrediction:
    """Structured ML inference output."""

    status: str  # "safe" | "phishing" | "uncertain" | "unavailable"
    model_version: str
    phishing_probability: Optional[float] = None
    missing_features: list[str] | None = None
    reason: str = ""


class PhishingModelPredictor:
    """Loads and validates a Joblib Random Forest artifact for inference."""

    def __init__(self, model_path: str | Path) -> None:
        self.model_path = Path(model_path)
        self.model = None
        self.model_version = "none"
        self.feature_names: list[str] = []
        self.is_loaded = False

    def load(self) -> None:
        """Load and validate the Joblib model artifact."""
        if not self.model_path.exists():
            raise FileNotFoundError(f"Model file not found: {self.model_path}")
        artifact = joblib.load(self.model_path)
        if not isinstance(artifact, dict) or "model" not in artifact or "feature_names" not in artifact:
            raise ValueError("Invalid model artifact format.")
        self.model = artifact["model"]
        self.model_version = str(artifact.get("model_version", "unknown"))
        self.feature_names = list(artifact["feature_names"])
        self.is_loaded = True

    def predict_from_extraction(
        self,
        extraction: FeatureExtractionResult,
        high_risk_threshold: float = 0.70,
        low_risk_threshold: float = 0.30,
    ) -> ModelPrediction:
        """
        Predict classification honestly from extracted features.

        Returns ``unavailable`` if the model is not loaded or URL is invalid/
        SSRF-blocked, and ``uncertain`` if required features are missing or
        probability falls in the ambiguous band.
        """
        if not self.is_loaded or self.model is None:
            return ModelPrediction(
                status="unavailable",
                model_version="none",
                reason="ML model is not loaded.",
            )

        if not extraction.valid_url or extraction.ssrf_blocked:
            return ModelPrediction(
                status="unavailable",
                model_version=self.model_version,
                reason="URL is invalid or SSRF-blocked.",
            )

        vec = extraction.to_vector(self.feature_names)
        if vec is None:
            missing = [f for f in self.feature_names if extraction.features.get(f) is None]
            return ModelPrediction(
                status="uncertain",
                model_version=self.model_version,
                missing_features=missing,
                reason=f"Missing {len(missing)} required feature(s); refusing to fabricate values.",
            )

        X = np.array([vec], dtype=np.int64)
        proba = float(self.model.predict_proba(X)[0][1])  # class 1 = phishing

        if proba >= high_risk_threshold:
            status = "phishing"
        elif proba <= low_risk_threshold:
            status = "safe"
        else:
            status = "uncertain"

        return ModelPrediction(
            status=status,
            model_version=self.model_version,
            phishing_probability=round(proba, 4),
            reason="Inference completed on verified features.",
        )
