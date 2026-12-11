"""
PhishGuard AI — Layered Policy Engine
======================================

Combines evidence in strict order (Build Kit Decision 5):
1. URL syntax & SSRF validation
2. Local known-threat cache
3. Threat Intelligence verdict (when provided)
4. ML model inference (advisory-only for ``rf-9-live-v1``)

CRITICAL SAFETY RULE (Post-Phase 2 Audit):
The 9-feature live lexical model (``rf-9-live-v1``) has a ~30% false
positive rate on the UCI dataset. Therefore, its prediction MUST NEVER
automatically trigger ``decision="block"`` on its own. Instead:
- High-risk ML output without confirmed TI match -> ``uncertain`` / ``warn``
- Confirmed TI or known-threat cache match -> ``phishing`` / ``block``
  (cannot be overridden by an ML ``safe`` prediction).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from api.schemas import Classification, Decision, DetectionResponse, ReasonCode
from ml.feature_extraction import extract_live_features
from ml.prediction import PhishingModelPredictor
from services.threat_cache import ThreatCache
from services.url_validator import validate_and_normalize_url


@dataclass
class ThreatIntelSignal:
    """Normalised Threat Intelligence input for the Policy Engine."""

    verdict: str = "unknown"  # "malicious" | "suspicious" | "clean" | "unavailable" | "unknown"
    provider: str = ""
    reason: str = ""


class PolicyEngine:
    """Deterministic layered policy engine for URL classification."""

    def __init__(
        self,
        predictor: Optional[PhishingModelPredictor] = None,
        threat_cache: Optional[ThreatCache] = None,
        advisory_only_models: set[str] | None = None,
        investigation_service: Any = None,
    ) -> None:
        self.predictor = predictor
        self.threat_cache = threat_cache or ThreatCache()
        self.advisory_only_models = advisory_only_models or {"rf-9-live-v1"}
        self.investigation_service = investigation_service

    def evaluate_url(
        self,
        raw_url: str,
        ti_signal: Optional[ThreatIntelSignal] = None,
        resolve_dns: bool = False,
        run_ti: bool = False,
    ) -> DetectionResponse:
        """Run the full layered detection pipeline and return a DetectionResponse."""
        # Layer 1: URL validation & SSRF guard
        val = validate_and_normalize_url(raw_url, resolve_dns=resolve_dns)
        if not val.is_valid:
            return DetectionResponse.invalid_url(str(raw_url))
        if val.ssrf_blocked:
            return DetectionResponse.ssrf_blocked(val.original_url)

        norm_url = val.normalized_url

        # Layer 2: Local known-threat cache
        cached = self.threat_cache.lookup(norm_url)
        if cached is not None:
            if cached.verdict == "malicious":
                return DetectionResponse.phishing(
                    url=norm_url,
                    reason_codes=[
                        ReasonCode.KNOWN_THREAT_MATCH.value,
                        ReasonCode.CACHE_HIT_MALICIOUS.value,
                    ],
                    model_version=self.predictor.model_version if self.predictor else "none",
                    evidence_summary={"cache_source": cached.source, "reason": cached.reason},
                )
            if cached.verdict == "safe":
                return DetectionResponse.safe(
                    url=norm_url,
                    reason_codes=[ReasonCode.CACHE_HIT_SAFE.value],
                    model_version=self.predictor.model_version if self.predictor else "none",
                )

        # Layer 3: Threat Intelligence (authoritative if confirmed malicious)
        ti_evidence: Optional[dict[str, Any]] = None
        if ti_signal is None and run_ti and self.investigation_service is not None:
            inv_fn = getattr(
                self.investigation_service,
                "investigate_fast",
                self.investigation_service.investigate,
            )
            outcome = inv_fn(norm_url)
            ti_signal = outcome.ti_signal
            ti_evidence = {
                "destination_ip": outcome.report.destination_ip,
                "asn_org": outcome.report.asn_org,
                "approximate_location": outcome.report.approximate_location,
                "investigation_status": outcome.report.investigation_status,
                "confidence_level": outcome.report.confidence_level,
            }

        if ti_signal is not None and ti_signal.verdict == "malicious":
            return DetectionResponse.phishing(
                url=norm_url,
                reason_codes=[ReasonCode.TI_MALICIOUS.value],
                model_version=self.predictor.model_version if self.predictor else "none",
                evidence_summary={
                    "ti_provider": ti_signal.provider,
                    "reason": ti_signal.reason,
                    **(ti_evidence or {}),
                },
            )

        # Layer 4: ML feature extraction & inference
        if self.predictor is None or not self.predictor.is_loaded:
            if ti_signal is not None and ti_signal.verdict == "suspicious":
                return DetectionResponse.uncertain(
                    url=norm_url,
                    reason_codes=[ReasonCode.TI_SUSPICIOUS.value],
                    confidence_note="ML model unavailable; warning based on Threat Intelligence.",
                )
            return DetectionResponse.unavailable(url=norm_url)

        extraction = extract_live_features(norm_url, enable_network_checks=resolve_dns)
        ml_pred = self.predictor.predict_from_extraction(extraction)

        if ml_pred.status == "unavailable":
            return DetectionResponse.unavailable(url=norm_url)

        is_advisory = ml_pred.model_version in self.advisory_only_models

        # Combine TI suspicious + ML signals
        if ti_signal is not None and ti_signal.verdict == "suspicious":
            return DetectionResponse.uncertain(
                url=norm_url,
                reason_codes=[ReasonCode.TI_SUSPICIOUS.value, ml_pred.status],
                model_version=ml_pred.model_version,
                confidence_note="Flagged as suspicious by Threat Intelligence; proceed with caution.",
            )

        if ml_pred.status == "phishing":
            if is_advisory:
                # Live 9-feature model is advisory ONLY — never auto-block without TI confirmation
                return DetectionResponse(
                    url=norm_url,
                    classification=Classification.UNCERTAIN.value,
                    decision=Decision.WARN.value,
                    reason_codes=[ReasonCode.MODEL_HIGH_RISK.value],
                    model_version=ml_pred.model_version,
                    user_message=(
                        "Advisory warning: URL lexical patterns look suspicious, "
                        "but Threat Intelligence confirmation is not available. Proceed with caution."
                    ),
                    confidence_note=(
                        "Live 9-feature lexical model is advisory evidence only (~30% FPR) "
                        "and does not auto-block without Threat Intelligence confirmation."
                    ),
                )
            return DetectionResponse.phishing(
                url=norm_url,
                reason_codes=[ReasonCode.MODEL_HIGH_RISK.value],
                model_version=ml_pred.model_version,
            )

        if ml_pred.status == "uncertain":
            return DetectionResponse.uncertain(
                url=norm_url,
                reason_codes=[ReasonCode.MODEL_UNCERTAIN.value],
                model_version=ml_pred.model_version,
                confidence_note=ml_pred.reason,
            )

        # ml_pred.status == "safe"
        return DetectionResponse.safe(
            url=norm_url,
            reason_codes=[ReasonCode.MODEL_LOW_RISK.value],
            model_version=ml_pred.model_version,
            confidence_note=(
                "Advisory lexical check only; no Threat Intelligence match found."
                if is_advisory
                else None
            ),
        )
