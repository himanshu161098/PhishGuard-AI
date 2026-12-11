"""
PhishGuard AI — Common Detection API Response Schema
=====================================================

This module defines the canonical JSON response structures used by every
PhishGuard client (Web Dashboard, Browser Extension, Desktop Companion,
Android, iOS).  All detection endpoints MUST return responses that conform
to these schemas so that clients can rely on a single parsing contract.

Reference: Build Kit — Decision 4 (Common Detection Response Schema)
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


# ── Enumerations ──────────────────────────────────────────────

class Classification(str, Enum):
    """Allowed classification values (Build Kit Decision 4)."""
    SAFE = "safe"
    PHISHING = "phishing"
    UNCERTAIN = "uncertain"
    UNAVAILABLE = "unavailable"


class Decision(str, Enum):
    """Allowed policy decision values (Build Kit Decision 4)."""
    ALLOW = "allow"
    BLOCK = "block"
    WARN = "warn"
    NOT_CHECKED = "not_checked"


class ReasonCode(str, Enum):
    """Standardised reason codes that explain WHY a decision was made."""
    KNOWN_THREAT_MATCH = "known_threat_match"
    TI_MALICIOUS = "ti_malicious"
    TI_SUSPICIOUS = "ti_suspicious"
    MODEL_HIGH_RISK = "model_high_risk"
    MODEL_LOW_RISK = "model_low_risk"
    MODEL_UNCERTAIN = "model_uncertain"
    FEATURES_UNAVAILABLE = "features_unavailable"
    INVALID_URL = "invalid_url"
    SSRF_BLOCKED = "ssrf_blocked"
    PRIVATE_IP_BLOCKED = "private_ip_blocked"
    SERVICE_UNAVAILABLE = "service_unavailable"
    CACHE_HIT_SAFE = "cache_hit_safe"
    CACHE_HIT_MALICIOUS = "cache_hit_malicious"
    USER_ALLOWLISTED = "user_allowlisted"
    USER_BLOCKLISTED = "user_blocklisted"
    DNS_NO_RECORD = "dns_no_record"
    TLS_INVALID = "tls_invalid"
    DOMAIN_TOO_YOUNG = "domain_too_young"


# ── Detection Response ────────────────────────────────────────

@dataclass
class DetectionResponse:
    """
    The canonical detection result returned by ``POST /api/v1/scan``.

    Every field is documented so that all platform clients can parse the
    response identically.

    Attributes
    ----------
    request_id : str
        A unique identifier for this scan request (UUID4).
    url : str
        The normalised URL that was evaluated.
    classification : str
        One of ``safe``, ``phishing``, ``uncertain``, ``unavailable``.
    decision : str
        One of ``allow``, ``block``, ``warn``, ``not_checked``.
    reason_codes : list[str]
        Machine-readable codes explaining why the decision was made.
    model_version : str
        Identifier of the ML model used (e.g. ``rf-v1``), or ``"none"``
        if model inference was skipped.
    checked_at : str
        ISO-8601 UTC timestamp of when the scan completed.
    user_message : str
        A short, human-friendly explanation suitable for display in any
        client UI.
    confidence_note : str | None
        Optional caveat about result reliability (e.g. missing features).
    evidence_summary : dict | None
        Optional abbreviated threat-intelligence evidence for inline
        display.  Full investigation data is available via the
        ``/api/v1/investigate`` endpoint.
    """

    url: str
    classification: str
    decision: str
    reason_codes: list[str]
    user_message: str
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    model_version: str = "none"
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    confidence_note: Optional[str] = None
    evidence_summary: Optional[dict[str, Any]] = None

    # ── Serialisation helpers ─────────────────────────────────

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""
        d = asdict(self)
        # Strip None optional fields to keep payloads clean
        return {k: v for k, v in d.items() if v is not None}

    # ── Factory helpers ───────────────────────────────────────

    @classmethod
    def safe(cls, url: str, reason_codes: list[str] | None = None,
             model_version: str = "none", **kwargs) -> "DetectionResponse":
        """Convenience factory for a SAFE / ALLOW result."""
        return cls(
            url=url,
            classification=Classification.SAFE.value,
            decision=Decision.ALLOW.value,
            reason_codes=reason_codes or [ReasonCode.MODEL_LOW_RISK.value],
            model_version=model_version,
            user_message=(
                "Available checks did not identify a threat for this URL. "
                "Note: no scanner can guarantee a website is completely safe."
            ),
            **kwargs,
        )

    @classmethod
    def phishing(cls, url: str, reason_codes: list[str] | None = None,
                 model_version: str = "none", **kwargs) -> "DetectionResponse":
        """Convenience factory for a PHISHING / BLOCK result."""
        return cls(
            url=url,
            classification=Classification.PHISHING.value,
            decision=Decision.BLOCK.value,
            reason_codes=reason_codes or [ReasonCode.MODEL_HIGH_RISK.value],
            model_version=model_version,
            user_message=(
                "This destination has been identified as a potential phishing "
                "website. Do not enter passwords or payment information."
            ),
            **kwargs,
        )

    @classmethod
    def uncertain(cls, url: str, reason_codes: list[str] | None = None,
                  model_version: str = "none",
                  confidence_note: str | None = None,
                  **kwargs) -> "DetectionResponse":
        """Convenience factory for an UNCERTAIN / WARN result."""
        return cls(
            url=url,
            classification=Classification.UNCERTAIN.value,
            decision=Decision.WARN.value,
            reason_codes=reason_codes or [ReasonCode.MODEL_UNCERTAIN.value],
            model_version=model_version,
            user_message=(
                "PhishGuard could not determine the safety of this URL with "
                "sufficient confidence. Proceed with caution."
            ),
            confidence_note=confidence_note,
            **kwargs,
        )

    @classmethod
    def unavailable(cls, url: str, reason_codes: list[str] | None = None,
                    **kwargs) -> "DetectionResponse":
        """Convenience factory for UNAVAILABLE / NOT_CHECKED result."""
        return cls(
            url=url,
            classification=Classification.UNAVAILABLE.value,
            decision=Decision.NOT_CHECKED.value,
            reason_codes=reason_codes or [
                ReasonCode.SERVICE_UNAVAILABLE.value
            ],
            model_version="none",
            user_message=(
                "PhishGuard was unable to complete the safety check for this "
                "URL. The detection service may be temporarily unavailable."
            ),
            **kwargs,
        )

    @classmethod
    def invalid_url(cls, url: str, **kwargs) -> "DetectionResponse":
        """Convenience factory for an INVALID URL rejection."""
        return cls(
            url=url,
            classification=Classification.UNAVAILABLE.value,
            decision=Decision.NOT_CHECKED.value,
            reason_codes=[ReasonCode.INVALID_URL.value],
            model_version="none",
            user_message=(
                "The submitted URL is invalid or uses an unsupported scheme. "
                "Only http:// and https:// URLs are accepted."
            ),
            **kwargs,
        )

    @classmethod
    def ssrf_blocked(cls, url: str, **kwargs) -> "DetectionResponse":
        """Convenience factory for SSRF / private-IP rejection."""
        return cls(
            url=url,
            classification=Classification.UNAVAILABLE.value,
            decision=Decision.NOT_CHECKED.value,
            reason_codes=[
                ReasonCode.SSRF_BLOCKED.value,
                ReasonCode.PRIVATE_IP_BLOCKED.value,
            ],
            model_version="none",
            user_message=(
                "The submitted URL resolves to a private or reserved IP "
                "address and cannot be scanned for security reasons."
            ),
            **kwargs,
        )


# ── Health Response ───────────────────────────────────────────

@dataclass
class HealthResponse:
    """
    Response for ``GET /api/v1/health``.

    Reports backend readiness, loaded model version, and the availability
    of each configured Threat Intelligence provider.
    """

    status: str  # "healthy" | "degraded" | "unavailable"
    model_loaded: bool
    model_version: str
    ti_providers: dict[str, str]  # provider_name → "available"|"unavailable"|"disabled"
    cache_mode: str = "memory"    # "redis" | "memory" | "memory_fallback" | "unavailable"
    is_shared: bool = False
    api_version: str = "v1"
    server_time: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ── Error Response ────────────────────────────────────────────

@dataclass
class ErrorResponse:
    """
    Standardised error envelope for all 4xx / 5xx responses.

    Never exposes internal stack traces or secrets.
    """

    error: str          # Short error code, e.g. "validation_error"
    message: str        # Human-readable description
    status_code: int = 400
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ── Investigation Report ─────────────────────────────────────

@dataclass
class InvestigationReport:
    """
    Detailed Threat Intelligence investigation result returned by
    ``POST /api/v1/investigate`` or ``GET /api/v1/investigate/<request_id>``.
    """

    request_id: str
    url: str
    domain: str
    investigated_at: str
    investigation_status: str = "completed"   # "completed" | "partial" | "blocked" | "unavailable"
    confidence_level: str = "low"             # "high" | "medium" | "low" | "none"
    destination_ip: Optional[str] = None
    ip_type: Optional[str] = None             # "public" | "private" | "unknown"
    asn: Optional[str] = None
    asn_org: Optional[str] = None             # ISP / hosting provider
    approximate_location: Optional[str] = None  # Region-level only
    dns_records: Optional[dict[str, Any]] = None
    rdap_info: Optional[dict[str, Any]] = None
    tls_certificate: Optional[dict[str, Any]] = None
    external_ti_matches: Optional[list[dict[str, Any]]] = None
    evidence_items: Optional[list[dict[str, Any]]] = None
    investigation_notes: Optional[list[str]] = None
    limitations: Optional[list[str]] = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return {k: v for k, v in d.items() if v is not None}


# ── Scan History Entry ────────────────────────────────────────

@dataclass
class ScanHistoryEntry:
    """
    A single entry in the user's scan history.
    """

    request_id: str
    url: str
    classification: str
    decision: str
    reason_codes: list[str]
    model_version: str
    checked_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
