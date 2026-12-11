"""
PhishGuard AI — API Schema Tests
=================================

Tests for the common detection response schema defined in
``backend/api/schemas.py``.

These tests verify:
- Schema creation with all fields
- Factory helper methods (safe, phishing, uncertain, unavailable, etc.)
- Serialisation to dict (JSON-ready)
- Enum value constraints
- Required vs. optional fields
- SSRF and invalid-URL convenience responses

Reference: Build Kit Decision 4 (Common Detection Response Schema)
"""

import uuid
from datetime import datetime, timezone

import pytest

from api.schemas import (
    Classification,
    Decision,
    DetectionResponse,
    ErrorResponse,
    HealthResponse,
    InvestigationReport,
    ReasonCode,
    ScanHistoryEntry,
)


# ── Classification & Decision Enum Tests ──────────────────────

class TestEnums:
    """Verify that enum values match the Build Kit specification."""

    def test_classification_values(self):
        """Decision 4: Allowed classifications are safe, phishing,
        uncertain, unavailable."""
        expected = {"safe", "phishing", "uncertain", "unavailable"}
        actual = {c.value for c in Classification}
        assert actual == expected

    def test_decision_values(self):
        """Decision 4: Allowed decisions are allow, block, warn,
        not_checked."""
        expected = {"allow", "block", "warn", "not_checked"}
        actual = {d.value for d in Decision}
        assert actual == expected

    def test_reason_codes_are_strings(self):
        """All reason codes must be valid non-empty strings."""
        for rc in ReasonCode:
            assert isinstance(rc.value, str)
            assert len(rc.value) > 0


# ── DetectionResponse Tests ───────────────────────────────────

class TestDetectionResponse:
    """Verify the canonical detection response schema."""

    def test_manual_construction(self):
        """A manually constructed response has all required fields."""
        resp = DetectionResponse(
            url="https://example.com",
            classification=Classification.SAFE.value,
            decision=Decision.ALLOW.value,
            reason_codes=[ReasonCode.MODEL_LOW_RISK.value],
            user_message="Test message",
            model_version="rf-v1",
        )
        assert resp.url == "https://example.com"
        assert resp.classification == "safe"
        assert resp.decision == "allow"
        assert resp.model_version == "rf-v1"
        assert isinstance(resp.request_id, str)
        assert len(resp.request_id) > 0
        assert isinstance(resp.checked_at, str)

    def test_request_id_is_unique(self):
        """Each response gets a unique request_id."""
        r1 = DetectionResponse.safe("https://a.com")
        r2 = DetectionResponse.safe("https://b.com")
        assert r1.request_id != r2.request_id

    def test_checked_at_is_iso8601(self):
        """checked_at should be a valid ISO-8601 timestamp."""
        resp = DetectionResponse.safe("https://example.com")
        # Should parse without error
        dt = datetime.fromisoformat(resp.checked_at)
        assert dt.tzinfo is not None  # Must be timezone-aware

    def test_to_dict_strips_none(self):
        """to_dict() should omit fields that are None."""
        resp = DetectionResponse.safe("https://example.com")
        d = resp.to_dict()
        assert "confidence_note" not in d
        assert "evidence_summary" not in d
        # Required fields must be present
        assert "url" in d
        assert "classification" in d
        assert "decision" in d
        assert "reason_codes" in d
        assert "request_id" in d
        assert "checked_at" in d
        assert "user_message" in d
        assert "model_version" in d

    def test_to_dict_includes_optional_when_set(self):
        """to_dict() should include optional fields when they have values."""
        resp = DetectionResponse.uncertain(
            "https://example.com",
            confidence_note="Some features were unavailable.",
        )
        d = resp.to_dict()
        assert d["confidence_note"] == "Some features were unavailable."


# ── Factory Method Tests ──────────────────────────────────────

class TestFactoryMethods:
    """Verify convenience factory methods produce correct classifications
    and decisions."""

    def test_safe_factory(self):
        resp = DetectionResponse.safe("https://safe.com", model_version="rf-v1")
        assert resp.classification == "safe"
        assert resp.decision == "allow"
        assert resp.model_version == "rf-v1"
        assert "model_low_risk" in resp.reason_codes
        assert "guarantee" not in resp.user_message.lower() or \
               "no scanner can guarantee" in resp.user_message.lower()

    def test_phishing_factory(self):
        resp = DetectionResponse.phishing("https://evil.com")
        assert resp.classification == "phishing"
        assert resp.decision == "block"
        assert "model_high_risk" in resp.reason_codes
        assert "password" in resp.user_message.lower() or \
               "phishing" in resp.user_message.lower()

    def test_uncertain_factory(self):
        resp = DetectionResponse.uncertain(
            "https://unknown.com",
            confidence_note="Missing 17 of 30 features.",
        )
        assert resp.classification == "uncertain"
        assert resp.decision == "warn"
        assert "model_uncertain" in resp.reason_codes
        assert resp.confidence_note == "Missing 17 of 30 features."

    def test_unavailable_factory(self):
        resp = DetectionResponse.unavailable("https://down.com")
        assert resp.classification == "unavailable"
        assert resp.decision == "not_checked"
        assert "service_unavailable" in resp.reason_codes

    def test_invalid_url_factory(self):
        resp = DetectionResponse.invalid_url("ftp://bad-scheme.com")
        assert resp.classification == "unavailable"
        assert resp.decision == "not_checked"
        assert "invalid_url" in resp.reason_codes

    def test_ssrf_blocked_factory(self):
        resp = DetectionResponse.ssrf_blocked("http://127.0.0.1")
        assert resp.classification == "unavailable"
        assert resp.decision == "not_checked"
        assert "ssrf_blocked" in resp.reason_codes
        assert "private_ip_blocked" in resp.reason_codes

    def test_custom_reason_codes(self):
        resp = DetectionResponse.phishing(
            "https://evil.com",
            reason_codes=[
                ReasonCode.KNOWN_THREAT_MATCH.value,
                ReasonCode.TI_MALICIOUS.value,
            ],
        )
        assert "known_threat_match" in resp.reason_codes
        assert "ti_malicious" in resp.reason_codes


# ── HealthResponse Tests ──────────────────────────────────────

class TestHealthResponse:
    """Verify the health check response schema."""

    def test_health_response_creation(self):
        resp = HealthResponse(
            status="healthy",
            model_loaded=True,
            model_version="rf-v1",
            ti_providers={
                "passive_dns": "available",
                "virustotal": "disabled",
            },
        )
        d = resp.to_dict()
        assert d["status"] == "healthy"
        assert d["model_loaded"] is True
        assert d["model_version"] == "rf-v1"
        assert d["api_version"] == "v1"
        assert "passive_dns" in d["ti_providers"]
        assert d["ti_providers"]["virustotal"] == "disabled"

    def test_health_response_degraded(self):
        resp = HealthResponse(
            status="degraded",
            model_loaded=False,
            model_version="none",
            ti_providers={},
        )
        assert resp.status == "degraded"
        assert resp.model_loaded is False


# ── ErrorResponse Tests ───────────────────────────────────────

class TestErrorResponse:
    """Verify the standardised error response schema."""

    def test_error_response_creation(self):
        resp = ErrorResponse(
            error="validation_error",
            message="URL is required.",
            status_code=400,
        )
        d = resp.to_dict()
        assert d["error"] == "validation_error"
        assert d["message"] == "URL is required."
        assert d["status_code"] == 400
        assert "request_id" in d

    def test_error_response_does_not_leak_internals(self):
        """Error messages should be safe generic strings."""
        resp = ErrorResponse(
            error="internal_error",
            message="An unexpected error occurred.",
            status_code=500,
        )
        d = resp.to_dict()
        # Must not contain stack traces or file paths
        assert "Traceback" not in d["message"]
        assert "\\backend\\" not in d["message"]


# ── InvestigationReport Tests ─────────────────────────────────

class TestInvestigationReport:
    """Verify the TI investigation report schema."""

    def test_minimal_report(self):
        report = InvestigationReport(
            request_id=str(uuid.uuid4()),
            url="https://suspicious.com",
            domain="suspicious.com",
            investigated_at=datetime.now(timezone.utc).isoformat(),
        )
        d = report.to_dict()
        assert "url" in d
        assert "domain" in d
        # Optional fields should be omitted when None
        assert "destination_ip" not in d
        assert "asn" not in d

    def test_full_report(self):
        report = InvestigationReport(
            request_id=str(uuid.uuid4()),
            url="https://suspicious.com",
            domain="suspicious.com",
            investigated_at=datetime.now(timezone.utc).isoformat(),
            destination_ip="93.184.216.34",
            ip_type="public",
            asn="AS15169",
            asn_org="Example Hosting",
            approximate_location="United States (Region-level only)",
            dns_records={"A": ["93.184.216.34"]},
            tls_certificate={"issuer": "Let's Encrypt"},
            limitations=[
                "Destination Server IP is the hosting server IP.",
                "Location is region-level only.",
            ],
        )
        d = report.to_dict()
        assert d["destination_ip"] == "93.184.216.34"
        assert d["ip_type"] == "public"
        assert len(d["limitations"]) == 2


# ── ScanHistoryEntry Tests ────────────────────────────────────

class TestScanHistoryEntry:
    """Verify the scan history entry schema."""

    def test_history_entry(self):
        entry = ScanHistoryEntry(
            request_id=str(uuid.uuid4()),
            url="https://example.com",
            classification="safe",
            decision="allow",
            reason_codes=["model_low_risk"],
            model_version="rf-v1",
            checked_at=datetime.now(timezone.utc).isoformat(),
        )
        d = entry.to_dict()
        assert d["classification"] == "safe"
        assert d["decision"] == "allow"
        assert isinstance(d["reason_codes"], list)
