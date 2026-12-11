"""
PhishGuard AI — Investigation Service & Export Tests
====================================================
"""

from unittest.mock import patch

from policy.policy_engine import PolicyEngine
from services.investigation import InvestigationService, export_report_markdown
from services.ti_providers import ProviderResult, ThreatIntelProvider
from tests.test_policy_engine import FakeSafePredictor


class MockProvider(ThreatIntelProvider):
    def __init__(self, name: str, result: ProviderResult):
        self.name = name
        self._result = result
        self.calls = 0

    def lookup(self, url: str, domain: str, destination_ip=None) -> ProviderResult:
        self.calls += 1
        return self._result


class TestInvestigationService:
    """Verify TI orchestration, caching, policy override, and export."""

    def test_ssrf_blocked_in_investigation(self):
        svc = InvestigationService(providers=[])
        outcome = svc.investigate("http://127.0.0.1/admin", use_cache=False)
        assert outcome.report.investigation_status == "blocked"
        assert outcome.ti_signal.verdict == "unavailable"

    def test_unavailable_providers_not_treated_as_safe(self):
        p = MockProvider(
            "mock_down",
            ProviderResult(provider="mock_down", status="unavailable", verdict="unknown", confidence="none", reason="Down"),
        )
        svc = InvestigationService(providers=[p], cache_ttl_seconds=60)
        with patch("services.investigation.resolve_and_validate_host", return_value=(["93.184.216.34"], False)):
            outcome = svc.investigate("https://example.com", use_cache=False)
        assert outcome.report.investigation_status == "unavailable"
        assert outcome.ti_signal.verdict == "unavailable"

    def test_cache_prevents_duplicate_provider_calls(self):
        p = MockProvider(
            "mock_clean",
            ProviderResult(provider="mock_clean", status="available", verdict="clean", confidence="medium", reason="Clean"),
        )
        svc = InvestigationService(providers=[p], cache_ttl_seconds=300)
        with patch("services.investigation.resolve_and_validate_host", return_value=(["93.184.216.34"], False)):
            o1 = svc.investigate("https://example.com/a", use_cache=True)
            o2 = svc.investigate("https://example.com/a", use_cache=True)
        assert p.calls == 1
        assert o1.report.request_id == o2.report.request_id

    def test_ti_malicious_overrides_ml_safe_via_policy_engine(self):
        p = MockProvider(
            "urlhaus",
            ProviderResult(provider="urlhaus", status="available", verdict="malicious", confidence="high", reason="Listed"),
        )
        svc = InvestigationService(providers=[p])
        engine = PolicyEngine(predictor=FakeSafePredictor("rf-9-live-v1"), investigation_service=svc)

        with patch("services.investigation.resolve_and_validate_host", return_value=(["93.184.216.34"], False)):
            res = engine.evaluate_url("https://confirmed-bad.example/login", run_ti=True)

        assert res.classification == "phishing"
        assert res.decision == "block"
        assert "ti_malicious" in res.reason_codes

    def test_evidence_timestamps_and_markdown_export(self):
        p = MockProvider(
            "ip_geo_asn",
            ProviderResult(
                provider="ip_geo_asn",
                status="available",
                verdict="unknown",
                confidence="low",
                data={"asn": "AS15169", "asn_org": "Example Host", "approximate_location": "US (Region-level only)"},
                reason="Geo retrieved",
            ),
        )
        svc = InvestigationService(providers=[p])
        with patch("services.investigation.resolve_and_validate_host", return_value=(["93.184.216.34"], False)):
            outcome = svc.investigate("https://example.com", use_cache=False)

        assert outcome.report.evidence_items[0]["timestamp"]
        md = export_report_markdown(outcome.report)
        assert "# PhishGuard AI — Investigation Report" in md
        assert "93.184.216.34" in md
        assert "not necessarily the attacker's personal IP" in md
