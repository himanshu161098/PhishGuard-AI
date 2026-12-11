"""
PhishGuard AI — Threat Intelligence Investigation Service
==========================================================

Orchestrates modular Threat Intelligence providers, enforces SSRF & DNS
rebinding protection, caches results with TTL, builds structured
``InvestigationReport`` objects, and exports reports in JSON or Markdown.
"""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from api.schemas import InvestigationReport
from policy.policy_engine import ThreatIntelSignal
from services.ti_providers import (
    GoogleSafeBrowsingProvider,
    IPGeoASNProvider,
    PassiveDNSProvider,
    ProviderResult,
    RDAPProvider,
    TLSCertProvider,
    ThreatIntelProvider,
    URLhausProvider,
    VirusTotalProvider,
)
from services.url_validator import (
    resolve_and_validate_host,
    validate_and_normalize_url,
)

MANDATORY_LIMITATIONS = [
    "Destination Server IP is the hosting server's IP, not necessarily the attacker's personal IP.",
    "Approximate Server Location is region-level only and does not identify a person's exact physical location.",
    "PhishGuard AI never automatically opens, renders, or executes suspicious webpage content.",
]


@dataclass
class InvestigationOutcome:
    """Combined investigation report and Policy Engine TI signal."""

    report: InvestigationReport
    ti_signal: ThreatIntelSignal


class InvestigationService:
    """Runs passive & external Threat Intelligence checks with caching."""

    def __init__(
        self,
        providers: Optional[list[ThreatIntelProvider]] = None,
        cache_ttl_seconds: int = 900,
    ) -> None:
        self.providers: list[ThreatIntelProvider] = providers or [
            PassiveDNSProvider(),
            IPGeoASNProvider(),
            RDAPProvider(),
            TLSCertProvider(),
            URLhausProvider(),
            GoogleSafeBrowsingProvider(),
            VirusTotalProvider(),
        ]
        self._cache_ttl = cache_ttl_seconds
        self._cache: dict[str, tuple[float, InvestigationOutcome]] = {}
        self._lock = threading.Lock()

    def provider_statuses(self) -> dict[str, str]:
        """Return configured status for each registered TI provider."""
        return {p.name: p.status_label() for p in self.providers}

    def investigate(
        self,
        raw_url: str,
        request_id: Optional[str] = None,
        use_cache: bool = True,
    ) -> InvestigationOutcome:
        """
        Validate URL, enforce SSRF & DNS rebinding protection, run all
        providers, and return an ``InvestigationOutcome``.
        """
        return self._run_investigation(
            raw_url=raw_url,
            request_id=request_id,
            use_cache=use_cache,
            exclude_providers=None,
        )

    def investigate_fast(
        self,
        raw_url: str,
        request_id: Optional[str] = None,
        use_cache: bool = True,
    ) -> InvestigationOutcome:
        """
        Fast-path investigation for ``/api/v1/scan``: runs all Threat
        Intelligence, TLS, DNS, and IP/ASN lookups in parallel while skipping
        slow RDAP registration lookups (which remain enabled in full
        ``investigate()``).
        """
        return self._run_investigation(
            raw_url=raw_url,
            request_id=request_id,
            use_cache=use_cache,
            exclude_providers={"rdap"},
        )

    def _run_investigation(
        self,
        raw_url: str,
        request_id: Optional[str] = None,
        use_cache: bool = True,
        exclude_providers: Optional[set[str]] = None,
    ) -> InvestigationOutcome:
        req_id = request_id or str(uuid.uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()

        val = validate_and_normalize_url(raw_url, resolve_dns=False)
        if not val.is_valid:
            report = InvestigationReport(
                request_id=req_id,
                url=str(raw_url),
                domain="",
                investigated_at=now_iso,
                investigation_status="blocked",
                confidence_level="none",
                investigation_notes=[val.error_reason],
                limitations=list(MANDATORY_LIMITATIONS),
            )
            return InvestigationOutcome(
                report=report,
                ti_signal=ThreatIntelSignal(verdict="unavailable", provider="validator", reason=val.error_reason),
            )

        norm_url = val.normalized_url
        domain = val.hostname

        cache_key = f"{'fast:' if exclude_providers else 'full:'}{norm_url}"
        if use_cache:
            with self._lock:
                cached = self._cache.get(cache_key)
                if cached and cached[0] > time.time():
                    return cached[1]

        # Resolve once & check ALL IPs against SSRF-blocked ranges (DNS rebinding protection)
        resolved_ips, ssrf_blocked = resolve_and_validate_host(domain)
        if val.ssrf_blocked or ssrf_blocked:
            report = InvestigationReport(
                request_id=req_id,
                url=norm_url,
                domain=domain,
                investigated_at=now_iso,
                investigation_status="blocked",
                confidence_level="none",
                destination_ip=resolved_ips[0] if resolved_ips else None,
                ip_type="private",
                investigation_notes=["SSRF protection blocked private, loopback, or reserved destination IP."],
                limitations=list(MANDATORY_LIMITATIONS),
            )
            return InvestigationOutcome(
                report=report,
                ti_signal=ThreatIntelSignal(
                    verdict="unavailable",
                    provider="ssrf_guard",
                    reason="SSRF protection blocked private/reserved IP.",
                ),
            )

        dest_ip = resolved_ips[0] if resolved_ips else None
        ip_type = "public" if dest_ip else "unknown"

        def _run_provider(provider: ThreatIntelProvider) -> ProviderResult:
            try:
                return provider.lookup(norm_url, domain, destination_ip=dest_ip)
            except Exception as exc:  # Defensive isolation per provider
                return ProviderResult(
                    provider=provider.name,
                    status="error",
                    verdict="unknown",
                    confidence="none",
                    reason=f"Provider raised {type(exc).__name__}.",
                )

        active_providers = [
            p for p in self.providers
            if not exclude_providers or p.name not in exclude_providers
        ]

        if len(active_providers) <= 1:
            results = [_run_provider(p) for p in active_providers]
        else:
            with ThreadPoolExecutor(max_workers=len(active_providers)) as pool:
                results = list(pool.map(_run_provider, active_providers))

        outcome = self._aggregate(req_id, norm_url, domain, now_iso, dest_ip, ip_type, results)

        if use_cache:
            with self._lock:
                self._cache[cache_key] = (time.time() + self._cache_ttl, outcome)

        return outcome

    def _aggregate(
        self,
        request_id: str,
        url: str,
        domain: str,
        investigated_at: str,
        dest_ip: Optional[str],
        ip_type: str,
        results: list[ProviderResult],
    ) -> InvestigationOutcome:
        dns_records: Optional[dict[str, Any]] = None
        rdap_info: Optional[dict[str, Any]] = None
        tls_cert: Optional[dict[str, Any]] = None
        asn: Optional[str] = None
        asn_org: Optional[str] = None
        approx_loc: Optional[str] = None
        external_matches: list[dict[str, Any]] = []
        evidence_items: list[dict[str, Any]] = []
        notes: list[str] = []

        malicious_providers: list[str] = []
        suspicious_providers: list[str] = []
        available_count = 0

        for res in results:
            if res.status == "available":
                available_count += 1

            evidence_items.append(
                {
                    "source": res.provider,
                    "status": res.status,
                    "verdict": res.verdict,
                    "confidence": res.confidence,
                    "timestamp": res.checked_at,
                    "summary": res.reason,
                }
            )

            if res.provider == "passive_dns" and res.status == "available":
                dns_records = res.data
            elif res.provider == "rdap" and res.status == "available":
                rdap_info = res.data
            elif res.provider == "tls_cert" and res.data:
                tls_cert = res.data
            elif res.provider == "ip_geo_asn" and res.status == "available":
                asn = res.data.get("asn")
                asn_org = res.data.get("asn_org")
                approx_loc = res.data.get("approximate_location")

            if res.verdict == "malicious":
                malicious_providers.append(res.provider)
                external_matches.append(
                    {
                        "provider": res.provider,
                        "verdict": "malicious",
                        "confidence": res.confidence,
                        "reason": res.reason,
                        "checked_at": res.checked_at,
                    }
                )
            elif res.verdict == "suspicious":
                suspicious_providers.append(res.provider)
                notes.append(f"{res.provider}: {res.reason}")

        if malicious_providers:
            ti_verdict = "malicious"
            confidence = "high"
            ti_signal = ThreatIntelSignal(
                verdict="malicious",
                provider=", ".join(malicious_providers),
                reason=f"Confirmed malicious match from {', '.join(malicious_providers)}.",
            )
        elif suspicious_providers:
            ti_verdict = "suspicious"
            confidence = "medium"
            ti_signal = ThreatIntelSignal(
                verdict="suspicious",
                provider=", ".join(suspicious_providers),
                reason=f"Suspicious indicators from {', '.join(suspicious_providers)}.",
            )
        elif available_count > 0:
            ti_verdict = "clean"
            confidence = "medium"
            ti_signal = ThreatIntelSignal(
                verdict="clean",
                provider="ti_pipeline",
                reason="Available Threat Intelligence providers found no malicious matches.",
            )
        else:
            ti_verdict = "unavailable"
            confidence = "none"
            ti_signal = ThreatIntelSignal(
                verdict="unavailable",
                provider="ti_pipeline",
                reason="No Threat Intelligence providers were available.",
            )

        status_str = "completed" if available_count == len(results) else (
            "partial" if available_count > 0 else "unavailable"
        )

        report = InvestigationReport(
            request_id=request_id,
            url=url,
            domain=domain,
            investigated_at=investigated_at,
            investigation_status=status_str,
            confidence_level=confidence,
            destination_ip=dest_ip,
            ip_type=ip_type,
            asn=asn,
            asn_org=asn_org,
            approximate_location=approx_loc,
            dns_records=dns_records,
            rdap_info=rdap_info,
            tls_certificate=tls_cert,
            external_ti_matches=external_matches,
            evidence_items=evidence_items,
            investigation_notes=notes or [f"Overall Threat Intelligence verdict: {ti_verdict}."],
            limitations=list(MANDATORY_LIMITATIONS),
        )
        return InvestigationOutcome(report=report, ti_signal=ti_signal)


def export_report_markdown(report: InvestigationReport) -> str:
    """Render an ``InvestigationReport`` as an exportable Markdown document."""
    lines = [
        f"# PhishGuard AI — Investigation Report",
        "",
        f"- **Request ID:** `{report.request_id}`",
        f"- **Submitted URL:** `{report.url}`",
        f"- **Domain:** `{report.domain}`",
        f"- **Investigated At:** {report.investigated_at}",
        f"- **Investigation Status:** {report.investigation_status}",
        f"- **Confidence Level:** {report.confidence_level}",
        "",
        "## Destination Server & Network Information",
        f"- **Destination Server IP:** `{report.destination_ip or 'Unavailable'}` ({report.ip_type or 'unknown'})",
        f"- **ASN:** `{report.asn or 'Unavailable'}`",
        f"- **Hosting Provider / ISP:** {report.asn_org or 'Unavailable'}",
        f"- **Approximate Server Location:** {report.approximate_location or 'Unavailable'}",
        "",
        "## Evidence Timeline",
    ]
    for item in report.evidence_items or []:
        lines.append(
            f"- **{item['source']}** (`{item['status']}` | verdict: `{item['verdict']}` | {item['timestamp']}): {item['summary']}"
        )

    lines.extend(["", "## Limitations & Privacy Notice"])
    for lim in report.limitations or MANDATORY_LIMITATIONS:
        lines.append(f"- {lim}")

    return "\n".join(lines)
