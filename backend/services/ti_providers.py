"""
PhishGuard AI — Modular Threat Intelligence Provider Adapters
==============================================================

Implements pluggable Threat Intelligence adapters with:
- Backend-only API key configuration (never exposed to clients)
- Explicit ``disabled`` / ``unavailable`` / ``timeout`` states
- Bounded connection/read timeouts and response-size limits
- SSRF-safe redirect validation on every hop
- DNS-rebinding-safe pinned-IP TLS handshake inspection
- Zero automatic opening or execution of suspicious webpage content
"""

from __future__ import annotations

import base64
import socket
import ssl
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

import dns.exception
import dns.resolver
import requests

from config import settings
from services.url_validator import validate_redirect_target

MAX_RESPONSE_BYTES = 512 * 1024  # 512 KB cap on external TI responses


@dataclass
class ProviderResult:
    """Normalised result returned by any Threat Intelligence provider."""

    provider: str
    status: str         # "available" | "disabled" | "unavailable" | "timeout" | "error"
    verdict: str        # "malicious" | "suspicious" | "clean" | "unknown"
    confidence: str     # "high" | "medium" | "low" | "none"
    data: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


def _safe_fetch_json(
    url: str,
    method: str = "GET",
    headers: Optional[dict[str, str]] = None,
    json_body: Optional[dict[str, Any]] = None,
    form_data: Optional[dict[str, str]] = None,
    timeout: int = 10,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = 3,
) -> tuple[Optional[dict[str, Any]], str]:
    """
    Perform a bounded, SSRF-safe HTTP JSON request with manual redirect
    validation and response-size limits.

    Returns ``(parsed_json, status_code_or_error)``.
    """
    current_url = url
    req_headers = {"User-Agent": "PhishGuard-AI/1.0", **(headers or {})}

    for _ in range(max_redirects + 1):
        try:
            resp = requests.request(
                method=method,
                url=current_url,
                headers=req_headers,
                json=json_body,
                data=form_data,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
                verify=True,
            )
        except requests.Timeout:
            return None, "timeout"
        except requests.RequestException as exc:
            return None, f"error:{type(exc).__name__}"

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location", "")
            resp.close()
            if not location:
                return None, "error:empty_redirect"
            hop = validate_redirect_target(location, resolve_dns=True)
            if not hop.is_valid or hop.ssrf_blocked:
                return None, "error:unsafe_redirect_blocked"
            current_url = hop.normalized_url
            continue

        if resp.status_code == 404:
            resp.close()
            return None, "not_found"

        if resp.status_code >= 400:
            code = resp.status_code
            detail = ""
            if code in (401, 403):
                try:
                    raw = resp.raw.read(4096, decode_content=True) if hasattr(resp, "raw") else b""
                    if raw:
                        import json

                        err_obj = json.loads(raw.decode("utf-8", errors="ignore")).get("error", {})
                        if isinstance(err_obj, dict):
                            st = str(err_obj.get("status", "")).strip()
                            if st and len(st) <= 40 and st.replace("_", "").isalnum():
                                detail = f":{st}"
                except Exception:
                    detail = ""
            resp.close()
            return None, f"http_{code}{detail}"

        # Enforce max response bytes
        chunks: list[bytes] = []
        total = 0
        try:
            for chunk in resp.iter_content(chunk_size=16384):
                if chunk:
                    total += len(chunk)
                    if total > max_bytes:
                        return None, "error:response_too_large"
                    chunks.append(chunk)
        finally:
            resp.close()

        try:
            import json
            return json.loads(b"".join(chunks).decode("utf-8")), "ok"
        except ValueError:
            return None, "error:invalid_json"

    return None, "error:too_many_redirects"


class ThreatIntelProvider(ABC):
    """Abstract base interface for Threat Intelligence providers."""

    name: str = "base"

    @property
    def is_configured(self) -> bool:
        return True

    def status_label(self) -> str:
        return "available" if self.is_configured else "disabled"

    @abstractmethod
    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        """Query the provider and return a normalised ProviderResult."""


class PassiveDNSProvider(ThreatIntelProvider):
    """Queries public DNS records (A, AAAA, NS, MX, TXT) via dnspython."""

    name = "passive_dns"

    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        rtypes = ("A", "AAAA", "NS", "MX", "TXT")
        records: dict[str, list[str]] = {}
        had_timeout = False

        def _query(rtype: str) -> tuple[str, list[str], bool]:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = settings.DNS_LOOKUP_TIMEOUT
            resolver.timeout = settings.DNS_LOOKUP_TIMEOUT
            try:
                ans = resolver.resolve(domain, rtype)
                return rtype, [r.to_text().strip('"') for r in ans], False
            except dns.resolver.LifetimeTimeout:
                return rtype, [], True
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
                return rtype, [], False

        with ThreadPoolExecutor(max_workers=len(rtypes)) as pool:
            for rtype, vals, timed_out in pool.map(_query, rtypes):
                if timed_out:
                    had_timeout = True
                else:
                    records[rtype] = vals

        if had_timeout and not any(records.values()):
            return ProviderResult(
                provider=self.name,
                status="timeout",
                verdict="unknown",
                confidence="none",
                reason="DNS lookup timed out.",
            )

        has_ip = bool(records.get("A") or records.get("AAAA"))
        return ProviderResult(
            provider=self.name,
            status="available",
            verdict="unknown" if has_ip else "suspicious",
            confidence="low",
            data=records,
            reason="DNS records retrieved." if has_ip else "Domain has no A/AAAA DNS records.",
        )


class TLSCertProvider(ThreatIntelProvider):
    """
    Performs passive TLS handshake against the validated/pinned IP address
    with SNI ``server_hostname=domain`` to prevent DNS rebinding.
    """

    name = "tls_cert"

    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        target = destination_ip or domain
        ctx = ssl.create_default_context()

        try:
            with socket.create_connection(
                (target, 443), timeout=settings.TLS_CONNECT_TIMEOUT
            ) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            return ProviderResult(
                provider=self.name,
                status="available",
                verdict="suspicious",
                confidence="medium",
                data={"cert_valid": False, "error": str(exc)},
                reason="TLS certificate verification failed.",
            )
        except (socket.timeout, TimeoutError):
            return ProviderResult(
                provider=self.name,
                status="timeout",
                verdict="unknown",
                confidence="none",
                reason="TLS handshake timed out.",
            )
        except OSError:
            return ProviderResult(
                provider=self.name,
                status="unavailable",
                verdict="unknown",
                confidence="none",
                reason="Port 443 TLS handshake unreachable.",
            )

        if not cert:
            return ProviderResult(
                provider=self.name,
                status="unavailable",
                verdict="unknown",
                confidence="none",
                reason="No peer certificate presented.",
            )

        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        san = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

        return ProviderResult(
            provider=self.name,
            status="available",
            verdict="unknown",
            confidence="low",
            data={
                "cert_valid": True,
                "subject": subject.get("commonName", ""),
                "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
                "valid_from": cert.get("notBefore", ""),
                "valid_to": cert.get("notAfter", ""),
                "san": san[:10],
            },
            reason="Valid TLS certificate inspected passively.",
        )


class IPGeoASNProvider(ThreatIntelProvider):
    """Queries ipinfo.io over HTTPS for ASN, ISP/org, and region-level location."""

    name = "ip_geo_asn"

    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        if not destination_ip:
            return ProviderResult(
                provider=self.name,
                status="unavailable",
                verdict="unknown",
                confidence="none",
                reason="No public destination IP available for ASN lookup.",
            )

        data, status = _safe_fetch_json(
            f"https://ipinfo.io/{destination_ip}/json",
            timeout=settings.TI_EXTERNAL_TIMEOUT,
        )
        if data is None:
            return ProviderResult(
                provider=self.name,
                status="timeout" if status == "timeout" else "unavailable",
                verdict="unknown",
                confidence="none",
                reason=f"IP/ASN lookup failed ({status}).",
            )

        org_raw = str(data.get("org", ""))
        asn = org_raw.split()[0] if org_raw.startswith("AS") else None
        asn_org = " ".join(org_raw.split()[1:]) if asn else org_raw
        country = data.get("country", "")
        region = data.get("region", "")
        approx = ", ".join(p for p in (region, country) if p)
        if approx:
            approx = f"{approx} (Region-level only)"

        return ProviderResult(
            provider=self.name,
            status="available",
            verdict="unknown",
            confidence="low",
            data={
                "asn": asn,
                "asn_org": asn_org or None,
                "approximate_location": approx or None,
            },
            reason="Approximate server network metadata retrieved.",
        )


class RDAPProvider(ThreatIntelProvider):
    """Queries rdap.org for domain registration & age metadata."""

    name = "rdap"

    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        data, status = _safe_fetch_json(
            f"https://rdap.org/domain/{domain}",
            timeout=settings.RDAP_LOOKUP_TIMEOUT,
        )
        if data is None:
            return ProviderResult(
                provider=self.name,
                status="timeout" if status == "timeout" else "unavailable",
                verdict="unknown",
                confidence="none",
                reason=f"RDAP lookup unavailable ({status}).",
            )

        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
        creation_raw = events.get("registration")
        expiry_raw = events.get("expiration")
        age_days: Optional[int] = None
        if creation_raw:
            try:
                created_dt = datetime.fromisoformat(creation_raw.replace("Z", "+00:00"))
                age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)
            except ValueError:
                pass

        registrar = None
        for ent in data.get("entities", []):
            if isinstance(ent, dict) and "registrar" in ent.get("roles", []):
                vcard = ent.get("vcardArray", [])
                if len(vcard) == 2 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and item[0] == "fn" and len(item) >= 4:
                            registrar = str(item[3])
                            break

        verdict = "suspicious" if (age_days is not None and age_days < 30) else "unknown"
        return ProviderResult(
            provider=self.name,
            status="available",
            verdict=verdict,
            confidence="medium" if verdict == "suspicious" else "low",
            data={
                "registrar": registrar,
                "creation_date": creation_raw,
                "expiry_date": expiry_raw,
                "domain_age_days": age_days,
                "status": data.get("status", []),
            },
            reason=(
                f"Domain registered {age_days} days ago (< 30 days)."
                if verdict == "suspicious"
                else "RDAP registration metadata retrieved."
            ),
        )


class URLhausProvider(ThreatIntelProvider):
    """Queries abuse.ch URLhaus API v1 for known malware/phishing URLs."""

    name = "urlhaus"

    @property
    def is_configured(self) -> bool:
        return bool(settings.URLHAUS_ENABLED and settings.URLHAUS_AUTH_KEY)

    def status_label(self) -> str:
        if not settings.URLHAUS_ENABLED:
            return "disabled"
        if not settings.URLHAUS_AUTH_KEY:
            return "unavailable"
        return "available"

    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        if not settings.URLHAUS_ENABLED:
            return ProviderResult(
                provider=self.name,
                status="disabled",
                verdict="unknown",
                confidence="none",
                reason="URLhaus provider is disabled in configuration.",
            )

        auth_key = (settings.URLHAUS_AUTH_KEY or "").strip()
        if not auth_key:
            return ProviderResult(
                provider=self.name,
                status="unavailable",
                verdict="unknown",
                confidence="none",
                reason="URLHAUS_AUTH_KEY not configured on backend.",
            )

        data, status = _safe_fetch_json(
            "https://urlhaus-api.abuse.ch/v1/url/",
            method="POST",
            headers={"Auth-Key": auth_key},
            form_data={"url": url},
            timeout=settings.TI_EXTERNAL_TIMEOUT,
        )
        if data is None:
            if status.startswith("http_401"):
                return ProviderResult(
                    provider=self.name,
                    status="unavailable",
                    verdict="unknown",
                    confidence="none",
                    reason="URLhaus authentication failed (http_401 — verify URLHAUS_AUTH_KEY).",
                )
            return ProviderResult(
                provider=self.name,
                status="timeout" if status == "timeout" else "unavailable",
                verdict="unknown",
                confidence="none",
                reason=f"URLhaus unavailable ({status}).",
            )

        qstatus = data.get("query_status")
        if qstatus == "ok":
            return ProviderResult(
                provider=self.name,
                status="available",
                verdict="malicious",
                confidence="high",
                data={"threat": data.get("threat"), "url_status": data.get("url_status")},
                reason=f"URLhaus match: {data.get('threat', 'malicious URL')}",
            )
        if qstatus in ("no_results", "not_found"):
            return ProviderResult(
                provider=self.name,
                status="available",
                verdict="clean",
                confidence="medium",
                reason="No match in URLhaus.",
            )
        return ProviderResult(
            provider=self.name,
            status="unavailable",
            verdict="unknown",
            confidence="none",
            reason=f"URLhaus returned non-verdict status ({qstatus or 'unknown'}).",
        )


class GoogleSafeBrowsingProvider(ThreatIntelProvider):
    """Google Safe Browsing API v4 adapter (requires backend-only API key)."""

    name = "google_safe_browsing"

    @property
    def is_configured(self) -> bool:
        return bool(settings.GOOGLE_SAFE_BROWSING_API_KEY)

    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY
        if not api_key:
            return ProviderResult(
                provider=self.name,
                status="disabled",
                verdict="unknown",
                confidence="none",
                reason="GOOGLE_SAFE_BROWSING_API_KEY not configured on backend.",
            )

        endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        body = {
            "client": {"clientId": "phishguard-ai", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        data, status = _safe_fetch_json(
            endpoint,
            method="POST",
            headers={"X-Goog-Api-Key": api_key},
            json_body=body,
            timeout=settings.TI_EXTERNAL_TIMEOUT,
        )
        if data is None:
            if status.startswith("http_403"):
                return ProviderResult(
                    provider=self.name,
                    status="unavailable",
                    verdict="unknown",
                    confidence="none",
                    reason=(
                        f"Google Safe Browsing permission denied ({status} — verify Safe Browsing API "
                        "enablement and key restrictions)."
                    ),
                )
            return ProviderResult(
                provider=self.name,
                status="timeout" if status == "timeout" else "unavailable",
                verdict="unknown",
                confidence="none",
                reason=f"Google Safe Browsing unavailable ({status}).",
            )

        matches = data.get("matches", [])
        if matches:
            return ProviderResult(
                provider=self.name,
                status="available",
                verdict="malicious",
                confidence="high",
                data={"matches": matches},
                reason=f"Google Safe Browsing match: {matches[0].get('threatType', 'SOCIAL_ENGINEERING')}",
            )
        return ProviderResult(
            provider=self.name,
            status="available",
            verdict="clean",
            confidence="medium",
            reason="No match in Google Safe Browsing.",
        )


class VirusTotalProvider(ThreatIntelProvider):
    """VirusTotal API v3 URL lookup adapter (requires backend-only API key)."""

    name = "virustotal"

    @property
    def is_configured(self) -> bool:
        return bool(settings.VIRUSTOTAL_API_KEY)

    def lookup(
        self,
        url: str,
        domain: str,
        destination_ip: Optional[str] = None,
    ) -> ProviderResult:
        api_key = settings.VIRUSTOTAL_API_KEY
        if not api_key:
            return ProviderResult(
                provider=self.name,
                status="disabled",
                verdict="unknown",
                confidence="none",
                reason="VIRUSTOTAL_API_KEY not configured on backend.",
            )

        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        data, status = _safe_fetch_json(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key},
            timeout=settings.TI_EXTERNAL_TIMEOUT,
        )
        if data is None:
            if status == "not_found":
                return ProviderResult(
                    provider=self.name,
                    status="available",
                    verdict="unknown",
                    confidence="low",
                    reason="URL not yet indexed in VirusTotal.",
                )
            return ProviderResult(
                provider=self.name,
                status="timeout" if status == "timeout" else "unavailable",
                verdict="unknown",
                confidence="none",
                reason=f"VirusTotal unavailable ({status}).",
            )

        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        if malicious > 0:
            return ProviderResult(
                provider=self.name,
                status="available",
                verdict="malicious",
                confidence="high",
                data={"last_analysis_stats": stats},
                reason=f"VirusTotal: {malicious} engine(s) flagged malicious.",
            )
        if suspicious > 0:
            return ProviderResult(
                provider=self.name,
                status="available",
                verdict="suspicious",
                confidence="medium",
                data={"last_analysis_stats": stats},
                reason=f"VirusTotal: {suspicious} engine(s) flagged suspicious.",
            )
        return ProviderResult(
            provider=self.name,
            status="available",
            verdict="clean",
            confidence="medium",
            data={"last_analysis_stats": stats},
            reason="No malicious detections in VirusTotal.",
        )
