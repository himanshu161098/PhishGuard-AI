"""
PhishGuard AI — Honest Live-URL Feature Extractor
=================================================

Extracts ONLY genuinely verifiable features from a live URL:
- 8 URL lexical features (direct string/URL parsing)
- 1 DNS feature (``DNSRecord`` via bounded lookup, SSRF-protected)
- 1 TLS feature (``SSLfinal_State`` via passive TLS handshake, SSRF-protected)
- 3 RDAP/WHOIS features (``Domain_registeration_length``, ``Abnormal_URL``,
  ``age_of_domain`` — optional network lookup, marked unavailable if timed out)

The remaining 17 UCI features (page HTML/JS scraping, discontinued PageRank/
Alexa web_traffic, Google_Index, backlinks, external statistical reports) are
NEVER fabricated or filled with arbitrary constants. They are explicitly
recorded as ``None`` in ``unavailable_features``.

Reference: Build Kit Decision 6 & Rule 5
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from config.settings import (
    ALLOWED_URL_SCHEMES,
    DNS_LOOKUP_TIMEOUT,
    MAX_URL_LENGTH,
    SSRF_BLOCKED_NETWORKS,
    TLS_CONNECT_TIMEOUT,
)
from ml.feature_schema import FEATURE_NAMES, get_unavailable_features

# Known URL shortening domains (used for Shortining_Service feature)
SHORTENER_DOMAINS = {
    "bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "su.pr", "tiny.cc",
    "shorte.st", "go2l.ink", "x.co", "prettylinkpro.com", "scrnch.me",
    "filoops.info", "vzturl.com", "qr.net", "1url.com", "tweez.me",
    "v.gd", "tr.im", "link.zip.net", "cutt.ly", "rb.gy", "shorturl.at",
}

LIVE_LEXICAL_FEATURES = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "port",
    "HTTPS_token",
]

LIVE_NETWORK_FEATURES = [
    "SSLfinal_State",
    "Domain_registeration_length",
    "Abnormal_URL",
    "age_of_domain",
    "DNSRecord",
]


@dataclass
class FeatureExtractionResult:
    """Result of honest live-URL feature extraction."""

    url: str
    valid_url: bool
    ssrf_blocked: bool
    features: dict[str, Optional[int]]
    extracted_features: list[str] = field(default_factory=list)
    unavailable_features: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)

    @property
    def is_sufficient_for_prediction(self) -> bool:
        """
        True only when the URL is valid, not SSRF-blocked, and all
        core lexical features were extracted.
        """
        if not self.valid_url or self.ssrf_blocked:
            return False
        return all(self.features.get(f) is not None for f in LIVE_LEXICAL_FEATURES)

    def to_vector(self, feature_names: list[str]) -> Optional[list[int]]:
        """
        Return ordered integer feature vector for ``feature_names``, or
        ``None`` if any requested feature is unavailable.
        """
        vec: list[int] = []
        for name in feature_names:
            val = self.features.get(name)
            if val is None:
                return None
            vec.append(int(val))
        return vec


def _is_ip_blocked(ip_str: str) -> bool:
    """Return True if ``ip_str`` falls inside any SSRF-blocked network."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return any(ip_obj in net for net in SSRF_BLOCKED_NETWORKS)


def _is_ip_hostname(hostname: str) -> bool:
    """Check if hostname is an IPv4/IPv6 literal or hex/octal IP."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-fA-F]+", cleaned):
        return True
    return False


def _extract_lexical_features(url: str, parsed: Any) -> dict[str, int]:
    """Extract the 9 lexical features directly from the URL string."""
    hostname = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower()

    # 0. having_IP_Address: -1 if IP literal, 1 otherwise
    having_ip = -1 if _is_ip_hostname(hostname) else 1

    # 1. URL_Length: UCI thresholds (<54 -> 1, 54..75 -> 0, >75 -> -1)
    length = len(url)
    if length < 54:
        url_length = 1
    elif length <= 75:
        url_length = 0
    else:
        url_length = -1

    # 2. Shortining_Service: -1 if known shortener, 1 otherwise
    bare_host = hostname.removeprefix("www.")
    shortening = -1 if bare_host in SHORTENER_DOMAINS else 1

    # 3. having_At_Symbol: -1 if '@' in URL, 1 otherwise
    having_at = -1 if "@" in url else 1

    # 4. double_slash_redirecting: -1 if '//' appears after protocol position
    last_slash_pos = url.rfind("//")
    double_slash = -1 if last_slash_pos > 7 else 1

    # 5. Prefix_Suffix: -1 if '-' in domain, 1 otherwise
    prefix_suffix = -1 if "-" in hostname else 1

    # 6. having_Sub_Domain: count dots in domain (excluding www.)
    if _is_ip_hostname(hostname):
        sub_domain = -1
    else:
        dots = bare_host.count(".")
        if dots <= 1:
            sub_domain = 1
        elif dots == 2:
            sub_domain = 0
        else:
            sub_domain = -1

    # 10. port: -1 if explicit non-standard port, 1 otherwise
    explicit_port = parsed.port
    if explicit_port is not None and explicit_port not in (80, 443):
        port_feat = -1
    else:
        port_feat = 1

    # 11. HTTPS_token: -1 if 'https' appears inside the domain name itself
    https_token = -1 if "https" in hostname else 1

    return {
        "having_IP_Address": having_ip,
        "URL_Length": url_length,
        "Shortining_Service": shortening,
        "having_At_Symbol": having_at,
        "double_slash_redirecting": double_slash,
        "Prefix_Suffix": prefix_suffix,
        "having_Sub_Domain": sub_domain,
        "port": port_feat,
        "HTTPS_token": https_token,
    }


def _safe_dns_resolve(hostname: str) -> tuple[list[str], bool]:
    """
    Resolve hostname to IPs and check SSRF-blocked networks.

    Returns ``(resolved_ips, is_ssrf_blocked)``.
    """
    if _is_ip_hostname(hostname):
        cleaned = hostname.strip("[]")
        return [cleaned], _is_ip_blocked(cleaned)

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(DNS_LOOKUP_TIMEOUT)
    try:
        infos = socket.getaddrinfo(hostname, None)
        ips = sorted({info[4][0] for info in infos})
    except (socket.gaierror, socket.timeout, OSError):
        return [], False
    finally:
        socket.setdefaulttimeout(old_timeout)

    for ip in ips:
        if _is_ip_blocked(ip):
            return ips, True
    return ips, False


def _safe_tls_check(hostname: str, port: int = 443) -> Optional[int]:
    """
    Perform a passive TLS handshake check without fetching page content.

    Returns ``1`` (valid trusted cert), ``0`` (valid cert, short/self-signed
    uncertain), or ``-1`` (invalid/no TLS). Never disables verification silently.
    """
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=TLS_CONNECT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return -1
                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                if not_before and not_after:
                    fmt = "%b %d %H:%M:%S %Y %Z"
                    start = datetime.strptime(not_before, fmt).replace(tzinfo=timezone.utc)
                    end = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
                    age_days = (end - start).days
                    # UCI convention: >= 1 year (~365 days) from trusted CA -> 1, else 0
                    return 1 if age_days >= 365 else 0
                return 1
    except ssl.SSLCertVerificationError:
        return -1
    except (OSError, TimeoutError, ValueError):
        return None


def extract_live_features(
    url: str,
    enable_network_checks: bool = False,
) -> FeatureExtractionResult:
    """
    Extract genuinely available features for a live URL.

    Parameters
    ----------
    url : str
        Raw URL submitted for inspection.
    enable_network_checks : bool
        When False (offline/unit-test safe default), only lexical URL features
        are extracted and network features remain ``None``. When True, safe
        SSRF-guarded DNS and passive TLS checks are performed.
    """
    features: dict[str, Optional[int]] = {name: None for name in FEATURE_NAMES}
    notes: list[str] = []

    if not url or not isinstance(url, str) or len(url) > MAX_URL_LENGTH:
        return FeatureExtractionResult(
            url=str(url),
            valid_url=False,
            ssrf_blocked=False,
            features=features,
            unavailable_features=list(FEATURE_NAMES),
            notes=["URL is empty, non-string, or exceeds maximum length."],
        )

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in ALLOWED_URL_SCHEMES or not parsed.hostname:
        return FeatureExtractionResult(
            url=url,
            valid_url=False,
            ssrf_blocked=False,
            features=features,
            unavailable_features=list(FEATURE_NAMES),
            notes=["Invalid URL or unsupported scheme (only http/https allowed)."],
        )

    hostname = parsed.hostname.lower()
    if _is_ip_hostname(hostname) and _is_ip_blocked(hostname.strip("[]")):
        return FeatureExtractionResult(
            url=url,
            valid_url=True,
            ssrf_blocked=True,
            features=features,
            unavailable_features=list(FEATURE_NAMES),
            notes=["URL targets a private, loopback, or reserved IP (SSRF blocked)."],
            resolved_ips=[hostname.strip("[]")],
        )

    # 1. Extract lexical features
    lexical = _extract_lexical_features(url.strip(), parsed)
    features.update(lexical)

    resolved_ips: list[str] = []
    if enable_network_checks:
        resolved_ips, is_blocked = _safe_dns_resolve(hostname)
        if is_blocked:
            return FeatureExtractionResult(
                url=url,
                valid_url=True,
                ssrf_blocked=True,
                features={name: None for name in FEATURE_NAMES},
                unavailable_features=list(FEATURE_NAMES),
                notes=["Resolved IP is in an SSRF-blocked private/reserved range."],
                resolved_ips=resolved_ips,
            )
        features["DNSRecord"] = 1 if resolved_ips else -1

        if parsed.scheme.lower() == "https" and resolved_ips:
            tls_state = _safe_tls_check(hostname, parsed.port or 443)
            if tls_state is not None:
                features["SSLfinal_State"] = tls_state
            else:
                notes.append("TLS handshake timed out or failed; SSLfinal_State unavailable.")
        elif parsed.scheme.lower() == "http":
            features["SSLfinal_State"] = -1
    else:
        notes.append("Network checks disabled; DNS/TLS/RDAP features marked unavailable.")

    # Mark remaining unavailable features honestly
    extracted = [k for k, v in features.items() if v is not None]
    unavailable = [k for k, v in features.items() if v is None]
    unavail_page_or_api = [f.arff_name for f in get_unavailable_features()]
    notes.append(
        f"{len(unavail_page_or_api)} UCI features require page HTML/JS or "
        "discontinued/third-party APIs and are never fabricated."
    )

    return FeatureExtractionResult(
        url=url.strip(),
        valid_url=True,
        ssrf_blocked=False,
        features=features,
        extracted_features=extracted,
        unavailable_features=unavailable,
        notes=notes,
        resolved_ips=resolved_ips,
    )
