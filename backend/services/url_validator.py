"""
PhishGuard AI — URL Validator & SSRF Guard
===========================================

Validates, normalises, and SSRF-checks submitted URLs before any
outbound network probe or ML inference.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlunparse

from config.settings import (
    ALLOWED_URL_SCHEMES,
    DNS_LOOKUP_TIMEOUT,
    MAX_URL_LENGTH,
    SSRF_BLOCKED_NETWORKS,
)


@dataclass
class URLValidationResult:
    """Outcome of URL syntax validation and SSRF checking."""

    is_valid: bool
    original_url: str
    normalized_url: str = ""
    scheme: str = ""
    hostname: str = ""
    port: int | None = None
    ssrf_blocked: bool = False
    resolved_ips: list[str] = field(default_factory=list)
    error_reason: str = ""


def is_ip_blocked(ip_str: str) -> bool:
    """Return True if ``ip_str`` is invalid or inside an SSRF-blocked network."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    return any(ip_obj in net for net in SSRF_BLOCKED_NETWORKS)


def _is_ip_literal(hostname: str) -> bool:
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return bool(re.fullmatch(r"0x[0-9a-fA-F]+", cleaned))


def validate_and_normalize_url(
    raw_url: str,
    resolve_dns: bool = False,
) -> URLValidationResult:
    """
    Validate URL syntax, normalise scheme/host, and enforce SSRF protection.

    Parameters
    ----------
    raw_url : str
        Submitted URL string.
    resolve_dns : bool
        When True, resolves the hostname and verifies none of the returned
        IPs fall inside ``SSRF_BLOCKED_NETWORKS``.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return URLValidationResult(
            is_valid=False,
            original_url=str(raw_url),
            error_reason="URL must be a non-empty string.",
        )

    cleaned = raw_url.strip()
    if len(cleaned) > MAX_URL_LENGTH:
        return URLValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_reason=f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.",
        )

    if any(ch.isspace() for ch in cleaned):
        return URLValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_reason="URL must not contain whitespace.",
        )

    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return URLValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_reason="URL could not be parsed.",
        )

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        return URLValidationResult(
            is_valid=False,
            original_url=cleaned,
            scheme=scheme,
            error_reason="Only http:// and https:// URLs are supported.",
        )

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return URLValidationResult(
            is_valid=False,
            original_url=cleaned,
            scheme=scheme,
            error_reason="URL must include a valid hostname.",
        )

    try:
        port = parsed.port
    except ValueError:
        return URLValidationResult(
            is_valid=False,
            original_url=cleaned,
            scheme=scheme,
            hostname=hostname,
            error_reason="URL contains an invalid port.",
        )

    # Check localhost aliases and IP literals directly
    if hostname in ("localhost", "localhost.localdomain"):
        return URLValidationResult(
            is_valid=True,
            original_url=cleaned,
            scheme=scheme,
            hostname=hostname,
            port=port,
            ssrf_blocked=True,
            resolved_ips=["127.0.0.1"],
            error_reason="Localhost targets are blocked by SSRF policy.",
        )

    if _is_ip_literal(hostname):
        ip_clean = hostname.strip("[]")
        if is_ip_blocked(ip_clean):
            return URLValidationResult(
                is_valid=True,
                original_url=cleaned,
                scheme=scheme,
                hostname=hostname,
                port=port,
                ssrf_blocked=True,
                resolved_ips=[ip_clean],
                error_reason="Private or reserved IP targets are blocked by SSRF policy.",
            )

    resolved_ips: list[str] = []
    if resolve_dns and not _is_ip_literal(hostname):
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(DNS_LOOKUP_TIMEOUT)
        try:
            infos = socket.getaddrinfo(hostname, None)
            resolved_ips = sorted({info[4][0] for info in infos})
        except (socket.gaierror, socket.timeout, OSError):
            resolved_ips = []
        finally:
            socket.setdefaulttimeout(old_timeout)

        for ip in resolved_ips:
            if is_ip_blocked(ip):
                return URLValidationResult(
                    is_valid=True,
                    original_url=cleaned,
                    scheme=scheme,
                    hostname=hostname,
                    port=port,
                    ssrf_blocked=True,
                    resolved_ips=resolved_ips,
                    error_reason="Resolved IP is in an SSRF-blocked network range.",
                )

    # Normalise netloc (lowercase host, preserve port if non-default)
    netloc = hostname
    if ":" in hostname and not hostname.startswith("["):
        netloc = f"[{hostname}]"
    if port is not None:
        if not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc = f"{netloc}:{port}"

    path = parsed.path or "/"
    normalized = urlunparse((scheme, netloc, path, "", parsed.query, ""))

    return URLValidationResult(
        is_valid=True,
        original_url=cleaned,
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=port,
        ssrf_blocked=False,
        resolved_ips=resolved_ips,
    )


def resolve_and_validate_host(hostname: str) -> tuple[list[str], bool]:
    """
    Resolve ``hostname`` once and verify ALL returned IPv4/IPv6 addresses
    against ``SSRF_BLOCKED_NETWORKS`` (DNS rebinding & SSRF protection).

    Returns ``(validated_public_ips, is_ssrf_blocked)``.
    """
    host = hostname.strip().lower().strip("[]")
    if not host or host in ("localhost", "localhost.localdomain"):
        return ["127.0.0.1"], True

    if _is_ip_literal(host):
        return [host], is_ip_blocked(host)

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(DNS_LOOKUP_TIMEOUT)
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({info[4][0] for info in infos})
    except (socket.gaierror, socket.timeout, OSError):
        return [], False
    finally:
        socket.setdefaulttimeout(old_timeout)

    for ip in ips:
        if is_ip_blocked(ip):
            return ips, True

    return ips, False


def validate_redirect_target(
    location_url: str,
    resolve_dns: bool = True,
) -> URLValidationResult:
    """
    Validate a redirect Location URL before following any external hop.
    Blocks non-HTTP(S) schemes and private/reserved IPs on every hop.
    """
    return validate_and_normalize_url(location_url, resolve_dns=resolve_dns)

