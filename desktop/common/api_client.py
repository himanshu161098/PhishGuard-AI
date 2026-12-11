"""
PhishGuard AI — Desktop Companion Backend API Client
=====================================================

Communicates with the shared Flask REST API without duplicating ML or
Threat Intelligence logic. Handles timeouts, authentication errors,
unavailable backends, and short-lived local verdict caching safely.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import requests


@dataclass
class HealthStatus:
    """Normalized backend health & TI provider status."""

    available: bool
    status: str = "unavailable"
    model_loaded: bool = False
    model_version: str = "none"
    ti_providers: dict[str, str] = field(default_factory=dict)
    checked_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    error_message: str = ""


@dataclass
class ScanOutcome:
    """Normalized scan outcome from POST /api/v1/scan."""

    ok: bool
    classification: str = "unavailable"
    decision: str = "not_checked"
    url: str = ""
    reason_codes: list[str] = field(default_factory=list)
    model_version: str = "none"
    checked_at: str = ""
    user_message: str = ""
    confidence_note: Optional[str] = None
    auth_error: bool = False
    from_cache: bool = False


class BackendClient:
    """REST API client for the PhishGuard AI Flask backend."""

    def __init__(
        self,
        backend_url: str,
        api_auth_token: str = "",
        request_fn: Optional[Callable[..., Any]] = None,
        cache_ttl_seconds: int = 300,
    ) -> None:
        self.backend_url = backend_url.rstrip("/")
        self.api_auth_token = api_auth_token.strip()
        self._request = request_fn or requests.request
        self._cache_ttl = cache_ttl_seconds
        self._scan_cache: dict[str, tuple[float, ScanOutcome]] = {}

    def update_credentials(self, backend_url: str, api_auth_token: str) -> None:
        """Update backend target & token and clear stale cached verdicts."""
        self.backend_url = backend_url.rstrip("/")
        self.api_auth_token = api_auth_token.strip()
        self._scan_cache.clear()

    def _auth_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_auth_token:
            headers["Authorization"] = f"Bearer {self.api_auth_token}"
        return headers

    def get_health(self, timeout: int = 5) -> HealthStatus:
        """Query GET /api/v1/health."""
        try:
            resp = self._request("GET", f"{self.backend_url}/api/v1/health", timeout=timeout)
            if resp.status_code != 200:
                return HealthStatus(
                    available=False,
                    error_message=f"Backend returned HTTP {resp.status_code}.",
                )
            data = resp.json()
            return HealthStatus(
                available=True,
                status=str(data.get("status", "degraded")),
                model_loaded=bool(data.get("model_loaded", False)),
                model_version=str(data.get("model_version", "none")),
                ti_providers=dict(data.get("ti_providers", {})),
            )
        except requests.Timeout:
            return HealthStatus(available=False, error_message="Backend health check timed out.")
        except (requests.RequestException, ValueError):
            return HealthStatus(available=False, error_message="Backend is unreachable.")

    def scan_url(self, url: str, timeout: int = 15, use_cache: bool = True) -> ScanOutcome:
        """
        Query POST /api/v1/scan. Never marks unavailable/error states as safe.
        """
        cleaned = (url or "").strip()
        if use_cache and cleaned in self._scan_cache:
            exp, cached = self._scan_cache[cleaned]
            if exp > time.time():
                return ScanOutcome(
                    ok=cached.ok,
                    classification=cached.classification,
                    decision=cached.decision,
                    url=cached.url,
                    reason_codes=list(cached.reason_codes),
                    model_version=cached.model_version,
                    checked_at=cached.checked_at,
                    user_message=cached.user_message,
                    confidence_note=cached.confidence_note,
                    from_cache=True,
                )
            del self._scan_cache[cleaned]

        if not self.api_auth_token:
            return ScanOutcome(
                ok=False,
                url=cleaned,
                user_message="API authentication token is not configured in Settings.",
                reason_codes=["unauthorized"],
                auth_error=True,
            )

        try:
            resp = self._request(
                "POST",
                f"{self.backend_url}/api/v1/scan",
                headers=self._auth_headers(),
                json={"url": cleaned},
                timeout=timeout,
            )
            data = resp.json()
        except requests.Timeout:
            return ScanOutcome(
                ok=False,
                url=cleaned,
                user_message="Scan request timed out. Backend may be busy or offline.",
                reason_codes=["service_unavailable"],
            )
        except (requests.RequestException, ValueError):
            return ScanOutcome(
                ok=False,
                url=cleaned,
                user_message="Cannot connect to PhishGuard backend.",
                reason_codes=["service_unavailable"],
            )

        if resp.status_code == 401:
            return ScanOutcome(
                ok=False,
                url=cleaned,
                user_message=str(data.get("message", "Invalid API authentication token.")),
                reason_codes=["unauthorized"],
                auth_error=True,
            )

        if resp.status_code not in (200, 400):
            return ScanOutcome(
                ok=False,
                url=cleaned,
                user_message=str(data.get("message", f"Backend error (HTTP {resp.status_code}).")),
                reason_codes=["service_unavailable"],
            )

        outcome = ScanOutcome(
            ok=True,
            classification=str(data.get("classification", "unavailable")),
            decision=str(data.get("decision", "not_checked")),
            url=str(data.get("url", cleaned)),
            reason_codes=list(data.get("reason_codes", [])),
            model_version=str(data.get("model_version", "none")),
            checked_at=str(data.get("checked_at", "")),
            user_message=str(data.get("user_message", "")),
            confidence_note=data.get("confidence_note"),
        )
        if use_cache and outcome.classification in ("safe", "phishing", "uncertain"):
            self._scan_cache[cleaned] = (time.time() + self._cache_ttl, outcome)
        return outcome

    def get_history(self, limit: int = 50, offset: int = 0, timeout: int = 5) -> dict[str, Any]:
        """Query GET /api/v1/history."""
        if not self.api_auth_token:
            return {"ok": False, "auth_error": True, "entries": [], "total": 0, "error": "Missing API token."}
        try:
            resp = self._request(
                "GET",
                f"{self.backend_url}/api/v1/history",
                headers=self._auth_headers(),
                params={"limit": limit, "offset": offset},
                timeout=timeout,
            )
            data = resp.json()
            if resp.status_code == 401:
                return {"ok": False, "auth_error": True, "entries": [], "total": 0, "error": data.get("message", "Unauthorized")}
            if resp.status_code != 200:
                return {"ok": False, "auth_error": False, "entries": [], "total": 0, "error": f"HTTP {resp.status_code}"}
            return {
                "ok": True,
                "auth_error": False,
                "entries": list(data.get("entries", [])),
                "total": int(data.get("total", 0)),
            }
        except (requests.RequestException, ValueError):
            return {"ok": False, "auth_error": False, "entries": [], "total": 0, "error": "Backend unreachable."}

    def clear_history(self, timeout: int = 5) -> tuple[bool, str]:
        """Query DELETE /api/v1/history."""
        if not self.api_auth_token:
            return False, "API authentication token is not configured."
        try:
            resp = self._request(
                "DELETE",
                f"{self.backend_url}/api/v1/history",
                headers=self._auth_headers(),
                timeout=timeout,
            )
            if resp.status_code == 200:
                return True, "Scan history cleared."
            return False, f"Failed to clear history (HTTP {resp.status_code})."
        except requests.RequestException:
            return False, "Backend unreachable."
