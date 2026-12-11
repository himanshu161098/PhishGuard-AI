"""
PhishGuard AI — Desktop Companion Configuration Manager
========================================================

Handles configuration persistence, backend URL validation (HTTPS for
remote, HTTP allowed for localhost only), and Windows Credential Manager
storage for ``api_auth_token`` so tokens are never written in plaintext
to ``config.json``.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional, Protocol
from urllib.parse import urlparse


DEFAULT_BACKEND_URL = "http://127.0.0.1:5000"
CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2


class SecretStore(Protocol):
    """Protocol for protected local token storage."""

    def get_token(self) -> str: ...
    def set_token(self, token: str) -> None: ...
    def delete_token(self) -> None: ...


class WindowsCredentialStore:
    """
    Stores the Bearer API token in Windows Credential Manager (advapi32.dll)
    under a target name scoped to the configuration path.
    """

    def __init__(self, target_name: str) -> None:
        self.target_name = target_name

    def get_token(self) -> str:
        if sys.platform != "win32":
            return ""
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        class CREDENTIAL(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", wintypes.FILETIME),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        PCREDENTIAL = ctypes.POINTER(CREDENTIAL)
        advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(PCREDENTIAL)]
        advapi32.CredReadW.restype = wintypes.BOOL
        advapi32.CredFree.argtypes = [ctypes.c_void_p]

        cred_ptr = PCREDENTIAL()
        ok = advapi32.CredReadW(self.target_name, CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr))
        if not ok:
            return ""
        try:
            size = cred_ptr.contents.CredentialBlobSize
            if size == 0:
                return ""
            raw = bytes(cred_ptr.contents.CredentialBlob[:size])
            return raw.decode("utf-8", errors="ignore")
        finally:
            advapi32.CredFree(cred_ptr)

    def set_token(self, token: str) -> None:
        if sys.platform != "win32":
            return
        cleaned = (token or "").strip()
        if not cleaned:
            self.delete_token()
            return

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        class CREDENTIAL(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", wintypes.FILETIME),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        blob = cleaned.encode("utf-8")
        blob_buf = (ctypes.c_ubyte * len(blob))(*blob)
        cred = CREDENTIAL(
            Flags=0,
            Type=CRED_TYPE_GENERIC,
            TargetName=self.target_name,
            Comment="PhishGuard AI Desktop Bearer Token",
            CredentialBlobSize=len(blob),
            CredentialBlob=blob_buf,
            Persist=CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount=0,
            Attributes=None,
            TargetAlias=None,
            UserName="PhishGuardAI",
        )
        advapi32.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIAL), wintypes.DWORD]
        advapi32.CredWriteW.restype = wintypes.BOOL
        if not advapi32.CredWriteW(ctypes.byref(cred), 0):
            raise OSError(f"CredWriteW failed with error {ctypes.get_last_error()}")

    def delete_token(self) -> None:
        if sys.platform != "win32":
            return
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        advapi32.CredDeleteW.restype = wintypes.BOOL
        advapi32.CredDeleteW(self.target_name, CRED_TYPE_GENERIC, 0)


def default_config_path() -> Path:
    """Return user-local configuration file path."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "PhishGuardAI" / "config.json"
    return Path.home() / ".phishguard_ai" / "config.json"


def validate_backend_url(raw_url: str) -> tuple[bool, str]:
    """
    Validate backend URL: HTTPS required for remote hosts;
    HTTP permitted ONLY for localhost / 127.0.0.1 development.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False, "Backend URL cannot be empty."
    try:
        parsed = urlparse(raw_url.strip())
    except ValueError:
        return False, "Malformed backend URL."

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "Backend URL must include a hostname."

    if scheme == "https":
        return True, f"{scheme}://{parsed.netloc}"
    if scheme == "http" and host in ("127.0.0.1", "localhost"):
        return True, f"{scheme}://{parsed.netloc}"

    return False, "HTTPS is required for remote backend URLs. HTTP is permitted only for localhost."


@dataclass
class DesktopConfig:
    """Persisted desktop companion settings (token stored separately in Credential Manager)."""

    backend_url: str = DEFAULT_BACKEND_URL
    api_auth_token: str = ""
    protection_enabled: bool = True
    notifications_enabled: bool = True
    minimize_to_tray: bool = True


class ConfigManager:
    """Loads, validates, saves, and clears DesktopConfig using protected token storage."""

    def __init__(
        self,
        config_path: Optional[Path] = None,
        secret_store: Optional[SecretStore] = None,
    ) -> None:
        self.config_path = Path(config_path) if config_path else default_config_path()
        if secret_store is not None:
            self.secret_store: SecretStore = secret_store
        else:
            suffix = hashlib.sha256(str(self.config_path.resolve()).encode("utf-8")).hexdigest()[:12]
            self.secret_store = WindowsCredentialStore(f"PhishGuardAI/api_auth_token/{suffix}")

    def load(self) -> DesktopConfig:
        """Load non-secret config from JSON and token from Windows Credential Manager."""
        token = self.secret_store.get_token()
        if not self.config_path.exists():
            return DesktopConfig(api_auth_token=token)
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return DesktopConfig(api_auth_token=token)
            url_ok, norm_url = validate_backend_url(str(raw.get("backend_url", DEFAULT_BACKEND_URL)))

            # Migrate legacy plaintext token if present in config.json and scrub it immediately
            legacy_token = str(raw.get("api_auth_token", "")).strip()
            if legacy_token and not token:
                self.secret_store.set_token(legacy_token)
                token = legacy_token
            if "api_auth_token" in raw:
                sanitized = {k: v for k, v in raw.items() if k != "api_auth_token"}
                self.config_path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")

            return DesktopConfig(
                backend_url=norm_url if url_ok else DEFAULT_BACKEND_URL,
                api_auth_token=token,
                protection_enabled=bool(raw.get("protection_enabled", True)),
                notifications_enabled=bool(raw.get("notifications_enabled", True)),
                minimize_to_tray=bool(raw.get("minimize_to_tray", True)),
            )
        except (OSError, ValueError):
            return DesktopConfig(api_auth_token=token)

    def save(self, cfg: DesktopConfig) -> tuple[bool, str]:
        """Validate and persist non-secret config to JSON and token to Credential Manager."""
        url_ok, result = validate_backend_url(cfg.backend_url)
        if not url_ok:
            return False, result

        clean_token = (cfg.api_auth_token or "").strip()
        try:
            self.secret_store.set_token(clean_token)
        except OSError as exc:
            return False, f"Failed to store API token in Windows Credential Manager: {exc}"

        non_secret = {
            "backend_url": result,
            "protection_enabled": bool(cfg.protection_enabled),
            "notifications_enabled": bool(cfg.notifications_enabled),
            "minimize_to_tray": bool(cfg.minimize_to_tray),
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(non_secret, indent=2), encoding="utf-8")
        return True, "Configuration saved."

    def clear(self) -> None:
        """Delete stored configuration file and protected Credential Manager token."""
        self.secret_store.delete_token()
        if self.config_path.exists():
            self.config_path.unlink()
