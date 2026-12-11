"""
PhishGuard AI — Honest Windows Browser & Extension Status Detector
==================================================================

Detects installed Chrome / Microsoft Edge executables on Windows without
falsely claiming that the browser extension is active or connected.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class BrowserStatus:
    """Installation and extension-heartbeat status for one browser."""

    browser_name: str
    installed: bool
    executable_path: Optional[str]
    extension_heartbeat: str  # "unavailable" (not detectable without Native Messaging)
    guidance: str


def detect_windows_browsers(project_root: Optional[Path] = None) -> list[BrowserStatus]:
    """
    Check standard Windows installation paths for Chrome and Edge.
    Never claims the extension is connected merely because the browser exists.
    """
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app = os.environ.get("LOCALAPPDATA", "")

    chrome_candidates = [
        Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe",
    ]
    if local_app:
        chrome_candidates.append(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe")

    edge_candidates = [
        Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
    ]

    ext_manifest = (
        project_root / "browser-extension" / "manifest.json"
        if project_root
        else Path(__file__).resolve().parent.parent.parent / "browser-extension" / "manifest.json"
    )
    ext_hint = (
        "Load unpacked from browser-extension/ in Developer Mode and verify connection in Extension Settings."
        if ext_manifest.exists()
        else "Browser extension package not found."
    )

    results: list[BrowserStatus] = []
    for name, candidates, page in (
        ("Google Chrome", chrome_candidates, "chrome://extensions/"),
        ("Microsoft Edge", edge_candidates, "edge://extensions/"),
    ):
        found = next((str(p) for p in candidates if p.exists()), None)
        results.append(
            BrowserStatus(
                browser_name=name,
                installed=found is not None,
                executable_path=found,
                extension_heartbeat="unavailable",
                guidance=(
                    f"Browser detected. Live extension heartbeat is not directly detectable without Native Messaging; verify status at {page}. {ext_hint}"
                    if found
                    else f"{name} executable not found in standard Windows paths."
                ),
            )
        )
    return results
