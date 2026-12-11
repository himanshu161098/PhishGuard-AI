# PhishGuard AI — Windows Desktop Companion Audit
**Audit Date:** December 10, 2026  
**Inspected:** `desktop/common/config_manager.py`, `desktop/common/api_client.py`, `desktop/common/browser_detector.py`, `desktop/windows/main_window.py`, `desktop/windows/phishguard_desktop.spec`, `desktop/tests/test_desktop_app.py`

---

## 1. Verified Controls
- **Automated Tests:** `pytest desktop/tests/test_desktop_app.py` → **10 passed, 0 failed** (`0.51s`).
- **Windows Credential Manager (`desktop/common/config_manager.py`):** `WindowsCredentialStore` (`CredWriteW`/`CredReadW`/`CredDeleteW` via `advapi32.dll`) stores `api_auth_token` outside `config.json` and migrates/scrubs legacy plaintext tokens.
- **UI & API Integration:** All 7 PySide6 sections, honest Chrome/Edge path check, and tray notifications verified.

## 2. Issue Details

### `AUD-WIN-01`
- **Severity:** High
- **Exact File & Component:** `desktop/windows/dist/PhishGuardAI-Desktop.exe` (PyInstaller output)
- **Evidence:** `Get-AuthenticodeSignature` returned `Status: NotSigned`, `SignatureType: None`, `IsOSBinary: False`; execution blocked by Windows Application Control (`An Application Control policy has blocked this file`).
- **Actual Impact:** End users on restricted Windows hosts cannot launch the `.exe` directly (`python desktop/windows/main.py` works).
- **Recommended Fix:** Sign `PhishGuardAI-Desktop.exe` with an Authenticode certificate (`signtool.exe sign /fd SHA256 ...`).
- **Blocks Release?** Yes (for Windows `.exe` distribution).
- **Verification Status:** Confirmed via `Get-AuthenticodeSignature`.
