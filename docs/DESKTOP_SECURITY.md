# PhishGuard AI — Desktop Companion Security

1. **Windows Credential Manager Token Storage:** `API_AUTH_TOKEN` is entered by the user in Settings and stored in **Windows Credential Manager** via `advapi32.dll` (`CredWriteW` / `CredReadW` / `CredDeleteW`) under a path-scoped target (`PhishGuardAI/api_auth_token/<hash>`). Tokens are never embedded in source or executables and are never written in plaintext to `%LOCALAPPDATA%\PhishGuardAI\config.json`.
2. **Legacy Plaintext Migration & Safe Clearing:** If an older `config.json` contains a plaintext `api_auth_token`, `ConfigManager.load()` automatically migrates it into Windows Credential Manager and scrubs `api_auth_token` from `config.json`. Calling **Clear Configuration** (`ConfigManager.clear()`) deletes both `config.json` and the Windows Credential Manager entry.
3. **Backend Transport Validation:** Remote backend URLs require `https://`; plain `http://` is permitted only for `127.0.0.1` and `localhost`.
4. **Timeouts & Error Handling:** Health checks time out at 5s and scans at 15s; unreachable/error states never classify URLs as `safe`.
5. **No Hidden Monitoring:** No kernel drivers, no hidden root certificates, no unauthorized system-wide traffic interception, and no automatic Windows startup/elevation.
