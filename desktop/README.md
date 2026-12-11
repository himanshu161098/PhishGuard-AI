# PhishGuard AI — Windows Desktop Companion (PySide6)

Cross-platform desktop companion (Windows MVP) built with **Python** and **PySide6**, integrating with the PhishGuard AI Flask REST API.

## Run Locally
```bash
pip install -r desktop/requirements.txt
python desktop/windows/main.py
```

## Credential Storage
- `API_AUTH_TOKEN` is stored in **Windows Credential Manager** (`advapi32.dll` `CredWriteW` / `CredReadW` / `CredDeleteW`) and is **never** written in plaintext to `%LOCALAPPDATA%\PhishGuardAI\config.json`.
- Legacy `config.json` files containing an `api_auth_token` field are automatically migrated into Windows Credential Manager and scrubbed from JSON on load.

## Documentation
- [Architecture](../docs/DESKTOP_ARCHITECTURE.md)
- [Security](../docs/DESKTOP_SECURITY.md)
- [Privacy](../docs/DESKTOP_PRIVACY.md)
- [Installation & Packaging](../docs/DESKTOP_INSTALLATION.md)
- [Testing](../docs/DESKTOP_TESTING.md)
- [Limitations](../docs/DESKTOP_LIMITATIONS.md)
