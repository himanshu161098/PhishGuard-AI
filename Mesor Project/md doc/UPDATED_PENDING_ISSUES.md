# PhishGuard AI — Updated Pending Issues
**Date:** December 10, 2026

| ID | Severity | Description | Previous Status | Current Status | Blocks Release? |
|---|---|---|---|---|---|
| **ISS-07** | Low | 2 SQLite `ResourceWarning`s in `HistoryStore` | Open | **Resolved** (`@contextmanager` closes connections; 0 warnings in 138/138 pytest) | No |
| **ISS-04** | Medium | Missing prod secret fail-fast, WSGI, TLS proxy, Redis rate-limit config | Open | **Resolved in Code/Config** (`validate_production_config()`, `deployment/server/*`, Redis + fallback); target server deployment pending | Prod Server Setup |
| **SEC-01 / ISS-03** | High | Desktop plaintext token + unsigned `.exe` blocked by Application Control | Open | **Token Fixed** (`WindowsCredentialStore`); **`.exe` Signature Open** (`Status: NotSigned` verified) | **Yes (Windows `.exe` Distribution)** |
| **ISS-01** | Critical | Native iOS/Safari `XCTest`, Xcode build, Simulator & `.ipa` verification | Open | **Open** (Requires macOS 14.5+ & Xcode 16+; checklist documented) | **Yes (iOS/Safari Release)** |
| **ISS-02** | High | External TI keys (`GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`) unconfigured | Open | **Open** (Dev/academic state; handled safely as `disabled`) | **Yes (Prod TI)** |
| **ISS-05** | Medium | Android signed `assembleRelease` & physical phone verification | Open | **Open** (No keystore or physical phone attached) | **Yes (Play Store Release)** |
| **ISS-06** | Medium | Chrome/Edge manual GUI load & store submission | Open | **Open** (10/10 Jest passed; GUI/store submission pending) | **Yes (Store Release)** |
