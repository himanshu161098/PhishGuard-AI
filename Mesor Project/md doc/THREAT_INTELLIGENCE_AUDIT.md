# PhishGuard AI — Threat Intelligence Audit
**Audit Date:** December 10, 2026  
**Inspected:** `backend/services/ti_providers.py`, `backend/services/investigation.py`, `backend/config/settings.py`, `backend/tests/test_threat_intel.py`

---

## 1. Verified Controls
- **SSRF & Redirect Protection:** `test_threat_intel.py` verifies DNS rebinding (IPv4/IPv6 loopback), metadata redirect blocking, `file://` rejection, timeouts, and oversized response rejection.
- **Adapters:** URLhaus, Passive DNS, RDAP, TLS, IP Geo/ASN, Google Safe Browsing, and VirusTotal adapters are implemented and unit-tested (`test_threat_intel.py`).
- **Privacy & Accuracy:** API keys stay backend-only; unavailable providers never yield `Safe`.

## 2. Issue Details

### `AUD-TI-01`
- **Severity:** High
- **Exact File & Component:** `backend/config/settings.py` — `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`
- **Evidence:** Both default to `""` (`disabled` in `GET /api/v1/health`).
- **Actual Impact:** Live external TI coverage lacks GSB and VirusTotal verdicts, relying on local cache, URLhaus, DNS/RDAP/TLS, and advisory ML.
- **Recommended Fix:** Provision production GSB and VirusTotal API keys in `.env`.
- **Blocks Release?** Yes (for production external TI coverage); No (for dev/academic builds).
- **Verification Status:** Confirmed in source and `/api/v1/health`.
