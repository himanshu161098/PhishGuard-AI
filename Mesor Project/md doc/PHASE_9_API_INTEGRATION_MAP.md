# PhishGuard AI — Phase 9 Backend API Integration Map
**Phase:** Phase 9 (Stage 1 — API Mapping)  
**Source of Truth:** `backend/api/routes.py` & `backend/api/schemas.py`  
**Date:** December 10, 2026  

---

## 1. Endpoint Mapping

| Backend Endpoint | Auth | iOS / Safari Caller | Request / Params | Response Fields Used | Error / Unavailable Handling |
|---|---|---|---|---|---|
| `GET /api/v1/health` | None | Splash, Dashboard, ThreatIntel, Settings | — | `status`, `model_loaded`, `model_version`, `ti_providers`, `api_version`, `server_time` | Network/timeout/decode error → `Backend: Unavailable`; missing TI keys shown as `Not Configured / Disabled` |
| `POST /api/v1/scan` | Bearer | URLScanner, Safari Native Handler | `{"url": "<http/https>"}` | `request_id`, `url`, `classification`, `decision`, `reason_codes`, `model_version`, `checked_at`, `user_message`, `confidence_note` | `401` → Auth error; `400` → Validation/SSRF error; `429` → Rate-limit notice; timeout/offline → `Unavailable` (never `Safe`) |
| `GET /api/v1/history` | Bearer | Dashboard (recent), HistoryView | `?limit=50&offset=0` | `entries[]` (`request_id`, `url`, `classification`, `decision`, `reason_codes`, `model_version`, `checked_at`), `total` | `401` → prompt token check; offline → error banner with retry |
| `DELETE /api/v1/history` | Bearer | HistoryView (`Clear History`) | — | `message`, `deleted_count` | Confirm dialog before clearing |
| `GET /api/v1/threat-rules` | Bearer | Safari Extension Background (via Native Handler) | — | `rules[]` (`id`, `domain`, `reason`, `source`, `expires_at`), `count` | Empty/failed sync never treated as `Safe`; existing valid rules preserved until expiry |
| `POST /api/v1/investigate` | Bearer | ScanResultView (optional deep-dive) | `{"url": "<http/https>"}` | `destination_ip`, `asn`, `asn_org`, `approximate_location`, `dns_records`, `rdap_info`, `tls_certificate`, `limitations` | Preserves server-vs-attacker disclaimer |

---

## 2. Policy & ML Consistency Rules

- `classification` values: `"safe" | "phishing" | "uncertain" | "unavailable"`
- `decision` values: `"allow" | "block" | "warn" | "not_checked"`
- **No client-side threshold overrides:** iOS and Safari Extension render backend decisions directly and never promote `uncertain` or `unavailable` to `safe`.
- **9-feature ML advisory rule:** Backend `PolicyEngine` already treats `rf-9-live-v1` as advisory; iOS displays `confidence_note` when present and never adds local ML blocking.
