# PhishGuard AI — REST API Specification

> Version: v1 (Phase 1 — Structural Definition)
> Base URL: `http://127.0.0.1:5000/api/v1`

---

## Authentication

All endpoints (except `/health`) require authentication via Bearer token:

```
Authorization: Bearer <API_AUTH_TOKEN>
```

For local development with the backend bound to `127.0.0.1`, the token is configured in `.env`.

---

## Endpoints

### GET /api/v1/health

**Description:** Returns backend health status, loaded model version, and TI provider availability.

**Authentication:** Not required.

**Response:**
```json
{
  "status": "healthy",
  "model_loaded": true,
  "model_version": "rf-v1",
  "ti_providers": {
    "passive_dns": "available",
    "rdap": "available",
    "tls_cert": "available",
    "urlhaus": "available",
    "google_safe_browsing": "disabled",
    "virustotal": "disabled"
  },
  "api_version": "v1",
  "server_time": "2026-11-28T12:00:00Z"
}
```

---

### POST /api/v1/scan

**Description:** Scan a URL for phishing indicators using the layered detection pipeline.

**Authentication:** Required.

**Request Body:**
```json
{
  "url": "https://example.com/login"
}
```

**Validation Rules:**
- URL must be present and non-empty.
- Scheme must be `http` or `https`.
- Maximum length: 2,048 characters.
- Resolved IP must not be in SSRF-blocked ranges.

**Success Response (200):**
```json
{
  "request_id": "550e8400-e29b-41d4-a716-446655440000",
  "url": "https://example.com/login",
  "classification": "safe",
  "decision": "allow",
  "reason_codes": ["model_low_risk"],
  "model_version": "rf-v1",
  "checked_at": "2026-11-28T12:00:00Z",
  "user_message": "Available checks did not identify a threat for this URL. Note: no scanner can guarantee a website is completely safe.",
  "confidence_note": null,
  "evidence_summary": null
}
```

**Classification Values:** `safe` | `phishing` | `uncertain` | `unavailable`

**Decision Values:** `allow` | `block` | `warn` | `not_checked`

**Reason Codes:**
| Code | Meaning |
|---|---|
| `known_threat_match` | URL matched a known threat in the local cache |
| `ti_malicious` | Threat Intelligence confirmed malicious |
| `ti_suspicious` | Threat Intelligence flagged as suspicious |
| `model_high_risk` | ML model predicts high phishing probability |
| `model_low_risk` | ML model predicts low phishing probability |
| `model_uncertain` | ML model cannot determine with confidence |
| `features_unavailable` | Required features could not be extracted |
| `invalid_url` | Submitted URL is malformed or uses unsupported scheme |
| `ssrf_blocked` | URL resolves to private/reserved IP |
| `private_ip_blocked` | Destination IP is in a blocked network range |
| `service_unavailable` | Detection service is temporarily unavailable |
| `cache_hit_safe` | Result served from cache (safe) |
| `cache_hit_malicious` | Result served from cache (malicious) |
| `dns_no_record` | Domain has no DNS A record |
| `tls_invalid` | TLS certificate is invalid or expired |
| `domain_too_young` | Domain was registered very recently |

**Error Responses:**
- `400` — Invalid request (malformed URL, missing field)
- `401` — Missing or invalid authentication token
- `429` — Rate limit exceeded

---

### POST /api/v1/investigate

**Description:** Perform a detailed Threat Intelligence investigation on a URL.

**Authentication:** Required.

**Request Body:**
```json
{
  "url": "https://suspicious-example.com"
}
```

**Success Response (200):**
```json
{
  "request_id": "550e8400-e29b-41d4-a716-446655440000",
  "url": "https://suspicious-example.com",
  "domain": "suspicious-example.com",
  "investigated_at": "2026-11-28T12:00:00Z",
  "destination_ip": "93.184.216.34",
  "ip_type": "public",
  "asn": "AS15169",
  "asn_org": "Example Hosting Inc.",
  "approximate_location": "United States (Region-level only)",
  "dns_records": {
    "A": ["93.184.216.34"],
    "NS": ["ns1.example.com"],
    "MX": []
  },
  "rdap_info": {
    "registrar": "Example Registrar",
    "creation_date": "2024-01-15",
    "expiry_date": "2025-01-15",
    "domain_age_days": 1048
  },
  "tls_certificate": {
    "subject": "CN=suspicious-example.com",
    "issuer": "CN=Let's Encrypt Authority X3",
    "valid_from": "2026-10-01T00:00:00Z",
    "valid_to": "2027-01-01T00:00:00Z",
    "san": ["suspicious-example.com", "www.suspicious-example.com"]
  },
  "external_ti_matches": [],
  "investigation_notes": [
    "Domain registered less than 2 years ago.",
    "No external TI matches found (providers checked: URLhaus)."
  ],
  "limitations": [
    "Destination Server IP is the hosting server IP, not necessarily the attacker's personal IP.",
    "Approximate location is region-level only and does not identify a person's physical address."
  ]
}
```

---

### GET /api/v1/history

**Description:** Retrieve scan history (if enabled).

**Authentication:** Required.

**Query Parameters:**
- `limit` (optional, default: 50, max: 200)
- `offset` (optional, default: 0)

**Response:**
```json
{
  "entries": [
    {
      "request_id": "550e8400-e29b-41d4-a716-446655440000",
      "url": "https://example.com",
      "classification": "safe",
      "decision": "allow",
      "reason_codes": ["model_low_risk"],
      "model_version": "rf-v1",
      "checked_at": "2026-11-28T12:00:00Z"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

---

### DELETE /api/v1/history

**Description:** Delete all scan history entries.

**Authentication:** Required.

**Response:**
```json
{
  "message": "Scan history cleared successfully.",
  "deleted_count": 42
}
```

---

## Error Response Format

All errors use a consistent envelope:

```json
{
  "error": "validation_error",
  "message": "The submitted URL is invalid or uses an unsupported scheme.",
  "status_code": 400,
  "request_id": "550e8400-e29b-41d4-a716-446655440000"
}
```
