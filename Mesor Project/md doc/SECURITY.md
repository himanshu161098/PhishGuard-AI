# PhishGuard AI — Security Policy

> This document defines mandatory security controls for all PhishGuard AI components.

---

## 1. Input Validation & URL Processing

### URL Validation Rules

- **Allowed schemes:** `http://` and `https://` only. All other schemes (`file://`, `ftp://`, `javascript:`, `data:`, etc.) are rejected.
- **Maximum URL length:** 2,048 characters.
- **URL normalisation:** Applied before any processing (lowercase scheme/host, resolve percent-encoding, strip fragments for analysis).
- **Invalid URLs:** Return `classification: unavailable`, `decision: not_checked` with `reason_codes: ["invalid_url"]`.

### SSRF Protection

Before any outbound connection (DNS lookup, TLS handshake, HTTP request, RDAP query), the resolved IP address MUST be checked against blocked networks:

**Blocked IP Ranges:**
- `0.0.0.0/8` — "This" network
- `10.0.0.0/8` — RFC 1918 private
- `100.64.0.0/10` — Shared address space (CGNAT)
- `127.0.0.0/8` — Loopback
- `169.254.0.0/16` — Link-local (including cloud metadata: `169.254.169.254`)
- `172.16.0.0/12` — RFC 1918 private
- `192.0.0.0/24` — IETF protocol assignments
- `192.0.2.0/24` — TEST-NET-1
- `192.168.0.0/16` — RFC 1918 private
- `198.18.0.0/15` — Benchmarking
- `198.51.100.0/24` — TEST-NET-2
- `203.0.113.0/24` — TEST-NET-3
- `224.0.0.0/4` — Multicast
- `240.0.0.0/4` — Reserved
- `255.255.255.255/32` — Broadcast
- `::1/128` — IPv6 loopback
- `fc00::/7` — IPv6 ULA
- `fe80::/10` — IPv6 link-local
- `::ffff:0:0/96` — IPv4-mapped IPv6

All blocked IPs return `classification: unavailable`, `decision: not_checked` with `reason_codes: ["ssrf_blocked", "private_ip_blocked"]`.

---

## 2. API Security

### Authentication
- **Local development:** Backend binds to `127.0.0.1` only. Loopback clients may use a configured local auth token.
- **Remote deployment:** All endpoints require `Authorization: Bearer <token>` header. Invalid/missing tokens receive `401 Unauthorized`.

### Rate Limiting
- Default: 60 requests/minute per IP.
- Scan endpoint: 30 requests/minute per IP.
- Rate-limited requests receive `429 Too Many Requests`.

### Error Handling
- Never expose internal stack traces, file paths, or configuration details in error responses.
- Use standardised `ErrorResponse` schema with safe, generic error messages.
- Log detailed errors server-side only.

---

## 3. Secret Management

### Mandatory Rules

1. **Backend `.env` only:** All API keys (Google Safe Browsing, VirusTotal), database credentials, `SECRET_KEY`, and `API_AUTH_TOKEN` are stored exclusively in the backend `.env` file.
2. **Never in frontend code:** Dashboard JavaScript, browser extension source, desktop app bundles, and mobile packages must NEVER contain API keys or secrets.
3. **Never in version control:** `.env` is listed in `.gitignore`. Only `.env.example` (with placeholder values) is committed.
4. **Rotation:** `SECRET_KEY` and `API_AUTH_TOKEN` must be changed from defaults before any non-development deployment.

---

## 4. Threat Intelligence Safety

- **Never automatically open/render** suspicious URLs in a browser or webview.
- **Passive inspection only:** DNS queries, RDAP lookups, and TLS handshakes do not fetch page content.
- **Bounded timeouts:** All outbound TI queries have configurable timeouts (default: 5–10 seconds) to prevent hanging.
- **No covert tracking:** No IP grabbers, hidden monitoring, unauthorized device fingerprinting, or stealth surveillance.
- **Disclaimer:** "Destination Server IP" is the hosting server's IP, not necessarily the attacker's personal IP. Region-level geolocation does not identify an individual's physical address.

---

## 5. TLS / HTTPS Policy

- **No HTTPS interception:** PhishGuard never installs hidden root certificates, proxy certificates, or silently decrypts HTTPS traffic.
- **TLS certificate inspection** is performed via passive handshake metadata only (subject, issuer, validity, SANs) without disabling certificate verification.
- DNS filtering sees hostnames only, not full encrypted URL paths.

---

## 6. Data Protection

- No collection of passwords, form contents, keystrokes, or screenshots.
- Scan history is optional, user-controlled, and deletable.
- Minimal data sent for scans: URL/hostname only.
- Server logs redact sensitive query strings and credentials.
- Local services bind to loopback (`127.0.0.1`) only.

---

## 7. Dependency Security

- All Python dependencies are pinned to version ranges in `requirements.txt`.
- Browser extension uses no external CDN scripts — all code is bundled locally.
- Dependencies should be reviewed for known vulnerabilities before deployment.

---

## Security Controls by Component

| Component | Key Security Controls |
|---|---|
| Backend API | SSRF guard, URL validation, auth token, rate limiting, safe error handling |
| ML Engine | Schema validation, no fabricated features, honest uncertainty |
| Threat Intelligence | Backend-only API keys, bounded timeouts, passive inspection, no auto-open |
| Web Dashboard | No secrets in JS, CSP headers, input sanitisation |
| Browser Extension | Minimal permissions, no browsing data collection, local-only communication |
| Desktop App | Loopback-only API, local auth token, no hidden root certs |
