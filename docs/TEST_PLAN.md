# PhishGuard AI — Test Plan

> Reference: Build Kit Decision 11 — Security and reliability are release gates.

---

## Testing Principles

1. **Every module must have actual tests.** No feature is marked complete without verification.
2. **Tests must run and pass.** Test results are reported in each phase completion report.
3. **Security controls are tested.** SSRF, authentication, rate limiting, and input validation are verified.
4. **Failure modes are tested.** Unavailable services, timeouts, and invalid inputs must behave correctly.
5. **No fabricated results.** Test data uses controlled, documented inputs — never real malicious URLs.

---

## Test Categories

### Unit Tests

| Component | Test Focus | Framework |
|---|---|---|
| API Schemas | Schema creation, serialisation, factory methods, field validation | pytest |
| Feature Schema | 30-feature definition, extraction feasibility, schema validation | pytest |
| URL Validator | Scheme validation, length limits, normalisation | pytest |
| SSRF Guard | Private IP blocking, reserved ranges, edge cases | pytest |
| Feature Extractor | Lexical feature extraction, missing feature handling | pytest |
| Policy Engine | Decision logic, precedence rules, edge cases | pytest |
| TI Adapters | Individual provider response parsing, timeout handling | pytest |

### Integration Tests

| Component | Test Focus | Framework |
|---|---|---|
| `/api/v1/scan` | End-to-end scan pipeline, valid/invalid URLs, auth, rate limits | pytest + Flask test client |
| `/api/v1/health` | Health check with model loaded/unloaded, TI status | pytest + Flask test client |
| `/api/v1/investigate` | TI investigation with mocked providers | pytest + Flask test client |
| `/api/v1/history` | History CRUD, privacy controls, deletion | pytest + Flask test client |

### Security Tests

| Test Case | Expected Behaviour |
|---|---|
| SSRF: `http://127.0.0.1` | Blocked with `ssrf_blocked` reason |
| SSRF: `http://169.254.169.254` | Blocked (cloud metadata endpoint) |
| SSRF: `http://10.0.0.1` | Blocked (private IP) |
| SSRF: `http://192.168.1.1` | Blocked (private IP) |
| SSRF: `file:///etc/passwd` | Rejected (invalid scheme) |
| SSRF: `javascript:alert(1)` | Rejected (invalid scheme) |
| Auth: Missing token | 401 Unauthorized |
| Auth: Invalid token | 401 Unauthorized |
| Rate limit: Exceeded | 429 Too Many Requests |
| URL: Empty string | 400 with `invalid_url` |
| URL: 3000+ characters | 400 with `invalid_url` |

### ML Tests (Phase 2)

| Test Case | Expected Behaviour |
|---|---|
| ARFF schema validation | Passes with correct 30 features; fails loudly on mismatch |
| Feature order | Training and inference use identical feature order |
| Missing features | Returns `uncertain` with `features_unavailable` reason |
| Model serialisation | Joblib save → load → predict round-trip produces identical results |
| Evaluation metrics | Actual computed accuracy, precision, recall, F1 — never hard-coded |

### Browser Extension Tests (Phase 6)

| Test Case | Expected Behaviour |
|---|---|
| Known malicious domain | DNR rule blocks before page load |
| Backend returns `block` | Tab redirected to blocked.html interstitial |
| Backend returns `warn` | Warning overlay or interstitial shown |
| Backend returns `safe` | Navigation proceeds normally |
| Backend unreachable | Protection Unavailable state shown |
| "Return to Safety" button | Navigates back or to new tab |
| Extension popup | Shows protection status and manual scan |

### Desktop Tests (Phase 7)

| Test Case | Expected Behaviour |
|---|---|
| App launches | GUI renders correctly |
| Protection toggle | ON/OFF state changes and persists |
| Backend status | Shows connected/disconnected correctly |
| Threat notification | Windows notification appears on threat detection |
| History clear | All local history deleted |

---

## Test Execution

```bash
# Run all backend tests
cd backend
python -m pytest tests/ -v --tb=short

# Run with coverage
python -m pytest tests/ -v --cov=. --cov-report=term-missing

# Run specific test file
python -m pytest tests/test_schemas.py -v
```

---

## Test Reporting

Each phase completion report includes:

- **Tests Executed:** List of test files and test count
- **Test Results:** Pass/fail counts
- **Coverage:** Line coverage percentage (where applicable)
- **Known Failures:** Any expected failures with documented reasons

---

> **Note:** Test cases will be expanded as each component is implemented.
