# PhishGuard AI — ML & Threat Intelligence Audit
**Audit Date:** December 10, 2026  
**Inspected Files:** `backend/reports/ml_leakage_audit_report.json`, `backend/policy/policy_engine.py`, `backend/services/ti_providers.py`, `backend/services/investigation.py`

---

## 1. ML Engine Audit

### Dataset & Leakage Audit Findings
- **Source:** Official UCI Phishing Websites dataset (`backend/data/Training Dataset.arff`).
- **30-Feature Benchmark (`rf-30-benchmark-v1`):**
  - Original random 80/20 split: Accuracy **97.20%** (`64.41%` test-row leakage across split boundary).
  - Leakage-resistant grouped split: Accuracy **95.21%**, Precision **96.28%**, Recall **92.73%**, F1 **94.47%**, FPR **2.82%**, FNR **7.27%** (`0%` overlap).
- **9-Feature Live Model (`rf-9-live-v1`):**
  - Original random 80/20 split: Accuracy **74.31%**, FPR **30.06%** (`99.05%` test-row leakage).
  - Leakage-resistant grouped split: Accuracy **70.14%**, Precision **56.39%**, Recall **93.58%**, F1 **70.38%**, **FPR 44.16%**, FNR **6.42%**.

### Safety & Runtime Fallback Verification
- **Advisory-Only Restriction (`backend/policy/policy_engine.py` lines 11–18, 53):** `rf-9-live-v1` is in `advisory_only_models` and **never** independently triggers `decision="block"`; high-risk ML without confirmed TI maps to `uncertain` / `warn`.
- **Windows `sklearn` DLL Fallback:** `tests/test_ml_fallback.py::test_sklearn_dll_import_error_graceful_fallback` passes; when `sklearn` fails to load, the backend continues running and never classifies unavailable ML as `Safe`.

---

## 2. Threat Intelligence Audit

| Provider | Configuration State | Missing-Key / Failure Behavior | Verified By |
|---|---|---|---|
| **Google Safe Browsing** | API key not set (`disabled`) | Returns `disabled` / `not_configured`; never treated as `Safe` | `test_threat_intel.py`, Android & Desktop UI |
| **VirusTotal** | API key not set (`disabled`) | Returns `disabled` / `not_configured`; never treated as `Safe` | `test_threat_intel.py`, Android & Desktop UI |
| **URLhaus** | Enabled (no key required) | Queried via SSRF-safe fetcher with timeout & size limits | `test_threat_intel.py` |
| **Passive DNS / RDAP / TLS / IP-ASN** | Available | SSRF & DNS rebinding validated prior to connection; timeouts handled cleanly | `test_threat_intel.py` |

---

## 3. Findings

| ID | Severity | Evidence | Status | Recommended Action | Blocks Release? |
|---|---|---|---|---|---|
| ML-01 | **High** | `backend/reports/ml_leakage_audit_report.json` (`rf-9-live-v1` grouped-split FPR = `44.16%`) | Mitigated via `PolicyEngine` advisory-only rule | Keep `rf-9-live-v1` advisory; expand live feature set or retrain before enabling ML-only blocking | No (mitigated) |
| TI-01 | **High** | `backend/config/settings.py` (`GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY` empty) | Expected dev/academic state | Provision production API keys in `.env` prior to live commercial deployment | **Yes (Prod TI)** |
