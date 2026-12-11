# PhishGuard AI — ML & Detection Policy Audit
**Audit Date:** December 10, 2026  
**Inspected:** `backend/ml/`, `backend/policy/policy_engine.py`, `backend/reports/ml_leakage_audit_report.json`

---

## 1. Verified Controls
- **30-Feature Benchmark (`rf-30-benchmark-v1`):** Grouped-split accuracy **95.21%**, Precision **96.28%**, Recall **92.73%**, F1 **94.47%**, FPR **2.82%**, FNR **7.27%**; never used for live URL scanning.
- **9-Feature Live Model (`rf-9-live-v1`):** Strictly in `PolicyEngine.advisory_only_models = {"rf-9-live-v1"}` (`backend/policy/policy_engine.py` line 53). Never triggers `decision="block"` alone.
- **TI Priority & Fallback:** Confirmed malicious TI overrides ML `safe`; `tests/test_ml_fallback.py` verifies `sklearn` DLL load failures degrade gracefully without returning `Safe`.

## 2. Issue Details

### `AUD-ML-01`
- **Severity:** High (Mitigated)
- **Exact File & Component:** `backend/models/phishing_rf_9_live.joblib` / `backend/reports/ml_leakage_audit_report.json`
- **Evidence:** Leakage-resistant grouped-split FPR = **44.16%**, Precision = **56.39%**, Accuracy = **70.14%**.
- **Actual Impact:** High false-positive tendency if used alone; mitigated because `PolicyEngine` maps high-risk ML-only predictions to `uncertain` (`warn`).
- **Recommended Fix:** Keep `rf-9-live-v1` strictly advisory; expand validated live features in future model iterations.
- **Blocks Release?** No (mitigated by `PolicyEngine`).
- **Verification Status:** Confirmed in `ml_leakage_audit_report.json` and `test_policy_engine.py`.
