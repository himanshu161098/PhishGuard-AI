# PhishGuard AI — Dataset Feature Mapping

> Reference: Build Kit Decision 6 — Solve the dataset-to-live-URL mismatch honestly.

---

## Dataset Overview (Verified in Phase 2)

- **Source:** UCI Machine Learning Repository — *Phishing Websites* (ID 327)
- **Citation:** Mohammad, R. & McCluskey, L. (2012). *Phishing Websites* [Dataset]. UCI Machine Learning Repository. DOI: `https://doi.org/10.24432/C51W2X`
- **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Local File:** `backend/data/Training Dataset.arff` (SHA-256: `3bcf93b1612306537ee2737751f1bac185b2a77886ab376644c3bf0c7f7cb3e6`)
- **Dimensions:** 11,055 records, 30 features + 1 target label (`Result`)
- **Missing Values:** 0 (`?` count: 0)
- **Duplicate Rows:** 5,206 exact duplicate discretized feature+label rows (5,849 unique rows); preserved intact without silent removal.
- **Class Distribution:** `-1` (Phishing): **4,898** (44.31%) | `1` (Safe): **6,157** (55.69%)
- **Schema Validation:** 30/30 feature names and order verified 100% match against `backend/ml/feature_schema.py`. (Note: attribute `[18] Redirect` in the ARFF header uses `{0, 1}`, a subset of `(-1, 0, 1)`.)

---

## Feature Mapping Table

> **Status:** Structural definition (Phase 1). Will be updated with actual ARFF header inspection in Phase 2 when the dataset is provided.

| # | Feature Name | Description | Values | Live Source | Can Extract? |
|---|---|---|---|---|---|
| 0 | `having_IP_Address` | URL uses IP instead of domain | {-1, 1} | URL string | ✅ Yes |
| 1 | `URL_Length` | Length of the full URL | {-1, 0, 1} | URL string | ✅ Yes |
| 2 | `Shortining_Service` | Uses URL shortener | {-1, 1} | URL string | ✅ Yes |
| 3 | `having_At_Symbol` | URL contains '@' | {-1, 1} | URL string | ✅ Yes |
| 4 | `double_slash_redirecting` | '//' position in URL | {-1, 1} | URL string | ✅ Yes |
| 5 | `Prefix_Suffix` | Domain uses '-' prefix/suffix | {-1, 1} | URL string | ✅ Yes |
| 6 | `having_Sub_Domain` | Subdomain count | {-1, 0, 1} | URL string | ✅ Yes |
| 7 | `SSLfinal_State` | SSL/TLS certificate trust | {-1, 0, 1} | TLS inspection | ✅ Yes |
| 8 | `Domain_registeration_length` | Registration duration | {-1, 1} | RDAP/WHOIS | ✅ Yes (timeout-bounded) |
| 9 | `Favicon` | External favicon loading | {-1, 1} | Page content | ⚠️ Requires HTML fetch |
| 10 | `port` | Non-standard port | {-1, 1} | URL string | ✅ Yes |
| 11 | `HTTPS_token` | HTTPS in domain part | {-1, 1} | URL string | ✅ Yes |
| 12 | `Request_URL` | External resource % | {-1, 1} | Page content | ⚠️ Requires HTML fetch |
| 13 | `URL_of_Anchor` | External anchor % | {-1, 0, 1} | Page content | ⚠️ Requires HTML fetch |
| 14 | `Links_in_tags` | External links in tags | {-1, 0, 1} | Page content | ⚠️ Requires HTML fetch |
| 15 | `SFH` | Server Form Handler | {-1, 0, 1} | Page content | ⚠️ Requires HTML fetch |
| 16 | `Submitting_to_email` | Form submits to email | {-1, 1} | Page content | ⚠️ Requires HTML fetch |
| 17 | `Abnormal_URL` | Hostname vs WHOIS mismatch | {-1, 1} | RDAP/WHOIS | ✅ Yes (timeout-bounded) |
| 18 | `Redirect` | Number of redirects | {-1, 0, 1} | Page content | ⚠️ Requires HTTP follow |
| 19 | `on_mouseover` | JS modifies status bar | {-1, 1} | Page content | ⚠️ Requires HTML/JS fetch |
| 20 | `RightClick` | Right-click disabled | {-1, 1} | Page content | ⚠️ Requires HTML/JS fetch |
| 21 | `popUpWidnow` | Pop-up with forms | {-1, 1} | Page content | ⚠️ Requires HTML/JS fetch |
| 22 | `Iframe` | Invisible iframe | {-1, 1} | Page content | ⚠️ Requires HTML fetch |
| 23 | `age_of_domain` | Domain age | {-1, 1} | RDAP/WHOIS | ✅ Yes (timeout-bounded) |
| 24 | `DNSRecord` | DNS record exists | {-1, 1} | DNS lookup | ✅ Yes |
| 25 | `web_traffic` | Traffic ranking | {-1, 0, 1} | Third-party API | ❌ Alexa discontinued |
| 26 | `Page_Rank` | Google PageRank | {-1, 1} | Unavailable | ❌ API discontinued |
| 27 | `Google_Index` | Indexed by Google | {-1, 1} | Third-party API | ❌ Requires API/scraping |
| 28 | `Links_pointing_to_page` | External backlinks | {-1, 0, 1} | Third-party API | ❌ Requires paid API |
| 29 | `Statistical_report` | In phishing reports | {-1, 1} | Third-party API | ⚠️ Via TI feeds |

---

## Live Extraction Summary

| Category | Count | Features |
|---|---|---|
| **✅ URL Lexical** (direct) | 8 | #0, #1, #2, #3, #4, #5, #6, #10, #11 |
| **✅ Safe Network** (bounded) | 5 | #7, #8, #17, #23, #24 |
| **⚠️ Page Content** (risky) | 11 | #9, #12, #13, #14, #15, #16, #18, #19, #20, #21, #22 |
| **❌ Unavailable/Paid API** | 5 | #25, #26, #27, #28, #29 |
| **⚠️ Via TI feeds** | 1 | #29 |

**Honestly extractable from a live URL without page fetch:** 13 out of 30 features.

---

## Strategy

1. **Full 30-feature model** — Trained on the complete UCI dataset for academic evaluation and benchmarking. Used when all features are available (e.g., dataset evaluation).

2. **Extractable-feature live model** — Trained on only the 13 features that can be honestly extracted from a live URL. Used for real-time live scanning. Performance difference is documented.

3. **Unavailable features** — Never filled with random values or arbitrary constants. When features are missing, the system returns `uncertain` with `reason_codes: ["features_unavailable"]` and a `confidence_note` explaining which features could not be verified.

---

> **Note:** This document will be updated in Phase 2 after inspecting the actual ARFF file header to confirm exact attribute names, value encodings, and any discrepancies from the expected schema.
