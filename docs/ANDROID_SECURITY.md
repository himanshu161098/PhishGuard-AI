# PhishGuard AI — Android Security

- **No hardcoded secrets:** API tokens are never embedded in the APK or `BuildConfig`.
- **Android Keystore:** Bearer tokens are stored via `EncryptedSharedPreferences` backed by an `AES256_GCM` `MasterKey`.
- **Transport Security:** `network_security_config.xml` disables cleartext HTTP globally, allowing HTTP only for `10.0.2.2`, `127.0.0.1`, and `localhost` during local development. `UrlValidator.validateBackendUrl()` enforces the same rule in code.
- **Least-Privilege Permissions:** Only `INTERNET` and optional `POST_NOTIFICATIONS` (API 33+) are requested.
- **No Sensitive Logging:** Bearer tokens are never logged, and `UrlValidator.sanitizeUrlForNotification()` strips query strings/fragments before showing URLs in notifications.
- **No Auto-Open:** Malicious or suspicious URLs are never opened in a browser or WebView.
