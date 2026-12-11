# PhishGuard AI — Android Testing

## Automated Unit Tests (`android/app/src/test/java/com/phishguard/ai/`)
- `UrlValidatorTest.kt` — Valid/invalid URLs, scheme rejection, HTTPS enforcement, `10.0.2.2`/`localhost` dev exception, shared text extraction, notification URL sanitization.
- `PhishGuardRepositoryTest.kt` — `MockWebServer` integration tests for `/health` (missing TI keys), `/scan` (`safe`, `phishing`, `uncertain`, ML unavailable), `401` auth failure, timeout, malformed JSON, incomplete fields, and consent gating.
- `MainViewModelTest.kt` — Consent acceptance/revocation, Share-to-Scan confirmation & cancellation, history search/filter, and settings reset.

## Running Tests (requires JDK 17 + Android SDK)
```bash
cd android
./gradlew testDebugUnitTest
```
