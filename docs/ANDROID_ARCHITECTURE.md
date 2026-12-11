# PhishGuard AI — Android Architecture

## Pattern
MVVM with clean separation:
- `ui/screens/` & `ui/theme/`: Jetpack Compose + Material 3 dark-navy UI (`#0B1222` / `#111D35`, Blue `#3B82F6`, Cyan `#06B6D4`).
- `viewmodel/MainViewModel.kt`: `StateFlow<MainUiState>` orchestration for consent, scanning, Share-to-Scan confirmation, history filtering, and settings.
- `data/repository/PhishGuardRepository.kt`: Normalizes API responses into `RepoResult` (`Success`, `AuthError`, `ValidationError`, `Unavailable`, `ConsentRequired`).
- `data/remote/`: Retrofit (`PhishGuardApi`) + OkHttp (`ApiClientFactory`) with timeouts (5s connect, 15s read) and Bearer token injection.
- `security/`: `EncryptedTokenStorage` (Android Keystore AES256-GCM) and `UrlValidator`.
- `notifications/`: `PhishGuardNotifier` with deduplication cooldown and query-parameter stripping.

## Backend Integration
- `GET /api/v1/health`
- `POST /api/v1/scan`
- `GET /api/v1/history`
- `DELETE /api/v1/history`
