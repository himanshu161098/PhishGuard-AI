# PhishGuard AI — Android Mobile Companion

> **Canonical Project Directory:** `android/` (established in Phase 1).  
> Built with **Kotlin**, **Jetpack Compose**, **Material 3**, **Retrofit/OkHttp**, and **Android Keystore**.

## Features
- Splash & Backend Initialization
- First-Run Onboarding & Privacy Consent (with revocation)
- Main Dashboard & Quick URL Scanner
- Scan Result Screen (`safe`, `phishing`, `uncertain`, `unavailable`)
- Android Sharesheet **Share-to-Scan** (`ACTION_SEND` `text/plain`) with explicit user confirmation
- Scan History (`GET /api/v1/history`, search, filter, clear)
- Threat Intelligence Status (`GET /api/v1/health`)
- Settings & Privacy (Android Keystore encrypted token storage, HTTPS enforcement)

## Build & Run (Android Studio)
1. Open `android/` in **Android Studio** (Ladybug or newer, JDK 17, Android SDK 35).
2. Sync Gradle and run on an Android 8.0+ (API 26+) emulator or physical device.
3. For local Flask backend testing on Android Emulator, set Backend URL to `http://10.0.2.2:5000` and configure your `API_AUTH_TOKEN` in **Settings & Privacy**.

See [docs/ANDROID_INSTALLATION.md](../docs/ANDROID_INSTALLATION.md) and [docs/ANDROID_LIMITATIONS.md](../docs/ANDROID_LIMITATIONS.md) for full details.
