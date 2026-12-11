# PhishGuard AI — Android Installation & APK Build Guide

## Prerequisites
- **Android Studio** (Ladybug or newer) or Android SDK Command-Line Tools
- **Java JDK 17**
- **Android SDK Platform 35** (`compileSdk = 35`, `minSdk = 26`)

## Building Debug APK
From `android/`:
```bash
./gradlew assembleDebug
```
Output: `android/app/build/outputs/apk/debug/app-debug.apk`

## Release Build Configuration
`android/app/build.gradle.kts` enables `isMinifyEnabled = true` and `isShrinkResources = true` with `proguard-rules.pro`.
Configure release signing locally via `keystore.properties` (excluded from Git) or CI secret environment variables — never commit signing keys or `API_AUTH_TOKEN` into the repository.

## Connecting to Local Flask Backend
- Start the Flask backend on port `5000`.
- On an **Android Emulator**, use `http://10.0.2.2:5000` as the Backend URL in **Settings & Privacy**.
- On a **physical device**, use your HTTPS backend endpoint (or `adb reverse tcp:5000 tcp:5000` with `http://127.0.0.1:5000`).
