# PhishGuard AI — Android Limitations

1. **No System-Wide Traffic Interception:** Standard Android apps cannot intercept URLs opened inside third-party browsers without VPN or Accessibility services, which are intentionally excluded in Phase 8 for privacy and Play policy compliance.
2. **Manual + Share-to-Scan Protection Model:** Protection operates via manual scanning and Android Sharesheet (`ACTION_SEND`) with user confirmation.
3. **Host Build Environment Limitation (2026-12-09):** Java JDK, Android SDK, Gradle, and Android Emulator are not installed on the current Windows development host; therefore Gradle test execution, APK compilation, and emulator screenshot capture must be run in an Android Studio / JDK 17 + Android SDK environment.
4. **Unavailable Live TI Keys:** Google Safe Browsing, VirusTotal, and URLhaus API keys are not configured on the backend and appear as `Not Configured / Disabled`.
