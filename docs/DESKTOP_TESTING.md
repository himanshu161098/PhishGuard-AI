# PhishGuard AI — Desktop Companion Testing Guide

```powershell
cd c:\Users\himan\Downloads\pd\Project
$env:QT_QPA_PLATFORM="offscreen"
python -m pytest desktop/tests/test_desktop_app.py -v --tb=short
```
Tests cover startup, dashboard rendering, backend health/unavailable/ML-unavailable, 401 auth failure, protection ON/OFF confirmation, config persistence & HTTPS validation, missing TI API keys, empty & populated scan history, cache hits, and notification preferences.
