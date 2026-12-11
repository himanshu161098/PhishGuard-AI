# PhishGuard AI — Browser Extension Installation Guide

## Prerequisites
1. PhishGuard AI Flask backend running on `http://127.0.0.1:5000` (`cd backend && python app.py`).
2. `API_AUTH_TOKEN` from your `.env` file.

## Load Unpacked in Google Chrome
1. Open `chrome://extensions/` in Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `browser-extension/` folder.
4. Pin **PhishGuard AI** to the toolbar.

## Load Unpacked in Microsoft Edge
1. Open `edge://extensions/` in Edge.
2. Enable **Developer mode** (left sidebar toggle).
3. Click **Load unpacked** and select the `browser-extension/` folder.

## Configure Authentication
1. Click the PhishGuard AI toolbar icon → **Settings**.
2. Paste your `API_AUTH_TOKEN` from `.env` and click **Save Settings**.
3. Click **Test Connection** to verify `healthy (rf-9-live-v1)` and **Sync Threat Rules** to load active DNR rules.
