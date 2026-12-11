# PhishGuard AI — Platform Support Matrix

> Reference: Build Kit Decision 7 — Define protection coverage honestly.

---

## Platform Coverage

| Platform | Primary Integration | Additional Protection | Key Limitation | MVP Status |
|---|---|---|---|---|
| **Windows** | Chrome/Edge MV3 extension | PySide6 desktop companion, DNS filtering | Extension covers supported browser navigation only | MVP (Phase 6–7) |
| **macOS** | Browser extension | Native app, Apple networking APIs | Requires entitlements and permissions | Post-MVP packaging |
| **Linux** | Browser extension | Background service, DNS filtering | Distro and desktop environment differences | Post-MVP packaging |
| **Android** | Native Kotlin app | VpnService DNS filtering | User consent required, battery/background limits | Post-MVP (Phase 8) |
| **iOS** | Safari Web Extension | DNS/content filtering APIs | Apple entitlement requirements, App Store policies | Post-MVP (Phase 9) |

---

## What Is Protected

### Browser Extension (Chrome / Edge)
- ✅ Link clicks within web pages
- ✅ Navigation via `tabs.onUpdated` and `webNavigation.onCommitted`
- ✅ Known malicious domains via `declarativeNetRequest` rules
- ⚠️ Direct address-bar navigation (async check — brief loading window)
- ❌ Browser internal pages (`chrome://`, `edge://`, `about:`)
- ❌ URLs opened by other native applications before reaching the browser
- ❌ Other browsers (Firefox, Safari on Windows)

### Desktop Companion (Windows MVP)
- ✅ Protection status monitoring
- ✅ Native Windows notifications on threat detection
- ✅ Manual URL scanning
- ✅ Local cache and policy management
- ⚠️ Browser integration status monitoring
- ❌ Direct network traffic interception (not implemented in MVP)

### Web Dashboard
- ✅ Manual URL scanning via any browser
- ✅ Threat Intelligence investigation
- ✅ Scan history management
- ❌ No automatic protection — user must manually submit URLs

---

## What Is NOT Protected

No single tool can inspect every URL in every application on every operating system. PhishGuard AI is transparent about these limitations:

1. **Non-browser applications** — The browser extension cannot inspect URLs opened in native apps (email clients, messaging apps, PDF readers, etc.) unless they open in a supported browser.

2. **Encrypted URL paths** — DNS-level filtering sees hostnames only, not full HTTPS URL paths. A malicious page on a legitimate domain's subdirectory cannot be blocked by DNS alone.

3. **Browser internal pages** — Chrome/Edge internal pages cannot be intercepted by extensions.

4. **Other browsers** — Only Chrome and Edge (Chromium-based) are supported. Firefox, Safari (on Windows/Linux), and other browsers require separate extension development.

5. **Pre-browser interception** — URLs launched by OS-level applications before reaching the browser are not intercepted by the extension.

---

## Protection Coverage Display

The Web Dashboard and Desktop Companion will display a **Protection Coverage** view showing:

- Which integrations are active (extension installed, desktop companion running)
- What is protected (supported browser flows)
- What is NOT protected (documented limitations)
- Recommendations for maximum coverage

This ensures users understand exactly what PhishGuard AI can and cannot protect.
