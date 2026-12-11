# PhishGuard AI — Android Privacy

- **Explicit Consent First:** No URLs are transmitted to the backend until the user accepts the Onboarding & Privacy Consent screen.
- **Consent Revocation:** Users can revoke consent or clear local settings/tokens at any time from **Settings & Privacy**.
- **User-Confirmed Share-to-Scan:** Shared text received via Android Sharesheet (`ACTION_SEND`) is validated locally and requires explicit confirmation (`Scan Now`) before transmission.
- **Minimal Data Collection:** No device identifiers, contacts, location, or background browsing history are collected.
- **External Providers:** Submitted URLs/domains may be inspected by Threat Intelligence providers configured on the backend.
