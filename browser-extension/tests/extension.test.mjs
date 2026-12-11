import { describe, expect, it, jest } from "@jest/globals";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  addConfirmedBlockDnrRule,
  buildDnrRules,
  fetchBackendHealth,
  handleAutoTabScan,
  isPrivateOrReservedHost,
  isValidRuleDomain,
  scanUrlWithBackend,
  syncThreatRules,
  validateBackendUrl,
  validateExtensionUrl,
} from "../background/extension-core.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");

describe("Manifest V3 & Security Compliance", () => {
  it("uses Manifest V3 with least-privilege permissions and no <all_urls>", () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.background?.service_worker).toBe("background/service-worker.js");
    expect(manifest.permissions).toEqual([
      "activeTab",
      "tabs",
      "storage",
      "declarativeNetRequest",
      "notifications",
    ]);
    expect(manifest.host_permissions).not.toContain("<all_urls>");
  });

  it("never embeds API tokens or secrets in extension source files", () => {
    const contentJs = fs.readFileSync(path.join(EXT_DIR, "content/content-script.js"), "utf8");
    const popupJs = fs.readFileSync(path.join(EXT_DIR, "pages/popup.js"), "utf8");
    const swJs = fs.readFileSync(path.join(EXT_DIR, "background/service-worker.js"), "utf8");
    expect(contentJs).not.toContain("apiAuthToken");
    expect(contentJs).not.toContain("Authorization");
    for (const src of [contentJs, popupJs, swJs]) {
      expect(src).not.toContain("GOOGLE_SAFE_BROWSING_API_KEY");
      expect(src).not.toContain("VIRUSTOTAL_API_KEY");
      expect(src).not.toContain("SECRET_KEY");
      expect(src).not.toMatch(/AIza[0-9A-Za-z\-_]{20,}/);
    }
    expect(popupJs).not.toContain("Bearer ");
  });
});

describe("URL Filtering & Backend URL Validation", () => {
  it("accepts valid public HTTP/HTTPS URLs", () => {
    expect(validateExtensionUrl("https://example.com/login").valid).toBe(true);
    expect(validateExtensionUrl("http://example.org/path").domain).toBe("example.org");
  });

  it("skips browser internal, localhost, private/reserved IPs, and invalid URLs", () => {
    for (const u of [
      "chrome://extensions",
      "edge://settings",
      "about:blank",
      "file:///etc/passwd",
      "http://localhost:3000/app",
      "http://127.0.0.1/admin",
      "http://10.0.0.1/",
      "http://172.16.0.1/",
      "http://192.168.1.1/",
      "http://169.254.169.254/latest/meta-data/",
      "http://[::1]/",
      "",
      "not-a-url",
      "https://example.com/" + "a".repeat(2100),
    ]) {
      expect(validateExtensionUrl(u).valid).toBe(false);
    }
    expect(isPrivateOrReservedHost("192.168.10.5")).toBe(true);
    expect(isPrivateOrReservedHost("93.184.216.34")).toBe(false);
  });

  it("requires HTTPS for remote backend URLs and permits HTTP only for localhost", () => {
    expect(validateBackendUrl("http://127.0.0.1:5000").valid).toBe(true);
    expect(validateBackendUrl("http://localhost:5000").valid).toBe(true);
    expect(validateBackendUrl("https://api.phishguard.example").valid).toBe(true);
    expect(validateBackendUrl("http://api.phishguard.example").valid).toBe(false);
  });
});

describe("Backend Response Handling", () => {
  const mockFetch = (status, body) =>
    jest.fn(async () => ({
      ok: status >= 200 && status < 300,
      status,
      json: async () => body,
    }));

  it("handles safe, confirmed malicious, suspicious, and uncertain responses", async () => {
    const s = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://example.com",
      mockFetch(200, { classification: "safe", decision: "allow", reason_codes: ["model_low_risk"] })
    );
    expect(s.uiState).toBe("safe");

    const m = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://evil.example",
      mockFetch(200, { classification: "phishing", decision: "block", reason_codes: ["ti_malicious"] })
    );
    expect(m.uiState).toBe("malicious");
    expect(m.decision).toBe("block");

    const u = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://maybe.example",
      mockFetch(200, { classification: "uncertain", decision: "warn", reason_codes: ["model_high_risk"] })
    );
    expect(u.uiState).toBe("uncertain");
    expect(u.decision).toBe("warn");
  });

  it("handles ML unavailable, TI unavailable, backend unavailable, 401, timeout, malformed JSON, and missing fields without assuming Safe", async () => {
    const mlUnavail = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://example.com",
      mockFetch(200, { classification: "unavailable", decision: "not_checked", reason_codes: ["service_unavailable"] })
    );
    expect(mlUnavail.uiState).toBe("unavailable");
    expect(mlUnavail.uiState).not.toBe("safe");

    const authErr = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "bad",
      "https://example.com",
      mockFetch(401, { message: "Invalid API authentication token." })
    );
    expect(authErr.uiState).toBe("auth_error");

    const malformed = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://example.com",
      jest.fn(async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError("Bad JSON"); } }))
    );
    expect(malformed.uiState).toBe("unavailable");

    const missingFields = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://example.com",
      mockFetch(200, { foo: "bar" })
    );
    expect(missingFields.uiState).toBe("unavailable");

    const timeoutFetch = jest.fn(async () => {
      const err = new Error("Aborted");
      err.name = "AbortError";
      throw err;
    });
    const timedOut = await scanUrlWithBackend("http://127.0.0.1:5000", "tok", "https://example.com", timeoutFetch);
    expect(timedOut.uiState).toBe("unavailable");

    const healthDown = await fetchBackendHealth("http://127.0.0.1:5000", timeoutFetch);
    expect(healthDown.available).toBe(false);
  });
});

describe("Consent, Pause/Resume, Auto-Scan & DNR Rules", () => {
  it("blocks transmission when privacy consent is not accepted or revoked, and when paused", async () => {
    const fetchSpy = jest.fn();

    const noConsent = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://example.com",
      fetchSpy,
      { privacyConsentAccepted: false, protectionEnabled: true }
    );
    expect(noConsent.uiState).toBe("consent_required");
    expect(fetchSpy).not.toHaveBeenCalled();

    const paused = await scanUrlWithBackend(
      "http://127.0.0.1:5000",
      "tok",
      "https://example.com",
      fetchSpy,
      { privacyConsentAccepted: true, protectionEnabled: false }
    );
    expect(paused.uiState).toBe("paused");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("performs automatic tab scan with deduplication and respects revoked consent", async () => {
    const recentScans = new Map();
    const fetchMock = jest.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ classification: "safe", decision: "allow", reason_codes: [] }),
    }));
    const settings = {
      privacyConsentAccepted: true,
      protectionEnabled: true,
      autoScanEnabled: true,
      backendUrl: "http://127.0.0.1:5000",
      apiAuthToken: "tok",
    };

    const r1 = await handleAutoTabScan({ url: "https://example.com", settings, recentScans, nowMs: 1000, fetchImpl: fetchMock });
    expect(r1.skipped).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Duplicate within TTL is skipped
    const r2 = await handleAutoTabScan({ url: "https://example.com", settings, recentScans, nowMs: 2000, fetchImpl: fetchMock });
    expect(r2.skipped).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Revoked consent stops automatic scanning
    const r3 = await handleAutoTabScan({
      url: "https://another.example",
      settings: { ...settings, privacyConsentAccepted: false },
      recentScans,
      nowMs: 3000,
      fetchImpl: fetchMock,
    });
    expect(r3.skipped).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("manages DNR rules safely (creation, duplicate prevention, expired cleanup)", async () => {
    expect(isValidRuleDomain("*.com")).toBe(false);
    expect(isValidRuleDomain("phish.example.org")).toBe(true);

    const rules = buildDnrRules(
      [
        { domain: "phish.example.org", reason: "TI", expires_at: 2000 },
        { domain: "phish.example.org", reason: "Dup", expires_at: 2000 },
        { domain: "old.example.org", reason: "Expired", expires_at: 500 },
      ],
      1000
    );
    expect(rules.length).toBe(1);

    let stored = [{ id: 99, condition: { urlFilter: "||stale.example^" } }];
    const dnrApi = {
      getDynamicRules: async () => stored,
      updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
        stored = stored.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
      },
    };

    const syncRes = await syncThreatRules(
      "http://127.0.0.1:5000",
      "tok",
      dnrApi,
      jest.fn(async () => ({
        ok: true,
        json: async () => ({ rules: [{ domain: "bad.example.net", reason: "Confirmed", expires_at: 9999999999 }] }),
      }))
    );
    expect(syncRes.synced).toBe(true);
    expect(stored.length).toBe(1);
    expect(stored[0].condition.urlFilter).toBe("||bad.example.net^");

    // Adding duplicate confirmed block rule is prevented
    const dupRes = await addConfirmedBlockDnrRule("bad.example.net", "Confirmed", dnrApi);
    expect(dupRes.duplicate).toBe(true);
    expect(stored.length).toBe(1);
  });
});
