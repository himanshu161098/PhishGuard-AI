import { jest } from "@jest/globals";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RESOURCES_DIR = path.resolve(__dirname, "../Resources");

// Mock browser global before importing background.js
const mockSendNativeMessage = jest.fn();
const mockGetDynamicRules = jest.fn();
const mockUpdateDynamicRules = jest.fn();
const mockSendMessage = jest.fn();

globalThis.browser = {
  runtime: {
    sendNativeMessage: mockSendNativeMessage,
    sendMessage: mockSendMessage,
    onMessage: { addListener: jest.fn() }
  },
  declarativeNetRequest: {
    getDynamicRules: mockGetDynamicRules,
    updateDynamicRules: mockUpdateDynamicRules
  }
};

const { isScannableUrl, handleRuntimeMessage, syncDnrRules } = await import("../Resources/background.js");

describe("PhishGuard Safari Web Extension Architecture & Security", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("content.js never calls sendNativeMessage directly", () => {
    const contentSource = fs.readFileSync(path.join(RESOURCES_DIR, "content.js"), "utf8");
    const nonCommentLines = contentSource
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith("//"))
      .join("\n");
    expect(nonCommentLines).not.toContain("sendNativeMessage");
    expect(nonCommentLines).toContain("browser.runtime.sendMessage");
  });

  test("extension JS files contain no hardcoded API_AUTH_TOKEN or secret keys", () => {
    for (const file of ["background.js", "content.js", "popup.js"]) {
      const src = fs.readFileSync(path.join(RESOURCES_DIR, file), "utf8");
      expect(src).not.toMatch(/API_AUTH_TOKEN\s*=/);
      expect(src).not.toContain("Bearer ");
    }
  });

  test("isScannableUrl accepts public http/https and rejects internal/private URLs", () => {
    expect(isScannableUrl("https://example.com/login")).toBe(true);
    expect(isScannableUrl("http://127.0.0.1:5000/")).toBe(false);
    expect(isScannableUrl("http://localhost:5000/")).toBe(false);
    expect(isScannableUrl("http://192.168.1.10/")).toBe(false);
    expect(isScannableUrl("javascript:alert(1)")).toBe(false);
  });

  test("handleRuntimeMessage bridges SCAN_URL to SafariWebExtensionHandler via sendNativeMessage", async () => {
    mockSendNativeMessage.mockResolvedValueOnce({
      ok: true,
      url: "https://example.com",
      classification: "uncertain",
      decision: "warn"
    });

    const res = await handleRuntimeMessage({ type: "SCAN_URL", url: "https://example.com" });
    expect(mockSendNativeMessage).toHaveBeenCalledWith("com.phishguard.ai", {
      action: "scan_url",
      url: "https://example.com"
    });
    expect(res.classification).toBe("uncertain");
  });

  test("syncDnrRules installs valid malicious domains and clears rules when paused or consent revoked", async () => {
    mockGetDynamicRules.mockResolvedValueOnce([{ id: 10000 }]);
    mockSendNativeMessage
      .mockResolvedValueOnce({ ok: true, consent_accepted: true, paused: false })
      .mockResolvedValueOnce({
        ok: true,
        rules: [
          { id: 1, domain: "evil-phish.invalid", reason: "Confirmed malicious" },
          { id: 2, domain: "invalid domain!!", reason: "Should be skipped" }
        ]
      });

    const synced = await syncDnrRules();
    expect(synced.synced).toBe(1);
    expect(mockUpdateDynamicRules).toHaveBeenCalledWith({
      removeRuleIds: [10000],
      addRules: [
        {
          id: 10000,
          priority: 1,
          action: { type: "block" },
          condition: { urlFilter: "||evil-phish.invalid^", resourceTypes: ["main_frame"] }
        }
      ]
    });

    mockGetDynamicRules.mockResolvedValueOnce([{ id: 10000 }]);
    mockSendNativeMessage.mockResolvedValueOnce({ ok: true, consent_accepted: false, paused: false });
    const cleared = await syncDnrRules();
    expect(cleared.cleared).toBe(1);
    expect(mockUpdateDynamicRules).toHaveBeenLastCalledWith({
      removeRuleIds: [10000],
      addRules: []
    });
  });
});
