/* global browser */
const NATIVE_APP_ID = "com.phishguard.ai";
const DNR_RULE_BASE_ID = 10000;
const DOMAIN_REGEX = /^[a-z0-9.-]+\.[a-z]{2,}$/i;

export function isScannableUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host.startsWith("10.") ||
      host.startsWith("192.168.") ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export async function sendToNative(payload) {
  return browser.runtime.sendNativeMessage(NATIVE_APP_ID, payload);
}

export async function syncDnrRules() {
  const status = await sendToNative({ action: "get_status" });
  const existing = await browser.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);

  if (!status?.consent_accepted || status?.paused) {
    if (removeRuleIds.length > 0) {
      await browser.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: [] });
    }
    return { synced: 0, cleared: removeRuleIds.length };
  }

  const resp = await sendToNative({ action: "sync_rules" });
  if (!resp?.ok || !Array.isArray(resp.rules)) {
    return { synced: 0, error: resp?.error || "sync_failed" };
  }

  const addRules = [];
  resp.rules.slice(0, 100).forEach((entry, idx) => {
    const domain = String(entry?.domain || "").trim().toLowerCase();
    if (!DOMAIN_REGEX.test(domain)) return;
    addRules.push({
      id: DNR_RULE_BASE_ID + idx,
      priority: 1,
      action: { type: "block" },
      condition: {
        urlFilter: `||${domain}^`,
        resourceTypes: ["main_frame"]
      }
    });
  });

  await browser.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
  return { synced: addRules.length };
}

export async function handleRuntimeMessage(message) {
  if (!message || typeof message !== "object") {
    return { ok: false, error: "invalid_message" };
  }

  if (message.type === "SCAN_URL") {
    if (!isScannableUrl(message.url)) {
      return { ok: false, classification: "unavailable", decision: "not_checked", error: "URL not eligible for external scan" };
    }
    return sendToNative({ action: "scan_url", url: message.url });
  }

  if (message.type === "GET_STATUS") {
    return sendToNative({ action: "get_status" });
  }

  if (message.type === "SET_PAUSED") {
    const res = await sendToNative({ action: "set_paused", paused: Boolean(message.paused) });
    await syncDnrRules();
    return res;
  }

  if (message.type === "SYNC_RULES") {
    return syncDnrRules();
  }

  return { ok: false, error: "unknown_message_type" };
}

if (typeof browser !== "undefined" && browser.runtime?.onMessage) {
  browser.runtime.onMessage.addListener((msg) => handleRuntimeMessage(msg));
}
