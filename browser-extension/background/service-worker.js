/**
 * PhishGuard AI — Manifest V3 Background Service Worker (Layer B)
 */

import {
  DEFAULT_BACKEND_URL,
  addConfirmedBlockDnrRule,
  fetchBackendHealth,
  handleAutoTabScan,
  scanUrlWithBackend,
  syncThreatRules,
} from "./extension-core.js";

const DEFAULT_SETTINGS = {
  protectionEnabled: true,
  autoScanEnabled: true,
  notificationsEnabled: true,
  privacyConsentAccepted: false,
  backendUrl: DEFAULT_BACKEND_URL,
  apiAuthToken: "",
};

const recentScans = new Map();

async function getSettings() {
  try {
    const stored = await chrome.storage.local.get(Object.keys(DEFAULT_SETTINGS));
    return { ...DEFAULT_SETTINGS, ...stored };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

async function clearDynamicRules() {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    if (existing.length) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: existing.map((r) => r.id),
      });
    }
  } catch {
    // Graceful degradation
  }
}

async function performRuleSync() {
  const cfg = await getSettings();
  if (!cfg.protectionEnabled || !cfg.privacyConsentAccepted) {
    await clearDynamicRules();
    return { synced: false, ruleCount: 0, reason: "Protection paused or consent not accepted." };
  }
  return syncThreatRules(cfg.backendUrl, cfg.apiAuthToken, chrome.declarativeNetRequest);
}

async function applyScanOutcome(tabId, result, cfg) {
  try {
    await chrome.storage.local.set({
      lastScan: {
        domain: result.domain,
        uiState: result.uiState,
        classification: result.classification,
        decision: result.decision,
        checkedAt: result.checkedAt || new Date().toISOString(),
      },
    });
  } catch {
    // Storage failure must not crash worker
  }

  if (result.decision === "block" && tabId) {
    await addConfirmedBlockDnrRule(
      result.domain,
      (result.reasonCodes || []).join(", "),
      chrome.declarativeNetRequest
    );

    const blockUrl = chrome.runtime.getURL(
      `pages/blocked.html?domain=${encodeURIComponent(result.domain)}&reason=${encodeURIComponent(
        (result.reasonCodes || []).join(", ")
      )}&source=backend_scan`
    );
    chrome.tabs.update(tabId, { url: blockUrl });

    if (cfg.notificationsEnabled && chrome.notifications) {
      chrome.notifications.create({
        type: "basic",
        iconUrl: "../icons/icon48.png",
        title: "PhishGuard AI — Phishing Blocked",
        message: `Blocked potential phishing destination: ${result.domain}`,
      });
    }
    return;
  }

  if ((result.uiState === "uncertain" || result.decision === "warn") && tabId) {
    // Send sanitized advisory ONLY (never tokens!) to Layer C content script
    chrome.tabs.sendMessage(
      tabId,
      {
        type: "SHOW_ADVISORY",
        payload: {
          domain: result.domain,
          userMessage: result.userMessage,
          reasonCodes: result.reasonCodes || [],
        },
      },
      () => void chrome.runtime.lastError
    );
  }
}

chrome.runtime.onInstalled.addListener(() => {
  performRuleSync();
});

chrome.runtime.onStartup.addListener(() => {
  performRuleSync();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab?.url) return;
  (async () => {
    const cfg = await getSettings();
    const out = await handleAutoTabScan({
      url: tab.url,
      settings: cfg,
      recentScans,
    });
    if (!out.skipped && out.result) {
      await applyScanOutcome(tabId, out.result, cfg);
    }
  })();
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    const cfg = await getSettings();

    if (msg.type === "GET_HEALTH") {
      sendResponse(await fetchBackendHealth(cfg.backendUrl));
      return;
    }

    if (msg.type === "SYNC_RULES") {
      sendResponse(await performRuleSync());
      return;
    }

    if (msg.type === "TOGGLE_PROTECTION") {
      const enabled = Boolean(msg.enabled);
      await chrome.storage.local.set({ protectionEnabled: enabled });
      await performRuleSync();
      sendResponse({ protectionEnabled: enabled });
      return;
    }

    if (msg.type === "SET_CONSENT") {
      const accepted = Boolean(msg.accepted);
      await chrome.storage.local.set({ privacyConsentAccepted: accepted });
      await performRuleSync();
      sendResponse({ privacyConsentAccepted: accepted });
      return;
    }

    if (msg.type === "SCAN_TAB") {
      const result = await scanUrlWithBackend(
        cfg.backendUrl,
        cfg.apiAuthToken,
        msg.url,
        fetch,
        {
          privacyConsentAccepted: cfg.privacyConsentAccepted,
          protectionEnabled: cfg.protectionEnabled,
        }
      );
      if (result.uiState !== "consent_required" && result.uiState !== "paused") {
        await applyScanOutcome(msg.tabId, result, cfg);
      }
      sendResponse(result);
      return;
    }
  })();
  return true;
});
