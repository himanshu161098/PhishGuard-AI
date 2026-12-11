import {
  DEFAULT_BACKEND_URL,
  fetchBackendHealth,
  validateBackendUrl,
} from "../background/extension-core.js";

document.addEventListener("DOMContentLoaded", async () => {
  const protToggle = document.getElementById("protectionToggle");
  const autoScanToggle = document.getElementById("autoScanToggle");
  const notifToggle = document.getElementById("notificationsToggle");
  const urlInput = document.getElementById("backendUrlInput");
  const tokenInput = document.getElementById("apiTokenInput");
  const statusEl = document.getElementById("settingsStatus");
  const connBadge = document.getElementById("connBadge");
  const consentBadge = document.getElementById("consentBadge");

  function updateConsentBadge(accepted) {
    if (accepted) {
      consentBadge.className = "badge badge-safe";
      consentBadge.textContent = "Accepted";
    } else {
      consentBadge.className = "badge badge-uncertain";
      consentBadge.textContent = "Revoked / Not Accepted";
    }
  }

  async function refreshConnection(backendUrl) {
    const h = await fetchBackendHealth(backendUrl);
    if (h.available) {
      connBadge.className = "badge badge-safe";
      connBadge.textContent = `${h.status} (${h.modelVersion})`;
    } else {
      connBadge.className = "badge badge-unavailable";
      connBadge.textContent = "Backend Unavailable";
    }
  }

  if (typeof chrome !== "undefined" && chrome.storage) {
    const cfg = await chrome.storage.local.get([
      "protectionEnabled",
      "autoScanEnabled",
      "notificationsEnabled",
      "privacyConsentAccepted",
      "backendUrl",
      "apiAuthToken",
    ]);
    protToggle.checked = cfg.protectionEnabled !== false;
    autoScanToggle.checked = cfg.autoScanEnabled !== false;
    notifToggle.checked = cfg.notificationsEnabled !== false;
    urlInput.value = cfg.backendUrl || DEFAULT_BACKEND_URL;
    tokenInput.value = cfg.apiAuthToken || "";
    updateConsentBadge(cfg.privacyConsentAccepted === true);
    refreshConnection(urlInput.value);
  } else {
    updateConsentBadge(false);
    refreshConnection(DEFAULT_BACKEND_URL);
  }

  document.getElementById("saveSettingsBtn").addEventListener("click", async () => {
    const urlCheck = validateBackendUrl(urlInput.value || DEFAULT_BACKEND_URL);
    if (!urlCheck.valid) {
      statusEl.textContent = urlCheck.reason;
      return;
    }
    if (typeof chrome !== "undefined" && chrome.storage) {
      await chrome.storage.local.set({
        protectionEnabled: protToggle.checked,
        autoScanEnabled: autoScanToggle.checked,
        notificationsEnabled: notifToggle.checked,
        backendUrl: urlCheck.url,
        apiAuthToken: tokenInput.value.trim(),
      });
      chrome.runtime.sendMessage({ type: "SYNC_RULES" }, (res) => {
        statusEl.textContent = res?.synced
          ? `Settings saved. Synced ${res.ruleCount} DNR threat rule(s).`
          : `Settings saved. Rule sync: ${res?.reason || "skipped"}`;
      });
    } else {
      statusEl.textContent = "Settings preview mode (not running inside Chrome/Edge extension).";
    }
    refreshConnection(urlCheck.url);
  });

  document.getElementById("testConnBtn").addEventListener("click", async () => {
    const urlCheck = validateBackendUrl(urlInput.value || DEFAULT_BACKEND_URL);
    if (!urlCheck.valid) {
      statusEl.textContent = urlCheck.reason;
      return;
    }
    statusEl.textContent = "Testing connection...";
    await refreshConnection(urlCheck.url);
    statusEl.textContent = `Connection status: ${connBadge.textContent}`;
  });

  document.getElementById("syncRulesBtn").addEventListener("click", () => {
    if (typeof chrome !== "undefined" && chrome.runtime) {
      chrome.runtime.sendMessage({ type: "SYNC_RULES" }, (res) => {
        statusEl.textContent = res?.synced
          ? `Synchronized ${res.ruleCount} DNR threat rule(s).`
          : `Rule sync failed: ${res?.reason || "unknown error"}`;
      });
    }
  });

  document.getElementById("grantConsentBtn").addEventListener("click", () => {
    if (typeof chrome !== "undefined" && chrome.runtime) {
      chrome.runtime.sendMessage({ type: "SET_CONSENT", accepted: true }, () => {
        updateConsentBadge(true);
        statusEl.textContent = "Privacy consent accepted.";
      });
    }
  });

  document.getElementById("revokeConsentBtn").addEventListener("click", () => {
    if (typeof chrome !== "undefined" && chrome.runtime) {
      chrome.runtime.sendMessage({ type: "SET_CONSENT", accepted: false }, () => {
        updateConsentBadge(false);
        statusEl.textContent = "Privacy consent revoked. Automatic scanning stopped.";
      });
    }
  });

  document.getElementById("clearDataBtn").addEventListener("click", async () => {
    if (typeof chrome !== "undefined" && chrome.storage) {
      await chrome.storage.local.clear();
      tokenInput.value = "";
      urlInput.value = DEFAULT_BACKEND_URL;
      updateConsentBadge(false);
      statusEl.textContent = "Cleared all extension settings, tokens, and scan data.";
    }
  });
});
