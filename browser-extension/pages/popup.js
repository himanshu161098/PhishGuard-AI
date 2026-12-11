import { DEFAULT_BACKEND_URL, validateExtensionUrl } from "../background/extension-core.js";

function setStatusUI(uiState, label, message, reasonCodes = []) {
  const card = document.getElementById("statusCard");
  const badge = document.getElementById("statusBadge");
  const msgEl = document.getElementById("statusMessage");
  const reasonEl = document.getElementById("reasonLine");

  card.className = `card status-card state-${uiState}`;
  badge.className = `badge badge-${uiState}`;
  badge.textContent = label;
  msgEl.textContent = message;

  if (reasonCodes && reasonCodes.length) {
    reasonEl.textContent = `Reasons: ${reasonCodes.join(", ")}`;
    reasonEl.classList.remove("hidden");
  } else {
    reasonEl.classList.add("hidden");
  }
}

function applyConsentAndPauseUI(consentAccepted, protectionEnabled, validTab) {
  const consentEl = document.getElementById("consentScreen");
  const mainEl = document.getElementById("mainPopupView");
  const pauseBtn = document.getElementById("pauseToggleBtn");
  const scanBtn = document.getElementById("scanBtn");

  pauseBtn.textContent = protectionEnabled ? "Pause" : "Resume";
  if (!consentAccepted) {
    consentEl.classList.remove("hidden");
    mainEl.classList.add("hidden");
    return;
  }

  consentEl.classList.add("hidden");
  mainEl.classList.remove("hidden");
  if (!protectionEnabled) {
    scanBtn.disabled = true;
    setStatusUI("unavailable", "Paused", "PhishGuard protection is currently paused. Click Resume to re-enable.");
  } else {
    scanBtn.disabled = !validTab;
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  if (typeof chrome === "undefined" || !chrome.tabs) {
    const view = new URLSearchParams(window.location.search).get("view");
    const domEl = document.getElementById("currentDomain");
    const beEl = document.getElementById("backendStatusText");
    if (view === "consent") {
      applyConsentAndPauseUI(false, true, true);
    } else if (view === "safe") {
      applyConsentAndPauseUI(true, true, true);
      domEl.textContent = "example.com";
      beEl.textContent = "healthy (rf-9-live-v1)";
      setStatusUI("safe", "Safe", "Available checks did not identify a threat. Note: no scanner can guarantee a site is completely safe.", ["model_low_risk"]);
    } else if (view === "suspicious") {
      applyConsentAndPauseUI(true, true, true);
      domEl.textContent = "login-verify.example.net";
      beEl.textContent = "healthy (rf-9-live-v1)";
      setStatusUI("uncertain", "Uncertain", "Advisory warning: URL lexical patterns look suspicious, but Threat Intelligence confirmation is unavailable.", ["model_high_risk"]);
    } else if (view === "unavailable") {
      applyConsentAndPauseUI(true, true, true);
      domEl.textContent = "example.com";
      beEl.textContent = "Backend unavailable";
      setStatusUI("unavailable", "Backend Unavailable", "Cannot connect to PhishGuard backend. Protection checks cannot complete.", ["service_unavailable"]);
    } else if (view === "paused") {
      applyConsentAndPauseUI(true, false, true);
      domEl.textContent = "example.com";
      beEl.textContent = "healthy (rf-9-live-v1)";
    }
    return;
  }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const rawUrl = tab?.url || "";
  const val = validateExtensionUrl(rawUrl);

  const domainEl = document.getElementById("currentDomain");
  const scanBtn = document.getElementById("scanBtn");
  if (val.valid) {
    domainEl.textContent = val.domain;
  } else {
    domainEl.textContent = val.reason;
    scanBtn.disabled = true;
  }

  const stored = await chrome.storage.local.get([
    "lastScan",
    "backendUrl",
    "privacyConsentAccepted",
    "protectionEnabled",
  ]);
  let consentAccepted = stored.privacyConsentAccepted === true;
  let protectionEnabled = stored.protectionEnabled !== false;

  applyConsentAndPauseUI(consentAccepted, protectionEnabled, val.valid);

  if (stored.lastScan && stored.lastScan.checkedAt) {
    document.getElementById("lastScanTime").textContent = new Date(
      stored.lastScan.checkedAt
    ).toLocaleTimeString();
  }

  chrome.runtime.sendMessage({ type: "GET_HEALTH" }, (health) => {
    const el = document.getElementById("backendStatusText");
    if (health && health.available) {
      el.textContent = `${health.status} (${health.modelVersion})`;
    } else {
      el.textContent = "Backend unavailable";
      if (consentAccepted && protectionEnabled) {
        setStatusUI(
          "unavailable",
          "Backend Unavailable",
          "Cannot connect to PhishGuard backend. Protection checks cannot complete."
        );
      }
    }
  });

  document.getElementById("acceptConsentBtn").addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "SET_CONSENT", accepted: true }, () => {
      consentAccepted = true;
      applyConsentAndPauseUI(consentAccepted, protectionEnabled, val.valid);
    });
  });

  document.getElementById("pauseToggleBtn").addEventListener("click", () => {
    const next = !protectionEnabled;
    chrome.runtime.sendMessage({ type: "TOGGLE_PROTECTION", enabled: next }, () => {
      protectionEnabled = next;
      applyConsentAndPauseUI(consentAccepted, protectionEnabled, val.valid);
    });
  });

  scanBtn.addEventListener("click", () => {
    if (!val.valid || !consentAccepted || !protectionEnabled) return;
    scanBtn.disabled = true;
    setStatusUI("scanning", "Scanning...", "Sending URL to PhishGuard backend...");

    chrome.runtime.sendMessage(
      { type: "SCAN_TAB", url: rawUrl, tabId: tab?.id },
      (res) => {
        scanBtn.disabled = false;
        if (!res) {
          setStatusUI("failed", "Scan Failed", "No response from extension service worker.");
          return;
        }
        const labelMap = {
          safe: "Safe",
          malicious: "Malicious",
          suspicious: "Suspicious",
          uncertain: "Uncertain",
          unavailable: "Backend Unavailable",
          auth_error: "Auth Required",
          failed: "Scan Failed",
          paused: "Paused",
          consent_required: "Consent Required",
        };
        setStatusUI(
          res.uiState || "unavailable",
          labelMap[res.uiState] || "Unavailable",
          res.userMessage || "",
          res.reasonCodes || []
        );
        document.getElementById("lastScanTime").textContent = new Date().toLocaleTimeString();
      }
    );
  });

  document.getElementById("openSettingsBtn").addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("pages/settings.html") });
  });

  document.getElementById("openDashboardBtn").addEventListener("click", () => {
    const base = stored.backendUrl || DEFAULT_BACKEND_URL;
    chrome.tabs.create({ url: base });
  });
});
