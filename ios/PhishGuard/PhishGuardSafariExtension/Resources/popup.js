/* global browser */
const urlEl = document.getElementById("current-url");
const badgeEl = document.getElementById("consent-badge");
const resultEl = document.getElementById("result-box");
const scanBtn = document.getElementById("scan-btn");
const pauseBtn = document.getElementById("pause-btn");

let activeUrl = "";
let isPaused = false;

async function initPopup() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  activeUrl = tab?.url || "";
  urlEl.textContent = activeUrl || "No active HTTP/HTTPS tab";

  const status = await browser.runtime.sendMessage({ type: "GET_STATUS" });
  isPaused = Boolean(status?.paused);
  if (!status?.consent_accepted) {
    badgeEl.textContent = "Consent Required";
    resultEl.textContent = "Open PhishGuard AI app to accept privacy consent before scanning.";
    scanBtn.disabled = true;
  } else if (isPaused) {
    badgeEl.textContent = "Paused";
    pauseBtn.textContent = "Resume Protection";
  } else {
    badgeEl.textContent = status?.has_token ? "Active" : "Token Needed";
    pauseBtn.textContent = "Pause Protection";
  }
}

scanBtn?.addEventListener("click", async () => {
  if (!activeUrl) return;
  resultEl.textContent = "Scanning...";
  const res = await browser.runtime.sendMessage({ type: "SCAN_URL", url: activeUrl });
  if (!res?.ok) {
    resultEl.textContent = `Unavailable: ${res?.error || "Backend unavailable"}`;
    return;
  }
  resultEl.textContent = `${String(res.classification).toUpperCase()} (${res.decision}) — ${res.user_message || ""}`;
});

pauseBtn?.addEventListener("click", async () => {
  const nextPaused = !isPaused;
  await browser.runtime.sendMessage({ type: "SET_PAUSED", paused: nextPaused });
  await initPopup();
});

if (typeof browser !== "undefined") {
  initPopup().catch(() => {
    resultEl.textContent = "Extension status unavailable.";
  });
}
