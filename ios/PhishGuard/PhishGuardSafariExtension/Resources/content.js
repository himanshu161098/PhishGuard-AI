/* global browser */
// Content script NEVER calls sendNativeMessage directly; all requests route through background.js.

export function renderWarningBanner(result, doc = document) {
  if (!result || !result.ok) return null;
  const cls = String(result.classification || "").toLowerCase();
  const dec = String(result.decision || "").toLowerCase();
  if (cls !== "phishing" && dec !== "block" && cls !== "uncertain" && dec !== "warn") {
    return null;
  }

  const existing = doc.getElementById("phishguard-safari-banner");
  if (existing) existing.remove();

  const banner = doc.createElement("div");
  banner.id = "phishguard-safari-banner";
  const isDanger = cls === "phishing" || dec === "block";
  banner.style.cssText = [
    "position:fixed", "top:0", "left:0", "right:0", "z-index:2147483647",
    `background:${isDanger ? "#7f1d1d" : "#78350f"}`,
    "color:#f8fafc", "padding:12px 16px", "font-family:-apple-system,sans-serif",
    "font-size:14px", "display:flex", "justify-content:space-between", "align-items:center",
    "box-shadow:0 4px 12px rgba(0,0,0,0.4)"
  ].join(";");

  const text = doc.createElement("span");
  text.textContent = isDanger
    ? `PhishGuard AI Warning: Confirmed phishing indicators on ${window.location.hostname}.`
    : `PhishGuard AI Advisory: Safety of ${window.location.hostname} could not be confirmed.`;

  const btn = doc.createElement("button");
  btn.textContent = "Return to Safety";
  btn.style.cssText = "background:#06b6d4;color:#04101d;border:none;border-radius:6px;padding:6px 10px;font-weight:600;cursor:pointer;";
  btn.addEventListener("click", () => {
    window.location.href = "about:blank";
  });

  banner.appendChild(text);
  banner.appendChild(btn);
  doc.documentElement.prepend(banner);
  return banner;
}

export async function requestCurrentPageScan() {
  if (typeof browser === "undefined" || !browser.runtime?.sendMessage) return null;
  const resp = await browser.runtime.sendMessage({
    type: "SCAN_URL",
    url: window.location.href
  });
  return renderWarningBanner(resp);
}

if (typeof window !== "undefined" && typeof browser !== "undefined" && browser.runtime?.sendMessage) {
  requestCurrentPageScan().catch(() => {});
}
