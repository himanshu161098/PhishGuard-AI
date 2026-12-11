/**
 * PhishGuard AI — Layer C Content Script
 * Displays non-blocking advisory banners for uncertain/suspicious URLs
 * without accessing tokens, storage secrets, or webpage credentials.
 */

(() => {
  const BANNER_ID = "phishguard-advisory-banner";

  function removeBanner() {
    const existing = document.getElementById(BANNER_ID);
    if (existing) existing.remove();
  }

  function showAdvisoryBanner({ domain, userMessage, reasonCodes }) {
    removeBanner();
    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.setAttribute("role", "alert");
    banner.style.cssText = [
      "position:fixed",
      "top:12px",
      "right:12px",
      "z-index:2147483647",
      "max-width:380px",
      "background:#0d1629",
      "color:#e6eefc",
      "border:1px solid #f59e0b",
      "border-left:4px solid #f59e0b",
      "border-radius:10px",
      "padding:12px 14px",
      "font-family:'Segoe UI',Arial,sans-serif",
      "font-size:13px",
      "box-shadow:0 8px 28px rgba(0,0,0,0.45)",
    ].join(";");

    const title = document.createElement("div");
    title.style.cssText = "font-weight:700;color:#fcd34d;margin-bottom:4px;";
    title.textContent = `PhishGuard AI Advisory (${domain || "Current Site"})`;

    const msg = document.createElement("div");
    msg.style.cssText = "margin-bottom:8px;line-height:1.4;";
    msg.textContent =
      userMessage || "Advisory warning: proceed with caution on this website.";

    const meta = document.createElement("div");
    meta.style.cssText = "font-size:11px;color:#94a3b8;margin-bottom:8px;";
    if (Array.isArray(reasonCodes) && reasonCodes.length) {
      meta.textContent = `Signals: ${reasonCodes.join(", ")}`;
    }

    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;gap:8px;justify-content:flex-end;";

    const leaveBtn = document.createElement("button");
    leaveBtn.type = "button";
    leaveBtn.textContent = "Leave Site";
    leaveBtn.style.cssText =
      "background:#2563eb;color:#fff;border:none;border-radius:6px;padding:5px 10px;cursor:pointer;font-size:12px;font-weight:600;";
    leaveBtn.addEventListener("click", () => {
      window.location.href = "about:blank";
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.style.cssText =
      "background:transparent;color:#cbd5e1;border:1px solid #334155;border-radius:6px;padding:5px 10px;cursor:pointer;font-size:12px;";
    dismissBtn.addEventListener("click", removeBanner);

    actions.appendChild(leaveBtn);
    actions.appendChild(dismissBtn);
    banner.appendChild(title);
    banner.appendChild(msg);
    if (meta.textContent) banner.appendChild(meta);
    banner.appendChild(actions);
    document.body.appendChild(banner);
  }

  if (typeof chrome !== "undefined" && chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((msg) => {
      if (msg?.type === "SHOW_ADVISORY" && msg.payload) {
        showAdvisoryBanner(msg.payload);
      }
    });
  }
})();
