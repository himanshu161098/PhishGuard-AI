document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const domain = params.get("domain") || "Unknown destination";
  const reason = params.get("reason") || "Confirmed malicious indicator";
  const source = params.get("source") || "PhishGuard Policy Engine";

  document.getElementById("blockedDomain").textContent = domain;
  document.getElementById("blockedReason").textContent = reason;
  document.getElementById("blockedSource").textContent =
    source === "dnr_rule" ? "Synchronized Threat Rule (DNR)" : "Backend Threat Intelligence";

  document.getElementById("returnSafetyBtn").addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else if (typeof chrome !== "undefined" && chrome.tabs) {
      chrome.tabs.update({ url: "about:blank" });
    } else {
      window.location.href = "about:blank";
    }
  });

  document.getElementById("openDashboardBtn").addEventListener("click", () => {
    const target = "http://127.0.0.1:5000/";
    if (typeof chrome !== "undefined" && chrome.tabs) {
      chrome.tabs.create({ url: target });
    } else {
      window.open(target, "_blank", "noopener");
    }
  });
});
