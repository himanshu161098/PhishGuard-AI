/**
 * PhishGuard AI — Browser Extension Core Logic (Pure ES Module)
 * Shared by the MV3 service worker and Vitest automated tests.
 */

export const DEFAULT_BACKEND_URL = "http://127.0.0.1:5000";
export const MAX_URL_LENGTH = 2048;
export const MAX_DNR_RULES = 100;
export const SCAN_DEDUP_TTL_MS = 30000;

/**
 * Check if a hostname is localhost, loopback, or a private/reserved IP.
 */
export function isPrivateOrReservedHost(hostname) {
  if (typeof hostname !== "string") return true;
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h || h === "localhost" || h === "localhost.localdomain") return true;
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;

  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
  }
  return false;
}

/**
 * Validate a backend API URL: HTTPS required for remote hosts;
 * HTTP allowed ONLY for localhost / 127.0.0.1 development.
 */
export function validateBackendUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { valid: false, reason: "Backend URL is required." };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: "Malformed backend URL." };
  }
  const protocol = parsed.protocol.toLowerCase();
  const host = (parsed.hostname || "").toLowerCase();
  if (protocol === "https:") {
    return { valid: true, url: parsed.origin };
  }
  if (protocol === "http:" && (host === "127.0.0.1" || host === "localhost")) {
    return { valid: true, url: parsed.origin };
  }
  return {
    valid: false,
    reason: "HTTPS is required for remote backend URLs. HTTP is permitted only for localhost.",
  };
}

/**
 * Validate a tab URL locally before sending it to the backend.
 * Skips internal browser pages, localhost, and private/reserved IPs.
 */
export function validateExtensionUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { valid: false, reason: "Empty or missing URL." };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > MAX_URL_LENGTH) {
    return { valid: false, reason: "URL exceeds maximum length of 2,048 characters." };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: "Malformed URL." };
  }
  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== "http:" && protocol !== "https:") {
    return { valid: false, reason: `Unsupported browser scheme (${protocol}).` };
  }
  if (!parsed.hostname) {
    return { valid: false, reason: "Missing hostname." };
  }
  const domain = parsed.hostname.toLowerCase();
  if (isPrivateOrReservedHost(domain)) {
    return { valid: false, reason: "Localhost and private/reserved IP destinations are skipped." };
  }
  return {
    valid: true,
    url: trimmed,
    domain,
  };
}

/**
 * Validate a domain string for safe declarativeNetRequest rule creation.
 */
export function isValidRuleDomain(domain) {
  if (typeof domain !== "string") return false;
  const d = domain.trim().toLowerCase();
  if (!d || d.length > 253 || d.includes("*") || d.includes(" ")) return false;
  if (isPrivateOrReservedHost(d)) return false;
  if (!d.includes(".")) return false;
  return /^[a-z0-9.-]+$/.test(d);
}

/**
 * Convert validated backend threat rules into MV3 declarativeNetRequest rules.
 */
export function buildDnrRules(rawRules, nowSeconds = Date.now() / 1000, maxRules = MAX_DNR_RULES) {
  if (!Array.isArray(rawRules)) return [];
  const dnrRules = [];
  const seenDomains = new Set();

  for (const item of rawRules) {
    if (!item || typeof item !== "object") continue;
    const domain = String(item.domain || "").trim().toLowerCase();
    if (!isValidRuleDomain(domain) || seenDomains.has(domain)) continue;
    if (typeof item.expires_at === "number" && item.expires_at <= nowSeconds) continue;

    seenDomains.add(domain);
    const id = dnrRules.length + 1;
    const reason = encodeURIComponent(String(item.reason || "Known malicious destination"));
    dnrRules.push({
      id,
      priority: 1,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `/pages/blocked.html?domain=${encodeURIComponent(domain)}&reason=${reason}&source=dnr_rule`,
        },
      },
      condition: {
        urlFilter: `||${domain}^`,
        resourceTypes: ["main_frame"],
      },
    });
    if (dnrRules.length >= maxRules) break;
  }

  return dnrRules;
}

/**
 * Add a narrow DNR rule ONLY for an explicit confirmed-block decision.
 */
export async function addConfirmedBlockDnrRule(domain, reason, dnrApi) {
  if (!dnrApi || !isValidRuleDomain(domain)) return { added: false };
  const existing = await dnrApi.getDynamicRules();
  const targetFilter = `||${domain.toLowerCase()}^`;
  if (existing.some((r) => r.condition?.urlFilter === targetFilter)) {
    return { added: false, duplicate: true };
  }
  const nextId = existing.reduce((max, r) => Math.max(max, r.id), 0) + 1;
  if (existing.length >= MAX_DNR_RULES) return { added: false, limitReached: true };

  await dnrApi.updateDynamicRules({
    addRules: [
      {
        id: nextId,
        priority: 1,
        action: {
          type: "redirect",
          redirect: {
            extensionPath: `/pages/blocked.html?domain=${encodeURIComponent(domain)}&reason=${encodeURIComponent(
              reason || "Confirmed phishing"
            )}&source=confirmed_scan`,
          },
        },
        condition: {
          urlFilter: targetFilter,
          resourceTypes: ["main_frame"],
        },
      },
    ],
  });
  return { added: true, id: nextId };
}

/**
 * Fetch backend health & TI provider status.
 */
export async function fetchBackendHealth(backendUrl = DEFAULT_BACKEND_URL, fetchImpl = fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const resp = await fetchImpl(`${backendUrl}/api/v1/health`, {
      method: "GET",
      signal: controller.signal,
    });
    if (!resp.ok) {
      return { available: false, status: "unavailable", modelVersion: "none", tiProviders: {} };
    }
    const data = await resp.json();
    return {
      available: true,
      status: data.status || "healthy",
      modelVersion: data.model_version || "none",
      tiProviders: data.ti_providers || {},
    };
  } catch {
    return { available: false, status: "unavailable", modelVersion: "none", tiProviders: {} };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Scan a URL using POST /api/v1/scan.
 * Enforces privacy consent, pause state, and never assumes Safe on errors.
 */
export async function scanUrlWithBackend(
  backendUrl = DEFAULT_BACKEND_URL,
  authToken = "",
  rawUrl = "",
  fetchImpl = fetch,
  options = {}
) {
  const {
    privacyConsentAccepted = true,
    protectionEnabled = true,
  } = options;

  if (!privacyConsentAccepted) {
    return {
      uiState: "consent_required",
      classification: "unavailable",
      decision: "not_checked",
      domain: "",
      userMessage: "Privacy consent is required before URLs can be sent to the backend.",
      reasonCodes: ["consent_required"],
    };
  }

  if (!protectionEnabled) {
    return {
      uiState: "paused",
      classification: "unavailable",
      decision: "not_checked",
      domain: "",
      userMessage: "PhishGuard protection is currently paused.",
      reasonCodes: ["protection_paused"],
    };
  }

  const validation = validateExtensionUrl(rawUrl);
  if (!validation.valid) {
    return {
      uiState: "failed",
      classification: "unavailable",
      decision: "not_checked",
      domain: "",
      userMessage: validation.reason,
      reasonCodes: ["invalid_url"],
    };
  }

  if (!authToken || !authToken.trim()) {
    return {
      uiState: "auth_error",
      classification: "unavailable",
      decision: "not_checked",
      domain: validation.domain,
      userMessage: "API authentication token is not configured in Extension Settings.",
      reasonCodes: ["unauthorized"],
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const resp = await fetchImpl(`${backendUrl}/api/v1/scan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken.trim()}`,
      },
      body: JSON.stringify({ url: validation.url }),
      signal: controller.signal,
    });

    let data;
    try {
      data = await resp.json();
    } catch {
      return {
        uiState: "unavailable",
        classification: "unavailable",
        decision: "not_checked",
        domain: validation.domain,
        userMessage: "Backend returned malformed JSON.",
        reasonCodes: ["malformed_response"],
      };
    }

    if (resp.status === 401) {
      return {
        uiState: "auth_error",
        classification: "unavailable",
        decision: "not_checked",
        domain: validation.domain,
        userMessage: data?.message || "Invalid API authentication token.",
        reasonCodes: ["unauthorized"],
      };
    }

    if (!resp.ok && resp.status !== 400) {
      return {
        uiState: "unavailable",
        classification: "unavailable",
        decision: "not_checked",
        domain: validation.domain,
        userMessage: data?.message || `Backend error (HTTP ${resp.status}).`,
        reasonCodes: ["service_unavailable"],
      };
    }

    if (!data || typeof data.classification !== "string" || typeof data.decision !== "string") {
      return {
        uiState: "unavailable",
        classification: "unavailable",
        decision: "not_checked",
        domain: validation.domain,
        userMessage: "Backend response was missing required classification fields.",
        reasonCodes: ["malformed_response"],
      };
    }

    const cls = data.classification;
    let uiState = "unavailable";
    if (cls === "safe") uiState = "safe";
    else if (cls === "phishing") uiState = "malicious";
    else if (cls === "uncertain") uiState = "uncertain";

    return {
      uiState,
      classification: cls,
      decision: data.decision,
      domain: validation.domain,
      url: data.url || validation.url,
      reasonCodes: Array.isArray(data.reason_codes) ? data.reason_codes : [],
      modelVersion: data.model_version || "none",
      checkedAt: data.checked_at || new Date().toISOString(),
      userMessage: data.user_message || "",
      confidenceNote: data.confidence_note || null,
      evidenceSummary: data.evidence_summary || null,
      requestId: data.request_id || null,
    };
  } catch {
    return {
      uiState: "unavailable",
      classification: "unavailable",
      decision: "not_checked",
      domain: validation.domain,
      userMessage: "PhishGuard backend is unreachable. Protection is currently unavailable.",
      reasonCodes: ["service_unavailable"],
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Handle automatic tab navigation scanning with consent, pause, and deduplication.
 */
export async function handleAutoTabScan({
  url,
  settings,
  recentScans,
  nowMs = Date.now(),
  fetchImpl = fetch,
}) {
  if (!settings?.privacyConsentAccepted || !settings?.protectionEnabled || !settings?.autoScanEnabled) {
    return { skipped: true, reason: "Consent missing, paused, or auto-scan disabled." };
  }

  const val = validateExtensionUrl(url);
  if (!val.valid) {
    return { skipped: true, reason: val.reason };
  }

  if (recentScans instanceof Map) {
    const prev = recentScans.get(val.url);
    if (prev && nowMs - prev < SCAN_DEDUP_TTL_MS) {
      return { skipped: true, reason: "Duplicate scan skipped within TTL." };
    }
    recentScans.set(val.url, nowMs);
  }

  const result = await scanUrlWithBackend(
    settings.backendUrl || DEFAULT_BACKEND_URL,
    settings.apiAuthToken || "",
    val.url,
    fetchImpl,
    {
      privacyConsentAccepted: settings.privacyConsentAccepted,
      protectionEnabled: settings.protectionEnabled,
    }
  );
  return { skipped: false, result };
}

/**
 * Synchronize known malicious domain rules from GET /api/v1/threat-rules
 * into chrome.declarativeNetRequest dynamic rules.
 */
export async function syncThreatRules(
  backendUrl = DEFAULT_BACKEND_URL,
  authToken = "",
  dnrApi = null,
  fetchImpl = fetch
) {
  if (!authToken || !authToken.trim()) {
    return { synced: false, ruleCount: 0, reason: "Missing API auth token." };
  }
  try {
    const resp = await fetchImpl(`${backendUrl}/api/v1/threat-rules`, {
      method: "GET",
      headers: { Authorization: `Bearer ${authToken.trim()}` },
    });
    if (!resp.ok) {
      return { synced: false, ruleCount: 0, reason: `HTTP ${resp.status}` };
    }
    const data = await resp.json();
    const newRules = buildDnrRules(data.rules || []);

    if (dnrApi && typeof dnrApi.updateDynamicRules === "function") {
      const existing = await dnrApi.getDynamicRules();
      const removeRuleIds = existing.map((r) => r.id);
      await dnrApi.updateDynamicRules({
        removeRuleIds,
        addRules: newRules,
      });
    }
    return { synced: true, ruleCount: newRules.length };
  } catch {
    return { synced: false, ruleCount: 0, reason: "Backend unreachable during rule sync." };
  }
}
