/**
 * PhishGuard AI — Web Dashboard Client
 * Integrates with Flask REST API (/api/v1/*) without embedding secrets.
 */

const TOKEN_STORAGE_KEY = "phishguard_api_token";
const AUTO_REFRESH_KEY = "phishguard_auto_refresh";
const ACTIVE_SECTION_KEY = "phishguard_active_section";
const LAST_SCAN_KEY = "phishguard_last_scan";
const LAST_INV_KEY = "phishguard_last_investigation";
const PROFILE_KEY = "phishguard_admin_profile";
const PREFS_KEY = "phishguard_user_prefs";
const API_BASE = window.location.port === "5000" ? "" : "http://127.0.0.1:5000";

const DEFAULT_PROFILE = {
  username: "admin",
  firstName: "Security",
  lastName: "Admin",
  email: "admin@phishguard.local",
  org: "Security Operations",
  bio: "Phishing & Threat Analyst",
  avatarDataUrl: "",
  twoFaEnabled: false,
  passwordConfigured: false,
};

const DEFAULT_PREFS = {
  defaultSection: "overview",
  visualEffects: true,
  showEvidence: true,
  confirmClear: true,
  saveHistory: true,
};

const state = {
  historyOffset: 0,
  historyLimit: 15,
  historyEntries: [],
  historyTotal: 0,
  lastScanUrl: "",
  lastInvestigationId: null,
  healthData: null,
  autoRefreshTimer: null,
  sessionAuthenticated: false,
  csrfToken: "",
  authMode: "local_dev",
  prefs: { ...DEFAULT_PREFS },
};

const SECTION_META = {
  overview: ["Security Overview", "Real-time phishing classification & security telemetry"],
  scanner: ["URL Security Scanner", "Multi-layer URL risk analysis and threat detection"],
  investigation: ["Investigation Center", "DNS, RDAP, TLS, ASN, and exportable evidence reports"],
  history: ["Scan History", "Search, filter, and manage previous scan records"],
  profile: ["User Profile", "View and edit your profile photo and account information"],
  settings: ["Settings & Privacy", "Account security, activity, and privacy preferences"],
};

/* ── API Helpers ───────────────────────────────────────────── */

function showGlobalAlert(message) {
  const box = document.getElementById("globalAlert");
  document.getElementById("globalAlertText").textContent = message;
  box.classList.remove("hidden");
}

function hideGlobalAlert() {
  document.getElementById("globalAlert").classList.add("hidden");
}

function showLoginModal(notice = "") {
  const overlay = document.getElementById("loginOverlay");
  const errEl = document.getElementById("loginErrorMsg");
  if (notice) {
    errEl.textContent = notice;
    errEl.classList.remove("hidden");
  } else {
    errEl.classList.add("hidden");
  }
  if (overlay) overlay.classList.remove("hidden");
}

function hideLoginModal() {
  const overlay = document.getElementById("loginOverlay");
  const errEl = document.getElementById("loginErrorMsg");
  if (errEl) errEl.classList.add("hidden");
  if (overlay) overlay.classList.add("hidden");
}

async function handleAdminLogin(e) {
  if (e) e.preventDefault();
  const errEl = document.getElementById("loginErrorMsg");
  const username = document.getElementById("loginUsername").value.trim();
  const password = document.getElementById("loginPassword").value;
  if (!username || !password) {
    errEl.textContent = "Username and password are required.";
    errEl.classList.remove("hidden");
    return;
  }
  errEl.classList.add("hidden");
  if (!state.csrfToken) {
    await ensureLocalSession(false);
  }
  const btn = document.getElementById("loginSubmitBtn");
  btn.disabled = true;
  try {
    const resp = await fetch(`${API_BASE}/api/v1/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(state.csrfToken ? { "X-CSRF-Token": state.csrfToken } : {}),
      },
      credentials: "include",
      body: JSON.stringify({ username, password }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      errEl.textContent = data?.message || `Sign in failed (HTTP ${resp.status}).`;
      errEl.classList.remove("hidden");
      return;
    }
    state.sessionAuthenticated = true;
    state.csrfToken = data.csrf_token || state.csrfToken;
    document.getElementById("loginPassword").value = "";
    hideLoginModal();
    hideGlobalAlert();
    await loadHistory();
  } catch {
    errEl.textContent = "Network error while signing in.";
    errEl.classList.remove("hidden");
  } finally {
    btn.disabled = false;
  }
}

async function logoutSession() {
  try {
    const resp = await fetch(`${API_BASE}/api/v1/auth/logout`, {
      method: "POST",
      headers: state.csrfToken ? { "X-CSRF-Token": state.csrfToken } : {},
      credentials: "include",
    });
    const data = await resp.json().catch(() => ({}));
    state.csrfToken = data.csrf_token || "";
  } catch {
    // Clear client state even if backend is offline
  }
  state.sessionAuthenticated = false;
  sessionStorage.removeItem(LAST_SCAN_KEY);
  sessionStorage.removeItem(LAST_INV_KEY);
  state.historyEntries = [];
  state.historyTotal = 0;
  renderOverviewStats();
  renderHistoryTable();
  if (state.authMode === "admin_login") {
    showLoginModal("You have signed out. Please sign in again.");
  } else {
    showGlobalAlert("Signed out of current session.");
  }
}

async function ensureLocalSession(autoOpenLogin = true) {
  try {
    const stResp = await fetch(`${API_BASE}/api/v1/auth/status`, {
      credentials: "include",
    });
    if (stResp.ok) {
      const stData = await stResp.json();
      state.csrfToken = stData.csrf_token || state.csrfToken;
      state.authMode = stData.mode || "local_dev";
      if (stData.authenticated) {
        state.sessionAuthenticated = true;
        hideLoginModal();
        return true;
      }
      if (state.authMode === "local_dev") {
        const resp = await fetch(`${API_BASE}/api/v1/session`, {
          method: "POST",
          headers: state.csrfToken ? { "X-CSRF-Token": state.csrfToken } : {},
          credentials: "include",
        });
        if (resp.ok) {
          const sData = await resp.json().catch(() => ({}));
          if (sData.csrf_token) state.csrfToken = sData.csrf_token;
          state.sessionAuthenticated = true;
          hideLoginModal();
          return true;
        }
      } else if (autoOpenLogin) {
        const msg = stData.login_configured
          ? ""
          : "Server admin credentials are not configured yet (set ADMIN_USERNAME and ADMIN_PASSWORD_HASH on the backend).";
        showLoginModal(msg);
      }
    }
  } catch {
    // Backend unreachable
  }
  return false;
}

async function apiFetch(path, options = {}, _retried = false) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.csrfToken && ["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });
  if ((resp.status === 401 || resp.status === 403) && !_retried && path !== "/api/v1/session" && path !== "/api/v1/auth/login") {
    const bootstrapped = await ensureLocalSession(true);
    if (bootstrapped) {
      return apiFetch(path, options, true);
    }
  }
  const contentType = resp.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await resp.json() : await resp.text();

  if (resp.status === 401) {
    state.sessionAuthenticated = false;
    if (state.authMode === "admin_login") {
      showLoginModal(data?.message || "Authentication required.");
    } else {
      showGlobalAlert("Session could not be authenticated. Please check backend connection.");
    }
  } else if (resp.ok && path !== "/api/v1/health") {
    state.sessionAuthenticated = true;
    hideGlobalAlert();
  }
  return { ok: resp.ok, status: resp.status, data };
}

function validateUrlClient(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "Please enter a URL to scan.";
  if (trimmed.length > 2048) return "URL exceeds 2,048 characters.";
  try {
    const parsed = new URL(trimmed);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return "Only http:// and https:// URLs are supported.";
    }
  } catch {
    return "Please enter a valid URL (including https:// or http://).";
  }
  return null;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function badgeForClassification(cls) {
  const map = {
    safe: "badge-safe",
    phishing: "badge-phishing",
    uncertain: "badge-uncertain",
    unavailable: "badge-unavailable",
  };
  return `<span class="badge ${map[cls] || "badge-muted"}">${escapeHtml(cls || "unknown")}</span>`;
}

/* ── Navigation ────────────────────────────────────────────── */

function switchSection(sectionId) {
  const target = SECTION_META[sectionId] ? sectionId : "overview";
  sessionStorage.setItem(ACTIVE_SECTION_KEY, target);
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.section === target);
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `section-${target}`);
  });
  const [title, sub] = SECTION_META[target] || ["PhishGuard AI", ""];
  document.getElementById("pageTitle").textContent = title;
  document.getElementById("pageSubtitle").textContent = sub;
  closeMobileSidebar();
}

function openMobileSidebar() {
  document.getElementById("sidebar").classList.add("open");
  document.getElementById("sidebarBackdrop").classList.add("open");
}

function closeMobileSidebar() {
  document.getElementById("sidebar").classList.remove("open");
  document.getElementById("sidebarBackdrop").classList.remove("open");
}

/* ── Health & Provider Status ──────────────────────────────── */

async function loadHealth() {
  const dot = document.querySelector("#sidebarHealthBadge .pulse-dot");
  const text = document.getElementById("sidebarHealthText");

  try {
    const { ok, data } = await apiFetch("/api/v1/health");
    if (!ok) throw new Error("Health endpoint failed");
    state.healthData = data;

    dot.className = `pulse-dot ${data.status === "healthy" ? "" : "degraded"}`;
    text.textContent = data.status === "healthy" ? "Service Online" : "Service Degraded";
  } catch {
    dot.className = "pulse-dot offline";
    text.textContent = "Service Offline";
  }
}

/* ── Overview & History ────────────────────────────────────── */

async function loadHistory() {
  const { ok, status, data } = await apiFetch(
    `/api/v1/history?limit=${state.historyLimit}&offset=${state.historyOffset}`
  );
  if (!ok) {
    if (status === 401) {
      document.getElementById("historyTableBody").innerHTML =
        '<tr><td colspan="7" class="empty-cell">Authentication required to load scan history.</td></tr>';
    } else {
      showGlobalAlert(data?.message || "Failed to load scan history.");
    }
    return;
  }

  state.historyEntries = data.entries || [];
  state.historyTotal = data.total || 0;
  renderOverviewStats();
  renderHistoryTable();
  renderSettingsActivity();
}

function renderOverviewStats() {
  const entries = state.historyEntries;
  const counts = { safe: 0, phishing: 0, uncertain: 0, unavailable: 0 };
  entries.forEach((e) => {
    if (counts[e.classification] !== undefined) counts[e.classification] += 1;
  });

  document.getElementById("kpiTotal").textContent = state.historyTotal;
  document.getElementById("kpiSafe").textContent = counts.safe;
  document.getElementById("kpiPhishing").textContent = counts.phishing;
  document.getElementById("kpiUncertain").textContent = counts.uncertain;
  document.getElementById("chartTotalLabel").textContent = `${entries.length} loaded`;

  const chartBox = document.getElementById("chartContainer");
  if (!entries.length) {
    chartBox.innerHTML = '<div class="empty-state">No scan records yet. Run a URL scan to populate telemetry.</div>';
  } else {
    const total = entries.length;
    const bars = [
      ["Safe", counts.safe, "var(--safe)"],
      ["Phishing", counts.phishing, "var(--phishing)"],
      ["Uncertain", counts.uncertain, "var(--uncertain)"],
      ["Unavailable", counts.unavailable, "var(--unavailable)"],
    ];
    chartBox.innerHTML = bars
      .map(([lbl, val, color]) => {
        const pct = Math.round((val / total) * 100);
        return `<div class="bar-row">
          <span class="bar-label">${lbl}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color}"></div></div>
          <span class="bar-val">${val}</span>
        </div>`;
      })
      .join("");
  }

  const recentBody = document.getElementById("recentActivityBody");
  if (!entries.length) {
    recentBody.innerHTML = '<tr><td colspan="6" class="empty-cell">No recent scans available.</td></tr>';
  } else {
    recentBody.innerHTML = entries
      .slice(0, 5)
      .map(
        (e) => `<tr>
        <td class="url-cell" title="${escapeHtml(e.url)}">${escapeHtml(e.url)}</td>
        <td>${badgeForClassification(e.classification)}</td>
        <td>${escapeHtml(e.decision)}</td>
        <td class="mono small">${escapeHtml(e.model_version)}</td>
        <td class="small">${escapeHtml(new Date(e.checked_at).toLocaleString())}</td>
        <td><button class="btn btn-outline btn-sm" onclick="triggerInvestigate('${encodeURIComponent(e.url)}')">Investigate</button></td>
      </tr>`
      )
      .join("");
  }
}

function renderHistoryTable() {
  const search = document.getElementById("historySearchInput").value.trim().toLowerCase();
  const filter = document.getElementById("historyFilterSelect").value;

  const filtered = state.historyEntries.filter((e) => {
    const matchesSearch = !search || e.url.toLowerCase().includes(search);
    const matchesFilter = filter === "all" || e.classification === filter;
    return matchesSearch && matchesFilter;
  });

  const tbody = document.getElementById("historyTableBody");
  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No matching scan history entries.</td></tr>';
  } else {
    tbody.innerHTML = filtered
      .map(
        (e) => `<tr>
        <td class="url-cell" title="${escapeHtml(e.url)}">${escapeHtml(e.url)}</td>
        <td>${badgeForClassification(e.classification)}</td>
        <td>${escapeHtml(e.decision)}</td>
        <td class="mono small">${escapeHtml((e.reason_codes || []).join(", "))}</td>
        <td class="mono small">${escapeHtml(e.model_version)}</td>
        <td class="small">${escapeHtml(new Date(e.checked_at).toLocaleString())}</td>
        <td><button class="btn btn-outline btn-sm" onclick="triggerInvestigate('${encodeURIComponent(e.url)}')">Investigate</button></td>
      </tr>`
      )
      .join("");
  }

  document.getElementById("historyPaginationInfo").textContent =
    `Showing ${filtered.length} of ${state.historyTotal} total entries (offset ${state.historyOffset})`;
  document.getElementById("historyPrevBtn").disabled = state.historyOffset <= 0;
  document.getElementById("historyNextBtn").disabled = state.historyOffset + state.historyLimit >= state.historyTotal;
}

/* ── URL Scanner ───────────────────────────────────────────── */

async function handleScanSubmit(e) {
  if (e) e.preventDefault();
  hideGlobalAlert();

  const urlInput = document.getElementById("scanUrlInput").value;
  const errBox = document.getElementById("scanValidationError");
  const clientErr = validateUrlClient(urlInput);
  if (clientErr) {
    errBox.textContent = clientErr;
    errBox.classList.remove("hidden");
    return;
  }
  errBox.classList.add("hidden");

  document.getElementById("scanLoading").classList.remove("hidden");
  document.getElementById("scanResultCard").classList.add("hidden");
  document.getElementById("scanSubmitBtn").disabled = true;

  const progressBar = document.getElementById("scanProgressBar");
  let pct = 15;
  progressBar.style.width = `${pct}%`;
  const progTimer = setInterval(() => {
    pct = Math.min(90, pct + 15);
    progressBar.style.width = `${pct}%`;
  }, 350);

  try {
    const { ok, status, data } = await apiFetch("/api/v1/scan", {
      method: "POST",
      body: JSON.stringify({ url: urlInput.trim() }),
    });

    if (!ok && status !== 400) {
      showGlobalAlert(data?.message || `Scan failed (HTTP ${status}).`, status === 401);
      return;
    }

    progressBar.style.width = "100%";
    renderScanResult(data);
    await loadHistory();
  } catch {
    showGlobalAlert("Network error: Could not reach backend /api/v1/scan.");
  } finally {
    clearInterval(progTimer);
    document.getElementById("scanLoading").classList.add("hidden");
    document.getElementById("scanSubmitBtn").disabled = false;
  }
}

function renderScanResult(data, persist = true) {
  const card = document.getElementById("scanResultCard");
  const cls = data.classification || "unavailable";
  card.className = `scanner-result state-${cls}`;
  card.classList.remove("hidden");
  if (persist) {
    try {
      sessionStorage.setItem(LAST_SCAN_KEY, JSON.stringify(data));
    } catch {
      // Ignore storage quota errors
    }
  }

  state.lastScanUrl = data.url || "";
  document.getElementById("scanResultBadge").innerHTML = `${badgeForClassification(cls)} <span class="small muted">(${escapeHtml(data.decision)})</span>`;
  document.getElementById("scanResultUrl").textContent = data.url || "";
  document.getElementById("scanResultMessage").textContent = data.user_message || "";
  document.getElementById("scanResultDecision").textContent = data.decision || "—";
  document.getElementById("scanResultModel").textContent = data.model_version || "none";
  document.getElementById("scanResultReasons").textContent = (data.reason_codes || []).join(", ") || "—";
  document.getElementById("scanResultTime").textContent = data.checked_at ? new Date(data.checked_at).toLocaleString() : "—";
  document.getElementById("scanResultReqId").textContent = data.request_id || "—";

  const noteEl = document.getElementById("scanConfidenceNote");
  if (data.confidence_note) {
    noteEl.textContent = data.confidence_note;
    noteEl.classList.remove("hidden");
  } else {
    noteEl.classList.add("hidden");
  }

  const evBox = document.getElementById("scanEvidenceBox");
  if (data.evidence_summary && state.prefs.showEvidence) {
    document.getElementById("scanEvidenceJson").textContent = JSON.stringify(data.evidence_summary, null, 2);
    evBox.classList.remove("hidden");
  } else {
    evBox.classList.add("hidden");
  }
}

/* ── Investigation Center ──────────────────────────────────── */

async function runInvestigation(rawUrl) {
  hideGlobalAlert();
  const errBox = document.getElementById("investigateValidationError");
  const clientErr = validateUrlClient(rawUrl);
  if (clientErr) {
    errBox.textContent = clientErr;
    errBox.classList.remove("hidden");
    return;
  }
  errBox.classList.add("hidden");

  document.getElementById("investigateLoading").classList.remove("hidden");
  document.getElementById("investigationOutput").classList.add("hidden");
  document.getElementById("investigateSubmitBtn").disabled = true;

  try {
    const { ok, status, data } = await apiFetch("/api/v1/investigate", {
      method: "POST",
      body: JSON.stringify({ url: rawUrl.trim() }),
    });
    if (!ok && status !== 400) {
      showGlobalAlert(data?.message || `Investigation failed (HTTP ${status}).`, status === 401);
      return;
    }
    renderInvestigationReport(data);
  } catch {
    showGlobalAlert("Network error: Could not reach backend /api/v1/investigate.");
  } finally {
    document.getElementById("investigateLoading").classList.add("hidden");
    document.getElementById("investigateSubmitBtn").disabled = false;
  }
}

function renderInvestigationReport(r, persist = true) {
  state.lastInvestigationId = r.request_id || null;
  if (persist) {
    try {
      sessionStorage.setItem(LAST_INV_KEY, JSON.stringify(r));
    } catch {
      // Ignore storage quota errors
    }
  }
  const canExport = Boolean(state.lastInvestigationId && r.investigation_status !== "blocked");
  document.getElementById("exportJsonBtn").disabled = !canExport;
  document.getElementById("exportMdBtn").disabled = !canExport;

  document.getElementById("investigationOutput").classList.remove("hidden");
  document.getElementById("invDestIp").textContent = r.destination_ip || "Unavailable";
  document.getElementById("invIpType").textContent = `IP Type: ${r.ip_type || "unknown"}`;
  document.getElementById("invAsn").textContent = r.asn || "Unavailable";
  document.getElementById("invAsnOrg").textContent = r.asn_org || "Hosting provider unavailable";
  document.getElementById("invLocation").textContent = r.approximate_location || "Unavailable";
  document.getElementById("invStatus").textContent = r.investigation_status || "—";
  document.getElementById("invConfidence").textContent = `Confidence: ${r.confidence_level || "none"}`;
  document.getElementById("invReqIdBadge").textContent = r.request_id || "—";

  document.getElementById("invDnsBlock").textContent = r.dns_records ? JSON.stringify(r.dns_records, null, 2) : "Unavailable";
  document.getElementById("invRdapBlock").textContent = r.rdap_info ? JSON.stringify(r.rdap_info, null, 2) : "Unavailable";
  document.getElementById("invTlsBlock").textContent = r.tls_certificate ? JSON.stringify(r.tls_certificate, null, 2) : "Unavailable";

  const tl = document.getElementById("invTimeline");
  const items = r.evidence_items || [];
  tl.innerHTML = items.length
    ? items
        .map(
          (item) => `<div class="timeline-item">
          <div class="timeline-top">
            <strong>${escapeHtml(item.source)}</strong>
            <span class="small muted">${escapeHtml(item.status)} • verdict: ${escapeHtml(item.verdict)} • ${escapeHtml(item.timestamp)}</span>
          </div>
          <div>${escapeHtml(item.summary)}</div>
        </div>`
        )
        .join("")
    : '<div class="empty-state">No evidence items recorded.</div>';
}

async function exportInvestigation(format) {
  if (!state.lastInvestigationId) return;
  await ensureLocalSession();
  const resp = await fetch(
    `${API_BASE}/api/v1/investigate/${encodeURIComponent(state.lastInvestigationId)}/export?format=${format}`,
    {
      credentials: "include",
    }
  );
  if (!resp.ok) {
    showGlobalAlert(`Export failed (HTTP ${resp.status}).`, resp.status === 401);
    return;
  }
  const blob = await resp.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `investigation_${state.lastInvestigationId}.${format === "markdown" ? "md" : "json"}`;
  a.click();
  URL.revokeObjectURL(a.href);
}

window.triggerInvestigate = (encodedUrl) => {
  const decoded = decodeURIComponent(encodedUrl);
  document.getElementById("investigateUrlInput").value = decoded;
  switchSection("investigation");
  runInvestigation(decoded);
};

/* ── Admin Profile, User Menu & Preferences ────────────────── */

function getStoredProfile() {
  let profile = { ...DEFAULT_PROFILE };
  try {
    const raw = localStorage.getItem(PROFILE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      profile = { ...DEFAULT_PROFILE, ...parsed };
      if (parsed.name && !parsed.firstName) {
        const parts = String(parsed.name).trim().split(/\s+/);
        profile.firstName = parts[0] || DEFAULT_PROFILE.firstName;
        profile.lastName = parts.slice(1).join(" ") || "";
      }
    }
  } catch {
    // Use defaults
  }
  return profile;
}

function showInlineFeedback(elId, message, isError = false) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = message;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 3000);
}

function loadProfile() {
  const profile = getStoredProfile();
  document.getElementById("profileUsernameInput").value = profile.username || "";
  document.getElementById("profileFirstNameInput").value = profile.firstName || "";
  document.getElementById("profileLastNameInput").value = profile.lastName || "";
  document.getElementById("profileOrgInput").value = profile.org || "";
  document.getElementById("profileBioInput").value = profile.bio || "";
  document.getElementById("profileEmailInput").value = profile.email || "";
  document.getElementById("twoFaToggle").checked = Boolean(profile.twoFaEnabled);
  updateProfileDisplay(profile);
}

function updateProfileDisplay(profile) {
  const fullName = `${profile.firstName || ""} ${profile.lastName || ""}`.trim() || profile.username || "Security Admin";
  const parts = fullName.split(/\s+/);
  const initials = parts.length >= 2
    ? `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase()
    : fullName.slice(0, 2).toUpperCase();

  document.getElementById("topbarUserName").textContent = fullName;
  const cardName = document.getElementById("profileCardFullName");
  const cardHandle = document.getElementById("profileCardHandle");
  const cardEmail = document.getElementById("profileCardEmail");
  if (cardName) cardName.textContent = fullName;
  if (cardHandle) cardHandle.textContent = `@${profile.username || "admin"}`;
  if (cardEmail) cardEmail.textContent = profile.email || DEFAULT_PROFILE.email;

  const topAvatar = document.getElementById("topbarUserAvatar");
  const bigAvatar = document.getElementById("vtAvatarPreview");
  [topAvatar, bigAvatar].forEach((el) => {
    if (!el) return;
    if (profile.avatarDataUrl) {
      el.style.backgroundImage = `url("${profile.avatarDataUrl}")`;
      el.textContent = "";
    } else {
      el.style.backgroundImage = "";
      el.textContent = initials;
    }
  });

  const twoFaEl = document.getElementById("twoFaStatusText");
  if (twoFaEl) {
    const active = Boolean(profile.twoFaEnabled);
    twoFaEl.textContent = active ? "active" : "inactive";
    twoFaEl.className = active ? "vt-status-active" : "vt-status-inactive";
  }
}

function saveProfile() {
  const profile = getStoredProfile();
  profile.username = document.getElementById("profileUsernameInput").value.trim() || DEFAULT_PROFILE.username;
  profile.firstName = document.getElementById("profileFirstNameInput").value.trim() || DEFAULT_PROFILE.firstName;
  profile.lastName = document.getElementById("profileLastNameInput").value.trim();
  profile.org = document.getElementById("profileOrgInput").value.trim();
  profile.bio = document.getElementById("profileBioInput").value.trim();
  localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
  updateProfileDisplay(profile);
  showInlineFeedback("profileSavedMsg", "Profile saved");
}

function updateEmailAction() {
  const email = document.getElementById("profileEmailInput").value.trim();
  const pwd = document.getElementById("emailPasswordInput").value;
  if (!email || !email.includes("@")) {
    showInlineFeedback("emailFeedbackMsg", "Enter a valid email address.", true);
    return;
  }
  if (!pwd) {
    showInlineFeedback("emailFeedbackMsg", "Enter your password to confirm.", true);
    return;
  }
  const profile = getStoredProfile();
  profile.email = email;
  localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
  document.getElementById("emailPasswordInput").value = "";
  showInlineFeedback("emailFeedbackMsg", "Email updated");
}

function changePasswordAction() {
  const oldPwd = document.getElementById("oldPasswordInput").value;
  const newPwd = document.getElementById("newPasswordInput").value;
  const confirmPwd = document.getElementById("confirmPasswordInput").value;
  if (!oldPwd || !newPwd || !confirmPwd) {
    showInlineFeedback("passwordFeedbackMsg", "All password fields are required.", true);
    return;
  }
  if (newPwd.length < 8) {
    showInlineFeedback("passwordFeedbackMsg", "New password must be at least 8 characters.", true);
    return;
  }
  if (newPwd !== confirmPwd) {
    showInlineFeedback("passwordFeedbackMsg", "New passwords do not match.", true);
    return;
  }
  const profile = getStoredProfile();
  profile.passwordConfigured = true;
  localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
  document.getElementById("oldPasswordInput").value = "";
  document.getElementById("newPasswordInput").value = "";
  document.getElementById("confirmPasswordInput").value = "";
  showInlineFeedback("passwordFeedbackMsg", "Password updated");
}

function downloadProfileJson() {
  const profile = getStoredProfile();
  const exportObj = {
    username: profile.username,
    first_name: profile.firstName,
    last_name: profile.lastName,
    email: profile.email,
    organization: profile.org,
    bio: profile.bio,
    two_factor_enabled: Boolean(profile.twoFaEnabled),
    preferences: state.prefs,
    exported_at: new Date().toISOString(),
  };
  const blob = new Blob([JSON.stringify(exportObj, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `phishguard-profile-${profile.username || "user"}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function switchSettingsTab(tabId) {
  document.querySelectorAll(".vt-tab").forEach((btn) => {
    const active = btn.dataset.settingsTab === tabId;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".vt-tab-pane").forEach((pane) => {
    pane.classList.toggle("active", pane.id === `settingsTab-${tabId}`);
  });
  if (tabId === "activity") {
    renderSettingsActivity();
  }
}

function renderSettingsActivity() {
  const box = document.getElementById("settingsActivityList");
  if (!box) return;
  if (!state.historyEntries.length) {
    box.innerHTML = '<div class="empty-state">No recent activity recorded yet.</div>';
    return;
  }
  box.innerHTML = state.historyEntries
    .slice(0, 8)
    .map(
      (e) => `<div class="timeline-item">
        <div class="timeline-top">
          <strong>${escapeHtml(e.url)}</strong>
          ${badgeForClassification(e.classification)}
        </div>
        <div class="small muted">Decision: ${escapeHtml(e.decision)} • ${escapeHtml(new Date(e.checked_at).toLocaleString())}</div>
      </div>`
    )
    .join("");
}

function closeUserMenu() {
  const dd = document.getElementById("userMenuDropdown");
  const trig = document.getElementById("userMenuTrigger");
  if (dd) dd.classList.add("hidden");
  if (trig) trig.setAttribute("aria-expanded", "false");
}

function loadPreferences() {
  let prefs = { ...DEFAULT_PREFS };
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) prefs = { ...DEFAULT_PREFS, ...JSON.parse(raw) };
  } catch {
    // Use defaults
  }
  state.prefs = prefs;
  document.getElementById("prefDefaultSection").value = prefs.defaultSection;
  document.getElementById("prefVisualEffects").checked = Boolean(prefs.visualEffects);
  document.getElementById("prefShowEvidence").checked = Boolean(prefs.showEvidence);
  document.getElementById("prefConfirmClear").checked = Boolean(prefs.confirmClear);
  document.getElementById("prefSaveHistory").checked = Boolean(prefs.saveHistory);
  document.body.classList.toggle("effects-disabled", !prefs.visualEffects);
}

function savePreferences() {
  const prefs = {
    defaultSection: document.getElementById("prefDefaultSection").value || "overview",
    visualEffects: document.getElementById("prefVisualEffects").checked,
    showEvidence: document.getElementById("prefShowEvidence").checked,
    confirmClear: document.getElementById("prefConfirmClear").checked,
    saveHistory: document.getElementById("prefSaveHistory").checked,
  };
  state.prefs = prefs;
  localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
  document.body.classList.toggle("effects-disabled", !prefs.visualEffects);
}

async function clearAllHistoryAction() {
  if (state.prefs.confirmClear && !confirm("Delete all stored scan history and investigation records?")) {
    return;
  }
  const { ok, status, data } = await apiFetch("/api/v1/history", { method: "DELETE" });
  if (!ok) {
    showGlobalAlert(data?.message || "Failed to clear history.", status === 401);
    return;
  }
  state.historyOffset = 0;
  await loadHistory();
}

/* ── Boot & Event Listeners ────────────────────────────────── */

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchSection(btn.dataset.section));
  });
  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => switchSection(btn.dataset.goto));
  });

  document.getElementById("openSidebarBtn").addEventListener("click", openMobileSidebar);
  document.getElementById("closeSidebarBtn").addEventListener("click", closeMobileSidebar);
  document.getElementById("sidebarBackdrop").addEventListener("click", closeMobileSidebar);
  document.getElementById("dismissAlertBtn").addEventListener("click", hideGlobalAlert);

  document.getElementById("refreshAllBtn").addEventListener("click", () => {
    loadHealth();
    loadHistory();
  });

  document.getElementById("scanForm").addEventListener("submit", handleScanSubmit);
  document.getElementById("scanSubmitBtn").addEventListener("click", handleScanSubmit);
  document.getElementById("investigateScannedBtn").addEventListener("click", () => {
    if (state.lastScanUrl) window.triggerInvestigate(encodeURIComponent(state.lastScanUrl));
  });
  document.getElementById("investigateForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runInvestigation(document.getElementById("investigateUrlInput").value);
  });
  document.getElementById("investigateSubmitBtn").addEventListener("click", () => {
    runInvestigation(document.getElementById("investigateUrlInput").value);
  });

  document.getElementById("exportJsonBtn").addEventListener("click", () => exportInvestigation("json"));
  document.getElementById("exportMdBtn").addEventListener("click", () => exportInvestigation("markdown"));

  document.getElementById("historySearchInput").addEventListener("input", renderHistoryTable);
  document.getElementById("historyFilterSelect").addEventListener("change", renderHistoryTable);
  document.getElementById("historyPrevBtn").addEventListener("click", () => {
    state.historyOffset = Math.max(0, state.historyOffset - state.historyLimit);
    loadHistory();
  });
  document.getElementById("historyNextBtn").addEventListener("click", () => {
    state.historyOffset += state.historyLimit;
    loadHistory();
  });
  document.getElementById("clearHistoryBtn").addEventListener("click", clearAllHistoryAction);
  document.getElementById("settingsClearHistoryBtn").addEventListener("click", clearAllHistoryAction);

  document.getElementById("saveProfileBtn").addEventListener("click", saveProfile);
  document.getElementById("downloadProfileJsonBtn").addEventListener("click", downloadProfileJson);
  document.getElementById("updateEmailBtn").addEventListener("click", updateEmailAction);
  document.getElementById("changePasswordBtn").addEventListener("click", changePasswordAction);

  document.getElementById("changeAvatarBtn").addEventListener("click", () => {
    document.getElementById("avatarFileInput").click();
  });
  document.getElementById("removeAvatarBtn").addEventListener("click", () => {
    const profile = getStoredProfile();
    profile.avatarDataUrl = "";
    localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
    updateProfileDisplay(profile);
    showInlineFeedback("profileSavedMsg", "Photo removed");
  });
  document.getElementById("avatarFileInput").addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const profile = getStoredProfile();
      profile.avatarDataUrl = String(reader.result || "");
      localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
      updateProfileDisplay(profile);
      showInlineFeedback("profileSavedMsg", "Avatar updated");
    };
    reader.readAsDataURL(file);
  });

  document.getElementById("twoFaToggle").addEventListener("change", (e) => {
    const profile = getStoredProfile();
    profile.twoFaEnabled = Boolean(e.target.checked);
    localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
    updateProfileDisplay(profile);
  });

  document.getElementById("deleteAccountBtn").addEventListener("click", async () => {
    if (!confirm("Permanently clear your local profile, preferences, and scan history?")) return;
    localStorage.removeItem(PROFILE_KEY);
    localStorage.removeItem(PREFS_KEY);
    await apiFetch("/api/v1/history", { method: "DELETE" });
    state.historyOffset = 0;
    loadProfile();
    loadPreferences();
    await loadHistory();
    showInlineFeedback("dangerFeedbackMsg", "Local account data cleared");
  });

  document.querySelectorAll(".vt-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchSettingsTab(btn.dataset.settingsTab));
  });

  const userMenuTrigger = document.getElementById("userMenuTrigger");
  const userMenuDropdown = document.getElementById("userMenuDropdown");
  userMenuTrigger.addEventListener("click", (e) => {
    e.stopPropagation();
    const isHidden = userMenuDropdown.classList.toggle("hidden");
    userMenuTrigger.setAttribute("aria-expanded", String(!isHidden));
  });
  document.addEventListener("click", (e) => {
    if (!document.getElementById("userMenuWrap").contains(e.target)) {
      closeUserMenu();
    }
  });
  document.querySelectorAll("[data-usermenu]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const action = btn.dataset.usermenu;
      closeUserMenu();
      if (action === "profile") {
        switchSection("profile");
      } else if (action === "settings") {
        switchSection("settings");
        switchSettingsTab("user-settings");
      } else if (action === "signout") {
        logoutSession();
      }
    });
  });

  document.getElementById("loginForm").addEventListener("submit", handleAdminLogin);
  document.getElementById("loginSubmitBtn").addEventListener("click", handleAdminLogin);

  ["prefDefaultSection", "prefVisualEffects", "prefShowEvidence", "prefConfirmClear", "prefSaveHistory"].forEach((id) => {
    document.getElementById(id).addEventListener("change", savePreferences);
  });
  document.getElementById("resetPrefsBtn").addEventListener("click", () => {
    localStorage.removeItem(PREFS_KEY);
    loadPreferences();
  });

  loadProfile();
  loadPreferences();

  const autoToggle = document.getElementById("autoRefreshToggle");
  autoToggle.checked = localStorage.getItem(AUTO_REFRESH_KEY) !== "false";
  const syncTimer = () => {
    if (state.autoRefreshTimer) clearInterval(state.autoRefreshTimer);
    if (autoToggle.checked) {
      state.autoRefreshTimer = setInterval(loadHealth, 60000);
    }
  };
  autoToggle.addEventListener("change", () => {
    localStorage.setItem(AUTO_REFRESH_KEY, String(autoToggle.checked));
    syncTimer();
  });

  const savedSection = sessionStorage.getItem(ACTIVE_SECTION_KEY) || state.prefs.defaultSection;
  if (savedSection && SECTION_META[savedSection]) {
    switchSection(savedSection);
  }
  try {
    const savedScan = sessionStorage.getItem(LAST_SCAN_KEY);
    if (savedScan) {
      const parsedScan = JSON.parse(savedScan);
      if (parsedScan && parsedScan.url) {
        document.getElementById("scanUrlInput").value = parsedScan.url;
        renderScanResult(parsedScan, false);
      }
    }
    const savedInv = sessionStorage.getItem(LAST_INV_KEY);
    if (savedInv) {
      const parsedInv = JSON.parse(savedInv);
      if (parsedInv && parsedInv.url) {
        document.getElementById("investigateUrlInput").value = parsedInv.url;
        renderInvestigationReport(parsedInv, false);
      }
    }
  } catch {
    // Ignore malformed saved state
  }
  loadHealth();
  ensureLocalSession().then(() => loadHistory());
  syncTimer();
  initScannerBackground("scannerMatrix", "scannerParticles");
  initScannerBackground("invMatrix", "invParticles", {
    color: "#38bdf8",
    letters: "0123456789ABCDEF.:/",
    fade: "rgba(3, 10, 24, 0.08)",
  });
});

function initScannerBackground(
  canvasId = "scannerMatrix",
  particlesId = "scannerParticles",
  options = {}
) {
  const canvas = document.getElementById(canvasId);
  const particlesEl = document.getElementById(particlesId);
  const stage = canvas ? canvas.parentElement : null;
  if (!canvas || !stage) return;

  const ctx = canvas.getContext("2d");
  const letters = options.letters || "01ABCDEFGHIJKLMNOPQRSTUVWXYZ@$%&";
  const glyphColor = options.color || "#00ff9d";
  const fadeFill = options.fade || "rgba(0,0,0,0.05)";
  const fontSize = 16;
  let drops = [];

  const resizeCanvas = () => {
    const w = stage.clientWidth || window.innerWidth;
    const h = stage.clientHeight || window.innerHeight;
    if (w <= 0 || h <= 0) return;
    canvas.width = w;
    canvas.height = h;
    const cols = Math.max(1, Math.floor(w / fontSize));
    drops = Array(cols).fill(1);
  };

  resizeCanvas();
  window.addEventListener("resize", resizeCanvas);
  document.querySelectorAll(".nav-item, [data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => setTimeout(resizeCanvas, 20));
  });

  setInterval(() => {
    if (!canvas.width || !canvas.height) return;
    ctx.fillStyle = fadeFill;
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = glyphColor;
    ctx.font = `${fontSize}px monospace`;
    drops.forEach((y, i) => {
      const text = letters[Math.floor(Math.random() * letters.length)];
      ctx.fillText(text, i * fontSize, y * fontSize);
      if (y * fontSize > canvas.height && Math.random() > 0.975) drops[i] = 0;
      drops[i] += 1;
    });
  }, 50);

  if (particlesEl && !particlesEl.children.length) {
    for (let i = 0; i < 25; i += 1) {
      const p = document.createElement("span");
      p.style.left = `${Math.random() * 100}%`;
      p.style.animationDuration = `${6 + Math.random() * 6}s`;
      p.style.animationDelay = `${-Math.random() * 6}s`;
      particlesEl.appendChild(p);
    }
  }
}
