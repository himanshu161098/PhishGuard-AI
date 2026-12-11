"""
PhishGuard AI — Windows Desktop Companion Main Window (PySide6)
=================================================================

Provides 7 security modules, system tray integration, deduplicated
Windows native notifications, and full integration with the shared
PhishGuard AI Flask REST API.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Optional

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from common.api_client import BackendClient, HealthStatus, ScanOutcome
from common.browser_detector import BrowserStatus, detect_windows_browsers
from common.config_manager import ConfigManager, DesktopConfig
from windows.styles import DARK_NAVY_QSS


def build_shield_icon() -> QIcon:
    """Create an in-memory dark-navy + cyan shield icon for window & tray."""
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor("#111d35"))
    painter.setPen(QColor("#06b6d4"))
    painter.drawRoundedRect(8, 8, 48, 48, 12, 12)
    painter.setPen(QColor("#3b82f6"))
    painter.drawText(pix.rect(), Qt.AlignmentFlag.AlignCenter, "PG")
    painter.end()
    return QIcon(pix)


def _make_card(title: str = "") -> tuple[QFrame, QVBoxLayout]:
    card = QFrame()
    card.setObjectName("Card")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(16, 14, 16, 14)
    lay.setSpacing(8)
    if title:
        lbl = QLabel(title)
        lbl.setObjectName("CardTitle")
        lay.addWidget(lbl)
    return card, lay


class PhishGuardMainWindow(QMainWindow):
    """Main desktop companion window for PhishGuard AI."""

    SECTIONS = [
        ("overview", "Overview Dashboard"),
        ("protection", "Protection Control"),
        ("browser", "Browser Integration"),
        ("backend", "Backend Status"),
        ("history", "Scan History"),
        ("threat_intel", "Threat Intelligence"),
        ("settings", "Settings & Privacy"),
    ]

    def __init__(
        self,
        config_manager: Optional[ConfigManager] = None,
        api_client: Optional[BackendClient] = None,
        browser_detector_fn=detect_windows_browsers,
        auto_refresh: bool = True,
    ) -> None:
        super().__init__()
        self.config_manager = config_manager or ConfigManager()
        self.config: DesktopConfig = self.config_manager.load()
        self.api_client = api_client or BackendClient(
            backend_url=self.config.backend_url,
            api_auth_token=self.config.api_auth_token,
        )
        self._detect_browsers = browser_detector_fn
        self._last_health = HealthStatus(available=False)
        self._last_connected_at: Optional[str] = None
        self._history_entries: list[dict] = []
        self._last_notif: dict[str, float] = {}

        self.setWindowTitle("PhishGuard AI — Windows Desktop Companion")
        self.resize(1120, 740)
        self.setMinimumSize(860, 600)
        self.setWindowIcon(build_shield_icon())
        self.setStyleSheet(DARK_NAVY_QSS)

        self._init_ui()
        self._init_tray()
        self.refresh_all()

        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh_backend_health)
        if auto_refresh:
            self._timer.start(60000)

    # ── UI Construction ───────────────────────────────────────

    def _init_ui(self) -> None:
        root = QWidget()
        root.setObjectName("RootWidget")
        self.setCentralWidget(root)

        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(235)
        side_lay = QVBoxLayout(sidebar)
        side_lay.setContentsMargins(14, 18, 14, 16)
        side_lay.setSpacing(6)

        brand_title = QLabel("PhishGuard AI")
        brand_title.setObjectName("BrandTitle")
        brand_sub = QLabel("WINDOWS COMPANION")
        brand_sub.setObjectName("BrandSub")
        side_lay.addWidget(brand_title)
        side_lay.addWidget(brand_sub)
        side_lay.addSpacing(12)

        self._nav_buttons: dict[str, QPushButton] = {}
        self.stack = QStackedWidget()

        for idx, (key, label) in enumerate(self.SECTIONS):
            btn = QPushButton(label)
            btn.setObjectName("NavBtn")
            btn.setProperty("active", idx == 0)
            btn.clicked.connect(lambda _=False, k=key: self.switch_section(k))
            side_lay.addWidget(btn)
            self._nav_buttons[key] = btn

        side_lay.addStretch(1)
        self.sidebar_status_lbl = QLabel("Backend: Checking...")
        self.sidebar_status_lbl.setObjectName("MutedText")
        side_lay.addWidget(self.sidebar_status_lbl)

        outer.addWidget(sidebar)

        # Right Main Content
        right_col = QVBoxLayout()
        right_col.setContentsMargins(22, 18, 22, 18)
        right_col.setSpacing(14)

        top_bar = QHBoxLayout()
        self.page_title_lbl = QLabel("Overview Dashboard")
        self.page_title_lbl.setObjectName("PageTitle")
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.setObjectName("PrimaryBtn")
        self.refresh_btn.clicked.connect(self.refresh_all)
        top_bar.addWidget(self.page_title_lbl)
        top_bar.addStretch(1)
        top_bar.addWidget(self.refresh_btn)
        right_col.addLayout(top_bar)

        self.stack.addWidget(self._build_overview_page())
        self.stack.addWidget(self._build_protection_page())
        self.stack.addWidget(self._build_browser_page())
        self.stack.addWidget(self._build_backend_page())
        self.stack.addWidget(self._build_history_page())
        self.stack.addWidget(self._build_ti_page())
        self.stack.addWidget(self._build_settings_page())

        right_col.addWidget(self.stack, 1)
        outer.addLayout(right_col, 1)

    def switch_section(self, key: str) -> None:
        idx = next((i for i, (k, _) in enumerate(self.SECTIONS) if k == key), 0)
        self.stack.setCurrentIndex(idx)
        self.page_title_lbl.setText(self.SECTIONS[idx][1])
        for k, btn in self._nav_buttons.items():
            btn.setProperty("active", k == key)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    # ── Page A: Overview ──────────────────────────────────────

    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(12)

        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(12)

        c1, l1 = _make_card("Protection Status")
        self.ov_prot_lbl = QLabel("Active")
        self.ov_prot_lbl.setObjectName("KpiValue")
        l1.addWidget(self.ov_prot_lbl)
        kpi_grid.addWidget(c1, 0, 0)

        c2, l2 = _make_card("Backend Connectivity")
        self.ov_backend_lbl = QLabel("Checking...")
        self.ov_backend_lbl.setObjectName("KpiValue")
        l2.addWidget(self.ov_backend_lbl)
        kpi_grid.addWidget(c2, 0, 1)

        c3, l3 = _make_card("Browser Extension")
        self.ov_ext_lbl = QLabel("Verify in Browser")
        self.ov_ext_lbl.setObjectName("KpiValue")
        l3.addWidget(self.ov_ext_lbl)
        kpi_grid.addWidget(c3, 0, 2)

        c4, l4 = _make_card("Recorded Scans")
        self.ov_scans_lbl = QLabel("0")
        self.ov_scans_lbl.setObjectName("KpiValue")
        l4.addWidget(self.ov_scans_lbl)
        kpi_grid.addWidget(c4, 0, 3)

        lay.addLayout(kpi_grid)

        # Quick URL Scanner Card (uses shared Flask /api/v1/scan)
        scan_card, scan_lay = _make_card("Quick URL Check (via Shared Backend)")
        row = QHBoxLayout()
        self.quick_url_input = QLineEdit()
        self.quick_url_input.setPlaceholderText("https://example.com")
        self.quick_scan_btn = QPushButton("Scan URL")
        self.quick_scan_btn.setObjectName("PrimaryBtn")
        self.quick_scan_btn.clicked.connect(self.run_quick_scan)
        row.addWidget(self.quick_url_input, 1)
        row.addWidget(self.quick_scan_btn)
        scan_lay.addLayout(row)
        self.quick_scan_result_lbl = QLabel("Enter a URL to check against the PhishGuard AI backend.")
        self.quick_scan_result_lbl.setObjectName("MutedText")
        self.quick_scan_result_lbl.setWordWrap(True)
        scan_lay.addWidget(self.quick_scan_result_lbl)
        lay.addWidget(scan_card)

        # Recent Activity
        rec_card, rec_lay = _make_card("Recent Scan Activity")
        self.recent_table = QTableWidget(0, 4)
        self.recent_table.setHorizontalHeaderLabels(["URL", "Classification", "Decision", "Checked At"])
        self.recent_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        rec_lay.addWidget(self.recent_table)
        lay.addWidget(rec_card, 1)
        return page

    # ── Page B: Protection Control ────────────────────────────

    def _build_protection_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        card, c_lay = _make_card("Protection ON / OFF Control")
        self.prot_state_lbl = QLabel("Protection is currently ENABLED.")
        self.prot_state_lbl.setObjectName("KpiValue")
        c_lay.addWidget(self.prot_state_lbl)

        self.prot_toggle_btn = QPushButton("Disable Protection")
        self.prot_toggle_btn.setObjectName("DangerBtn")
        self.prot_toggle_btn.clicked.connect(self.toggle_protection_with_confirm)
        c_lay.addWidget(self.prot_toggle_btn)

        note = QLabel(
            "What this controls: Enables or pauses desktop URL checks, threat notifications, and companion status.\n"
            "Honest Coverage Limitation: This desktop app does NOT intercept all Windows OS network traffic or inspect encrypted HTTPS paths across arbitrary apps. Browser-level protection operates through the Chrome/Edge extension and backend API."
        )
        note.setObjectName("MutedText")
        note.setWordWrap(True)
        c_lay.addWidget(note)
        lay.addWidget(card)
        lay.addStretch(1)
        return page

    # ── Page C: Browser Integration ───────────────────────────

    def _build_browser_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        card, c_lay = _make_card("Chrome & Microsoft Edge Integration Status")
        self.browser_table = QTableWidget(0, 4)
        self.browser_table.setHorizontalHeaderLabels(["Browser", "Installed", "Extension Heartbeat", "Guidance"])
        self.browser_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        c_lay.addWidget(self.browser_table)
        lay.addWidget(card, 1)
        return page

    # ── Page D: Backend Status ────────────────────────────────

    def _build_backend_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        card, c_lay = _make_card("Flask Backend & Authentication Diagnostics")
        self.be_health_lbl = QLabel("Health: Checking...")
        self.be_auth_lbl = QLabel("Authentication: Unknown")
        self.be_model_lbl = QLabel("ML Model: —")
        self.be_last_ok_lbl = QLabel("Last Successful Connection: Never")
        self.be_error_lbl = QLabel("")
        self.be_error_lbl.setObjectName("MutedText")
        self.be_error_lbl.setWordWrap(True)

        for w in (self.be_health_lbl, self.be_auth_lbl, self.be_model_lbl, self.be_last_ok_lbl, self.be_error_lbl):
            c_lay.addWidget(w)

        retry_btn = QPushButton("Retry Connection")
        retry_btn.setObjectName("PrimaryBtn")
        retry_btn.clicked.connect(self.refresh_all)
        c_lay.addWidget(retry_btn)
        lay.addWidget(card)
        lay.addStretch(1)
        return page

    # ── Page E: Scan History ──────────────────────────────────

    def _build_history_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        card, c_lay = _make_card("Scan History (Backend SQLite)")

        controls = QHBoxLayout()
        self.hist_search = QLineEdit()
        self.hist_search.setPlaceholderText("Search by URL...")
        self.hist_search.textChanged.connect(self._render_history_tables)
        self.hist_filter = QComboBox()
        self.hist_filter.addItems(["all", "safe", "phishing", "uncertain", "unavailable"])
        self.hist_filter.currentTextChanged.connect(self._render_history_tables)
        clear_btn = QPushButton("Clear History")
        clear_btn.setObjectName("DangerBtn")
        clear_btn.clicked.connect(self.clear_history)
        controls.addWidget(self.hist_search, 1)
        controls.addWidget(self.hist_filter)
        controls.addWidget(clear_btn)
        c_lay.addLayout(controls)

        self.history_status_lbl = QLabel("Loading scan history...")
        self.history_status_lbl.setObjectName("MutedText")
        c_lay.addWidget(self.history_status_lbl)

        self.history_table = QTableWidget(0, 5)
        self.history_table.setHorizontalHeaderLabels(["URL", "Classification", "Decision", "Model", "Checked At"])
        self.history_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        c_lay.addWidget(self.history_table)
        lay.addWidget(card, 1)
        return page

    # ── Page F: Threat Intelligence Status ────────────────────

    def _build_ti_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        card, c_lay = _make_card("Threat Intelligence Provider Configuration Status")
        note = QLabel(
            "Displays actual backend provider configuration from /api/v1/health. "
            "Missing API keys are marked Not Configured / Disabled and never fabricated."
        )
        note.setObjectName("MutedText")
        note.setWordWrap(True)
        c_lay.addWidget(note)

        self.ti_table = QTableWidget(0, 3)
        self.ti_table.setHorizontalHeaderLabels(["Provider", "Backend Status", "State Meaning"])
        self.ti_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        c_lay.addWidget(self.ti_table)
        lay.addWidget(card, 1)
        return page

    # ── Page G: Settings & Privacy ────────────────────────────

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        card, c_lay = _make_card("Configuration & Privacy Settings")

        c_lay.addWidget(QLabel("Backend API URL (HTTPS for remote; HTTP for localhost only)"))
        self.set_url_input = QLineEdit(self.config.backend_url)
        c_lay.addWidget(self.set_url_input)

        c_lay.addWidget(QLabel("API Authentication Token (stored locally in user config; never logged)"))
        self.set_token_input = QLineEdit(self.config.api_auth_token)
        self.set_token_input.setEchoMode(QLineEdit.EchoMode.Password)
        c_lay.addWidget(self.set_token_input)

        self.set_notif_chk = QCheckBox("Enable Windows native notifications for threats & important events")
        self.set_notif_chk.setChecked(self.config.notifications_enabled)
        self.set_tray_chk = QCheckBox("Minimize to system tray when closing window")
        self.set_tray_chk.setChecked(self.config.minimize_to_tray)
        c_lay.addWidget(self.set_notif_chk)
        c_lay.addWidget(self.set_tray_chk)

        btn_row = QHBoxLayout()
        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("PrimaryBtn")
        save_btn.clicked.connect(self.save_settings)
        clear_btn = QPushButton("Clear Configuration")
        clear_btn.setObjectName("DangerBtn")
        clear_btn.clicked.connect(self.clear_configuration)
        btn_row.addWidget(save_btn)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch(1)
        c_lay.addLayout(btn_row)

        self.settings_feedback_lbl = QLabel("")
        self.settings_feedback_lbl.setObjectName("MutedText")
        c_lay.addWidget(self.settings_feedback_lbl)

        priv = QLabel(
            "Privacy Disclosure: PhishGuard Desktop only transmits URLs you scan to your configured backend. "
            "No passwords, keystrokes, screenshots, or hidden system-wide traffic monitoring are performed."
        )
        priv.setObjectName("MutedText")
        priv.setWordWrap(True)
        c_lay.addWidget(priv)

        lay.addWidget(card)
        lay.addStretch(1)
        return page

    # ── System Tray & Native Notifications ────────────────────

    def _init_tray(self) -> None:
        self.tray_icon: Optional[QSystemTrayIcon] = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        tray = QSystemTrayIcon(build_shield_icon(), self)
        menu = QMenu()
        restore_act = QAction("Open PhishGuard AI", self)
        restore_act.triggered.connect(self.showNormal)
        quit_act = QAction("Exit", self)
        quit_act.triggered.connect(self._force_quit)
        menu.addAction(restore_act)
        menu.addAction(quit_act)
        tray.setContextMenu(menu)
        tray.show()
        self.tray_icon = tray

    def send_notification(self, key: str, title: str, message: str, cooldown_sec: int = 15) -> bool:
        """Send deduplicated Windows native notification if enabled."""
        if not self.config.notifications_enabled or self.tray_icon is None:
            return False
        now = time.time()
        if now - self._last_notif.get(key, 0.0) < cooldown_sec:
            return False
        self._last_notif[key] = now
        self.tray_icon.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, 4000)
        return True

    def _force_quit(self) -> None:
        self._timer.stop()
        if self.tray_icon:
            self.tray_icon.hide()
        QApplication.quit()

    def closeEvent(self, event) -> None:
        if self.config.minimize_to_tray and self.tray_icon and self.tray_icon.isVisible():
            self.hide()
            event.ignore()
        else:
            self._timer.stop()
            event.accept()

    # ── Actions & Data Refresh ────────────────────────────────

    def refresh_all(self) -> None:
        self._sync_protection_ui()
        self.refresh_backend_health()
        self.refresh_browser_status()
        self.refresh_history()

    def _sync_protection_ui(self) -> None:
        enabled = self.config.protection_enabled
        self.ov_prot_lbl.setText("Active" if enabled else "Paused")
        self.prot_state_lbl.setText(
            "Protection is currently ENABLED." if enabled else "Protection is currently PAUSED."
        )
        self.prot_toggle_btn.setText("Disable Protection" if enabled else "Enable Protection")
        self.quick_scan_btn.setEnabled(enabled)

    def toggle_protection_with_confirm(self) -> None:
        if self.config.protection_enabled:
            ans = QMessageBox.question(
                self,
                "Confirm Disable Protection",
                "Are you sure you want to disable PhishGuard desktop protection?",
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
            self.config.protection_enabled = False
            self.send_notification("prot_off", "PhishGuard AI", "Desktop protection paused by user.")
        else:
            self.config.protection_enabled = True
            self.send_notification("prot_on", "PhishGuard AI", "Desktop protection re-enabled.")

        self.config_manager.save(self.config)
        self._sync_protection_ui()

    def refresh_backend_health(self) -> None:
        h = self.api_client.get_health()
        self._last_health = h
        if h.available:
            self._last_connected_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            self.ov_backend_lbl.setText(h.status.title())
            self.sidebar_status_lbl.setText(f"Backend: {h.status}")
            self.be_health_lbl.setText(f"Health: {h.status.upper()}")
            self.be_model_lbl.setText(
                f"ML Model: {h.model_version}" if h.model_loaded else "ML Model: Unavailable (degraded fallback)"
            )
            self.be_last_ok_lbl.setText(f"Last Successful Connection: {self._last_connected_at}")
            self.be_error_lbl.setText("")
        else:
            self.ov_backend_lbl.setText("Unavailable")
            self.sidebar_status_lbl.setText("Backend: Unavailable")
            self.be_health_lbl.setText("Health: UNAVAILABLE")
            self.be_model_lbl.setText("ML Model: Unknown")
            self.be_error_lbl.setText(h.error_message or "Backend unreachable.")
            self.send_notification("be_down", "PhishGuard AI", "Backend service is currently unreachable.")

        self._render_ti_table(h.ti_providers)

    def _render_ti_table(self, providers: dict[str, str]) -> None:
        expected = [
            "google_safe_browsing",
            "virustotal",
            "urlhaus",
            "passive_dns",
            "rdap",
            "tls_cert",
            "ip_geo_asn",
            "local_threat_cache",
        ]
        all_names = list(dict.fromkeys(expected + list(providers.keys())))
        self.ti_table.setRowCount(len(all_names))
        for row, name in enumerate(all_names):
            raw_st = providers.get(name, "unavailable" if not self._last_health.available else "not_configured")
            if raw_st == "available":
                display = "Configured / Available"
                meaning = "Active on backend"
            elif raw_st in ("disabled", "not_configured"):
                display = "Not Configured / Disabled"
                meaning = "API key not set or disabled on backend (no fake results)"
            else:
                display = "Unavailable"
                meaning = "Backend unreachable or provider offline"
            self.ti_table.setItem(row, 0, QTableWidgetItem(name))
            self.ti_table.setItem(row, 1, QTableWidgetItem(display))
            self.ti_table.setItem(row, 2, QTableWidgetItem(meaning))

    def refresh_browser_status(self) -> None:
        browsers: list[BrowserStatus] = self._detect_browsers()
        self.browser_table.setRowCount(len(browsers))
        installed_names = [b.browser_name for b in browsers if b.installed]
        self.ov_ext_lbl.setText("Verify in Browser" if installed_names else "No Browser Found")
        for row, b in enumerate(browsers):
            self.browser_table.setItem(row, 0, QTableWidgetItem(b.browser_name))
            self.browser_table.setItem(row, 1, QTableWidgetItem("Installed" if b.installed else "Not Found"))
            self.browser_table.setItem(row, 2, QTableWidgetItem("Not Detectable (No Native Messaging)"))
            self.browser_table.setItem(row, 3, QTableWidgetItem(b.guidance))

    def refresh_history(self) -> None:
        res = self.api_client.get_history(limit=50, offset=0)
        if res.get("auth_error"):
            self.be_auth_lbl.setText("Authentication: Failed / Token Missing")
            self.history_status_lbl.setText("Configure a valid API_AUTH_TOKEN in Settings to load scan history.")
            self._history_entries = []
        elif not res.get("ok"):
            self.be_auth_lbl.setText("Authentication: Unverified (Backend unavailable)")
            self.history_status_lbl.setText(res.get("error", "Unable to load history."))
            self._history_entries = []
        else:
            self.be_auth_lbl.setText("Authentication: Verified")
            self._history_entries = res.get("entries", [])
            self.ov_scans_lbl.setText(str(res.get("total", len(self._history_entries))))
            self.history_status_lbl.setText(
                f"Showing {len(self._history_entries)} record(s)."
                if self._history_entries
                else "No scan history recorded yet."
            )
        self._render_history_tables()

    def _render_history_tables(self) -> None:
        search = self.hist_search.text().strip().lower() if hasattr(self, "hist_search") else ""
        cls_filter = self.hist_filter.currentText() if hasattr(self, "hist_filter") else "all"

        filtered = [
            e for e in self._history_entries
            if (not search or search in str(e.get("url", "")).lower())
            and (cls_filter == "all" or e.get("classification") == cls_filter)
        ]

        self.history_table.setRowCount(len(filtered))
        for r, e in enumerate(filtered):
            self.history_table.setItem(r, 0, QTableWidgetItem(str(e.get("url", ""))))
            self.history_table.setItem(r, 1, QTableWidgetItem(str(e.get("classification", ""))))
            self.history_table.setItem(r, 2, QTableWidgetItem(str(e.get("decision", ""))))
            self.history_table.setItem(r, 3, QTableWidgetItem(str(e.get("model_version", ""))))
            self.history_table.setItem(r, 4, QTableWidgetItem(str(e.get("checked_at", ""))))

        recent = self._history_entries[:5]
        self.recent_table.setRowCount(len(recent))
        for r, e in enumerate(recent):
            self.recent_table.setItem(r, 0, QTableWidgetItem(str(e.get("url", ""))))
            self.recent_table.setItem(r, 1, QTableWidgetItem(str(e.get("classification", ""))))
            self.recent_table.setItem(r, 2, QTableWidgetItem(str(e.get("decision", ""))))
            self.recent_table.setItem(r, 3, QTableWidgetItem(str(e.get("checked_at", ""))))

    def run_quick_scan(self) -> ScanOutcome:
        if not self.config.protection_enabled:
            out = ScanOutcome(ok=False, user_message="Protection is paused.")
            self.quick_scan_result_lbl.setText(out.user_message)
            return out

        url = self.quick_url_input.text().strip()
        out = self.api_client.scan_url(url)
        self.quick_scan_result_lbl.setText(
            f"[{out.classification.upper()} / {out.decision}] {out.user_message}"
        )
        if out.classification == "phishing" and out.decision == "block":
            self.send_notification("phish_block", "PhishGuard AI — Phishing Blocked", f"Blocked malicious URL: {out.url}")
        self.refresh_history()
        return out

    def clear_history(self) -> None:
        ok, msg = self.api_client.clear_history()
        self.history_status_lbl.setText(msg)
        if ok:
            self.refresh_history()

    def save_settings(self) -> None:
        new_cfg = DesktopConfig(
            backend_url=self.set_url_input.text().strip(),
            api_auth_token=self.set_token_input.text().strip(),
            protection_enabled=self.config.protection_enabled,
            notifications_enabled=self.set_notif_chk.isChecked(),
            minimize_to_tray=self.set_tray_chk.isChecked(),
        )
        ok, msg = self.config_manager.save(new_cfg)
        self.settings_feedback_lbl.setText(msg)
        if ok:
            self.config = self.config_manager.load()
            self.api_client.update_credentials(self.config.backend_url, self.config.api_auth_token)
            self.refresh_all()

    def clear_configuration(self) -> None:
        self.config_manager.clear()
        self.config = DesktopConfig()
        self.set_url_input.setText(self.config.backend_url)
        self.set_token_input.setText("")
        self.set_notif_chk.setChecked(self.config.notifications_enabled)
        self.set_tray_chk.setChecked(self.config.minimize_to_tray)
        self.api_client.update_credentials(self.config.backend_url, "")
        self.settings_feedback_lbl.setText("Stored configuration cleared.")
        self.refresh_all()
