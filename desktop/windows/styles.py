"""
PhishGuard AI — PySide6 Dark-Navy Cybersecurity Stylesheet
"""

DARK_NAVY_QSS = """
QMainWindow, QWidget#RootWidget {
    background-color: #070d1a;
    color: #e6eefc;
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background-color: #0d1629;
    border-right: 1px solid #1f3359;
}

QLabel#BrandTitle {
    font-size: 17px;
    font-weight: 700;
    color: #ffffff;
}

QLabel#BrandSub {
    font-size: 11px;
    color: #06b6d4;
    font-weight: 600;
}

QLabel#PageTitle {
    font-size: 19px;
    font-weight: 700;
    color: #ffffff;
}

QLabel#MutedText {
    color: #8fa6cc;
    font-size: 12px;
}

QPushButton#NavBtn {
    text-align: left;
    padding: 10px 14px;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: transparent;
    color: #8fa6cc;
    font-size: 13px;
    font-weight: 500;
}

QPushButton#NavBtn:hover {
    background-color: #172542;
    color: #ffffff;
}

QPushButton#NavBtn[active="true"] {
    background-color: rgba(59, 130, 246, 0.22);
    border: 1px solid rgba(6, 182, 212, 0.45);
    color: #ffffff;
    font-weight: 600;
}

QFrame#Card {
    background-color: #111d35;
    border: 1px solid #1f3359;
    border-radius: 10px;
}

QLabel#CardTitle {
    font-size: 14px;
    font-weight: 700;
    color: #ffffff;
}

QLabel#KpiValue {
    font-size: 20px;
    font-weight: 700;
    color: #06b6d4;
}

QPushButton#PrimaryBtn {
    background-color: #2563eb;
    color: #ffffff;
    border: none;
    border-radius: 7px;
    padding: 8px 16px;
    font-weight: 600;
}

QPushButton#PrimaryBtn:hover {
    background-color: #3b82f6;
}

QPushButton#OutlineBtn {
    background-color: transparent;
    color: #e6eefc;
    border: 1px solid #1f3359;
    border-radius: 7px;
    padding: 7px 14px;
    font-weight: 600;
}

QPushButton#OutlineBtn:hover {
    border-color: #06b6d4;
    background-color: #172542;
}

QPushButton#DangerBtn {
    background-color: rgba(239, 68, 68, 0.2);
    color: #fca5a5;
    border: 1px solid rgba(239, 68, 68, 0.55);
    border-radius: 7px;
    padding: 7px 14px;
    font-weight: 600;
}

QLineEdit, QComboBox {
    background-color: #070d1a;
    color: #e6eefc;
    border: 1px solid #1f3359;
    border-radius: 7px;
    padding: 8px 10px;
}

QLineEdit:focus, QComboBox:focus {
    border-color: #06b6d4;
}

QTableWidget {
    background-color: #0d1629;
    color: #e6eefc;
    border: 1px solid #1f3359;
    border-radius: 7px;
    gridline-color: #1f3359;
}

QHeaderView::section {
    background-color: #111d35;
    color: #8fa6cc;
    padding: 7px;
    border: none;
    border-bottom: 1px solid #1f3359;
    font-weight: 600;
}

QCheckBox {
    color: #e6eefc;
    spacing: 8px;
}
"""
