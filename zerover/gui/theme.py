"""Dark theme in the colours of the 0ver icon."""
from PyQt6 import QtGui, QtWidgets

BG = "#0d1722"
PANEL = "#14212f"
PANEL_HI = "#1a2b3d"
BORDER = "#243b52"
TEXT = "#e8eef4"
MUTED = "#8ea2b6"
TEAL = "#2ec4b6"
TEAL_DARK = "#1f9e92"
AMBER = "#f4a261"
RED = "#e63946"
RED_DARK = "#b92d38"
BLUE = "#4c9aff"

# Sector map
CELL_PENDING = "#1b2c3e"
CELL_ZERO = "#1b5753"
CELL_DATA = AMBER
CELL_UNREADABLE = RED
CELL_WIPED = BLUE
CELL_VERIFIED = TEAL

LEVEL_COLORS = {"ok": TEAL, "data": AMBER, "warn": AMBER, "bad": RED}

STYLESHEET = f"""
* {{ font-family: "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif; font-size: 10pt; }}
QMainWindow, QDialog {{ background: {BG}; }}
QWidget {{ color: {TEXT}; }}
QLabel {{ background: transparent; }}
QLabel#muted, QLabel[muted="true"] {{ color: {MUTED}; }}
QLabel#h1 {{ font-size: 15pt; font-weight: 600; }}
QLabel#h2 {{ font-size: 11pt; font-weight: 600; }}
QFrame#header {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #10202f, stop:1 #163448);
    border-bottom: 1px solid {BORDER};
}}
QLabel#appName {{ font-size: 18pt; font-weight: 700; letter-spacing: 1px; }}
QFrame#panel, QFrame#card {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 12px; }}
QFrame#card:hover {{ background: {PANEL_HI}; border-color: #2f4f6c; }}
QFrame#card[selected="true"] {{ background: {PANEL_HI}; border: 2px solid {TEAL}; }}
QFrame#tile {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 10px; }}
QLabel#tileValue {{ font-size: 15pt; font-weight: 600; }}
QLabel#tileLabel {{ color: {MUTED}; font-size: 8.5pt; text-transform: uppercase; }}
QLabel#pill {{ border-radius: 9px; padding: 1px 9px; font-size: 8.5pt; font-weight: 600;
    background: {BORDER}; color: {TEXT}; }}
QLabel#pill[kind="danger"] {{ background: #4a1d24; color: #ff8a93; }}
QLabel#pill[kind="muted"] {{ background: #26313c; color: {MUTED}; }}
QLabel#pill[kind="accent"] {{ background: #123f3c; color: {TEAL}; }}
QFrame#banner {{ border-radius: 10px; border: 1px solid {BORDER}; background: {PANEL}; }}
QPushButton {{
    background: {PANEL_HI}; color: {TEXT}; border: 1px solid {BORDER}; border-radius: 8px;
    padding: 7px 16px; font-weight: 600;
}}
QPushButton:hover {{ background: #22384e; border-color: #35597a; }}
QPushButton:disabled {{ color: #5b6f82; background: {PANEL}; border-color: {PANEL_HI}; }}
QPushButton#primary {{ background: {TEAL}; color: #062420; border: none; font-size: 11pt; padding: 10px 26px; }}
QPushButton#primary:hover {{ background: #45d6c8; }}
QPushButton#primary:disabled {{ background: #1d3d3b; color: #4d7470; }}
QPushButton#danger {{ background: {RED}; color: white; border: none; padding: 9px 22px; }}
QPushButton#danger:hover {{ background: #f0505c; }}
QPushButton#danger:disabled {{ background: #3a2026; color: #8a5a60; }}
QPushButton#segment {{ border-radius: 0; padding: 6px 14px; }}
QPushButton#segment:checked {{ background: #123f3c; color: {TEAL}; border-color: {TEAL_DARK}; }}
QPushButton#round {{ border-radius: 15px; padding: 0; min-width: 30px; max-width: 30px;
    min-height: 30px; max-height: 30px; font-weight: 700; }}
QComboBox, QLineEdit {{
    background: {BG}; border: 1px solid {BORDER}; border-radius: 7px; padding: 6px 9px;
    selection-background-color: {TEAL_DARK};
}}
QLineEdit:focus {{ border-color: {TEAL}; }}
QLineEdit[readOnly="true"] {{ color: {MUTED}; }}
QComboBox QAbstractItemView {{ background: {PANEL}; border: 1px solid {BORDER}; selection-background-color: {TEAL_DARK}; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QProgressBar {{ background: {PANEL_HI}; border: none; border-radius: 3px; max-height: 6px; }}
QProgressBar::chunk {{ border-radius: 3px; background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
    stop:0 {TEAL_DARK}, stop:1 {TEAL}); }}
QPlainTextEdit {{ background: #0a121b; border: 1px solid {BORDER}; border-radius: 8px;
    font-family: "Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace; font-size: 9pt; color: #b8c7d6; padding: 4px; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 4px; min-height: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
QToolTip {{ background: {PANEL_HI}; color: {TEXT}; border: 1px solid {BORDER}; padding: 4px; }}
QMessageBox {{ background: {BG}; }}
"""


def apply(app: QtWidgets.QApplication) -> None:
    app.setStyle("Fusion")
    palette = app.palette()
    roles = QtGui.QPalette.ColorRole
    for role, color in ((roles.Window, BG), (roles.WindowText, TEXT), (roles.Base, BG),
                        (roles.AlternateBase, PANEL), (roles.Text, TEXT), (roles.Button, PANEL_HI),
                        (roles.ButtonText, TEXT), (roles.Highlight, TEAL_DARK),
                        (roles.HighlightedText, "#ffffff"), (roles.ToolTipBase, PANEL_HI),
                        (roles.ToolTipText, TEXT), (roles.PlaceholderText, MUTED)):
        palette.setColor(role, QtGui.QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLESHEET)


def repolish(widget):
    widget.style().unpolish(widget)
    widget.style().polish(widget)
