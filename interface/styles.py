"""Visual identity: black / dark grey / orange, green for success."""
from __future__ import annotations

import sys

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

C = {
    "bg": "#0b0b0d", "panel": "#141518", "panel2": "#1b1d21", "panel3": "#23262b", "border": "#2b2e34",
    "text": "#e8e9ec", "muted": "#8d929b", "orange": "#ff7a1a", "orange_dim": "#b85410", "orange_hi": "#ff9340",
    "green": "#3ddc84", "red": "#ff4d4f", "yellow": "#f5c542", "blue": "#4da3ff",
}
SEV = {"CRITICAL": "#ff3b4e", "HIGH": "#ff7a1a", "MEDIUM": "#f5c542", "LOW": "#4da3ff", "INFO": "#8d929b"}
STATUS = {"FAIL": "#ff4d4f", "PASS": "#3ddc84", "ERROR": "#f5c542", "INFO": "#8d929b"}

UI_FONT = "Segoe UI" if sys.platform == "win32" else "Sans Serif"
MONO_FONT = "Cascadia Mono, Consolas, monospace" if sys.platform == "win32" else "monospace"


def score_color(score: int) -> str:
    return C["green"] if score >= 75 else C["orange"] if score >= 50 else C["red"]


def build_qss() -> str:
    c = C
    return f"""
* {{ font-family: "{UI_FONT}"; font-size: 10pt; color: {c['text']}; }}
QMainWindow, QDialog, QStackedWidget, #page {{ background: {c['bg']}; }}
QToolTip {{ background: {c['panel3']}; color: {c['text']}; border: 1px solid {c['orange_dim']}; padding: 4px 6px; }}
#sidebar {{ background: {c['panel']}; border-right: 1px solid {c['border']}; }}
#logoText {{ font-size: 15pt; font-weight: 700; letter-spacing: 3px; color: {c['text']}; }}
#logoSub {{ color: {c['muted']}; font-size: 8pt; letter-spacing: 1px; }}
QPushButton#nav {{ text-align: left; padding: 10px 14px; border: none; border-left: 3px solid transparent;
    background: transparent; color: {c['muted']}; font-size: 10pt; }}
QPushButton#nav:hover {{ background: {c['panel2']}; color: {c['text']}; }}
QPushButton#nav:checked {{ background: {c['panel2']}; color: {c['orange']}; border-left: 3px solid {c['orange']}; font-weight: 600; }}
#title {{ font-size: 20pt; font-weight: 700; }}
#subtitle {{ color: {c['muted']}; }}
#sectionTitle {{ font-size: 11pt; font-weight: 600; color: {c['text']}; }}
#muted {{ color: {c['muted']}; }}
QFrame#card {{ background: {c['panel']}; border: 1px solid {c['border']}; border-radius: 8px; }}
QFrame#card:hover {{ border-color: {c['panel3']}; }}
QLabel#cardTitle {{ color: {c['muted']}; font-size: 8.5pt; letter-spacing: 1px; font-weight: 600; }}
QLabel#bigValue {{ font-size: 22pt; font-weight: 700; }}
QPushButton {{ background: {c['panel3']}; border: 1px solid {c['border']}; border-radius: 6px; padding: 7px 16px; }}
QPushButton:hover {{ border-color: {c['orange_dim']}; background: {c['panel2']}; }}
QPushButton:pressed {{ background: {c['panel']}; }}
QPushButton:disabled {{ color: {c['muted']}; background: {c['panel']}; border-color: {c['panel3']}; }}
QPushButton[variant="primary"] {{ background: {c['orange']}; border: 1px solid {c['orange']}; color: #0b0b0d; font-weight: 700; }}
QPushButton[variant="primary"]:hover {{ background: {c['orange_hi']}; }}
QPushButton[variant="primary"]:disabled {{ background: {c['orange_dim']}; color: #2a1706; border-color: {c['orange_dim']}; }}
QPushButton[variant="tool"] {{ padding: 0; }}
QPushButton[variant="danger"] {{ border-color: #5a2527; color: {c['red']}; }}
QPushButton[variant="danger"]:hover {{ background: #2a1517; border-color: {c['red']}; }}
QLineEdit, QComboBox, QSpinBox, QListWidget {{ background: {c['panel2']}; border: 1px solid {c['border']}; border-radius: 6px; padding: 6px 8px;
    selection-background-color: {c['orange_dim']}; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {c['orange']}; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{ background: {c['panel2']}; border: 1px solid {c['border']}; selection-background-color: {c['orange_dim']}; outline: 0; }}
QTableView {{ background: {c['panel']}; alternate-background-color: {c['panel2']}; border: 1px solid {c['border']}; border-radius: 8px;
    gridline-color: transparent; selection-background-color: #3a2410; selection-color: {c['text']}; outline: 0; }}
QTableView::item {{ padding: 4px 8px; border: none; }}
QHeaderView::section {{ background: {c['panel2']}; color: {c['muted']}; border: none; border-bottom: 1px solid {c['border']};
    padding: 8px; font-size: 8.5pt; font-weight: 600; letter-spacing: 1px; }}
QTextBrowser {{ background: {c['panel']}; border: 1px solid {c['border']}; border-radius: 8px; padding: 6px; }}
QProgressBar {{ background: {c['panel2']}; border: none; border-radius: 3px; height: 6px; text-align: center; color: transparent; }}
QProgressBar::chunk {{ background: {c['orange']}; border-radius: 3px; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: {c['panel3']}; border-radius: 5px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {c['orange_dim']}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; }}
QScrollBar::handle:horizontal {{ background: {c['panel3']}; border-radius: 5px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollArea {{ border: none; background: transparent; }}
#scrollBody {{ background: transparent; }}
QStatusBar {{ background: {c['panel']}; border-top: 1px solid {c['border']}; color: {c['muted']}; }}
QSpinBox {{ padding-right: 6px; }}
QCheckBox {{ spacing: 8px; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid {c['border']}; border-radius: 4px; background: {c['panel2']}; }}
QCheckBox::indicator:checked {{ background: {c['orange']}; border-color: {c['orange']}; }}
QMessageBox {{ background: {c['panel']}; }}
"""


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    pal = QPalette()
    for role, key in ((QPalette.Window, "bg"), (QPalette.Base, "panel"), (QPalette.AlternateBase, "panel2"),
                      (QPalette.Button, "panel3"), (QPalette.ToolTipBase, "panel3")):
        pal.setColor(role, QColor(C[key]))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText, QPalette.ToolTipText):
        pal.setColor(role, QColor(C["text"]))
    pal.setColor(QPalette.Highlight, QColor(C["orange_dim"]))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    app.setPalette(pal)
    f = QFont(UI_FONT.split(",")[0], 10)
    app.setFont(f)
    app.setStyleSheet(build_qss())
