"""Dialog helpers (consistent wording, no raw tracebacks to the user)."""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QMessageBox, QWidget

from core import APP_NAME, VERSION


def confirm(parent: QWidget, title: str, text: str, ok: str = "Continue") -> bool:
    box = QMessageBox(QMessageBox.Question, title, text, QMessageBox.NoButton, parent)
    yes = box.addButton(ok, QMessageBox.AcceptRole)
    box.addButton("Cancel", QMessageBox.RejectRole)
    box.exec()
    return box.clickedButton() is yes


def info(parent: QWidget, title: str, text: str) -> None:
    QMessageBox.information(parent, title, text)


def error(parent: QWidget, title: str, text: str) -> None:
    QMessageBox.critical(parent, title, text)


def about(parent: QWidget) -> None:
    QMessageBox.about(parent, f"About {APP_NAME}",
                      f"<h3>{APP_NAME} {VERSION}</h3><p>Windows credential exposure and security configuration auditor.</p>"
                      "<p>Read-only, offline, no telemetry. Secrets are never stored or exported; findings carry redacted evidence only.</p>"
                      "<p>For authorized security assessments, labs and training.</p>")


def choose_export_path(parent: QWidget, ext: str) -> str | None:
    docs = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Documents"
    default = str((docs if docs.is_dir() else Path.home()) / f"credwatch_{datetime.now():%Y%m%d_%H%M%S}{ext}")
    path, _ = QFileDialog.getSaveFileName(parent, "Export report", default, f"{ext.upper()[1:]} files (*{ext})")
    return path or None


def choose_json(parent: QWidget, title: str = "Select a CREDWATCH JSON report") -> str | None:
    path, _ = QFileDialog.getOpenFileName(parent, title, str(Path.home()), "JSON reports (*.json)")
    return path or None


def details(parent: QWidget, title: str, text: str, long_text: str) -> None:
    box = QMessageBox(QMessageBox.Information, title, text, QMessageBox.Ok, parent)
    box.setDetailedText(long_text)
    box.exec()


def choose_dir(parent: QWidget, title: str) -> str | None:
    d = QFileDialog.getExistingDirectory(parent, title)
    return d or None
