"""Reusable widgets: cards, gauge, charts, findings table with filters and detail view."""
from __future__ import annotations

import html

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRectF, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import (QComboBox, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPushButton,
                               QSizePolicy, QSplitter, QTableView, QTextBrowser, QVBoxLayout, QWidget)

from core.models import Finding, Severity, Status
from interface.icons import icon
from interface.styles import C, MONO_FONT, SEV, STATUS, score_color

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def button(text: str, variant: str = "", ico: str | None = None, tip: str = "") -> QPushButton:
    b = QPushButton(text)
    if variant:
        b.setProperty("variant", variant)
    if ico:
        b.setIcon(icon(ico, "#0b0b0d" if variant == "primary" else "#e8e9ec", 18))
    if tip:
        b.setToolTip(tip)
    b.setCursor(Qt.PointingHandCursor)
    return b


def label(text: str = "", name: str = "", wrap: bool = False) -> QLabel:
    lb = QLabel(text)
    if name:
        lb.setObjectName(name)
    lb.setWordWrap(wrap)
    return lb


class Card(QFrame):
    def __init__(self, title: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("card")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(16, 14, 16, 14)
        self.lay.setSpacing(8)
        if title:
            self.lay.addWidget(label(title.upper(), "cardTitle"))


class StatCard(Card):
    def __init__(self, title: str, accent: str = C["text"], parent: QWidget | None = None):
        super().__init__(title, parent)
        self.value = label("–", "bigValue")
        self.sub = label("", "muted", True)
        self.sub.setMinimumWidth(10)
        self.setMinimumWidth(120)
        self.accent = accent
        self.value.setStyleSheet(f"color: {accent};")
        self.lay.addWidget(self.value)
        self.lay.addWidget(self.sub)
        self.lay.addStretch()

    def set(self, value: str, sub: str = "", color: str | None = None) -> None:
        self.value.setText(value)
        self.sub.setText(sub)
        self.value.setStyleSheet(f"color: {color or self.accent};")


class ScoreGauge(QWidget):
    """270° ring gauge with the global score in the middle."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.score: int | None = None
        self.grade = ""
        self.setMinimumSize(170, 170)

    def set_score(self, score: int | None, grade: str = "") -> None:
        self.score, self.grade = score, grade
        self.update()

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        side = min(self.width(), self.height()) - 18
        rect = QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        pen = QPen(QColor(C["panel3"]), 12, Qt.SolidLine, Qt.RoundCap)
        p.setPen(pen)
        p.drawArc(rect, 225 * 16, -270 * 16)
        if self.score is not None:
            pen.setColor(QColor(score_color(self.score)))
            p.setPen(pen)
            p.drawArc(rect, 225 * 16, int(-270 * 16 * self.score / 100))
        f = QFont(self.font()); f.setPointSize(30); f.setBold(True)
        p.setFont(f); p.setPen(QColor(C["text"] if self.score is not None else C["muted"]))
        p.drawText(rect.adjusted(0, -10, 0, -10), Qt.AlignCenter, "–" if self.score is None else str(self.score))
        f.setPointSize(9); f.setBold(False); p.setFont(f); p.setPen(QColor(C["muted"]))
        p.drawText(rect.adjusted(0, 52, 0, 52), Qt.AlignCenter, (self.grade or "NOT RUN").upper())


class SeverityBar(QWidget):
    """Stacked horizontal bar of failed findings per severity, with legend."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.counts = {k: 0 for k in SEV_ORDER}
        self.setMinimumHeight(54)

    def set_counts(self, counts: dict) -> None:
        self.counts = {k: int(counts.get(k, 0)) for k in SEV_ORDER}
        self.update()

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        total = sum(self.counts.values())
        bar = QRectF(0, 4, self.width(), 14)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(C["panel3"]))
        p.drawRoundedRect(bar, 7, 7)
        if total:
            x = 0.0
            for k in SEV_ORDER:
                w = self.width() * self.counts[k] / total
                if w:
                    p.setBrush(QColor(SEV[k]))
                    p.drawRoundedRect(QRectF(x, 4, max(w - 2, 3), 14), 4, 4)
                    x += w
        f = QFont(self.font()); f.setPointSize(9); p.setFont(f)
        x = 0
        for k in SEV_ORDER:
            p.setBrush(QColor(SEV[k])); p.setPen(Qt.NoPen)
            p.drawEllipse(QRectF(x, 31, 9, 9))
            p.setPen(QColor(C["muted"]))
            txt = f"{k.title()} {self.counts[k]}"
            p.drawText(QRectF(x + 14, 26, 110, 20), Qt.AlignVCenter | Qt.AlignLeft, txt)
            x += 14 + p.fontMetrics().horizontalAdvance(txt) + 18


class BarChart(QWidget):
    """Simple vertical bar chart (e.g. logons per hour)."""

    def __init__(self, color: str = C["orange"], parent: QWidget | None = None):
        super().__init__(parent)
        self.data: list[tuple[str, int]] = []
        self.color = color
        self.setMinimumHeight(150)

    def set_data(self, data: list[tuple[str, int]]) -> None:
        self.data = data
        self.update()

    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        if not self.data:
            p.setPen(QColor(C["muted"])); p.drawText(self.rect(), Qt.AlignCenter, "No data"); return
        mx = max(v for _, v in self.data) or 1
        n = len(self.data)
        left, bottom, top = 6, 20, 14
        gw = (self.width() - left * 2) / n
        h = self.height() - bottom - top
        f = QFont(self.font()); f.setPointSize(7); p.setFont(f)
        for i, (lab, v) in enumerate(self.data):
            bh = h * v / mx
            r = QRectF(left + i * gw + gw * 0.18, top + h - bh, gw * 0.64, max(bh, 1.5 if v else 0))
            g = QLinearGradient(r.topLeft(), r.bottomLeft())
            g.setColorAt(0, QColor(self.color)); g.setColorAt(1, QColor(C["orange_dim"]))
            p.setPen(Qt.NoPen); p.setBrush(QBrush(g)); p.drawRoundedRect(r, 2, 2)
            if v and gw > 22:
                p.setPen(QColor(C["text"])); p.drawText(QRectF(left + i * gw, r.top() - 14, gw, 12), Qt.AlignCenter, str(v))
            p.setPen(QColor(C["muted"]))
            if n <= 12 or i % 2 == 0:
                p.drawText(QRectF(left + i * gw, self.height() - bottom + 3, gw, 14), Qt.AlignCenter, lab)


class RankList(Card):
    """Top-N list with proportional bars (failed logons by user / IP)."""

    def __init__(self, title: str, color: str = C["red"], parent: QWidget | None = None):
        super().__init__(title, parent)
        self.color = color
        self.body = QVBoxLayout()
        self.body.setSpacing(6)
        self.lay.addLayout(self.body)
        self.lay.addStretch()

    def set_items(self, items: dict, empty: str = "None") -> None:
        while self.body.count():
            w = self.body.takeAt(0).widget()
            if w:
                w.deleteLater()
        if not items:
            self.body.addWidget(label(empty, "muted"))
            return
        mx = max(items.values()) or 1
        for name, v in list(items.items())[:6]:
            row = QWidget(); rl = QVBoxLayout(row); rl.setContentsMargins(0, 0, 0, 0); rl.setSpacing(2)
            top = QHBoxLayout(); top.addWidget(label(str(name or "-"))); top.addStretch(); top.addWidget(label(str(v), "muted"))
            rl.addLayout(top)
            bar = QFrame(); bar.setFixedHeight(4)
            bar.setStyleSheet(f"background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 {self.color}, stop:{v / mx:.3f} {self.color}, "
                              f"stop:{min(v / mx + 0.001, 1):.3f} {C['panel3']}, stop:1 {C['panel3']}); border-radius: 2px;")
            rl.addWidget(bar)
            self.body.addWidget(row)


class KVCard(Card):
    """Key/value card; value color can express state ('ok', 'bad', 'warn')."""
    COLORS = {"ok": C["green"], "bad": C["red"], "warn": C["yellow"], "": C["text"]}

    def __init__(self, title: str, parent: QWidget | None = None):
        super().__init__(title, parent)
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(18); self.grid.setVerticalSpacing(7)
        self.grid.setColumnStretch(1, 1)
        self.lay.addLayout(self.grid)
        self.lay.addStretch()

    def set_rows(self, rows: list[tuple]) -> None:
        while self.grid.count():
            w = self.grid.takeAt(0).widget()
            if w:
                w.deleteLater()
        for i, row in enumerate(rows):
            k, v = row[0], row[1]
            state = row[2] if len(row) > 2 else ""
            kl = label(str(k), "muted")
            v = "Yes" if v is True else "No" if v is False else v
            vl = label("–" if v in (None, "") else str(v), wrap=True)
            vl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            vl.setStyleSheet(f"color: {self.COLORS.get(state, C['text'])};")
            kl.setAlignment(Qt.AlignTop | Qt.AlignLeft)
            self.grid.addWidget(kl, i, 0); self.grid.addWidget(vl, i, 1)


def badge_html(text: str, color: str) -> str:
    return (f"<span style='background:{color}33; color:{color}; padding:2px 8px; border-radius:4px; "
            f"font-weight:700; font-size:8pt; letter-spacing:1px;'>&nbsp;{html.escape(text)}&nbsp;</span>")


# ---------------------------------------------------------------- findings table
_STATUS_RANK = {"FAIL": 0, "ERROR": 1, "INFO": 2, "PASS": 3}
COLS = ["SEVERITY", "ID", "FINDING", "STATUS"]


class FindingsModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows: list[Finding] = []

    def set_findings(self, findings: list[Finding]) -> None:
        self.beginResetModel()
        self.rows = sorted(findings, key=lambda f: (_STATUS_RANK[f.status.value], -f.severity.rank, f.id))
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(COLS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return COLS[section]

    def data(self, index, role=Qt.DisplayRole):
        f = self.rows[index.row()]
        col = index.column()
        if role == Qt.DisplayRole:
            sev = ("ERROR" if f.status is Status.ERROR else f.severity.value if f.severity is not Severity.INFO and f.status is not Status.PASS else "—")
            return [sev, f.id, f.title, f.status.value][col]
        if role == Qt.ForegroundRole:
            if col == 0 and f.status is Status.FAIL:
                return QColor(SEV[f.severity.value])
            if col == 0 and f.status is Status.INFO and f.severity is not Severity.INFO:
                return QColor(SEV[f.severity.value]).darker(160)      # simulated / potential severity, not scored
            if col == 0 and f.status is Status.ERROR:
                return QColor(STATUS["ERROR"])
            if col == 3:
                return QColor(STATUS[f.status.value])
            if col == 1:
                return QColor(C["muted"])
        if role == Qt.FontRole and col in (0, 3):
            ft = QFont(); ft.setBold(True); ft.setPointSize(8); return ft
        if role == Qt.UserRole:
            return f


class _Proxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.sev = "ALL"; self.status = "ALL"; self.text = ""

    def filterAcceptsRow(self, row, parent) -> bool:
        f: Finding = self.sourceModel().rows[row]
        if self.status == "ISSUES" and f.status not in (Status.FAIL, Status.ERROR):
            return False
        if self.status not in ("ALL", "ISSUES") and f.status.value != self.status:
            return False
        if self.sev != "ALL" and f.severity.value != self.sev:
            return False
        if self.text:
            t = self.text.lower()
            return t in f.title.lower() or t in f.id.lower() or t in f.description.lower() or any(t in e.lower() for e in f.evidence)
        return True


def finding_html(f: Finding) -> str:
    sev_c, st_c = SEV[f.severity.value], STATUS[f.status.value]
    def sec(t: str, body: str) -> str:
        return (f"<p style='margin:14px 0 2px 0; color:{C['muted']}; font-size:8pt; letter-spacing:1px;'><b>{t}</b></p>{body}") if body else ""
    ev = "".join(f"<div style='font-family:{MONO_FONT}; font-size:9pt; color:#cfd2d8; padding:1px 0;'>{html.escape(e)}</div>" for e in f.evidence)
    return (f"<div style='font-size:13pt; font-weight:700;'>{html.escape(f.title)}</div>"
            f"<p style='margin:6px 0;'>{badge_html(f.severity.value, sev_c)} {badge_html(f.status.value, st_c)} "
            f"<span style='color:{C['muted']}'>{html.escape(f.id)} · {html.escape(f.module)}</span></p>"
            f"<p style='margin-top:10px;'>{html.escape(f.description)}</p>"
            + sec("EVIDENCE (REDACTED)", ev)
            + sec("POTENTIAL IMPACT", f"<div>{html.escape(f.impact)}</div>" if f.impact else "")
            + sec("RECOMMENDATION", f"<div style='color:{C['green']}'>{html.escape(f.recommendation)}</div>" if f.recommendation else "")
            + sec("REFERENCE", f"<div style='color:{C['orange']}'>{html.escape(f.reference)}</div>" if f.reference else ""))


class FindingsPanel(QWidget):
    """Filter bar + sortable table + detail pane."""
    selected = Signal(object)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.model = FindingsModel(self)
        self.proxy = _Proxy(self)
        self.proxy.setSourceModel(self.model)
        lay = QVBoxLayout(self); lay.setContentsMargins(0, 0, 0, 0); lay.setSpacing(10)
        bar = QHBoxLayout(); bar.setSpacing(8)
        self.search = QLineEdit(); self.search.setPlaceholderText("Search findings, evidence…"); self.search.setClearButtonEnabled(True)
        self.status = QComboBox(); self.status.addItems(["All results", "Issues only", "Passed", "Info", "Errors"])
        self.sev = QComboBox(); self.sev.addItems(["All severities", *[s.title() for s in SEV_ORDER]])
        self.count = label("", "muted")
        for w in (self.search, self.status, self.sev):
            bar.addWidget(w)
        bar.setStretch(0, 1); bar.addWidget(self.count)
        lay.addLayout(bar)
        split = QSplitter(Qt.Horizontal); split.setChildrenCollapsible(False)
        self.table = QTableView(); self.table.setModel(self.proxy)
        self.table.setSelectionBehavior(QTableView.SelectRows); self.table.setSelectionMode(QTableView.SingleSelection)
        self.table.setAlternatingRowColors(True); self.table.setShowGrid(False); self.table.setWordWrap(False)
        self.table.verticalHeader().setVisible(False); self.table.verticalHeader().setDefaultSectionSize(34)
        h = self.table.horizontalHeader(); h.setStretchLastSection(False)
        h.setSectionResizeMode(2, QHeaderView.Stretch)
        for c, w in ((0, 84), (1, 120), (3, 70)):
            h.setSectionResizeMode(c, QHeaderView.Fixed); self.table.setColumnWidth(c, w)
        self.detail = QTextBrowser(); self.detail.setOpenLinks(False)
        self.detail.setHtml(f"<p style='color:{C['muted']}'>Select a finding to see evidence, impact and remediation.</p>")
        split.addWidget(self.table); split.addWidget(self.detail); split.setStretchFactor(0, 3); split.setStretchFactor(1, 2)
        lay.addWidget(split, 1)
        self.search.textChanged.connect(self._filters)
        self.status.currentIndexChanged.connect(self._filters)
        self.sev.currentIndexChanged.connect(self._filters)
        self.table.selectionModel().currentRowChanged.connect(self._on_row)

    def set_findings(self, findings: list[Finding]) -> None:
        self.model.set_findings(findings)
        self._filters()

    def _filters(self) -> None:
        begin = getattr(self.proxy, "beginFilterChange", None)       # Qt >= 6.9; invalidateFilter is deprecated
        if begin:
            begin()
        self.proxy.status = ["ALL", "ISSUES", "PASS", "INFO", "ERROR"][self.status.currentIndex()]
        self.proxy.sev = "ALL" if self.sev.currentIndex() == 0 else SEV_ORDER[self.sev.currentIndex() - 1]
        self.proxy.text = self.search.text().strip()
        if begin:
            self.proxy.endFilterChange()
        else:
            self.proxy.invalidateFilter()
        self.count.setText(f"{self.proxy.rowCount()} / {self.model.rowCount()}")
        if self.proxy.rowCount() and not self.table.currentIndex().isValid():
            self.table.selectRow(0)
        elif not self.proxy.rowCount():
            self.detail.setHtml(f"<p style='color:{C['muted']}'>No findings match the current filters.</p>")

    def _on_row(self, cur: QModelIndex, _prev) -> None:
        if cur.isValid():
            f = self.proxy.data(cur, Qt.UserRole)
            self.detail.setHtml(finding_html(f))
            self.selected.emit(f)
