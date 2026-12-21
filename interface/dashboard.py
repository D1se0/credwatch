"""Main window: sidebar navigation + dashboard."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (QButtonGroup, QFrame, QHBoxLayout, QMainWindow, QProgressBar, QPushButton, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget)

from core import APP_NAME, VERSION
from core.logger import get_logger
from core.models import Severity, Status
from interface import dialogs
from interface.components import Card, ScoreGauge, SeverityBar, StatCard, button, label
from interface.icons import icon, nav_icon
from interface.pages import (scrolled, ADPage, AuthPage, CredentialPage, ExposurePage, PasswordPage, Page, ReportsPage, SecurityPage, SettingsPage, SystemPage)
from interface.state import AppState
from interface.styles import C, SEV, score_color

# module key -> (page index to open)
MODULE_PAGE = {"system_info": 1, "credential_audit": 2, "windows_security": 2, "authentication_audit": 3, "password_policy": 4,
               "credential_exposure": 5, "security_config": 6, "active_directory": 7}


class DashboardPage(Page):
    navigate = Signal(int)

    def __init__(self, state: AppState):
        super().__init__(state, "Dashboard", "Credential exposure and Windows security posture at a glance.")
        self.run_btn = button("Run full audit", "primary", "play")
        self.cancel_btn = button("Cancel", "danger", "stop"); self.cancel_btn.hide()
        self.run_btn.clicked.connect(lambda: state.start())
        self.cancel_btn.clicked.connect(state.cancel)
        self.actions.addWidget(self.cancel_btn); self.actions.addWidget(self.run_btn)
        outer, self.root = self.root, QVBoxLayout()          # body goes into a scroll area; header stays fixed
        self.root.setSpacing(14); self.root.setContentsMargins(0, 0, 8, 0)
        self.banner = Card()
        self.banner.setStyleSheet(f"QFrame#card {{ background: #2a1d10; border: 1px solid {C['orange_dim']}; }}")
        self.banner_lbl = label("Running without Administrator rights — Security log, Defender exclusions and policy checks will be limited.", wrap=True)
        self.banner_lbl.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)      # wrap instead of widening the whole page
        bl = QHBoxLayout(); bl.addWidget(self.banner_lbl, 1)
        self.banner.lay.addLayout(bl)
        self.root.addWidget(self.banner)
        if state.demo:
            self.banner.setStyleSheet(f"QFrame#card {{ background: #0f2236; border: 1px solid {C['blue']}; }}")
            self.banner_lbl.setText("DEMO MODE — every value shown is fictitious (company ACME, domain acme.corp). Nothing on this computer is being audited.")
        self.banner.setVisible(state.demo or not state.elevated)
        self.bar = QProgressBar(); self.bar.setRange(0, 100); self.bar.setFixedHeight(5); self.bar.hide()
        self.msg = label("", "muted")
        self.root.addWidget(self.bar); self.root.addWidget(self.msg)

        row = QHBoxLayout(); row.setSpacing(12)
        gc = Card("Security score"); self.gauge = ScoreGauge(); gc.lay.addWidget(self.gauge, 1)
        gc.setToolTip("score = 100 − Σ min(cap, weight × failed findings)\nweights: Critical 20, High 8, Medium 3, Low 1\ncaps: 60 / 40 / 20 / 8")
        gc.setFixedWidth(230)
        self.s_find = StatCard("Open findings"); self.s_crit = StatCard("Critical risks", C["red"])
        self.s_pass = StatCard("Checks passed", C["green"]); self.s_last = StatCard("Last analysis")
        row.addWidget(gc)
        for c in (self.s_find, self.s_crit, self.s_pass, self.s_last):
            row.addWidget(c, 1)
        self.root.addLayout(row)

        rc = Card("Risk distribution"); self.sevbar = SeverityBar(); rc.lay.addWidget(self.sevbar)
        self.root.addWidget(rc)

        bottom = QHBoxLayout(); bottom.setSpacing(12)
        self.mods = Card("Module status"); self.mods.setMinimumHeight(330); self.mod_rows: dict[str, tuple] = {}
        for key, title in state.titles.items():
            row_w = QFrame(); hl = QHBoxLayout(row_w); hl.setContentsMargins(0, 3, 0, 3)
            dot = label("●"); name = label(title); name.setMinimumWidth(190); info = label("not run", "muted")
            go = QPushButton(); go.setIcon(icon("play", C["orange"], 16)); go.setProperty("variant", "tool"); go.setIconSize(QSize(16, 16)); go.setFixedSize(30, 28); go.setToolTip(f"Run {title}")
            go.setCursor(Qt.PointingHandCursor); go.clicked.connect(lambda _=False, k=key: self._run_one(k))
            name.setCursor(Qt.PointingHandCursor); name.mousePressEvent = lambda _e, k=key: self.navigate.emit(MODULE_PAGE.get(k, 0))
            hl.addWidget(dot); hl.addWidget(name); hl.addWidget(info, 1); hl.addWidget(go)
            self.mods.lay.addWidget(row_w); self.mod_rows[key] = (dot, info, go)
        self.mods.lay.addStretch()
        self.top = Card("Top findings"); self.top_list = QVBoxLayout(); self.top_list.setSpacing(8); self.top.lay.addLayout(self.top_list); self.top.lay.addStretch()
        bottom.addWidget(self.mods, 1); bottom.addWidget(self.top, 1)
        self.root.addLayout(bottom, 1)
        body = QWidget(); body.setLayout(self.root)
        outer.addWidget(scrolled(body), 1)
        self.root = outer
        self.refresh()

    def _run_one(self, key: str) -> None:
        extra = {"action": "simulate"} if key == "credential_exposure" else {}
        self.state.start([key], extra)

    def set_running(self, running: bool) -> None:
        self.run_btn.setEnabled(not running); self.cancel_btn.setVisible(running); self.bar.setVisible(running)
        for _, _, go in self.mod_rows.values():
            go.setEnabled(not running)
        if not running:
            self.msg.setText("")

    def on_progress(self, key: str, msg: str, pct: int) -> None:
        self.bar.setValue(pct)
        self.msg.setText(f"{self.state.titles.get(key, key)} — {msg}")
        if key in self.mod_rows and msg == "starting":
            self.mod_rows[key][1].setText("running…")
            self.mod_rows[key][0].setStyleSheet(f"color: {C['orange']};")

    def refresh(self) -> None:
        st = self.state
        sc = st.score()
        self.gauge.set_score(sc.score if sc else None, sc.grade if sc else "")
        if sc:
            issues = sum(sc.counts.values())
            self.s_find.set(str(issues), f"{sc.counts['HIGH']} high · {sc.counts['MEDIUM']} medium · {sc.counts['LOW']} low")
            self.s_crit.set(str(sc.counts["CRITICAL"]), "needs immediate action" if sc.counts["CRITICAL"] else "none detected", C["red"] if sc.counts["CRITICAL"] else C["green"])
            self.s_pass.set(str(sc.passed), f"{sc.errors} check(s) could not run" if sc.errors else "all checks ran")
            self.sevbar.set_counts(sc.counts)
        else:
            for c in (self.s_find, self.s_crit, self.s_pass):
                c.set("–", "run an audit")
            self.sevbar.set_counts({})
        self.s_last.set(st.last_run.strftime("%H:%M") if st.last_run else "never", st.last_run.strftime("%Y-%m-%d") if st.last_run else "")
        for key, (dot, info, go) in self.mod_rows.items():
            r = st.results.get(key)
            if not r:
                if not (st.running and key in st.running_keys):
                    dot.setStyleSheet(f"color: {C['panel3']};"); info.setText("not run")
                continue
            fl = [f for f in r.findings if f.status is Status.FAIL]
            top = max((f.severity.rank for f in fl), default=-1)
            if r.error:
                dot.setStyleSheet(f"color: {C['red']};"); info.setText(f"module error: {r.error[:60]}")
            elif fl:
                col = SEV[[s.value for s in sorted(Severity, key=lambda s: s.rank)][top]]
                dot.setStyleSheet(f"color: {col};"); info.setText(f"{len(fl)} issue(s) · {r.duration_s:.1f}s")
            else:
                has_err = any(f.status is Status.ERROR for f in r.findings)
                dot.setStyleSheet(f"color: {C['yellow'] if has_err else C['green']};")
                info.setText(("partial · " if has_err else "clean · ") + f"{r.duration_s:.1f}s")
        while self.top_list.count():
            w = self.top_list.takeAt(0).widget()
            if w:
                w.deleteLater()
        fails = sorted((f for r in st.results.values() for f in r.findings if f.status is Status.FAIL), key=lambda f: (-f.severity.rank, f.id))[:8]
        if not fails:
            self.top_list.addWidget(label("No open findings." if st.results else "Run an audit to see results.", "muted"))
        for f in fails:
            lb = label(f"<span style='color:{SEV[f.severity.value]}; font-weight:700; font-size:8pt'>{f.severity.value:<8}</span>&nbsp;&nbsp;{f.title}")
            lb.setTextFormat(Qt.RichText); lb.setToolTip(f.description); self.top_list.addWidget(lb)


NAV = [("Dashboard", "dashboard"), ("System Information", "system"), ("Credential Audit", "credentials"), ("Authentication Analysis", "auth"),
       ("Password Policy", "password"), ("Credential Exposure", "exposure"), ("Security Configuration", "security"), ("Active Directory", "ad"), ("Reports", "reports"),
       ("Settings", "settings")]


class MainWindow(QMainWindow):
    def __init__(self, state: AppState | None = None):
        super().__init__()
        self.state = state or AppState()
        self.setWindowTitle(f"{APP_NAME} — Credential & Security Audit" + (" [DEMO — fictitious data]" if self.state.demo else ""))
        self.setWindowIcon(icon("shield", C["orange"], 64))
        self.resize(1380, 880); self.setMinimumSize(1100, 720)
        central = QWidget(); self.setCentralWidget(central)
        h = QHBoxLayout(central); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(0)
        h.addWidget(self._sidebar())
        self.stack = QStackedWidget(); h.addWidget(self.stack, 1)
        self.dash = DashboardPage(self.state)
        self.pages: list[Page] = [self.dash, SystemPage(self.state), CredentialPage(self.state), AuthPage(self.state), PasswordPage(self.state),
                                  ExposurePage(self.state), SecurityPage(self.state), ADPage(self.state), ReportsPage(self.state), SettingsPage(self.state)]
        for p in self.pages:
            self.stack.addWidget(p)
        self.dash.navigate.connect(self.go)
        self.state.changed.connect(self._refresh_all)
        self.state.progress.connect(self._on_progress)
        self.state.running_changed.connect(self._on_running)
        self.state.error.connect(lambda m: dialogs.error(self, "Audit failed", m))
        self.statusBar().showMessage("Demo mode — fictitious data" if self.state.demo else "Ready")
        self.go(0)
        self._refresh_all()

    def _sidebar(self) -> QWidget:
        sb = QFrame(); sb.setObjectName("sidebar"); sb.setFixedWidth(236)
        v = QVBoxLayout(sb); v.setContentsMargins(0, 18, 0, 14); v.setSpacing(2)
        logo = QHBoxLayout(); logo.setContentsMargins(18, 0, 14, 14)
        mark = label(); mark.setPixmap(icon("shield", C["orange"], 34).pixmap(34, 34))
        t = QVBoxLayout(); t.setSpacing(0); t.addWidget(label(APP_NAME, "logoText")); t.addWidget(label("CREDENTIAL AUDIT", "logoSub"))
        logo.addWidget(mark); logo.addLayout(t); logo.addStretch(); v.addLayout(logo)
        self.group = QButtonGroup(self); self.group.setExclusive(True)
        for i, (text, ic) in enumerate(NAV):
            b = QPushButton("  " + text); b.setObjectName("nav"); b.setCheckable(True); b.setIcon(nav_icon(ic)); b.setIconSize(QSize(20, 20))
            b.setCursor(Qt.PointingHandCursor); self.group.addButton(b, i); v.addWidget(b)
            if i == 7:
                v.addSpacing(6)
        self.group.idClicked.connect(self.go)
        v.addStretch()
        self.chip = label("", wrap=True); self.chip.setContentsMargins(18, 0, 14, 0)
        v.addWidget(self.chip); v.addWidget(label(f"v{VERSION} · offline · read-only", "muted")).setContentsMargins(18, 0, 0, 0) if False else None
        ver = label(f"v{VERSION} · offline · read-only", "muted"); ver.setContentsMargins(18, 6, 0, 0); v.addWidget(ver)
        e = self.state.elevated
        self.chip.setText(f"<span style='color:{C['green'] if e else C['yellow']}'>●</span> {'Administrator' if e else 'Standard user'}")
        self.chip.setTextFormat(Qt.RichText)
        return sb

    def go(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        self.group.button(index).setChecked(True)

    def _refresh_all(self) -> None:
        for p in self.pages:
            try:
                p.refresh()
            except Exception:  # noqa: BLE001 - isolate pages: a rendering bug in one must not stop the others updating
                get_logger("ui").exception("page refresh failed: %s", type(p).__name__)

    def _on_progress(self, key: str, msg: str, pct: int) -> None:
        self.dash.on_progress(key, msg, pct)
        self.statusBar().showMessage(f"{self.state.titles.get(key, key)}: {msg} ({pct}%)")

    def _on_running(self, running: bool) -> None:
        for p in self.pages:
            p.set_running(running)
        self.statusBar().showMessage("Audit running…" if running else "Ready")

    def closeEvent(self, e: QCloseEvent) -> None:
        self.state.shutdown()
        super().closeEvent(e)
