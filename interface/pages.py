"""The nine application sections."""
from __future__ import annotations

import json
import os
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFrame, QGridLayout, QHBoxLayout, QLineEdit, QListWidget, QProgressBar, QScrollArea,
                               QSpinBox, QVBoxLayout, QWidget)

from core import APP_NAME, VERSION, compare, mitre, report_manager
from core import settings as cfg
from core.logger import log_dir
from core.models import Finding, ModuleResult, Severity, Status
from core.permissions import relaunch_as_admin
from core.risk_analyzer import compute_score
from interface import dialogs
from interface.components import (BarChart, Card, FindingsPanel, KVCard, RankList, ScoreGauge, SeverityBar, StatCard, button, label)
from interface.state import AppState
from interface.styles import C, SEV


class Page(QWidget):
    """Title bar + body. Subclasses implement ``refresh``."""

    def __init__(self, state: AppState, title: str, subtitle: str):
        super().__init__()
        self.setObjectName("page")
        self.state = state
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(28, 22, 28, 18)
        self.root.setSpacing(14)
        head = QHBoxLayout()
        tl = QVBoxLayout(); tl.setSpacing(2)
        tl.addWidget(label(title, "title")); tl.addWidget(label(subtitle, "subtitle", True))
        head.addLayout(tl, 1)
        self.actions = QHBoxLayout(); self.actions.setSpacing(8)
        head.addLayout(self.actions)
        self.root.addLayout(head)

    def refresh(self) -> None:  # pragma: no cover - overridden
        pass

    def set_running(self, running: bool) -> None:
        pass


def scrolled(widget: QWidget) -> QScrollArea:
    sa = QScrollArea(); sa.setWidgetResizable(True); sa.setFrameShape(QFrame.NoFrame)
    sa.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    widget.setObjectName("scrollBody")
    sa.setWidget(widget)
    return sa


# ------------------------------------------------------------------ generic module page
class ModulePage(Page):
    keys: list[str] = []
    run_label = "Run analysis"

    def __init__(self, state: AppState, title: str, subtitle: str):
        super().__init__(state, title, subtitle)
        self.run_btn = button(self.run_label, "primary", "play")
        self.run_btn.clicked.connect(self.run)
        self.actions.addWidget(self.run_btn)
        self.progress = QProgressBar(); self.progress.setRange(0, 0); self.progress.setFixedHeight(4); self.progress.hide()
        self.root.addWidget(self.progress)
        self.top = QVBoxLayout(); self.top.setSpacing(12)
        self.root.addLayout(self.top)
        self.status = label("", "muted")
        self.root.addWidget(self.status)
        self.panel = FindingsPanel()
        self.root.addWidget(self.panel, 1)
        self.panel.setMinimumHeight(260)

    def extra_options(self) -> dict:
        return {}

    def run(self) -> None:
        self.state.start(self.keys, self.extra_options())

    def set_running(self, running: bool) -> None:
        busy = running and any(k in self.state.running_keys for k in self.keys)
        self.run_btn.setEnabled(not running)
        self.progress.setVisible(busy)

    def results(self) -> list[ModuleResult]:
        return [self.state.results[k] for k in self.keys if k in self.state.results]

    def refresh(self) -> None:
        rs = self.results()
        self.panel.set_findings([f for r in rs for f in r.findings])
        if not rs:
            self.status.setText("Not analyzed yet. Press “" + self.run_label + "”.")
        else:
            fl = sum(f.status is Status.FAIL for r in rs for f in r.findings)
            errs = [r.error for r in rs if r.error]
            dur = sum(r.duration_s for r in rs)
            self.status.setText(f"{sum(len(r.findings) for r in rs)} results · {fl} issues · {dur:.1f} s"
                                + (f" · module error: {errs[0]}" if errs else ""))
        self.render(rs)

    def render(self, results: list[ModuleResult]) -> None:
        pass

    @staticmethod
    def clear(layout: QVBoxLayout) -> None:
        while layout.count():
            it = layout.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
            elif it.layout():
                ModulePage.clear(it.layout())


# ------------------------------------------------------------------ system information
class SystemPage(Page):
    def __init__(self, state: AppState):
        super().__init__(state, "System Information", "Host, privileges, network and baseline protections (read-only inventory).")
        self.btn = button("Refresh", "primary", "refresh")
        self.btn.clicked.connect(lambda: state.start(["system_info"]))
        self.actions.addWidget(self.btn)
        body = QWidget(); self.grid = QGridLayout(body); self.grid.setSpacing(14)
        self.cards = {n: KVCard(n) for n in ("Operating system", "Hardware", "User & privileges", "UAC", "Firewall", "Windows Defender")}
        self.net = KVCard("Network interfaces"); self.priv = KVCard("Token privileges")
        for i, c in enumerate(self.cards.values()):
            self.grid.addWidget(c, i // 2, i % 2)
        self.grid.addWidget(self.net, 3, 0); self.grid.addWidget(self.priv, 3, 1)
        self.grid.setColumnStretch(0, 1); self.grid.setColumnStretch(1, 1)
        self.empty = label("No data yet. Press Refresh.", "muted")
        self.root.addWidget(self.empty)
        self.root.addWidget(scrolled(body), 1)

    def set_running(self, running: bool) -> None:
        self.btn.setEnabled(not running)

    def refresh(self) -> None:
        r = self.state.results.get("system_info")
        self.empty.setVisible(not r)
        if not r:
            return
        d = r.data
        w, m, u, uac = d.get("windows", {}), d.get("memory", {}), d.get("user", {}), d.get("uac", {})
        ok = lambda b: "ok" if b else "bad"  # noqa: E731
        role = d.get("role") or {}
        role_txt = {"domain_controller": "Domain controller", "server": "Server", "workstation": "Workstation"}.get(role.get("role"), "–")
        self.cards["Operating system"].set_rows([("Computer", d.get("hostname")), ("Role", role_txt + (f" · {role.get('dns_domain')}" if role.get("domain_joined") and role.get("dns_domain") else " · not domain-joined" if role else "")),
                                                 ("Windows", w.get("product")),
            ("Version", f"{w.get('display_version')} (build {w.get('build')}.{w.get('ubr')})"), ("Edition", w.get("edition")),
            ("Architecture", d.get("architecture"))])
        self.cards["Hardware"].set_rows([("Processor", d.get("processor")), ("Logical CPUs", d.get("cpu_count")),
            ("Memory", f"{m.get('total_mb', 0) / 1024:.1f} GB total · {m.get('available_mb', 0) / 1024:.1f} GB free ({m.get('load_percent')}% used)")])
        self.cards["User & privileges"].set_rows([("User", f"{u.get('domain')}\\{u.get('name')}"), ("SID", u.get("sid")),
            ("Elevated", "Yes (Administrator)" if d.get("is_admin") else "No (standard rights)", "ok" if d.get("is_admin") else "warn")])
        self.cards["UAC"].set_rows([("UAC enabled", "Yes" if uac.get("enabled") else "No", ok(uac.get("enabled"))),
            ("Admin prompt", uac.get("admin_prompt_text")), ("Secure desktop", {1: "Yes", 0: "No"}.get(uac.get("secure_desktop"), "default"))])
        fw = d.get("firewall", {})
        self.cards["Firewall"].set_rows([(k.title() + " profile", {True: "Enabled", False: "DISABLED", None: "unknown"}[v],
                                          "ok" if v else "bad") for k, v in fw.items()])
        df = d.get("defender", {})
        self.cards["Windows Defender"].set_rows([("Real-time protection", df.get("RealTimeProtectionEnabled"), ok(df.get("RealTimeProtectionEnabled"))),
            ("Antivirus", df.get("AntivirusEnabled"), ok(df.get("AntivirusEnabled"))), ("Tamper protection", df.get("IsTamperProtected"), ok(df.get("IsTamperProtected"))),
            ("Signatures updated", (df.get("SignatureUpdated") or "")[:10]), ("Engine version", df.get("AMProductVersion"))] if "error" not in df
            else [("Status", df["error"], "warn")])
        rows = []
        for i in d.get("network", []):
            v4 = [str(x) for x in (i.get("ipv4") or []) if x] or ["no IPv4"]
            gw = [str(x) for x in (i.get("gateway") or []) if x] or ["-"]
            rows.append((i.get("name"), f"{', '.join(v4)} · {i.get('status')} · gw {', '.join(gw)}"))
        self.net.set_rows(rows or [("Interfaces", "none detected")])
        self.priv.set_rows([(p["name"], p["state"], "ok" if p["state"].lower().startswith(("enabled", "habilit")) else "") for p in d.get("privileges", [])][:30]
                           or [("Privileges", "unavailable")])


# ------------------------------------------------------------------ credential audit (+ module 3)
class CredentialPage(ModulePage):
    keys = ["credential_audit", "windows_security"]
    run_label = "Run credential audit"

    def __init__(self, state: AppState):
        super().__init__(state, "Credential Audit", "Plaintext secrets in files and Windows credential-protection settings. Values are never shown or stored.")
        row = QHBoxLayout(); row.setSpacing(12)
        self.s_files, self.s_hits, self.s_kinds = (StatCard("Files scanned"), StatCard("Files with secrets", C["orange"]), StatCard("Secret types"))
        for c in (self.s_files, self.s_hits, self.s_kinds):
            c.setMaximumHeight(110); row.addWidget(c)
        self.top.addLayout(row)

    def render(self, results: list[ModuleResult]) -> None:
        r = self.state.results.get("credential_audit")
        if not r:
            return
        d = r.data
        self.s_files.set(str(d.get("files_scanned", 0)), f"{d.get('elapsed_s', 0)} s" + (" · truncated" if d.get("truncated") else ""))
        n = d.get("files_with_secrets", 0)
        self.s_hits.set(str(n), "probable plaintext secrets" if n else "none found", C["red"] if n else C["green"])
        self.s_kinds.set(str(len(d.get("hits_by_kind", {}))), ", ".join(f"{k} {v}" for k, v in d.get("hits_by_kind", {}).items()) or "—")


# ------------------------------------------------------------------ authentication
class AuthPage(ModulePage):
    keys = ["authentication_audit"]
    run_label = "Analyze events"
    RANGES = [("Last hour", 1), ("Last 6 hours", 6), ("Last 24 hours", 24), ("Last 7 days", 168), ("Last 30 days", 720)]

    def __init__(self, state: AppState):
        super().__init__(state, "Authentication Analysis", "Security log events 4624 / 4625 / 4648 / 4672 / 4740. The log is only read, never modified.")
        self.range = QComboBox()
        for t, _ in self.RANGES:
            self.range.addItem(t)
        self.range.setCurrentIndex(next((i for i, (_, h) in enumerate(self.RANGES) if h == state.settings["auth_hours"]), 3))
        self.actions.insertWidget(0, label("Time range", "muted")); self.actions.insertWidget(1, self.range)
        row = QHBoxLayout(); row.setSpacing(12)
        self.ok_c, self.bad_c, self.lock_c = StatCard("Successful logons", C["green"]), StatCard("Failed logons", C["red"]), StatCard("Events analyzed")
        for c in (self.ok_c, self.bad_c, self.lock_c):
            c.setMaximumHeight(110); row.addWidget(c)
        self.top.addLayout(row)
        row2 = QHBoxLayout(); row2.setSpacing(12)
        chart = Card("Successful logons by hour (local time)"); self.chart = BarChart(); chart.lay.addWidget(self.chart)
        self.r_users, self.r_ips = RankList("Failed logons by user"), RankList("Failed logons by source IP")
        row2.addWidget(chart, 3); row2.addWidget(self.r_users, 1); row2.addWidget(self.r_ips, 1)
        self.top.addLayout(row2)

    def extra_options(self) -> dict:
        return {"hours": self.RANGES[self.range.currentIndex()][1]}

    def render(self, results: list[ModuleResult]) -> None:
        if not results:
            return
        d = results[0].data
        self.ok_c.set(str(d.get("success_total", 0)), f"last {d.get('hours', '?')} h")
        bad = d.get("failed_total", 0)
        self.bad_c.set(str(bad), "no failed logons" if not bad else "see findings", C["green"] if not bad else C["red"])
        self.lock_c.set(str(d.get("event_count", 0)), ", ".join(f"{k}: {v}" for k, v in d.get("events_by_id", {}).items()))
        hrs = d.get("success_by_hour", {})
        self.chart.set_data([(f"{int(h):02d}", v) for h, v in sorted(hrs.items(), key=lambda kv: int(kv[0]))])
        self.r_users.set_items(d.get("failed_by_user", {}), "No failed logons")
        self.r_ips.set_items(d.get("failed_by_ip", {}), "No remote failures")


# ------------------------------------------------------------------ password policy
_POLICY_ROWS = [("Minimum length", "MinimumPasswordLength", "≥ 14 chars", "CW-PWD-001"), ("Complexity", "PasswordComplexity", "enabled", "CW-PWD-002"),
                ("Maximum age (days)", "MaximumPasswordAge", "1–365", "CW-PWD-003"), ("Minimum age (days)", "MinimumPasswordAge", "≥ 1", "CW-PWD-004"),
                ("History", "PasswordHistorySize", "24", "CW-PWD-005"), ("Lockout threshold", "LockoutBadCount", "1–10", "CW-PWD-006"),
                ("Lockout duration (min)", "LockoutDuration", "≥ 15", "CW-PWD-007"), ("Lockout reset (min)", "ResetLockoutCount", "≥ 15", "CW-PWD-008")]


class PasswordPage(ModulePage):
    keys = ["password_policy"]
    run_label = "Audit policy"

    def __init__(self, state: AppState):
        super().__init__(state, "Password Policy", "Local password and lockout policy compared with CIS / NIST 800-63B practice.")
        self.card = KVCard("Effective local policy (current → recommended)")
        self.top.addWidget(self.card)

    def render(self, results: list[ModuleResult]) -> None:
        if not results or "policy" not in results[0].data:
            return
        pol = results[0].data["policy"]
        st = {f.id: f.status for f in results[0].findings}
        rows = []
        for name, key, rec, fid in _POLICY_ROWS:
            if key in pol:
                s = st.get(fid)
                rows.append((name, f"{pol[key]}   →   {rec}", "ok" if s is Status.PASS else "bad" if s is Status.FAIL else ""))
        rows.append(("Policy source", results[0].data.get("source")))
        self.card.set_rows(rows)


# ------------------------------------------------------------------ credential exposure
class ExposurePage(ModulePage):
    keys = ["credential_exposure"]
    run_label = "Run simulation"

    def __init__(self, state: AppState):
        super().__init__(state, "Credential Exposure", "Fictitious canary credentials planted in a lab folder, located and used to verify detection. No real secrets involved.")
        self.clean_btn = button("Remove lab files", "danger", "trash")
        self.clean_btn.clicked.connect(self.cleanup)
        self.actions.addWidget(self.clean_btn)
        row = QHBoxLayout(); row.setSpacing(12)
        self.lab = KVCard("Lab")
        self.cov = StatCard("Detection coverage", C["green"])
        self.cov.setMaximumHeight(130)
        row.addWidget(self.lab, 3); row.addWidget(self.cov, 1)
        self.top.addLayout(row)
        self.lab.set_rows([("Canary pair", "CREDWATCH_CANARY_USERNAME=lab_user / CREDWATCH_CANARY_PASSWORD=[fictitious]"), ("Location", self._lab_dir())])

    def _lab_dir(self) -> str:
        from modules.canary_credentials import default_lab_dir
        return self.state.settings.get("lab_dir") or str(default_lab_dir())

    def run(self) -> None:
        if dialogs.confirm(self, "Create lab canaries", f"This writes fictitious canary files only inside:\n\n{self._lab_dir()}\n\nNothing else on the system is modified.", "Create & scan"):
            super().run()

    def cleanup(self) -> None:
        if dialogs.confirm(self, "Remove lab files", f"Delete the canary files listed in the manifest under:\n\n{self._lab_dir()}", "Delete"):
            self.state.start(self.keys, {"action": "cleanup"})

    def set_running(self, running: bool) -> None:
        super().set_running(running)
        self.clean_btn.setEnabled(not running)

    def render(self, results: list[ModuleResult]) -> None:
        if not results:
            return
        d = results[0].data
        rows = [("Canary pair", "CREDWATCH_CANARY_USERNAME=lab_user / CREDWATCH_CANARY_PASSWORD=[fictitious]"), ("Location", d.get("lab_dir", self._lab_dir()))]
        if "canary_id" in d:
            rows += [("Run ID", d["canary_id"]), ("Files planted", len(d.get("canary_files", []))),
                     ("Readable by broad groups", ", ".join(d.get("broad_readers") or []) or "none (owner / SYSTEM / admins only)",
                      "bad" if d.get("broad_readers") else "ok")]
            det = d.get("detection", {})
            ok = det.get("detected") == det.get("expected")
            self.cov.set(f"{det.get('detected')}/{det.get('expected')}", "canary files detected by Credential Audit", C["green"] if ok else C["red"])
        elif "removed" in d:
            rows.append(("Cleanup", f"{d['removed']} file(s) removed"))
            self.cov.set("–", "run the simulation again")
        self.lab.set_rows(rows)


# ------------------------------------------------------------------ security configuration
class SecurityPage(ModulePage):
    keys = ["security_config"]
    run_label = "Audit configuration"

    def __init__(self, state: AppState):
        super().__init__(state, "Security Configuration", "Defender, firewall, UAC, RDP, SMB, PowerShell, services, local accounts and permissions.")
        row = QHBoxLayout(); row.setSpacing(12)
        gcard = Card("Module risk score"); self.gauge = ScoreGauge(); self.gauge.setFixedHeight(140); gcard.lay.addWidget(self.gauge)
        self.sev = Card("Issues by severity"); self.bar = SeverityBar(); self.sev.lay.addWidget(self.bar); self.sev.lay.addStretch()
        gcard.setMaximumWidth(230)
        row.addWidget(gcard); row.addWidget(self.sev, 1)
        self.top.addLayout(row)

    def render(self, results: list[ModuleResult]) -> None:
        if not results:
            return
        sc = compute_score(results)
        self.gauge.set_score(sc.score, sc.grade)
        self.bar.set_counts(sc.counts)


# ------------------------------------------------------------------ active directory
class ADPage(ModulePage):
    keys = ["active_directory"]
    run_label = "Audit Active Directory"

    def __init__(self, state: AppState):
        super().__init__(state, "Active Directory", "Read-only LDAP review: Kerberoasting / AS-REP exposure, delegation, privileged groups, krbtgt, LAPS, GPP passwords in SYSVOL, DC hardening.")
        row = QHBoxLayout(); row.setSpacing(12)
        self.c_dom, self.c_users, self.c_comp, self.c_dc = StatCard("Domain"), StatCard("Enabled users"), StatCard("Computers"), StatCard("Domain controllers")
        for c in (self.c_dom, self.c_users, self.c_comp, self.c_dc):
            c.setMaximumHeight(120); row.addWidget(c)
        self.top.addLayout(row)

    def render(self, results: list[ModuleResult]) -> None:
        if not results:
            return
        d = results[0].data
        role = d.get("role") or {}
        if role and not role.get("domain_joined"):
            self.c_dom.set("none", "host is not domain-joined", C["muted"])
            for c in (self.c_users, self.c_comp, self.c_dc):
                c.set("–", "")
            return
        dom = str(d.get("domain") or "").replace("DC=", "").replace(",", ".") or "–"
        self.c_dom.set(dom, {"domain_controller": "this host is a domain controller", "server": "member server"}.get(role.get("role"), "domain member") if role else "")
        self.c_users.set(str(d.get("enabled_users", "–")), f"of {d.get('users', '?')} accounts")
        self.c_comp.set(str(d.get("computers", "–")))
        self.c_dc.set(str(d.get("domain_controllers", "–")))


# ------------------------------------------------------------------ reports
class ReportsPage(Page):
    def __init__(self, state: AppState):
        super().__init__(state, "Reports", "Export the current results. Exports contain redacted evidence only.")
        self.summary = KVCard("Current results"); self.root.addWidget(self.summary)
        self.btns_card = Card("Export")
        row = QHBoxLayout(); row.setSpacing(10)
        self.btns = []
        for ext in report_manager.SUPPORTED:
            b = button(f"Export {ext[1:].upper()}", "primary" if ext == ".html" else "", "download")
            b.clicked.connect(lambda _=False, e=ext: self.export(e)); row.addWidget(b); self.btns.append(b)
        row.addStretch(); self.btns_card.lay.addLayout(row)
        self.last = label("", "muted", True); self.btns_card.lay.addWidget(self.last)
        self.open_btn = button("Open folder", "", "folder"); self.open_btn.hide(); self.open_btn.clicked.connect(self._open)
        self.btns_card.lay.addWidget(self.open_btn, 0, Qt.AlignLeft)
        self.root.addWidget(self.btns_card)
        self.baseline: dict | None = None
        cmp_card = Card("Compare with a baseline")
        cmp_card.lay.addWidget(label("Load an earlier JSON report to see what is new, resolved or worse. Exports then include a 'Changes since baseline' section.", "muted", True))
        row2 = QHBoxLayout(); b = button("Load baseline…", "", "folder"); b.clicked.connect(self.load_baseline)
        self.clear_btn = button("Clear baseline"); self.clear_btn.clicked.connect(self.clear_baseline); self.clear_btn.hide()
        row2.addWidget(b); row2.addWidget(self.clear_btn); row2.addStretch(); cmp_card.lay.addLayout(row2)
        self.cmp = KVCard(""); self.cmp.hide(); cmp_card.lay.addWidget(self.cmp)
        self.root.addWidget(cmp_card)
        self.attack = KVCard("MITRE ATT&CK exposure (open findings)"); self.root.addWidget(self.attack)
        self.root.addStretch(1)
        self._last_file: str | None = None

    def load_baseline(self) -> None:
        path = dialogs.choose_json(self)
        if not path:
            return
        try:
            self.baseline = compare.load(path)
        except (OSError, ValueError) as exc:
            dialogs.error(self, "Baseline", f"Cannot read the baseline report: {exc}")
            return
        self.clear_btn.show()
        self.refresh()
        if self.state.all_results():
            d = compare.diff_reports(self.baseline, json.loads(report_manager.to_json(self.state.session())))
            dialogs.details(self, "Changes since baseline", f"Score {d.score_before} → {d.score_after} ({d.delta:+d})" if d.delta is not None else "Compared.",
                            "\n".join(compare.summary_lines(d)))

    def clear_baseline(self) -> None:
        self.baseline = None
        self.clear_btn.hide()
        self.refresh()

    def refresh(self) -> None:
        rs = self.state.all_results()
        sc = self.state.score()
        ex = mitre.exposure([f.to_dict() for r in rs for f in r.findings]) if rs else {"tactics": {}, "techniques": 0}
        rows = [(t, "  ".join(f"{x['id']} ({x['severity'][0]})" for x in xs)) for t, xs in ex["tactics"].items()]
        self.attack.set_rows(rows or [("ATT&CK", "run an audit to see which techniques your findings expose")])
        if self.baseline and rs:
            d = compare.diff_reports(self.baseline, json.loads(report_manager.to_json(self.state.session())))
            self.cmp.show()
            self.cmp.set_rows([("Score", f"{d.score_before} → {d.score_after} ({d.delta:+d})" if d.delta is not None else "–", "ok" if (d.delta or 0) >= 0 else "bad"),
                               ("New findings", len(d.new), "bad" if d.new else "ok"), ("Resolved", len(d.resolved), "ok" if d.resolved else ""),
                               ("Worse / improved", f"{len(d.worse)} / {len(d.better)}"), ("Unchanged", d.unchanged)])
        for b in self.btns:
            b.setEnabled(bool(rs))
        self.summary.set_rows([("Modules analyzed", f"{len(rs)} / {len(self.state.titles)}"),
                               ("Findings", sum(len(r.findings) for r in rs)),
                               ("Issues", sum(f.status is Status.FAIL for r in rs for f in r.findings)),
                               ("Global score", f"{sc.score}/100 ({sc.grade})" if sc else "–"),
                               ("Last analysis", self.state.last_run.strftime("%Y-%m-%d %H:%M:%S") if self.state.last_run else "never")])

    def export(self, ext: str) -> None:
        path = dialogs.choose_export_path(self, ext)
        if not path:
            return
        try:
            p = report_manager.save(self.state.session(), path, self.baseline)
        except (OSError, ValueError) as exc:
            dialogs.error(self, "Export failed", str(exc)); return
        self._last_file = str(p)
        self.last.setText(f"Saved {p}")
        self.open_btn.setText("Open report" if ext == ".html" else "Open folder")
        self.open_btn.show()

    def _open(self) -> None:
        if not self._last_file or not hasattr(os, "startfile"):
            return
        target = self._last_file if self._last_file.lower().endswith((".html", ".htm")) else str(Path(self._last_file).parent)
        os.startfile(target)  # noqa: S606 - opens a file/folder the user just exported


# ------------------------------------------------------------------ settings
class SettingsPage(Page):
    def __init__(self, state: AppState):
        super().__init__(state, "Settings", "Stored in a visible JSON file. Nothing is written to the registry.")
        s = state.settings
        body = QWidget(); lay = QVBoxLayout(body); lay.setSpacing(14)
        c1 = Card("Credential audit scan folders")
        c1.lay.addWidget(label("Empty = current user's profile, Public, user Temp and C:\\inetpub. Other users' profiles are never scanned.", "muted", True))
        self.paths = QListWidget(); self.paths.setFixedHeight(90); self.paths.addItems(s["scan_paths"]); c1.lay.addWidget(self.paths)
        r = QHBoxLayout(); a = button("Add folder…", "", "folder"); rm = button("Remove selected"); r.addWidget(a); r.addWidget(rm); r.addStretch()
        a.clicked.connect(self._add); rm.clicked.connect(lambda: [self.paths.takeItem(self.paths.row(i)) for i in self.paths.selectedItems()])
        c1.lay.addLayout(r)
        self.max_files = QSpinBox(); self.max_files.setButtonSymbols(QSpinBox.PlusMinus); self.max_files.setRange(1000, 500000); self.max_files.setSingleStep(5000); self.max_files.setValue(s["max_files"])
        g = QHBoxLayout(); g.addWidget(label("Max files per scan")); g.addWidget(self.max_files); g.addStretch(); c1.lay.addLayout(g)
        c2 = Card("Authentication analysis")
        self.hours = QSpinBox(); self.hours.setButtonSymbols(QSpinBox.PlusMinus); self.hours.setRange(1, 2160); self.hours.setSuffix(" h"); self.hours.setValue(s["auth_hours"])
        self.thr = QSpinBox(); self.thr.setButtonSymbols(QSpinBox.PlusMinus); self.thr.setRange(3, 1000); self.thr.setValue(s["fail_threshold"])
        for t, w in (("Default time range", self.hours), ("Brute-force threshold (failures / 10 min)", self.thr)):
            h = QHBoxLayout(); h.addWidget(label(t)); h.addWidget(w); h.addStretch(); c2.lay.addLayout(h)
        c3 = Card("Canary lab")
        self.lab = QLineEdit(s["lab_dir"]); self.lab.setPlaceholderText(f"Default: {__import__('modules.canary_credentials', fromlist=['x']).default_lab_dir()}")
        c3.lay.addWidget(self.lab)
        c4 = Card("Privacy & permissions")
        self.priv_lbl = label("", wrap=True); c4.lay.addWidget(self.priv_lbl)
        self.elev = button("Restart as Administrator", "", "shield"); self.elev.clicked.connect(self._elevate); c4.lay.addWidget(self.elev, 0, Qt.AlignLeft)
        c4.lay.addWidget(label(f"Log folder: {log_dir()}\nSettings file: {cfg.settings_path()}\n\nNo network connections, no telemetry, no hidden persistence. "
                               "Discovered secrets are redacted in memory and never stored or exported.", "muted", True))
        save = button("Save settings", "primary"); save.clicked.connect(self._save)
        about = button("About"); about.clicked.connect(lambda: dialogs.about(self))
        row = QHBoxLayout(); row.addWidget(save); row.addWidget(about); row.addStretch()
        for w in (c1, c2, c3, c4):
            lay.addWidget(w)
        lay.addLayout(row); lay.addStretch()
        self.root.addWidget(scrolled(body), 1)
        self.refresh()

    def _add(self) -> None:
        d = dialogs.choose_dir(self, "Folder to scan")
        if d:
            self.paths.addItem(d)

    def _save(self) -> None:
        self.state.settings.update(scan_paths=[self.paths.item(i).text() for i in range(self.paths.count())], max_files=self.max_files.value(),
                                   auth_hours=self.hours.value(), fail_threshold=self.thr.value(), lab_dir=self.lab.text().strip())
        try:
            cfg.save(self.state.settings)
            dialogs.info(self, "Settings", "Settings saved.")
        except OSError as exc:
            dialogs.error(self, "Settings", f"Could not save settings: {exc}")

    def _elevate(self) -> None:
        import sys
        if dialogs.confirm(self, "Restart as Administrator", "CREDWATCH will ask Windows (UAC) to start an elevated copy. The Security log and policy checks need it.", "Restart"):
            args = [sys.executable] + ([] if getattr(sys, "frozen", False) else sys.argv)
            if relaunch_as_admin(args):
                from PySide6.QtWidgets import QApplication
                QApplication.quit()

    def refresh(self) -> None:
        e = self.state.elevated
        self.priv_lbl.setText(("Running with Administrator rights: all checks available." if e else
                               "Running with standard rights: Security log, Defender exclusions and parts of the policy audit need Administrator."))
        self.priv_lbl.setStyleSheet(f"color: {C['green'] if e else C['yellow']};")
        self.elev.setVisible(not e)
