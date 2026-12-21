"""GUI tests: real MainWindow, real engine, real Windows data (native Qt plugin, no visible desktop needed)."""
import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="GUI tests run on Windows")
os.environ.setdefault("QT_QPA_PLATFORM", "windows")

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from core import settings as cfg  # noqa: E402
from core.models import Status  # noqa: E402
from interface.dashboard import NAV, MainWindow  # noqa: E402
from interface.state import AppState  # noqa: E402
from interface.styles import apply_theme  # noqa: E402


@pytest.fixture(scope="module")
def app():
    a = QApplication.instance() or QApplication([])
    apply_theme(a)
    return a


def pump(ms=100):
    loop = QEventLoop(); QTimer.singleShot(ms, loop.quit); loop.exec()


def wait_idle(state, timeout_s=120):
    for _ in range(timeout_s * 10):
        if not state.running:
            return
        pump(100)
    raise AssertionError("audit did not finish")


@pytest.fixture
def win(app, tmp_path):
    state = AppState(settings={**cfg.DEFAULTS, "lab_dir": str(tmp_path / "lab"), "scan_paths": [str(tmp_path)]})
    w = MainWindow(state); w.show(); pump(200)
    yield w
    w.close()


def test_has_ten_sections_and_navigation(win):
    assert [n for n, _ in NAV] == ["Dashboard", "System Information", "Credential Audit", "Authentication Analysis", "Password Policy",
                                   "Credential Exposure", "Security Configuration", "Active Directory", "Reports", "Settings"]
    assert len(win.pages) == 10
    for i in range(10):
        win.go(i); pump(30)
        assert win.stack.currentIndex() == i and win.group.button(i).isChecked()


def test_full_audit_populates_every_page(win):
    win.state.start(); wait_idle(win.state)
    assert set(win.state.results) == set(win.state.titles)
    sc = win.state.score()
    assert win.dash.gauge.score == sc.score and 0 <= sc.score <= 100
    assert win.dash.s_pass.value.text() == str(sc.passed)
    cred = win.pages[2]
    assert cred.panel.model.rowCount() > 0 and cred.s_files.value.text() != "–"
    assert win.pages[1].cards["Operating system"].grid.count() > 0
    assert win.pages[5].cov.value.text() == "8/8"
    assert win.pages[3].chart.data


def test_filters_and_detail_view(win):
    win.state.start(["password_policy"]); wait_idle(win.state)
    p = win.pages[4].panel
    total = p.model.rowCount()
    p.status.setCurrentIndex(1)                       # Issues only
    assert 0 < p.proxy.rowCount() < total
    assert all(p.proxy.data(p.proxy.index(r, 3)) == "FAIL" for r in range(p.proxy.rowCount()))
    p.search.setText("zzz-no-match"); assert p.proxy.rowCount() == 0
    p.search.setText("length"); p.status.setCurrentIndex(0); assert p.proxy.rowCount() >= 1
    p.table.selectRow(0); assert "Minimum password length" in p.detail.toPlainText()


def test_cancel_and_busy_state(win):
    win.state.start(); pump(50)
    assert win.state.running and not win.dash.run_btn.isEnabled() and not win.dash.cancel_btn.isHidden()
    win.state.cancel(); wait_idle(win.state)
    assert win.dash.run_btn.isEnabled()
    assert win.state.start(["system_info"]) is True
    assert win.state.start(["system_info"]) is False  # second start while running is refused
    wait_idle(win.state)


def test_exposure_cleanup_and_no_secret_in_ui(win, tmp_path):
    win.state.start(["credential_exposure"]); wait_idle(win.state)
    assert (tmp_path / "lab" / ".credwatch_lab.json").exists()
    win.state.start(["credential_exposure"], {"action": "cleanup"}); wait_idle(win.state)
    assert not (tmp_path / "lab").exists()
    win.state.start(["credential_exposure"]); wait_idle(win.state)
    shown = win.pages[5].panel.detail.toPlainText() + win.pages[5].lab.grid.itemAt(1).widget().text()
    from modules.canary_credentials import CANARY_PASSWORD
    assert CANARY_PASSWORD not in shown
    for i in range(win.pages[5].panel.model.rowCount()):
        assert CANARY_PASSWORD not in str(win.pages[5].panel.model.rows[i].to_dict())


def test_report_export_from_state(win, tmp_path):
    from core import report_manager
    win.state.start(["password_policy", "security_config"]); wait_idle(win.state)
    for ext in report_manager.SUPPORTED:
        p = report_manager.save(win.state.session(), tmp_path / f"r{ext}")
        assert p.stat().st_size > 500


def test_settings_roundtrip(tmp_path):
    p = tmp_path / "s.json"
    cfg.save({**cfg.DEFAULTS, "auth_hours": 24, "scan_paths": ["C:\\x"]}, p)
    s = cfg.load(p)
    assert s["auth_hours"] == 24 and s["scan_paths"] == ["C:\\x"] and cfg.engine_options(s)["paths"] == ["C:\\x"]
    p.write_text("{not json"); assert cfg.load(p) == cfg.DEFAULTS


def test_cli_entrypoint(tmp_path):
    out = tmp_path / "cli.json"
    r = subprocess.run([sys.executable, "main.py", "--cli", "--modules", "password_policy,system_info", "--out", str(out)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "Score:" in r.stdout and out.exists(), r.stderr


def test_gui_smoke_audit_end_to_end():
    r = subprocess.run([sys.executable, "main.py", "--smoke-audit"], capture_output=True, text=True, timeout=240)
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_cli_errors_never_block_or_dump_a_traceback(tmp_path):
    """Regression: a failed report write used to raise into a modal MessageBox, hanging scripts/SSH sessions."""
    r = subprocess.run([sys.executable, "main.py", "--cli", "--modules", "password_policy", "--out", "Z:\\nope\\r.html"],
                       capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    assert r.returncode == 1 and "cannot write report" in r.stderr and "Traceback" not in r.stderr
    r = subprocess.run([sys.executable, "main.py", "--cli", "--modules", "nope"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "Score: 100" in r.stdout
    r = subprocess.run([sys.executable, "main.py", "--bogus"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "unrecognized arguments" in r.stderr
