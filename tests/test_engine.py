import sys

import pytest

from core.engine import Engine
from core.models import Finding, Severity, Status
from core.risk_analyzer import compute_score
from modules.base import AuditModule

win_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")


class _Fail(AuditModule):
    key, title = "f", "F"
    def collect(self, r):
        r.findings += [Finding("1", "t", "d", Severity.CRITICAL), Finding("2", "t", "d", Severity.LOW),
                       Finding("3", "t", "d", Severity.HIGH, Status.PASS)]


class _Crash(AuditModule):
    key, title = "c", "C"
    def collect(self, r): raise OSError("denied")


def test_score_math():
    res = _Fail().run()
    s = compute_score([res])
    assert s.score == 100 - 20 - 1 and s.passed == 1 and s.counts["CRITICAL"] == 1


def test_score_caps_and_floor():
    r = _Fail().run()
    r.findings = [Finding(str(i), "t", "d", Severity.LOW) for i in range(50)]
    assert compute_score([r]).score == 92  # LOW penalty capped at 8
    r.findings = [Finding(str(i), "t", "d", Severity.CRITICAL) for i in range(10)]
    assert compute_score([r]).score == 40  # CRITICAL capped at 60


def test_engine_isolates_crash_and_reports_progress():
    eng = Engine(registry={"f": _Fail, "c": _Crash})
    seen = []
    s = eng.run(progress=lambda k, m, p: seen.append((k, p)))
    assert [r.module for r in s.results] == ["f", "c"]
    assert s.results[1].error and s.score.errors == 1
    assert seen[-1][1] == 100


def test_engine_cancel():
    eng = Engine(registry={"f": _Fail, "c": _Crash})
    def stop(k, m, p): eng.cancel()
    s = eng.run(progress=stop)
    assert s.cancelled and len(s.results) <= 1


@win_only
def test_real_system_info_on_windows():
    s = Engine().run(["system_info"])
    r = s.results[0]
    assert r.error is None
    d = r.data
    assert d["hostname"] and d["windows"]["build"] and d["user"]["sid"].startswith("S-1-")
    assert d["memory"]["total_mb"] > 0 and isinstance(d["is_admin"], bool)
    assert d["uac"]["enabled"] in (True, False)
    assert set(d["firewall"]) == {"domain", "private", "public"}
    assert any(i["ipv4"] for i in d["network"])
