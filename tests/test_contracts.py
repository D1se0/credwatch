from core.models import Finding, ModuleResult, Severity, Status
from core.redaction import redact, scrub_text
from modules.base import AuditModule


def test_redact_leaks_nothing():
    for secret in ("hunter2", "FAKE_LAB_SECRET_2026", "x" * 40):
        out = redact(secret)
        assert out.startswith("[REDACTED:")
        assert not any(ch in out for ch in secret if ch.isdigit())
        assert secret[:3] not in out
    assert redact("  ") == "[EMPTY]"


def test_scrub_text():
    out = scrub_text("connect password=SuperSecret99 token: abcdef123456")
    assert "SuperSecret99" not in out and "abcdef123456" not in out


def test_finding_serialization():
    f = Finding("CW-T-001", "t", "d", Severity.HIGH, evidence=["[REDACTED:short]"])
    d = f.to_dict()
    assert d["severity"] == "HIGH" and d["status"] == "FAIL"
    assert Severity.CRITICAL.rank > Severity.LOW.rank


class _Boom(AuditModule):
    key, title = "boom", "Boom"
    def collect(self, result): raise RuntimeError("x")


class _Ok(AuditModule):
    key, title = "ok", "Ok"
    def collect(self, result):
        result.findings.append(Finding("CW-T-002", "t", "d", Severity.INFO, Status.INFO))


def test_module_isolation_and_tagging():
    r = _Boom().run()
    assert r.error and "RuntimeError" in r.error
    r = _Ok().run()
    assert r.error is None and r.findings[0].module == "ok"
