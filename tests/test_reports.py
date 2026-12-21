import csv
import io
import json

from core.engine import AuditSession
from core.models import Finding, ModuleResult, Severity, Status
from core.report_manager import to_csv, to_json, save
from core.risk_analyzer import compute_score


def _session():
    f = Finding("CW-X-1", "=cmd|calc", "leak password=RealLookingSecret1", Severity.HIGH,
                evidence=["token: abcdef123456"])
    s = AuditSession(started="t", results=[ModuleResult("m", "M", [f])])
    s.score = compute_score(s.results)
    return s


def test_json_is_valid_and_scrubbed():
    out = to_json(_session())
    assert json.loads(out)["modules"][0]["findings"][0]["id"] == "CW-X-1"
    assert "RealLookingSecret1" not in out and "abcdef123456" not in out


def test_csv_scrubbed_and_formula_safe():
    out = to_csv(_session())
    rows = list(csv.reader(io.StringIO(out)))
    assert rows[1][2].startswith("'=")
    assert "RealLookingSecret1" not in out


def test_save_rejects_unknown_ext(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        save(_session(), tmp_path / "x.exe")
    assert save(_session(), tmp_path / "a" / "r.json").exists()


# ------------------------------------------------------------------ HTML report
import re  # noqa: E402
from html.parser import HTMLParser  # noqa: E402

from core.report_html import to_html  # noqa: E402

XSS = "<script>alert(1)</script><img src=x onerror=alert(2)>"
VOID = {"meta", "br", "img", "input", "link", "hr", "circle", "path", "col"}


class _Check(HTMLParser):
    def __init__(self):
        super().__init__(); self.stack = []; self.errors = []; self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unexpected </{tag}> (open: {self.stack[-3:]})")
        else:
            self.stack.pop()


def _rich_session():
    fs = [Finding("CW-A-1", XSS, "desc password=RealLookingSecret1", Severity.CRITICAL, evidence=[f"line 3: {XSS}", "token: abcdef123456"],
                  impact="imp", recommendation="Rotate it.", reference="MITRE T1552.001"),
          Finding("CW-A-2", "Another", "d", Severity.LOW, recommendation="Rotate it."),
          Finding("CW-A-3", "Fine", "d", Severity.HIGH, Status.PASS),
          Finding("CW-A-4", "Not run", "needs admin", Severity.INFO, Status.ERROR)]
    sysm = ModuleResult("system_info", "System Information", [], data={
        "hostname": "LABPC", "windows": {"product": "Windows 11 Pro", "build": "26300", "ubr": 1, "display_version": "26H2"},
        "memory": {"total_mb": 4096}, "user": {"domain": "LAB", "name": "u", "sid": "S-1-5-21-1"}, "is_admin": False,
        "uac": {"enabled": True, "admin_prompt_text": "consent"}, "firewall": {"domain": False, "private": True, "public": True},
        "defender": {"RealTimeProtectionEnabled": True}, "network": [{"name": "Eth", "ipv4": ["10.0.0.5"], "status": "Up"}]})
    s = AuditSession(started="2026-06-01T10:00:00+00:00", finished="2026-06-01T10:01:00+00:00", results=[sysm, ModuleResult("m", "Mod", fs, duration_s=1.5)])
    s.score = compute_score(s.results)
    for f in fs:
        f.module = "m"
    return s


def test_html_sections_and_content():
    out = to_html(_rich_session())
    for needle in ("Executive summary", "System information", "Analysis coverage", "Priority remediation actions", "How the score is calculated",
                   "LABPC", "Windows 11 Pro", "2026-06-01 10:00:00 UTC", "without Administrator rights", "MITRE T1552.001", "Rotate it."):
        assert needle in out, needle
    assert out.count('class="f"') == 2                 # only FAIL findings are rendered as articles
    assert "Rotate it." in re.search(r'<ol class="actions">(.*?)</ol>', out, re.S).group(1)
    assert out.count("Rotate it.") >= 2 and "CW-A-1, CW-A-2" in out   # grouped action lists both findings


def test_html_is_escaped_scrubbed_and_offline():
    out = to_html(_rich_session())
    assert "<script" not in out.lower() and "onerror=" not in out.split("</style>", 1)[1].replace("&lt;img src=x onerror", "")
    assert "RealLookingSecret1" not in out and "abcdef123456" not in out
    assert "Content-Security-Policy" in out and "default-src 'none'" in out
    p = _Check(); p.feed(out)
    assert not p.errors and not p.stack, (p.errors, p.stack)
    assert not [t for t, a in p.tags if t in ("script", "iframe", "object", "link", "form")]
    assert not [1 for t, a in p.tags for k, v in a.items() if k in ("src", "href") and re.match(r"(?i)(https?:)?//", v or "")]


def test_html_empty_and_clean_sessions():
    s = AuditSession(started="2026-06-01T10:00:00+00:00")
    s.score = compute_score([])
    out = to_html(s)
    assert "No open findings" in out and "unknown" not in out.lower().replace("unknown host", "")
    ok = AuditSession(started="x", results=[ModuleResult("m", "M", [Finding("1", "t", "d", Severity.HIGH, Status.PASS)])])
    ok.score = compute_score(ok.results)
    assert "Excellent" in to_html(ok) and "100" in to_html(ok)


def test_save_html_and_json_schema(tmp_path):
    p = save(_rich_session(), tmp_path / "r.html")
    assert p.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert json.loads(save(_rich_session(), tmp_path / "r.json").read_text(encoding="utf-8"))["schema_version"] == 1
    assert save(_rich_session(), tmp_path / "r.csv").read_bytes().startswith(b"\xef\xbb\xbf")


def test_markdown_report_structure_escaping_and_no_secrets(tmp_path):
    from core.report_manager import to_markdown
    s = _rich_session()
    md = to_markdown(s)
    assert md.startswith("# CREDWATCH security report") and "## Findings" in md and "### [CRITICAL]" in md
    assert "RealLookingSecret1" not in md and "abcdef123456" not in md
    f = Finding("CW-P-1", "a | pipe\nnewline", "d", Severity.LOW, evidence=["x ``` y"])
    f.module = "m"
    s2 = AuditSession(started="t", finished="t", results=[ModuleResult("m", "M", [f])]); s2.score = compute_score(s2.results)
    md2 = to_markdown(s2)
    assert "a \\| pipe newline" in md2 and md2.count("```") == 2
    assert save(s, tmp_path / "r.md").read_text(encoding="utf-8").startswith("# CREDWATCH")
