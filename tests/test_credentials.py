import sys
from pathlib import Path

import pytest

from core.models import Severity, Status
from modules import canary_credentials as cc
from modules.credential_audit import CredentialAuditModule, build_findings, scan_file, scan_line, scan_roots
from modules.credential_exposure import CredentialExposureModule

win_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")
SECRET = "Sup3rS3cretValue!99"


def kinds(line):
    return [k for k, _, _ in scan_line(line)]


@pytest.mark.parametrize("line,kind", [
    ("password=hunter2hunter2", "password"), ("DB_PASSWD: abc12345", "password"), ('"api_key": "AKIA1234567890"', "api_key"),
    ("token = ghp_abcdefgh1234", "token"), ("client_secret=abcdef123", "secret"), ("credentials=user:pass99", "credentials"),
    ("<password>abc12345</password>", "password"), ('<add key="DbPassword" value="abc12345"/>', "password"),
    ("Authorization: Bearer abcdefghijkl12345", "authorization"), ("$pwd = 'abc12345'", "password"),
])
def test_detects(line, kind):
    assert kind in kinds(line)


@pytest.mark.parametrize("line", [
    "password=", "password=$env:DB_PASS", "password=%DB_PASS%", "password=changeme", "password=********",
    "MinimumPasswordLength = 7", "token_count = 5", "$password = Read-Host", "secret=${SECRET}", "password=xxxxxx",
])
def test_ignores_placeholders_and_non_secrets(line):
    assert kinds(line) == []


def test_value_never_in_output(tmp_path):
    f = tmp_path / "a.env"
    f.write_text(f"password={SECRET}\napi_key={SECRET}\n")
    hits = scan_file(f)
    assert len(hits) == 2
    blob = repr(hits) + repr(build_findings(hits)) + str([x.to_dict() for x in build_findings(hits)])
    assert SECRET not in blob and "Sup3r" not in blob


def test_private_key_and_binary(tmp_path):
    (tmp_path / "id_rsa").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
    (tmp_path / "x.json").write_bytes(b"\x00\x01password=abcdefgh\x00")
    hits, stats = scan_roots([tmp_path])
    assert [h.kind for h in hits] == ["private_key"] and stats["files_scanned"] == 2


def test_risk_escalates_with_count_and_shared(tmp_path):
    f = tmp_path / "many.env"
    f.write_text("\n".join(f"password=abcdef{i}xyz" for i in range(6)))
    assert build_findings(scan_file(f))[0].severity is Severity.CRITICAL


def test_module_on_fixture_tree(tmp_path):
    (tmp_path / "ok.json").write_text('{"name": "x"}')
    (tmp_path / "bad.ps1").write_text(f'$password = "{SECRET}"\n')
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "skip.env").write_text(f"password={SECRET}")
    r = CredentialAuditModule({"paths": [str(tmp_path)]}).run()
    assert r.error is None and r.data["files_with_secrets"] == 1
    assert [f for f in r.findings if f.status is Status.FAIL][0].title.endswith("bad.ps1")
    assert SECRET not in str(r.to_dict())


def test_canary_lifecycle(tmp_path):
    lab = tmp_path / "lab"
    m = cc.create_canaries(lab)
    assert len(m["files"]) == len(cc.TEMPLATES) and all("FAKE" not in f for f in m["files"])
    locs = cc.scan_canaries([lab])
    assert {Path(h.path).relative_to(lab).as_posix() for h in locs} >= set(m["files"])
    (tmp_path / "keep.txt").write_text("mine")
    assert cc.cleanup(lab) == len(m["files"])
    assert (tmp_path / "keep.txt").exists() and not lab.exists()


def test_cleanup_ignores_traversal(tmp_path):
    lab = tmp_path / "lab"
    lab.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("do not delete")
    (lab / cc.MANIFEST).write_text('{"files": ["../victim.txt"]}')
    assert cc.cleanup(lab) == 0 and victim.exists()


def test_exposure_module_detects_all_canaries(tmp_path):
    r = CredentialExposureModule({"lab_dir": str(tmp_path / "lab")}).run()
    assert r.error is None
    assert r.data["detection"]["missed"] == [], r.data["detection"]
    assert not any(f.status is Status.FAIL for f in r.findings)
    assert cc.CANARY_PASSWORD not in str(r.to_dict())
    assert CredentialExposureModule({"lab_dir": str(tmp_path / "lab"), "action": "cleanup"}).run().data["removed"] == len(cc.TEMPLATES)


def test_lab_directory_is_not_reported_as_real_exposure(tmp_path, monkeypatch):
    lab = tmp_path / "somewhere" / "mylab"
    cc.create_canaries(lab)
    assert scan_roots([tmp_path], lab_dir=str(lab))[0] == []                         # configured lab is excluded
    monkeypatch.setattr(cc, "default_lab_dir", lambda: lab)
    hits, stats = scan_roots([tmp_path])
    assert hits == [] and stats["files_scanned"] == 0                                # default lab is excluded
    assert scan_roots([lab])[0] != []                                                # but scanning the lab itself still works (exposure module)


@win_only
def test_junctions_are_not_followed(tmp_path):
    import subprocess
    real, root = tmp_path / "real", tmp_path / "root"
    real.mkdir(); root.mkdir()
    (real / "x.env").write_text("password=abcdefgh123")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(root / "alias"), str(real)], check=True, capture_output=True)
    hits, _ = scan_roots([root])
    assert hits == []


@win_only
def test_paths_longer_than_max_path_are_scanned_and_reported_cleanly(tmp_path):
    d = tmp_path
    for _ in range(7):
        d = d / ("x" * 45)
    Path("\\\\?\\" + str(d)).mkdir(parents=True)
    f = d / "deep.env"
    Path("\\\\?\\" + str(f)).write_text("password=abcdefgh1234\n")
    assert len(str(f)) > 300
    hits, st = scan_roots([tmp_path])
    assert [Path(h.path).name for h in hits] == ["deep.env"] and not hits[0].path.startswith("\\\\?\\") and st["files_scanned"] == 1
    from modules.credential_audit import _clean, _lp
    assert _clean(_lp("C:\\" + "a" * 260)) == "C:\\" + "a" * 260 and _clean("\\\\?\\UNC\\srv\\share") == "\\\\srv\\share" and _lp("C:\\short") == "C:\\short"


@pytest.mark.parametrize("line", ["Reset your password: contact admin", "Unsecured Credentials: Credentials In Files", "Token: Bearer", "Secret: handled"])
def test_prose_with_colon_is_not_a_secret(line):
    assert kinds(line) == []


@pytest.mark.parametrize("line,kind", [("password: hunter2x", "password"), ("password: 'abcdef'", "password"), ('"password": "correcthorse"', "password"),
                                       ("password=hunter", "password"), ("api_key:AKIA1234", "api_key")])
def test_real_assignments_still_detected_after_prose_rule(line, kind):
    assert kind in kinds(line)


def test_exported_reports_do_not_flag_themselves(tmp_path):
    """Regression: MITRE names like 'Unsecured Credentials: Credentials In Files' made the scanner flag CREDWATCH's own JSON reports."""
    from core import report_manager
    from core.demo_data import build_demo_session
    s = build_demo_session()
    for ext in (".json", ".html", ".csv"):
        report_manager.save(s, tmp_path / f"r{ext}")
    hits, st = scan_roots([tmp_path])
    assert hits == [] and st["files_scanned"] >= 1
