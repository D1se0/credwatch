"""Real-world verification harness (Windows, run elevated, e.g. over SSH).

Seeds fictitious data, runs the real modules against it and against the real system, and reports PASS/FAIL per check.
Everything created is removed afterwards. Usage: python tools/validation/realworld.py OUTDIR
"""
import ctypes, hashlib, io, json, os, re, shutil, subprocess, sys, threading, time
from ctypes import wintypes as w
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
from core import report_manager, winutil
from core.engine import Engine
from core.models import Status
from modules import authentication_audit as au, credential_audit as ca

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
ROOT = Path(os.environ["USERPROFILE"]) / "cwtest_seed"
RESULTS: list[tuple[str, bool, str]] = []
FAKES = ["Fake_Pa55w0rd_ALPHA", "fake_apikey_BRAVO123", "fake_secret_CHARLIE456", "Fake_Delta789", "Fake_Echo000", "Fake_Foxtrot111",
         "Fake_Golf222", "fakebearer_HOTEL333abc", "fake_token_INDIA444", "Fake_Juliet555", "FAKE_LAB_SECRET_2026", "Fake_Kilo666"]


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), str(detail)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def peak_mb() -> float:
    class PMC(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
    c = PMC(); c.cb = ctypes.sizeof(c)
    ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    ps = ctypes.windll.psapi
    ps.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(PMC), w.DWORD]
    return c.PeakWorkingSetSize / 2**20 if ps.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb) else -1


def put(rel: str, text: str, enc="utf-8") -> Path:
    p = ROOT / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding=enc); return p


# ============================================================ 1. seeded credential files
def seeded_detection():
    shutil.rmtree(ROOT, ignore_errors=True)
    put("app/.env", "DB_HOST=localhost\nDB_PASSWORD=Fake_Pa55w0rd_ALPHA\nAPI_KEY=fake_apikey_BRAVO123\n")
    put("app/config.json", '{"name": "x", "client_secret": "fake_secret_CHARLIE456"}')
    put("app/web.config", '<configuration><appSettings><add key="DbPassword" value="Fake_Delta789"/></appSettings>'
        '<connectionStrings><add name="c" connectionString="Server=a;User Id=sa;Password=Fake_Echo000;"/></connectionStrings></configuration>')
    put("app/settings.ini", "[auth]\nMinimumPasswordLength=7\npassword=Fake_Foxtrot111\n")
    put("scripts/deploy.ps1", '$password = "Fake_Golf222"\n$cred = Get-Credential\nInvoke-RestMethod -Headers @{Authorization="Bearer fakebearer_HOTEL333abc"} -Uri x\n')
    put("scripts/run.bat", "@echo off\nset TOKEN=fake_token_INDIA444\nset PASSWORD=%DB_PASS%\n")
    put("keys/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----\n")
    put("ñandú/contraseña.env", "password=Fake_Juliet555\n")
    put("clean/placeholders.env", "PASSWORD=changeme\nTOKEN=${TOKEN}\nAPI_KEY=<your-key>\nSECRET=%SECRET%\nPASSWORD=\n")
    put("clean/notes.txt", "Nothing sensitive here.\nMaximumPasswordAge = 42\n")
    put("clean/utf16.ini", "password=Fake_Kilo666\n", "utf-16")
    eng = Engine({"paths": [str(ROOT)]})
    s = eng.run(["credential_audit"])
    r = s.results[0]
    names = {Path(f.evidence[0]).name: f for f in r.findings if f.status is Status.FAIL}
    check("seeded: affected files identified", set(names) == {".env", "config.json", "web.config", "settings.ini", "deploy.ps1", "run.bat", "id_rsa", "contraseña.env", "utf16.ini"}, sorted(names))
    counts = {n: sum(1 for e in f.evidence if e.startswith("line ")) for n, f in names.items()}
    check("seeded: secrets per file exact", counts == {".env": 2, "config.json": 1, "web.config": 2, "settings.ini": 1, "deploy.ps1": 2, "run.bat": 1, "id_rsa": 1, "contraseña.env": 1, "utf16.ini": 1}, counts)
    check("seeded: no false positives in clean/placeholder files", "placeholders.env" not in names and "notes.txt" not in names)
    check("seeded: location/type/risk/recommendation present", all(f.evidence[0] and f.severity.value and f.recommendation and "line" in " ".join(f.evidence) for f in names.values()))
    sevs = {n: f.severity.value for n, f in names.items()}
    check("seeded: risk levels sensible", sevs["id_rsa"] == "HIGH" and sevs["config.json"] == "HIGH", sevs)
    outs = {}
    for ext in (".json", ".csv", ".html"):
        outs[ext] = report_manager.save(s, OUT / f"seeded{ext}").read_text(encoding="utf-8-sig")
    leaked = [f for f in FAKES for t in outs.values() if f in t]
    check("seeded: no secret value in JSON/CSV/HTML reports", not leaked, leaked)
    log = Path(os.environ["LOCALAPPDATA"]) / "CREDWATCH" / "logs" / "credwatch.log"
    check("seeded: no secret value in application log", not (log.exists() and any(f in log.read_text(encoding="utf-8") for f in FAKES)))


# ============================================================ 2. hostile filesystem
def hostile_filesystem():
    base = ROOT / "hostile"; shutil.rmtree(base, ignore_errors=True); base.mkdir(parents=True)
    (base / "good.env").write_text("password=Fake_Kilo666\n")
    denied = base / "denied.env"; denied.write_text("password=Fake_Kilo666\n")
    subprocess.run(["icacls", str(denied), "/inheritance:r", "/deny", f"{os.environ['USERNAME']}:(R)"], capture_output=True)
    locked = base / "locked.env"; locked.write_text("password=Fake_Kilo666\n")
    k32 = ctypes.windll.kernel32; k32.CreateFileW.restype = ctypes.c_void_p
    h = k32.CreateFileW(str(locked), 0x80000000, 0, None, 3, 0x80, None)          # GENERIC_READ, share mode 0 => exclusive
    (base / "empty.env").write_bytes(b"")
    (base / "garbage.json").write_bytes(os.urandom(5000))
    (base / "badutf8.ini").write_bytes(b"password=\xff\xfe\xfa\xfb\xfc\xfd\xfe123\n")
    loop = base / "loop"; loop.mkdir()
    try:
        os.symlink(base, loop / "back_symlink", target_is_directory=True)
    except OSError:
        pass
    subprocess.run(["cmd", "/c", "mklink", "/J", str(loop / "back_junction"), str(base)], capture_output=True)
    def mk_deep(levels, width, fname):
        d = base / fname
        for _ in range(levels):
            d = d / ("d" * width)
        Path("\\\\?\\" + str(d)).mkdir(parents=True)
        Path("\\\\?\\" + str(d / (fname + ".env"))).write_text("password=Fake_Kilo666\n")
        return d / (fname + ".env")
    long_file = mk_deep(7, 45, "longpath")             # depth 8 (within limit) but > 300 characters in total
    too_deep = mk_deep(14, 5, "toodeep")               # beyond the scanner's max depth (8): intentionally not scanned
    try:
        open(denied, "rb"); denied_ok = False
    except PermissionError:
        denied_ok = True
    try:
        open(locked, "rb"); locked_ok = False
    except PermissionError:
        locked_ok = True
    t0 = time.perf_counter()
    try:
        hits, st = ca.scan_roots([base])
        crashed = None
    except Exception as exc:
        hits, st, crashed = [], {}, repr(exc)
    dt = time.perf_counter() - t0
    names = sorted({Path(h_.path).name for h_ in hits})
    check("hostile: scanner survives denied/locked/binary/garbage/loops/long paths", crashed is None and dt < 20, crashed or f"{dt:.2f}s")
    check("hostile: readable files still found, unreadable skipped", "good.env" in names and "denied.env" not in names and "locked.env" not in names, names)
    check("hostile: test preconditions hold (file really denied, file really locked, path really > 260)", denied_ok and locked_ok and len(str(long_file)) > 300, f"denied={denied_ok} locked={locked_ok} len={len(str(long_file))}")
    check("hostile: invalid UTF-8 bytes do not stop detection", "badutf8.ini" in names)
    check("hostile: symlink/junction loops not followed (no duplicates)", sum(1 for h_ in hits if Path(h_.path).name == "good.env") == 1)
    check("hostile: path longer than 260 characters is scanned", "longpath.env" in names, names)
    check("hostile: depth limit respected (directory 14 levels deep skipped by design)", "toodeep.env" not in names)
    k32.CloseHandle(ctypes.c_void_p(h))
    subprocess.run(["icacls", str(denied), "/reset"], capture_output=True)
    shutil.rmtree("\\\\?\\" + str(base), ignore_errors=True); shutil.rmtree(base, ignore_errors=True)


# ============================================================ 3. real failed logons (4625) generated on this lab host
def real_failed_logons():
    user = "cw_nouser_x"
    t0 = time.time()
    for i in range(12):
        subprocess.run(["net", "use", r"\\127.0.0.1\IPC$", f"/user:{user}", f"WrongPass_{i}!"], capture_output=True, timeout=30)
        subprocess.run(["net", "use", r"\\127.0.0.1\IPC$", "/delete", "/y"], capture_output=True, timeout=30)
    time.sleep(2)
    ev, errs, _ = au.query_events(1, 5000)
    mine = [e for e in ev if e.id == 4625 and e.user == user]
    check("auth: real 4625 events were generated and read from the Security log", len(mine) >= 10 and not errs, f"{len(mine)} events, errors={errs}")
    if mine:
        e = mine[0]
        check("auth: event fields parsed (user, logon type, status, timestamp)", e.logon_type and e.status and e.time.year >= 2026, f"type={e.logon_type} status={e.status} ip={e.ip!r}")
    r = au.AuthenticationAuditModule({"hours": 1}).run()
    bf = [f for f in r.findings if user in f.title]
    check("auth: brute-force pattern detected from REAL events", bool(bf) and bf[0].severity.value in ("HIGH", "CRITICAL"), [f.title for f in r.findings if f.status is Status.FAIL])
    check("auth: failed logons grouped by user in statistics", r.data["failed_by_user"].get(user, 0) >= 10, r.data["failed_by_user"])
    r24 = au.AuthenticationAuditModule({"hours": 24}).run(); r1 = au.AuthenticationAuditModule({"hours": 1}).run()
    check("auth: time interval selection narrows results", r1.data["event_count"] <= r24.data["event_count"], f"1h={r1.data['event_count']} 24h={r24.data['event_count']}")
    future = au.AuthenticationAuditModule({"hours": 0}).run()
    check("auth: zero-length interval returns nothing without error", future.error is None and future.data["event_count"] == 0)
    return time.time() - t0


# ============================================================ 4. read-only guarantee (commands, registry, event log)
class Recorder:
    def __init__(self): self.calls = []
    def __enter__(self):
        self.orig = subprocess.run
        def rec(args, *a, **k):
            self.calls.append(list(args)); return self.orig(args, *a, **k)
        winutil.subprocess.run = rec; return self
    def __exit__(self, *e): winutil.subprocess.run = self.orig


def reg_hash() -> str:
    h = hashlib.sha256()
    for key in (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
                r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy", r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                r"HKLM\SOFTWARE\Policies\Microsoft"):
        h.update(subprocess.run(["reg", "query", key, "/s"], capture_output=True).stdout)
    return h.hexdigest()


def evlog_info() -> tuple[int, int]:
    out = subprocess.run(["wevtutil", "gli", "Security"], capture_output=True).stdout.decode("oem", "replace")
    nums = re.findall(r":\s*(\d+)\s*$", out, re.M)
    return int(nums[-2]), int(nums[-1]) if len(nums) >= 2 else (0, 0)


DENY = re.compile(r"\b(Set|New|Remove|Add|Clear|Stop|Start|Restart|Enable|Disable|Install|Uninstall|Invoke|Out-File|Register|Unregister|Grant|Revoke|Reset|Write|Move|Copy|Rename)-[A-Za-z]+")


def read_only():
    before_reg = reg_hash()
    evb = subprocess.run(["wevtutil", "gli", "Security"], capture_output=True).stdout.decode("oem", "replace")
    first_before = re.search(r"oldestRecordNumber:\s*(\d+)", evb, re.I)
    with Recorder() as rec:
        s = Engine({"lab_dir": str(ROOT / "lab_ro")}).run()
    exes = sorted({Path(c[0]).name.lower() for c in rec.calls})
    check("read-only: only whoami/secedit/wevtutil/powershell were executed", set(exes) <= {"whoami", "secedit", "wevtutil", "powershell.exe", "whoami.exe", "secedit.exe", "wevtutil.exe"}, exes)
    check("read-only: secedit used only with /export", all("/export" in c for c in rec.calls if Path(c[0]).stem.lower() == "secedit"))
    check("read-only: wevtutil used only for queries (qe)", all(c[1] in ("qe", "gli") for c in rec.calls if Path(c[0]).stem.lower() == "wevtutil"))
    ps = [c[-1] for c in rec.calls if Path(c[0]).name.lower() == "powershell.exe"]
    bad = [m.group(0) for sc in ps for m in DENY.finditer(sc)]
    check("read-only: no state-changing PowerShell verbs in any script", not bad, bad or f"{len(ps)} scripts inspected")
    check("read-only: security-relevant registry unchanged by a full audit", reg_hash() == before_reg)
    eva = subprocess.run(["wevtutil", "gli", "Security"], capture_output=True).stdout.decode("oem", "replace")
    first_after = re.search(r"oldestRecordNumber:\s*(\d+)", eva, re.I)
    check("read-only: Security log not cleared/modified (oldest record unchanged)", first_before and first_after and first_before.group(1) == first_after.group(1))
    shutil.rmtree(ROOT / "lab_ro", ignore_errors=True)
    from modules import canary_credentials as cc
    cc.cleanup(ROOT / "lab_ro")
    return s


# ============================================================ 5. performance and scale
def performance(full_session):
    times = {r.module: round(r.duration_s, 2) for r in full_session.results}
    check("perf: every module finishes < 30 s", max(times.values()) < 30, times)
    tree = ROOT / "perf"; shutil.rmtree(tree, ignore_errors=True)
    t0 = time.perf_counter()
    for d in range(200):
        dd = tree / f"dir{d:03d}"; dd.mkdir(parents=True)
        for i in range(100):
            (dd / f"file{i}.{['json','ini','env','ps1','txt'][i % 5]}").write_text(f"name=x{i}\npassword=Fake_Perf_{d}_{i}\n" if i % 40 == 0 else f"name=x{i}\nvalue={i}\n")
    gen = time.perf_counter() - t0
    t0 = time.perf_counter(); hits, st = ca.scan_roots([tree], max_files=50000); cold = time.perf_counter() - t0
    check("perf: 20,000-file tree fully scanned, exactly the 600 seeded secrets found", st["files_scanned"] == 20000 and len(hits) == 600 and not st["truncated"], f"{st['files_scanned']} files, {len(hits)} hits")
    t0 = time.perf_counter(); ca.scan_roots([tree], max_files=50000); dt = time.perf_counter() - t0
    check("perf: cold scan (fresh files, Defender scans each on first read) < 120 s", cold < 120, f"{cold:.1f}s = {20000 / cold:.0f} files/s")
    check("perf: warm scan < 15 s", dt < 15, f"{dt:.1f}s = {20000 / dt:.0f} files/s")
    shutil.rmtree(tree, ignore_errors=True)
    from datetime import datetime, timedelta, timezone
    T0 = datetime(2026, 6, 1, tzinfo=timezone.utc)
    evs = [au.AuthEvent(4625 if i % 3 else 4624, T0 + timedelta(seconds=i), f"user{i % 500}", "PC", f"203.0.{(i // 250) % 250}.{i % 250}", "3") for i in range(200_000)]
    t0 = time.perf_counter(); au.analyze(evs); da = time.perf_counter() - t0
    check("perf: 200,000 events analyzed in < 20 s", da < 20, f"{da:.1f}s")
    pk = peak_mb()
    check("perf: peak memory of the whole harness measured and < 600 MB", 0 < pk < 600, f"{pk:.0f} MB")
    return {"module_times": times, "scan_20k_cold_s": round(cold, 2), "scan_20k_warm_s": round(dt, 2), "analyze_200k_s": round(da, 2), "peak_mb": round(pk)}


def main():
    perf = {}
    steps = [("seeded", seeded_detection), ("hostile", hostile_filesystem), ("auth", real_failed_logons)]
    for name, fn in steps:
        try:
            fn()
        except Exception as exc:
            import traceback; traceback.print_exc()
            check(f"{name}: harness step completed", False, repr(exc))
    try:
        sess = read_only(); perf = performance(sess)
    except Exception as exc:
        import traceback; traceback.print_exc(); check("read-only/perf step completed", False, repr(exc))
    shutil.rmtree(ROOT, ignore_errors=True)
    (OUT / "realworld.json").write_text(json.dumps({"results": RESULTS, "perf": perf}, indent=2), encoding="utf-8")
    bad = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(bad)}/{len(RESULTS)} checks passed")
    sys.exit(1 if bad else 0)


main()
