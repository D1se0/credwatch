"""Quality gates that keep CREDWATCH's promises true as the code evolves (static, AST based; run on any OS).

Promises: offline (no network libraries), read-only (no registry writes, files written only in known places),
no stray process execution (all commands go through core.winutil).
"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = [p for d in ("core", "modules", "interface") for p in (ROOT / d).glob("*.py")] + [ROOT / "main.py"]

NETWORK_MODULES = {"urllib", "urllib3", "http", "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "requests", "httpx", "aiohttp", "ssl",
                   "xmlrpc", "websocket", "websockets", "paramiko", "asyncio", "socketserver", "PySide6.QtNetwork", "PySide6.QtWebEngineCore"}
# modules allowed to create / modify / delete files, and why
WRITERS = {
    "core/logger.py": "local rotating log", "core/settings.py": "visible settings.json", "core/report_manager.py": "exports chosen by the user",
    "modules/canary_credentials.py": "fictitious canary files, only inside the lab dir", "modules/password_policy.py": "temp secedit export, removed after reading",
    "modules/credential_exposure.py": "lab cleanup via canary module", "main.py": "stdout/CONOUT$ redirection only",
}
WRITE_CALLS = {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "rmtree", "remove", "rename", "touch", "mkdtemp"}   # (str.replace and os.startfile do not write)
REG_WRITE = {"SetValue", "SetValueEx", "CreateKey", "CreateKeyEx", "DeleteKey", "DeleteKeyEx", "DeleteValue", "SaveKey", "LoadKey", "ConnectRegistry"}


def tree(p: Path) -> ast.AST:
    return ast.parse(p.read_text(encoding="utf-8"), filename=str(p))


def rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


def test_no_network_libraries_imported():
    bad = []
    for p in SRC:
        for n in ast.walk(tree(p)):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
            for name in names:
                if name.split(".")[0] in NETWORK_MODULES or name in NETWORK_MODULES:
                    bad.append((rel(p), name))
    assert not bad, bad


def test_socket_is_only_used_for_gethostname():
    uses = []
    for p in SRC:
        t = tree(p)
        if not any(isinstance(n, ast.Import) and any(a.name == "socket" for a in n.names) for n in ast.walk(t)):
            continue
        attrs = {n.attr for n in ast.walk(t) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "socket"}
        uses.append((rel(p), attrs))
    assert uses == [("core/system_info.py", {"gethostname"})], uses


def test_registry_is_never_written():
    bad = []
    for p in SRC:
        for n in ast.walk(tree(p)):
            if isinstance(n, ast.Attribute) and n.attr in REG_WRITE:
                bad.append((rel(p), n.attr))
    assert not bad, bad


def test_files_are_only_written_by_known_modules():
    offenders = {}
    for p in SRC:
        if rel(p) in WRITERS:
            continue
        for n in ast.walk(tree(p)):
            if isinstance(n, ast.Call):
                f = n.func
                if isinstance(f, ast.Attribute) and f.attr in WRITE_CALLS:
                    offenders.setdefault(rel(p), set()).add(f.attr)
                if isinstance(f, ast.Name) and f.id == "open" and len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and set("wax+") & set(str(n.args[1].value)):
                    offenders.setdefault(rel(p), set()).add("open(w)")
    assert not offenders, offenders


def test_processes_are_only_started_through_winutil():
    allowed = {"core/winutil.py", "core/permissions.py"}   # permissions: list2cmdline for the user-initiated UAC relaunch
    bad = []
    for p in SRC:
        for n in ast.walk(tree(p)):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""]
                if "subprocess" in mods and rel(p) not in allowed:
                    bad.append((rel(p), "subprocess"))
            if isinstance(n, ast.Attribute) and n.attr in ("system", "popen", "Popen") and isinstance(n.value, ast.Name) and n.value.id in ("os", "subprocess"):
                bad.append((rel(p), n.attr))
    assert not bad, bad


def test_no_shell_true_and_no_eval():
    bad = []
    for p in SRC:
        for n in ast.walk(tree(p)):
            if isinstance(n, ast.keyword) and n.arg == "shell" and isinstance(n.value, ast.Constant) and n.value.value is True:
                bad.append((rel(p), "shell=True"))
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("eval", "exec", "compile", "__import__") and rel(p) != "interface/pages.py":
                bad.append((rel(p), n.func.id))
    assert not bad, bad
