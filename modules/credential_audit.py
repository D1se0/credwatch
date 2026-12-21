"""Module 2: Credential Audit - finds files that appear to contain embedded secrets.

Safety guarantees
- Only the CURRENT user's profile (+ Public, Temp, inetpub) is scanned; other users' profiles are not touched.
- A matched value is redacted immediately (``core.redaction.redact``); the original is never stored,
  logged or exported. Only the file, line number, secret type and a length bucket are kept.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from core.models import Finding, ModuleResult, Severity, Status
from core.redaction import redact
from modules.base import AuditModule

SCAN_EXT = {".env", ".xml", ".json", ".ini", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".config",
            ".conf", ".cfg", ".yml", ".yaml", ".properties", ".toml", ".txt", ".log"}
SCAN_NAMES = {".git-credentials", ".npmrc", ".pypirc", ".netrc", "_netrc", "credentials", "config.json",
              "consolehost_history.txt", "web.config", "appsettings.json", "wp-config.php", "id_rsa", "id_ed25519",
              "id_ecdsa", "id_dsa"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "site-packages", ".venv", "venv", "$recycle.bin", "cache",
             "code cache", "gpucache", "windowsapps", "onedrivetemp", ".cache", "pip", "npm-cache"}
MAX_FILE_BYTES = 1_000_000
LINE_LIMIT = 20_000

_KEYS = r"(?:password|passwd|pwd|token|api[_-]?key|access[_-]?key|client[_-]?secret|secret|credentials?|authorization)"
_ASSIGN = re.compile(rf"(?P<key>{_KEYS})[\"']?\s*(?P<sep>[:=])(?P<ws>\s*)(?P<q>[\"']?)(?P<val>[^\s\"'<>&;,]{{3,200}})", re.I)
_XML_TAG = re.compile(rf"<[\w.:-]*?(?P<key>{_KEYS})\b[^>]*>\s*(?P<val>[^<\s][^<]{{2,200}}?)\s*</", re.I)
_APPKV = re.compile(rf"key\s*=\s*[\"'][\w.:-]*?(?P<key>{_KEYS})[\"']\s+value\s*=\s*[\"'](?P<val>[^\"']{{3,200}})[\"']", re.I)
_BEARER = re.compile(r"(?:bearer|basic)\s+(?P<val>[A-Za-z0-9._~+/=-]{8,})", re.I)
_PRIVKEY = re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")

_PLACEHOLDERS = {"password", "passwd", "changeme", "change_me", "xxx", "xxxx", "null", "none", "true", "false",
                 "example", "your_password", "yourpassword", "secret", "token", "read-host", "get-credential",
                 "prompt", "undefined", "string", "required", "optional", "bearer", "basic", "env", "args"}
_BAD_START = "$%{<([@*"

KIND_BASE = {"password": Severity.HIGH, "secret": Severity.HIGH, "api_key": Severity.HIGH, "token": Severity.HIGH,
             "private_key": Severity.HIGH, "credentials": Severity.MEDIUM, "authorization": Severity.MEDIUM}
RECOMMEND = {
    "password": "Remove the plaintext password; use Windows Credential Manager, DPAPI, a secrets vault or an interactive prompt, and rotate the exposed password.",
    "secret": "Move the secret to a vault/secure store, remove it from the file and rotate it.",
    "api_key": "Revoke and rotate the API key; load keys from a secrets store or protected environment, never from files in the profile.",
    "token": "Revoke the token, issue a new one with least privilege and keep it out of plaintext files.",
    "credentials": "Replace embedded credentials with integrated authentication or a secrets store.",
    "authorization": "Do not persist Authorization headers; request short-lived tokens at runtime.",
    "private_key": "Protect private keys with a passphrase, restrict file permissions to the owner and store them in an agent/HSM.",
}


@dataclass(slots=True)
class Hit:
    path: str
    line: int
    kind: str
    key: str
    redacted: str


def _kind(key: str) -> str:
    k = key.lower().replace("-", "_")
    if k in ("password", "passwd", "pwd"):
        return "password"
    if k.startswith("token"):
        return "token"
    if "api" in k or k.startswith("access"):
        return "api_key"
    if "secret" in k:
        return "secret"
    if k.startswith("credential"):
        return "credentials"
    return "authorization"


def _placeholder(v: str) -> bool:
    lv = v.lower()
    return (lv in _PLACEHOLDERS or v[0] in _BAD_START or len(set(v)) == 1
            or lv.startswith(("env:", "process.env", "os.environ", "getenv", "config", "[redacted")))


def scan_line(line: str) -> Iterator[tuple[str, str, str]]:
    """Yield (kind, key, redacted) for each probable secret on a line. The raw value is not returned."""
    line = line[:LINE_LIMIT]
    seen: set[tuple[str, int]] = set()
    for rx in (_APPKV, _XML_TAG, _ASSIGN):
        for m in rx.finditer(line):
            key, val = m.group("key"), m.group("val").strip()
            if key.lower() == "authorization" and val.lower() in ("bearer", "basic"):
                b = _BEARER.search(line, m.start())
                if not b:
                    continue
                val = b.group("val")
            gd = m.groupdict()
            if gd.get("sep") == ":" and gd.get("ws") and not gd.get("q") and val.isalpha() and key.lower() != "authorization":
                continue          # prose such as "Reset your password: contact admin" / "Unsecured Credentials: Credentials In Files"
            if not val or _placeholder(val) or (key.lower(), m.start()) in seen:
                continue
            seen.add((key.lower(), m.start()))
            yield _kind(key), key.lower(), redact(val)


def _lp(p: str) -> str:
    """Extended-length form (\\\\?\\) for paths near MAX_PATH so deep trees are not silently skipped."""
    if os.name == "nt" and len(p) >= 240 and not p.startswith("\\\\?\\"):
        return "\\\\?\\UNC\\" + p[2:] if p.startswith("\\\\") else "\\\\?\\" + p
    return p


def _clean(p: str) -> str:
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    return p[4:] if p.startswith("\\\\?\\") else p


def scan_file(path: Path) -> list[Hit]:
    hits: list[Hit] = []
    real = Path(_lp(str(path)))
    try:
        if real.stat().st_size > MAX_FILE_BYTES:
            return hits
        raw = real.read_bytes()
    except OSError:
        return hits
    if b"\x00" in raw[:4096] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return hits  # binary
    text = raw.decode("utf-16", "replace") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8", "replace")
    if _PRIVKEY.search(text[:4096]):
        hits.append(Hit(str(path), 1, "private_key", "private key", "[PRIVATE KEY BLOCK]"))
        return hits
    for n, line in enumerate(text.splitlines(), 1):
        for kind, key, red in scan_line(line):
            hits.append(Hit(str(path), n, kind, key, red))
    del raw, text
    return hits


def _wanted(name: str) -> bool:
    n = name.lower()
    return (os.path.splitext(n)[1] in SCAN_EXT or n in SCAN_NAMES or n.startswith(".env") or n.endswith(".env"))


def lab_exclusions(extra: str | None = None) -> set[str]:
    """Normalized paths of the canary lab(s): intentionally fictitious data, never reported as real exposure."""
    from modules.canary_credentials import default_lab_dir
    paths = [default_lab_dir()] + ([Path(extra)] if extra else [])
    return {os.path.normcase(os.path.abspath(str(p))).rstrip("\\/") for p in paths}


def iter_files(roots: list[Path], max_depth: int = 8, exclude: set[str] | None = None) -> Iterator[Path]:
    exclude = exclude if exclude is not None else lab_exclusions()
    for root in roots:
        if not root.is_dir():
            continue
        stack = [(Path(os.path.abspath(root)), 0)]
        while stack:
            cur, depth = stack.pop()
            try:
                with os.scandir(_lp(str(cur))) as it:
                    for e in it:
                        try:
                            if e.is_symlink() or e.is_junction():
                                continue
                            if e.is_dir():
                                low = e.path.lower().rstrip("\\/")
                                if (e.name.lower() in SKIP_DIRS or low.endswith(("\\appdata\\local", "\\appdata\\locallow"))
                                        or os.path.normcase(os.path.abspath(e.path)).rstrip("\\/") in exclude or depth >= max_depth):
                                    continue
                                stack.append((Path(_clean(e.path)), depth + 1))
                            elif e.is_file() and _wanted(e.name):
                                yield Path(_clean(e.path))
                        except OSError:
                            continue
            except OSError:
                continue


def default_roots() -> list[Path]:
    env = os.environ
    cands = [env.get("USERPROFILE"), env.get("PUBLIC"), os.path.join(env.get("LOCALAPPDATA", ""), "Temp") if env.get("LOCALAPPDATA") else None,
             r"C:\inetpub"]
    return [Path(c) for c in cands if c]


def scan_roots(roots: list[Path], max_files: int = 30_000, time_budget_s: float = 90.0, lab_dir: str | None = None) -> tuple[list[Hit], dict]:
    t0 = time.perf_counter()
    hits: list[Hit] = []
    scanned = 0
    truncated = False
    for f in iter_files(roots, exclude=lab_exclusions(lab_dir)):
        if scanned >= max_files or time.perf_counter() - t0 > time_budget_s:
            truncated = True
            break
        scanned += 1
        hits.extend(scan_file(f))
    return hits, {"files_scanned": scanned, "truncated": truncated, "elapsed_s": round(time.perf_counter() - t0, 2)}


def _risk(kinds: set[str], count: int, shared: bool) -> Severity:
    rank = max(KIND_BASE[k].rank for k in kinds)
    if shared or count >= 5:
        rank += 1
    return [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL][min(rank, 4)]


def build_findings(hits: list[Hit], prefix: str = "CW-CRED", limit: int = 300) -> list[Finding]:
    by_file: dict[str, list[Hit]] = {}
    for h in hits:
        by_file.setdefault(h.path, []).append(h)
    out: list[Finding] = []
    for i, (path, hs) in enumerate(sorted(by_file.items()), 1):
        if i > limit:
            out.append(Finding(f"{prefix}-{i:03d}", "More files with probable secrets not listed",
                               f"{len(by_file) - limit} additional files exceeded the report limit.",
                               Severity.INFO, Status.INFO))
            break
        kinds = {h.kind for h in hs}
        shared = "\\users\\public\\" in path.lower() or "\\inetpub\\" in path.lower()
        order = sorted(kinds, key=lambda k: -KIND_BASE[k].rank)
        out.append(Finding(
            id=f"{prefix}-{i:03d}", title=f"Probable secrets in {os.path.basename(path)}",
            description=f"File contains {len(hs)} probable embedded secret(s): {', '.join(sorted(kinds))}.",
            severity=_risk(kinds, len(hs), shared),
            evidence=[f"{path}", *[f"line {h.line}: {h.key} = {h.redacted}" for h in hs[:10]],
                      *([f"... {len(hs) - 10} more"] if len(hs) > 10 else [])],
            impact="Anyone able to read this file (other local users, malware, backups, sync clients) can reuse the credential (MITRE T1552.001).",
            recommendation=RECOMMEND[order[0]], reference="MITRE ATT&CK T1552.001 Credentials In Files"))
    return out


class CredentialAuditModule(AuditModule):
    key = "credential_audit"
    title = "Credential Audit"

    def collect(self, result: ModuleResult) -> None:
        roots = [Path(p) for p in self.options.get("paths", [])] or default_roots()
        self.progress("Scanning files for exposed secrets", 10)
        hits, stats = scan_roots(roots, self.options.get("max_files", 30_000), self.options.get("time_budget_s", 90.0), self.options.get("lab_dir"))
        kinds: dict[str, int] = {}
        for h in hits:
            kinds[h.kind] = kinds.get(h.kind, 0) + 1
        result.data.update(stats, roots=[str(r) for r in roots], files_with_secrets=len({h.path for h in hits}),
                           hits_by_kind=kinds)
        result.findings.extend(build_findings(hits))
        if not hits:
            result.findings.append(Finding(
                "CW-CRED-000", "No probable plaintext secrets found", f"{stats['files_scanned']} files scanned.",
                Severity.INFO, Status.PASS))
        if stats["truncated"]:
            result.findings.append(Finding("CW-CRED-998", "Scan truncated", "File or time budget reached; results are partial.",
                                           Severity.INFO, Status.INFO))
