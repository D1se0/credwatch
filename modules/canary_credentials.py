"""Canary credentials: fictitious, clearly-marked secrets planted ONLY inside a lab directory.

Nothing here is a real credential. The module writes exclusively under the lab directory, records what it
wrote in a manifest and removes only files listed in that manifest (path-checked to stay inside the lab).
"""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from core.winutil import as_list, powershell_json

CANARY_USER = "lab_user"
CANARY_PASSWORD = "FAKE_LAB_SECRET_2026"
MARK_USER, MARK_PASS, MARK_ID = "CREDWATCH_CANARY_USERNAME", "CREDWATCH_CANARY_PASSWORD", "CREDWATCH_CANARY_ID"
MANIFEST = ".credwatch_lab.json"
BROAD_SIDS = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-4": "Interactive users"}


@dataclass(frozen=True)
class Template:
    rel: str
    leak: str           # how such a leak happens in real life
    impact: str
    body: str           # {cid}, {u}, {p} placeholders


TEMPLATES: tuple[Template, ...] = (
    Template("exposed_share/.env", "Environment file left on a shared folder or committed to a repository",
             "Anyone with read access to the share obtains application credentials.",
             f"{MARK_USER}={{u}}\n{MARK_PASS}={{p}}\n{MARK_ID}={{cid}}\n"),
    Template("app/config.json", "Application configuration with embedded credentials",
             "Configuration is routinely backed up, synced and shared; the secret travels with it.",
             '{{\n  "database": {{\n    "' + MARK_USER + '": "{u}",\n    "' + MARK_PASS + '": "{p}"\n  }},\n  "' + MARK_ID + '": "{cid}"\n}}\n'),
    Template("app/settings.ini", "INI file with plaintext credentials",
             "Plaintext INI files are trivially readable by any process running as the user.",
             f"[database]\n{MARK_USER}={{u}}\n{MARK_PASS}={{p}}\n{MARK_ID}={{cid}}\n"),
    Template("app/web.config", "web.config / appSettings with credentials",
             "Web server file disclosure bugs or backup copies expose the secret.",
             '<?xml version="1.0"?>\n<configuration>\n  <appSettings>\n    <add key="' + MARK_USER + '" value="{u}" />\n'
             '    <add key="' + MARK_PASS + '" value="{p}" />\n    <add key="' + MARK_ID + '" value="{cid}" />\n  </appSettings>\n</configuration>\n'),
    Template("scripts/deploy.ps1", "Hard-coded credential in a PowerShell automation script",
             "Scripts are copied between machines, logged by script-block logging and stored in repositories.",
             f"# lab script\n${MARK_USER} = \"{{u}}\"\n${MARK_PASS} = \"{{p}}\"\n# {MARK_ID}={{cid}}\n"),
    Template("scripts/backup.bat", "Credential passed on a batch file command line",
             "Command lines are visible in process listings, event 4688 and shell history.",
             f"@echo off\nrem {MARK_ID}={{cid}}\nset {MARK_USER}={{u}}\nset {MARK_PASS}={{p}}\n"),
    Template("logs/app.log", "Secret written to an application log",
             "Logs are collected by many tools and read by many people; the secret outlives rotation.",
             f"2026-01-01 10:00:00 INFO login attempt {MARK_USER}={{u}} {MARK_PASS}={{p}} {MARK_ID}={{cid}}\n"),
    Template("notes/passwords.txt", "Passwords kept in a plain text note",
             "Plaintext notes are the first place an intruder or infostealer looks.",
             f"my lab login\n{MARK_USER}: {{u}}\n{MARK_PASS}: {{p}}\n{MARK_ID}: {{cid}}\n"),
)


@dataclass(slots=True)
class CanaryHit:
    path: str
    line: int
    marker: str


def default_lab_dir() -> Path:
    from core import paths
    return paths.local_dir() / "lab"


def _inside(base: Path, p: Path) -> bool:
    try:
        p.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def create_canaries(lab_dir: Path) -> dict:
    """Write fictitious canary files; returns the manifest."""
    lab_dir.mkdir(parents=True, exist_ok=True)
    cid = secrets.token_hex(4)
    files = []
    for t in TEMPLATES:
        p = lab_dir / t.rel
        if not _inside(lab_dir, p):
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t.body.format(u=CANARY_USER, p=CANARY_PASSWORD, cid=cid), encoding="utf-8")
        files.append(t.rel.replace("\\", "/"))
    manifest = {"tool": "CREDWATCH", "canary_id": cid, "note": "All values are fictitious lab data.", "files": files}
    (lab_dir / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def load_manifest(lab_dir: Path) -> dict | None:
    try:
        return json.loads((lab_dir / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def scan_canaries(roots: list[Path], max_files: int = 5000) -> list[CanaryHit]:
    """Locate canary markers/values in any text file under ``roots`` (lab-sized trees)."""
    hits: list[CanaryHit] = []
    n = 0
    for root in roots:
        for dirpath, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(dirpath, d))]
            for name in names:
                n += 1
                if n > max_files:
                    return hits
                p = Path(dirpath, name)
                try:
                    if p.stat().st_size > 1_000_000:
                        continue
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    if CANARY_PASSWORD in line or MARK_PASS in line or MARK_USER in line:
                        hits.append(CanaryHit(str(p), i, MARK_PASS if (CANARY_PASSWORD in line or MARK_PASS in line) else MARK_USER))
    return hits


def broad_readers(path: Path) -> list[str]:
    """Broad principals (Everyone/Users/Authenticated Users) with read access to ``path`` (ACL metadata)."""
    # Pure .NET, rules already as SIDs: no Get-Acl (its module fails to autoload on GitHub runners) and no account-name lookup.
    script = ("$sids='S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-4';$rx='Read|Modify|FullControl|ListDirectory';"
              f"$p='{str(path).replace(chr(39), chr(39) * 2)}';"
              "$acl=if([IO.Directory]::Exists($p)){[IO.Directory]::GetAccessControl($p)}elseif([IO.File]::Exists($p)){[IO.File]::GetAccessControl($p)}else{return};"
              "@(foreach($a in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){"
              "if($a.AccessControlType -eq 'Allow'){$s=$a.IdentityReference.Value;"
              "if(($sids -contains $s) -and ($a.FileSystemRights.ToString() -match $rx)){$s}}}) | ConvertTo-Json -Compress")
    return sorted({BROAD_SIDS.get(s, s) for s in as_list(powershell_json(script)) if isinstance(s, str)})


def cleanup(lab_dir: Path) -> int:
    """Remove only manifest-listed canary files inside ``lab_dir``. Returns files removed."""
    m = load_manifest(lab_dir)
    if not m:
        return 0
    removed = 0
    for rel in m.get("files", []):
        p = lab_dir / rel
        if _inside(lab_dir, p) and p.is_file():
            p.unlink()
            removed += 1
    (lab_dir / MANIFEST).unlink(missing_ok=True)
    for d in sorted((x for x in lab_dir.rglob("*") if x.is_dir()), key=lambda x: -len(x.parts)):
        try:
            d.rmdir()          # only succeeds when empty
        except OSError:
            pass
    try:
        lab_dir.rmdir()        # only if now empty
    except OSError:
        pass
    return removed
