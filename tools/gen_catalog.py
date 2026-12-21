"""Generate docs/FINDINGS_CATALOG.md and the website data (site/src/data/*.json) from the source code (AST), so docs and site cannot drift from the implementation."""
import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
MODS = [("system_info_module.py", "system_info", "1 · System Information"), ("credential_audit.py", "credential_audit", "2 · Credential Audit"),
        ("windows_security.py", "windows_security", "3 · Windows Credential Security"), ("authentication_audit.py", "authentication_audit", "4 · Authentication Analysis"),
        ("password_policy.py", "password_policy", "5 · Password Policy"), ("credential_exposure.py", "credential_exposure", "6 · Credential Exposure"),
        ("suspicious_configurations.py", "security_config", "7 · Security Configuration"), ("active_directory.py", "active_directory", "8 · Active Directory")]


def s(n):
    return str(n.value) if isinstance(n, ast.Constant) else (ast.unparse(n) if n is not None else "")


def sevs(n):
    found = []
    for x in ast.walk(n):
        if isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name) and x.value.id == "Severity" and x.attr != "INFO":
            found.append(x.attr)
    return "/".join(dict.fromkeys(found)) or "INFO"


def collect() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for fname, key, _title in MODS:
        t = ast.parse((ROOT / "modules" / fname).read_text(encoding="utf-8"))
        consts = {n.targets[0].id: n.value.value for n in t.body if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                  and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)}      # module-level string constants (e.g. REF_KERB)
        rows = {}
        for n in ast.walk(t):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("check", "Finding")):
                continue
            kw = {k.arg: k.value for k in n.keywords}
            idn = n.args[0] if n.args else kw.get("id")
            ttn = n.args[1] if len(n.args) > 1 else kw.get("title")
            if idn is None or ttn is None:
                continue
            fid, ttl = s(idn), s(ttn)
            if not fid.startswith("CW-"):
                continue
            sevn = n.args[3] if len(n.args) > 3 else kw.get("severity")
            sev = sevs(sevn) if sevn is not None else ("?" if n.func.id == "check" else "INFO")
            rn = kw.get("reference")
            ref = rn.value if isinstance(rn, ast.Constant) else consts.get(rn.id, "") if isinstance(rn, ast.Name) else ""
            rows[(fid, ttl)] = {"id": fid, "title": re.sub(r"^f['\"]|['\"]$", "", ttl).replace("{", "‹").replace("}", "›"), "type": n.func.id, "severity": sev,
                                "module": key, "reference": ref}
        out[key] = sorted(rows.values(), key=lambda r: r["id"])
    # the Active Directory module reuses the password-policy rules for the DOMAIN policy (ids CW-ADP-*)
    for r in out["password_policy"]:
        if re.match(r"CW-PWD-00[1-9]$", r["id"]) and r["type"] == "check":
            out["active_directory"].append({**r, "id": r["id"].replace("CW-PWD", "CW-ADP"), "title": r["title"] + " (domain)", "module": "active_directory"})
    out["active_directory"].sort(key=lambda r: r["id"])
    return out


SUPPLEMENT = [
    {"id": "CW-SEC-010..012", "title": "Firewall enabled (domain / private / public profile)", "type": "check", "severity": "HIGH", "module": "security_config", "reference": "CIS Win11 Windows Defender Firewall; MITRE T1562.004"},
    {"id": "CW-SEC-060..068", "title": "Unnecessary service running (Telnet, RemoteRegistry, SNMP, FTP, WebClient, UPnP, IIS, ...)", "type": "check", "severity": "HIGH/MEDIUM/LOW", "module": "security_config", "reference": "MITRE T1021"},
    {"id": "CW-CRED-NNN", "title": "Probable secrets in <file> (one finding per file)", "type": "Finding", "severity": "CRITICAL/HIGH/MEDIUM", "module": "credential_audit", "reference": "MITRE ATT&CK T1552.001 Credentials In Files"},
    {"id": "CW-AUTH-NNN", "title": "Brute force / password spraying / Kerberoasting / AS-REP exposure / lockouts / off-hours and public-IP logons", "type": "Finding", "severity": "CRITICAL/HIGH/MEDIUM/LOW", "module": "authentication_audit", "reference": "MITRE ATT&CK T1110; T1110.001; T1110.003; T1558.003; T1558.004; T1133"},
]


def main() -> None:
    data = collect()
    for r in SUPPLEMENT:
        data[r["module"]].append(r)
    total = sum(len(v) for v in data.values())
    md = ["# CREDWATCH findings catalog", "", "Generated from the source code by `tools/gen_catalog.py`. A **check** yields PASS or FAIL; a **finding** is informational or an error report.", "",
          f"**{total} statically defined finding definitions** across 8 modules, plus the dynamically numbered families at the end.", "",
          "Severity shows the level used when the control FAILS (several values mean it depends on the measured value).", ""]
    for _f, key, title in MODS:
        md += [f"## {title}", "", "| ID | Title | Type | Severity on failure |", "|---|---|---|---|"] + [f"| `{r['id']}` | {r['title']} | {r['type']} | {r['severity']} |" for r in data[key]] + [""]
    md += ["## Dynamically numbered findings", "", "| Pattern | Produced by | Severity |", "|---|---|---|",
           "| `CW-CRED-NNN` | one per file with probable secrets (Credential Audit) | base by secret type (password/secret/api_key/token/private key = HIGH, credentials/authorization = MEDIUM); +1 level when the file has 5+ secrets or sits in a shared location (Public, inetpub) |",
           "| `CW-AUTH-NNN` | brute force, password spraying, lockouts, off-hours / public-IP logons, explicit credentials, privileged logons, Kerberoasting, AS-REP exposure, Kerberos pre-auth failures, NTLM validation failures | HIGH/CRITICAL (CRITICAL if a successful logon followed the burst or it is 5x the threshold), MEDIUM, LOW, INFO |",
           "| `CW-AUTH-Enn` | Security log query failed (usually not elevated) | ERROR (does not affect the score) |",
           "| `CW-ADS-NNN` | one per SYSVOL / logon-script file with plaintext secrets (Active Directory) | as `CW-CRED-NNN` |",
           "| `CW-EXP-NNN` | one per canary location found by the simulator | INFO status (simulation; never scored) |", ""]
    (ROOT / "docs" / "FINDINGS_CATALOG.md").write_text("\n".join(md), encoding="utf-8")
    site = ROOT / "site" / "src" / "data"
    if site.is_dir():
        from core import mitre
        flat = [r for _f, key, _t in MODS for r in data[key]]
        (site / "catalog.json").write_text(json.dumps(flat, ensure_ascii=False, indent=1), encoding="utf-8")
        tech = []
        for tid, (name, tactic) in mitre.TECHNIQUES.items():
            tech.append({"id": tid, "name": name, "tactic": tactic, "checks": sorted({r["id"] for r in flat if tid in r["reference"]})})
        (site / "mitre.json").write_text(json.dumps({"order": mitre.TACTIC_ORDER, "techniques": tech}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"catalog: {total} definitions; site data: {'written' if site.is_dir() else 'skipped'}")


if __name__ == "__main__":
    main()
