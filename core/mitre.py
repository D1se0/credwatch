"""MITRE ATT&CK mapping: which techniques the failed findings expose, grouped by tactic (for the report, the CLI and the GUI)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# technique id -> (name, tactic). Covers every technique referenced by CREDWATCH findings.
TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1003.003": ("OS Credential Dumping: NTDS", "Credential Access"),
    "T1003.005": ("OS Credential Dumping: Cached Domain Credentials", "Credential Access"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1078": ("Valid Accounts", "Defense Evasion"),
    "T1078.002": ("Valid Accounts: Domain Accounts", "Defense Evasion"),
    "T1078.003": ("Valid Accounts: Local Accounts", "Defense Evasion"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1087.002": ("Account Discovery: Domain Account", "Discovery"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1134.005": ("Access Token Manipulation: SID-History Injection", "Privilege Escalation"),
    "T1136.002": ("Create Account: Domain Account", "Persistence"),
    "T1187": ("Forced Authentication", "Credential Access"),
    "T1210": ("Exploitation of Remote Services", "Lateral Movement"),
    "T1548.002": ("Abuse Elevation Control: Bypass User Account Control", "Privilege Escalation"),
    "T1550": ("Use Alternate Authentication Material", "Lateral Movement"),
    "T1550.002": ("Use Alternate Authentication Material: Pass the Hash", "Lateral Movement"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1552.002": ("Unsecured Credentials: Credentials in Registry", "Credential Access"),
    "T1552.006": ("Unsecured Credentials: Group Policy Preferences", "Credential Access"),
    "T1555.004": ("Credentials from Password Stores: Windows Credential Manager", "Credential Access"),
    "T1557": ("Adversary-in-the-Middle", "Credential Access"),
    "T1557.001": ("Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay", "Credential Access"),
    "T1558": ("Steal or Forge Kerberos Tickets", "Credential Access"),
    "T1558.001": ("Steal or Forge Kerberos Tickets: Golden Ticket", "Credential Access"),
    "T1558.003": ("Steal or Forge Kerberos Tickets: Kerberoasting", "Credential Access"),
    "T1558.004": ("Steal or Forge Kerberos Tickets: AS-REP Roasting", "Credential Access"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    "T1562.004": ("Impair Defenses: Disable or Modify System Firewall", "Defense Evasion"),
    "T1574.007": ("Hijack Execution Flow: Path Interception by PATH Environment Variable", "Persistence"),
    "T1574.009": ("Hijack Execution Flow: Path Interception by Unquoted Path", "Persistence"),
    "T1649": ("Steal or Forge Authentication Certificates", "Credential Access"),
}
TACTIC_ORDER = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement"]
_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass
class TechniqueExposure:
    id: str
    name: str
    tactic: str
    severity: str = "INFO"                      # worst severity among failing findings
    findings: list[str] = field(default_factory=list)


def technique_ids(reference: str) -> list[str]:
    return list(dict.fromkeys(_ID.findall(reference or "")))


def exposure(findings: list[dict]) -> dict:
    """``findings`` are finding dicts (``Finding.to_dict()``). Only FAIL findings expose a technique.
    Returns {tactics: {tactic: [technique dicts]}, techniques: n, tactic_count: n}."""
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    found: dict[str, TechniqueExposure] = {}
    for f in findings:
        if f.get("status") != "FAIL":
            continue
        for tid in technique_ids(f.get("reference", "")):
            name, tactic = TECHNIQUES.get(tid, (tid, "Other"))
            t = found.setdefault(tid, TechniqueExposure(tid, name, tactic))
            t.findings.append(f["id"])
            if order.index(f["severity"]) > order.index(t.severity):
                t.severity = f["severity"]
    tactics: dict[str, list[dict]] = {}
    for t in sorted(found.values(), key=lambda x: (-order.index(x.severity), x.id)):
        tactics.setdefault(t.tactic, []).append({"id": t.id, "name": t.name, "severity": t.severity, "findings": t.findings})
    ordered = {k: tactics[k] for k in TACTIC_ORDER if k in tactics} | {k: v for k, v in tactics.items() if k not in TACTIC_ORDER}
    return {"tactics": ordered, "techniques": len(found), "tactic_count": len(ordered)}
