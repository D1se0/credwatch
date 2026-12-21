"""Module 5: Password Policy Auditor. Reads policy settings only; never touches passwords."""
from __future__ import annotations

import ctypes
import os
import shutil
import tempfile
from datetime import datetime, timezone

from core.models import Finding, ModuleResult, Severity, Status
from core.permissions import is_admin
from core.system_info import host_role, local_users
from core.winutil import IS_WINDOWS, run
from modules.base import AuditModule, check

REF = "CIS Microsoft Windows 11 Benchmark (Account Policies); NIST SP 800-63B"
FOREVER = 0xFFFFFFFF


def _read_secedit() -> dict | None:
    tmp = tempfile.mkdtemp(prefix="cw_")
    try:
        cfg = os.path.join(tmp, "p.inf")
        if not run(["secedit", "/export", "/cfg", cfg, "/areas", "SECURITYPOLICY"], 60).ok or not os.path.exists(cfg):
            return None
        with open(cfg, "rb") as fh:
            text = fh.read().decode("utf-16", "replace")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    pol, section = {}, ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[System Access]" and "=" in line:
            k, v = (s.strip() for s in line.split("=", 1))
            try:
                pol[k] = int(v)
            except ValueError:
                pol[k] = v
    return pol or None


def _read_netapi() -> dict | None:
    """Unprivileged fallback via NetUserModalsGet (no complexity / clear-text flags)."""
    if not IS_WINDOWS:
        return None
    from ctypes import wintypes as w
    api = ctypes.windll.netapi32
    out: dict = {}
    for level, fields in ((0, ("min_len", "max_age", "min_age", "force_logoff", "history")),
                          (3, ("lock_duration", "lock_window", "lock_threshold"))):
        buf = ctypes.c_void_p()
        if api.NetUserModalsGet(None, level, ctypes.byref(buf)) != 0:
            return None
        vals = (w.DWORD * len(fields)).from_address(buf.value)
        out.update({f: int(v) for f, v in zip(fields, vals)})
        api.NetApiBufferFree(buf)
    d = lambda s: -1 if s == FOREVER else s // 86400  # noqa: E731
    m = lambda s: -1 if s == FOREVER else s // 60      # noqa: E731
    return {"MinimumPasswordLength": out["min_len"], "MaximumPasswordAge": d(out["max_age"]),
            "MinimumPasswordAge": out["min_age"] // 86400, "PasswordHistorySize": out["history"],
            "LockoutBadCount": out["lock_threshold"], "LockoutDuration": m(out["lock_duration"]),
            "ResetLockoutCount": out["lock_window"] // 60}


def read_policy() -> tuple[dict | None, str]:
    p = _read_secedit()
    if p:
        return p, "secedit"
    p = _read_netapi()
    return (p, "netapi") if p else (None, "unavailable")


def evaluate_policy(p: dict, prefix: str = "CW-PWD", scope: str = "") -> list[Finding]:
    """Pure function: policy dict -> findings (unit-testable). ``prefix``/``scope`` let the AD module reuse it for the domain policy."""
    out = _evaluate_policy(p)
    if prefix != "CW-PWD" or scope:
        for x in out:
            x.id = x.id.replace("CW-PWD", prefix, 1)
            if scope:
                x.title = f"{x.title} ({scope})"
    return out


def _evaluate_policy(p: dict) -> list[Finding]:
    f: list[Finding] = []
    g = p.get
    n = g("MinimumPasswordLength")
    if n is not None:
        sev = Severity.HIGH if n < 8 else Severity.MEDIUM
        f.append(check("CW-PWD-001", "Minimum password length", n >= 14, sev,
                       f"Minimum password length is {n} (recommended: 14 or more).", evidence=[f"MinimumPasswordLength = {n}"],
                       impact="Short or empty passwords are cracked or guessed quickly (MITRE T1110).",
                       recommendation="Set 'Minimum password length' to at least 14 (Local Security Policy > Account Policies).", reference=REF))
    c = g("PasswordComplexity")
    if c is not None:
        f.append(check("CW-PWD-002", "Password complexity requirement", c == 1,
                       Severity.MEDIUM if (n or 0) < 14 else Severity.LOW,
                       "Password complexity is not enforced.", evidence=[f"PasswordComplexity = {c}"],
                       impact="Without complexity or long passphrases, weak passwords are accepted.",
                       recommendation="Enable 'Password must meet complexity requirements' or enforce length >= 14 plus a banned-password list.", reference=REF))
    a = g("MaximumPasswordAge")
    if a is not None:
        f.append(check("CW-PWD-003", "Maximum password age", 0 < a <= 365, Severity.LOW,
                       "Passwords never expire." if a in (-1, 0) or a > 365 else "", evidence=[f"MaximumPasswordAge = {a} days"],
                       impact="A leaked password stays valid indefinitely.",
                       recommendation="Set a maximum age of 365 days or less, or adopt breach-driven rotation (NIST 800-63B).", reference=REF))
    ma = g("MinimumPasswordAge")
    if ma is not None:
        f.append(check("CW-PWD-004", "Minimum password age", ma >= 1, Severity.LOW,
                       "Users can change passwords repeatedly to cycle back to an old one.",
                       evidence=[f"MinimumPasswordAge = {ma} days"], recommendation="Set minimum password age to at least 1 day.", reference=REF))
    h = g("PasswordHistorySize")
    if h is not None:
        f.append(check("CW-PWD-005", "Password history", h >= 24, Severity.MEDIUM if h == 0 else Severity.LOW,
                       f"Only {h} previous passwords are remembered (recommended: 24).", evidence=[f"PasswordHistorySize = {h}"],
                       impact="Old (possibly compromised) passwords can be reused.",
                       recommendation="Set 'Enforce password history' to 24.", reference=REF))
    t = g("LockoutBadCount")
    if t is not None:
        sev = Severity.HIGH if t == 0 else Severity.MEDIUM
        f.append(check("CW-PWD-006", "Account lockout threshold", 1 <= t <= 10, sev,
                       "Accounts never lock after failed logons." if t == 0 else f"Lockout threshold {t} is too permissive (max 10).",
                       evidence=[f"LockoutBadCount = {t}"],
                       impact="Online password guessing and spraying are not slowed down (MITRE T1110.001/.003).",
                       recommendation="Set 'Account lockout threshold' to 5-10 invalid attempts.", reference=REF))
        if t > 0:
            d, r = g("LockoutDuration"), g("ResetLockoutCount")
            if d is not None:
                f.append(check("CW-PWD-007", "Account lockout duration", d == -1 or d >= 15, Severity.LOW,
                               f"Lockout lasts only {d} minutes (recommended: 15+).", evidence=[f"LockoutDuration = {d} min"],
                               recommendation="Set lockout duration to 15 minutes or more.", reference=REF))
            if r is not None:
                f.append(check("CW-PWD-008", "Reset lockout counter window", r >= 15, Severity.LOW,
                               f"Counter resets after {r} minutes (recommended: 15+).", evidence=[f"ResetLockoutCount = {r} min"],
                               recommendation="Set 'Reset account lockout counter after' to 15 minutes or more.", reference=REF))
        else:
            f.append(Finding("CW-PWD-007", "Lockout duration not applicable", "No lockout threshold is configured.", Severity.INFO, Status.INFO))
    if g("ClearTextPassword") is not None:
        f.append(check("CW-PWD-009", "Reversible password encryption", g("ClearTextPassword") == 0, Severity.CRITICAL,
                       "Passwords are stored using reversible encryption.", evidence=[f"ClearTextPassword = {g('ClearTextPassword')}"],
                       impact="Equivalent to storing plaintext passwords; anyone with the SAM/AD database can recover them.",
                       recommendation="Disable 'Store passwords using reversible encryption'.", reference=REF))
    return f


def _age_days(iso: str | None) -> int | None:
    if not iso:
        return None
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(iso)).days
    except ValueError:
        return None


def evaluate_accounts(users: list[dict]) -> list[Finding]:
    """Per-account password flags for ENABLED local accounts (names only, no secrets)."""
    en = [u for u in users if u.get("Enabled")]
    no_req = [u["Name"] for u in en if u.get("PasswordRequired") is False]
    never = [u["Name"] for u in en if not u.get("PwdExpires") and u.get("PasswordRequired") is not False]
    old = [f"{u['Name']} ({_age_days(u.get('PwdLastSet'))}d)" for u in en
           if (_age_days(u.get("PwdLastSet")) or 0) > 365]
    return [
        check("CW-PWD-010", "Enabled local accounts that do not require a password", not no_req, Severity.HIGH,
              f"{len(no_req)} enabled account(s) are allowed to have an empty password.", evidence=no_req,
              impact="Accounts without a required password can be used for local or network logon with a blank password.",
              recommendation="Run `net user <name> /passwordreq:yes` so the account requires a password, then set a strong one.", reference="MITRE ATT&CK T1078.003"),
        check("CW-PWD-011", "Enabled local accounts with non-expiring passwords", not never, Severity.LOW,
              f"{len(never)} enabled account(s) have passwords that never expire.", evidence=never,
              recommendation="Enable password expiry for interactive accounts; keep non-expiring only for audited service accounts.", reference=REF),
        check("CW-PWD-012", "Local account passwords older than one year", not old, Severity.LOW,
              f"{len(old)} enabled account(s) have not changed their password in over 365 days.", evidence=old,
              recommendation="Rotate stale passwords.", reference=REF),
    ]


class PasswordPolicyModule(AuditModule):
    key = "password_policy"
    title = "Password Policy"

    def collect(self, result: ModuleResult) -> None:
        self.progress("Reading local password policy", 20)
        pol, source = read_policy()
        result.data["source"] = source
        if not pol:
            result.findings.append(Finding("CW-PWD-ERR", "Password policy unavailable", "Could not read the local policy.",
                                           Severity.INFO, Status.ERROR))
            return
        result.data["policy"] = pol
        if source != "secedit":
            result.findings.append(Finding("CW-PWD-ERR1", "Reduced policy coverage",
                                           "Complexity and reversible-encryption settings need an elevated session." + ("" if is_admin() else " Run as Administrator."),
                                           Severity.INFO, Status.ERROR))
        result.findings.extend(evaluate_policy(pol))
        self.progress("Checking local accounts", 70)
        users = local_users()
        if host_role()["is_dc"]:
            result.findings.append(Finding("CW-PWD-013", "Local accounts not applicable on a domain controller",
                                           "A domain controller has no local SAM; account checks are covered by the Active Directory module and this policy is the DOMAIN policy.",
                                           Severity.INFO, Status.INFO))
        result.data["local_accounts"] = [{"name": u.get("Name"), "enabled": u.get("Enabled")} for u in users]
        if users:
            result.findings.extend(evaluate_accounts(users))
