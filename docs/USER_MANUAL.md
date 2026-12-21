# CREDWATCH — User manual

Version 1.1.0 · Windows 10/11 and Windows Server 2019+ (x64) · English UI

## Contents
1. [Before you start](#before-you-start)
2. [Starting the application](#starting-the-application)
3. [The screens](#the-screens)
4. [Understanding results](#understanding-results)
5. [How the score works](#how-the-score-works)
6. [Reports](#reports)
7. [The canary lab](#the-canary-lab-credential-exposure-simulator)
8. [Command line](#command-line)
9. [Settings and where data lives](#settings-and-where-data-lives)
10. [Troubleshooting](#troubleshooting)
11. [Responsible use](#responsible-use)

---

## Before you start

**What CREDWATCH is:** a local, read-only auditor. It inspects the computer it runs on — and, on a domain-joined host, the Active Directory it belongs to — and never
extracts passwords, hashes, tickets or other secrets. It has no network code and never contacts the internet; the Active Directory module only queries **your own domain controller** (LDAP) and reads SYSVOL (SMB).

**Run as Administrator** for complete results. Without elevation it still works, but these checks are limited and will be
reported as *not verified* (they do **not** count against the score):

| Needs Administrator | Without it |
|---|---|
| Reading the Security event log (Authentication Analysis) | `Access denied` ERROR results with advice |
| Full password-policy export (`secedit`) | Falls back to a reduced policy view (no complexity / reversible-encryption data) |
| Defender exclusion list, some SMB / optional-feature queries | Those checks are skipped or marked as errors |

**Credential Manager** is only readable from an interactive desktop session. Over SSH, as a service or in a scheduled task without
a desktop, that single check reports *"This logon session has no credential vault"*.

## Starting the application

| File | Use it for |
|---|---|
| `CREDWATCH.exe` | The graphical app. Double-click it (right-click → *Run as administrator* for full coverage). The single-file EXE unpacks to `%TEMP%` on start (2–3 s) and cleans up on exit. |
| `CREDWATCH-cli.exe` | Console edition (no GUI, 8 MB). Use in terminals, scripts, CI or over SSH. It waits for completion, prints a summary, returns an exit code. |
| `CREDWATCH-1.0.0-portable.zip` | Both EXEs plus a `portable.flag` file. Everything it stores lives in a `data\` folder next to the EXE — nothing is written to your user profile. |

**Verify the download:** `Get-FileHash .\CREDWATCH.exe -Algorithm SHA256` and compare with `SHA256SUMS.txt`.
The EXEs are not code-signed, so Windows SmartScreen may show *Unknown publisher*; use **More info → Run anyway** only if the hash matches.

If you start the GUI without Administrator rights, an orange banner on the dashboard and a *Standard user* chip in the sidebar tell you so.
**Settings → Restart as Administrator** asks Windows (UAC prompt) for an elevated copy.

## The screens

The left sidebar switches between ten sections. The status bar shows what the running audit is doing. Audits run in a background thread, so the
window stays responsive; **Cancel** (dashboard) stops after the current module.

### 1. Dashboard
![Dashboard](screenshots/00-dashboard.png)

* **Run full audit** runs all eight modules. **Cancel** appears while running.
* **Security score** (gauge), **Open findings**, **Critical risks**, **Checks passed** (and how many checks could not run) and **Last analysis**.
* **Risk distribution**: open findings by severity.
* **Module status**: one row per module with a colored dot — green = clean, yellow = clean but some checks could not run, otherwise the color of the worst open severity (red critical, orange high, yellow medium, blue low); the text says *module error* if a module crashed.
  Click the ▷ button to run only that module, or the module name to open its page.
* **Top findings**: the most severe open items; hover one for its description.

### 2. System Information
Operating system, **role (workstation / server / domain controller) and domain**, hardware, user and SID, UAC settings, firewall state per profile, Defender state, network interfaces and the privileges of the current token.
Red values are weaknesses (for example a disabled firewall profile). **Refresh** re-reads everything.

### 3. Credential Audit
Runs two modules together: **file secrets** and **Windows credential protections**.
Cards show files scanned, files with probable secrets and the secret types found.
Each affected file is one finding: path, line numbers, secret type and a redacted marker such as `[REDACTED:medium]`
(*short < 8 chars, medium < 20, long ≥ 20* — never any character of the value). Windows protections (LSA protection, WDigest, Credential Guard, NTLM level,
Kerberos types, cached logons, autologon, Windows Hello PIN, Credential Manager inventory) appear in the same list.

*What is scanned:* your user profile, `C:\Users\Public`, your `%TEMP%` and `C:\inetpub`, to a depth of 8 folders, files up to 1 MB, text-like types
(`.env`, `.json`, `.xml`, `.ini`, `.ps1`, `.bat`, `.cmd`, `.config`, `.yml`, `.txt`, `.log`, …) plus well-known names (`id_rsa`, `.git-credentials`, `web.config`, PowerShell history…).
Other users' profiles are never scanned; add folders in **Settings** if you need more.

### 4. Authentication Analysis
![Authentication](screenshots/03-authentication-analysis.png)

Choose a **time range** (1 h – 30 days) and press **Analyze events**. You get successful/failed logon counts, a histogram of successful logons by hour,
top failed users and source IPs, and findings for:

* **Brute force**: ≥ 10 failures within 10 minutes from one source or against one account (CRITICAL if a successful logon followed, or the burst is ≥ 5× the threshold). Threshold editable in Settings.
* **Password spraying**: one source failing against ≥ 5 different accounts.
* **On a domain controller** (events 4768 / 4769 / 4771 / 4776): **Kerberoasting** (≥ 5 distinct services requested with RC4/DES tickets within 10 minutes by one account and source), **AS-REP exposure** (TGTs issued without pre-authentication), **Kerberos pre-authentication failures** (spraying / guessing per source and per account) and **NTLM credential-validation failures** per workstation.
* **Account lockouts** (4740), **explicit-credential use** against many targets (4648), **privileged logons** (4672, informational),
  **interactive logons outside 07:00–20:00 or on weekends**, **successful logons from public IP addresses**.

Failures from the machine itself (`127.0.0.1`, `::1`, `-`) are grouped by account only. System and service accounts are recognized by SID, so it works in any Windows language.
The log is only read, never changed or cleared.

### 5. Password Policy
Shows the effective local policy as *current → recommended* (green = meets the recommendation, red = does not) and the findings behind it,
including accounts that do not require a password, passwords that never expire and passwords older than a year.
Recommendations follow CIS Windows benchmarks and NIST SP 800-63B (length ≥ 14, history 24, lockout 1–10 attempts, lockout ≥ 15 min, …).

### 6. Credential Exposure
See [The canary lab](#the-canary-lab-credential-exposure-simulator).

### 7. Security Configuration
Defender (real-time, tamper protection, signature age, broad exclusions), firewall per profile, UAC, RDP and NLA, SMBv1 and SMB signing, LLMNR,
PowerShell script-block logging / v2 / execution policy, risky services (Telnet, Remote Registry, SNMP, FTP, WebClient, UPnP/SSDP, IIS), Guest and built-in Administrator
accounts, size of the local Administrators group, PATH folders writable by non-admins and unquoted service paths. A module score and severity bar summarize it.

### 8. Active Directory
![Active Directory](screenshots/07-active-directory.png)

A **read-only LDAP review** (through ADSI — no RSAT, no AD module, no writes) available on domain-joined hosts and domain controllers; on a workgroup host the page says *not domain-joined*. Cards show the domain, enabled users, computers and domain controllers; the table lists every finding with redacted evidence. It checks:

* **Domain password policy** — the same rules as the local policy audit, applied to the domain (IDs `CW-ADP-*`).
* **Privileged groups** — Domain Admins size, Enterprise/Schema Admins, legacy operator groups, Protected Users.
* **Account weaknesses** — Kerberoastable accounts (SPN on a user), **AS-REP roastable** accounts, password-not-required, privileged accounts with non-expiring passwords, reversible encryption, DES-only, stale privileged accounts, enabled Guest.
* **Delegation** — unconstrained delegation on non-DCs; constrained delegation with protocol transition (informational).
* **Domain hardening** — `krbtgt` password age (> 180 days fails), MachineAccountQuota, LAPS coverage, functional level, end-of-life operating systems, external trusts without SID filtering, *Pre-Windows 2000 Compatible Access* containing Everyone/Anonymous, AD CS presence.
* **On a domain controller** — LDAP signing and channel binding, Zerologon enforcement, SMB signing, Print Spooler running.
* **SYSVOL** — GPP `cpassword` values (reported **redacted and never decrypted**) and plaintext credentials in logon scripts.

Counts are capped at 100,000 objects per query and the whole module has a time budget; a domain of 100 k accounts took about 12 seconds. Evidence shows account names, never secret values. The module reads **no** password attributes (`unicodePwd`, LAPS passwords…).

### 9. Reports
Export the **current results** (everything analyzed so far in this session) as HTML, JSON, CSV or Markdown. After saving, **Open report** (HTML) or **Open folder** appears.

* **Compare with a baseline** — *Load baseline…* takes an earlier JSON report and shows the score change and what is new, resolved or worse (matched by module + title, so dynamically numbered findings still line up). Exports then include a *Changes since baseline* section.
* **MITRE ATT&CK exposure** — lists, per tactic, the techniques exposed by your open findings (letter = worst severity).

### 10. Settings
| Setting | Meaning |
|---|---|
| Scan folders | Extra/replacement folders for the credential audit (empty = default roots) |
| Max files per scan | Safety cap (default 30,000; a 90 s time budget also applies) |
| Default time range | Hours of log analyzed by the dashboard's full audit; also preselects the matching entry (1, 6, 24, 168 or 720 h) on the Authentication page |
| Brute-force threshold | Failures per 10 minutes that trigger a brute-force finding |
| Canary lab folder | Where the simulator plants its fictitious files |
| Restart as Administrator | Visible only when not elevated |

Press **Save settings**. They apply to audits started from the GUI (the command line has its own flags).

## Understanding results

**Statuses**

| Status | Meaning | Affects score |
|---|---|---|
| FAIL | A weakness is present | yes |
| PASS | Control verified as configured correctly (green) | no |
| ERROR | The check could not run (e.g. needs Administrator) | no — but see *checks could not run* |
| INFO | Informational, or a simulation result | no |

**Severities** — CRITICAL: credentials or protections are trivially abusable (plaintext autologon password, WDigest, reversible password storage, a brute force that succeeded).
HIGH: a serious weakness (firewall off, SMBv1, no lockout, secrets in scripts). MEDIUM: meaningful hardening gap. LOW: minor / defence in depth. INFO: context.

**Evidence is always redacted.** Paths, line numbers, setting names and values are shown; secret values never are. The *Evidence* box in the detail pane and in reports shows exactly what is stored.

**Expect some noise.** The file scanner is pattern based. Prose such as `Reset your password: contact admin` can look like an assignment; values that start with `$`, `%`, `{`, `<`, `(`, `[`, `@` or `*`
(variables, templates, placeholders) are deliberately ignored, and so are obvious placeholders such as `changeme`. Review each finding before acting.

## How the score works

Only **FAIL** findings reduce the score. For each severity the penalty is `min(cap, weight × number of failed findings)`:

| Severity | Weight | Cap |
|---|---|---|
| Critical | 20 | 60 |
| High | 8 | 40 |
| Medium | 3 | 20 |
| Low | 1 | 8 |
| Info | 0 | – |

`score = max(0, 100 − sum of penalties)`. Grades: **≥ 90 Excellent · 75–89 Good · 50–74 Fair · 25–49 Poor · < 25 Critical**.
The caps stop hundreds of minor findings from sinking the score and keep one critical issue heavier than several medium ones.
Because ERROR results are not counted, a run **without Administrator rights usually scores higher** than the elevated run on the same machine
(37 vs 34 on the lab host) — treat a standard-user score as provisional. The same formula is printed in every HTML report.

## Reports

| Format | Contents |
|---|---|
| **Markdown** | Pentester-friendly: summary table, every open finding with redacted evidence / impact / recommendation / reference, MITRE ATT&CK table and, with a baseline, a changes section. Paste it into a ticket, wiki or assessment report. |
| **HTML** | One self-contained file (no scripts, no external resources). Executive summary with score gauge and assessment, top findings, changes since baseline (if any), system information, **MITRE ATT&CK exposure**, module coverage, every open finding with redacted evidence / impact / recommendation / reference, prioritized remediation actions, scoring method, passed checks and not-verified items. Print-friendly (light theme when printed). |
| **JSON** | Machine-readable: `schema_version`, score, every module with its findings and structured data, the `mitre` exposure block and (with a baseline) a `comparison` block. |
| **CSV** | One row per finding (opens in Excel; formula-injection characters are neutralized). |

Every export passes through a secret scrubber. See [examples/example_report.html](examples/example_report.html).

## The canary lab (Credential Exposure simulator)

![Exposure](screenshots/05-credential-exposure.png)

Purpose: show *how* credentials leak and verify that CREDWATCH's own scanner would catch them — without any real secret.

* **Run simulation** (asks for confirmation) creates fictitious files in the lab folder (default `%LOCALAPPDATA%\CREDWATCH\lab`, or `data\lab` in portable mode):
  `.env`, `config.json`, `settings.ini`, `web.config`, `deploy.ps1`, `backup.bat`, `app.log`, `passwords.txt`, all containing
  `CREDWATCH_CANARY_USERNAME=lab_user` / `CREDWATCH_CANARY_PASSWORD=FAKE_LAB_SECRET_2026` and a per-run ID.
* It then locates every canary, reports where it appears, the real-world way such a leak happens and its potential impact, and checks the lab folder's permissions (which broad groups — *Everyone, Users, Authenticated Users, Interactive users* — could read it).
* **Detection coverage `8/8`** means the Credential Audit scanner found all canary files. Anything less is a failure of the scanner.
* Simulation results are INFO: they illustrate risk and **never lower the score**.
* The normal Credential Audit deliberately ignores the lab folder. **Remove lab files** deletes only the files listed in the lab manifest (and refuses paths outside the lab).

## Command line

Use `CREDWATCH-cli.exe` (the GUI EXE accepts the same flags but returns to the prompt immediately because it is a windowed program).

```
CREDWATCH-cli.exe --cli [--modules a,b] [--out FILE] [--paths "dir1;dir2"] [--hours N] [--compare BASE.json] [--demo]
CREDWATCH-cli.exe --version
CREDWATCH.exe --demo                open the GUI on the fictitious ACME dataset (audits nothing)
CREDWATCH.exe --smoke 5             open the GUI for 5 s, exit 0 (self-test)
CREDWATCH.exe --smoke-audit         GUI self-test: full audit, exit 0 only if all 8 modules ran
```

| Flag | Meaning |
|---|---|
| `--cli` | Run headless; prints one line per module, the score and an ATT&CK summary |
| `--modules` | Comma-separated keys: `system_info`, `credential_audit`, `windows_security`, `authentication_audit`, `password_policy`, `credential_exposure`, `security_config`, `active_directory` |
| `--out` | Write a report; the format follows the extension (`.html`, `.json`, `.csv`, `.md`) |
| `--paths` | Semicolon-separated folders for the credential audit (replaces the defaults) |
| `--hours` | Authentication log range in hours (default 168) |
| `--compare` | Diff against an earlier JSON report: prints the score change, new / resolved / worse findings; reports gain a *Changes since baseline* section |
| `--demo` | Use the fictitious ACME session instead of auditing (GUI or `--cli`); handy for training, slides and screenshots |

Exit codes: **0** success · **1** audit failed, the report could not be written or the baseline could not be read (message on stderr) · **2** usage error, or the console edition started without `--cli`.
The command line does not read `settings.json`. `--modules credential_exposure` creates the lab files (it is a simulation); delete them from the GUI or by removing the lab folder.

## Settings and where data lives

| Data | Normal mode | Portable mode (`portable.flag` beside the EXE) |
|---|---|---|
| Settings | `%APPDATA%\CREDWATCH\settings.json` | `data\settings.json` |
| Logs (JSON lines, secrets scrubbed, rotated at 1 MB × 3) | `%LOCALAPPDATA%\CREDWATCH\logs\credwatch.log` | `data\logs\` |
| Canary lab | `%LOCALAPPDATA%\CREDWATCH\lab` | `data\lab\` |
| Exported reports | Where you choose | Where you choose |

Nothing is written to the registry. **Uninstall** = delete the EXE and, if you want, the folders above.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| SmartScreen "Unknown publisher" | The EXE is unsigned. Verify the SHA256, then *More info → Run anyway*. |
| Antivirus flags the EXE | PyInstaller programs are flagged heuristically by some products. Verify the hash and allow-list in your lab. (Windows Defender raised nothing in testing.) |
| Orange banner / "Standard user" | Not elevated. Use *Settings → Restart as Administrator* or right-click → *Run as administrator*. |
| Authentication Analysis shows `Access denied` | Reading the Security log requires Administrator. |
| *Credential Manager not readable* | The session has no vault (SSH, service). Run from the interactive desktop. |
| Authentication Analysis: *No authentication events* | Logon auditing may be off, the log may have rolled over, or the range is too short. Enable *Audit Logon* (success + failure). |
| First scan of a freshly created folder is slow | Windows Defender scans each new file on first read (≈ 870 files/s cold, ≈ 8,800 files/s warm). |
| A file with a secret is not reported | It may exceed 1 MB, sit deeper than 8 levels, be binary, not be `key=value` shaped, have a value starting with `$ % { < ( [ @ *`, or be unreadable (denied/locked). |
| A finding is a false positive | Pattern matching on prose or sample data; check the line shown in the evidence. |
| Window looks small / cut off on a low-resolution screen | Minimum size is 1100×720; pages scroll vertically. Tested at 1890×901, 100 % scaling. |
| *Host is not domain-joined* on the Active Directory page | The host is in a workgroup; the module only audits domain members and domain controllers. |
| *Active Directory could not be queried* | No reachable domain controller or no domain credentials in this session (e.g. a local-only service account). Run as a domain user on a domain-joined host. |
| Authentication Analysis shows no Kerberos findings | Events 4768/4769/4771/4776 exist only on domain controllers; the module reads them only there. |
| Something failed unexpectedly | See the log folder above; fatal start-up errors also show a dialog (GUI) or print to stderr (CLI). |

## Responsible use

Use CREDWATCH only on systems you own or are authorized to assess. Findings and reports describe weaknesses of the host and may include
host names, user names, SIDs and file paths — handle exported reports accordingly. The tool does not extract or store secret values, but
the files it points to may still contain them: remediate (and rotate) at the source.
