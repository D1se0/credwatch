# Validation report

What was actually run, on which machines, and what it proved. Raw harnesses live in [`tools/validation/`](../tools/validation); numbers below are from the final 1.1.0 build.

## Environments

| | Windows 11 | Windows Server 2019 |
|---|---|---|
| Edition | Windows 11 Pro 26H2 (build 26300), x64, Spanish locale | Windows Server 2019 Standard (17763), x64, Spanish locale |
| Role | Workgroup workstation | **Domain controller** of a lab domain, 101,631 accounts (474 enabled) |
| Python | python.org 3.12 (build + tests) | **None installed** — only the compiled EXEs were copied |
| Runs | SSH session (elevated), real interactive desktop (elevated **and** standard token), scheduled tasks | SSH session (elevated) |

## Windows 11 — 32 / 32 release checks (`verify_release.ps1`)

Integrity (SHA256), PE properties (GUI subsystem, x64, icon, version resource), **parity** — source run, GUI EXE and console EXE produce the same findings and score, all 8 modules without errors, `--smoke-audit` of the GUI EXE, portable zip contents and behaviour (nothing written outside `data\`), error handling (unwritable profile, corrupt settings, unknown module, missing folders, unwritable report path → exit 1 without a dialog), start-up time (CLI ≈ 1 s, GUI ≈ 2–3 s), temp clean-up, `--demo`, `--compare`, Markdown/CSV/JSON/HTML export, antivirus (Windows Defender: no detection).

Real-machine harness (`realworld.py`, 32/32): seeded fake secrets in 11 files detected exactly (0 false positives on placeholders); hostile file system (denied, locked, binary, loops, 378-character paths); **12 real failed logons generated and detected** as brute force; read-only proof (only `whoami`, `secedit /export`, `wevtutil qe` and read-only PowerShell executed; registry and Security log unchanged); performance (20,000 files: 27 s cold / 2.9 s warm — Defender scans new files on first read; 200,000 events analyzed in 1.6 s; peak memory 143 MB).

Interactive desktop (18 checks elevated, 20 standard user): Credential Manager read with fictitious credentials and cleaned up, graceful degradation without elevation, GUI on the real desktop (UI stayed responsive: max event-loop gap 182 ms during a full audit), no console window.

## Windows Server 2019 domain controller — 30 / 30 checks (`verify_dc.ps1`)

* Full audit with the **console EXE** (no Python on the box): exit 0, 8 modules, no module errors, ≈ 35–40 s (166 s before the DC-aware fixes).
* **Cross-validation against Microsoft's `ActiveDirectory` module** — 12 facts compared one by one: domain password policy (min length, lockout), AS-REP roastable count, Kerberoastable count, Domain Admins size (by RID 512, since group names are localized), MachineAccountQuota, `krbtgt` password age (± 1 day), enabled-user count, Print Spooler vs `Get-Service`, LDAP signing vs registry, GPP `cpassword` vs an independent SYSVOL search.
* **Read-only proof on AD:** `highestCommittedUSN` — which advances on *every* directory write — was identical before and after the audit (500361 → 500361), and every SYSVOL file (path, size, timestamp) was unchanged.
* Kerberos / NTLM events (4768 / 4769 / 4776) read and analyzed; GUI EXE `--smoke-audit`, `--demo`, `--compare`, all four export formats and the portable zip also pass on Windows Server.

## Offline and no persistence (`verify_offline_and_persistence.ps1`, 11 / 11)

Sampled the sockets of every CREDWATCH process during a full audit of each executable (≈ 365 samples): **no TCP/UDP socket was opened**. Run keys, scheduled tasks, services, startup items, WMI subscriptions and firewall rules were identical before and after; no registry key was created; the HTML report contains no script or external resource.

## Automated tests

165 tests (unit, edge-case, real-host, GUI, static quality gates) with 95% coverage; the website has its own 38 tests plus a real-browser QA pass. Six static gates (no network libraries, registry never written, files written only by known modules, processes only via `core.winutil`, no `shell=True`/`eval`, AD collector free of write verbs) each fail on an injected violation.

## Bugs the validation found (all fixed)

| Found by | Bug |
|---|---|
| Real-ACL test | The ACL reader always returned "nobody" (`foreach(){}` cannot be piped in PowerShell 5.1) — the "readable by broad groups: none" claim had not been verified |
| Hardened harness | Files under paths longer than 260 characters were silently skipped |
| DC run | `Get-LocalUser` hung ~40 s on a domain controller (166 s audit) |
| Release parity check | CREDWATCH flagged its **own exported reports** as secrets (`"Unsecured Credentials: Credentials In Files"` looked like `key: value`) |
| CLI regression test | A failed report write raised a modal dialog that blocked scripts and SSH sessions |
| Review while testing | Broad Defender exclusions (`C:\`, `*`) were never matched |
| Site QA | The hero radar restarted every 300 ms (an unstable callback in an effect dependency) |

## Not verified for real (and why)

* **Windows 10**, other Windows 11 builds, non-Spanish/English locales, ARM, 32-bit.
* **Domain-joined member servers / workstations** — the AD collector is the same code, but only a domain controller was available.
* **Kerberoasting and AS-REP detections from real events** — the lab domain has AS-REP roastable accounts but provoking the corresponding events means running the attack; they are covered with synthetic events (boundary-tested). Real 4740 lockouts and remote-IP spraying likewise.
* **AD CS** template abuse (ESC1–ESC8) is not audited yet (only CA presence is reported).
* The executables are **not code-signed**.
