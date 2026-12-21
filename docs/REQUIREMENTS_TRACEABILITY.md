# Requirements traceability and validation status

Each requirement of the original brief, its status, the evidence and what is **not** covered.
Status: ✅ done and verified · ◑ done with stated limits · ✗ not done.
Evidence: see [VALIDATION.md](VALIDATION.md) and the harnesses in `tools/validation/`. Test counts refer to the final suite (165 tests, 95% coverage).

> **Version 1.1** added module 8 (Active Directory), Kerberos/NTLM detections, MITRE ATT&CK mapping, baseline compare, Markdown export and demo mode. Section 9b below tracks them.

Test environments: Windows 11 Pro 26H2 (build 26300, workgroup, Spanish) and a Windows Server 2019 domain controller (17763, Spanish, 101,631 AD accounts), Python 3.12.10 (python.org) for builds and tests.

## 1. Environment and method

| Requirement | Status | Evidence |
|---|---|---|
| Check SSH, Windows version, build tools, Python; prepare the environment; test on Windows | ✅ | Phase 1; Python 3.12 installed via winget after the Store Python proved unsuitable; every phase ran on the lab machine |
| No credentials in logs/code/docs | ✅ | SSH used a dedicated key + user-opened ControlMaster session; no password was ever shown or stored |
| Nothing counted as valid without testing | ✅ | Real-machine harnesses and the matrix below |

## 2. Functional requirements

| Req. | Status | How it was verified | Not covered / limits |
|---|---|---|---|
| **M1 System information** (host, version, build, user, SID, privileges, UAC, arch, CPU, RAM, interfaces, IP, firewall, Defender) | ✅ | `test_engine` real run; GUI screenshots; EXE parity | Firewall read from registry policy keys, not from the live service |
| **M2 Credential audit** (.env, XML, JSON, INI, PS1, BAT, app configs; 7 patterns; file/location/type/redacted/risk/recommendation; nothing stored) | ✅ | 11 seeded fake files: exact files and counts; 0 false positives on placeholders; seeded values absent from JSON/CSV/HTML/log (`validation/realworld.py`) | Regex based: misses secrets that are not `key=value`-shaped; can flag prose (`password: contact`); ≤ 1 MB, depth 8, text only; other users' profiles intentionally not scanned |
| **M3 Windows credential security** (Credential Manager, Hello, protections, Credential Guard, auth policies, NTLM, Kerberos) | ◑ | Real run on the host; weak/strong injected configurations cover every branch; Credential Manager positive path with fictitious credentials in the interactive session | **Hello:** only PIN enrollment + policy, no biometric status. **Kerberos / Credential Guard / cached logons** tested for real only on a non-domain host (INFO / not running); domain behaviour is covered by injected values only. Credential Manager needs an interactive desktop session |
| **M4 Authentication analyzer** (4624/4625/4648/4672/4740; failures, anomalies, group by user/IP, brute force, odd hours, statistics, time range; no log modification) | ◑ | 12 real 4625 events generated on the lab host and detected as brute force (user grouping, interval narrowing); 200,000 synthetic events in 1.6 s; Security log unchanged | **4740 lockouts** and **remote-IP / spraying** paths are verified with synthetic events only (a real lockout needs a throw-away account; the lab host had no remote logons). Events are capped at 20,000 per ID |
| **M5 Password policy** (length, complexity, age, history, lockout, local accounts) | ✅ | Boundary tests; real `secedit` and `NetUserModalsGet` runs; standard-user fallback | Local policy only (no domain GPO / fine-grained policy) |
| **M6 Exposure simulator** (fictitious canaries, detect, record where, impact, report) | ✅ | 8 canary files created, 8/8 detected, ACL exposure read and cross-checked with `icacls`; cleanup is path-checked | Locations are lab folders you point it at; it does not watch real shares or the clipboard |
| **M7 Security configuration** (Defender, firewall, UAC, RDP, SMB, PowerShell, services, local accounts, insecure permissions; risk score) | ◑ | Real run + weak/strong injected scenarios (24 failing controls with exact severities, all passing in the strong case) | "Insecure permissions" covers **writable PATH folders and unquoted service paths** only — not a general file-system / registry ACL audit |

## 3. Risk system and score

| Requirement | Status | Evidence |
|---|---|---|
| Severities CRITICAL…INFO; per-finding id, name, description, redacted evidence, severity, impact, recommendation, reference | ✅ | `core/models.py`; every finding in [FINDINGS_CATALOG.md](FINDINGS_CATALOG.md) (65 static definitions + dynamic families) |
| 0–100 global score, with the calculation explained | ✅ | Formula in manual, technical doc and every HTML report; unit-tested incl. caps and floor |
| Note | | A standard-user run scores higher than an elevated one (ERRORs are not counted); the UI reports "checks could not run" |

## 4. GUI

| Requirement | Status | Evidence |
|---|---|---|
| PySide6, dark theme, black/grey/orange, green for success, modern font, consistent icons, side navigation, central dashboard | ✅ | `interface/`; screenshots in `docs/screenshots/` (demo data), real-desktop runs in VALIDATION.md |
| Nine sections; dashboard with score, finding count, critical risks, last analysis, module status, visual summary | ✅ | `test_gui`; screenshots |
| Looks like a commercial security product | ◑ | Subjective; designed and reviewed over several screenshot passes | Tested at 1890×901 / 100 % scaling only; English only |

## 5. Reports

| Requirement | Status | Evidence |
|---|---|---|
| HTML / JSON / CSV | ✅ | `core/report_manager.py`; `docs/examples/` |
| HTML: professional design, executive summary, system info, findings, risk classification, redacted evidence, recommendations, date/time | ✅ | Visual review in a browser; 4 HTML tests (structure, XSS escaping, offline, well-formed) |
| No real passwords/tokens/secrets in reports | ✅ | Fuzz and seeded-secret tests; scrub on every export |

## 6. Build and distribution

| Requirement | Status | Evidence |
|---|---|---|
| `CREDWATCH.exe`, standalone, no Python, resources included, custom icon, no console in GUI mode, Windows 11 x64 | ✅ | `validation/verify_release.ps1` 32/32: PE subsystem GUI, x64, icon, version resource, parity with source, `--smoke-audit` exit 0, desktop run |
| Portable version, version info, SHA256, distribution README | ✅ | Portable zip with `portable.flag` (nothing written to the user profile); `SHA256SUMS.txt`; `README.txt` |
| Built on Windows | ✅ | `build/build_windows.ps1` on the lab host |
| Note | | **Not code-signed.** A console edition (`CREDWATCH-cli.exe`) was added because a windowed EXE cannot be used reliably from scripts. Tested only on Windows 11 build 26300 — not on Windows 10 or other builds |

## 7. Real tests required by the brief

| Item | Status | Evidence |
|---|---|---|
| Application start, system detection, permission detection | ✅ | `validation/interactive_desktop.py` (elevated and standard token), `validation/desktop_exe_*.ps1` |
| Event reading | ✅ | 9,000+ real events read; 12 generated 4625 events |
| File analysis, canary detection, report generation | ✅ | `validation/realworld.py`, `phase9_verify` |
| GUI behaviour | ✅ | Real desktop, both tokens; event-loop heartbeat max gap 182 ms during a full audit; peak memory 128–146 MB |
| Performance | ✅ | Modules < 7 s; 20,000 files: 27 s cold (Defender scans new files) / 2.9 s warm; EXE start 1 s (CLI) / 2–3 s (GUI) |
| Error handling | ✅ | Denied/locked/binary/garbage files, loops, 378-character paths, missing folders, corrupt settings, unwritable profile and report path, unknown module |
| Run the EXE on Windows | ✅ | `validation/verify_release.ps1`, `validation/verify_dc.ps1`, `validation/verify_offline_and_persistence.ps1` |

## 8. Quality requirements

| Requirement | Status | Evidence |
|---|---|---|
| Clean, modular, documented, typed where appropriate, exception handling, structured logging | ◑ | Small functions, dataclasses, type hints throughout, JSON-lines log, module isolation | Not every internal function is fully annotated; no linter/type-checker run was part of the build |
| No sensitive data in logs | ✅ | Log filter + seeded-secret test checked the log file |
| No external connections / telemetry | ✅ | Static gate (no network libraries) + runtime sampling: no TCP/UDP socket in either EXE during full audits. **Nuance:** on a domain-joined host the Active Directory module queries your own domain controller (LDAP) and reads SYSVOL (SMB) through the OS/PowerShell — never the internet | Sampling is periodic (~10 Hz); the static gate covers what sampling could miss. Child tools (`powershell`, `wevtutil`…) were not network-monitored but only run local queries |
| No hidden persistence | ✅ | Run keys, scheduled tasks, services, startup items, WMI subscriptions, firewall rules unchanged; no registry keys created |
| No unauthorized system changes | ✅ | Runtime command audit (only `whoami`, `secedit /export`, `wevtutil qe`, read-only PowerShell), registry hash and Security-log record unchanged, static gates | The one intentional write area is the canary lab, only on request |
| Must not dump LSASS / read passwords / decrypt vaults / log keystrokes / take other users' secrets | ✅ | No such code exists; credential blobs never dereferenced; autologon password presence-tested only; other profiles never scanned |

## 9b. Version 1.1 additions

| Item | Status | Evidence | Limits |
|---|---|---|---|
| **M8 Active Directory** (policy, privileged groups, Kerberoastable/AS-REP, delegation, krbtgt, MAQ, LAPS, functional level, EOL OS, trusts, GPP cpassword, SYSVOL scripts, DC hardening) | ✅ | 44 checks; pure evaluators tested with weak/strong datasets; **12 facts cross-validated against the official AD module on a real DC**; USN unchanged after an audit | Verified on one DC; member servers use the same code but were not available. AD CS templates (ESC1–8) not audited. Counts capped at 100k objects per query |
| Kerberoasting / AS-REP / pre-auth / NTLM detections | ◑ | Boundary-tested with synthetic events; real 4768/4769/4776 events read on the DC | The lab domain has no kerberoastable account and provoking the events means running the attack, so detection is not shown on live attack traffic |
| MITRE ATT&CK mapping and exposure | ✅ | 37 techniques; a test fails if a cited technique is unmapped; GUI/JSON/HTML/Markdown | Technique choice per check is the author's judgement |
| Baseline compare (`--compare`, GUI) | ✅ | Unit tests incl. renumbered dynamic IDs; CLI and EXE tests | — |
| Markdown export, demo mode | ✅ | Tests; demo asserted free of host data and secrets | — |
| DC-aware behaviour | ✅ | 166 s → ~35 s on the DC; local-account checks skipped with an explanatory INFO | — |
| Website (React) | ✅ | 38 tests + real-browser QA at 3 viewports; builds under the Pages base path | Visual QA in Chromium only |

## 9. Deliverables

| Item | Location |
|---|---|
| Source code, organized | `CREDWATCH/` (+ `release/CREDWATCH-1.0.0-source.zip`) |
| GUI app, all modules | `release/CREDWATCH.exe`, `interface/`, `modules/` |
| Tests executed | 165 passed, 95 % coverage; real-machine harnesses in `tools/validation/`, results in VALIDATION.md |
| Executable | `release/CREDWATCH.exe`, `release/CREDWATCH-cli.exe`, portable zip |
| Technical documentation, user manual | `docs/TECHNICAL.md`, `docs/USER_MANUAL.md`, `docs/FINDINGS_CATALOG.md` |
| Example HTML report | `docs/examples/example_report.html` (+ JSON, CSV) |
| SHA256 of the executable | `release/SHA256SUMS.txt` (also in the project summary) |

## Known limitations

1. **Two test machines.** Windows 10, other builds, other UI languages, 32-bit, ARM and domain-joined *member* hosts were not tested for real.
2. **Not code-signed.** SmartScreen warns; some antivirus engines may flag PyInstaller binaries (Defender did not).
3. **Credential Manager** can only be read from an interactive session; Windows Hello coverage is PIN + policy only.
4. **Event coverage.** Real lockout (4740), remote-source brute force/spraying, Kerberoasting and AS-REP detections were verified with synthetic events; 20,000-event cap per ID.
5. **Secret scanner heuristics.** Pattern based; known false positives on prose and false negatives on non-assignment secrets, > 1 MB files, depth > 8, binary formats and values starting with `$ % { < ( [ @ *`.
6. **Scope of "insecure permissions"** is PATH folders and service paths.
7. **Score** is a communication aid with fixed weights; standard-user runs are provisional.
8. **GUI** is English only and was checked at a single resolution/scale.
9. **Source runs** require Python 3.12 (python.org build recommended); the Microsoft Store Python redirects `%LOCALAPPDATA%`.
10. The lab machine's Security log now contains 36 failed-logon events for the fictitious user `cw_nouser_x` generated by the tests (the tool never modifies the log).
