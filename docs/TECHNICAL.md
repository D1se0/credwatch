# CREDWATCH — Technical documentation

Version 1.1.0 · Python 3.12 · PySide6 6.12 · PyInstaller 6.22

## 1. Design principles

1. **Read-only.** Modules observe; they never change the system. The single module that writes (`canary_credentials`) writes fictitious files only inside its lab folder.
2. **Offline.** No networking code exists in the application (enforced by a static test, §8). The only network traffic is the Active Directory module's LDAP queries to *your* domain controller and SYSVOL reads over SMB, both performed by the OS/PowerShell on behalf of a domain-joined user.
3. **Modules return data, not text.** Every module returns a `ModuleResult` containing `Finding` objects; the GUI, the reports and the score consume only those types.
4. **Failure isolation.** `AuditModule.run()` catches exceptions: a broken module yields an error entry and the rest of the audit continues.
5. **Secrets never enter the data model.** The only way a discovered value reaches a `Finding` is through `core.redaction.redact()`.
6. **Locale independence.** Data comes from registry values, SIDs, PowerShell → JSON and structured XML — never from parsing localized console text.
7. **Stdlib-only core.** `core/` and `modules/` need no third-party package; PySide6 is confined to `interface/`. (This is also why the console EXE is 8 MB.)

## 2. Layout

```
CREDWATCH/
├─ main.py                      entry point: GUI, --cli, --smoke, --smoke-audit, console attach, fatal-error handling
├─ core/
│  ├─ models.py                 Severity, Status, Finding, ModuleResult
│  ├─ redaction.py              redact(), scrub_text(), scrub_obj()
│  ├─ engine.py                 module registry, sequential execution, progress, cancellation, AuditSession
│  ├─ risk_analyzer.py          score 0-100 and grade
│  ├─ report_manager.py         JSON / CSV / HTML export (+ final scrub)
│  ├─ report_html.py            self-contained HTML renderer
│  ├─ system_info.py            OS / hardware / network / firewall / Defender / local users
│  ├─ permissions.py            elevation, token privileges, UAC, UAC relaunch
│  ├─ winutil.py                no-shell process runner, PowerShell→JSON, registry readers
│  ├─ logger.py                 JSON-lines logging with scrubbing filter
│  ├─ settings.py, paths.py     visible JSON settings; normal vs portable data folders
│  ├─ mitre.py                  ATT&CK technique map + exposure by tactic
│  ├─ compare.py                baseline diff (new / resolved / worse)
│  ├─ demo_data.py              fictitious ACME session built with the real evaluators
├─ modules/
│  ├─ base.py                   AuditModule contract + check() helper
│  ├─ system_info_module.py     (1) inventory
│  ├─ credential_audit.py       (2) file secrets
│  ├─ windows_security.py       (3) credential protections
│  ├─ authentication_audit.py   (4) Security-log analysis
│  ├─ password_policy.py        (5) password / lockout policy
│  ├─ credential_exposure.py    (6) simulator (orchestrates canary_credentials.py)
│  ├─ canary_credentials.py     canary files, locator, ACL reader, safe cleanup
│  ├─ suspicious_configurations.py   (7) security configuration
│  ├─ active_directory.py       (8) AD evaluation, DC hardening, SYSVOL scan
│  └─ ad_collector.ps1          read-only LDAP collector (ADSI), packaged with the EXE
├─ interface/                   PySide6: styles, icons, components, state (worker thread), pages, dashboard, dialogs
├─ build/                       credwatch.spec, assets.py, build_windows.ps1, README_DIST.txt
├─ tests/                       165 tests (§8)
├─ tools/                       catalog / banner generators, UI snapshot tool, validation/ (real-machine harnesses)
├─ site/                        interactive website (React + TypeScript + Vite), deployed to GitHub Pages
└─ docs/                        manual, this document, findings catalog, traceability, validation evidence, examples
```

The original brief's tree was kept with these deliberate differences: `credential_exposure.py` orchestrates the simulation while `canary_credentials.py` holds the canary logic;
`windows_security.py` is module 3 and `suspicious_configurations.py` is module 7; `core/` gained `models`, `redaction`, `winutil`, `paths`, `settings`, `report_html`; `interface/` gained `icons`, `state`, `pages`.

## 3. Runtime architecture

```
 GUI thread (Qt)                         worker QThread                      Windows
 ┌────────────────────┐  start(keys)  ┌───────────────────────┐
 │ MainWindow / pages │──────────────►│ _Worker → Engine.run  │── winreg, ctypes, wevtutil, secedit,
 │ AppState (signals) │◄──────────────│  AuditModule.run()    │   whoami, powershell (read-only)
 └────────────────────┘ progress /    └───────────────────────┘
        │               result / done
        ▼
 core.risk_analyzer.compute_score  →  dashboard, pages, report_manager (HTML / JSON / CSV)
```

* `AppState` (UI thread) owns the latest `ModuleResult` per module; partial runs (one module) merge into the current state. `session()` builds an `AuditSession` for exports.
* Audits never run in the UI thread. One audit at a time (`start()` returns `False` while running). `cancel()` sets an event checked between modules; `shutdown()` joins the thread on close.
* `Engine.load_registry()` imports modules by name and skips missing ones. Because it uses `importlib`, the PyInstaller spec lists all `modules`, `core` and `interface` submodules as hidden imports.

## 4. Data model

```python
Severity: CRITICAL | HIGH | MEDIUM | LOW | INFO          # .rank 4..0
Status:   FAIL | PASS | ERROR | INFO
Finding:  id, title, description, severity, status, evidence[list[str] redacted], impact, recommendation, reference, module
ModuleResult: module, title, findings[], data{}, started, duration_s, error
AuditSession: started, finished, elevated, results[], score, cancelled
```

IDs are stable: `CW-<AREA>-<NNN>` (SYS, CRED, WSEC, AUTH, PWD, EXP, SEC). See [FINDINGS_CATALOG.md](FINDINGS_CATALOG.md) (generated from the source by `tools/gen_catalog.py`).
`modules.base.check()` builds PASS/FAIL findings: a PASS is stored with severity INFO so it can never be mistaken for a risk.

## 5. Where each module gets its data

| Module | Source | Notes |
|---|---|---|
| 1 System | `winreg` (ProductName, CurrentBuild, UBR, CPU), `GlobalMemoryStatusEx`, `whoami /user`, `whoami /priv /fo csv`, PowerShell `Get-NetIPConfiguration`, `Get-MpComputerStatus` → JSON, firewall state from `SharedAccess\Parameters\FirewallPolicy` | `ProductName` still says "Windows 10" on Windows 11; build ≥ 22000 is corrected |
| 2 Files | `os.scandir` walk (no symlinks / junctions, depth 8, ≤ 1 MB, extended-length paths for > 240 chars) + regexes | see §6 |
| 3 Credentials | `winreg` (Lsa, WDigest, MSV1_0, Winlogon, Kerberos, PassportForWork, Credential Providers), `Win32_DeviceGuard` (CIM), `CredEnumerateW` | `CredEnumerateW` returns metadata; the credential blob pointer is **never dereferenced**. Autologon `DefaultPassword` is tested with `reg_exists()` — presence only |
| 4 Events | `wevtutil qe Security /q:<XPath by EventID + timediff> /f:xml /rd:true /c:N`, parsed with `xml.etree` | UTF-8 bytes (not console codepage); 20,000 events per ID cap with a truncation flag; SIDs identify system accounts |
| 5 Policy | `secedit /export /cfg tmp /areas SECURITYPOLICY` (UTF-16, deleted after reading); fallback `NetUserModalsGet` (ctypes) | Fallback has no complexity / reversible-encryption data and says so |
| 6 Simulator | Files under the lab folder, `Get-Acl` SIDs for broad-group read access | Broad groups: Everyone, Authenticated Users, Users, Interactive |
| 8 AD | `ad_collector.ps1` run with `-EncodedCommand`: `System.DirectoryServices` searches with paging (RootDSE, domain object, users by `userAccountControl` bit filters, groups by SID, schema for LAPS, trusts, CA objects); on a DC also NTDS / Netlogon registry values and the Spooler service; SYSVOL walked over SMB | Never requests password attributes. `cpassword` is matched by regex, redacted and **not decrypted**. One-element arrays collapsed by PowerShell are normalized with `as_list` |
| 7 Config | `winreg`, `Get-MpPreference`, `Get-SmbServerConfiguration`, `Get-WindowsOptionalFeature`, `Get-Service`, `Get-LocalUser`, `Get-LocalGroupMember -SID S-1-5-32-544`, `Get-Acl` on PATH folders, `Win32_Service` | Every PowerShell verb is `Get-*`/`Select-*`/`ConvertTo-Json` (checked at runtime in the real-machine harness) |

`core/winutil.py` runs processes with `shell=False`, `CREATE_NO_WINDOW`, `stdin=DEVNULL` and a timeout, never raises, and decodes with the OEM codepage (or UTF-8 for PowerShell,
which is forced to UTF-8 output). `powershell_json()` judges success by *output*, not exit code: PowerShell returns 1 when any benign non-terminating error occurred.

## 6. Secret detection and redaction

**Detection (`credential_audit`).** Per line (first 20,000 characters), three regexes: `key = value` / `key: value`, XML `<…Password>value</…>`, and `<add key="…Password" value="…"/>`.
Keys: password, passwd, pwd, token, api_key/api-key, access_key, client_secret, secret, credential(s), authorization (with `Bearer`/`Basic` handling). Plus a PEM private-key header check.
Ignored values: empty, shorter than 3 characters, placeholders (`changeme`, `null`, `true`, …), values starting with `$ % { < ( [ @ *`, single-character repeats, already-redacted markers.
Binary files (NUL in the first 4 KB) are skipped; UTF-16 files (BOM) are decoded.

**Risk per file.** Base severity by secret type (HIGH for password/secret/api_key/token/private key, MEDIUM for credentials/authorization); +1 level if the file contains ≥ 5 secrets or lives in a shared location (Public, inetpub).

**Redaction (`core.redaction`).**
* `redact(value)` → `[REDACTED:short|medium|long]` (< 8, < 20, ≥ 20 characters). No prefix, suffix or hash is kept.
* Scanners redact *at the moment of discovery*; the raw value exists only in local variables of the scan function.
* `scrub_text()` (regex `key[:=]value`) is a second barrier used by the log filter; `scrub_obj()` walks any structure and scrubs every string — all exports go through it.
  (Scrubbing a serialized JSON string would break the quotes — an early bug — so structures are scrubbed *before* serialization.)
* Authored prose must not look like an assignment (`password: x`); a regression test runs every real module and asserts no marker appears in titles, descriptions, impacts or recommendations.

## 7. Scoring

Only `Status.FAIL` counts. `penalty(sev) = min(cap[sev], weight[sev] × failed[sev])` with weights 20/8/3/1 and caps 60/40/20/8 for CRITICAL/HIGH/MEDIUM/LOW;
`score = max(0, 100 − Σ penalty)`; grades ≥ 90 Excellent, ≥ 75 Good, ≥ 50 Fair, ≥ 25 Poor, else Critical (`core/risk_analyzer.py`).
ERROR results are counted separately (*not verified*). Simulation findings are INFO and never scored. The score is a communication aid, not a compliance metric.

## 8. Testing strategy (165 tests, 95 % statement coverage)

| File | Tests | Focus |
|---|---|---|
| `test_contracts.py` | 4 | models, redaction, module isolation |
| `test_engine.py` | 5 | scoring math, caps, isolation, cancellation, real system info |
| `test_credentials.py` | 30 | scanner patterns, placeholders, redaction, canaries, long paths, junctions, lab exclusion |
| `test_security.py` | 15 | policy, brute-force logic, XML parsing, real module runs, prose-redaction regression |
| `test_detection_logic.py` | 14 | modules 3 and 7 with injected weak/strong configurations (every FAIL and PASS branch) |
| `test_edge_cases.py` | 19 | encodings, limits, fuzz, event thresholds, secedit parsing, hostile report content |
| `test_core_utils.py` | 13 | logger, process/registry helpers, permissions, settings, portable mode, redaction fuzz |
| `test_reports.py` | 7 | JSON/CSV/HTML: scrubbing, escaping, offline-ness, well-formedness |
| `test_gui.py`, `test_gui_edge.py` | 10 + 8 | real `MainWindow` + real engine; extreme widget values; worker failure; export/confirm flows; CLI errors; GUI smoke audit |
| `test_ad_and_extras.py` | 23 | Active Directory evaluators, Kerberos/NTLM detections, MITRE, baseline compare, demo data, CLI `--demo` / `--compare` |
| `test_static_policy.py` | 6 | **quality gates** |

**Quality gates (AST):** no network library imports; `socket` only for `gethostname`; no registry write APIs; files written only by named modules; processes started only through `core.winutil`; no `shell=True`/`eval`.
Each gate was shown to fail on an injected violation.

**Real-machine harnesses** (`tools/validation/`, results summarized in [VALIDATION.md](VALIDATION.md)): `validation/realworld.py` (seeded secrets, hostile file system, real 4625 events, read-only proof, performance),
`validation/interactive_desktop.py` + `validation/run_interactive.ps1` (Credential Manager with fictitious credentials and the GUI on the interactive desktop, elevated and not), `validation/verify_release.ps1` (built EXEs: integrity, PE type, parity with source,
portable mode, errors, start-up, antivirus), `validation/desktop_exe_*.ps1` (EXE on the real desktop), `validation/verify_offline_and_persistence.ps1` (no sockets, no persistence), `validation/verify_dc.ps1` (domain controller with cross-validation against the official AD module).

## 9. Build and release

`build/build_windows.ps1 -Python <python.exe>`: unit tests → `build/assets.py` (icon with 7 sizes drawn in Qt, version resources from `core.VERSION`) → PyInstaller (`credwatch.spec`) →
smoke tests of both EXEs with captured output and exit codes → release folder → portable zip → `SHA256SUMS.txt`.

* `CREDWATCH.exe` — one file, windowed (`console=False`), custom icon, version resource, unused Qt subsystems excluded (44.8 MB).
* `CREDWATCH-cli.exe` — one file, console subsystem, **no PySide6** (8.1 MB). Exists because a windowed EXE returns to the shell immediately, loses stdout under redirection and cannot return a usable exit code.
* Portable zip — both EXEs + `portable.flag` + README + LICENSE. `core/paths.py` redirects settings, logs and lab to `data\` when the flag is present.
* `console=False` removes the stdout/stderr of the process, so `main.attach_console()` re-attaches to the parent console (or `NUL`) for CLI flags.
* Not signed; UPX not used (reduces antivirus false positives).

## 10. Extending CREDWATCH

1. Create `modules/my_module.py` with a class deriving `AuditModule` (`key`, `title`, `collect(self, result)`): append `Finding`/`check()` results and put structured, non-secret data in `result.data`. Report progress with `self.progress(msg, pct)`. Never write outside the lab; run commands via `core.winutil`.
2. Register `("modules.my_module", "MyModule")` in `core/engine.py::MODULE_SPECS`.
3. Add a page in `interface/pages.py` (subclass `ModulePage`, set `keys`) and an entry in `interface/dashboard.py` (`NAV`, `MODULE_PAGE`, `MainWindow.pages`).
4. Write tests: pure evaluation functions with injected data (see `test_detection_logic.py`) plus a real-run test. Run `tools/gen_catalog.py` to refresh the catalog.
5. Rebuild: the spec collects submodules automatically.

## 11. Pitfalls found while building (kept as design notes)

| Pitfall | Consequence / handling |
|---|---|
| Microsoft Store Python virtualizes `%LOCALAPPDATA%` | Logs and lab landed in a hidden package folder; build and test with a python.org Python |
| Windows junctions (`Configuración local` → `AppData\Local`) | Scanner followed them and rescanned the whole profile; `is_junction()` is now skipped |
| Paths > 260 characters | `os.scandir` fails silently; extended-length (`\\?\`) paths are used near the limit |
| PowerShell exits 1 on benign errors | JSON output is trusted over the exit code |
| `foreach(){}` cannot be piped in PowerShell 5.1 | The ACL reader silently returned "nobody"; wrapped in `@( … )` and covered by a real-ACL test |
| Localized account names (`SERVICIO LOCAL`) | System accounts are recognized by SID |
| `rstrip("\\")` on `C:\` | Broad Defender exclusions were never matched; now a regex |
| Windowed EXE has no stdout | Separate console edition + console re-attach |
| Modal dialog in a CLI error path | Blocked scripts/SSH forever; CLI errors now go to stderr with exit code 1 |
| First read of new files is scanned by Defender | 10× slower cold scans; documented, not a code defect |
| Test fixtures with fake secrets in `%TEMP%` | The real audit (rightly) flagged them; pytest keeps no temp folders (`pytest.ini`) |

## 12. Version 1.1 additions

**Host role.** `core/system_info.host_role()` combines `ProductType` (`LanmanNT` = domain controller) with `NetGetJoinInformation`. Modules use it to skip checks that cannot work on a DC: `Get-LocalUser` takes ~40 s to fail there, so local-account checks are skipped and the DOMAIN policy / accounts are covered by the AD module. A full DC audit dropped from 166 s to ~35 s.

**Active Directory module.** The collector returns one JSON document; `evaluate_ad()` (pure, unit-tested with injected data), `evaluate_dc_hardening()` and `evaluate_sysvol()` turn it into findings. The domain password policy reuses `password_policy.evaluate_policy(prefix="CW-ADP", scope="domain")`. Long scripts are passed with `-EncodedCommand` (`winutil.powershell_encoded`) to avoid command-line quoting problems. The `.ps1` is bundled as PyInstaller data and read from `sys._MEIPASS` when frozen.

**Kerberos / NTLM analysis.** On a DC the authentication module also queries 4768, 4769, 4771 and 4776. Kerberoasting = successful 4769 with RC4/DES ticket encryption for ≥ 5 distinct services within the window, per (account, source); AS-REP exposure = 4768 with `PreAuthType` 0; pre-auth failures are 4771 with status 0x18; NTLM failures are 4776 with 0xC000006A/64/6D. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized.

**ATT&CK.** `core/mitre.py` maps every technique cited by a check (a test fails if a cited ID is unmapped); `exposure()` groups the techniques of **failed** findings by tactic with the worst severity.

**Baseline compare.** `core/compare.py` keys failing findings by *(module, title)* because numeric IDs of dynamic families (`CW-CRED-NNN`) are not stable between runs.

**Demo mode.** `core/demo_data.py` feeds invented inputs (company ACME, `acme.corp`, RFC 5737 / private addresses) to the *real* evaluators, temporarily patching module-level collectors, so wording, severities and scoring are authentic. Tests assert that nothing about the host running the tests appears in it and that the patching is always undone.

**Scanner fix.** Prose such as `Reset your password: contact admin` or `Unsecured Credentials: Credentials In Files` (a `key: Word` shape with a purely alphabetic value after `: `) is no longer treated as an assignment; `key=value`, quoted values and values with digits still are. A regression test makes sure CREDWATCH's own reports never trip its scanner.

## 13. Website and CI

`site/` is a React + TypeScript + Vite app (framer-motion animations, fonts bundled, no external requests). Its catalog and ATT&CK data are **generated from the Python source** by `tools/gen_catalog.py`. The site has its own tests (score-formula parity with `risk_analyzer.py`, catalog integrity, EN/ES structural parity, component interaction) and was visually checked in a real browser at desktop, tablet and mobile sizes with no console errors or horizontal overflow.

GitHub Actions: `ci.yml` (Python tests on Windows, site tests/build, generated-data drift check), `pages.yml` (deploy the site), `release.yml` (publish the release from the tagged commit).
