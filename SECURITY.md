# Security policy

## Reporting a vulnerability in CREDWATCH

Please **do not open a public issue** for security problems. Use GitHub's private reporting: **Security → Report a vulnerability** on this repository. Include the version, what you did, what you expected and what happened; a proof of concept helps. You will get an acknowledgement within a few days.

## What counts

CREDWATCH is a *read-only, offline auditor*, so the issues that matter most are those that break its promises:

- anything that makes it **write or modify** system or Active Directory state outside its documented files;
- a path by which a **secret value** reaches a log, report, export or the GUI (redaction bypass);
- code execution or privilege escalation through crafted input (files it scans, event-log content, AD attribute values, report content) — including HTML/CSV/Markdown injection in exported reports;
- a way to make it open a **network connection** to a destination other than your domain controller;
- a supply-chain problem in the build or release process.

Findings *about the audited system* (e.g. “it reports X incorrectly”) are normal bugs: open an issue.

## Supported versions

Only the latest release receives fixes.

## Design notes for reviewers

The guarantees are enforced by tests you can read: `tests/test_static_policy.py` (no network libraries, no registry writes, files written only by named modules, processes only through `core.winutil`, no `shell=True`/`eval`), the redaction fuzz tests, and the real-machine harnesses in `tools/validation/`. The AD collector (`modules/ad_collector.ps1`) is checked for write verbs and password attributes. Binaries are built by `build/build_windows.ps1` and published with SHA256 sums; they are not code-signed yet.
