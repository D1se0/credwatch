# Contributing to CREDWATCH

Thanks for helping! Issues, ideas and pull requests are welcome.

## Ground rules
- CREDWATCH is **read-only, offline and redacts secrets by design**. A change must not weaken those promises; `tests/test_static_policy.py` enforces the structural ones.
- Never commit real secrets, hostnames, SIDs, IP addresses or screenshots of real systems. Use the demo dataset (`--demo`) for examples and images.
- Use it only on systems you are authorized to assess; contributions that add offensive capability (credential extraction, exploitation, persistence) will not be accepted.

## Development setup
```powershell
# Windows 10/11 or Server 2019+, python.org Python 3.12 (not the Microsoft Store build)
python -m venv .venv
.\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest                       # all tests
.\.venv\Scripts\python -m pytest -m "not host_specific"  # skip tests that depend on the machine's ACLs / privileges
.\.venv\Scripts\python main.py --demo                    # GUI on fictitious data
```
Website: `cd site && npm ci && npm test && npm run build`.

## Adding a check or a module
1. Modules derive from `modules.base.AuditModule` and return typed `Finding`s; keep **evaluation as pure functions** that take collected data so they can be unit-tested with injected weak/strong inputs (see `tests/test_detection_logic.py`).
2. Redact at discovery (`core.redaction.redact`); never put a secret value in a finding, log or export.
3. Run commands only through `core.winutil`; read-only verbs only.
4. Give every check a stable ID (`CW-<AREA>-<NNN>`), an exact severity, impact, recommendation and a reference (MITRE technique IDs must exist in `core/mitre.py`).
5. Add tests, then run `python tools/gen_catalog.py` — it regenerates `docs/FINDINGS_CATALOG.md` and the website data; CI fails if they are out of date.
6. Register the module in `core/engine.py::MODULE_SPECS` and add a page in `interface/` if it needs one. Details: [docs/TECHNICAL.md](docs/TECHNICAL.md#10-extending-credwatch).

## Pull requests
Keep them focused, describe *what* and *why*, and mention how you tested (ideally on a real Windows host). CI must be green. By contributing you agree your work is released under the MIT license.
