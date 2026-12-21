## What and why
<!-- What does this change and why? Link the issue if there is one. -->

## How it was tested
<!-- Unit tests, a real Windows host (which version / role), screenshots from --demo (never from real systems). -->

## Checklist
- [ ] Still read-only, offline and redacting (no secret values in findings, logs, exports or the GUI)
- [ ] Tests added/updated; `pytest` is green (and `npm test` for `site/`)
- [ ] `python tools/gen_catalog.py` run if checks changed
- [ ] No real hostnames, SIDs, IPs or credentials in code, tests, docs or images
