"""Compare two CREDWATCH JSON reports (baseline vs current): what is new, resolved or changed. For retests and remediation tracking."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass
class Diff:
    score_before: int | None
    score_after: int | None
    new: list[dict] = field(default_factory=list)          # failing now, not failing in the baseline
    resolved: list[dict] = field(default_factory=list)     # failing in the baseline, not failing now
    worse: list[tuple[dict, str]] = field(default_factory=list)
    better: list[tuple[dict, str]] = field(default_factory=list)
    unchanged: int = 0

    @property
    def delta(self) -> int | None:
        return None if self.score_before is None or self.score_after is None else self.score_after - self.score_before

    def to_dict(self) -> dict:
        return {"score_before": self.score_before, "score_after": self.score_after, "delta": self.delta,
                "new": [_brief(f) for f in self.new], "resolved": [_brief(f) for f in self.resolved],
                "worse": [{**_brief(f), "was": w} for f, w in self.worse], "better": [{**_brief(f), "was": w} for f, w in self.better], "unchanged": self.unchanged}


def _brief(f: dict) -> dict:
    return {"id": f["id"], "title": f["title"], "severity": f["severity"], "module": f.get("module", "")}


def _fails(doc: dict) -> dict[tuple[str, str], dict]:
    """Failing findings keyed by (module, title): titles are stable across runs, numeric ids of dynamic families are not."""
    out = {}
    for m in doc.get("modules", []):
        for f in m.get("findings", []):
            if f.get("status") == "FAIL":
                out[(m["module"], f["title"])] = {**f, "module": m["module"]}
    return out


def diff_reports(old: dict, new: dict) -> Diff:
    a, b = _fails(old), _fails(new)
    d = Diff((old.get("score") or {}).get("score"), (new.get("score") or {}).get("score"))
    for k, f in b.items():
        if k not in a:
            d.new.append(f)
        else:
            ra, rb = ORDER.index(a[k]["severity"]), ORDER.index(f["severity"])
            if rb > ra:
                d.worse.append((f, a[k]["severity"]))
            elif rb < ra:
                d.better.append((f, a[k]["severity"]))
            else:
                d.unchanged += 1
    d.resolved = [f for k, f in a.items() if k not in b]
    key = lambda f: (-ORDER.index(f["severity"]), f["title"])   # noqa: E731
    d.new.sort(key=key); d.resolved.sort(key=key)
    return d


def load(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def summary_lines(d: Diff) -> list[str]:
    sign = "" if d.delta is None else f" ({d.delta:+d})"
    lines = [f"Score: {d.score_before} -> {d.score_after}{sign}", f"New findings: {len(d.new)} | Resolved: {len(d.resolved)} | Worse: {len(d.worse)} | Improved: {len(d.better)} | Unchanged: {d.unchanged}"]
    lines += [f"  + [{f['severity']}] {f['title']}" for f in d.new[:15]]
    lines += [f"  - [{f['severity']}] {f['title']}  (resolved)" for f in d.resolved[:15]]
    lines += [f"  ! [{f['severity']}] {f['title']}  (was {w})" for f, w in d.worse[:10]]
    return lines
