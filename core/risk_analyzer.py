"""Global score (0-100) and severity summary. Formula documented in docs/ARCHITECTURE.md."""
from __future__ import annotations

from dataclasses import dataclass, field

from core.models import Finding, ModuleResult, Severity, Status

WEIGHT = {Severity.CRITICAL: 20, Severity.HIGH: 8, Severity.MEDIUM: 3, Severity.LOW: 1, Severity.INFO: 0}
CAP = {Severity.CRITICAL: 60, Severity.HIGH: 40, Severity.MEDIUM: 20, Severity.LOW: 8, Severity.INFO: 0}


@dataclass(slots=True)
class ScoreResult:
    score: int
    grade: str
    counts: dict[str, int] = field(default_factory=dict)       # failed findings by severity
    penalties: dict[str, int] = field(default_factory=dict)
    passed: int = 0
    errors: int = 0                                             # checks/modules that could not run

    def to_dict(self) -> dict:
        return {"score": self.score, "grade": self.grade, "counts": self.counts,
                "penalties": self.penalties, "passed": self.passed, "errors": self.errors}


def grade_for(score: int) -> str:
    for limit, name in ((90, "Excellent"), (75, "Good"), (50, "Fair"), (25, "Poor")):
        if score >= limit:
            return name
    return "Critical"


def compute_score(results: list[ModuleResult]) -> ScoreResult:
    findings: list[Finding] = [f for r in results for f in r.findings]
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        if f.status is Status.FAIL:
            counts[f.severity.value] += 1
    penalties = {s.value: min(CAP[s], WEIGHT[s] * counts[s.value]) for s in Severity}
    score = max(0, 100 - sum(penalties.values()))
    errors = sum(1 for f in findings if f.status is Status.ERROR) + sum(1 for r in results if r.error)
    passed = sum(1 for f in findings if f.status is Status.PASS)
    return ScoreResult(score, grade_for(score), counts, penalties, passed, errors)
