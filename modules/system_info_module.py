"""Module 1: Information Gathering."""
from __future__ import annotations

from core.models import Finding, ModuleResult, Severity, Status
from core.system_info import collect_system_info
from modules.base import AuditModule


class SystemInfoModule(AuditModule):
    key = "system_info"
    title = "System Information"

    def collect(self, result: ModuleResult) -> None:
        self.progress("Collecting system inventory", 10)
        info = collect_system_info()
        result.data.update(info)
        w = info["windows"]
        result.findings.append(Finding(
            id="CW-SYS-001", title="System inventory collected",
            description="Host, OS, user, privilege and network inventory gathered read-only.",
            severity=Severity.INFO, status=Status.INFO,
            evidence=[f"Host: {info['hostname']}", f"OS: {w.get('product')} build {w.get('build')}.{w.get('ubr')}",
                      f"Architecture: {info['architecture']}", f"Elevated: {info['is_admin']}"]))
