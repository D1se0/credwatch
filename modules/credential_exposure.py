"""Module 6: Credential Exposure Simulator.

Plants fictitious canary credentials in a lab directory, locates them, checks that CREDWATCH's own
detector (Module 2) finds every one of them and reports where they appear and what the impact would be.
Simulated exposures are INFO status: they illustrate risk and never reduce the real security score.
"""
from __future__ import annotations

from pathlib import Path

from core.models import Finding, ModuleResult, Severity, Status
from core.redaction import redact
from modules import canary_credentials as cc
from modules.base import AuditModule, check
from modules.credential_audit import scan_roots

_SEV = {".env": Severity.HIGH, ".ps1": Severity.HIGH, ".bat": Severity.HIGH, ".json": Severity.HIGH, ".ini": Severity.HIGH,
        ".config": Severity.HIGH, ".log": Severity.MEDIUM, ".txt": Severity.MEDIUM}


class CredentialExposureModule(AuditModule):
    key = "credential_exposure"
    title = "Credential Exposure"

    def collect(self, r: ModuleResult) -> None:
        lab = Path(self.options.get("lab_dir") or cc.default_lab_dir())
        r.data["lab_dir"] = str(lab)
        if self.options.get("action") == "cleanup":
            n = cc.cleanup(lab)
            r.findings.append(Finding("CW-EXP-000", "Lab canaries removed", f"{n} canary file(s) deleted from the lab directory.",
                                      Severity.INFO, Status.INFO))
            r.data["removed"] = n
            return
        self.progress("Creating fictitious canary credentials", 10)
        manifest = cc.create_canaries(lab)
        r.data.update(canary_id=manifest["canary_id"], canary_user=cc.CANARY_USER, canary_files=manifest["files"])
        self.progress("Locating canaries", 35)
        roots = [lab] + [Path(p) for p in self.options.get("extra_roots", [])]
        locs = cc.scan_canaries(roots)
        by_path: dict[str, list[cc.CanaryHit]] = {}
        for h in locs:
            by_path.setdefault(h.path, []).append(h)
        readers = cc.broad_readers(lab)
        r.data["locations"] = [{"path": p, "lines": [h.line for h in hs]} for p, hs in sorted(by_path.items())]
        r.data["broad_readers"] = readers
        tmpl = {str(lab / t.rel): t for t in cc.TEMPLATES}
        tmpl.update({str((lab / t.rel).resolve()): t for t in cc.TEMPLATES})
        for i, (path, hs) in enumerate(sorted(by_path.items()), 1):
            t = tmpl.get(path)
            ext = ".env" if Path(path).name.lower().endswith(".env") else Path(path).suffix.lower()
            r.findings.append(Finding(
                f"CW-EXP-{i:03d}", f"Canary exposed in {Path(path).name}" + ("" if t else " (outside lab template)"),
                f"[SIMULATION] {t.leak if t else 'Canary found in an unexpected location.'}",
                _SEV.get(ext, Severity.MEDIUM) if t else Severity.HIGH, Status.INFO,
                evidence=[path, f"line(s) {', '.join(str(h.line) for h in hs)}", f"{cc.MARK_PASS} = {redact(cc.CANARY_PASSWORD)}"],
                impact=t.impact if t else "A canary left a controlled lab location, demonstrating uncontrolled spread of secrets.",
                recommendation="Never store secrets in files; use a vault / Credential Manager and rotate anything exposed.",
                reference="MITRE ATT&CK T1552.001 Credentials In Files"))
        self.progress("Verifying CREDWATCH detection coverage", 65)
        hits, _ = scan_roots([lab], lab_dir="")          # the lab itself is the scan target here; no exclusion applies
        detected = {Path(h.path).resolve() for h in hits}
        expected = [(lab / rel).resolve() for rel in manifest["files"]]
        missed = [str(p.relative_to(lab.resolve())) for p in expected if p not in detected]
        r.data["detection"] = {"expected": len(expected), "detected": len(expected) - len(missed), "missed": missed}
        r.findings.append(check("CW-EXP-900", "Detection coverage on canary files", not missed, Severity.HIGH,
                                f"Credential Audit missed {len(missed)} of {len(expected)} canary file(s).", evidence=missed,
                                recommendation="Extend scanner patterns for the missed file formats.",
                                pass_note=f"Credential Audit detected {len(expected)}/{len(expected)} canary files."))
        r.findings.append(Finding(
            "CW-EXP-901", "Lab directory readable by broad groups" if readers else "Lab directory restricted",
            f"Broad principals with read access to the lab: {', '.join(readers) or 'none'}.", Severity.MEDIUM if readers else Severity.INFO,
            Status.INFO, evidence=[str(lab)],
            impact="Any listed group could read the canaries, showing how permissive ACLs widen exposure." if readers else "Only the owner, SYSTEM and administrators can read the canaries by default.",
            recommendation="Keep secrets in directories restricted to their owner."))
        r.data["cleanup_hint"] = "Run the module with options {'action': 'cleanup'} to delete the canary files."
