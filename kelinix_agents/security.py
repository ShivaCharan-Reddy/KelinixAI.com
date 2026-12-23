"""Security agent: files the original ten rules as findings, without changing the rules."""
from __future__ import annotations

from kelinix.rules import NOT_COVERED, RULES, scan_files

from .contracts import Context, Contribution, Evidence, Finding

TRADE_OFFS = {
    "PY-DEBUG": "Detailed error pages are no longer shown. Use logs instead.",
    "DEP-UNPINNED": "Pinned versions need someone to update them, including for security fixes.",
    "CI-UNPINNED": "Pinned actions need someone to update them.",
    "SECRET-KEY": "Replacing a live credential can interrupt anything that still uses it.",
    "SECRET-LITERAL": "Replacing a live credential can interrupt anything that still uses it.",
}


class SecurityAgent:
    name = "security"
    role = "Looks for ten known security patterns in Python, dependency and workflow files."
    needs = ("files",)

    def run(self, context: Context) -> Contribution:
        found, _failures = scan_files(context.files)   # parse failures are reported by the run
        result = Contribution()
        for item in found:
            result.findings.append(Finding(
                agent=self.name, rule=item.rule_id, area="security", title=item.title,
                severity=item.severity, confidence=item.confidence,
                subject=f"{item.path}:{item.line}",
                evidence=[Evidence(item.path, item.line, item.evidence,
                                   "config" if item.category in {"dependency", "ci"} else "code")],
                why=item.why, remediation=item.remediation,
                trade_off=TRADE_OFFS.get(item.rule_id, "Check that nothing depends on the old "
                                                       "behavior."),
                id=item.fingerprint))               # same ID as the original scan
        result.not_checked = [{"what": text, "why": "No rule for this exists in Kelinix."}
                              for text in NOT_COVERED]
        result.notes.append(f"Checked {len(context.files)} files against {len(RULES)} rules.")
        return result


AGENT = SecurityAgent()
