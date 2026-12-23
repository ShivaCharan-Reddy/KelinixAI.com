"""Fix planner: asks the fix modules for small edits and hands them to the change checker.

It cannot check or approve anything. When no safe edit is clear it says so, and the finding
keeps its written guidance instead.
"""
from __future__ import annotations

from kelinix.models import Snapshot
from kelinix.review import propose_debug_fix
from kelinix.rules import scan_files

from .contracts import DISMISSED, Context, Contribution, Finding, Proposal

INFRA_AGENTS = {"cloud_cost", "precautions"}
CODE_AGENTS = {"code_efficiency", "prompt_optimizer"}
OPTIMIZERS = {"token_optimizer", "code_optimizer"}
MAX_PROPOSALS = 40
LEVEL = {"high": 0, "medium": 1, "low": 2}


class FixPlanner:
    name = "fix_planner"
    role = "Drafts the smallest edit for each open finding, or leaves guidance if none is safe."
    needs = ("findings",)

    def run(self, context) -> Contribution:
        result = Contribution()
        open_findings = sorted((f for f in context.findings if f.status != DISMISSED),
                               key=lambda f: (LEVEL[f.severity], f.rule, f.id))
        # The checker can ask for a shared draft to be split when it does not fix every finding.
        split = {r["about"] for r in context.requests if r["about"]}
        by_diff: dict[str, Proposal] = {}
        guidance = 0
        seconds_left = context.seconds_left
        reserve = seconds_left() / 2             # leave half of the time for checking the drafts
        for finding in open_findings:
            if len(by_diff) >= MAX_PROPOSALS:
                result.not_checked.append(
                    {"what": "Drafts for the remaining findings",
                     "why": f"Kelinix drafts at most {MAX_PROPOSALS} changes in one run."})
                break
            if seconds_left() < reserve:
                result.not_checked.append({"what": "Drafts for the remaining findings",
                                           "why": "The time set aside for drafting ran out."})
                break
            try:
                draft = self._draft(finding, context)
            except Exception as err:         # a fix module problem must not hide other drafts
                result.not_checked.append(
                    {"what": f"A draft for {finding.title} ({finding.id})",
                     "why": f"The fix step stopped with an error ({type(err).__name__})."})
                continue
            if draft is None or not draft.diff:
                guidance += 1
                continue
            known = by_diff.get(draft.diff)
            if known is None:
                by_diff[draft.diff] = draft
                continue
            joined = [*known.finding_ids, *(i for i in draft.finding_ids
                                            if i not in known.finding_ids)]
            merged = Proposal(joined, known.title, known.diff, known.allowed_paths,
                              known.explanation, known.trade_off, known.needs_input)
            if merged.id in split:
                result.notes.append(f"Kept the draft for {known.title} linked to one finding, as "
                                    "the change checker asked.")
            else:
                by_diff[draft.diff] = merged
        result.proposals = list(by_diff.values())
        if guidance:
            result.notes.append(f"{guidance} finding{'s have' if guidance != 1 else ' has'} "
                                "guidance only, because no safe small edit is clear.")
        return result

    @staticmethod
    def _draft(finding: Finding, context: Context) -> Proposal | None:
        if finding.agent in INFRA_AGENTS:
            from .fixes_infra import propose
            return propose(finding, context)
        if finding.agent in CODE_AGENTS:
            from .fixes_code import propose
            return propose(finding, context)
        if finding.agent in OPTIMIZERS:
            from .fixes_optimize import propose
            return propose(finding, context)
        if finding.rule == "PY-DEBUG":
            return debug_fix(finding, context)
        return None


def debug_fix(finding: Finding, context: Context) -> Proposal | None:
    """The original one-word fix, unchanged: a literal True becomes False."""
    path = finding.evidence[0].path
    text = context.files[path]
    original = next((f for f in scan_files({path: text})[0] if f.fingerprint == finding.id), None)
    if original is None or original.fix_span is None:
        return None
    diff = propose_debug_fix(Snapshot(files={path: text}), original)
    return Proposal([finding.id], f"Turn debug mode off in {path}", diff, [path],
                    "Changes one literal True to False.", finding.trade_off)


AGENT = FixPlanner()
