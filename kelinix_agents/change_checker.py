"""Change checker: tries every proposed change on a copy in memory and applies the policy.

It never sees why a change was drafted, cannot edit it, and cannot approve it. The best result
it can give is "eligible for human review".
"""
from __future__ import annotations

import glob
from dataclasses import dataclass, field

from kelinix.diffs import DiffError, FileChange, apply_changes, parse_diff
from kelinix.models import Snapshot
from kelinix.review import STATIC_CHECKS_NOT_RUN, make_diff, review_change

from .contracts import DISMISSED, Contribution, Finding, Proposal

LEVEL = {"low": 0, "medium": 1, "high": 2}
BLOCKED, READY = "blocked", "eligible_for_human_review"


@dataclass
class CheckResults(Contribution):
    checks: dict[str, dict] = field(default_factory=dict)       # proposal id -> check


def blocked(reason: str) -> dict:
    return {"outcome": BLOCKED, "blocking_reasons": [reason], "reviewer_notes": [], "resolved": [],
            "introduced": [], "not_checked": list(STATIC_CHECKS_NOT_RUN)}


def check_proposal(proposal: Proposal, snap: Snapshot, policy: dict, before: list[Finding],
                   recheck) -> dict:
    """Policy and scope from the original engine, plus a second run of the finding agents."""
    # Allowed paths are exact names here, so characters like * must not act as wildcards.
    intent = {"goal": proposal.title, "allowed_paths": [glob.escape(p) for p in
                                                        proposal.allowed_paths]}
    review = review_change(snap, proposal.diff, intent, policy)
    facts, decision = review["facts"], review["decision"]
    reasons = list(decision["blocking_reasons"])
    notes = [n for n in decision["reviewer_notes"] if not n.startswith("No security rules exist")]
    result = {"outcome": BLOCKED, "blocking_reasons": reasons, "reviewer_notes": notes,
              "resolved": [], "introduced": [], "not_checked": list(STATIC_CHECKS_NOT_RUN)}
    if facts["error"]:
        return result
    if any(p.endswith(".tf") for p in facts["files"]):
        result["not_checked"].append("Terraform was not run, so validate and plan were not checked")
    changed = apply_changes(snap.files, parse_diff(proposal.diff))
    original, after, problems = recheck(changed)
    before = before or original
    reasons += problems
    old = {f.id: f for f in before}
    new = {f.id: f for f in after}
    result["resolved"] = [i for i in old if i not in new and old[i].status != DISMISSED]
    targets = [i for i in proposal.finding_ids if i in new]
    for key in targets:
        reasons.append(f"The finding it was meant to fix is still present: {new[key].title}")
    unknown = [i for i in proposal.finding_ids if i not in old]
    if unknown:
        reasons.append("It is linked to a finding that is no longer reported.")
    level = min(LEVEL["medium"], LEVEL[policy["block_new_findings_at"]])
    already = "\n".join(reasons + notes)
    for key, finding in new.items():
        if key in old:
            continue
        where = finding.evidence[0]
        result["introduced"].append(finding.title)
        if f"Introduces {finding.rule} " in already:     # the original engine reported it
            continue
        text = (f"Introduces {finding.rule} ({finding.severity}) at {where.path}:{where.line}: "
                f"{finding.title}")
        (reasons if LEVEL[finding.severity] >= level else notes).append(text)
    notes += [f"A person must fill in or confirm: {item}" for item in proposal.needs_input]
    if not reasons:
        result["outcome"] = READY
    return result


# ---------- Several approved changes at once ----------

class Conflict(ValueError):
    pass


def _edits(change: FileChange) -> list[tuple[int, int, list[str]]]:
    """(first original line, line after the last, new lines) for each spot a change touches."""
    edits = []
    for hunk in change.hunks:
        at = hunk["start"] - (1 if hunk["old_count"] else 0)
        start, new = None, []
        for op, text in [*hunk["lines"], (" ", "")]:
            if op == " ":
                if start is not None:
                    edits.append((start, at, new))
                    start, new = None, []
                at += 1
                continue
            start = at if start is None else start
            if op == "-":
                at += 1
            else:
                new.append(text)
    return edits


def _clash(a: tuple, b: tuple) -> bool:
    if a == b:
        return False
    if a[0] == a[1] == b[0] == b[1]:
        return True                                   # two insertions at one point: order unclear
    return max(a[0], b[0]) < min(a[1], b[1]) \
        or (a[0] == a[1] and b[0] < a[0] < b[1]) or (b[0] == b[1] and a[0] < b[0] < a[1])


def combine(files: dict[str, str], proposals: list[Proposal]) -> tuple[str, dict[str, str]]:
    """Join changes that were each written against the same original.

    Returns (one diff, {changed path: new text}). Raises Conflict when two changes touch the
    same lines, because choosing between them is a decision for a person.
    """
    kept: dict[str, list[tuple[tuple, Proposal]]] = {}
    single: dict[str, str] = {}
    added: dict[str, tuple[str, Proposal]] = {}
    for proposal in proposals:
        changes = parse_diff(proposal.diff)
        alone = apply_changes(files, changes)          # proves the context still matches
        for change in changes:
            if change.kind == "deleted":
                raise Conflict(f"{proposal.title} deletes {change.path}. Kelinix does not export "
                               "deletions.")
            if change.kind == "added":
                if change.path in added and added[change.path][0] != alone[change.path]:
                    raise Conflict(f"Two approved changes create {change.path} with different "
                                   f"content: \"{added[change.path][1].title}\" and "
                                   f"\"{proposal.title}\". Reject one, then export again.")
                added[change.path] = (alone[change.path], proposal)
                continue
            single[change.path] = "" if change.path in kept else alone[change.path]
            mine = kept.setdefault(change.path, [])
            for edit in _edits(change):
                for other, owner in mine:
                    if owner is not proposal and _clash(edit, other):
                        raise Conflict(
                            f"Two approved changes edit the same lines of {change.path}, near "
                            f"line {edit[0] + 1}: \"{owner.title}\" and \"{proposal.title}\". "
                            "Reject one, then export again.")
                if all(edit != other for other, _ in mine):
                    mine.append((edit, proposal))
    result = {path: text for path, (text, _) in added.items()}
    for path, items in kept.items():
        if single[path]:                               # only one change touches this file
            result[path] = single[path]
            continue
        text = files[path]
        crlf = "\r" if "\r\n" in text else ""
        lines = text.split("\n")
        for (start, end, new), _ in sorted(items, key=lambda i: (i[0][0], i[0][1]), reverse=True):
            tail = lines[end:]
            lines[start:] = [n + crlf for n in new] + tail
        result[path] = "\n".join(lines)
    parts = []
    for path in sorted(result):
        diff = make_diff(path, files.get(path, ""), result[path])
        if path not in files:
            diff = diff.replace(f"--- a/{path}\n", "--- /dev/null\n", 1)
        parts.append(diff)
    diff = "".join(parts)
    if apply_changes(files, parse_diff(diff)) != {**files, **result}:
        raise Conflict("The approved changes could not be joined into one exact patch. "
                       "Export them one at a time.")
    return diff, result


class ChangeChecker:
    name = "change_checker"
    role = "Tries each change on a copy in memory, runs the finding agents again and applies policy."
    needs = ("proposals",)

    def run(self, context) -> CheckResults:
        result = CheckResults()
        for proposal in context.proposals:
            if proposal.id in context.checks:           # unchanged since the last check
                result.checks[proposal.id] = context.checks[proposal.id]
                continue
            if context.seconds_left() <= 0:
                result.checks[proposal.id] = blocked("Not checked: the time limit was reached.")
                continue
            try:
                check = check_proposal(proposal, context.snapshot, context.policy,
                                       list(context.findings), context.recheck)
            except (DiffError, ValueError, KeyError, RecursionError) as err:
                check = blocked(f"This change could not be checked ({type(err).__name__}).")
            result.checks[proposal.id] = check
            if len(proposal.finding_ids) > 1 and any("still present" in r for r in
                                                     check["blocking_reasons"]):
                result.requests.append(
                    {"to": "fix_planner", "about": proposal.id,
                     "reason": f"\"{proposal.title}\" does not fix every finding it is linked to. "
                               "Link it to one finding, or draft something else."})
        return result


AGENT = ChangeChecker()
