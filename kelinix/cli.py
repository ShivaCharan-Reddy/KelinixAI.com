"""Commands: scan, propose, review, decide, evaluate. None of them changes the target."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evaluate import run_evaluation
from .intake import IntakeError, ensure_outside, resolve_target, take_snapshot
from .inventory import build_inventory
from .policy import load_policy
from .report import record_hash, seal, write_json, write_review_html, write_scan_html
from .review import load_intent, propose_debug_fix, review_change
from .rules import NOT_COVERED, scan_files


def _output_dir(out: str, root: Path) -> Path:
    path = ensure_outside(out, root, "Output folder")
    path.mkdir(parents=True, exist_ok=True)
    return path


def _policy(arg: str | None, root: Path) -> dict:
    return load_policy(ensure_outside(arg, root, "Policy file") if arg else None)


def _read_diff(path: str | Path) -> str:
    return Path(path).read_bytes().decode("utf-8")


def cmd_scan(target: str, out: str) -> dict:
    root = resolve_target(target)
    out_dir = _output_dir(out, root)
    snap = take_snapshot(root)
    findings, failures = scan_files(snap.files)
    after = take_snapshot(root)
    record = seal("scan", {
        "target_name": root.name,
        "project_manifest_sha256": snap.manifest_hash,
        "target_unchanged": after.manifest_hash == snap.manifest_hash,
        "inventory": build_inventory(snap),
        "findings": [f.to_dict() for f in findings],
        "skipped": snap.skipped,
        "parse_failures": failures,
        "not_covered": NOT_COVERED,
    })
    write_json(out_dir / "scan.json", record)
    write_scan_html(out_dir / "scan.html", record)
    print(f"Scan: {len(findings)} findings in {len(snap.files)} files "
          f"-> {out_dir / 'scan.html'}")
    return record


def cmd_propose(target: str, finding_id: str, out: str, policy_file: str | None = None) -> dict:
    root = resolve_target(target)
    out_dir = _output_dir(out, root)
    snap = take_snapshot(root)
    findings, _ = scan_files(snap.files)
    match = [f for f in findings if f.fingerprint == finding_id]
    if not match:
        raise ValueError(f"No finding with ID {finding_id}; scan again")
    diff = propose_debug_fix(snap, match[0])
    intent = {"goal": f"Fix {match[0].rule_id} at {match[0].path}:{match[0].line}",
              "allowed_paths": [match[0].path]}
    record = seal("review", review_change(snap, diff, intent, _policy(policy_file, root),
                                          target_fingerprint=finding_id))
    return _write_review(out_dir, "proposal", record, diff)


def cmd_review(target: str, diff_file: str, intent_file: str, out: str,
               policy_file: str | None = None, name: str = "review") -> dict:
    root = resolve_target(target)
    out_dir = _output_dir(out, root)
    diff = _read_diff(diff_file)
    intent = load_intent(ensure_outside(intent_file, root, "Intent file"))
    record = seal("review", review_change(take_snapshot(root), diff, intent,
                                          _policy(policy_file, root)))
    return _write_review(out_dir, name, record, diff)


def _write_review(out_dir: Path, name: str, record: dict, diff: str) -> dict:
    (out_dir / f"{name}.diff").write_bytes(diff.encode("utf-8"))
    write_json(out_dir / f"{name}.json", record)
    write_review_html(out_dir / f"{name}.html", record, diff)
    print(f"{name}: {record['decision']['outcome']} -> {out_dir / (name + '.html')}")
    return record


def cmd_decide(target: str, review_file: str, diff_file: str, decision: str, reviewer: str,
               reason: str, out: str) -> dict:
    """Record a human decision. Approval changes nothing in the project."""
    root = resolve_target(target)
    out_dir = _output_dir(out, root)
    review = json.loads(Path(review_file).read_text(encoding="utf-8"))
    if review.get("kind") != "review" or review.get("record_sha256") != record_hash(review):
        raise ValueError("Review record is damaged or was edited")
    if not reviewer.strip() or not reason.strip():
        raise ValueError("A reviewer name and a reason are required")
    if decision == "approve":
        # Repeat the check: the project or the diff may have changed since the review.
        fresh = review_change(take_snapshot(root), _read_diff(diff_file),
                              {"goal": review["goal"],
                               "allowed_paths": review["facts"]["scope"]}, review["policy"])
        if fresh["diff_sha256"] != review["diff_sha256"]:
            raise ValueError("This is not the diff that was reviewed")
        if fresh["project_manifest_sha256"] != review["project_manifest_sha256"]:
            raise ValueError("The project changed after the review; review again")
        if "blocked" in (review["decision"]["outcome"], fresh["decision"]["outcome"]):
            raise ValueError("Policy blocked this change; it cannot be approved here")
    record = seal("decision", {
        "decision": decision, "reviewer": reviewer.strip(), "reason": reason.strip(),
        "diff_sha256": review["diff_sha256"], "review_sha256": review["record_sha256"],
        "project_manifest_sha256": review["project_manifest_sha256"],
        "applied_by_kelinix": False,
        "next_step": "Apply through your own pull request, tests, staged rollout and rollback plan."
        if decision == "approve" else "Do not apply this change.",
    })
    write_json(out_dir / "decision.json", record)
    print(f"Recorded: {decision}. Kelinix has not changed the project.")
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kelinix", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name: str, help_text: str, *required: str, policy: bool = False):
        p = sub.add_parser(name, help=help_text)
        for option in required:
            p.add_argument(f"--{option}", required=True)
        if policy:
            p.add_argument("--policy")
        return p

    command("scan", "inventory and findings", "target", "out")
    command("propose", "draft a DEBUG fix as a diff", "target", "finding", "out", policy=True)
    command("review", "check any diff", "target", "diff", "intent", "out", policy=True)
    decide = command("decide", "record a human decision", "target", "review", "diff",
                     "reviewer", "reason", "out")
    decide.add_argument("--decision", required=True, choices=["approve", "reject"])
    evaluate = command("evaluate", "measure against labelled cases", "cases", "out")
    evaluate.add_argument("--bandit-json")
    evaluate.add_argument("--ruff-json")
    a = parser.parse_args(argv)
    try:
        if a.command == "scan":
            cmd_scan(a.target, a.out)
        elif a.command == "propose":
            result = cmd_propose(a.target, a.finding, a.out, a.policy)
            return 0 if result["decision"]["outcome"] != "blocked" else 2
        elif a.command == "review":
            result = cmd_review(a.target, a.diff, a.intent, a.out, a.policy)
            return 0 if result["decision"]["outcome"] != "blocked" else 2
        elif a.command == "decide":
            cmd_decide(a.target, a.review, a.diff, a.decision, a.reviewer, a.reason, a.out)
        else:
            run_evaluation(a.cases, a.out, a.bandit_json, a.ruff_json)
    except (IntakeError, ValueError, OSError, KeyError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
    return 0
