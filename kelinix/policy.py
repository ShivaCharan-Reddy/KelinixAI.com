"""Independent policy check.

This module never sees who or what wrote the change and cannot approve anything.
It takes facts about a change and returns reasons to block it or points for a reviewer.
The policy comes from the operator's file, never from the project being scanned.
"""
from __future__ import annotations

import json
from fnmatch import fnmatchcase
from pathlib import Path

DEFAULT_POLICY = {
    "max_files": 10,
    "max_changed_lines": 300,
    "block_out_of_scope": True,
    "block_new_findings_at": "medium",     # high | medium | low
    "block_new_dependencies": True,
    "block_removed_tests": True,
    "protected_paths": [".github/*", "*.tf", "Dockerfile", "*/Dockerfile"],
}
_LEVEL = {"low": 0, "medium": 1, "high": 2}


def load_policy(path: Path | None) -> dict:
    policy = dict(DEFAULT_POLICY)
    if path is None:
        return policy
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("policy file must contain a JSON object")
    for key, value in data.items():
        if key not in DEFAULT_POLICY:
            raise ValueError(f"unknown policy setting: {key}")
        if type(value) is not type(DEFAULT_POLICY[key]):
            raise ValueError(f"wrong type for policy setting: {key}")
    if data.get("block_new_findings_at", "low") not in _LEVEL:
        raise ValueError("block_new_findings_at must be high, medium or low")
    if not all(isinstance(p, str) for p in data.get("protected_paths", [])):
        raise ValueError("protected_paths must be a list of text patterns")
    policy.update(data)
    return policy


def evaluate_policy(facts: dict, policy: dict) -> dict:
    block: list[str] = []
    review: list[str] = []

    def rule(enforced: bool, message: str) -> None:
        (block if enforced else review).append(message)

    if facts["error"]:
        block.append(f"Change could not be checked: {facts['error']}")
    if len(facts["files"]) > policy["max_files"]:
        block.append(f"Touches {len(facts['files'])} files; the limit is {policy['max_files']}")
    if facts["changed_lines"] > policy["max_changed_lines"]:
        block.append(f"Changes {facts['changed_lines']} lines; "
                     f"the limit is {policy['max_changed_lines']}")
    if not facts["scope"]:
        block.append("No allowed paths were declared, so scope cannot be judged")
    for path in facts["out_of_scope"]:
        rule(policy["block_out_of_scope"], f"Outside the declared task: {path}")
    for path in facts["files"]:
        if any(fnmatchcase(path, pattern) for pattern in policy["protected_paths"]):
            block.append(f"Protected path: {path}")
    for item in facts["new_dependencies"]:
        rule(policy["block_new_dependencies"], f"Adds or changes a dependency: {item}")
    for path in facts["removed_tests"]:
        rule(policy["block_removed_tests"], f"Removes tests: {path}")
    for finding in facts["introduced"]:
        serious = _LEVEL[finding["severity"]] >= _LEVEL[policy["block_new_findings_at"]]
        rule(serious, f"Introduces {finding['rule_id']} ({finding['severity']}) "
                      f"at {finding['path']}:{finding['line']}")
    for failure in facts["new_parse_failures"]:
        block.append(f"Leaves a file that cannot be analysed: {failure}")
    for path in facts["whitespace_only"]:
        review.append(f"Whitespace-only edit, possibly unnecessary: {path}")
    for item in facts["unused_imports"]:
        review.append(f"New import that looks unused: {item}")
    for path in facts["unanalysed_types"]:
        review.append(f"No security rules exist for this file type: {path}")
    return {"outcome": "blocked" if block else "eligible_for_human_review",
            "blocking_reasons": block, "reviewer_notes": review}
