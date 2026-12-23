"""Check a proposed change against an in-memory copy of the project.

The author does not matter. A person, a tool or an AI assistant all get the same checks.
"""
from __future__ import annotations

import ast
import difflib
import json
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from .diffs import DiffError, FileChange, apply_changes, parse_diff
from .models import Finding, Snapshot, sha256_text
from .policy import evaluate_policy
from .rules import is_test_path, parse_python, scan_files

DEPENDENCY_FILES = {"pyproject.toml", "package.json", "Pipfile", "pom.xml", "build.gradle",
                    "go.mod", "Gemfile", "setup.py", "package-lock.json", "poetry.lock"}
ANALYSED_SUFFIXES = {".py", ".md", ".txt"}

STATIC_CHECKS_NOT_RUN = [
    "The project's own tests were not run (this proof of concept never runs project code)",
    "Runtime behaviour, performance and compatibility were not checked",
    "Whether the change achieves the stated goal is for the reviewer to judge",
]


def load_intent(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("goal"), str) \
            or not isinstance(data.get("allowed_paths"), list) \
            or not all(isinstance(p, str) for p in data["allowed_paths"]):
        raise ValueError('intent file needs "goal" (text) and "allowed_paths" (list of text)')
    return {"goal": data["goal"], "allowed_paths": data["allowed_paths"]}


def _is_dependency_file(path: str) -> bool:
    name = PurePosixPath(path).name
    return name in DEPENDENCY_FILES or (name.startswith("requirements") and name.endswith(".txt"))


def _count_tests(text: str) -> int:
    tree, _ = parse_python(text)
    return 0 if tree is None else sum(
        isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test")
        for n in ast.walk(tree))


def _unused_imports(text: str) -> set[str]:
    """Weak signal: names imported but never mentioned again in the file."""
    tree, _ = parse_python(text)
    if tree is None:
        return set()
    imported, used, exported = set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imported |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            exported.add(node.value)
    return imported - used - exported - {"annotations", "*"}


def _squash(lines: list[str]) -> str:
    return "".join("".join(line.split()) for line in lines)


def _whitespace_only(change: FileChange) -> bool:
    # Indentation is meaningful in Python and YAML, so do not call it cosmetic there.
    if change.kind != "modified" or change.path.endswith((".py", ".yml", ".yaml")):
        same = [x.rstrip() for x in change.removed if x.strip()] == \
               [x.rstrip() for x in change.added if x.strip()]
        return change.kind == "modified" and same
    return _squash(change.removed) == _squash(change.added)


def review_change(snap: Snapshot, diff_text: str, intent: dict, policy: dict,
                  target_fingerprint: str | None = None) -> dict:
    facts = {"error": "", "files": [], "changed_lines": 0, "scope": intent["allowed_paths"],
             "out_of_scope": [], "new_dependencies": [], "removed_tests": [], "introduced": [],
             "resolved": [], "new_parse_failures": [], "whitespace_only": [],
             "unused_imports": [], "unanalysed_types": []}
    target_resolved = None
    try:
        changes = parse_diff(diff_text)
        facts["files"] = [c.path for c in changes]
        facts["changed_lines"] = sum(len(c.added) + len(c.removed) for c in changes)
        facts["out_of_scope"] = [
            c.path for c in changes
            if not any(fnmatchcase(c.path, p) for p in intent["allowed_paths"])]
        for change in changes:
            if change.kind == "added" and change.path in snap.manifest:
                raise DiffError(f"{change.path} already exists")
            for skipped in snap.skipped:      # for example below a symlinked folder
                if change.path == skipped["path"] or change.path.startswith(skipped["path"] + "/"):
                    raise DiffError(f"{change.path} is in an area that was not read")
        after = apply_changes(snap.files, changes)

        before_findings, before_failed = scan_files(snap.files)
        after_findings, after_failed = scan_files(after)
        old = {f.fingerprint for f in before_findings}
        new = {f.fingerprint for f in after_findings}
        facts["introduced"] = [f.to_dict() for f in after_findings if f.fingerprint not in old]
        facts["resolved"] = [f.to_dict() for f in before_findings if f.fingerprint not in new]
        already_failed = {f["path"] for f in before_failed}
        facts["new_parse_failures"] = [
            f["path"] for f in after_failed if f["path"] not in already_failed]
        if target_fingerprint:
            # Compare counts: identical lines share a rule, so their IDs can shift by one.
            wanted = next((f for f in before_findings if f.fingerprint == target_fingerprint), None)
            target_resolved = wanted is not None and (
                sum((f.rule_id, f.path) == (wanted.rule_id, wanted.path) for f in after_findings)
                < sum((f.rule_id, f.path) == (wanted.rule_id, wanted.path)
                      for f in before_findings))

        for change in changes:
            path = change.path
            if _is_dependency_file(path):
                facts["new_dependencies"] += [
                    f"{path}: {line.strip()[:80]}" for line in change.added if line.strip()]
            if is_test_path(path) and path.endswith(".py"):
                lost = _count_tests(snap.files.get(path, "")) - _count_tests(after.get(path, ""))
                if lost > 0:
                    facts["removed_tests"].append(f"{path} ({lost} fewer)")
            if _whitespace_only(change):
                facts["whitespace_only"].append(path)
            if path.endswith(".py") and path in after:
                extra = _unused_imports(after[path]) - _unused_imports(snap.files.get(path, ""))
                facts["unused_imports"] += [f"{name} in {path}" for name in sorted(extra)]
            if PurePosixPath(path).suffix not in ANALYSED_SUFFIXES and change.kind != "deleted" \
                    and not path.startswith(".github/workflows/"):
                facts["unanalysed_types"].append(path)
    except DiffError as err:
        facts["error"] = str(err)

    decision = evaluate_policy(facts, policy)
    if target_fingerprint and not target_resolved:
        decision["outcome"] = "blocked"
        decision["blocking_reasons"].append("The finding it was meant to fix is still present")
    return {
        "goal": intent["goal"],
        "diff_sha256": sha256_text(diff_text),
        "project_manifest_sha256": snap.manifest_hash,
        "facts": facts,
        "policy": policy,
        "decision": decision,
        "verification": {
            "method": "static re-scan of an in-memory copy; no code was executed",
            "target_finding_no_longer_detected": target_resolved,
            "not_checked": STATIC_CHECKS_NOT_RUN,
        },
    }


def propose_debug_fix(snap: Snapshot, finding: Finding) -> str:
    """Build a one-token diff (True -> False). Only literal DEBUG findings qualify."""
    if finding.fix_span is None:
        raise ValueError(f"No automatic proposal exists for {finding.rule_id}")
    line_no, start, end = finding.fix_span
    original = snap.files[finding.path]
    lines = original.split("\n")
    raw = lines[line_no - 1].encode("utf-8")       # syntax-tree offsets are in bytes
    if raw[start:end] != b"True":
        raise ValueError("Source does not match the finding; scan again")
    lines[line_no - 1] = (raw[:start] + b"False" + raw[end:]).decode("utf-8")
    return make_diff(finding.path, original, "\n".join(lines))


def make_diff(path: str, before: str, after: str) -> str:
    def split(text: str) -> list[str]:
        parts = text.replace("\r\n", "\n").split("\n")
        return [p + "\n" for p in parts[:-1]] + ([parts[-1]] if parts[-1] else [])

    out = []
    for line in difflib.unified_diff(split(before), split(after), f"a/{path}", f"b/{path}"):
        out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)
