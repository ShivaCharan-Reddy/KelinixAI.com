"""Strict unified-diff parsing and in-memory application.

Anything unusual (binary data, renames, mode changes, paths that leave the project)
is refused rather than guessed at. Nothing here writes to disk.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
UNSUPPORTED = ("Binary files ", "GIT binary patch", "rename from ", "rename to ",
               "copy from ", "copy to ", "old mode ", "new mode ")


class DiffError(ValueError):
    pass


@dataclass
class FileChange:
    path: str
    kind: str                                   # added | modified | deleted
    hunks: list[dict] = field(default_factory=list)

    @property
    def added(self) -> list[str]:
        return [t for h in self.hunks for op, t in h["lines"] if op == "+"]

    @property
    def removed(self) -> list[str]:
        return [t for h in self.hunks for op, t in h["lines"] if op == "-"]


def _clean_path(raw: str) -> str:
    raw = raw.split("\t")[0].strip()
    if raw == "/dev/null":
        return raw
    if raw.startswith('"'):
        raise DiffError("quoted file names are not supported")
    if raw.startswith(("a/", "b/")):
        raw = raw[2:]
    pure = PurePosixPath(raw)
    if not raw or pure.is_absolute() or "\\" in raw or ":" in raw \
            or any(p in {"..", ".git"} for p in pure.parts) or not raw.isprintable():
        raise DiffError(f"unsafe path in diff: {raw!r}")
    return pure.as_posix()


def parse_diff(text: str) -> list[FileChange]:
    lines = text.replace("\r\n", "\n").split("\n")
    changes: list[FileChange] = []
    seen: set[str] = set()
    i = 0
    header_only = None  # a "diff --git" block that has not shown any content yet
    while i < len(lines):
        line = lines[i]
        if line.startswith(UNSUPPORTED):
            raise DiffError(f"unsupported change: {line[:60]}")
        if line.startswith(("new file mode ", "deleted file mode ")) \
                and not line.endswith(("100644", "100755")):
            raise DiffError("links and submodules are not supported")
        if line.startswith("diff --git "):
            if header_only:
                raise DiffError(f"entry with no readable content: {header_only[:80]}")
            header_only = line
            i += 1
            continue
        if not line.startswith("--- "):
            if line.startswith(("@@ ", "+++ ")):
                raise DiffError("diff is out of order")
            i += 1
            continue
        if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
            raise DiffError("missing +++ line")
        old, new = _clean_path(line[4:]), _clean_path(lines[i + 1][4:])
        if old == new == "/dev/null":
            raise DiffError("diff names no file")
        if "/dev/null" not in (old, new) and old != new:
            raise DiffError("renames are not supported")
        path = old if new == "/dev/null" else new
        if path in seen:
            raise DiffError(f"file appears twice: {path}")
        seen.add(path)
        kind = "added" if old == "/dev/null" else "deleted" if new == "/dev/null" else "modified"
        change = FileChange(path, kind)
        i += 2
        header_only = None
        while i < len(lines) and (match := HUNK.match(lines[i])):
            start_old = int(match[1])
            left_old = int(match[2] or 1)
            left_new = int(match[4] or 1)
            hunk = {"start": start_old, "old_count": left_old, "lines": [], "no_newline": set()}
            i += 1
            while left_old or left_new:
                if i >= len(lines):
                    raise DiffError("diff ends in the middle of a change")
                body = lines[i]
                op, content = (body[0], body[1:]) if body else (" ", "")
                if op == "\\":
                    hunk["no_newline"].add(hunk["lines"][-1][0] if hunk["lines"] else " ")
                    i += 1
                    continue
                if op not in " +-":
                    raise DiffError(f"unexpected line inside a change: {body[:60]!r}")
                left_old -= op in " -"
                left_new -= op in " +"
                if left_old < 0 or left_new < 0:
                    raise DiffError("line counts do not match the header")
                hunk["lines"].append((op, content))
                i += 1
            if i < len(lines) and lines[i].startswith("\\"):
                hunk["no_newline"].add(hunk["lines"][-1][0])
                i += 1
            change.hunks.append(hunk)
        if not change.hunks:
            raise DiffError(f"no content for {path}")
        changes.append(change)
    if header_only:
        raise DiffError(f"entry with no readable content: {header_only[:80]}")
    if not changes:
        raise DiffError("no file changes found")
    return changes


def _to_lines(text: str) -> tuple[list[str], bool]:
    """Split into lines and say whether the last one ends with a newline."""
    if not text:
        return [], True
    lines = text.split("\n")
    if lines[-1] == "":
        return lines[:-1], True
    return lines, False


def apply_changes(files: dict[str, str], changes: list[FileChange]) -> dict[str, str]:
    """Return a new {path: text} with the change applied. Context must match exactly."""
    result = dict(files)
    for change in changes:
        exists = change.path in files
        if change.kind == "added" and exists:
            raise DiffError(f"{change.path} already exists")
        if change.kind != "added" and not exists:
            raise DiffError(f"{change.path} is not a readable file in the project")
        source, ends_with_newline = _to_lines(files.get(change.path, ""))
        crlf = exists and "\r\n" in files[change.path]
        output: list[str] = []
        cursor = 0
        for hunk in change.hunks:
            start = hunk["start"] - (1 if hunk["old_count"] else 0)
            if start < cursor or start > len(source):
                raise DiffError(f"change does not fit {change.path}")
            output += source[cursor:start]
            cursor = start
            for op, content in hunk["lines"]:
                if op == "+":
                    output.append(content + ("\r" if crlf else ""))
                    continue
                if cursor >= len(source) or source[cursor].rstrip("\r") != content.rstrip("\r"):
                    raise DiffError(f"context does not match {change.path} at line {cursor + 1}")
                if op == " ":
                    output.append(source[cursor])
                cursor += 1
        if cursor == len(source):          # the last hunk decides how the file ends
            markers = change.hunks[-1]["no_newline"]
            if source and hunk["old_count"] and ends_with_newline == bool(markers & {"-", " "}):
                raise DiffError(f"end of {change.path} does not match")
            ends_with_newline = not markers & {"+", " "}
        output += source[cursor:]
        if change.kind == "deleted":
            if output:
                raise DiffError(f"{change.path} is marked deleted but content remains")
            del result[change.path]
            continue
        result[change.path] = "\n".join(output) + ("\n" if output and ends_with_newline else "")
    return result
