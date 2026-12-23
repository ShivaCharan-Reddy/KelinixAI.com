"""Read-only intake. The target is untrusted data: nothing in it is imported,
executed, or honoured as configuration."""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from .models import Snapshot

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
             ".tox", ".mypy_cache", ".pytest_cache", "dist", "build"}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20_000
MAX_TOTAL_BYTES = 200_000_000


class IntakeError(ValueError):
    pass


def resolve_target(target: str | Path) -> Path:
    root = Path(target).resolve()
    if not root.is_dir():
        raise IntakeError(f"Target is not a folder: {target}")
    return root


def ensure_outside(path: str | Path, root: Path, what: str) -> Path:
    """Outputs and policy must not live inside the scanned project."""
    resolved = Path(path).resolve()
    if resolved == root or root in resolved.parents:
        raise IntakeError(f"{what} must be outside the scanned folder: {resolved}")
    return resolved


def _read_regular_file(path: Path) -> bytes | None:
    """Open without following symlinks; return None for anything but a regular file."""
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return handle.read(MAX_FILE_BYTES + 1)


def take_snapshot(root: Path) -> Snapshot:
    snap = Snapshot()
    total = 0

    def skip(rel: str, reason: str) -> None:
        snap.skipped.append({"path": rel, "reason": reason})

    def on_error(err: OSError) -> None:
        name = err.filename or "?"
        rel = os.path.relpath(name, root) if name != "?" else name
        skip(rel, "folder could not be read")

    for folder, dirs, names in os.walk(root, followlinks=False, onerror=on_error):
        here = Path(folder)
        kept = []
        for name in sorted(dirs):
            rel = (here / name).relative_to(root).as_posix()
            if (here / name).is_symlink():
                skip(rel, "symlink not followed")
            elif name in SKIP_DIRS:
                skip(rel, "excluded folder (dependencies, caches or version control)")
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(names):
            path = here / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                skip(rel, "symlink not followed")
                continue
            if len(snap.manifest) >= MAX_FILES or total >= MAX_TOTAL_BYTES:
                skip(rel, "scan size limit reached")
                continue
            try:
                raw = _read_regular_file(path)
            except OSError:
                skip(rel, "could not be read")
                continue
            if raw is None:
                skip(rel, "not a regular file")
                continue
            if len(raw) > MAX_FILE_BYTES:
                skip(rel, f"larger than {MAX_FILE_BYTES} bytes")
                continue
            total += len(raw)
            snap.manifest[rel] = hashlib.sha256(raw).hexdigest()
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                skip(rel, "not UTF-8 text")
                continue
            if "\0" in text:
                skip(rel, "binary content")
                continue
            snap.files[rel] = text
    return snap
