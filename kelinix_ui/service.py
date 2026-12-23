"""The only things the browser can ask for.

Callers choose from projects listed in projects.json. No request can name a folder,
a command or an output location, and nothing here writes to a scanned project.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime
from pathlib import Path
from threading import RLock

from kelinix.cli import cmd_decide, cmd_propose, cmd_review, cmd_scan
from kelinix.evaluate import run_evaluation
from kelinix.intake import ensure_outside, resolve_target, take_snapshot
from kelinix.review import load_intent
from kelinix.rules import SECRET_KEY, SECRET_LITERAL, URL_LOGIN, scan_files

ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,60}")
MAX_DIFF_CHARS = 500_000
MAX_TEXT_CHARS = 2_000


class RequestError(ValueError):
    """A problem the person can understand and fix."""


def _text(data: dict, key: str, limit: int = MAX_TEXT_CHARS) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RequestError(f"Fill in {key.replace('_', ' ')}.")
    if len(value) > limit:
        raise RequestError(f"{key.replace('_', ' ').capitalize()} is too long.")
    return value


def mask(value):
    """Hide known secret patterns in anything sent to the page, keeping layout intact.

    A change often shows neighbouring lines, and one of those can hold a password.
    The exact file stays on disk, because approval must refer to the exact change.
    """
    if isinstance(value, dict):
        return {key: mask(item) for key, item in value.items()}
    if isinstance(value, list):
        return [mask(item) for item in value]
    if not isinstance(value, str):
        return value
    lines = value.split("\n")
    for number, line in enumerate(lines):
        if len(line) > 5000:              # the same limit as the scanner; do not guess
            lines[number] = line[:1] + "[LONG LINE HIDDEN]"
            continue
        line = URL_LOGIN.sub(r"\1[REDACTED]@", line)
        line = SECRET_KEY.sub("[REDACTED]", line)
        lines[number] = SECRET_LITERAL.sub(
            lambda m: m.group(0).replace(m.group(3), "[REDACTED]"), line)
    return "\n".join(lines)


def load_projects(config: Path) -> dict[str, dict]:
    base = config.resolve().parent
    raw = json.loads(config.read_text(encoding="utf-8"))
    entries = raw.get("projects") if isinstance(raw, dict) else None
    if not isinstance(entries, list) or not entries:
        raise RequestError("projects.json needs a list called projects.")
    projects: dict[str, dict] = {}
    for entry in entries:
        name = entry.get("id", "?") if isinstance(entry, dict) else "?"
        if not isinstance(entry, dict) or not ID.fullmatch(str(name)) or name in projects:
            raise RequestError(f"Project id {name!r} is missing, repeated or not allowed.")
        for key in ("name", "path", "authorized_by", "authorized_on"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                raise RequestError(f"Project {name}: fill in {key}.")
        try:
            date.fromisoformat(entry["authorized_on"])
        except ValueError:
            raise RequestError(f"Project {name}: authorized_on must look like 2026-12-22.") from None
        root = resolve_target(base / entry["path"])
        policy = base / entry["policy"] if entry.get("policy") else None
        if policy:
            ensure_outside(policy, root, "Policy file")
        changes = {}
        for change in entry.get("changes", []):
            if not ID.fullmatch(change["id"]) or change["id"] in changes:
                raise RequestError(f"Project {name}: change ids must be unique.")
            changes[change["id"]] = {"name": change["name"], "diff": base / change["diff"],
                                     "intent": base / change["intent"]}
        projects[name] = {"id": name, "name": entry["name"], "path": entry["path"],
                          "demo": entry.get("demo") is True, "root": root, "policy": policy,
                          "authorized_by": entry["authorized_by"],
                          "authorized_on": entry["authorized_on"], "changes": changes}
    return projects


def file_coverage(root: Path, record: dict) -> list[dict] | None:
    """Which checks each file received. None if the project changed since the scan."""
    snap = take_snapshot(root)
    if snap.manifest_hash != record["project_manifest_sha256"]:
        return None
    failed = {f["path"] for f in scan_files(snap.files)[1]}
    rows = []
    for path in sorted(snap.files):
        checks = ["secret patterns"]
        name = path.rsplit("/", 1)[-1]
        if path.endswith(".py"):
            checks.append("Python rules not run: file could not be parsed" if path in failed
                          else "Python rules")
        if name.startswith("requirements") and name.endswith(".txt"):
            checks.append("version pinning")
        if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
            checks.append("action pinning")
        rows.append({"path": path, "checks": checks, "partial": path in failed,
                     "secrets_only": len(checks) == 1})
    return rows


class Service:
    def __init__(self, config: Path, output: Path, cases: Path):
        self.projects = load_projects(config)
        for project in self.projects.values():
            ensure_outside(output, project["root"], "Output folder")
        self.session = output / datetime.now().strftime("%Y%m%d-%H%M%S")
        self.base = config.resolve().parent
        self.cases = cases
        self.lock = RLock()
        self.scans: dict[str, dict] = {}
        self.reviews: dict[str, list[dict]] = {key: [] for key in self.projects}
        self.evaluation: dict | None = None

    # Reading state -------------------------------------------------------
    def state(self) -> dict:
        with self.lock:
            return {"mode": "live", "session": self.session.name, "evaluation": self.evaluation,
                    "projects": [self._project_view(p) for p in self.projects.values()]}

    def _project_view(self, p: dict) -> dict:
        return {"id": p["id"], "name": p["name"], "path": p["path"], "demo": p["demo"],
                "authorized_by": p["authorized_by"], "authorized_on": p["authorized_on"],
                "changes": [{"id": key, "name": c["name"]} for key, c in p["changes"].items()],
                "scan": self.scans.get(p["id"]), "reviews": self.reviews[p["id"]]}

    def _project(self, data: dict) -> dict:
        project = self.projects.get(data.get("project")) \
            if isinstance(data.get("project"), str) else None
        if project is None:
            raise RequestError("That project is not listed in projects.json.")
        return project

    # Actions -------------------------------------------------------------
    def scan(self, data: dict) -> dict:
        with self.lock:
            project = self._project(data)
            out = self.session / project["id"] / "scan"
            record = cmd_scan(str(project["root"]), str(out))
            self.scans[project["id"]] = {"record": record,
                                         "files": file_coverage(project["root"], record)}
            return self.state()

    def propose(self, data: dict) -> dict:
        with self.lock:
            project = self._project(data)
            finding = _text(data, "finding", 64)
            key, out = self._new_review(project)
            record = cmd_propose(str(project["root"]), finding, str(out), self._policy(project))
            return self._store(project, key, out, "proposal", record,
                               record["goal"], "Kelinix draft from a fixed rule, not AI")

    def review(self, data: dict) -> dict:
        with self.lock:
            project = self._project(data)
            if data.get("change") is not None:
                change = project["changes"].get(data["change"]) \
                    if isinstance(data["change"], str) else None
                if change is None:
                    raise RequestError("That change is not listed for this project.")
                key, out = self._new_review(project)
                diff_file, intent_file = change["diff"], change["intent"]
                title = change["name"]
                source = "sample change" if project["demo"] else "listed in projects.json"
            else:
                diff = _text(data, "diff", MAX_DIFF_CHARS)
                goal = _text(data, "goal").strip()
                paths = [p.strip() for p in _text(data, "allowed_paths").splitlines()
                         if p.strip()]
                key, out = self._new_review(project)
                out.mkdir(parents=True, exist_ok=True)
                diff_file, intent_file = out / "input.diff", out / "input-intent.json"
                diff_file.write_bytes(diff.encode("utf-8"))
                intent_file.write_text(json.dumps({"goal": goal, "allowed_paths": paths}),
                                       encoding="utf-8")
                title, source = goal[:120], "pasted in this session"
            load_intent(intent_file)
            record = cmd_review(str(project["root"]), str(diff_file), str(intent_file), str(out),
                                self._policy(project))
            return self._store(project, key, out, "review", record, title, source)

    def decide(self, data: dict) -> dict:
        with self.lock:
            project = self._project(data)
            item = next((r for r in self.reviews[project["id"]] if r["id"] == data.get("review")),
                        None)
            if item is None:
                raise RequestError("Choose a reviewed change first.")
            if item["decision"]:
                raise RequestError("A decision is already recorded. Review the change again first.")
            if data.get("decision") not in ("approve", "reject"):
                raise RequestError("Choose approve or reject.")
            if data.get("read_diff") is not True:
                raise RequestError("Confirm that you read the change.")
            out = self.session / project["id"] / "reviews" / item["id"]
            item["decision"] = cmd_decide(
                str(project["root"]), str(out / f"{item['file']}.json"),
                str(out / f"{item['file']}.diff"), data["decision"],
                _text(data, "reviewer", 200), _text(data, "reason"), str(out))
            return self.state()

    def evaluate(self, _data: dict) -> dict:
        with self.lock:
            self.evaluation = run_evaluation(str(self.cases), str(self.session / "evaluation"))
            return self.state()

    # Helpers -------------------------------------------------------------
    @staticmethod
    def _policy(project: dict) -> str | None:
        return str(project["policy"]) if project["policy"] else None

    def _new_review(self, project: dict) -> tuple[str, Path]:
        key = f"r{len(self.reviews[project['id']]) + 1}"
        return key, self.session / project["id"] / "reviews" / key

    def _store(self, project: dict, key: str, out: Path, file: str, record: dict,
               title: str, source: str) -> dict:
        saved = out / f"{file}.diff"
        diff = saved.read_bytes().decode("utf-8")
        shown = mask(diff)
        where = saved.relative_to(self.base) if self.base in saved.parents else saved
        self.reviews[project["id"]].append({
            "id": key, "file": file, "title": title, "source": source, "record": mask(record),
            "diff": shown, "diff_masked": shown != diff, "saved_as": where.as_posix(),
            "decision": None})
        return {**self.state(), "opened_review": key}
