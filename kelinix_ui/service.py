"""The only things the browser can ask for.

Callers choose from projects listed in projects.json. No request can name a folder,
a command or an output location, and nothing here writes to a scanned project.
"""
from __future__ import annotations

import copy
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path, PurePosixPath
from threading import RLock

from kelinix.cli import cmd_decide, cmd_propose, cmd_review, cmd_scan
from kelinix.evaluate import run_evaluation
from kelinix.intake import ensure_outside, resolve_target, take_snapshot
from kelinix.policy import load_policy
from kelinix.report import record_hash, write_json
from kelinix.review import load_intent
from kelinix.rules import SECRET_KEY, SECRET_LITERAL, URL_LOGIN, scan_files
from kelinix_agents.change_checker import combine
from kelinix_agents.contracts import DISMISSED, REJECTED, VERIFIED, Proposal, stable_id
from kelinix_agents.coordinator import (SEVERITY_ORDER, STATUS_ORDER, check_changes, evidence_key,
                                        run_project)

ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,60}")
MAX_DIFF_CHARS = 500_000
MAX_TEXT_CHARS = 2_000


class RequestError(ValueError):
    """A problem the person can understand and fix."""


class NotListed(RequestError):
    """The named project, finding or proposal does not exist. The server answers 404."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
        # Agent runs. `runs` holds exact text and never leaves this object unmasked.
        self.runs: dict[str, dict] = {}
        self.run_assumptions: dict[str, dict | None] = {}
        self.run_notes: dict[str, list[str]] = {key: [] for key in self.projects}
        self.verdicts: dict[str, dict[str, dict]] = {key: {} for key in self.projects}
        self.proposal_decisions: dict[str, dict[str, dict]] = {key: {} for key in self.projects}
        self.exports: dict[str, dict | None] = {key: None for key in self.projects}
        self.export_count = 0

    # Reading state -------------------------------------------------------
    def state(self) -> dict:
        with self.lock:
            return {"mode": "live", "session": self.session.name, "evaluation": self.evaluation,
                    "projects": [self._project_view(p) for p in self.projects.values()]}

    def _project_view(self, p: dict) -> dict:
        return {"id": p["id"], "name": p["name"], "path": p["path"], "demo": p["demo"],
                "authorized_by": p["authorized_by"], "authorized_on": p["authorized_on"],
                "changes": [{"id": key, "name": c["name"]} for key, c in p["changes"].items()],
                "scan": self.scans.get(p["id"]), "reviews": self.reviews[p["id"]],
                "run": self._run_view(p["id"]), "verdicts": mask(self.verdicts[p["id"]]),
                "proposal_decisions": mask(self.proposal_decisions[p["id"]]),
                "export": self.exports[p["id"]]}

    def _run_view(self, key: str) -> dict | None:
        """The run with people's verdicts applied and secret patterns hidden."""
        if key not in self.runs:
            return None
        run = copy.deepcopy(self.runs[key])
        verdicts = self.verdicts[key]
        for finding in run["findings"]:
            if verdict := verdicts.get(finding["id"]):
                finding["status"] = verdict["verdict"]
                finding["trail"] += [{"by": v["reviewer"], "action": v["verdict"],
                                      "detail": v["reason"]} for v in verdict["history"]]
        run["findings"].sort(key=lambda f: (STATUS_ORDER[f["status"]],
                                            SEVERITY_ORDER[f["severity"]]))     # keeps the rest
        hidden = {f["id"] for f in run["findings"] if f["status"] in (DISMISSED, REJECTED)}
        run["cost"]["series"] = [s for s in run["cost"]["series"] if s["finding_id"] not in hidden]
        last = run["activity"][-1]
        for number, text in enumerate(self.run_notes[key], 1):
            run["activity"].append({"seq": last["seq"] + number, "round": last["round"],
                                    "from": "coordinator", "to": "person", "type": "verdict",
                                    "text": text, "about": None})
        shown = mask(run)
        for proposal, original in zip(shown["proposals"], run["proposals"]):
            proposal["diff_masked"] = proposal["diff"] != original["diff"]
        return shown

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

    # Agent runs ----------------------------------------------------------
    def _run_of(self, data: dict) -> tuple[dict, dict]:
        project = self._listed(data)
        if project["id"] not in self.runs:
            raise RequestError("Run the agents on this project first.")
        return project, self.runs[project["id"]]

    def _listed(self, data: dict) -> dict:
        try:
            return self._project(data)
        except RequestError as err:
            raise NotListed(str(err)) from None

    def run(self, data: dict) -> dict:
        with self.lock:
            project = self._listed(data)
            key = project["id"]
            record = run_project(project["root"], data.get("assumptions"),
                                 self._agent_policy(project))
            self.run_assumptions[key] = data.get("assumptions")       # checked by run_project
            before = self.runs.get(key)
            self.runs[key] = record
            self.run_notes[key] = self._carry_over(key, before, record)
            out = self.session / key / "run"
            out.mkdir(parents=True, exist_ok=True)
            saved = mask(record)
            saved["record_sha256"] = record_hash(saved)      # the saved copy hides secrets too
            write_json(out / "run.json", saved)
            self.runs[key]["record_sha256"] = saved["record_sha256"]
            return self.state()

    def _carry_over(self, key: str, before: dict | None, record: dict) -> list[str]:
        """Keep people's answers only where what they judged is still the same."""
        notes = []
        findings = {f["id"]: f for f in record["findings"]}
        old = {f["id"]: f for f in (before or {}).get("findings", [])}
        for fid, verdict in list(self.verdicts[key].items()):
            finding = findings.get(fid)
            title = (finding or old.get(fid, {})).get("title", fid)
            if finding is None:
                reason = "the finding is no longer reported"
            elif evidence_key(finding) != verdict["evidence"]:
                reason = "the evidence changed"
            else:
                continue
            del self.verdicts[key][fid]
            notes.append(f"Dropped the verdict by {verdict['reviewer']} on \"{title}\", because "
                         f"{reason}.")
        kept = {p["id"] for p in record["proposals"]}
        changed = before is not None and \
            before["project_manifest_sha256"] != record["project_manifest_sha256"]
        for pid, decision in list(self.proposal_decisions[key].items()):
            if changed or pid not in kept:
                del self.proposal_decisions[key][pid]
                notes.append(f"Dropped the decision by {decision['reviewer']} on a proposed change, "
                             "because the project or the change is different now.")
                self.exports[key] = None
        if changed:
            self.exports[key] = None
        return notes

    def verdict(self, data: dict) -> dict:
        """A named person says whether a finding is a real issue."""
        with self.lock:
            project, run = self._run_of(data)
            finding = next((f for f in run["findings"] if f["id"] == data.get("finding")), None)
            if finding is None:
                raise NotListed("Choose a finding from the latest run.")
            if data.get("verdict") not in (VERIFIED, REJECTED):
                raise RequestError("Choose verified or rejected.")
            entry = {"verdict": data["verdict"], "reviewer": _text(data, "reviewer", 200).strip(),
                     "reason": _text(data, "reason").strip(), "decided_utc": _now()}
            store = self.verdicts[project["id"]]
            earlier = store.get(finding["id"], {}).get("history", [])
            store[finding["id"]] = {**entry, "evidence": evidence_key(finding),
                                    "history": [*earlier, entry]}
            return self.state()

    def decide_proposal(self, data: dict) -> dict:
        """Record a person's answer to one proposed change. Nothing is applied."""
        with self.lock:
            project, run = self._run_of(data)
            key = project["id"]
            item = next((p for p in run["proposals"] if p["id"] == data.get("proposal")), None)
            if item is None:
                raise NotListed("Choose a proposed change from the latest run.")
            if data.get("decision") not in ("approve", "reject"):
                raise RequestError("Choose approve or reject.")
            if data.get("read_diff") is not True:
                raise RequestError("Confirm that you read the change.")
            entry = {"decision": data["decision"],
                     "reviewer": _text(data, "reviewer", 200).strip(),
                     "reason": _text(data, "reason").strip(), "decided_utc": _now(),
                     "applied_by_kelinix": False}
            if data["decision"] == "approve":
                if item["check"]["outcome"] == "blocked":
                    raise RequestError("Policy blocked this change; it cannot be approved here.")
                verdicts = self.verdicts[key]
                if all(verdicts.get(i, {}).get("verdict") == REJECTED
                       for i in item["finding_ids"]):
                    raise RequestError("A person rejected the finding this change is for. "
                                       "Change that verdict first.")
                proposal = self._proposal(item)
                check = self._check(project, run, [proposal])[proposal.id]
                if check["outcome"] == "blocked":
                    raise RequestError("The change did not pass a fresh check: "
                                       + "; ".join(check["blocking_reasons"]))
            store = self.proposal_decisions[key]
            history = store.get(item["id"], {}).get("history", [])
            store[item["id"]] = {**entry, "history": [*history, entry]}
            self.exports[key] = None                   # an earlier export no longer matches
            return self.state()

    def export(self, data: dict) -> dict:
        """Join the approved changes, check them together, and write copies to the output folder."""
        with self.lock:
            project, run = self._run_of(data)
            key = project["id"]
            approved = [self._proposal(p) for p in run["proposals"]
                        if self.proposal_decisions[key].get(p["id"], {}).get("decision")
                        == "approve"]
            if not approved:
                raise RequestError("Approve at least one proposed change first.")
            snap = take_snapshot(project["root"])
            if snap.manifest_hash != run["project_manifest_sha256"]:
                raise RequestError("The project changed after this run. Run the agents again.")
            diff, files = combine(snap.files, approved)
            joined = Proposal(
                list(dict.fromkeys(i for p in approved for i in p.finding_ids)),
                f"{len(approved)} approved change{'s' * (len(approved) != 1)}", diff,
                sorted({a for p in approved for a in p.allowed_paths}), "", "",
                list(dict.fromkeys(n for p in approved for n in p.needs_input)))
            check = self._check(project, run, [joined])[joined.id]
            if check["outcome"] == "blocked":
                raise RequestError("Nothing was exported. Together, the approved changes do not "
                                   "pass: " + "; ".join(check["blocking_reasons"]))
            self.export_count += 1
            out = (self.session / key / "export" / f"e{self.export_count}").resolve()
            ensure_outside(out, project["root"], "Output folder")
            patched = out / "patched"
            targets = {path: patched.joinpath(*PurePosixPath(path).parts) for path in files}
            for path, target in targets.items():
                if patched not in target.resolve().parents:
                    raise RequestError(f"This file name cannot be exported: {path}")
            for path, target in targets.items():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(files[path].encode("utf-8"))
            (out / "kelinix.patch").write_bytes(diff.encode("utf-8"))
            write_json(out / "check.json", mask(check))
            self.exports[key] = {
                "folder": self._shown(out),
                "files": ["kelinix.patch", "check.json",
                          *(f"patched/{path}" for path in sorted(files))],
                "check": mask(check)}
            return self.state()

    @staticmethod
    def _proposal(item: dict) -> Proposal:
        proposal = Proposal(**{k: copy.deepcopy(item[k]) for k in (
            "finding_ids", "title", "diff", "allowed_paths", "explanation", "trade_off",
            "needs_input", "id")})
        if proposal.id != stable_id("proposal", *proposal.finding_ids, proposal.diff):
            raise RequestError("The change is not the one that was checked. Run the agents again.")
        return proposal

    def _check(self, project: dict, run: dict, proposals: list[Proposal]) -> dict[str, dict]:
        return check_changes(project["root"], run, proposals, self._agent_policy(project),
                             self.run_assumptions[project["id"]])

    # Helpers -------------------------------------------------------------
    @staticmethod
    def _agent_policy(project: dict) -> dict | None:
        return load_policy(project["policy"]) if project["policy"] else None

    def _shown(self, path: Path) -> str:
        return (path.relative_to(self.base) if self.base in path.parents else path).as_posix()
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
        self.reviews[project["id"]].append({
            "id": key, "file": file, "title": title, "source": source, "record": mask(record),
            "diff": shown, "diff_masked": shown != diff, "saved_as": self._shown(saved),
            "decision": None})
        return {**self.state(), "opened_review": key}
