"""The coordinator: plans work from what is in the project, runs agents, merges what they return.

It is a loop over a shared board. Before every task it asks "whose inputs changed since that
agent last ran?" and runs the first such agent. It stops when nobody has new input, or at a
limit. It is the only code that changes the board, and it checks everything an agent returns.
No agent runs project code, and there is no language model.
"""
from __future__ import annotations

import copy
import importlib
import json
import math
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Callable

from kelinix.intake import resolve_target, take_snapshot
from kelinix.inventory import build_inventory
from kelinix.models import Snapshot, sha256_text
from kelinix.policy import DEFAULT_POLICY
from kelinix.report import seal
from kelinix.rules import SECRET_KEY, SECRET_LITERAL, URL_LOGIN, parse_python

from .contracts import (AREAS, CANDIDATE, CONFIDENCES, DISMISSED, REJECTED, SEVERITIES, SUPPORTED,
                        VERIFIED, Context, Contribution, Evidence, Finding, Precaution,
                        ProjectGraph, Proposal, stable_id)

DATA = Path(__file__).resolve().parent / "data"
MAX_ROUNDS = 6
MAX_TASKS = 60
MAX_SECONDS = 60.0
MAX_FINDINGS_PER_AGENT = 400
MAX_NODES = 20_000

# Order in which agents get their turn within one round.
ORDER = ("mapper", "code_efficiency", "token_optimizer", "code_optimizer", "cloud_cost",
         "prompt_optimizer", "security",
         "connector", "precautions", "critic", "fix_planner", "change_checker")
ANALYSTS = ORDER[:8]                       # these can create findings; also used for re-checks
MAP_BUILDERS = ("mapper", "code_efficiency", "prompt_optimizer")

# What each agent is given. It is re-run only if one of these changed.
READS = {
    "mapper": ("tf", "resources"),
    "code_efficiency": ("files", "assumptions"),
    "token_optimizer": ("files", "assumptions"),
    "code_optimizer": ("files",),
    "cloud_cost": ("files", "resources", "assumptions"),
    "prompt_optimizer": ("files", "assumptions"),
    "security": ("files",),
    "connector": ("files", "resources", "graph", "assumptions"),
    "precautions": ("files", "resources", "graph", "findings", "assumptions"),
    "critic": ("files", "resources", "graph", "claims"),
    "fix_planner": ("files", "resources", "graph", "findings", "assumptions"),
    "change_checker": ("files", "claims", "proposals", "policy"),
}
AGENT_POLICY = {**DEFAULT_POLICY, "protected_paths": [".github/*"]}
STATUS_ORDER = {VERIFIED: 0, SUPPORTED: 1, CANDIDATE: 2, DISMISSED: 3, REJECTED: 4}
SEVERITY_ORDER = {name: i for i, name in enumerate(SEVERITIES)}
PRECAUTION_STATES = {"present", "missing", "partial", "not_applicable", "cannot_tell"}
NEED_WORDS = {"terraform": "Terraform files", "python": "Python files", "files": "readable files",
              "prompts": "prompt files or prompt text", "graph": "project map",
              "findings": "findings to look at", "proposals": "proposed changes to check"}

INPUT_WORDS = {"files": "the files", "tf": "the Terraform files", "graph": "the project map",
               "findings": "the findings or their status", "proposals": "the proposed changes",
               "assumptions": "the assumptions", "policy": "the policy",
               "requests": "the requests to it"}

COST_NOTE = ("These are what-if figures from list prices and the assumptions shown. They are not "
             "a bill, a forecast or a promised saving. Figures for different findings can overlap, "
             "so do not add them up.")
ALWAYS_NOT_CHECKED = [
    ("Real usage, traffic, discounts and bills",
     "Kelinix reads files only. It has no access to a cloud account."),
    ("Settings made outside these files",
     "A setting made in a console, another repository or a remote module is not visible here."),
    ("How the project behaves when it runs", "Kelinix never runs project code."),
]


@dataclass
class TaskContext(Context):
    """The contract's Context plus the few things only some agents are handed."""
    requests: tuple[dict, ...] = ()
    proposals: tuple[Proposal, ...] = ()
    checks: dict = field(default_factory=dict)
    policy: dict = field(default_factory=dict)
    snapshot: Snapshot | None = None
    recheck: Callable | None = None          # patched files -> (findings before, after, problems)
    seconds_left: Callable[[], float] = lambda: MAX_SECONDS


def clean(text: object, limit: int = 600) -> str:
    """Hide secret patterns and control characters. Agents should do this; do not rely on it."""
    text = str(text)[:5000]
    text = URL_LOGIN.sub(r"\1[REDACTED]@", text)
    text = SECRET_KEY.sub("[REDACTED]", text)
    text = SECRET_LITERAL.sub(lambda m: m.group(0).replace(m.group(3), "[REDACTED]"), text)
    if not text.isprintable():
        text = "".join(c if c.isprintable() else " " for c in text)
    text = text.strip()
    return text if len(text) <= limit else text[:limit - 3] + "..."


def is_infrastructure(path: str) -> bool:
    return path.endswith((".tf", ".tfvars", ".tf.json"))


def digest(value: object) -> str:
    return sha256_text(json.dumps(value, sort_keys=True, default=str, ensure_ascii=True))


def evidence_key(finding: Finding | dict) -> str:
    """What a verdict was based on. Line numbers may move without changing the evidence."""
    items = finding["evidence"] if isinstance(finding, dict) else \
        [asdict(e) for e in finding.evidence]
    return digest([[e["path"], e["kind"], e["text"]] for e in items])[:16]


def claim_of(finding: Finding) -> dict:
    data = finding.to_dict()
    data.pop("status")
    data.pop("trail")
    return data


def load_data(name: str) -> dict:
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def load_agents() -> tuple[dict, dict[str, str], dict[str, dict]]:
    """Return (agents by name, {name: problem}, every editable assumption)."""
    agents, problems, assumptions = {}, {}, {}

    def add(table: dict[str, dict]) -> None:
        """Two agents may share a key. Accept only values that both of them allow."""
        for key, spec in table.items():
            old = assumptions.get(key)
            assumptions[key] = dict(spec) if old is None else {
                **old, "min": max(old["min"], spec["min"]), "max": min(old["max"], spec["max"])}

    for name in ORDER:
        try:
            module = importlib.import_module(f"{__package__}.{name}")
            agents[name] = module.AGENT
            add(getattr(module, "ASSUMPTIONS", {}))
        except Exception as err:             # one broken module must not stop the others
            problems[name] = f"The agent could not be loaded ({type(err).__name__})."
    try:
        add(importlib.import_module(f"{__package__}.costs").ASSUMPTIONS)
    except Exception:
        pass
    return agents, problems, assumptions


def check_assumptions(given: object, known: dict[str, dict]) -> dict[str, float]:
    if given is None:
        return {}
    if not isinstance(given, dict):
        raise ValueError("Assumptions must be a list of names and numbers.")
    accepted = {}
    for key, value in given.items():
        spec = known.get(key) if isinstance(key, str) else None
        if spec is None:
            raise ValueError(f"Unknown assumption: {clean(key, 60)}")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{spec['name']}: enter a number.")
        try:
            number = float(value)
        except OverflowError:
            number = math.inf
        if not math.isfinite(number) or not spec["min"] <= number <= spec["max"]:
            raise ValueError(f"{spec['name']}: enter a number from {spec['min']} to {spec['max']}.")
        accepted[key] = number
    return accepted


class Board:
    """Shared state. Only the coordinator holds this object; agents get copies of parts of it."""

    def __init__(self, files: dict[str, str]):
        self.files = files
        self.version = 0                                   # goes up with every merge
        self.line_counts = {p: t.count("\n") + 1 for p, t in files.items()}
        self.resources: list = []
        self.hcl_errors: list[dict] = []
        self.found: dict[str, dict[str, Finding]] = {}     # agent -> findings
        self.nodes: dict[str, list] = {}
        self.edges: dict[str, list] = {}
        self.verdicts: dict[str, dict] = {}                # finding id -> critic result
        self.precautions: list[Precaution] = []
        self.proposals: dict[str, Proposal] = {}
        self.checks: dict[str, dict] = {}
        self.requests: dict[str, list[dict]] = {}
        self.not_checked: dict[str, list[dict]] = {}

    def graph(self) -> ProjectGraph:
        graph = ProjectGraph()
        for name in ORDER:
            for node in self.nodes.get(name, []):
                graph.nodes.setdefault(node.id, node)
        seen = set()
        for name in ORDER:
            for edge in self.edges.get(name, []):
                if edge not in seen:
                    seen.add(edge)
                    graph.edges.append(edge)
        return graph

    def raw_findings(self) -> list[Finding]:
        """The stored findings, without the critic's results. For comparing, not for changing."""
        return [f for name in ORDER for f in self.found.get(name, {}).values()]

    def findings(self) -> list[Finding]:
        """Every finding, with the critic's result if the evidence is still the same."""
        merged = []
        for name in ORDER:
            for finding in self.found.get(name, {}).values():
                item = copy.deepcopy(finding)
                verdict = self.verdicts.get(item.id)
                if verdict and verdict["claim"] == digest(claim_of(finding)):
                    item.status = verdict["status"]
                    item.trail.append({"by": "critic", "action": verdict["action"],
                                       "detail": verdict["detail"]})
                merged.append(item)
        return merged


class Coordinator:
    def __init__(self, snap: Snapshot, inventory: dict, agents: dict | None = None,
                 assumptions: dict | None = None, policy: dict | None = None,
                 max_rounds: int = MAX_ROUNDS, max_tasks: int = MAX_TASKS,
                 max_seconds: float = MAX_SECONDS, clock: Callable[[], float] = time.monotonic):
        loaded, problems, known = load_agents()
        self.agents = loaded if agents is None else agents
        self.problems = problems if agents is None else {}
        self.known_assumptions = known
        for agent in (agents or {}).values():
            known.update(getattr(agent, "assumptions", {}))
        self.assumptions = check_assumptions(assumptions, known)
        self.policy = dict(AGENT_POLICY if policy is None else policy)
        self.snap, self.inventory = snap, inventory
        self.pricing = load_data("pricing.json")
        self.knowledge = load_data("knowledge.json")
        self.max_rounds, self.max_tasks, self.max_seconds = max_rounds, max_tasks, max_seconds
        self.clock, self.started = clock, clock()
        self.board = self._new_board(snap.files)
        self.file_digest = self._digest_files(snap.files)
        self.activity: list[dict] = []
        self.stats = {name: {"state": "not_needed", "reason": "", "runs": 0, "ms": 0,
                             "candidates": 0, "answered": set()}
                      for name in dict.fromkeys([*ORDER, *self.agents])}
        self.up_to_date: dict[str, int] = {}     # board version at which an agent had no news
        self.last_input: dict[str, dict[str, str]] = {}
        self.round = 0
        self.tasks = 0
        self.limit = ""
        self.seen_requests: set[str] = set()

    # Board helpers -------------------------------------------------------
    def _new_board(self, files: dict[str, str]) -> Board:
        board = Board(files)
        try:
            from . import hcl
        except ImportError:
            hcl = None
        tf = [p for p in sorted(files) if p.endswith(".tf")]
        if not tf:
            return board
        try:
            board.resources, board.hcl_errors = hcl.parse_files(files)
        except Exception as err:             # also when the reader itself could not be loaded
            board.hcl_errors = [{"path": p, "line": 0, "reason":
                                 f"Terraform could not be read ({type(err).__name__})"} for p in tf]
        return board

    @staticmethod
    def _digest_files(files: dict[str, str]) -> dict[str, str]:
        parts = {p: sha256_text(t) for p, t in files.items()}
        return {"files": digest(parts),
                "tf": digest({p: h for p, h in parts.items() if is_infrastructure(p)})}

    def log(self, kind: str, sender: str, to: str, text: str, about: str | None = None) -> None:
        self.activity.append({"seq": len(self.activity) + 1, "round": self.round, "from": sender,
                              "to": to, "type": kind, "text": clean(text, 400), "about": about})

    def seconds_left(self) -> float:
        return self.max_seconds - (self.clock() - self.started)

    def facts(self, board: Board) -> set[str]:
        facts = set()
        suffixes = {PurePosixPath(p).suffix.lower() for p in board.files}
        if board.files:
            facts.add("files")
        if ".tf" in suffixes:
            facts.add("terraform")
        if ".py" in suffixes:
            facts.add("python")
        if any("prompt" in p.lower() for p in board.files):
            facts.add("prompts")
        if any(board.nodes.values()) or any(board.edges.values()):
            facts.add("graph")
        if any(board.found.values()):
            facts.add("findings")
        if board.proposals:
            facts.add("proposals")
        return facts

    @staticmethod
    def _need_met(need: str, facts: set[str]) -> bool:
        """'a+b' means both. Several entries mean any one of them is enough."""
        return all(part in facts for part in need.split("+"))

    def missing_need(self, name: str, facts: set[str]) -> str:
        needs = tuple(self.agents[name].needs)
        if not needs or any(self._need_met(n, facts) for n in needs):
            return ""
        words = [" and ".join(NEED_WORDS.get(p, p.replace("_", " ")) for p in n.split("+")
                              if p not in facts) for n in needs]
        return "There are no " + " or ".join(words) + " in this project."

    def _context(self, name: str, board: Board) -> tuple[TaskContext, dict[str, str]]:
        """Build the copy an agent may read, and hashes that decide whether to run it again."""
        reads = READS.get(name, ("files", "resources", "graph", "findings"))
        given: dict = {"requests": board.requests.get(name, [])}
        context = TaskContext(files={}, inventory=copy.deepcopy(self.inventory),
                              graph=ProjectGraph(), resources=[],
                              pricing=copy.deepcopy(self.pricing),
                              knowledge=copy.deepcopy(self.knowledge),
                              requests=tuple(copy.deepcopy(board.requests.get(name, []))))
        context.seconds_left = self.seconds_left
        hashes = self.file_digest if board is self.board else self._digest_files(board.files)
        if "files" in reads:
            context.files = dict(board.files)
            given["files"] = hashes["files"]
        elif "tf" in reads:
            context.files = {p: t for p, t in board.files.items() if is_infrastructure(p)}
            given["tf"] = hashes["tf"]
        if "resources" in reads:
            context.resources = list(board.resources)      # derived from the .tf files
            given["tf"] = hashes["tf"]
        if "graph" in reads:
            context.graph = board.graph()
            given["graph"] = [sorted(map(str, context.graph.nodes.values())),
                              sorted(map(str, context.graph.edges))]
        if "findings" in reads or "claims" in reads:
            context.findings = tuple(board.findings())
            given["findings"] = sorted(
                (f.to_dict() if "findings" in reads else claim_of(f) for f in context.findings),
                key=lambda f: f["id"])
        if "assumptions" in reads:
            context.assumptions = dict(self.assumptions)
            given["assumptions"] = self.assumptions
        if "proposals" in reads:
            context.proposals = tuple(copy.deepcopy(list(board.proposals.values())))
            context.checks = copy.deepcopy(board.checks)
            context.snapshot = self.snap
            context.recheck = self.recheck
            given["proposals"] = sorted(board.proposals)
        if "policy" in reads:
            context.policy = copy.deepcopy(self.policy)
            given["policy"] = self.policy
        return context, {part: digest(value) for part, value in given.items()}

    # Loop ----------------------------------------------------------------
    def run(self) -> None:
        self._plan()
        while not self.limit:
            if self.round >= self.max_rounds:
                if self._next_task(set()):
                    self._stop(f"Stopped after {self.max_rounds} rounds, although some agents "
                               "still had new input.")
                break
            if self._next_task(set()) is None:
                break
            self.round += 1
            ran: set[str] = set()
            while (task := self._next_task(ran)) is not None:
                if self.tasks >= self.max_tasks:
                    self._stop(f"Stopped after {self.max_tasks} tasks, although some agents "
                               "still had new input.")
                    break
                if self.seconds_left() <= 0:
                    self._stop(f"Stopped at the time limit of {self.max_seconds:g} seconds. "
                               "Results so far are kept.")
                    break
                name, context, key, why = task
                ran.add(name)
                self._run_task(name, context, key, why)
        if not self.limit:
            self.log("result", "coordinator", "board", "Finished. No agent has new input.")
        facts = self.facts(self.board)
        for name in self.agents:
            stat = self.stats[name]
            if stat["runs"]:
                continue
            if name in self.problems:
                stat.update(state="failed", reason=self.problems[name])
            elif not (reason := self.missing_need(name, facts)) and self.limit:
                stat.update(state="failed", reason="Not run. " + self.limit)
            else:
                stat["reason"] = reason or "Nothing needed its attention."

    def _plan(self) -> None:
        inventory = self.inventory
        languages = ", ".join(f"{k} ({v})" for k, v in inventory["languages"].items()) or "none"
        self.log("plan", "coordinator", "board",
                 f"Read {inventory['files_read']} files. File types: {languages}.")
        for name, problem in self.problems.items():
            self.stats[name].update(state="failed", reason=problem)
            self.log("result", name, "coordinator", problem)
        facts = self.facts(self.board)
        waiting, now = [], []
        for name in self._names():
            reason = self.missing_need(name, facts)
            if not reason:
                now.append(name)
            elif {p for n in self.agents[name].needs for p in n.split("+")} \
                    & {"graph", "findings", "proposals"}:
                waiting.append(name)
            else:
                self.log("plan", "coordinator", name, f"Skipping {name}. {reason}")
        if now:
            self.log("plan", "coordinator", "board", "Useful from the start: " + ", ".join(now).replace("_", " ")
                     + ".")
        if waiting:
            self.log("plan", "coordinator", "board",
                     "Waiting for results from others: " + ", ".join(waiting).replace("_", " ") + ".")

    def _names(self) -> list[str]:
        return [n for n in ORDER if n in self.agents] + \
               [n for n in self.agents if n not in ORDER]

    def _next_task(self, ran: set[str]):
        facts = self.facts(self.board)
        for name in self._names():
            if name in ran or self.stats[name]["state"] == "failed":
                continue
            first = name not in self.last_input
            if (self.missing_need(name, facts) and first) \
                    or self.up_to_date.get(name) == self.board.version:
                continue
            context, key = self._context(name, self.board)
            if first or key != self.last_input[name]:
                changed = [] if first else [INPUT_WORDS[k] for k in key
                                            if key[k] != self.last_input[name].get(k)]
                return name, context, key, "" if first else " and ".join(changed) + " changed"
            self.up_to_date[name] = self.board.version
        return None

    def _stop(self, text: str) -> None:
        self.limit = text
        self.log("limit", "coordinator", "board", text)
        self.board.not_checked.setdefault("coordinator", []).append(
            {"what": "Work that was still waiting", "why": text})

    def _run_task(self, name: str, context: TaskContext, key: dict[str, str],
                  why: str) -> None:
        agent, stat = self.agents[name], self.stats[name]
        self.tasks += 1
        asked = [r for r in context.requests if r["key"] not in stat["answered"]]
        text = agent.role
        if asked:
            text = f"Asked by {asked[-1]['from']}: {asked[-1]['reason']}"
        elif why:
            text = f"Run again because {why}."
        self.log("task", "coordinator", name, text, asked[-1]["about"] if asked else None)
        started = time.perf_counter()
        try:
            result = agent.run(context)
            if not isinstance(result, Contribution):
                raise TypeError("the agent did not return a contribution")
            summary = self._merge(name, result, self.board)
        except Exception as err:      # includes RecursionError; the run must go on
            reason = f"Stopped by an internal error ({type(err).__name__})."
            stat.update(state="failed", reason=reason)
            # Results of an earlier good run stay, but they may be out of date, so say so.
            if stat["runs"]:
                reason += " Results of its earlier run are shown."
            stat["reason"] = reason
            stat["runs"] += 1
            self.board.not_checked[name] = [{"what": f"Everything the {name} agent looks for",
                                             "why": reason}]
            self.log("result", name, "coordinator", reason)
            return
        finally:
            stat["ms"] += round((time.perf_counter() - started) * 1000)
        stat["runs"] += 1
        stat["answered"] |= {r["key"] for r in asked}
        self.last_input[name] = key
        stat.update(state="ran", reason=summary,
                    candidates=len(self.board.found.get(name, {})))
        kind = "result"
        self.log(kind, name, "coordinator", summary)
        for note in result.notes[:8]:
            self.log(kind, name, "coordinator", note)

    # Merging -------------------------------------------------------------
    def _drop(self, name: str, text: str, quiet: bool) -> None:
        if not quiet:
            self.log("limit", "coordinator", name, f"Ignored from {name}: {text}")

    def _merge(self, name: str, result: Contribution, board: Board, quiet: bool = False) -> str:
        """Check every item, keep the valid ones, and describe what was kept."""
        board.version += 1
        parts: list[str] = []

        def drop(text: str) -> None:
            self._drop(name, text, quiet)

        if name == "critic":
            parts.append(self._merge_verdicts(result.findings, board, drop, quiet))
        elif result.findings or name in ANALYSTS:
            before = set(board.found.get(name, {}))
            kept = self._merge_findings(name, result.findings, board, drop)
            if kept or before:
                new = sum(f not in before for f in kept)
                text = f"{len(kept)} candidate finding{'s' * (len(kept) != 1)}"
                if before:
                    text += f", {new} new, {len(before - set(kept))} no longer found"
                parts.append(text)
            elif name not in ("mapper",):
                parts.append("no candidate findings")
        if result.nodes or result.edges:
            if name not in MAP_BUILDERS:
                drop("map entries, because this agent does not build the map")
            else:
                parts.append(self._merge_map(name, result, board, drop))
        if result.precautions:
            if name != "precautions":
                drop("precautions, because that is not its job")
            else:
                parts.append(self._merge_precautions(result.precautions, board, drop))
        if result.proposals or name == "fix_planner":
            if name != "fix_planner":
                drop("proposed changes, because only the fix planner may draft them")
            else:
                parts.append(self._merge_proposals(result.proposals, board, drop, quiet))
        checks = getattr(result, "checks", None)
        if checks is not None:
            if name != "change_checker":
                drop("check results, because only the change checker may check")
            else:
                parts.append(self._merge_checks(checks, board, quiet))
        board.not_checked[name] = [
            {"what": clean(n.get("what", ""), 200), "why": clean(n.get("why", ""), 300)}
            for n in result.not_checked[:50] if isinstance(n, dict)]
        if board is self.board:
            for request in result.requests[:20]:
                self._take_request(name, request, drop)
        text = "; ".join(p for p in parts if p) or "Nothing to add"
        return text[0].upper() + text[1:] + "."

    def _evidence(self, items: list[Evidence], board: Board) -> list[Evidence] | None:
        """None if any item points outside the files that were read."""
        kept = []
        for e in items[:20]:
            if not isinstance(e.path, str) or type(e.line) is not int \
                    or e.path not in board.files or not 0 <= e.line <= board.line_counts[e.path] \
                    or (e.line == 0 and e.kind != "absence"):
                return None
            kept.append(replace(e, text=clean(e.text, 200 if e.kind != "absence" else 400)))
        return kept

    def _merge_findings(self, name: str, findings: list[Finding], board: Board, drop) -> list[str]:
        kept: dict[str, Finding] = {}
        others = {fid for other, items in board.found.items() if other != name for fid in items}
        for number, raw in enumerate(findings):
            if len(kept) >= MAX_FINDINGS_PER_AGENT or number >= 10 * MAX_FINDINGS_PER_AGENT:
                drop(f"findings after the first {MAX_FINDINGS_PER_AGENT}")
                break
            label = clean(getattr(raw, "rule", "?"), 60)
            if not isinstance(raw, Finding) or raw.agent != name:
                drop(f"{label}, because it was not filed under its own name")
                continue
            if raw.status != CANDIDATE:
                drop(f"{label}, because an agent may only file candidates, not mark them "
                     f"{clean(raw.status, 20)}")
                continue
            if raw.area not in AREAS or raw.severity not in SEVERITIES \
                    or raw.confidence not in CONFIDENCES or not raw.evidence:
                drop(f"{label}, because required fields are not valid")
                continue
            evidence = self._evidence(raw.evidence, board)
            if evidence is None:
                drop(f"{label}, because its evidence does not point at a line that was read")
                continue
            if raw.id in others:
                drop(f"{label}, because another agent already filed the same finding")
                continue
            finding = copy.deepcopy(raw)
            finding.evidence = evidence
            for key in ("title", "subject", "why", "remediation", "trade_off"):
                setattr(finding, key, clean(getattr(finding, key), 1000))
            finding.cost = self._cost(finding, drop)
            if finding.id in kept:               # same rule and subject twice: one finding
                known = kept[finding.id].evidence
                known += [e for e in evidence if e not in known][:max(0, 20 - len(known))]
                continue
            where = evidence[0]
            finding.trail = [{"by": name, "action": "found", "detail":
                              f"{label}: something expected is missing, see "
                              f"{where.path}:{where.line}." if where.kind == "absence" else
                              f"Matched {label} at {where.path}:{where.line}."}]
            kept[finding.id] = finding
        board.found[name] = kept
        return list(kept)

    @staticmethod
    def _cost(finding: Finding, drop):
        cost = finding.cost
        if cost is None:
            return None
        try:
            good = len(cost.monthly) == 12 and all(
                isinstance(v, (int, float)) and math.isfinite(v) and v >= 0 for v in cost.monthly)
        except TypeError:
            good = False
        if not good:
            drop(f"the cost figures of {clean(finding.rule, 60)}, because they are not valid")
            return None
        cost.monthly = [round(float(v), 2) for v in cost.monthly]
        cost.summary, cost.formula = clean(cost.summary, 1000), clean(cost.formula, 1000)
        return cost

    def _merge_verdicts(self, results: list[Finding], board: Board, drop, quiet: bool) -> str:
        by_id = {f.id: f for items in board.found.values() for f in items.values()}
        counts = {SUPPORTED: 0, DISMISSED: 0, CANDIDATE: 0}
        for item in results:
            original = by_id.get(getattr(item, "id", None))
            if original is None or claim_of(item) != claim_of(original):
                drop("a verdict on a finding that is not on the board or was altered")
                continue
            if item.status not in counts:
                drop(f"a verdict of {clean(item.status, 20)}; only a person can give that")
                continue
            detail = clean(item.trail[-1].get("detail", "") if item.trail else "", 600)
            if not detail:
                drop("a verdict without a reason")
                continue
            action = {SUPPORTED: "supported", DISMISSED: "dismissed"}.get(item.status,
                                                                          "left as candidate")
            verdict = {"claim": digest(claim_of(original)), "status": item.status,
                       "action": action, "detail": detail}
            counts[item.status] += 1
            if board.verdicts.get(item.id) != verdict:
                board.verdicts[item.id] = verdict
                if not quiet:
                    self.log("verdict", "critic", original.agent,
                             f"{original.title}: {action}. {detail}", item.id)
        return (f"{counts[SUPPORTED]} supported, {counts[DISMISSED]} dismissed, "
                f"{counts[CANDIDATE]} left as candidates")

    def _merge_map(self, name: str, result: Contribution, board: Board, drop) -> str:
        def valid(item) -> bool:
            return item.path in board.files and 0 <= item.line <= board.line_counts[item.path]
        nodes = [n for n in result.nodes if valid(n)][:MAX_NODES]
        edges = [e for e in result.edges if valid(e)][:MAX_NODES]
        lost = len(result.nodes) + len(result.edges) - len(nodes) - len(edges)
        if lost:
            drop(f"{lost} map entries that do not point at a line that was read")
        board.nodes[name], board.edges[name] = nodes, edges
        return (f"{len(nodes)} item{'s' * (len(nodes) != 1)} and {len(edges)} "
                f"link{'s' * (len(edges) != 1)} for the map")

    def _merge_precautions(self, items: list[Precaution], board: Board, drop) -> str:
        known = {p["id"] for p in self.knowledge["precautions"]}
        kept: dict[str, Precaution] = {}
        for item in items:
            evidence = self._evidence(item.evidence, board)
            if item.id not in known or item.state not in PRECAUTION_STATES or evidence is None \
                    or item.id in kept:
                drop(f"precaution {clean(item.id, 60)}, because it is not valid")
                continue
            kept[item.id] = replace(item, detail=clean(item.detail), evidence=evidence)
        board.precautions = list(kept.values())
        return f"{len(kept)} safeguard{'s' * (len(kept) != 1)} reported"

    def _merge_proposals(self, items: list[Proposal], board: Board, drop, quiet: bool) -> str:
        findings = {f.id: f for f in board.findings()}
        kept: dict[str, Proposal] = {}
        for item in items:
            if not item.finding_ids or any(
                    i not in findings or findings[i].status == DISMISSED for i in item.finding_ids):
                drop("a proposed change that is not linked to an open finding")
            elif not isinstance(item.diff, str) or not 0 < len(item.diff) <= 500_000 \
                    or not item.allowed_paths:
                drop("a proposed change without a usable diff")
            else:
                item = copy.deepcopy(item)
                item.id = stable_id("proposal", *item.finding_ids, item.diff)
                item.title, item.explanation = clean(item.title, 200), clean(item.explanation, 1500)
                item.trade_off = clean(item.trade_off, 1000)
                item.needs_input = [clean(n, 300) for n in item.needs_input[:20]]
                if item.id not in kept and item.id not in board.proposals and not quiet:
                    self.log("proposal", "fix_planner", "change_checker",
                             f"Drafted: {item.title}", item.id)
                kept[item.id] = item
        board.proposals = kept
        board.checks = {k: v for k, v in board.checks.items() if k in kept}
        return f"{len(kept)} proposed change{'s' * (len(kept) != 1)}"

    def _merge_checks(self, checks: dict, board: Board, quiet: bool) -> str:
        for key, check in checks.items():
            if key not in board.proposals or board.checks.get(key) == check:
                continue
            board.checks[key] = check
            if quiet:
                continue
            if check["outcome"] == "blocked":
                text = "Blocked. " + "; ".join(check["blocking_reasons"][:2])
            else:
                text = (f"Ready for a person to review. {len(check['resolved'])} "
                        f"finding{'s' * (len(check['resolved']) != 1)} no longer detected in the "
                        "patched copy.")
            self.log("check", "change_checker", "fix_planner",
                     f"{board.proposals[key].title}: {text}", key)
        blocked = sum(c["outcome"] == "blocked" for c in board.checks.values())
        return f"{len(board.checks) - blocked} ready for a person to review, {blocked} blocked"

    def _take_request(self, name: str, request: dict, drop) -> None:
        if not isinstance(request, dict) or request.get("to") not in self.agents:
            drop("a request to an agent that does not exist")
            return
        to = request["to"]
        about = request.get("about")
        about = clean(about, 200) if about else None
        reason = clean(request.get("reason", ""), 300)
        key = digest([name, to, about, reason])
        if key in self.seen_requests:             # already asked and answered
            return
        self.seen_requests.add(key)
        self.board.requests.setdefault(to, []).append(
            {"from": name, "to": to, "reason": reason, "about": about, "key": key})
        self.log("request", name, to, reason, about)
        if self.stats[to]["state"] == "failed":
            self.log("limit", "coordinator", name, f"{to} has failed, so nobody can answer this.")

    # Re-checking a patched copy ------------------------------------------
    def recheck(self, files: dict[str, str]) -> tuple[list[Finding], list[Finding], list[str]]:
        """Run the finding agents on changed files in memory.

        Returns the board's findings, the findings after the change, and any problems.
        """
        same = all(files.get(p) == self.board.files.get(p)
                   for p in files.keys() | self.board.files.keys() if is_infrastructure(p))
        board = self._new_board({} if same else files)
        if same:                                 # nothing to parse again
            board = Board(files)
            board.resources, board.hcl_errors = self.board.resources, self.board.hcl_errors
        board.found = {k: dict(v) for k, v in self.board.found.items()}
        board.nodes = dict(self.board.nodes)
        board.edges = dict(self.board.edges)
        old = {(e["path"], e["reason"]) for e in self.board.hcl_errors}
        problems = [f"{e['path']} can no longer be fully read: {e['reason']}"
                    for e in board.hcl_errors if (e["path"], e["reason"]) not in old]
        for name in ANALYSTS:
            if name not in self.agents or name not in self.last_input:
                continue
            if self.missing_need(name, self.facts(board)):
                board.found[name] = {}
                continue
            context, key = self._context(name, board)
            if key == self.last_input[name]:       # this change does not touch its input
                continue
            try:
                self._merge(name, self.agents[name].run(context), board, quiet=True)
            except Exception as err:
                problems.append(f"The {name} agent could not re-check the patched copy "
                                f"({type(err).__name__})")
        return self.board.raw_findings(), board.raw_findings(), problems

    # Record --------------------------------------------------------------
    def record(self) -> dict:
        board = self.board
        findings = board.findings()
        findings.sort(key=lambda f: (STATUS_ORDER[f.status], SEVERITY_ORDER[f.severity],
                                     -(sum(f.cost.monthly) if f.cost else 0),
                                     f.evidence[0].path, f.evidence[0].line, f.rule, f.id))
        graph = board.graph()
        texts = {p["id"]: p for p in self.knowledge["precautions"]}
        unchecked = {"outcome": "blocked", "blocking_reasons": ["This change was not checked."],
                     "reviewer_notes": [], "resolved": [], "introduced": [], "not_checked": []}
        return {
            "agents": self._agent_rows(),
            "activity": self.activity,
            "inventory": self.inventory,
            "graph": {"nodes": [asdict(n) for n in graph.nodes.values()],
                      "edges": [asdict(e) for e in graph.edges]},
            "findings": [f.to_dict() for f in findings],
            "precautions": [{**asdict(p), **{k: texts[p.id][k] for k in
                                             ("name", "what_it_does", "limit")}}
                            for p in board.precautions],
            "proposals": [{**asdict(p), "check": board.checks.get(p.id, unchecked)}
                          for p in board.proposals.values()],
            "cost": self._cost_section(findings),
            "token_plan": self._token_plan(findings),
            "coverage": self._coverage(),
        }

    def _agent_rows(self) -> list[dict]:
        rows = [{"name": "coordinator",
                 "role": "Plans the work, passes requests between agents and stops at limits.",
                 "state": "ran", "reason": self.limit or
                 f"{self.tasks} tasks in {self.round} round{'s' * (self.round != 1)}. "
                 "Stopped because no agent had new input.",
                 "runs": 1, "ms": round((self.clock() - self.started) * 1000), "candidates": 0}]
        for name in dict.fromkeys([*self.problems, *self._names()]):
            stat = self.stats[name]
            role = self.agents[name].role if name in self.agents else "Could not be loaded."
            rows.append({"name": name, "role": role,
                         **{k: stat[k] for k in ("state", "reason", "runs", "ms", "candidates")}})
        order = {n: i for i, n in enumerate(("coordinator", *ORDER))}
        return sorted(rows, key=lambda r: order.get(r["name"], 99))

    def _cost_section(self, findings: list[Finding]) -> dict:
        shown = [f for f in findings if f.cost and f.status not in (DISMISSED, REJECTED)]
        used = {a.get("key") for f in shown for a in f.cost.assumptions}
        price_keys = sorted({k for f in shown for k in f.cost.price_keys})
        return {
            "currency": self.pricing["currency"],
            "series": [{"finding_id": f.id, "title": f.title, "monthly": f.cost.monthly,
                        "unbounded": f.cost.unbounded} for f in shown],
            "assumptions": self._assumption_rows(used),
            "prices": self._price_rows(price_keys),
            "note": COST_NOTE,
        }

    def _assumption_rows(self, keys) -> list[dict]:
        return [{"key": key, "name": spec["name"], "value": self.assumptions.get(key, spec["value"]),
                 "unit": spec["unit"], "min": spec["min"], "max": spec["max"],
                 "default": spec["value"]}
                for key, spec in sorted(self.known_assumptions.items()) if key in keys]

    def _price_rows(self, keys) -> list[dict]:
        prices = self.pricing["prices"]
        return [{"key": k, **{f: prices[k][f] for f in
                              ("value", "unit", "source", "checked", "note")}}
                for k in keys if k in prices]

    def _token_plan(self, findings: list[Finding]) -> dict | None:
        """The layers for one average model call. None when there is no model call to plan for."""
        if self.stats.get("token_optimizer", {}).get("state") != "ran":
            return None
        from . import token_optimizer
        open_ids = {f.id for f in findings if f.status not in (DISMISSED, REJECTED)}
        prompt_ids = {f.id for f in findings if f.agent == "prompt_optimizer"} & open_ids
        drafts = []
        for proposal in self.board.proposals.values():
            if prompt_ids & set(proposal.finding_ids):
                lines = [x for x in proposal.diff.split("\n") if not x.startswith(("---", "+++"))]
                removed = "\n".join(x[1:] for x in lines if x.startswith("-"))
                drafts.append((removed, "\n".join(x[1:] for x in lines if x.startswith("+"))))
        try:
            plan = token_optimizer.token_plan(
                self._context("token_optimizer", self.board)[0],
                [f for f in findings if f.id in open_ids], drafts)
        except Exception as err:                 # the plan is extra; the findings stand without it
            self.log("limit", "coordinator", "board",
                     f"The token plan could not be worked out ({type(err).__name__}).")
            return None
        if plan is not None:
            plan["assumptions"] = self._assumption_rows(token_optimizer.ASSUMPTIONS)
            plan["prices"] = self._price_rows(["llm_input_million_tokens",
                                               "llm_output_million_tokens"])
        return plan

    def _coverage(self) -> dict:
        failures = []
        for path in sorted(self.board.files):
            if path.endswith(".py"):
                tree, error = parse_python(self.board.files[path])
                if tree is None:
                    failures.append({"path": path,
                                     "reason": f"Python could not be parsed ({error})"})
        for error in self.board.hcl_errors:
            where = f"line {error['line']}: " if error.get("line") else ""
            failures.append({"path": error["path"], "reason": where + clean(error["reason"], 200)})
        rows = []
        for name in ("coordinator", *self._names(), *self.problems):
            for item in self.board.not_checked.get(name, []):
                rows.append({**item, "agent": name})
        for name, problem in self.problems.items():
            rows.append({"what": f"Everything the {name} agent looks for", "why": problem,
                         "agent": name})
        for name in self._names():
            stat = self.stats[name]
            if stat["state"] == "failed" and not stat["runs"] and name not in self.problems:
                rows.append({"what": f"Everything the {name} agent looks for",
                             "why": stat["reason"], "agent": name})
        other = sorted(k for k in self.inventory["languages"]
                       if k not in {"Python", "Terraform", "Markdown", "Other"})
        if other:
            rows.append({"what": "Cost and performance of " + ", ".join(other) + " files",
                         "why": "Cost checks cover Terraform, Python and prompt text only.",
                         "agent": "coordinator"})
        rows += [{"what": a, "why": b, "agent": "coordinator"} for a, b in ALWAYS_NOT_CHECKED]
        unique = {(r["what"], r["why"], r["agent"]): r for r in rows}
        return {"skipped": self.snap.skipped, "parse_failures": failures,
                "not_checked": list(unique.values())}


def run_project(root: Path, assumptions: dict | None = None, policy: dict | None = None,
                *, agents: dict | None = None, **limits) -> dict:
    """Read the project once, run the agents on that copy, and return a sealed record."""
    root = resolve_target(root)
    snap = take_snapshot(root)
    coordinator = Coordinator(snap, build_inventory(snap), agents, assumptions, policy, **limits)
    coordinator.run()
    body = coordinator.record()
    after = take_snapshot(root)
    return seal("agent_run", {
        "target_name": root.name,
        "project_manifest_sha256": snap.manifest_hash,
        "target_unchanged": after.manifest_hash == snap.manifest_hash,
        **body,
    })


def known_assumptions() -> dict[str, dict]:
    return load_agents()[2]


def check_changes(root: Path, record: dict, proposals: list[Proposal],
                  policy: dict | None = None, assumptions: dict | None = None) -> dict[str, dict]:
    """Check proposals again against the project as it is now. Used before approval and export."""
    from .change_checker import check_proposal
    snap = take_snapshot(resolve_target(root))
    if snap.manifest_hash != record["project_manifest_sha256"]:
        raise ValueError("The project changed after this run. Run the agents again.")
    coordinator = Coordinator(snap, build_inventory(snap), None, assumptions, policy)
    coordinator.agents = {n: a for n, a in coordinator.agents.items() if n in ANALYSTS}
    coordinator.run()
    if coordinator.limit:
        raise ValueError("The change could not be checked again in time. " + coordinator.limit)
    findings = coordinator.board.findings()
    return {p.id: check_proposal(p, snap, coordinator.policy, findings, coordinator.recheck)
            for p in proposals}
