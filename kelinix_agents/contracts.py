"""The interface every Kelinix agent builds to. Plain data only; no behaviour that decides.

Agents never call each other. They read a Context, and return a Contribution. The
coordinator is the only code that merges contributions into the shared Board.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Protocol

AREAS = ("cost", "performance", "security", "prompt", "reliability")
SEVERITIES = ("high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")

# How far a claim has come. Agents may only create CANDIDATE. Only the critic may move a
# candidate to SUPPORTED or DISMISSED. Only a person may move one to VERIFIED or REJECTED.
CANDIDATE = "candidate"        # one agent matched a pattern
SUPPORTED = "supported"        # a second, different check agreed and found no counter-evidence
DISMISSED = "dismissed"        # the critic found counter-evidence (kept and shown, with reason)
VERIFIED = "verified"          # a named person confirmed it is a real issue
REJECTED = "rejected"          # a named person said it is not an issue
STATUSES = (CANDIDATE, SUPPORTED, DISMISSED, VERIFIED, REJECTED)


def stable_id(*parts: object) -> str:
    return hashlib.sha256("\0".join(map(str, parts)).encode("utf-8", "surrogatepass")).hexdigest()[:12]


@dataclass(frozen=True)
class Evidence:
    path: str                  # relative to the project
    line: int                  # 1-based; 0 = "absence", nothing to point at
    text: str                  # one redacted line, or a sentence describing what is absent
    kind: str = "code"         # code | config | absence | graph | prompt


@dataclass
class CostModel:
    """A what-if, never a bill. Every number a person sees must trace to one of these."""
    summary: str                          # plain sentence
    monthly: list[float]                  # 12 values: extra cost in each month if ignored
    assumptions: list[dict]               # {"name","value","unit","editable":bool,"key"}
    price_keys: list[str]                 # keys in data/pricing.json
    formula: str                          # human-readable arithmetic
    unbounded: bool = False               # True = no natural ceiling (loops, retries)


@dataclass
class Finding:
    agent: str
    rule: str                             # e.g. "COST-LOG-RETENTION"
    area: str
    title: str
    severity: str
    confidence: str
    subject: str                          # what it is about, e.g. aws_cloudwatch_log_group.api
    evidence: list[Evidence]
    why: str
    remediation: str
    trade_off: str = ""                   # what the fix could cost or break
    mistake_id: str = ""                  # id in data/knowledge.json
    cost: CostModel | None = None
    status: str = CANDIDATE
    trail: list[dict] = field(default_factory=list)   # {"by","action","detail"} in order
    id: str = ""

    def __post_init__(self) -> None:
        if self.area not in AREAS or self.severity not in SEVERITIES \
                or self.confidence not in CONFIDENCES or self.status not in STATUSES:
            raise ValueError(f"bad finding fields: {self.rule}")
        if not self.evidence:
            raise ValueError(f"finding without evidence: {self.rule}")
        if not self.id:
            self.id = stable_id(self.rule, self.evidence[0].path, self.subject)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Node:
    id: str                    # "aws_lambda_function.ingest" or "app/worker.py::handle"
    kind: str                  # resource | function | external | prompt
    type: str                  # Terraform type, "python_function", "llm_api", "http", ...
    path: str
    line: int


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    relation: str              # triggers | writes | reads | calls | runs | references
    path: str
    line: int


@dataclass
class ProjectGraph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)


@dataclass
class Precaution:
    id: str                    # id in data/knowledge.json
    state: str                 # present | missing | partial | not_applicable | cannot_tell
    detail: str
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class Proposal:
    """A change a person may approve. Never applied to the original project."""
    finding_ids: list[str]
    title: str
    diff: str                  # unified diff; paths a/<rel> b/<rel>
    allowed_paths: list[str]
    explanation: str
    trade_off: str
    needs_input: list[str] = field(default_factory=list)   # values a person must fill in
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = stable_id("proposal", *self.finding_ids, self.diff)


@dataclass
class Context:
    """Read-only view handed to an agent. `files` is an in-memory copy, never a path."""
    files: dict[str, str]
    inventory: dict
    graph: ProjectGraph
    resources: list                       # list[hcl.Block]; see kelinix_agents/hcl.py
    findings: tuple[Finding, ...] = ()
    assumptions: dict[str, float] = field(default_factory=dict)   # user overrides by key
    pricing: dict = field(default_factory=dict)
    knowledge: dict = field(default_factory=dict)


@dataclass
class Contribution:
    findings: list[Finding] = field(default_factory=list)
    precautions: list[Precaution] = field(default_factory=list)
    proposals: list[Proposal] = field(default_factory=list)
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    requests: list[dict] = field(default_factory=list)   # {"to": agent, "reason", "about": id}
    notes: list[str] = field(default_factory=list)       # shown in the activity log
    not_checked: list[dict] = field(default_factory=list)   # {"what","why"}


class Agent(Protocol):
    name: str                  # short lower-case id, e.g. "cloud_cost"
    role: str                  # one plain sentence
    needs: tuple[str, ...]     # inventory facts that make it useful, e.g. ("terraform",)

    def run(self, context: Context) -> Contribution: ...


def to_json(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=True, sort_keys=False)
