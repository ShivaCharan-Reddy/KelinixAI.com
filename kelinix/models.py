"""Plain data types shared by every stage."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass
class Finding:
    rule_id: str
    category: str
    title: str
    severity: str        # impact if the pattern is really reachable
    confidence: str      # how sure we are the pattern is what it looks like
    path: str
    line: int
    evidence: str        # redacted source line
    why: str
    remediation: str
    # Static analysis never proves exploitability, so no rule may say "confirmed".
    status: str = "pattern-matched, exploitability not tested"
    fingerprint: str = ""
    # (line, start_byte, end_byte) of a literal True that a fix could replace.
    fix_span: tuple[int, int, int] | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["auto_proposal_available"] = data.pop("fix_span") is not None
        return data


@dataclass
class Snapshot:
    """In-memory copy of the target. Later stages only ever see this copy."""
    files: dict[str, str] = field(default_factory=dict)     # readable text
    manifest: dict[str, str] = field(default_factory=dict)  # path -> sha256 of raw bytes
    skipped: list[dict] = field(default_factory=list)       # what we did not look at, and why

    @property
    def manifest_hash(self) -> str:
        return sha256_text("\n".join(f"{p}\0{h}" for p, h in sorted(self.manifest.items())))
