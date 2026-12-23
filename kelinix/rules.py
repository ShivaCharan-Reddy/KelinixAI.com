"""Deterministic rules. Python rules use the syntax tree, not text matching.

scan_files() is a pure function over {path: text}. That lets the same code check the
original project and an in-memory copy with a proposed change applied.
"""
from __future__ import annotations

import ast
import re
import warnings
from pathlib import PurePosixPath

from .models import CONFIDENCE_ORDER, SEVERITY_ORDER, Finding, sha256_text

NOT_COVERED = [
    "Whether any finding is reachable or exploitable",
    "Authentication, authorization and business-logic flaws",
    "Data flow across functions or files (for example SQL injection)",
    "Known-vulnerable dependency versions (no advisory database is bundled)",
    "Security rules for any language other than Python",
    "Cloud, identity, runtime, monitoring and AI-agent configuration",
    "Git history (a secret removed from the latest files can still be in old commits)",
]


def parse_python(text: str) -> tuple[ast.Module | None, str]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text), ""
    except (SyntaxError, ValueError, RecursionError, MemoryError) as err:
        return None, type(err).__name__


# ---------- Python ----------

class _PythonRules(ast.NodeVisitor):
    def __init__(self) -> None:
        self.hits: list[dict] = []
        self.alias: dict[str, str] = {}

    # Names -------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            local = item.asname or item.name.split(".")[0]
            self.alias[local] = item.name if item.asname else local

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and not node.level:
            for item in node.names:
                self.alias[item.asname or item.name] = f"{node.module}.{item.name}"

    def dotted(self, node: ast.AST) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        parts.append(self.alias.get(node.id, node.id))
        return ".".join(reversed(parts))

    def hit(self, rule: str, node: ast.AST, *, fix: ast.AST | None = None, **override) -> None:
        span = None
        if fix is not None and fix.lineno == fix.end_lineno:
            span = (fix.lineno, fix.col_offset, fix.end_col_offset)
        self.hits.append({"rule": rule, "line": node.lineno, "span": span, **override})

    # Debug settings ----------------------------------------------------
    @staticmethod
    def _is_true(node: ast.AST | None) -> bool:
        return isinstance(node, ast.Constant) and node.value is True

    def _check_debug_target(self, target: ast.AST, value: ast.AST | None, node: ast.AST) -> None:
        if not self._is_true(value):
            return
        if isinstance(target, ast.Name) and target.id == "DEBUG":
            self.hit("PY-DEBUG", node, fix=value)
        elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and target.slice.value == "DEBUG":
            self.hit("PY-DEBUG", node, fix=value)
        elif isinstance(target, ast.Attribute) and target.attr in {"debug", "DEBUG"} \
                and not (isinstance(target.value, ast.Name) and target.value.id in {"self", "cls"}):
            self.hit("PY-DEBUG", node, fix=value, confidence="medium")

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_debug_target(target, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_debug_target(node.target, node.value, node)
        self.generic_visit(node)

    # Calls -------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        name = self.dotted(node.func)
        kwargs = {k.arg: k.value for k in node.keywords if k.arg}
        first = node.args[0] if node.args else None

        if isinstance(node.func, ast.Attribute) and node.func.attr == "run" \
                and not name.startswith("asyncio.") and self._is_true(kwargs.get("debug")):
            self.hit("PY-DEBUG", node, fix=kwargs["debug"])

        if name.startswith("subprocess.") and self._is_true(kwargs.get("shell")):
            command = first if first is not None else kwargs.get("args")
            if not isinstance(command, ast.Constant):
                self.hit("PY-SHELL", node)
        elif name in {"os.system", "os.popen"} and first is not None \
                and not isinstance(first, ast.Constant):
            self.hit("PY-SHELL", node)

        if name in {"eval", "exec", "builtins.eval", "builtins.exec"} and first is not None \
                and not isinstance(first, ast.Constant):
            self.hit("PY-EVAL", node)

        if name in {"yaml.unsafe_load", "yaml.unsafe_load_all"}:
            self.hit("PY-YAML", node)
        elif name in {"yaml.load", "yaml.load_all"}:
            loader = kwargs.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or self.dotted(loader).split(".")[-1] not in {
                    "SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}:
                self.hit("PY-YAML", node)

        if name in {"pickle.load", "pickle.loads", "pickle.Unpickler"}:
            self.hit("PY-PICKLE", node)

        verify = kwargs.get("verify")
        if (isinstance(verify, ast.Constant) and verify.value is False) \
                or name == "ssl._create_unverified_context":
            self.hit("PY-TLS", node)
        self.generic_visit(node)


RULES = {
    "PY-DEBUG": ("debug", "Debug mode is switched on in code", "high", "high",
                 "Debug pages can show source, settings and sometimes an interactive console.",
                 "Default to False and turn it on only for local development."),
    "PY-SHELL": ("shell", "Shell command built from a non-constant value", "high", "medium",
                 "If any part comes from a user, they may be able to run other commands.",
                 "Pass a list of arguments and drop the shell."),
    "PY-EVAL": ("eval", "eval/exec on a non-constant value", "high", "medium",
                "Text that reaches eval or exec runs as code.",
                "Parse the input instead, for example with ast.literal_eval or json."),
    "PY-YAML": ("yaml", "YAML loaded without a safe loader", "high", "medium",
                "Unsafe loaders can build arbitrary Python objects from a document.",
                "Use yaml.safe_load."),
    "PY-PICKLE": ("pickle", "Pickle data is loaded", "medium", "low",
                  "Unpickling data from an untrusted source can run code.",
                  "Use JSON for untrusted data, or check a signature first."),
    "PY-TLS": ("tls", "TLS certificate checking is disabled", "high", "high",
               "Anyone on the network path can read or change the traffic.",
               "Remove the override; add your private CA to the trust store if needed."),
    "SECRET-KEY": ("secret", "Text shaped like a credential", "high", "medium",
                   "Anyone who can read the repository can use it.",
                   "Revoke and replace it, then load it from a secret manager."),
    "SECRET-LITERAL": ("secret", "Hard-coded value in a secret-looking variable", "medium", "low",
                       "The name suggests a secret; the value could still be harmless.",
                       "If it is real, revoke it and load it from a secret manager."),
    "DEP-UNPINNED": ("dependency", "Dependency is not pinned to one version", "low", "high",
                     "A new release can change your build without a review.",
                     "Pin an exact version, ideally with hashes."),
    "CI-UNPINNED": ("ci", "GitHub Action is not pinned to a commit", "medium", "high",
                    "A tag can be moved to different code after you reviewed it.",
                    "Pin the full 40-character commit SHA."),
}

# ---------- Text rules ----------

SECRET_KEY = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b"
    r"|-----BEGIN (?:[A-Z]{2,10} )?PRIVATE KEY-----")
SECRET_LITERAL = re.compile(
    r"""(?i)\b([a-z0-9_]{0,40}(?:password|passwd|secret|api_key|apikey|token))\b['"]?"""
    r"""\s{0,8}[:=]\s{0,8}(['"])([^'"\s]{8,200})\2""")
PLACEHOLDER = re.compile(r"(?i)example|change.?me|placeholder|your[_-]|xxxx|dummy|<.*>|\$\{|\{\{")
USES = re.compile(r"^\s{0,40}(?:-\s{1,8})?uses:\s{0,8}['\"]?([^\s'\"#]{1,300})")
FULL_SHA = re.compile(r"[0-9a-f]{40}")


URL_LOGIN = re.compile(r"(://[^/\s:@]{1,100}:)[^@\s/]{1,200}@")


def redact(line: str) -> str:
    line = line[:5000]
    line = URL_LOGIN.sub(r"\1[REDACTED]@", line)
    line = SECRET_KEY.sub("[REDACTED]", line)
    line = SECRET_LITERAL.sub(lambda m: m.group(0).replace(m.group(3), "[REDACTED]"), line)
    # Control characters from a hostile file must not reach a terminal or report.
    line = "".join(c if c.isprintable() or c == "\t" else "?" for c in line)
    return line.strip()[:200]


def _text_hits(path: str, lines: list[str]) -> list[dict]:
    hits = []
    pure = PurePosixPath(path)
    is_requirements = pure.name.startswith("requirements") and pure.suffix == ".txt"
    is_workflow = path.startswith(".github/workflows/") and pure.suffix in {".yml", ".yaml"}
    for number, line in enumerate(lines, 1):
        if len(line) > 5000:   # minified or generated; keeps the regexes cheap
            continue
        if SECRET_KEY.search(line):
            hits.append({"rule": "SECRET-KEY", "line": number})
        else:
            match = SECRET_LITERAL.search(line)
            if match and not PLACEHOLDER.search(match.group(3)):
                hits.append({"rule": "SECRET-LITERAL", "line": number})
        if is_requirements:
            spec = line.split("#")[0].strip()
            if spec and not spec.startswith("-") and "==" not in spec and "@" not in spec:
                hits.append({"rule": "DEP-UNPINNED", "line": number})
        if is_workflow:
            match = USES.match(line)
            if match and not match.group(1).startswith(("./", "docker://")):
                if not FULL_SHA.fullmatch(match.group(1).rpartition("@")[2]):
                    hits.append({"rule": "CI-UNPINNED", "line": number})
    return hits


# ---------- Entry point ----------

def is_test_path(path: str) -> bool:
    pure = PurePosixPath(path)
    return any(p in {"test", "tests"} for p in pure.parts[:-1]) or pure.name.startswith("test_")


def scan_files(files: dict[str, str]) -> tuple[list[Finding], list[dict]]:
    """Return (findings in priority order, files that could not be analysed)."""
    findings: list[Finding] = []
    failures: list[dict] = []
    for path in sorted(files):
        lines = files[path].split("\n")
        hits = _text_hits(path, lines)
        if path.endswith(".py"):
            tree, error = parse_python(files[path])
            if tree is None:
                failures.append({"path": path, "reason": f"Python could not be parsed ({error})"})
            else:
                visitor = _PythonRules()
                try:
                    visitor.visit(tree)
                    hits += visitor.hits
                except RecursionError:
                    failures.append({"path": path, "reason": "code is nested too deeply"})
        occurrences: dict[tuple, int] = {}
        for hit in sorted(hits, key=lambda h: (h["line"], h["rule"])):
            category, title, severity, confidence, why, remedy = RULES[hit["rule"]]
            confidence = hit.get("confidence", confidence)
            if is_test_path(path) and severity != "low":
                severity = "low"
                why += " Lowered to low because the file is in a test location."
            raw = lines[hit["line"] - 1] if hit["line"] <= len(lines) else ""
            # The fingerprint ignores line numbers so that moving code does not
            # make an old finding look new. The counter separates identical lines.
            key = (hit["rule"], " ".join(raw.split()))
            occurrences[key] = occurrences.get(key, 0) + 1
            fingerprint = sha256_text("\0".join([path, *key, str(occurrences[key])]))[:12]
            findings.append(Finding(hit["rule"], category, title, severity, confidence, path,
                                    hit["line"], redact(raw), why, remedy,
                                    fingerprint=fingerprint, fix_span=hit.get("span")))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], CONFIDENCE_ORDER[f.confidence],
                                 f.path, f.line, f.rule_id))
    return findings, failures
