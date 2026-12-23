"""Finds slow or costly Python patterns by reading the syntax tree. Nothing is run or imported.

Also adds functions, model calls, web calls and storage reads and writes to the project map.
When the code does not give a clear answer the agent says so instead of guessing.
"""
from __future__ import annotations

import ast
import math
from dataclasses import dataclass, field

from kelinix.rules import is_test_path, parse_python, redact

from .contracts import Contribution, CostModel, Context, Edge, Evidence, Finding, Node

ASSUMPTIONS: dict[str, dict] = {
    "llm_calls_per_month": {"name": "Model calls a month", "value": 10_000,
                            "unit": "calls", "min": 0, "max": 100_000_000},
    "llm_typical_answer_tokens": {"name": "Tokens in a normal answer", "value": 500,
                                  "unit": "tokens", "min": 0, "max": 200_000},
    "llm_long_answer_tokens": {"name": "Tokens in an unusually long answer", "value": 4_000,
                               "unit": "tokens", "min": 0, "max": 200_000},
    "llm_long_answer_percent": {"name": "Share of answers that run long", "value": 10,
                                "unit": "percent", "min": 0, "max": 100},
    "llm_input_tokens_per_call": {"name": "Input tokens in one model call", "value": 2_000,
                                  "unit": "tokens", "min": 0, "max": 2_000_000},
    "llm_stuck_runs_per_month": {"name": "Runs a month that do not finish normally", "value": 100,
                                 "unit": "runs", "min": 0, "max": 10_000_000},
    "llm_extra_rounds": {"name": "Extra rounds before someone stops a stuck run", "value": 50,
                         "unit": "rounds", "min": 0, "max": 1_000_000},
}

MAX_FILE_CHARS = 1_000_000
MAX_NODES = 400_000

FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPES = FUNCS + (ast.Lambda, ast.ClassDef)
FORS = (ast.For, ast.AsyncFor)
COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
LOOPS = FORS + (ast.While,) + COMPS

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
CONSTRUCTORS = {
    "openai.OpenAI": "openai", "openai.AsyncOpenAI": "openai", "openai.AzureOpenAI": "openai",
    "openai.AsyncAzureOpenAI": "openai",
    "anthropic.Anthropic": "anthropic", "anthropic.AsyncAnthropic": "anthropic",
    "anthropic.AnthropicBedrock": "anthropic", "anthropic.AnthropicVertex": "anthropic",
    "requests.Session": "requests", "requests.session": "requests",
    "httpx.Client": "httpx", "httpx.AsyncClient": "httpx",
    "boto3.Session": "boto", "boto3.session.Session": "boto",
    **{f"{m}.connect": "dbconn" for m in (
        "psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql.connector", "pyodbc", "oracledb")},
}
LLM_PATHS = {
    ("chat", "completions", "create"): "openai", ("chat", "completions", "parse"): "openai",
    ("chat", "completions", "stream"): "openai",
    ("responses", "create"): "openai", ("responses", "parse"): "openai",
    ("responses", "stream"): "openai",
    ("messages", "create"): "anthropic", ("messages", "stream"): "anthropic",
}
S3_BUCKET_AT = {   # method: (relation, position of Bucket when passed without a name)
    "put_object": ("writes", None), "upload_file": ("writes", 1), "upload_fileobj": ("writes", 1),
    "copy_object": ("writes", None), "copy": ("writes", 1),
    "get_object": ("reads", None), "download_file": ("reads", 0), "download_fileobj": ("reads", 0),
}
# Only calls that really have a batch form. (service, method): (advice, what to watch for)
BATCH = {
    ("dynamodb", "get_item"): (
        "Use batch_get_item, which reads up to 100 keys in one request.",
        "The reply can contain UnprocessedKeys. Those must be asked for again with a wait and a "
        "limit, results come back in any order, and duplicate keys are refused."),
    ("dynamodb", "put_item"): (
        "Use the table's batch_writer(), or batch_write_item with up to 25 items a request.",
        "UnprocessedItems must be sent again (batch_writer does this). Conditions are not supported."),
    ("dynamodb", "delete_item"): (
        "Use the table's batch_writer(), or batch_write_item with up to 25 items a request.",
        "UnprocessedItems must be sent again (batch_writer does this). Conditions are not supported."),
    ("sqs", "send_message"): ("Use send_message_batch, up to 10 messages a request.",
                              "Check the Failed list in the reply; part of a batch can fail."),
    ("sqs", "delete_message"): ("Use delete_message_batch, up to 10 messages a request.",
                                "Check the Failed list in the reply; part of a batch can fail."),
    ("sns", "publish"): ("Use publish_batch, up to 10 messages a request.",
                         "Check the Failed list in the reply; part of a batch can fail."),
    ("s3", "delete_object"): ("Use delete_objects, up to 1,000 keys a request.",
                              "Check the Errors list in the reply; part of a batch can fail."),
    ("ssm", "get_parameter"): ("Use get_parameters, up to 10 names a request.",
                               "Check InvalidParameters in the reply for names that were not found."),
    ("kinesis", "put_record"): ("Use put_records, up to 500 records a request.",
                                "Check FailedRecordCount and send failed records again."),
    ("firehose", "put_record"): ("Use put_record_batch, up to 500 records a request.",
                                 "Check FailedPutCount and send failed records again."),
}
# Calls with a fixed cost shape per item and no batch form. Others are not reported.
SINGLE_ITEM_AWS = {("s3", "get_object"), ("s3", "put_object"), ("s3", "head_object"),
                   ("s3", "copy_object"), ("s3", "upload_file"), ("s3", "download_file"),
                   ("dynamodb", "query"), ("dynamodb", "update_item"), ("lambda", "invoke")}


# ---------- Costs ----------

def assumption(context: Context, key: str, table: dict | None = None) -> float:
    spec = (table or ASSUMPTIONS)[key]
    value = context.assumptions.get(key, spec["value"])
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        value = spec["value"]
    return min(max(value, spec["min"]), spec["max"])


def assumption_rows(context: Context, keys: list[str], table: dict | None = None) -> list[dict]:
    table = table or ASSUMPTIONS
    return [{"name": table[k]["name"], "value": assumption(context, k, table),
             "unit": table[k]["unit"], "editable": True, "key": k} for k in keys]


def price(context: Context, key: str) -> float | None:
    try:
        value = float(context.pricing["prices"][key]["value"])
    except (KeyError, TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


# ---------- One file ----------

def walk_local(roots):
    """Everything below the given nodes, without going into nested functions or classes."""
    stack = list(roots) if isinstance(roots, (list, tuple)) else [roots]
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, SCOPES):
                stack.append(child)


def names_in(node: ast.AST) -> set[str]:
    """Variable names used in an expression. self.x counts as one name, "self.x"."""
    found, selfs = set(), set()
    for item in walk_local(node):
        if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name) \
                and item.value.id in {"self", "cls"}:
            found.add(f"self.{item.attr}")
        elif isinstance(item, ast.Name):
            (selfs if item.id in {"self", "cls"} else found).add(item.id)
    return found


@dataclass(eq=False)
class Function:
    node: ast.AST | None              # None for code outside any function
    name: str
    parent: "Function | None" = None
    owner_class: ast.ClassDef | None = None
    params: dict[str, ast.AST | None] = field(default_factory=dict)      # name -> annotation
    bindings: dict[str, list] = field(default_factory=dict)              # name -> values or None
    calls: list = field(default_factory=list)                            # (Call, loops, in_return)
    loops: list = field(default_factory=list)


@dataclass
class Hit:
    finding: Finding
    node: ast.AST
    function: Function
    info: dict = field(default_factory=dict)


class Module:
    """Names, functions, calls and loops of one parsed file."""

    def __init__(self, path: str, text: str, tree: ast.Module) -> None:
        self.path, self.text, self.tree = path, text, tree
        self.lines = text.split("\n")
        self.alias: dict[str, str] = {}
        self.imports: set[str] = set()
        self.top = Function(None, "<module>")
        self.functions: list[Function] = [self.top]
        self.by_name: dict[str, Function] = {}
        self.methods: dict[tuple, Function] = {}
        self.attributes: dict[tuple, list] = {}      # (class, attribute) -> values
        self.parent: dict[ast.AST, ast.AST] = {}
        self.too_big = False
        self._build()
        self.info: dict[ast.Call, dict] = {}
        for fn in self.functions:
            for call, _, _ in fn.calls:
                found = self.classify(call, fn)
                if found:
                    self.info[call] = found
        self.model_functions = self._reaching({"llm"})
        self.remote_functions = self._reaching({"llm", "http", "aws"})

    # Building ----------------------------------------------------------
    def _bind(self, fn: Function, target: ast.AST, value: ast.AST | None, cls=None) -> None:
        if isinstance(target, ast.Name) and cls is not None and fn.owner_class is not cls:
            self.attributes.setdefault((cls, target.id), []).append(value)     # class body
        elif isinstance(target, ast.Name):
            fn.bindings.setdefault(target.id, []).append(value)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) \
                and target.value.id in {"self", "cls"} and fn.owner_class is not None:
            self.attributes.setdefault((fn.owner_class, target.attr), []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._bind(fn, item, None)
        elif isinstance(target, ast.Starred):
            self._bind(fn, target.value, None)

    def _build(self) -> None:
        stack = [(self.tree, self.top, None, (), "", False)]
        count = 0
        while stack:
            node, fn, cls, loops, prefix, returning = stack.pop()
            count += 1
            if count > MAX_NODES:
                self.too_big = True
                return
            if isinstance(node, ast.Import):
                for item in node.names:
                    local = item.asname or item.name.split(".")[0]
                    self.alias[local] = item.name if item.asname else local
                    self.imports.add(item.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                self.imports.add(node.module.split(".")[0])
                for item in node.names:
                    self.alias[item.asname or item.name] = f"{node.module}.{item.name}"
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    self._bind(fn, target, node.value, cls)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                self._bind(fn, node.target, node.value, cls)
            elif isinstance(node, (ast.AugAssign,) + FORS):
                self._bind(fn, node.target, None)
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                self._bind(fn, node.optional_vars, node.context_expr)
            elif isinstance(node, ast.Call):
                fn.calls.append((node, loops, returning))
            if isinstance(node, LOOPS):
                fn.loops.append(node)

            if isinstance(node, SCOPES[:3]):
                name = getattr(node, "name", "<lambda>")
                inner = Function(node, prefix + name, fn, cls)
                args = node.args
                for arg in args.posonlyargs + args.args + args.kwonlyargs \
                        + [a for a in (args.vararg, args.kwarg) if a]:
                    inner.params[arg.arg] = arg.annotation
                if isinstance(node, FUNCS):
                    self.functions.append(inner)
                    fn.bindings.setdefault(name, []).append(None)
                    if fn is self.top and cls is None:
                        # A name defined twice is ambiguous, so it resolves to nothing.
                        self.by_name[name] = None if name in self.by_name else inner
                    elif cls is not None:
                        self.methods[(cls, name)] = inner
                    outside = node.decorator_list + args.defaults \
                        + [d for d in args.kw_defaults if d]
                    for child in reversed(outside):
                        self.parent[child] = node
                        stack.append((child, fn, cls, loops, prefix, False))
                    for child in reversed(node.body):
                        self.parent[child] = node
                        stack.append((child, inner, cls, (), inner.name + ".", False))
                else:
                    self.functions.append(inner)
                    self.parent[node.body] = node
                    stack.append((node.body, inner, cls, (), inner.name + ".", False))
                continue
            if isinstance(node, ast.ClassDef):
                for child in reversed(list(ast.iter_child_nodes(node))):
                    self.parent[child] = node
                    stack.append((child, fn, node, loops, prefix + node.name + ".", False))
                continue
            children = []
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
                inside = loops
                if isinstance(node, FORS):
                    if child is not node.iter and child is not node.target \
                            and child not in node.orelse:
                        inside = loops + (node,)
                elif isinstance(node, ast.While):
                    if child not in node.orelse:
                        inside = loops + (node,)
                elif isinstance(node, COMPS) and child is not node.generators[0]:
                    inside = loops + (node,)
                back = isinstance(node, ast.Return) if isinstance(node, ast.stmt) \
                    else returning and not isinstance(node, COMPS)
                children.append((child, fn, cls, inside, prefix, back))
            stack.extend(reversed(children))

    # Names -------------------------------------------------------------
    def lookup(self, name: str, fn: Function | None):
        """(kind, value): "param", "value", "many" or "" for the nearest place it is set."""
        while fn is not None:
            if name in fn.params:
                return "param", fn.params[name]
            if name in fn.bindings:
                values = fn.bindings[name]
                return ("value", values[0]) if len(values) == 1 else ("many", values)
            fn = fn.parent
        return "", None

    def dotted(self, node: ast.AST, fn: Function) -> str:
        """Full name with import aliases resolved, or "" when the name is a local variable."""
        parts = []
        while isinstance(node, ast.Attribute) and len(parts) < 12:
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        if node.id in self.alias:
            if self.lookup(node.id, fn)[0]:
                return ""
            parts.append(self.alias[node.id])
        else:
            if self.lookup(node.id, fn)[0]:
                return ""
            parts.append(node.id)
        return ".".join(reversed(parts))

    def kind(self, node: ast.AST | None, fn: Function, depth: int = 0) -> str:
        """What sort of client an expression is, or "" when that is not clear."""
        if node is None or depth > 6:
            return ""
        if isinstance(node, ast.Await):
            return self.kind(node.value, fn, depth + 1)
        if isinstance(node, ast.Name):
            found, value = self.lookup(node.id, fn)
            if found == "param":
                return CONSTRUCTORS.get(self.dotted(value, self.top), "") if value else ""
            if found == "value":
                return self.kind(value, fn, depth + 1)
            if found == "many":
                kinds = {self.kind(v, fn, depth + 1) for v in value[:5]}
                return kinds.pop() if len(kinds) == 1 and len(value) <= 5 else ""
            return {"openai": "openai", "requests": "requests",
                    "httpx": "httpx"}.get(self.alias.get(node.id, ""), "")
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"}:
                values = self.attributes.get((fn.owner_class, node.attr), [])
                kinds = {self.kind(v, fn, depth + 1) for v in values[:5]}
                return kinds.pop() if len(kinds) == 1 and len(values) <= 5 else ""
            return ""
        if not isinstance(node, ast.Call):
            return ""
        name = self.dotted(node.func, fn)
        if name in CONSTRUCTORS:
            return CONSTRUCTORS[name]
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if name in {"boto3.client", "boto3.resource"}:
            attr = name.split(".")[1]            # also "from boto3 import client"
        if attr in {"client", "resource"}:
            if name.startswith("boto3.") or self.kind(node.func.value, fn, depth + 1) == "boto":
                service = node.args[0] if node.args else keyword(node, "service_name")
                if isinstance(service, ast.Constant) and isinstance(service.value, str):
                    return ("aws:" if attr == "client" else "awsres:") + service.value
            return ""
        if attr:
            base = self.kind(node.func.value, fn, depth + 1)
            if base == "awsres:dynamodb" and attr == "Table":
                return "aws:dynamodb"
            if base == "dbconn" and attr == "cursor":
                return "dbcursor"
            if base in {"openai", "anthropic"} and attr in {"with_options", "copy"}:
                return base
            return ""
        if isinstance(node.func, ast.Name):         # helper that builds and returns a client
            helper = self.by_name.get(node.func.id)
            if helper is not None and name == "":
                returns = [n.value for n in walk_local(helper.node.body)
                           if isinstance(n, ast.Return)]
                if len(returns) == 1:
                    return self.kind(returns[0], helper, depth + 1)
        return ""

    # Calls -------------------------------------------------------------
    def classify(self, call: ast.Call, fn: Function) -> dict | None:
        func = call.func
        name = self.dotted(func, fn)
        for lib in ("requests", "httpx"):
            if name.startswith(lib + ".") and (name[len(lib) + 1:] in HTTP_METHODS
                                               or name == "httpx.stream"):
                return {"family": "http", "lib": lib, "method": name.split(".")[-1], "known": True}
        if name == "urllib.request.urlopen":
            return {"family": "http", "lib": "urllib", "method": "urlopen", "known": True}
        if not isinstance(func, ast.Attribute):
            return None
        chain, base = [func.attr], func.value
        while isinstance(base, ast.Attribute) and len(chain) < 3 \
                and base.attr in {"chat", "completions", "responses", "messages"}:
            chain.insert(0, base.attr)
            base = base.value
        lib = LLM_PATHS.get(tuple(chain))
        if lib:
            if isinstance(base, ast.Attribute) and base.attr == "beta":
                base = base.value
            kind = self.kind(base, fn)
            known = kind == lib
            if known or (not kind and (lib in self.imports or chain[0] == "chat")):
                return {"family": "llm", "lib": lib, "api": chain[0],
                        "method": ".".join(chain), "known": known or lib in self.imports}
            return None
        kind = self.kind(func.value, fn)
        method = func.attr
        if kind in {"requests", "httpx"} and (method in HTTP_METHODS or
                                              (kind == "httpx" and method == "stream")):
            return {"family": "http", "lib": kind, "method": method, "known": True, "client": True}
        if method in {"converse", "converse_stream", "invoke_model",
                      "invoke_model_with_response_stream"} \
                and (kind == "aws:bedrock-runtime"
                     or (not kind and keyword(call, "modelId") is not None)):
            return {"family": "llm", "lib": "bedrock", "method": method, "known": bool(kind),
                    "api": "converse" if method.startswith("converse") else "invoke_model"}
        if kind.startswith("aws:"):
            return {"family": "aws", "service": kind[4:], "method": method, "known": True}
        if not kind and method in S3_BUCKET_AT and method != "copy" \
                and keyword(call, "Bucket") is not None and keyword(call, "Key") is not None:
            return {"family": "aws", "service": "s3", "method": method, "known": False}
        if kind in {"dbcursor", "dbconn"} and method == "execute":
            return {"family": "db", "method": method, "known": True}
        return None

    def local_target(self, call: ast.Call, fn: Function) -> Function | None:
        """The function in this same file that a call goes to, when that is clear."""
        func = call.func
        if isinstance(func, ast.Name):
            target = self.by_name.get(func.id)
            scope = fn
            while target is not None and scope is not self.top and scope is not None:
                if func.id in scope.params or func.id in scope.bindings:
                    return None
                scope = scope.parent
            return target if len(self.top.bindings.get(func.id, [])) == 1 else None
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
                and func.value.id in {"self", "cls"}:
            return self.methods.get((fn.owner_class, func.attr))
        return None

    def _reaching(self, families: set[str]) -> set[Function]:
        callers: dict[Function, list] = {}
        reached = []
        for fn in self.functions:
            for call, _, _ in fn.calls:
                if self.info.get(call, {}).get("family") in families:
                    reached.append(fn)
                target = self.local_target(call, fn)
                if target is not None:
                    callers.setdefault(target, []).append(fn)
        seen: set[Function] = set()
        while reached:
            fn = reached.pop()
            if fn not in seen:
                seen.add(fn)
                reached += callers.get(fn, [])
        return seen

    def reaches(self, call: ast.Call, fn: Function, families: set[str], through: set) -> bool:
        return self.info.get(call, {}).get("family") in families \
            or self.local_target(call, fn) in through

    # Text --------------------------------------------------------------
    def line(self, number: int) -> str:
        return redact(self.lines[number - 1]) if 0 < number <= len(self.lines) else ""

    def node_id(self, fn: Function) -> str:
        return f"{self.path}::{fn.name}"


def keyword(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def has_star(call: ast.Call) -> bool:
    return any(k.arg is None for k in call.keywords)


def is_none(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def load_module(path: str, text: str) -> tuple[Module | None, str]:
    """Parse one file. The second value says why it could not be read."""
    if len(text) > MAX_FILE_CHARS:
        return None, "The file is larger than 1 million characters."
    tree, error = parse_python(text)
    if tree is None:
        return None, f"Python could not be parsed ({error})."
    try:
        module = Module(path, text, tree)
    except (RecursionError, MemoryError):
        return None, "The code is nested too deeply."
    return (None, "The file has too many parts to check.") if module.too_big else (module, "")


# ---------- Loops ----------

def loop_body(loop: ast.AST) -> list:
    return loop.body if isinstance(loop, FORS + (ast.While,)) else [loop]


def spread(module: Module, fn: Function, loop: ast.AST, seeds: set[str], sources=None) -> set[str]:
    """Names in the loop whose value comes from the seeds or from a source call."""
    marked = set(seeds)

    def dirty(value: ast.AST | None) -> bool:
        if value is None:
            return False
        if names_in(value) & marked:
            return True
        return sources is not None and any(isinstance(n, ast.Call) and sources(n)
                                           for n in walk_local(value))

    steps = []
    for node in walk_local(loop_body(loop)):
        if isinstance(node, ast.Assign):
            steps += [(t, node.value) for t in node.targets]
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr)):
            steps.append((node.target, node.value))
        elif isinstance(node, FORS + (ast.comprehension,)):
            steps.append((node.target, node.iter))
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            steps.append((node.optional_vars, node.context_expr))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in {"append", "extend", "add", "update"}:
            steps += [(node.func.value, a) for a in node.args]
    steps.sort(key=lambda s: getattr(s[0], "lineno", 0))
    for _ in range(8):
        before = len(marked)
        for target, value in steps:
            new = names_in(target)
            if not new <= marked and dirty(value):
                marked |= new
        if len(marked) == before:
            break
    return marked


def counters(module: Module, fn: Function, loop: ast.While) -> tuple[set[str], set[str]]:
    """(names counted up or down in the loop, collections that grow in the loop)"""
    counted, grown = set(), set()
    for node in walk_local(loop.body):
        if isinstance(node, ast.AugAssign):
            counted |= names_in(node.target)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.BinOp) \
                and isinstance(node.value.op, (ast.Add, ast.Sub)):
            for target in node.targets:
                counted |= names_in(target) & names_in(node.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in {"append", "extend", "add"}:
            grown |= names_in(node.func.value)
    return counted, grown


CLOCKS = {"time.time", "time.monotonic", "time.perf_counter", "datetime.datetime.now",
          "datetime.datetime.utcnow", "datetime.now", "datetime.utcnow"}
ORDER = (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Eq, ast.NotEq)


def judge_test(module: Module, fn: Function, test: ast.AST, stops_when: bool,
               marked: set[str], count: tuple[set, set], depth: int = 0) -> str:
    """What decides a loop test: "limit", "model", "unknown" or "none" (always true)."""
    if depth > 20:
        return "unknown"
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return judge_test(module, fn, test.operand, not stops_when, marked, count, depth + 1)
    if isinstance(test, ast.BoolOp):
        parts = {judge_test(module, fn, v, stops_when, marked, count, depth + 1)
                 for v in test.values}
        either_is_enough = isinstance(test.op, ast.Or) == stops_when
        ranking = ("limit", "unknown", "model", "none") if either_is_enough \
            else ("none", "model", "unknown", "limit")
        return next(r for r in ranking if r in parts)
    if isinstance(test, ast.Constant):
        return "none"
    counted, grown = count
    if isinstance(test, ast.Compare) and all(isinstance(op, ORDER) for op in test.ops):
        for node in walk_local(test):
            if isinstance(node, ast.Call):
                if module.dotted(node.func, fn) in CLOCKS:
                    return "limit"
                if isinstance(node.func, ast.Name) and node.func.id == "len" and node.args \
                        and names_in(node.args[0]) & grown:
                    return "limit"
        for side in [test.left, *test.comparators]:
            if isinstance(side, (ast.Name, ast.Attribute, ast.BinOp)) and names_in(side) & counted:
                return "limit"
    elif isinstance(test, (ast.Name, ast.Attribute)) and names_in(test) & counted:
        return "limit"
    return "model" if names_in(test) & marked else "unknown"


def loop_exits(loop: ast.While) -> list[tuple[ast.stmt, tuple, bool]]:
    """(statement, tests around it, inside an except block) for each way out of the loop."""
    found = []
    stack = [(s, (), False, False) for s in loop.body]
    while stack:
        node, tests, handler, inner = stack.pop()
        if isinstance(node, SCOPES):
            continue
        if isinstance(node, (ast.Return, ast.Raise)) or (isinstance(node, ast.Break) and not inner):
            found.append((node, tests, handler))
        elif isinstance(node, ast.If):
            stack += [(s, tests + (node.test,), handler, inner) for s in node.body + node.orelse]
        elif isinstance(node, ast.Match):
            stack += [(s, tests + (node.subject,), handler, inner)
                      for c in node.cases for s in c.body]
        elif isinstance(node, (ast.Try, ast.TryStar)):
            stack += [(s, tests, handler, inner) for s in node.body + node.orelse + node.finalbody]
            stack += [(s, tests, True, inner) for h in node.handlers for s in h.body]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            stack += [(s, tests, handler, inner) for s in node.body]
        elif isinstance(node, FORS + (ast.While,)):
            around = tests + ((node.test,) if isinstance(node, ast.While) else (node.iter,))
            stack += [(s, around, handler, True) for s in node.body]
            stack += [(s, tests, handler, inner) for s in node.orelse]
    return found


def always_true(test: ast.AST) -> bool:
    return isinstance(test, ast.Constant) and bool(test.value)


def judge_loop(module: Module, fn: Function, loop: ast.While, marked: set[str]) -> str:
    count = counters(module, fn, loop)
    results = {judge_test(module, fn, loop.test, False, marked, count)}
    for _, tests, handler in loop_exits(loop):
        if handler:
            continue
        if not tests:
            return "limit"             # leaves in the first round
        parts = {judge_test(module, fn, t, True, marked, count) for t in tests}
        results.add(next(r for r in ("limit", "unknown", "model", "none") if r in parts))
    return next(r for r in ("limit", "unknown", "model", "none") if r in results)


# ---------- Rules ----------

class Checker:
    def __init__(self, module: Module, context: Context) -> None:
        self.m, self.context = module, context
        self.hits: list[Hit] = []
        self.unclear: list[dict] = []

    def add(self, fn: Function, node: ast.AST, ordinal: int, rule: str, area: str, title: str,
            severity: str, confidence: str, why: str, remediation: str, trade_off: str,
            mistake: str, more: list[int] = (), cost: CostModel | None = None, **info) -> None:
        # The ordinal counts all similar code in the function, not only findings, so fixing one
        # place does not rename the next one.
        subject = self.m.node_id(fn) + (f" #{ordinal}" if ordinal > 1 else "")
        if is_test_path(self.m.path):
            severity = "low"
            why += " Lowered to low because the file is in a test location."
        lines = list(dict.fromkeys([node.lineno, *more]))
        evidence = [Evidence(self.m.path, n, self.m.line(n)) for n in lines]
        self.hits.append(Hit(Finding("code_efficiency", rule, area, title, severity, confidence,
                                     subject, evidence, why, remediation, trade_off, mistake, cost),
                             node, fn, info))

    def cannot_tell(self, node: ast.AST, why: str) -> None:
        self.unclear.append({"what": f"{self.m.path}:{node.lineno}", "why": why})

    def run(self) -> None:
        for fn in self.m.functions:
            seen = {"http": 0, "llm": 0, "remote": 0}
            for call, loops, returning in fn.calls:
                info = self.m.info.get(call)
                if not info:
                    if self.m.dotted(call.func, fn) in {"httpx.Client", "httpx.AsyncClient"}:
                        seen["http"] += 1
                        self.httpx_none(fn, call, seen["http"])
                    continue
                seen["remote"] += 1
                if info["family"] == "http":
                    seen["http"] += 1
                    self.timeout(fn, call, info, seen["http"])
                elif info["family"] == "llm":
                    seen["llm"] += 1
                    self.output_cap(fn, call, info, seen["llm"])
                if loops and not returning:
                    self.per_item(fn, call, loops, info, seen["remote"])
            for number, loop in enumerate(fn.loops, 1):
                if isinstance(loop, ast.While):
                    if not self.retry(fn, loop, number):
                        self.model_loop(fn, loop, number)
        self.hits.sort(key=lambda h: (h.node.lineno, h.finding.rule, h.finding.subject))

    # Timeouts ----------------------------------------------------------
    def httpx_none(self, fn: Function, call: ast.Call, ordinal: int) -> None:
        value = keyword(call, "timeout")
        if is_none(value):
            self.add(fn, call, ordinal, "REL-NO-TIMEOUT", "reliability",
                     "Web calls have their time limit switched off", "medium", "medium",
                     "httpx normally stops waiting after a few seconds. timeout=None removes that "
                     "limit, so a service that never answers can hold this code until something "
                     "else stops it. While it waits, paid compute can keep running.",
                     "Set a time limit that fits the service. If this is on purpose for a long "
                     "stream, set separate limits for connecting and reading.",
                     "A limit that is too short makes slow but healthy calls fail.",
                     "no_timeout", replace=value)

    def timeout(self, fn: Function, call: ast.Call, info: dict, ordinal: int) -> None:
        value = keyword(call, "timeout")
        if info["lib"] == "httpx":
            self.httpx_none(fn, call, ordinal)
            return
        if value is not None and not is_none(value):
            return
        if value is None and has_star(call):
            self.cannot_tell(call, "Extra arguments are passed with **, so the time limit "
                                   "cannot be seen.")
            return
        if info["lib"] == "urllib":
            if len(call.args) > 2 or any(isinstance(a, ast.Starred) for a in call.args) \
                    or "setdefaulttimeout" in self.m.text:
                return
            what = "urlopen waits without a limit unless one is given or set for the whole program."
        else:
            if info.get("client") and ".mount(" in self.m.text:
                self.cannot_tell(call, "The session has a custom adapter, which may set a time limit.")
                return
            what = "The requests library has no time limit of its own."
        self.add(fn, call, ordinal, "REL-NO-TIMEOUT", "reliability",
                 "Web call can wait without a time limit", "medium", "high",
                 what + " If the other side stops answering, this code can wait until something "
                 "else stops it. While it waits, paid compute can keep running.",
                 "Pass timeout= with a number of seconds that fits the service, and decide what "
                 "happens when it is reached.",
                 "A limit that is too short makes slow but healthy calls fail.",
                 "no_timeout", replace=value)

    # Model output ------------------------------------------------------
    def output_cap(self, fn: Function, call: ast.Call, info: dict, ordinal: int) -> None:
        lib, api = info["lib"], info["api"]
        if lib == "anthropic":
            return                       # max_tokens is required there; without it the call fails
        if api == "invoke_model":
            self.cannot_tell(call, "The answer limit for invoke_model is inside the request body "
                                   "and depends on the model.")
            return
        replace = inside = None
        if api == "converse":
            parameter = "maxTokens"
            config = keyword(call, "inferenceConfig")
            if config is not None:
                if not isinstance(config, ast.Dict) or any(k is None for k in config.keys):
                    self.cannot_tell(call, "inferenceConfig is built elsewhere, so the answer "
                                           "limit cannot be seen.")
                    return
                if any(not isinstance(k, ast.Constant) or k.value == "maxTokens"
                       for k in config.keys):
                    return
                inside = config
        else:
            parameter = "max_output_tokens" if api == "responses" else "max_completion_tokens"
            for name in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
                value = keyword(call, name)
                if value is not None:
                    if not is_none(value):
                        return
                    replace = value
        if has_star(call) or keyword(call, "extra_body") is not None:
            self.cannot_tell(call, "Extra arguments are passed on, so the answer limit cannot be seen.")
            return
        self.add(fn, call, ordinal, "COST-LLM-NO-OUTPUT-CAP", "cost",
                 "Model call has no limit on answer length", "medium",
                 "high" if info["known"] else "medium",
                 "No answer limit is set in this call, so only the model's own maximum applies. "
                 "Output tokens usually cost several times more than input tokens, so a few long "
                 "answers can outweigh many normal ones.",
                 f"Set {parameter} to a little above the longest answer you need, and handle "
                 "answers that are cut off.",
                 "A limit that is too low cuts answers off. For reasoning models the limit can "
                 "also cover hidden reasoning tokens, so it needs more room.",
                 "llm_no_output_cap", cost=self.cap_cost(),
                 parameter=parameter, replace=replace, inside=inside, sure=info["known"])

    def cap_cost(self) -> CostModel | None:
        rate = price(self.context, "llm_output_million_tokens")
        if rate is None:
            return None
        keys = ["llm_calls_per_month", "llm_long_answer_percent",
                "llm_long_answer_tokens", "llm_typical_answer_tokens"]
        calls, share, long, normal = (assumption(self.context, k) for k in keys)
        extra = max(long - normal, 0)
        month = calls * share / 100 * extra * rate / 1_000_000
        return CostModel(
            f"What if {share:g}% of {calls:,.0f} model calls a month gave a long answer of "
            f"{long:,.0f} tokens instead of {normal:,.0f}? This is an example, not a forecast.",
            [round(month, 4)] * 12, assumption_rows(self.context, keys),
            ["llm_output_million_tokens"],
            f"{calls:,.0f} calls x {share:g}% x {extra:,.0f} extra tokens x "
            f"${rate:g} per million = ${month:,.2f} a month")

    # One call per item -------------------------------------------------
    def per_item(self, fn: Function, call: ast.Call, loops: tuple, info: dict, ordinal: int) -> None:
        if info["family"] == "llm" and self.is_conversation(call, loops):
            return                                # each turn needs the answer before it
        loop = self.item_loop(fn, call, loops)
        if loop is None:
            return
        family = info["family"]
        confidence, severity = "medium", "low"
        watch = "Running several calls at once can hit rate limits and makes errors harder to handle."
        if family == "aws":
            key = (info["service"], info["method"])
            advice = BATCH.get(key)
            if key[0] == "dynamodb" and keyword(call, "ConditionExpression") is not None:
                advice = None
            if advice:
                remediation, watch = advice
                severity, confidence = "medium", "high"
                title = f"{info['method']} is called once per item"
            elif key in SINGLE_ITEM_AWS:
                title = f"{info['method']} is called once per item"
                remediation = ("Kelinix knows no batch form of this call. If the list can be long, skip "
                               "items that have not changed or run a small, fixed number at once.")
                confidence = "low"
            else:
                return
        elif family == "llm":
            title = "A model is called once per item"
            remediation = ("Check that every item needs its own call. If answers can wait, see whether "
                           "your provider has a cheaper batch service. Limit how many items one run "
                           "may send.")
            watch = "Putting several items in one prompt can lower answer quality."
        elif family == "db":
            query = call.args[0] if call.args else None
            words = ""
            if isinstance(query, ast.JoinedStr) and query.values:
                query = query.values[0]
            if isinstance(query, ast.Constant) and isinstance(query.value, str):
                words = query.value.lstrip()[:12].lower()
            if not words.startswith(("select", "insert", "update", "delete")):
                return
            severity, title = "medium", "A database query runs once per item"
            remediation = ("Ask for all rows in one query, for example with a list of ids or a join. "
                           "For writes, use your driver's bulk method.") \
                if words.startswith("select") else \
                "Use your database driver's bulk method so many rows go in one request."
            watch = "Very long lists may need to be split into parts, and one bad row can fail a whole batch."
        else:
            title = "A web call is made once per item"
            remediation = ("Check whether the service accepts several items in one request; Kelinix "
                           "cannot see that. Otherwise reuse one session, or run a small, fixed "
                           "number of calls at once.")
        if isinstance(loop, FORS) and self.leaves_early(loop):
            confidence = "low"
        self.add(fn, call, ordinal, "PERF-CALL-IN-LOOP", "performance", title, severity, confidence,
                 "Each item waits for its own round trip, so the total time grows with the number "
                 "of items. Small test data hides this. The number of items cannot be seen in the code.",
                 remediation, watch, "call_in_loop", more=[loop.lineno], family=family)

    @staticmethod
    def is_conversation(call: ast.Call, loops: tuple) -> bool:
        """The list of messages grows with each answer, so the calls cannot be joined."""
        messages = keyword(call, "messages") or keyword(call, "input")
        name = messages.id if isinstance(messages, ast.Name) else ""
        return bool(name) and any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr in {"append", "extend"} and isinstance(n.func.value, ast.Name)
            and n.func.value.id == name for n in walk_local(loops[-1]))

    @staticmethod
    def leaves_early(loop: ast.AST) -> bool:
        return any(isinstance(n, (ast.Break, ast.Return)) for n in walk_local(loop.body))

    def item_loop(self, fn: Function, call: ast.Call, loops: tuple) -> ast.AST | None:
        """The nearest loop whose items the call depends on, if more items mean more calls."""
        used = names_in(call)
        for loop in reversed(loops):
            if isinstance(loop, ast.While):
                continue
            pairs = [(loop.target, loop.iter)] if isinstance(loop, FORS) \
                else [(g.target, g.iter) for g in loop.generators]
            marked = spread(self.m, fn, loop, set().union(*(names_in(t) for t, _ in pairs)))
            if not used & marked:
                continue
            source = pairs[0][1]
            if self.is_event_records(source, fn) or self.is_small(source, fn):
                return None
            if isinstance(loop, COMPS) and isinstance(fn.node, ast.AsyncFunctionDef) \
                    and not isinstance(self.m.parent.get(call), ast.Await):
                return None                      # tasks collected to run together
            return loop
        return None

    def resolve(self, node: ast.AST, fn: Function) -> ast.AST | None:
        if isinstance(node, ast.Name):
            found, value = self.m.lookup(node.id, fn)
            return value if found == "value" else None
        return node

    def is_event_records(self, node: ast.AST, fn: Function) -> bool:
        node = self.resolve(node, fn)
        if node is None:
            return False
        return any(isinstance(n, ast.Constant) and n.value == "Records" for n in walk_local(node))

    def is_small(self, node: ast.AST, fn: Function) -> bool:
        node = self.resolve(node, fn)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return len(node.elts) <= 10 and not any(isinstance(e, ast.Starred) for e in node.elts)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "range":
            numbers = [a.value for a in node.args if isinstance(a, ast.Constant)
                       and isinstance(a.value, int)]
            return len(numbers) == len(node.args) and bool(numbers) and max(numbers) <= 10
        return False

    # Retries -----------------------------------------------------------
    def retry(self, fn: Function, loop: ast.While, ordinal: int) -> bool:
        if not always_true(loop.test):
            return False
        for position, block in enumerate(loop.body):
            if not isinstance(block, ast.Try):
                continue
            after = loop.body[position + 1:]
            attempts = [n for n in walk_local(block.body) if isinstance(n, ast.Call)
                        and self.m.reaches(n, fn, {"http", "aws", "llm"}, self.m.remote_functions)]
            if not attempts:
                continue
            tail_leaves = any(isinstance(s, (ast.Return, ast.Break, ast.Raise)) for s in after)
            again = [h for h in block.handlers if not self.handler_leaves(h)
                     and (not tail_leaves or isinstance(h.body[-1], ast.Continue))]
            exits = [e for e in loop_exits(loop) if not e[2]]
            if not again or not exits:
                continue                # a service loop that is meant to run forever
            counted = counters(self.m, fn, loop)
            # Any other way out that we cannot explain may be a limit, so leave it alone.
            model = spread(self.m, fn, loop, set(), lambda c: c in attempts)
            verdicts = [judge_test(self.m, fn, t, True, model, counted)
                        for _, tests, _ in exits for t in tests]
            # "if too_late: give_up()" also counts, even when give_up() is a function we cannot read.
            verdicts += [judge_test(self.m, fn, n.test, True, set(), counted) for h in again
                         for n in walk_local(h.body) if isinstance(n, ast.If)
                         and judge_test(self.m, fn, n.test, True, set(), counted) == "limit"]
            if "limit" in verdicts or "unknown" in verdicts:
                return False
            waits = any(isinstance(n, ast.Call) and self.m.dotted(n.func, fn) in
                        {"time.sleep", "asyncio.sleep"} for n in walk_local(loop.body))
            self.add(fn, loop, ordinal, "REL-UNBOUNDED-RETRY", "reliability",
                     "Failed call is tried again without a limit",
                     "medium" if waits else "high", "high",
                     ("It waits between tries, but there is no limit on the number of tries. "
                      if waits else "There is no limit on the number of tries and no wait between them. ")
                     + "If the other side stays down, this can repeat until something else stops it. "
                     "Each try can cost compute time, calls and log lines.",
                     "Stop after a small number of tries, wait longer after each one, and let the "
                     "last error be seen.",
                     "Work that would have succeeded after many tries will now fail and needs handling. "
                     "Repeating a call that creates or changes something can do the work twice.",
                     "unbounded_retry", more=[again[0].lineno, again[0].body[-1].lineno],
                     block=block)
            return True
        return False

    @staticmethod
    def handler_leaves(handler: ast.ExceptHandler) -> bool:
        return any(isinstance(n, (ast.Raise, ast.Return, ast.Break)) for n in walk_local(handler.body)) \
            or any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr in {"exit", "_exit", "abort"} for n in walk_local(handler.body))

    # Model loops -------------------------------------------------------
    def model_loop(self, fn: Function, loop: ast.While, ordinal: int) -> None:
        def source(call: ast.Call) -> bool:
            return self.m.reaches(call, fn, {"llm"}, self.m.model_functions)

        calls = [n for n in walk_local(loop.body) if isinstance(n, ast.Call) and source(n)]
        if not calls:
            return
        calls.sort(key=lambda c: (c.lineno, c.col_offset))
        verdict = judge_loop(self.m, fn, loop, spread(self.m, fn, loop, set(), source))
        if verdict == "unknown":
            asks = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                       and n.func.id == "input" for n in walk_local(loop.body))
            if not asks:
                self.cannot_tell(loop, "This loop calls a model. Kelinix cannot tell whether "
                                       "something else limits it.")
        if verdict != "model":
            return
        self.add(fn, loop, ordinal, "COST-LLM-UNBOUNDED-LOOP", "cost",
                 "Model decides when the loop ends, with no limit on rounds", "high", "high",
                 "The loop ends only when the model's answer looks right. If that never happens, it keeps "
                 "making paid calls until something else, such as a function timeout, stops it.",
                 "Count the rounds, stop at a fixed number, and report clearly that no finished "
                 "answer was reached.",
                 "Some runs that would have finished late will now stop with an error.",
                 "llm_unbounded_loop", more=[calls[0].lineno], cost=self.loop_cost())

    def loop_cost(self) -> CostModel | None:
        rate_in = price(self.context, "llm_input_million_tokens")
        rate_out = price(self.context, "llm_output_million_tokens")
        if rate_in is None or rate_out is None:
            return None
        keys = ["llm_stuck_runs_per_month", "llm_extra_rounds",
                "llm_input_tokens_per_call", "llm_typical_answer_tokens"]
        runs, rounds, tokens_in, tokens_out = (assumption(self.context, k) for k in keys)
        one = (tokens_in * rate_in + tokens_out * rate_out) / 1_000_000
        month = runs * rounds * one
        return CostModel(
            f"What if {runs:,.0f} runs a month each made {rounds:,.0f} extra model calls before "
            "someone stopped them? The loop has no ceiling of its own, so the real number could be "
            "lower or much higher.",
            [round(month, 4)] * 12, assumption_rows(self.context, keys),
            ["llm_input_million_tokens", "llm_output_million_tokens"],
            f"{runs:,.0f} runs x {rounds:,.0f} rounds x ({tokens_in:,.0f} input tokens x ${rate_in:g} + "
            f"{tokens_out:,.0f} output tokens x ${rate_out:g}) per million = ${month:,.2f} a month",
            unbounded=True)


def check_file(path: str, text: str, context: Context) -> tuple[list[Hit], list[dict], Module | None]:
    """Findings with their syntax nodes, unclear places, and the parsed file. Used by fixes_code."""
    module, error = load_module(path, text)
    if module is None:
        return [], [{"what": path, "why": error}], None
    checker = Checker(module, context)
    checker.run()
    return checker.hits, checker.unclear, module


# ---------- Map ----------

def bucket_target(module: Module, node: ast.AST | None, fn: Function, depth: int = 0) -> str | None:
    """"env:NAME" or "name:<bucket>", or None when the code does not say."""
    if node is None or depth > 5:
        return None
    if isinstance(node, ast.Constant):
        return f"name:{node.value}" if isinstance(node.value, str) and node.value else None
    if isinstance(node, ast.Name):
        found, value = module.lookup(node.id, fn)
        return bucket_target(module, value, fn, depth + 1) if found == "value" else None
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
            and node.value.id in {"self", "cls"}:
        values = module.attributes.get((fn.owner_class, node.attr), [])
        return bucket_target(module, values[0], fn, depth + 1) if len(values) == 1 else None
    key = None
    if isinstance(node, ast.Subscript) and module.dotted(node.value, fn) == "os.environ":
        key = node.slice
    elif isinstance(node, ast.Call) and node.args \
            and module.dotted(node.func, fn) in {"os.environ.get", "os.getenv"}:
        key = node.args[0]
    if isinstance(key, ast.Constant) and isinstance(key.value, str):
        return f"env:{key.value}"
    return None


def map_file(module: Module) -> tuple[list[Node], list[Edge]]:
    path = module.path
    nodes: dict[str, Node] = {}
    edges: dict[tuple, Edge] = {}
    for fn in module.functions:
        if fn is not module.top and isinstance(fn.node, FUNCS):
            nodes[module.node_id(fn)] = Node(module.node_id(fn), "function", "python_function",
                                             path, fn.node.lineno)

    def link(fn: Function, target: str, relation: str, line: int, node_type: str = "") -> None:
        while fn.node is not None and isinstance(fn.node, ast.Lambda):
            fn = fn.parent                       # a lambda belongs to the function around it
        source = module.node_id(fn)
        nodes.setdefault(source, Node(source, "function", "python_function", path, 1))
        if node_type:
            nodes.setdefault(target, Node(target, "external", node_type, path, line))
        edges.setdefault((source, target, relation), Edge(source, target, relation, path, line))

    def store(fn: Function, bucket: ast.AST | None, relation: str, line: int) -> None:
        target = bucket_target(module, bucket, fn)
        if target:
            link(fn, target, relation, line,
                 "env_var" if target.startswith("env:") else "bucket_name")

    for fn in module.functions:
        for call, _, _ in fn.calls:
            local = module.local_target(call, fn)
            if local is not None:
                link(fn, module.node_id(local), "calls", call.lineno)
            info = module.info.get(call)
            if not info:
                continue
            if info["family"] == "llm":
                link(fn, "external:llm_api", "calls", call.lineno, "llm_api")
            elif info["family"] == "http":
                link(fn, "external:http", "calls", call.lineno, "http")
            elif info["family"] == "aws" and info["service"] == "s3" \
                    and info["method"] in S3_BUCKET_AT:
                relation, position = S3_BUCKET_AT[info["method"]]
                bucket = keyword(call, "Bucket")
                if bucket is None and position is not None and len(call.args) > position \
                        and not any(isinstance(a, ast.Starred) for a in call.args):
                    bucket = call.args[position]
                store(fn, bucket, relation, call.lineno)
                origin = keyword(call, "CopySource") or (
                    call.args[0] if info["method"] == "copy" and call.args else None)
                if isinstance(origin, ast.Dict):
                    for key, value in zip(origin.keys, origin.values):
                        if isinstance(key, ast.Constant) and key.value == "Bucket":
                            store(fn, value, "reads", call.lineno)
    return list(nodes.values()), list(edges.values())


# ---------- Agent ----------

class CodeEfficiency:
    name = "code_efficiency"
    role = "Finds slow or costly Python patterns and adds code to the project map."
    needs = ("python",)

    def run(self, context: Context) -> Contribution:
        result = Contribution()
        files = 0
        nodes: dict[str, Node] = {}
        for path in sorted(context.files):
            if not path.endswith(".py"):
                continue
            files += 1
            try:
                hits, unclear, module = check_file(path, context.files[path], context)
                found_nodes, found_edges = map_file(module) if module else ([], [])
            except Exception as err:             # one hostile file must not stop the others
                result.not_checked.append({"what": path, "why": f"The file could not be "
                                           f"checked ({type(err).__name__})."})
                continue
            result.findings += [h.finding for h in hits]
            result.not_checked += unclear
            for hit in hits:
                if hit.info.get("family") == "aws":
                    line = hit.node.lineno
                    found_nodes.append(Node("external:aws_api", "external", "aws_api", path, line))
                    edge = Edge(module.node_id(hit.function), "external:aws_api", "calls", path, line)
                    if not any(e.source == edge.source and e.target == edge.target
                               for e in found_edges):
                        found_edges.append(edge)
            for node in found_nodes:
                nodes.setdefault(node.id, node)
            result.edges += found_edges
        result.nodes = list(nodes.values())
        if files:
            result.notes.append(f"Read {files} Python file{'s' if files != 1 else ''} and found "
                                f"{len(result.findings)} candidate"
                                f"{'s' if len(result.findings) != 1 else ''}.")
        result.not_checked.append({
            "what": "Speed and cost of the running program",
            "why": "The code is read, not run. Loops through other files, functions that call "
                   "themselves, and code in other languages are not followed."})
        return result


AGENT = CodeEfficiency()
