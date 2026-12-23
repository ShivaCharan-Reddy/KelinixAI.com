"""Finds Python work that is done again and again when once would do.

Only four patterns are reported, each with a documented or measured reason. Style advice with
mixed evidence, such as avoiding += on text in loops, is left out on purpose.
"""
from __future__ import annotations

import ast

from . import code_efficiency as code
from .contracts import Contribution, Context, Evidence, Finding
from .token_optimizer import MUTATORS, is_handler, literal_read, reader_path

LIST_MAKERS = {"list", "sorted"}
TEXT_LISTS = {"split", "splitlines", "readlines"}


class Reader:
    def __init__(self, module: code.Module) -> None:
        self.m = module
        self.findings: list[Finding] = []
        self.count: dict[tuple, int] = {}

    def add(self, fn, rule, title, severity, confidence, lines, why, remedy, trade_off,
            mistake) -> None:
        key = (rule, fn.name)
        self.count[key] = self.count.get(key, 0) + 1
        number = self.count[key]
        if code.is_test_path(self.m.path):
            severity, why = "low", why + " Lowered to low because the file is in a test location."
        self.findings.append(Finding(
            "code_optimizer", rule, "performance", title, severity, confidence,
            self.m.node_id(fn) + (f" #{number}" if number > 1 else ""),
            [Evidence(self.m.path, n, self.m.line(n)) for n in dict.fromkeys(lines)],
            why, remedy, trade_off, mistake))

    def run(self) -> None:
        for fn in self.m.functions:
            for call, loops, _ in fn.calls:
                self.setup(fn, call, loops)
                self.read_again(fn, call, loops)
            body = fn.node.body if fn.node is not None else \
                [n for n in self.m.tree.body if not isinstance(n, code.SCOPES)]
            for node in code.walk_local(body):
                if isinstance(node, code.LOOPS):
                    self.rows(fn, node)
                if isinstance(node, ast.Compare):
                    self.lookup(fn, node)
        self.findings.sort(key=lambda f: (f.evidence[0].line, f.rule, f.subject))

    def loops_around(self, node: ast.AST, fn: code.Function) -> list:
        """Loops whose repeated part contains this node, nearest first."""
        found = []
        child, parent = node, self.m.parent.get(node)
        while parent is not None and parent is not fn.node:
            if isinstance(parent, code.FORS) and child is not parent.iter \
                    and child not in parent.orelse:
                found.append(parent)
            elif isinstance(parent, ast.While) and child not in parent.orelse:
                found.append(parent)
            elif isinstance(parent, code.COMPS) and not (
                    child is parent.generators[0] and node in ast.walk(parent.generators[0].iter)):
                found.append(parent)
            child, parent = parent, self.m.parent.get(parent)
        return found

    def setup(self, fn, call, loops) -> None:
        name = self.m.dotted(call.func, fn)
        if name not in code.CONSTRUCTORS and name not in {"boto3.client", "boto3.resource"}:
            return
        where = self.loops_around(call, fn)
        # A client built from the loop's own values, such as one per region, may be needed.
        if where:
            changing = set()
            for node in code.walk_local(where[0]):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    changing.add(node.id)
            if code.names_in(call) & changing:
                return
        elif not is_handler(fn):
            return
        self.add(fn, "PERF-CLIENT-PER-CALL", "A client is set up again for every call", "medium",
                 "high", [call.lineno, *([where[0].lineno] if where else [])],
                 "Setting up a client loads settings and opens new connections. Here that is repeated "
                 + ("in each round of a loop." if where else "each time the function is started.")
                 + " In AWS Lambda that time is billed.",
                 "Create the client once, outside the " + ("loop" if where else "handler")
                 + ", and reuse it.",
                 "A reused client keeps its settings. Do not keep one user's data or login in it.",
                 "client_setup")

    def read_again(self, fn, call, loops) -> None:
        inside = self.loops_around(call, fn)
        path, lines = "", [call.lineno]
        target = self.m.local_target(call, fn)
        if target is not None and target.node is not None and not target.node.decorator_list:
            path = reader_path(self.m, target)
            lines.append(target.node.lineno)
        elif self.m.dotted(call.func, fn) == "open":
            path = literal_read(call, self.m, fn)
        if not path or not (inside or is_handler(fn)):
            return
        self.add(fn, "PERF-REPEATED-READ", "The same file is read again every time", "low", "high",
                 lines, f"\"{path}\" has a fixed name, and is opened again "
                 + ("in each round of a loop." if inside else "each time the function is started."),
                 "Read it once and keep the text. For a small local file the gain is tiny, often "
                 "hundredths of a millisecond, so do this only in busy code.",
                 "A change to the file is not noticed until the program starts again.",
                 "repeated_read")

    def rows(self, fn, loop) -> None:
        sources = [g.iter for g in loop.generators] if isinstance(loop, code.COMPS) \
            else [getattr(loop, "iter", None)]
        for source in sources:
            if isinstance(source, ast.Call) and isinstance(source.func, ast.Attribute) \
                    and source.func.attr == "iterrows" and "pandas" in self.m.imports:
                self.add(fn, "PERF-ROW-LOOP", "A table is worked through row by row", "medium",
                         "high", [source.lineno],
                         "iterrows builds a new object for each row. The pandas guide calls row by row "
                         "work generally slow, and says itertuples is a lot faster.",
                         "Use column operations where you can. If you need a loop, use itertuples.",
                         "itertuples gives fields by name (row.price, not row[\"price\"]). Test the "
                         "results.", "row_loop")

    def lookup(self, fn, node: ast.Compare) -> None:
        if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.In, ast.NotIn)) \
                or not isinstance(node.comparators[0], ast.Name):
            return
        name = node.comparators[0].id
        state, value = self.m.lookup(name, fn)
        loops = self.loops_around(node, fn)
        if state != "value" or not loops or not self._is_list(value):
            return
        outer = loops[-1]
        for item in ast.walk(outer):                 # rebuilt or changed inside the loop
            if isinstance(item, ast.Name) and item.id == name and isinstance(item.ctx, ast.Store):
                return
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) \
                    and isinstance(item.func.value, ast.Name) and item.func.value.id == name \
                    and item.func.attr in MUTATORS:
                return
        self.add(fn, "PERF-LIST-LOOKUP", "A list is searched from the start in every round", "medium",
                 "medium", [node.lineno, value.lineno],
                 f"`in {name}` compares items one by one until it finds a match. With a long list "
                 "inside a loop, the work grows with both sizes multiplied.",
                 f"Build a set from `{name}` once, before the loop, and look in that.",
                 "Items must be hashable, so not lists or dictionaries. A set uses extra memory and has "
                 "no order. For short lists it makes no real difference.", "list_lookup")

    @staticmethod
    def _is_list(value: ast.AST | None) -> bool:
        if isinstance(value, ast.ListComp):
            return True
        return isinstance(value, ast.Call) and (
            (isinstance(value.func, ast.Name) and value.func.id in LIST_MAKERS)
            or (isinstance(value.func, ast.Attribute) and value.func.attr in TEXT_LISTS))


class CodeOptimizer:
    name = "code_optimizer"
    role = "Finds Python work that is repeated when once would do."
    needs = ("python",)

    def run(self, context: Context) -> Contribution:
        result = Contribution()
        for path in sorted(p for p in context.files if p.endswith(".py")):
            try:
                module, _ = code.load_module(path, context.files[path])
                if module is None:
                    continue                         # code_efficiency already reports why
                reader = Reader(module)
                reader.run()
            except Exception as err:                 # one hostile file must not stop the others
                result.not_checked.append({"what": path, "why": f"Repeated work could not be checked "
                                           f"({type(err).__name__})."})
                continue
            result.findings += reader.findings
        result.notes.append(f"Found {len(result.findings)} place"
                            f"{'s' * (len(result.findings) != 1)} where work is repeated.")
        result.not_checked.append({
            "what": "Which code is really slow",
            "why": "Only a profiler on real data shows that. Kelinix points at patterns."})
        return result


AGENT = CodeOptimizer()
