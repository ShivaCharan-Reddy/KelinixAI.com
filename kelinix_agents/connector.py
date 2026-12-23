"""Connector: joins the Terraform map and the Python map to find loops neither shows alone.

A loop is: a bucket starts a function, the function (or something it calls) writes to a
bucket, and following those steps leads back to the first bucket.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

from kelinix.rules import parse_python, redact

from .contracts import Context, Contribution, CostModel, Edge, Evidence, Finding

MAX_HOPS = 4                # buckets in one loop
MAX_CALLS = 2000            # functions followed from one handler
YES, NO, UNKNOWN = "yes", "no", "cannot tell"
LOOP_DETECTION = ("AWS Lambda has its own loop detection. It may stop a chain after about 16 "
                  "runs, but only for supported services and SDK versions.")


@dataclass(frozen=True)
class Written:
    """What is known about the name of a written object. None means unknown."""
    whole: str | None = None
    start: str | None = None
    end: str | None = None


@dataclass
class Step:
    """One hop: files arriving in `source` start `function`, which writes into `target`."""
    source: str
    target: str
    function: str
    write: Edge
    evidence: list[Evidence]


def written_key(text: str, line: int) -> Written:
    """Read the object name from the write call on this line, as far as it is written out."""
    tree, _ = parse_python(text)
    if tree is None:
        return Written()
    try:
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line
                 and isinstance(n.func, ast.Attribute)]
        for call in calls:
            key = next((k.value for k in call.keywords if k.arg == "Key"), None)
            # upload_file(file, bucket, key) and upload_fileobj(file, bucket, key)
            if key is None and call.func.attr in {"upload_file", "upload_fileobj"} \
                    and len(call.args) >= 3:
                key = call.args[2]
            if key is not None:
                return _known_ends(key, 0)
    except RecursionError:
        pass
    return Written()


def _known_ends(node: ast.AST, depth: int) -> Written:
    if depth > 50:
        return Written()
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return Written(node.value, node.value, node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _known_ends(node.left, depth + 1), _known_ends(node.right, depth + 1)
        if left.whole is not None and right.whole is not None:
            return Written(*[left.whole + right.whole] * 3)
        return Written(None, left.start, right.end)
    if isinstance(node, ast.JoinedStr) and node.values:
        first, last = node.values[0], node.values[-1]
        return Written(None, first.value if isinstance(first, ast.Constant) else None,
                       last.value if isinstance(last, ast.Constant) else None)
    return Written()


def filter_passes(prefix: str, suffix: str, key: Written) -> str:
    """Would an object with this name start the function again?"""
    answers = []
    for want, known, test in ((prefix, key.start, str.startswith), (suffix, key.end, str.endswith)):
        if not want:
            answers.append(YES)
        elif known is None:
            answers.append(UNKNOWN)
        elif test(known, want):
            answers.append(YES)
        elif key.whole is None and test(want, known):
            answers.append(UNKNOWN)               # the unknown part could complete the match
        else:
            answers.append(NO)
    return NO if NO in answers else UNKNOWN if UNKNOWN in answers else YES


class Connector:
    name = "connector"
    role = "Joins infrastructure and code, for example a function that starts itself."
    needs = ("terraform+python+graph",)

    def run(self, context: Context) -> Contribution:
        result = Contribution()
        from .hcl import scope_for
        from .mapper import node_ids
        scope = scope_for(context)
        self._ids = node_ids(scope)
        steps = self._steps(context, scope, result)
        loops = self._loops(context, scope, steps, result)
        for loop in loops:
            result.findings.append(self._finding(context, loop))
        result.notes.append(
            f"Followed {len(steps)} path{'s' * (len(steps) != 1)} from a bucket through a function "
            f"to a bucket. {len(loops)} led back to the start.")
        return result

    def _id(self, block) -> str:
        """The name the map uses for a resource."""
        return self._ids.get((block.path.rpartition("/")[0], block.address), block.address)

    # Building the hops ---------------------------------------------------
    def _steps(self, context: Context, scope, result: Contribution) -> list[Step]:
        edges = context.graph.edges
        calls: dict[str, list[Edge]] = {}
        writes: dict[str, list[Edge]] = {}
        env: dict[str, list[Edge]] = {}
        for e in edges:
            if e.relation == "calls":
                calls.setdefault(e.source, []).append(e)
            elif e.relation == "writes":
                writes.setdefault(e.source, []).append(e)
            elif e.relation == "references" and "#env:" in e.source:
                env.setdefault(e.source, []).append(e)
        buckets = {self._id(b): b for b in scope.resources("aws_s3_bucket")}
        functions = {self._id(b): b for b in scope.resources("aws_lambda_function")}
        steps = []
        others = sorted({e.source for e in edges if e.relation == "triggers"
                         and e.source not in buckets and e.target in functions})
        if others:
            result.not_checked.append(
                {"what": "Loops through " + ", ".join(others[:5]),
                 "why": "Only loops through S3 buckets are followed so far."})
        for trigger in edges:
            if trigger.relation != "triggers" or trigger.source not in buckets \
                    or trigger.target not in functions:
                continue
            block = functions[trigger.target]
            handler, problem = self._handler(context, scope, block)
            if problem:
                result.not_checked.append({"what": f"Whether {trigger.target} starts itself",
                                           "why": problem})
                continue
            value = block.attrs["handler"]
            start = [self._line(context, trigger.path, trigger.line, "config"),
                     self._line(context, block.path, value.line, "config")]
            for path, write in self._reachable_writes(handler, calls, writes):
                target, link, problem = self._bucket(context, scope, block, buckets, env, write)
                if problem:
                    result.not_checked.append(
                        {"what": f"Where {write.source} writes (line {write.line})",
                         "why": problem})
                if target is None:
                    continue
                evidence = start + [self._line(context, e.path, e.line, "code") for e in path] \
                    + [self._line(context, write.path, write.line, "code")] + link
                steps.append(Step(trigger.source, target, trigger.target, write, evidence))
        return steps

    @staticmethod
    def _line(context: Context, path: str, line: int, kind: str) -> Evidence:
        lines = context.files.get(path, "").split("\n")
        text = lines[line - 1] if 0 < line <= len(lines) else ""
        return Evidence(path, line, redact(text), kind)

    @staticmethod
    def _handler(context: Context, scope, block) -> tuple[str, str]:
        got = scope.resolve(block, "handler")
        if got.state != "known" or not isinstance(got.value, str) or "." not in got.value:
            return "", "The handler name is not a plain value in these files."
        module, _, function = got.value.rpartition(".")
        tail = module.replace(".", "/") + ".py"
        matches = [n.id for n in context.graph.nodes.values() if n.kind == "function"
                   and (n.path == tail or n.path.endswith("/" + tail))
                   and n.id == f"{n.path}::{function}"]
        if len(matches) == 1:
            return matches[0], ""
        if not matches:
            return "", f"No Python function matching {got.value} was found in the files."
        return "", (f"{len(matches)} files could be the handler {got.value}. "
                    "Kelinix cannot tell which one is deployed.")

    @staticmethod
    def _reachable_writes(handler: str, calls: dict, writes: dict):
        """Every write reached from the handler, with the calls that lead to it."""
        queue, seen, found = [(handler, [])], {handler}, []
        while queue and len(seen) < MAX_CALLS:
            function, path = queue.pop(0)
            found += [(path, w) for w in writes.get(function, [])]
            for call in calls.get(function, []):
                if call.target not in seen:
                    seen.add(call.target)
                    queue.append((call.target, [*path, call]))
        return found

    def _bucket(self, context, scope, block, buckets, env, write):
        """(bucket address or None, evidence for the link, problem)."""
        if write.target.startswith("env:"):
            name = write.target[4:]
            links = env.get(f"{self._id(block)}#env:{name}", [])
            hits = [e for e in links if e.target in buckets]
            if len(hits) == 1:
                return hits[0].target, [self._line(context, hits[0].path, hits[0].line,
                                                   "config")], ""
            value = None
            for part in block.all("environment"):
                items = part.attrs["variables"].items if "variables" in part.attrs else None
                value = (items or {}).get(name, value)
            if value is not None and isinstance(value.literal, str):
                known = self._named(scope, buckets, value.literal)
                return known, [self._line(context, block.path, value.line, "config")], ""
            if links:                            # points at something that is not a bucket
                return None, [], ""
            return None, [], (f"The setting {name} of {block.address} does not lead to a bucket "
                              "in these files.")
        if write.target.startswith("name:"):
            return self._named(scope, buckets, write.target[5:]), [], ""
        return (write.target, [], "") if write.target in buckets else (None, [], "")

    @staticmethod
    def _named(scope, buckets, name: str) -> str | None:
        hits = [a for a, b in buckets.items() if scope.resolve(b, "bucket").value == name]
        return hits[0] if len(hits) == 1 else None

    def _filter(self, context: Context, scope, write: Edge, bucket_id: str, function: str):
        """Does a file written by `write` pass the notification that starts this function?

        Returns (yes, no or cannot tell; the filter lines that were compared).
        """
        key = written_key(context.files.get(write.path, ""), write.line)
        answers = []
        for resource in scope.resources("aws_s3_bucket_notification"):
            bucket = scope.points_to(resource, "bucket")
            if bucket is None or self._id(bucket) != bucket_id:
                continue
            for part in resource.all("lambda_function"):
                here = resource.path.rpartition("/")[0]
                refs = scope.refs(part.attrs.get("lambda_function_arn"), here)
                if function not in {self._ids.get((here, r)) for r in refs}:
                    continue
                shown, words, unknown = [], [], False
                for name in ("filter_prefix", "filter_suffix"):
                    got = scope.follow(part.attrs[name], here) \
                        if name in part.attrs else None
                    if got is None or got.state == "absent":
                        words.append("")
                        continue
                    shown.append(self._line(context, resource.path, part.attrs[name].line,
                                            "config"))
                    if got.state != "known" or not isinstance(got.value, str):
                        unknown = True
                        words.append("")
                    else:
                        words.append(got.value)
                answer = filter_passes(words[0], words[1], key)
                if unknown and answer != NO:
                    answer = UNKNOWN
                events = part.get("events")
                if isinstance(events, list) and not any(
                        isinstance(x, str) and x.startswith("s3:ObjectCreated") for x in events):
                    answer = NO
                answers.append((answer, shown))
        for wanted in (YES, UNKNOWN, NO):
            for answer, shown in answers:
                if answer == wanted:
                    return answer, shown
        return YES, []                       # the map has the trigger but no filter was found

    # Following them ------------------------------------------------------
    def _loops(self, context: Context, scope, steps: list[Step],
               result: Contribution) -> list[tuple[list[Step], list[Evidence]]]:
        by_source: dict[str, list[Step]] = {}
        for step in steps:
            by_source.setdefault(step.source, []).append(step)
        answers: dict[tuple, tuple[str, list[Evidence]]] = {}

        def passes(step: Step, following: Step) -> tuple[str, list[Evidence]]:
            key = (step.write, following.source, following.function)
            if key not in answers:
                answers[key] = self._filter(context, scope, *key)
            return answers[key]

        circles: list[list[Step]] = []
        stack = [[step] for step in reversed(steps)]
        while stack and len(circles) < 500:
            path = stack.pop()
            if path[-1].target == path[0].source:
                circles.append(path)
            elif len(path) < MAX_HOPS:
                known = {s.source for s in path}
                stack += [[*path, s] for s in by_source.get(path[-1].target, [])
                          if s.source not in known]

        loops, seen, open_questions = [], set(), {}
        for path in circles:
            hops = [passes(s, path[(i + 1) % len(path)]) for i, s in enumerate(path)]
            key = frozenset((s.source, s.function) for s in path)
            verdicts = {h[0] for h in hops}
            if verdicts == {YES}:
                if key not in seen:
                    seen.add(key)
                    loops.append((path, [e for h in hops for e in h[1]]))
            elif NO in verdicts:
                result.notes.append(f"{path[0].function} writes to a bucket that starts it, but the "
                                    "notification filter or event type keeps those files out.")
            else:
                open_questions[key] = path[0].function
        for key, function in open_questions.items():
            if key not in seen:
                result.not_checked.append({
                    "what": f"Whether {function} starts itself",
                    "why": "It writes to the bucket that starts it. The notification has a filter, "
                           "and the written file name is not fully known from the code, so Kelinix "
                           "cannot tell."})
        result.notes[:] = list(dict.fromkeys(result.notes))
        return loops[:50]

    # Describing them -----------------------------------------------------
    def _finding(self, context: Context, found: tuple[list[Step], list[Evidence]]) -> Finding:
        loop, filters = found
        evidence: list[Evidence] = []
        for item in [e for step in loop for e in step.evidence] + filters:
            if item not in evidence:
                evidence.append(item)
        first = loop[0]
        names = [s.function for s in loop]
        if len(loop) == 1:
            title = "Function writes to the bucket that starts it"
            what = (f"New files in {first.source} start {first.function}, and the function writes "
                    "a new file to the same bucket. Each run can start another run.")
        else:
            title = "Functions start each other in a circle"
            route = ", then ".join(f"{s.source} starts {s.function}" for s in loop)
            what = (f"{route}, which writes back to {first.source}. Each round can start another "
                    "round.")
        return Finding(
            agent=self.name, rule="LOOP-TRIGGER", area="cost", title=title, severity="high",
            confidence="high", subject=" -> ".join([first.source, *names]), evidence=evidence[:20],
            why=f"{what} {LOOP_DETECTION} Do not rely on it as the only protection.",
            remediation=("Choose one: write results to a separate bucket, or keep incoming files "
                         "and results under different prefixes and limit the notification to the "
                         "incoming prefix. Until then, a low concurrency limit slows the "
                         "loop but does not end it."),
            trade_off=("Anything that reads the results must look in the new place. Kelinix does "
                       "not draft this change, because it depends on who reads the results."),
            mistake_id="recursive_trigger", cost=self._cost(context, loop))

    def _cost(self, context: Context, loop: list[Step]) -> CostModel | None:
        from . import costs
        from .hcl import scope_for
        try:
            scope = scope_for(context)
            memory, stated = 128.0, False
            for block in scope.resources("aws_lambda_function"):
                if self._id(block) == loop[0].function:
                    got = scope.number(block, "memory_size")
                    if got.state == "known" and 128 <= got.value <= 10_240:
                        memory, stated = float(got.value), True
                    elif got.state != "absent":
                        return None
            runs = costs.assume(context, "loop_runs_per_hour")
            seconds = costs.assume(context, "loop_seconds_per_run")
            unit = (costs.price(context, "lambda_request_million") / 1e6
                    + memory / 1024 * seconds * costs.price(context, "lambda_gb_second")
                    + costs.price(context, "s3_put_1000") / 1000)
            monthly = costs.runaway(runs, unit)
        except (KeyError, AttributeError, TypeError):
            return None
        return CostModel(
            summary=(f"If the loop kept going at {runs:,.0f} extra runs an hour, function time and "
                     f"uploads would add about {costs.money(monthly[0])} a month. The rate is an "
                     "assumption, not a measurement. "
                     "Growing storage and any model calls inside the loop would come on top. "
                     + LOOP_DETECTION + " If it does, the cost is far lower."),
            monthly=monthly,
            assumptions=[costs.assumption(context, "loop_runs_per_hour"),
                         costs.assumption(context, "loop_seconds_per_run"),
                         costs.fact("Function memory", memory,
                                    "MB, from the Terraform file" if stated else
                                    "MB, the AWS default", "lambda_memory"),
                         costs.month_fact()],
            price_keys=["lambda_request_million", "lambda_gb_second", "s3_put_1000"],
            formula="runs an hour x hours in a month x (request + memory in GB x seconds x GB-second "
                    "price + one upload)",
            unbounded=True)


AGENT = Connector()
