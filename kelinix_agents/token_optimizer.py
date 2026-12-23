"""Finds tokens that are paid for more than once, or not needed, and plans the layers to fix it.

Text inside one prompt is the prompt_optimizer's job. This agent looks at how calls are made:
what is sent again, what could be reused, and whether anyone measures it. Nothing is sent to a
model, so token counts are estimates (4 characters each) and answer quality is never judged.
"""
from __future__ import annotations

import ast
from pathlib import PurePosixPath

from . import code_efficiency as code
from . import prompt_optimizer as prompts
from .contracts import Contribution, CostModel, Context, Evidence, Finding

CACHE_MINIMUM = 512              # smallest documented minimum; many models need 1,024 or more
CACHE_READ = 0.1                 # documented general rate; some models are cheaper
CACHE_WRITE = 1.25               # documented five-minute write
BATCH_RATE = 0.5                 # documented batch price
OUTPUT_LIMIT = 1_000             # the example limit used by the output-cap draft
MUTATORS = {"append", "extend", "insert"}
TRIMMERS = {"pop", "clear", "remove", "popleft"}

ASSUMPTIONS: dict[str, dict] = {
    **{k: code.ASSUMPTIONS[k] for k in ("llm_calls_per_month", "llm_typical_answer_tokens",
                                        "llm_long_answer_tokens", "llm_long_answer_percent")},
    "token_turns": {"name": "Model calls in one conversation", "value": 20, "unit": "calls",
                    "min": 1, "max": 10_000},
    "token_per_turn": {"name": "Tokens each call adds to the history", "value": 500,
                       "unit": "tokens", "min": 0, "max": 200_000},
    "token_turns_kept": {"name": "Recent calls worth keeping in full", "value": 6,
                         "unit": "calls", "min": 0, "max": 10_000},
    "token_new_text": {"name": "New text in one call", "value": 500, "unit": "tokens",
                       "min": 0, "max": 2_000_000},
    "token_cache_hit_percent": {"name": "Calls that arrive while the cache is warm", "value": 70,
                                "unit": "percent", "min": 0, "max": 100},
    "token_batch_percent": {"name": "Calls that can wait up to a day", "value": 0,
                            "unit": "percent", "min": 0, "max": 100},
    "token_small_model_percent": {"name": "Calls a smaller model handles well enough",
                                  "value": 0, "unit": "percent", "min": 0, "max": 100},
    "token_small_model_price": {"name": "Smaller model's price against the current one",
                                "value": 33, "unit": "percent", "min": 0, "max": 100},
}


def assume(context: Context, key: str) -> float:
    return code.assumption(context, key, ASSUMPTIONS)


# ---------- Reading calls ----------

def is_handler(fn: code.Function) -> bool:
    """A function shaped like an AWS Lambda entry point: handler(event, context)."""
    return list(fn.params)[:2] == ["event", "context"] and "handler" in fn.name


def literal_read(node: ast.AST, module: code.Module, fn: code.Function) -> str:
    """The path in open("x").read(), Path("x").read_text() or open("x") itself, else ""."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr in {"read", "read_text"}:
        node = node.func.value
    if not isinstance(node, ast.Call) or not node.args:
        return ""
    name = module.dotted(node.func, fn)
    mode = node.args[1] if len(node.args) > 1 else code.keyword(node, "mode")
    if name == "open" and mode is not None \
            and not (isinstance(mode, ast.Constant) and mode.value in ("r", "rt", "rb")):
        return ""
    path = node.args[0]
    if name in {"open", "pathlib.Path"} and isinstance(path, ast.Constant) \
            and isinstance(path.value, str):
        return path.value
    return ""


def reader_path(module: code.Module, fn: code.Function) -> str:
    """The one fixed file a function without inputs returns the text of, else ""."""
    node = fn.node
    if not isinstance(node, ast.FunctionDef) or fn.params:
        return ""
    returns = [n.value for n in code.walk_local(node.body) if isinstance(n, ast.Return)]
    if len(returns) != 1 or not isinstance(returns[0], ast.Call) \
            or not isinstance(returns[0].func, ast.Attribute):
        return ""
    direct = literal_read(returns[0], module, fn)
    if direct:
        return direct
    if returns[0].func.attr != "read" or not isinstance(returns[0].func.value, ast.Name):
        return ""
    handle = returns[0].func.value.id        # with open("x") as handle: return handle.read()
    for item in code.walk_local(node.body):
        if isinstance(item, ast.With):
            for part in item.items:
                if isinstance(part.optional_vars, ast.Name) and part.optional_vars.id == handle:
                    return literal_read(part.context_expr, module, fn)
    return ""


def project_file(files: dict[str, str], wanted: str) -> str:
    """The project file a relative path means, if only one fits."""
    parts = PurePosixPath(wanted.replace("\\", "/")).parts
    hits = [p for p in files if parts and PurePosixPath(p).parts[-len(parts):] == parts]
    return hits[0] if len(hits) == 1 else ""


def fixed_text(module: code.Module, node: ast.AST | None, fn: code.Function,
               files: dict[str, str], depth: int = 0) -> str:
    """Text that is the same in every call, or "" when that is not clear."""
    if node is None or depth > 5:
        return ""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ""
    if isinstance(node, ast.Name):
        state, value = module.lookup(node.id, fn)
        return fixed_text(module, value, fn, files, depth + 1) if state == "value" else ""
    path = literal_read(node, module, fn)
    if not path and isinstance(node, ast.Call):
        target = module.local_target(node, fn)
        path = reader_path(module, target) if target is not None else ""
    found = project_file(files, path) if path else ""
    return files[found] if found and not prompts.PLACEHOLDER.search(files[found]) else ""


def messages_of(call: ast.Call) -> ast.AST | None:
    return code.keyword(call, "messages") or code.keyword(call, "input")


def every_call(module: code.Module):
    for fn in module.functions:
        ordinal = 0
        for call, loops, _ in fn.calls:
            info = module.info.get(call)
            if info and info["family"] == "llm":
                ordinal += 1
                yield fn, call, loops, info, ordinal


def list_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
            and node.value.id == "self":
        return f"self.{node.attr}"
    return ""


def touches(root, name: str, resets_count: bool = True) -> dict[str, list[int]]:
    """Lines where a list grows, shrinks or is replaced. A reset to [] can be left out."""
    found: dict[str, list[int]] = {"grows": [], "shrinks": [], "set": []}
    for node in code.walk_local(root):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and list_name(node.func.value) == name:
            if node.func.attr in MUTATORS:
                found["grows"].append(node.lineno)
            elif node.func.attr in TRIMMERS:
                found["shrinks"].append(node.lineno)
        elif isinstance(node, ast.AugAssign) and list_name(node.target) == name:
            found["grows"].append(node.lineno)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if list_name(target) == name:
                    if resets_count or not (isinstance(node.value, ast.List)
                                            and not node.value.elts):
                        found["set"].append(node.lineno)
                elif isinstance(target, ast.Subscript) and list_name(target.value) == name:
                    found["shrinks"].append(node.lineno)
        elif isinstance(node, ast.Delete):
            if any(isinstance(t, ast.Subscript) and list_name(t.value) == name
                   for t in node.targets):
                found["shrinks"].append(node.lineno)
    return found


def few_rounds(loop: ast.AST) -> bool:
    """for _ in range(5): small and fixed, so growth is limited."""
    call = getattr(loop, "iter", None)
    return isinstance(call, ast.Call) and isinstance(call.func, ast.Name) \
        and call.func.id == "range" and len(call.args) == 1 \
        and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, int) \
        and call.args[0].value <= 5


def changing_names(loop: ast.AST) -> set[str]:
    """Names that can differ from one round of a loop to the next."""
    names: set[str] = set()
    for node in code.walk_local(loop):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            names |= code.names_in(node.func.value)
    return names


# ---------- Findings ----------

class Reader:
    def __init__(self, module: code.Module, context: Context) -> None:
        self.m, self.context = module, context
        self.findings: list[Finding] = []

    def add(self, fn, ordinal, rule, title, severity, confidence, lines, why, remedy, trade_off,
            mistake, cost=None) -> None:
        subject = self.m.node_id(fn) + (f" #{ordinal}" if ordinal > 1 else "")
        if code.is_test_path(self.m.path):
            severity, why = "low", why + " Lowered to low because the file is in a test location."
        evidence = [Evidence(self.m.path, n, self.m.line(n)) for n in dict.fromkeys(lines)]
        self.findings.append(Finding("token_optimizer", rule, "cost", title, severity, confidence,
                                     subject, evidence, why, remedy, trade_off, mistake, cost))

    def run(self) -> None:
        for fn, call, loops, info, ordinal in every_call(self.m):
            self.history(fn, call, loops, ordinal)
            self.same_call(fn, call, loops, ordinal)
            self.indent(fn, call, ordinal)
            self.whole_input(fn, call, ordinal)
            self.no_cache(fn, call, info, ordinal)

    def history(self, fn, call, loops, ordinal) -> None:
        name = list_name(messages_of(call))
        if not name:
            return
        if name.startswith("self."):
            if fn.owner_class is None:
                return
            methods = [n for n in fn.owner_class.body if isinstance(n, code.FUNCS)]
            others = [m for m in methods if m.name != "__init__"]
            seen = touches([s for m in others for s in m.body], name, resets_count=False)
            passed = any(isinstance(n, ast.Call) and n is not call
                         and any(list_name(a) == name for a in n.args)
                         for m in others for n in code.walk_local(m.body))
        else:
            # The widest loop in which the list is not started again.
            outer, seen = None, {}
            for loop in loops:
                if isinstance(loop, (ast.While, *code.FORS)):
                    seen = touches(loop.body, name)
                    if not seen["set"]:
                        outer = loop
                        break
            if outer is None or few_rounds(outer):
                return
            passed = any(isinstance(n, ast.Call) and n is not call
                         and any(list_name(a) == name for a in n.args)
                         and self.m.dotted(n.func, fn) not in {"len", "print"}
                         for n in code.walk_local(outer.body))
        if not seen["grows"] or seen["shrinks"] or seen["set"]:
            return
        self.add(fn, ordinal, "TOKEN-HISTORY-GROWS", "The whole history is sent again on every call",
                 "high", "medium" if passed else "high", [call.lineno, *seen["grows"][:3]],
                 f"`{name}` only gets longer, and all of it is sent each time. Every message is paid "
                 "for again on each later call, so a conversation twice as long costs about four "
                 "times as much input."
                 + (" The list is also given to another function, which might shorten it."
                    if passed else ""),
                 "Keep the instructions and the most recent messages. Replace older ones with a "
                 "short summary, and drop old tool results that can be fetched again. Set a limit "
                 "in tokens, not only in messages.",
                 "The model forgets what is removed. A summary costs a call of its own and can lose "
                 "facts. Changing old messages also makes a prompt cache start again.",
                 "history_growth", history_cost(self.context))

    def same_call(self, fn, call, loops, ordinal) -> None:
        loop = next((x for x in reversed(loops) if not isinstance(x, ast.While)), None)
        if loop is None:
            return
        parts = [*call.args, *(k.value for k in call.keywords)]
        if any(k.arg is None for k in call.keywords) or not parts:
            return
        if any(isinstance(n, (ast.Call, ast.Attribute, ast.Await))
               for part in parts for n in code.walk_local(part)):
            return                                # a call or attribute may return something new
        used = set().union(*(code.names_in(part) for part in parts))
        if used & changing_names(loop):
            return
        self.add(fn, ordinal, "TOKEN-SAME-CALL", "The same model call is repeated in a loop",
                 "medium", "medium", [call.lineno, getattr(loop, "lineno", call.lineno)],
                 "Nothing in this call changes from one round to the next, so the same tokens are "
                 "paid for each time.",
                 "Move the call in front of the loop and reuse the answer, unless you want several "
                 "different answers on purpose.",
                 "One answer replaces several. Code that compares or votes on answers needs them all.",
                 "repeated_model_call")

    def indent(self, fn, call, ordinal) -> None:
        for dump in self.indented(fn, call):
            self.add(fn, ordinal, "TOKEN-JSON-INDENT", "Data is sent to the model with extra spaces",
                     "low", "high", [dump.lineno],
                     "json.dumps with indent adds line breaks and spaces. People find that easier "
                     "to read, but they add input tokens. How many depends on the data.",
                     "Leave out indent for text that goes to a model, and send only the fields the "
                     "task needs.",
                     "Prompts in your logs are harder to read. Check your answers, because layout can "
                     "affect some models.", "verbose_payload")
            return

    def indented(self, fn, call):
        queue = [(k.value, 0) for k in call.keywords] + [(a, 0) for a in call.args]
        while queue:
            root, depth = queue.pop()
            for node in code.walk_local(root):
                if isinstance(node, ast.Call) and self.m.dotted(node.func, fn) == "json.dumps":
                    value = code.keyword(node, "indent")
                    if isinstance(value, ast.Constant) and value.value not in (None, False):
                        yield node
                elif isinstance(node, ast.Name) and depth < 2:
                    state, value = self.m.lookup(node.id, fn)
                    if state == "value" and value is not None:
                        queue.append((value, depth + 1))

    def whole_input(self, fn, call, ordinal) -> None:
        body = fn.node.body if fn.node is not None else self.m.tree.body
        for part in [*call.args, *(k.value for k in call.keywords)]:
            for node in code.walk_local(part):
                if not isinstance(node, ast.Name):
                    continue
                state, value = self.m.lookup(node.id, fn)
                if state != "value" or not isinstance(value, ast.Call) \
                        or not isinstance(value.func, ast.Attribute) \
                        or value.func.attr not in {"read", "read_text"} \
                        or literal_read(value, self.m, fn):
                    continue
                parent = self.m.parent.get(node)
                measured = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                               and n.func.id == "len" and node.id in code.names_in(n)
                               for n in code.walk_local(body))
                if measured or (isinstance(parent, ast.Subscript) and parent.value is node):
                    continue
                self.add(fn, ordinal, "TOKEN-WHOLE-INPUT", "A whole file goes to the model, whatever "
                         "its size", "medium", "medium", [call.lineno, value.lineno],
                         f"`{node.id}` holds a complete file and no length check was found in this "
                         "function. One very large file costs as much as many normal ones, and can "
                         "exceed the model's limit.",
                         "Check the length first. Send only the parts the task needs, or split long "
                         "files and join the results.",
                         "Leaving text out can remove the part that holds the answer.",
                         "unbounded_input")
                return

    def no_cache(self, fn, call, info, ordinal) -> None:
        if info["lib"] != "anthropic" or info["api"] != "messages" or code.has_star(call) \
                or code.keyword(call, "cache_control") is not None:
            return
        value = code.keyword(call, "system")
        text = fixed_text(self.m, value, fn, self.context.files)
        size = prompts.tokens(len(text))
        if size < CACHE_MINIMUM or "cache_control" in (ast.get_source_segment(self.m.text, call) or ""):
            return
        self.add(fn, ordinal, "TOKEN-CACHE-NOT-SET", "Fixed instructions are paid for in full each time",
                 "medium", "medium", [value.lineno],
                 f"These instructions are an estimated {size:,} tokens and are the same in every "
                 "call. No cache marker is set. With one, repeated calls within a few minutes read "
                 "them at a fraction of the input price.",
                 "Mark the fixed instructions with cache_control and keep changing text after them. "
                 "Then check cache_read_input_tokens in the replies.",
                 f"Writing the cache costs {CACHE_WRITE:g} times normal input, so rare calls cost more, "
                 "not less. Each model has a minimum length, from 512 to 4,096 tokens. Below it "
                 "nothing is cached.", "uncached_prefix", cache_cost(self.context, size))


def money(value: float) -> str:
    return f"${value:,.2f}"


def rows(context: Context, *keys: str) -> list[dict]:
    return code.assumption_rows(context, list(keys), ASSUMPTIONS)


def average_history(context: Context, limit: float | None = None) -> float:
    """Average old tokens in one call, over a conversation. limit = most recent calls kept."""
    turns, size = int(assume(context, "token_turns")), assume(context, "token_per_turn")
    if limit is None or limit >= turns:
        return size * (turns - 1) / 2
    limit = int(limit)
    # Call number n carries n - 1 earlier calls, but never more than the limit.
    total = limit * (limit + 1) / 2 + max(turns - 1 - limit, 0) * limit
    return size * total / turns


def history_cost(context: Context) -> CostModel | None:
    rate = code.price(context, "llm_input_million_tokens")
    if rate is None:
        return None
    calls = assume(context, "llm_calls_per_month")
    kept = assume(context, "token_turns_kept")
    extra = average_history(context) - average_history(context, kept)
    month = calls * extra * rate / 1_000_000
    return CostModel(
        f"The part of the history beyond the last {kept:g} calls. An average call resends an "
        f"estimated {extra:,.0f} tokens of it. A summary in its place would use some of this again.",
        [round(month, 4)] * 12,
        rows(context, "llm_calls_per_month", "token_turns", "token_per_turn", "token_turns_kept"),
        ["llm_input_million_tokens"],
        f"{calls:,.0f} calls x {extra:,.0f} tokens x ${rate:g} per million = {money(month)} a month")


def cached_share(context: Context) -> float:
    hit = assume(context, "token_cache_hit_percent") / 100
    return hit * CACHE_READ + (1 - hit) * CACHE_WRITE


def cache_cost(context: Context, size: int) -> CostModel | None:
    rate = code.price(context, "llm_input_million_tokens")
    if rate is None:
        return None
    calls, share = assume(context, "llm_calls_per_month"), cached_share(context)
    month = calls * size * rate / 1_000_000 * (1 - share)
    keys = ("llm_calls_per_month", "token_cache_hit_percent")
    if month <= 0:
        return CostModel("With this few warm calls a cache would cost more than it saves, so no extra "
                         "cost is counted.", [0.0] * 12, rows(context, *keys),
                         ["llm_input_million_tokens"], "Cache writes outweigh cache reads")
    return CostModel(
        f"The difference between full price and an average of {share:.0%} of it with a cache.",
        [round(month, 4)] * 12, rows(context, *keys), ["llm_input_million_tokens"],
        f"{calls:,.0f} calls x {size:,} estimated tokens x ${rate:g} per million x (1 - {share:.3f}) "
        f"= {money(month)} a month")


# ---------- The plan ----------

def token_plan(context: Context, findings: list[Finding], drafts: list) -> dict | None:
    """What one average call costs, and what each layer would change, applied in order.

    Later layers work on what is left, so the steps cannot be added up in another order.
    """
    calls, longest = [], ""
    for path in sorted(context.files):
        if not path.endswith(".py"):
            continue
        module, _ = code.load_module(path, context.files[path])
        if module is None:
            continue
        for fn, call, loops, info, _ in every_call(module):
            fixed = max((fixed_text(module, node, scope, context.files)
                         for node, scope in prompts.system_values(module)
                         if scope is fn and call.lineno <= node.lineno <= call.end_lineno),
                        key=len, default="")
            longest = max(longest, fixed, key=len)
            cap = next((k.arg for k in call.keywords if k.arg in {
                "max_tokens", "max_completion_tokens", "max_output_tokens"}), "")
            calls.append({"path": path, "line": call.lineno, "function": fn.name,
                          "provider": info["lib"], "fixed_tokens": prompts.tokens(len(fixed)),
                          "output_limit": True if cap else None if code.has_star(call) else False,
                          "in_loop": bool(loops)})
    rate_in = code.price(context, "llm_input_million_tokens")
    rate_out = code.price(context, "llm_output_million_tokens")
    if not calls or rate_in is None or rate_out is None:
        return None
    rules = {f.rule for f in findings}
    per_month = assume(context, "llm_calls_per_month")
    fixed = float(max(c["fixed_tokens"] for c in calls))
    history = average_history(context) if "TOKEN-HISTORY-GROWS" in rules else 0.0
    new_text = assume(context, "token_new_text")
    typical, long = (assume(context, k) for k in ("llm_typical_answer_tokens",
                                                  "llm_long_answer_tokens"))
    share_long = assume(context, "llm_long_answer_percent") / 100
    uncapped = "COST-LLM-NO-OUTPUT-CAP" in rules
    output = typical + share_long * max(long - typical, 0) if uncapped else typical
    # What the steps change. price_* are shares of the full price.
    state = {"fixed": fixed, "history": history, "new": new_text, "output": output,
             "fixed_price": 1.0, "price": 1.0}

    def month() -> float:
        spent = (state["fixed"] * state["fixed_price"] + state["history"] + state["new"]) * rate_in \
            + state["output"] * rate_out
        return per_month * spent * state["price"] / 1_000_000

    start = month()
    steps: list[dict] = []

    def step(key: str, name: str, basis: str, why: str, trade_off: str, **change) -> None:
        before = month()
        state.update(change)
        steps.append({"id": key, "name": name, "basis": basis, "why": why, "trade_off": trade_off,
                      "before": round(before, 2), "after": round(month(), 2)})

    repeats = "TOKEN-SAME-CALL" in rules
    step("fewer_calls", "Make fewer calls", "found" if repeats else "not_found",
         "A repeated call was found. Its size is not counted here, because the number of rounds is "
         "not in the files." if repeats else "No repeated identical call was found. Kelinix cannot "
         "see calls that ordinary code could replace, or answers that could be stored.",
         "Stored answers can be out of date.")
    saved = sum(max(prompts.tokens(len(removed)) - prompts.tokens(len(added)), 0)
                for removed, added in drafts if removed and removed in longest)
    step("prompt_text", "Tidy the instructions", "found" if saved else "not_found",
         f"A draft removes an estimated {saved:,} tokens of repeated or filler text." if saved
         else "No repeated or filler text was found.",
         "Shorter wording can change answers.", fixed=max(state["fixed"] - saved, 0.0))
    kept = assume(context, "token_turns_kept")
    step("history", "Trim the history", "found" if history else "not_found",
         f"Keeps the last {kept:g} calls instead of the whole conversation." if history
         else "No history that grows without a limit was found.",
         "The model forgets what is removed, and a summary has its own cost.",
         history=average_history(context, kept) if history else 0.0)
    fits = state["fixed"] >= CACHE_MINIMUM
    missing = "TOKEN-CACHE-NOT-SET" in rules
    step("cache", "Reuse fixed text", "found" if missing and fits else "not_found",
         "Marks the fixed instructions for reuse." if missing and fits else
         "The fixed text left after tidying is too short to cache." if missing else
         "No long fixed text without a cache marker was found. Some providers cache by themselves.",
         "Costs more if calls are rare. History can often be cached too, which is not counted here.",
         fixed_price=cached_share(context) if missing and fits else 1.0)
    step("output", "Limit the answer", "found" if uncapped else "not_found",
         f"Cuts unusually long answers at {OUTPUT_LIMIT:,} tokens." if uncapped
         else "Every call has an output limit, or it could not be told.",
         "Answers that need more room are cut off.",
         output=typical + share_long * max(min(long, OUTPUT_LIMIT) - typical, 0) if uncapped
         else output)
    small = assume(context, "token_small_model_percent") / 100
    ratio = assume(context, "token_small_model_price") / 100
    step("route", "Use a smaller model where it is enough", "your_choice",
         f"Set to {small:.0%} of calls. Kelinix cannot judge which calls are easy.",
         "Some answers get worse. Test on your own examples first.",
         price=state["price"] * (1 - small * (1 - ratio)))
    batch = assume(context, "token_batch_percent") / 100
    step("batch", "Run work that can wait in batches", "your_choice",
         f"Set to {batch:.0%} of calls. Batch requests are half price on the price list used here.",
         "Results can take up to a day.", price=state["price"] * (1 - batch * (1 - BATCH_RATE)))
    logged = "TOKEN-NO-USAGE-LOG" not in rules
    step("measure", "Measure tokens in production", "in_place" if logged else "found",
         "The code reads token counts from replies." if logged else
         "No code reads the token counts that come back with each reply, so savings cannot be shown.",
         "None worth noting. Log counts, not prompt text.")
    return {
        "calls": calls, "steps": steps, "start": round(start, 2), "end": round(month(), 2),
        "tokens": {"fixed": round(fixed), "history": round(history), "new": round(new_text),
                   "output": round(output)},
        "note": "A what-if for one average call, using the longest fixed prompt found, list prices and "
                "the assumptions shown. It is not a forecast. Token counts are estimated at 4 "
                "characters each, and answer quality was not tested."}


class TokenOptimizer:
    name = "token_optimizer"
    role = "Finds tokens that are paid for more than once and plans how to cut them."
    needs = ("python",)

    def run(self, context: Context) -> Contribution:
        result = Contribution()
        first: tuple | None = None
        total, usage = 0, False
        for path in sorted(p for p in context.files if p.endswith(".py")):
            try:
                module, _ = code.load_module(path, context.files[path])
                if module is None:
                    continue
                reader = Reader(module, context)
                reader.run()
                found = list(every_call(module))
            except Exception as err:             # one hostile file must not stop the others
                result.not_checked.append({"what": path, "why": f"Token use could not be checked "
                                           f"({type(err).__name__})."})
                continue
            result.findings += reader.findings
            total += len(found)
            if found and first is None and not code.is_test_path(path):
                first = (path, found[0][1].lineno, module)
            usage = usage or any(isinstance(n, ast.Attribute) and n.attr in
                                 {"usage", "usage_metadata"} for n in ast.walk(module.tree))
        if first and not usage:
            path, line, module = first
            result.findings.append(Finding(
                self.name, "TOKEN-NO-USAGE-LOG", "cost", "Nobody records how many tokens are used",
                "medium", "medium", "project",
                [Evidence(path, line, "No Python file here reads the usage counts that come back "
                          "with a model reply.", "absence")],
                "Without counts per call you cannot see which feature spends the tokens, notice a "
                "jump, or prove that a change helped. A provider dashboard or gateway may show "
                "totals. That would not be visible here.",
                "Record input, cached and output token counts for each call, with the feature name. "
                "Do not record the prompt text.", "A little extra logging.", "no_token_log"))
        if total:
            result.notes.append(f"Looked at {total} model call{'s' * (total != 1)} and found "
                                f"{len(result.findings)} candidate{'s' * (len(result.findings) != 1)}.")
            result.not_checked.append({
                "what": "Real token counts and answer quality",
                "why": "No model was called. Token counts are estimates, and shorter input can change "
                       "answers."})
        return result


AGENT = TokenOptimizer()
