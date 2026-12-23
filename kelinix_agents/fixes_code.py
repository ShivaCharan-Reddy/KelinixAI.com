"""Drafts small changes for code and prompt findings. Nothing here writes to a project.

Every draft is checked before it is returned: it must parse, the finding must be gone, and no
new code finding may appear. If a safe edit is not clear, there is no draft.
"""
from __future__ import annotations

import ast
import re
from dataclasses import replace
from functools import lru_cache

from kelinix.review import make_diff
from kelinix.rules import parse_python

from . import code_efficiency as code
from . import prompt_optimizer as prompts
from .contracts import DISMISSED, REJECTED, Context, Finding, Proposal

TIMEOUT_SECONDS = 10
MAX_TRIES = 5
MAX_ROUNDS = 5
OUTPUT_LIMIT = 1000
ASSUMPTIONS: dict[str, dict] = {}      # drafts use example values, listed in needs_input


class Source:
    """Text addressed the way the syntax tree does it: line number and byte offset."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0]
        for line in text.split("\n"):
            self.starts.append(self.starts[-1] + len(line) + 1)
        self.lines = text.split("\n")
        self.newline = "\r\n" if "\r\n" in text else "\n"
        # The parser treats a lone carriage return as a line end; positions would not agree.
        self.usable = "\r" not in text.replace("\r\n", "") and not text.startswith("\ufeff")

    def at(self, line: int, byte: int) -> int:
        return self.starts[line - 1] + len(self.lines[line - 1].encode("utf-8")[:byte].decode("utf-8"))

    def span(self, node: ast.AST) -> tuple[int, int]:
        return self.at(node.lineno, node.col_offset), self.at(node.end_lineno, node.end_col_offset)

    def indent(self, line: int) -> str:
        text = self.lines[line - 1]
        return text[:len(text) - len(text.lstrip(" \t"))]

    def begins_line(self, node: ast.AST) -> bool:
        return not self.lines[node.lineno - 1].encode("utf-8")[:node.col_offset].strip()

    def edit(self, edits: list[tuple[int, int, str]]) -> str:
        out = self.text
        for start, end, new in sorted(edits, reverse=True):
            out = out[:start] + new + out[end:]
        return out


def _used_names(function: code.Function, module: code.Module) -> set[str]:
    root = function.node if function.node is not None else module.tree
    return {n.id for n in ast.walk(root) if isinstance(n, ast.Name)} \
        | {n.arg for n in ast.walk(root) if isinstance(n, ast.arg)} | set(module.alias) \
        | set(module.top.bindings)


def _free_name(taken: set[str], *choices: str) -> str | None:
    return next((c for c in choices if c not in taken), None)


# ---------- Edits. Each returns (new text, title, explanation, trade-off, needs input) or None ----

def _add_argument(source: Source, call: ast.Call, argument: str) -> list[tuple[int, int, str]]:
    end = source.span(call)[1] - 1                       # the closing bracket
    items = [*call.args, *call.keywords]
    if not items:
        return [(end, end, argument)]
    last = max(items, key=lambda n: (n.end_lineno, n.end_col_offset))
    at = source.span(last)[1]
    between = source.text[at:end]
    if "#" not in between and ")" in between:            # the last value has its own brackets
        at += between.rindex(")") + 1
    first_line = min(n.lineno for n in items)
    if source.begins_line(last) and first_line > call.lineno:
        return [(at, at, "," + source.newline + source.indent(last.lineno) + argument)]
    return [(at, at, ", " + argument)]


def _timeout(source: Source, hit: code.Hit, module: code.Module):
    old = hit.info.get("replace")
    edits = [(*source.span(old), str(TIMEOUT_SECONDS))] if old is not None \
        else _add_argument(source, hit.node, f"timeout={TIMEOUT_SECONDS}")
    return (source.edit(edits), f"Give the web call a {TIMEOUT_SECONDS} second time limit",
            f"Adds timeout={TIMEOUT_SECONDS}. If the other side stays silent that long, the call raises an "
            "error instead of waiting. The limit applies to connecting and to each wait for data, not to the "
            "whole download.",
            "Slow but healthy calls longer than this will now fail, so the calling code must cope with a "
            "timeout error.",
            [f"The time limit in seconds ({TIMEOUT_SECONDS} is only an example)"])


def _output_cap(source: Source, hit: code.Hit, module: code.Module):
    info = hit.info
    if not info["sure"]:
        return None
    if info["inside"] is not None:
        at = source.span(info["inside"])[0] + 1
        tail = ", " if info["inside"].keys else ""
        if source.text[at:at + 1] in "\r\n":
            tail = tail.rstrip()
        edits = [(at, at, f'"maxTokens": {OUTPUT_LIMIT}{tail}')]
    elif info["replace"] is not None:
        edits = [(*source.span(info["replace"]), str(OUTPUT_LIMIT))]
    elif info["parameter"] == "maxTokens":
        edits = _add_argument(source, hit.node, f'inferenceConfig={{"maxTokens": {OUTPUT_LIMIT}}}')
    else:
        edits = _add_argument(source, hit.node, f"{info['parameter']}={OUTPUT_LIMIT}")
    note = ""
    if info["parameter"] == "max_completion_tokens":
        note = " Older library versions and some compatible services only know max_tokens."
    return (source.edit(edits), f"Limit the answer to {OUTPUT_LIMIT:,} tokens",
            f"Sets {info['parameter']} so one answer cannot grow without a limit you chose. Check how the "
            "code handles an answer that was cut off.",
            "Answers longer than the limit are cut off. Reasoning models may need much more room." + note,
            [f"The answer limit in tokens ({OUTPUT_LIMIT:,} is only an example)"])


def _import_edit(source: Source, module: code.Module, name: str) -> list[tuple[int, int, str]] | None:
    """Edits that make `name` importable; [] when it already is; None when that is not clear."""
    if module.alias.get(name) == name:
        return []
    if name in module.alias or name in module.top.bindings:
        return None
    last = None
    for index, node in enumerate(module.tree.body):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            last = node
        elif not (index == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
            break
    if last is None or not source.begins_line(last) or last.end_lineno >= len(source.lines) \
            or ";" in source.lines[last.end_lineno - 1]:
        return None
    at = source.starts[last.end_lineno]
    return [(at, at, f"import {name}{source.newline}")]


def _bounded_retry(source: Source, hit: code.Hit, module: code.Module):
    loop, block = hit.node, hit.info["block"]
    if len(loop.body) != 1 or loop.orelse or block.finalbody or block.orelse or len(block.handlers) != 1:
        return None
    if not isinstance(block.body[-1], (ast.Return, ast.Break)):
        return None                    # a round without an error would repeat; that is not a retry
    if any(isinstance(n, (ast.Continue, ast.Yield, ast.YieldFrom)) for n in code.walk_local(block.body)):
        return None
    handler = block.handlers[0]
    first, last = handler.body[0], handler.body[-1]
    if not isinstance(last, (ast.Continue, ast.Pass)) or first.lineno == handler.lineno \
            or not all(source.begins_line(s) for s in handler.body) \
            or not all(isinstance(s, ast.Expr) for s in handler.body[:-1]):
        return None
    header = re.fullmatch(r"[ \t]*while[ \t]+[^#]+?:[ \t]*(?:#.*)?\r?", source.lines[loop.lineno - 1])
    if not header or not source.begins_line(loop):
        return None
    counter = _free_name(_used_names(hit.function, module), "attempt", "retry_number")
    if counter is None:
        return None
    waits = any(isinstance(n, ast.Call) and module.dotted(n.func, hit.function)
                in {"time.sleep", "asyncio.sleep"} for n in code.walk_local(handler.body))
    start = source.at(loop.lineno, loop.col_offset)
    colon = source.span(loop.test)[1]
    edits = [(start, colon, f"for {counter} in range({MAX_TRIES})")]
    pad = source.indent(first.lineno)
    step = pad[len(source.indent(handler.lineno)):] or "    "
    check = f"if {counter} == {MAX_TRIES - 1}:{source.newline}{pad}{step}raise"
    at = source.at(first.lineno, first.col_offset)
    if waits:
        edits.append((at, at, check + source.newline + pad))
        waiting = "The existing wait between tries is kept."
    else:
        is_async = isinstance(hit.function.node, ast.AsyncFunctionDef)
        library = "asyncio" if is_async else "time"
        if module.lookup(library, hit.function)[0]:
            return None
        extra = _import_edit(source, module, library)
        if extra is None:
            return None
        edits += extra
        sleep = f"{'await ' if is_async else ''}{library}.sleep(2 ** {counter})"
        if first is last:
            edits.append((*source.span(last), check + source.newline + pad + sleep))
        else:
            edits.append((at, at, check + source.newline + pad))
            edits.append((*source.span(last), sleep))
        waiting = f"It waits 1, 2, 4 and 8 seconds between tries, {2 ** (MAX_TRIES - 1) - 1} seconds in all."
    return (source.edit(edits), f"Stop after {MAX_TRIES} tries",
            f"Replaces the endless loop with {MAX_TRIES} tries. {waiting} After the last try the original "
            "error is raised, so the failure can be seen.",
            "The calling code must now handle that error. The code already repeated failed calls; if the call "
            "creates or changes something, such as a POST, a repeat can do the work twice. Use a request id "
            "the other side can recognise, if it supports one. The waits also keep paid compute running.",
            [f"The number of tries ({MAX_TRIES} is only an example)"])


def _bounded_rounds(source: Source, hit: code.Hit, module: code.Module):
    loop = hit.node
    first = loop.body[0]
    if not source.begins_line(loop) or first.lineno <= loop.test.end_lineno or not source.begins_line(first):
        return None
    if any(isinstance(n, ast.Try) for n in _around(module, loop)):
        return None                    # an outer except block could hide the new error
    counter = _free_name(_used_names(hit.function, module), "rounds", "model_rounds")
    if counter is None or "RuntimeError" in module.top.bindings or "RuntimeError" in module.alias:
        return None
    pad, inner, nl = source.indent(loop.lineno), source.indent(first.lineno), source.newline
    step = inner[len(pad):] or "    "
    top = source.starts[loop.lineno - 1]
    body = source.starts[first.lineno - 1]
    edits = [(top, top, f"{pad}{counter} = 0{nl}"),
             (body, body, f"{inner}if {counter} == {MAX_ROUNDS}:{nl}"
                          f"{inner}{step}raise RuntimeError(\"Stopped after {MAX_ROUNDS} rounds "
                          f"without a finished answer\"){nl}"
                          f"{inner}{counter} += 1{nl}")]
    return (source.edit(edits), f"Stop the model loop after {MAX_ROUNDS} rounds",
            f"Counts the rounds and raises an error when {MAX_ROUNDS} were not enough. It does not return the "
            "unfinished answer as if it were good.",
            "Runs that needed more rounds now fail with an error, and the calling code must handle it. If this "
            "code is itself retried after an error, limit those retries too.",
            [f"The number of rounds ({MAX_ROUNDS} is only an example)",
             "What should happen when the limit is reached (this draft raises an error)"])


def _around(module: code.Module, node: ast.AST):
    while (node := module.parent.get(node)) is not None and not isinstance(node, code.SCOPES):
        yield node


EDITS = {
    "REL-NO-TIMEOUT": _timeout,
    "REL-UNBOUNDED-RETRY": _bounded_retry,
    "COST-LLM-NO-OUTPUT-CAP": _output_cap,
    "COST-LLM-UNBOUNDED-LOOP": _bounded_rounds,
    # PERF-CALL-IN-LOOP has no draft: a correct batch needs splitting, repeats and error handling
    # that depend on data Kelinix cannot see.
}


@lru_cache(maxsize=1)
def _original(path: str, text: str):
    """The file before any edit. Remembered because one file often has several findings."""
    return code.check_file(path, text, Context({}, {}, None, []))


def _count(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for finding in findings:
        out[finding.rule] = out.get(finding.rule, 0) + 1
    return out


def _propose_code(finding: Finding, path: str, text: str, context: Context) -> Proposal | None:
    source = Source(text)
    edit = EDITS.get(finding.rule)
    if edit is None or not source.usable:
        return None
    hits, _, module = _original(path, text)
    hit = next((h for h in hits if h.finding.id == finding.id), None)
    if hit is None:
        return None
    result = edit(source, hit, module)
    if result is None or parse_python(result[0])[0] is None:
        return None
    after = [h.finding for h in code.check_file(path, result[0], context)[0]]
    old, new = _count([h.finding for h in hits]), _count(after)
    if any(f.id == finding.id for f in after) or new.get(finding.rule, 0) != old[finding.rule] - 1 \
            or any(new[rule] > old.get(rule, 0) for rule in new):
        return None
    after_text, title, explanation, trade_off, needs = result
    return Proposal([finding.id], title, make_diff(path, text, after_text), [path], explanation,
                    trade_off + " Kelinix did not run this code.", needs)


def _python_text(text: str, literal: ast.Constant, draft: str) -> str | None:
    """Replace the inside of one plain string literal. None for escapes or joined strings."""
    source = Source(text)
    start, end = source.span(literal)
    match = re.fullmatch(r"([rRuU]?)(\"\"\"|'''|\"|')(.*)\2", text[start:end], re.S)
    if not match or match.group(3).replace("\r\n", "\n") != literal.value or "\\" in match.group(3):
        return None
    if match.group(2) in draft or "\\" in draft or draft.endswith(match.group(2)[0]):
        return None
    inner = start + match.start(3)
    new = draft.replace("\n", source.newline)
    return text[:inner] + new + text[inner + len(match.group(3)):]


def _propose_prompt(finding: Finding, path: str, text: str, context: Context) -> Proposal | None:
    if finding.rule not in prompts.RULES:
        return None
    found, _, _ = prompts.prompts_in(path, text)
    prompt = next((p for p in found if p.subject == finding.subject), None)
    if prompt is None:
        return None
    closed = {f.id for f in context.findings if f.status in {DISMISSED, REJECTED}}
    known = {f.id for f in context.findings}
    now = [f for f in prompts.check_prompt(prompt, context) if f.id not in closed
           and (not known or f.id in known or f.id == finding.id)]
    if finding.id not in {f.id for f in now}:
        return None
    draft = prompts.optimize(prompt.text, {f.rule for f in now})
    if draft is None:
        return None
    # Look again, and claim only the findings that are really gone.
    left = {f.id for f in prompts.check_prompt(replace(prompt, text=draft), context)}
    solved = sorted(f.id for f in now if f.id not in left)
    if finding.id not in solved or left - {f.id for f in now} - closed:
        return None
    if prompt.literal is None:
        after = draft
    else:
        source = Source(text)
        after = _python_text(text, prompt.literal, draft) if source.usable else None
        if after is None or parse_python(after)[0] is None:
            return None
    rules = {f.rule for f in now if f.id in solved}
    steps = [words for rule, words in (
        ("PROMPT-DUPLICATE", "removes repeated sentences"),
        ("PROMPT-FILLER", "removes filler phrases"),
        ("PROMPT-CACHE-ORDER", "moves changing values after the fixed text")) if rule in rules]
    listed = steps[0] if len(steps) == 1 else ", ".join(steps[:-1]) + " and " + steps[-1]
    before_size, after_size = prompts.tokens(len(prompt.text)), prompts.tokens(len(draft))
    return Proposal(
        solved, "Tighten the prompt" if rules != {"PROMPT-CACHE-ORDER"} else "Put fixed prompt text first",
        make_diff(path, text, after), [path],
        f"This draft {listed}. Estimated size: {before_size} tokens before, {after_size} after. A fixed check "
        "found every distinct instruction, number, quoted text, placeholder and negation still there. "
        "Meaning and answer quality were not tested.",
        "Repeats and phrases such as \"very important\" can give a rule weight, and order can matter to a model. "
        "Try both versions on your own examples before you use this one.")


def propose(finding: Finding, context: Context) -> Proposal | None:
    """A small draft change for one finding, or None. Never raises.

    The prompt findings of one prompt share one draft: calling this for each of them returns the
    same proposal with the same id. The draft is always made from context.files, so calling it
    again with changed files gives a draft that fits them.
    """
    try:
        path = finding.evidence[0].path
        text = context.files.get(path)
        if text is None:
            return None
        if finding.agent == "prompt_optimizer":
            return _propose_prompt(finding, path, text, context)
        return _propose_code(finding, path, text, context)
    except Exception:                  # hostile input: no draft is the safe answer
        return None
