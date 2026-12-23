"""Small drafts for token and code-speed findings. Each is checked before it is returned."""
from __future__ import annotations

import ast

from kelinix.review import make_diff
from kelinix.rules import parse_python

from . import code_efficiency as code
from . import code_optimizer, token_optimizer
from .contracts import Context, Finding, Proposal
from .fixes_code import Source, _import_edit


def _findings(path: str, text: str, context: Context) -> tuple[code.Module | None, list[Finding]]:
    module, _ = code.load_module(path, text)
    if module is None:
        return None, []
    tokens = token_optimizer.Reader(module, context)
    tokens.run()
    speed = code_optimizer.Reader(module)
    speed.run()
    return module, tokens.findings + speed.findings


def _call_at(module: code.Module, line: int, wanted) -> tuple | None:
    hits = [(fn, call) for fn in module.functions for call, _, _ in fn.calls
            if call.lineno == line and wanted(fn, call)]
    return hits[0] if len(hits) == 1 else None


def _json(source: Source, module, finding: Finding, context):
    hit = _call_at(module, finding.evidence[0].line,
                   lambda fn, c: module.dotted(c.func, fn) == "json.dumps")
    if hit is None:
        return None
    call = hit[1]
    word = next((k for k in call.keywords if k.arg == "indent"), None)
    items = sorted([*call.args, *call.keywords], key=lambda n: (n.lineno, n.col_offset))
    at = items.index(word) if word in items else 0
    if at == 0:
        return None
    start = source.span(items[at - 1])[1]
    end = source.span(word)[1]
    if "#" in source.text[start:end]:
        return None
    return ([(start, end, "")], "Send the data without extra spaces",
            "Removes indent, so the same data is sent with fewer characters.", [])


def _cache(source: Source, module, finding: Finding, context):
    line = finding.evidence[0].line
    for fn, call, _, _, _ in token_optimizer.every_call(module):
        value = code.keyword(call, "system")
        if value is not None and value.lineno == line and value.lineno == value.end_lineno:
            start, end = source.span(value)
            text = source.text[start:end]
            return ([(start, end, '[{"type": "text", "text": ' + text
                      + ', "cache_control": {"type": "ephemeral"}}]')],
                    "Mark the fixed instructions for reuse",
                    "The text stays the same. The marker asks the provider to keep it for about five "
                    "minutes after each use.",
                    ["Whether calls come often enough: a cache that is never reused costs more",
                     "Your model's minimum length for caching"])
    return None


def _read(source: Source, module, finding: Finding, context):
    if len(finding.evidence) < 2:
        return None
    target = next((f for f in module.functions if f.node is not None
                   and f.node.lineno == finding.evidence[1].line), None)
    if target is None or not token_optimizer.reader_path(module, target) \
            or target.node.decorator_list or target.owner_class is not None \
            or target.parent is not module.top:
        return None
    if module.alias.get("lru_cache") == "functools.lru_cache":
        imports = []
    else:
        imports = _named_import(source, module)
        if imports is None:
            return None
    at = source.at(target.node.lineno, target.node.col_offset)
    return ([*imports, (at, at, f"@lru_cache(maxsize=1){source.newline}")],
            "Read the file once and keep it",
            "The first call reads the file. Later calls return the same text.", [])


def _named_import(source: Source, module):
    """Add `from functools import lru_cache` next to the other imports."""
    plain = _import_edit(source, module, "functools")
    if plain is None or len(plain) != 1:
        return None
    start, end, text = plain[0]
    return [(start, end, text.replace("import functools", "from functools import lru_cache"))]


DRAFTS = {"TOKEN-JSON-INDENT": _json, "TOKEN-CACHE-NOT-SET": _cache, "PERF-REPEATED-READ": _read}


def propose(finding: Finding, context: Context) -> Proposal | None:
    make = DRAFTS.get(finding.rule)
    path = finding.evidence[0].path
    text = context.files.get(path)
    if make is None or text is None:
        return None
    source = Source(text)
    module, before = _findings(path, text, context)
    if module is None or not source.usable:
        return None
    current = next((f for f in before if f.id == finding.id), None)
    made = make(source, module, current, context) if current else None
    if made is None:
        return None
    edits, title, explanation, needs = made
    changed = source.edit(edits)
    if parse_python(changed)[0] is None or changed == text:
        return None
    _, after = _findings(path, changed, context)
    old = {f.id for f in before}
    if finding.id in {f.id for f in after} or any(f.id not in old for f in after):
        return None
    return Proposal([finding.id], title, make_diff(path, text, changed), [path], explanation,
                    finding.trade_off, needs)
