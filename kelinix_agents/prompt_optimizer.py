"""Finds prompt waste with fixed text rules, and drafts a tighter version.

No language model is used. Kelinix can check that no instruction, number, quote, placeholder or
negation was dropped. It cannot check meaning or answer quality.
"""
from __future__ import annotations

import ast
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath

from kelinix.rules import redact

from . import code_efficiency as code
from .contracts import Contribution, CostModel, Context, Edge, Evidence, Finding, Node

ASSUMPTIONS: dict[str, dict] = {
    "llm_calls_per_month": code.ASSUMPTIONS["llm_calls_per_month"],
}
CHARS_PER_TOKEN = 4
MIN_FILLER_CHARS = 20            # about 5 tokens
MIN_FIXED_CHARS = 400            # about 100 tokens
CACHE_MINIMUM_TOKENS = 1024      # a common vendor minimum; some models need more
MIN_LITERAL_CHARS = 200
MAX_PROMPT_CHARS = 200_000
RULES = ("PROMPT-DUPLICATE", "PROMPT-FILLER", "PROMPT-CACHE-ORDER")

PLACEHOLDER = re.compile(
    r"\{\{[^{}\n]{1,80}\}\}|\$\{[^{}\n]{1,80}\}|%\([A-Za-z_]\w{0,60}\)[sdrf]|<%=[^%\n]{1,80}%>"
    r"|(?<!\{)\{[A-Za-z_][\w.]{0,60}(?:\[\w{1,40}\])?(?:![rsa])?(?::[^{}\n]{0,20})?\}(?!\})")
QUOTED = re.compile(r"`[^`\n]{1,300}`|\"[^\"\n]{1,300}\"|\u201c[^\u201d\n]{1,300}\u201d"
                    r"|(?<!\w)'[^'\n]{1,300}'(?!\w)")
LOGIC = re.compile(r"\{%|\{\{[#/~!^]|<%(?!=)")
NEGATION = re.compile(r"\b(?:not|no|never|none|nothing|without|cannot|nor|neither|except|unless|"
                      r"avoid|refuse)\b|n['\u2019]t\b", re.I)
NUMBER = re.compile(r"\d+(?:[.,:/]\d+)*|\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|"
                    r"eleven|twelve|twenty|fifty|hundred|thousand|once|twice|first|second|third|"
                    r"half|single|double)\b", re.I)
TOKEN = re.compile(r"\w+(?:['\u2019]\w+)?|[^\w\s.,;:!\"'`()]")

# Phrases that can go without changing the instruction. A small fixed list on purpose.
_NEXT = r"(?!(?:are|were|have|has|had|can|could|will|would|may|might|must|should|not|to|that)\b|['\u2019])"
START_FILLER = re.compile(
    r"(?:(?:please\s+)?(?:make sure|ensure|be sure)\s+(?:that\s+)?you\s+" + _NEXT +
    r"|(?:please\s+)?(?:make sure to|be sure to)\s+" + _NEXT +
    r"|it is\s+(?:(?:very|extremely|really|absolutely|critically)\s+)?important\s+that\s+you\s+" + _NEXT +
    r"|(?:i want you to|i would like you to|i['\u2019]d like you to)\s+" + _NEXT +
    r"|please\s+kindly\s+|needless to say,\s+|it should be noted that\s+)", re.I)
INNER_FILLER = [(re.compile(r"\bin order to\b", re.I), "to"),
                (re.compile(r"\bdue to the fact that\b", re.I), "because"),
                (re.compile(r"\bat this point in time\b", re.I), "now")]

WEAK = {"always", "a", "an", "the", "please", "kindly", "also"}
SHOUTED = {"DO", "NOT", "NEVER", "ALWAYS", "MUST", "NO"}
LEANS_BACK = {"this", "that", "it", "they", "these", "those", "otherwise", "however", "but",
              "except", "unless", "instead", "then", "so", "if so", "else", "such"}
SPEAKER = re.compile(r"\s*(?:[-*]\s+)?(?:user|assistant|human|ai|system|input|output|q|a|question|"
                     r"answer|example\b.{0,40})\s*:", re.I)
BULLET = re.compile(r"\s*(?:([-*+\u2022])\s+|(\(?\d{1,3}[.)]|[a-zA-Z][.)])\s+)?")
ABBREVIATION = re.compile(r"(?:\b(?:e\.g|i\.e|etc|vs|dr|mr|mrs|ms|st|no|fig|approx|inc|ltd)|\b[A-Z])\.$",
                          re.I)


@dataclass
class Unit:
    """One sentence, or one raw line that must be kept exactly."""
    line: int                 # 0-based
    start: int                # offsets into the text
    end: int
    text: str
    scope: str                # headings and labels above it
    raw: bool = False
    whole: bool = False       # starts and ends cleanly, so it stands on its own
    numbered: bool = False


def tokens(count_chars: int) -> int:
    return max(1, round(count_chars / CHARS_PER_TOKEN)) if count_chars > 0 else 0


def _sentences(text: str) -> list[tuple[int, int]]:
    """Split a line at sentence ends, but never inside quotes, brackets or placeholders."""
    hidden = [False] * (len(text) + 1)
    for pattern in (QUOTED, PLACEHOLDER, re.compile(r"\([^()\n]{0,500}\)")):
        for match in pattern.finditer(text):
            hidden[match.start():match.end()] = [True] * (match.end() - match.start())
    spans, start = [], 0
    for match in re.finditer(r"[.!?]\s+(?=\S)", text):
        if hidden[match.start()] or ABBREVIATION.search(text[max(0, match.start() - 8):match.start() + 1]):
            continue
        following = text[match.end()]
        if following.islower():
            continue
        spans.append((start, match.start() + 1))
        start = match.end()
    spans.append((start, len(text.rstrip())))
    return [(a, b) for a, b in spans if b > a]


def split_units(text: str) -> list[Unit]:
    units: list[Unit] = []
    heading = label = ""
    fence = example = False
    position = 0
    lines = text.split("\n")
    open_sentence = False            # the previous line stopped in the middle of a sentence
    for number, line in enumerate(lines):
        start, position = position, position + len(line) + 1
        body = line.rstrip()
        if not body.strip():
            open_sentence = False
            example = False
            continue
        scope = f"{heading}\n{label}"
        bare = body.strip()
        if bare.startswith(("```", "~~~")):
            fence = not fence
            units.append(Unit(number, start, start + len(body), body, scope, raw=True))
            open_sentence = False
            continue
        if re.match(r"#{1,6}\s", bare) or re.fullmatch(r"</?[A-Za-z][\w -]{0,60}>", bare) \
                or re.fullmatch(r"[-=*_]{3,}", bare):
            if not fence:
                heading, label, example = bare, "", "example" in bare.lower()
            units.append(Unit(number, start, start + len(body), body, scope, raw=True))
            open_sentence = False
            continue
        if SPEAKER.match(body):
            example = True
        if fence or example or bare.startswith(("|", ">", "{", "}", "[")) and not PLACEHOLDER.match(bare):
            units.append(Unit(number, start, start + len(body), body, scope, raw=True))
            open_sentence = False
            continue
        marker = BULLET.match(body)
        offset = marker.end()
        spans = _sentences(body[offset:])
        has_marker = bool(marker.group(1) or marker.group(2))
        for index, (a, b) in enumerate(spans):
            sentence = body[offset + a:offset + b]
            ended = sentence.rstrip("\"'`)\u201d").endswith((".", "!", "?", ":"))
            last = index == len(spans) - 1
            if not ended and last:       # fine when nothing continues on the next line
                following = lines[number + 1].strip() if number + 1 < len(lines) else ""
                next_marker = BULLET.match(lines[number + 1]) if following else None
                ended = not following or following.startswith("#") \
                    or bool(next_marker and (next_marker.group(1) or next_marker.group(2)))
            clean_start = index > 0 or has_marker or not open_sentence
            units.append(Unit(number, start + offset + a, start + offset + b, sentence, scope,
                              whole=clean_start and ended and not sentence.endswith(":"),
                              numbered=bool(marker.group(2))))
            if last:
                open_sentence = not ended
        if bare.endswith(":"):
            label = bare
    return units


@lru_cache(maxsize=4096)
def plain(sentence: str) -> str:
    """The sentence without filler phrases. Quoted text and placeholders are left alone."""
    match = START_FILLER.match(sentence)
    if match and match.end() < len(sentence):
        rest = sentence[match.end():]
        # Two fillers can follow each other; the length shrinks each time, so this ends.
        sentence = plain(rest[0].upper() + rest[1:])
    guarded = [m.span() for p in (QUOTED, PLACEHOLDER) for m in p.finditer(sentence)]
    for pattern, short in INNER_FILLER:
        for match in reversed(list(pattern.finditer(sentence))):
            if any(a < match.end() and match.start() < b for a, b in guarded):
                return sentence
        sentence = pattern.sub(lambda m: short.capitalize() if m.group()[0].isupper() else short, sentence)
    return sentence


@lru_cache(maxsize=4096)
def words(sentence: str) -> tuple[str, ...]:
    """Words for comparison. Quotes and placeholders stay exact; "don't" becomes "do not"."""
    out, last = [], 0
    text = plain(sentence)
    exact = sorted([m.span() for m in QUOTED.finditer(text)] + [m.span() for m in PLACEHOLDER.finditer(text)])

    def ordinary(part: str) -> None:
        for match in TOKEN.finditer(part):
            word = match.group().replace("\u2019", "'")
            if word.isupper() and len(word) > 1 and word not in SHOUTED:
                out.append(word)
                continue
            word = word.lower()
            if word == "can't" or word == "cannot":
                out.extend(["can", "not"])
            elif word == "won't":
                out.extend(["will", "not"])
            elif word.endswith("n't"):
                out.extend([word[:-3], "not"])
            else:
                out.append(word)

    for start, end in exact:
        if start < last:
            continue
        ordinary(text[last:start])
        out.append(text[start:end])
        last = end
    ordinary(text[last:])
    return tuple(out)


def key(sentence: str) -> tuple[str, ...]:
    """Two sentences are treated as the same instruction only when their keys are equal."""
    all_words = words(sentence)
    weak = WEAK - {"always"} if NEGATION.search(sentence) else WEAK   # "not always" is not "not"
    return tuple(w for w in all_words if w not in weak)


def _articles(sentence: str) -> set[str]:
    return {"a" if w == "an" else w for w in words(sentence)} & {"a", "the"}


def _same(first: str, second: str) -> bool:
    if key(first) != key(second):
        return False
    one, two = _articles(first), _articles(second)
    return not (one - two and two - one)


def _role_inside(short: str, long: str) -> bool:
    """"You are a helpful assistant" is repeated by "You are a helpful assistant that ..."."""
    a, b = words(short), words(long)
    return 4 <= len(a) < len(b) and a[:2] == ("you", "are") and a[2] in {"a", "an"} \
        and b[:len(a)] == a and b[len(a)] in {"that", "who", "which"} \
        and not NEGATION.search(short) and not NUMBER.search(short)


def find_duplicates(text: str) -> list[tuple[Unit, Unit]]:
    """(unit that can go, unit that says the same) pairs."""
    if LOGIC.search(text):
        return []                        # the same line in two branches is not a repeat
    units = split_units(text)
    usable: dict[tuple, list[Unit]] = {}
    roles: list[Unit] = []
    pairs = []
    for index, unit in enumerate(units):
        if unit.raw or not unit.whole or unit.numbered or len(key(unit.text)) < 3:
            continue
        following = units[index + 1] if index + 1 < len(units) else None
        leaned_on = following is not None and not following.raw \
            and (words(following.text) or ("",))[0] in LEANS_BACK
        if following is not None and words(following.text)[:2] == ("if", "so"):
            leaned_on = True
        if words(unit.text)[0] in LEANS_BACK or leaned_on:
            continue
        usable.setdefault((unit.scope, key(unit.text)), []).append(unit)
        if words(unit.text)[:2] == ("you", "are"):
            roles.append(unit)
    for group in usable.values():
        keep = max(group, key=lambda u: ("always" in words(u.text), -u.start))
        pairs += [(u, keep) for u in group if u is not keep and _same(u.text, keep.text)]
    gone = {id(u) for u, _ in pairs}
    for short in roles[:20]:
        longer = next((u for u in roles[:20] if u.scope == short.scope and id(u) not in gone
                       and _role_inside(short.text, u.text)), None)
        if longer is not None and id(short) not in gone:
            pairs.append((short, longer))
            gone.add(id(short))
    return sorted(pairs, key=lambda p: p[0].start)


def find_filler(text: str) -> list[Unit]:
    return [u for u in split_units(text) if not u.raw and u.whole and plain(u.text) != u.text]


def find_early_change(text: str) -> tuple[re.Match, int] | None:
    """(first placeholder, characters of fixed text after it) when enough fixed text follows."""
    first = PLACEHOLDER.search(text)
    if first is None or LOGIC.search(text):
        return None
    line_end = text.find("\n", first.end())
    if line_end < 0:
        return None
    # Only worth raising when more fixed text follows the first changing value than came before it.
    rest = text[line_end + 1:]
    fixed = len(PLACEHOLDER.sub("", rest).strip())
    before = len(text[:first.start()].strip())
    return (first, fixed) if fixed >= MIN_FIXED_CHARS and fixed > before else None


# ---------- Draft ----------

def check_preserved(before: str, after: str) -> list[str]:
    """Plain sentences naming anything in `before` that `after` no longer contains."""
    lost: list[str] = []

    def compare(name: str, pattern: re.Pattern, fold: bool = False) -> None:
        def found(text: str) -> dict[str, str]:
            return {(m.group().lower() if fold else m.group()): m.group() for m in pattern.finditer(text)}
        have = found(after)
        lost.extend(f"{name} is missing: {shown}" for k, shown in found(before).items() if k not in have)

    compare("Placeholder", PLACEHOLDER)
    compare("Quoted text", QUOTED)
    compare("Number", NUMBER, fold=True)

    old, new = split_units(before), split_units(after)
    raw_new = Counter(u.text for u in new if u.raw)
    for line, count in Counter(u.text for u in old if u.raw).items():
        if raw_new[line] < count:
            lost.append(f"Line is missing: {line.strip()}")
    kept: dict[tuple, list[Unit]] = {}
    for unit in new:
        if not unit.raw:
            kept.setdefault((unit.scope, key(unit.text)), []).append(unit)
    roles = [u for u in new if not u.raw and words(u.text)[:2] == ("you", "are")][:50]
    for unit in old:
        if unit.raw or not key(unit.text):
            continue
        matches = [u for u in kept.get((unit.scope, key(unit.text)), []) if _same(u.text, unit.text)]
        if not matches:
            if any(u.scope == unit.scope and _role_inside(unit.text, u.text) for u in roles):
                continue
            kind = "Negative instruction" if NEGATION.search(unit.text) else "Instruction"
            lost.append(f"{kind} is missing: {unit.text}")
        elif "always" in words(unit.text) and not any("always" in words(u.text) for u in matches):
            lost.append(f"The word \"always\" is missing from: {unit.text}")
    return list(dict.fromkeys(lost))


def _cut(text: str, unit: Unit) -> tuple[int, int]:
    """The span to delete, taking the whole line when nothing else is on it."""
    line_start = text.rfind("\n", 0, unit.start) + 1
    line_end = text.find("\n", unit.end)
    line_end = len(text) if line_end < 0 else line_end
    head, tail = text[line_start:unit.start], text[unit.end:line_end]
    if not tail.strip() and BULLET.fullmatch(head):
        if line_end < len(text):
            return line_start, line_end + 1
        return max(line_start - 1, 0), line_end
    if tail.strip():
        return unit.start, unit.end + len(tail) - len(tail.lstrip())
    return line_start + len(head.rstrip()), unit.end


def move_changing_lines(text: str) -> str | None:
    """Put lines with placeholders last. None when that could change what the text refers to."""
    ends_with_newline = text.endswith("\n")
    lines = (text[:-1] if ends_with_newline else text).split("\n")
    units = split_units(text)
    if any(u.raw for u in units) or len({u.scope for u in units}) > 1 \
            or re.search(r"\b(?:above|below|following|previous|earlier|preceding|next|step)\b", text, re.I):
        return None
    moving = {n for n, line in enumerate(lines) if PLACEHOLDER.search(line)}
    by_line: dict[int, list[Unit]] = {}
    for unit in units:
        by_line.setdefault(unit.line, []).append(unit)
    for number in moving:
        if not all(u.whole and not u.numbered for u in by_line.get(number, [])):
            return None
        following = by_line.get(number + 1)
        if following and words(following[0].text)[:1] and words(following[0].text)[0] in LEANS_BACK:
            return None
    crlf = lines[0].endswith("\r")
    if crlf and not ends_with_newline:
        return None
    ordered = [l for n, l in enumerate(lines) if n not in moving] \
        + [l for n, l in enumerate(lines) if n in moving]
    return "\n".join(ordered) + ("\n" if ends_with_newline else "")


def optimize(text: str, rules: set[str] = frozenset(RULES)) -> str | None:
    """A tighter draft, or None when nothing changes or anything would be lost."""
    if len(text) > MAX_PROMPT_CHARS or LOGIC.search(text):
        return None
    edits: list[tuple[int, int, str]] = []
    gone: set[int] = set()
    if "PROMPT-DUPLICATE" in rules:
        for unit, _ in find_duplicates(text):
            edits.append((*_cut(text, unit), ""))
            gone.add(unit.start)
    if "PROMPT-FILLER" in rules:
        edits += [(u.start, u.end, plain(u.text)) for u in find_filler(text) if u.start not in gone]
    pieces, position = [], 0
    for start, end, new in sorted(edits):
        pieces += [text[position:max(start, position)], new]       # two cuts on one line can touch
        position = max(position, end)
    draft = "".join(pieces) + text[position:]
    if "PROMPT-CACHE-ORDER" in rules and find_early_change(text):
        draft = move_changing_lines(draft) or draft
    if draft == text or not draft.strip() or check_preserved(text, draft):
        return None
    return draft


# ---------- Where prompts are ----------

PROMPT_NAME = re.compile(r"(?:^|[._-])prompts?(?:\.(?:txt|md|text|j2|jinja2?|tmpl))?$", re.I)
TEXT_ENDINGS = {"", ".txt", ".md", ".prompt", ".text", ".tmpl", ".j2", ".jinja", ".jinja2"}


def is_prompt_file(path: str) -> bool:
    pure = PurePosixPath(path)
    if pure.name.lower().startswith(("readme", "changelog", "license", ".")):
        return False
    if any(p.lower() in {"prompts", "prompt"} for p in pure.parts[:-1]):
        return pure.suffix.lower() in TEXT_ENDINGS
    return bool(PROMPT_NAME.search(pure.name))


@dataclass
class Prompt:
    path: str
    subject: str
    text: str
    first_line: int                       # line in the file where the text starts
    literal: ast.Constant | None = None   # set when the prompt is a string in Python


def system_values(module: code.Module):
    """(expression used as system instructions, function it is in)"""
    for fn in module.functions:
        for call, _, _ in fn.calls:
            info = module.info.get(call)
            if not info or info["family"] != "llm":
                continue
            for item in call.keywords:
                if (item.arg == "system" and info["lib"] in {"anthropic", "bedrock"}) or \
                        (item.arg == "instructions" and info["api"] == "responses"):
                    if isinstance(item.value, ast.List):
                        for part in item.value.elts:
                            if isinstance(part, ast.Dict):
                                yield from ((v, fn) for k, v in zip(part.keys, part.values)
                                            if isinstance(k, ast.Constant) and k.value == "text")
                    else:
                        yield item.value, fn
                elif item.arg in {"messages", "input"} and isinstance(item.value, ast.List):
                    for message in item.value.elts:
                        if not isinstance(message, ast.Dict):
                            continue
                        parts = {k.value: v for k, v in zip(message.keys, message.values)
                                 if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                        role = parts.get("role")
                        if isinstance(role, ast.Constant) and role.value in {"system", "developer"} \
                                and "content" in parts:
                            yield parts["content"], fn


def python_prompts(module: code.Module) -> list[Prompt]:
    found: dict[ast.AST, Prompt] = {}
    per_function: Counter = Counter()
    for value, fn in system_values(module):
        name = ""
        if isinstance(value, ast.Name):
            name = value.id
            state, value = module.lookup(value.id, fn)
            if state != "value":
                continue
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str) \
                or not MIN_LITERAL_CHARS <= len(value.value) <= MAX_PROMPT_CHARS or value in found:
            continue
        base = f"{module.path}::{name or fn.name}"
        per_function[base] += 1
        subject = base + " prompt" + (f" #{per_function[base]}" if per_function[base] > 1 else "")
        found[value] = Prompt(module.path, subject, value.value, value.lineno, value)
    return list(found.values())


def prompts_in(path: str, text: str) -> tuple[list[Prompt], code.Module | None, str]:
    if path.endswith(".py"):
        module, error = code.load_module(path, text)
        return (python_prompts(module) if module else []), module, error
    if not is_prompt_file(path):
        return [], None, ""
    if len(text) > MAX_PROMPT_CHARS:
        return [], None, "The prompt is larger than 200,000 characters."
    return ([Prompt(path, path, text, 1)] if text.strip() else []), None, ""


# ---------- Findings ----------

QUALITY_NOTE = "A shorter or reordered prompt can change the answers. Compare answers on your own examples first."


def _cost(context: Context, saved_chars: int, what: str) -> CostModel | None:
    rate = code.price(context, "llm_input_million_tokens")
    if rate is None:
        return None
    calls = code.assumption(context, "llm_calls_per_month", ASSUMPTIONS)
    extra = tokens(saved_chars)
    month = calls * extra * rate / 1_000_000
    return CostModel(
        f"What if this prompt is sent {calls:,.0f} times a month without a cache? {what} adds an "
        f"estimated {extra} input tokens to each call.",
        [round(month, 4)] * 12, code.assumption_rows(context, ["llm_calls_per_month"], ASSUMPTIONS),
        ["llm_input_million_tokens"],
        f"{calls:,.0f} calls x {extra} estimated tokens x ${rate:g} per million = ${month:,.2f} a month. "
        "Tokens are estimated at 4 characters each.")


def check_prompt(prompt: Prompt, context: Context) -> list[Finding]:
    text, found = prompt.text, []
    lines = text.split("\n")
    literal_lines = prompt.literal is None or \
        prompt.literal.end_lineno - prompt.literal.lineno == text.count("\n")

    def seen(line: int, shown: str | None = None) -> Evidence:
        # A string built with \n or joined pieces has no line of its own to point at.
        at = prompt.first_line + line if literal_lines else prompt.first_line
        return Evidence(prompt.path, at, redact(shown or lines[line]), "prompt")

    def add(rule, title, confidence, evidence, why, remediation, trade_off, cost=None):
        found.append(Finding("prompt_optimizer", rule, "prompt", title, "low", confidence,
                             prompt.subject, evidence[:16], why, remediation, trade_off,
                             "prompt_bloat", cost))

    pairs = find_duplicates(text)
    if pairs:
        extra = sum(b - a for a, b in (_cut(text, u) for u, _ in pairs))
        exact = all(" ".join(u.text.split()) == " ".join(k.text.split()) for u, k in pairs)
        shown = pairs[:8]
        kept = {k.start: k for _, k in shown}
        evidence = [seen(u.line, u.text) for u in [u for u, _ in shown] + list(kept.values())]
        many = len(pairs) != 1
        add("PROMPT-DUPLICATE", "The prompt repeats instructions it already gives",
            "high" if exact else "medium", evidence,
            f"{len(pairs)} sentence{'s' if many else ''} repeat{'' if many else 's'} an instruction "
            f"given elsewhere in the same section, an estimated {tokens(extra)} tokens on every call. "
            "Sentences count as repeats when they use the same words in the same order, ignoring "
            "filler and small words such as \"the\". Sentences that differ in a number, a quote, a "
            "placeholder or a \"not\" are never treated as repeats.",
            "Keep one clear copy of each instruction.",
            "Some prompts repeat a rule on purpose to give it weight. " + QUALITY_NOTE,
            _cost(context, extra, "The repeated text"))

    filler = find_filler(text)
    saved = sum(len(u.text) - len(plain(u.text)) for u in filler)
    if saved >= MIN_FILLER_CHARS:
        add("PROMPT-FILLER", "The prompt has phrases that add words but no instruction", "medium",
            [seen(u.line, u.text) for u in filler],
            f"Phrases such as \"make sure that you\" add an estimated {tokens(saved)} tokens to every call. "
            "They come from a short fixed list, so other wordy parts may be missed.",
            "Start with the instruction itself.",
            "Phrases such as \"it is very important\" may give a rule extra weight. " + QUALITY_NOTE,
            _cost(context, saved, "The filler"))

    early = find_early_change(text)
    if early:
        first, fixed = early
        size = tokens(fixed)
        line = text.count("\n", 0, first.start())
        short = size < CACHE_MINIMUM_TOKENS
        add("PROMPT-CACHE-ORDER", "Changing text comes before fixed text", "low" if short else "medium",
            [seen(line)],
            f"A value that changes comes before an estimated {size} tokens of fixed text. Prompt caches "
            "reuse only the part that is identical from the start, so the fixed text after it cannot be reused. "
            + (f"On its own this prompt is probably too short to gain: many models need about "
               f"{CACHE_MINIMUM_TOKENS:,} tokens or more before they cache. It matters if more fixed text, "
               "such as tools or examples, comes after it." if short else
               "Caching also needs repeat calls within a short time, and a vendor minimum length."),
            "Put fixed instructions first and changing values last.",
            "Moving text can change how a model reads it. Writing to a cache can cost more than normal "
            "input, so it only pays off when calls repeat soon. " + QUALITY_NOTE)
    return found


REQUEST_PARTS = {"args", "form", "json", "values", "data", "GET", "POST", "body", "query_params",
                 "get_json", "query_string", "text"}
EVENT_PARTS = {"body", "queryStringParameters", "pathParameters", "message", "text", "prompt"}
PASS_THROUGH = {"get", "strip", "lower", "upper", "decode", "get_json", "json", "body", "text", "format",
                "join", "read"}


def untrusted_part(module: code.Module, node: ast.AST | None, fn: code.Function, depth: int = 0) -> str:
    """What outside text an expression plainly contains, or "". Unknown functions stop the search."""
    if node is None or depth > 8:
        return ""

    def look(*nodes) -> str:
        return next((r for n in nodes if (r := untrusted_part(module, n, fn, depth + 1))), "")

    if isinstance(node, ast.Name):
        state, value = module.lookup(node.id, fn)
        return look(value) if state == "value" else ""
    if isinstance(node, ast.JoinedStr):
        return look(*[v.value for v in node.values if isinstance(v, ast.FormattedValue)])
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return look(node.left, node.right)
    if isinstance(node, ast.Tuple):
        return look(*node.elts)
    if isinstance(node, ast.Await):
        return look(node.value)
    if isinstance(node, ast.Subscript):
        if _is_event(node.value, fn) and isinstance(node.slice, ast.Constant) \
                and node.slice.value in EVENT_PARTS:
            return "the event that starts the function"
        return look(node.value)
    if isinstance(node, ast.Attribute):
        if node.attr in REQUEST_PARTS and _is_request(module, node.value, fn):
            return "the web request"
        return ""
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            name = module.dotted(node.func, fn)
            if name == "input" and "input" not in module.by_name:
                return "typed input"
            return look(*node.args) if name == "str" else ""
        if isinstance(node.func, ast.Attribute):
            if module.dotted(node.func, fn) == "json.loads":
                return look(*node.args)
            if node.func.attr == "get" and _is_event(node.func.value, fn) and node.args \
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value in EVENT_PARTS:
                return "the event that starts the function"
            if node.func.attr == "format":
                return look(node.func.value, *node.args, *[k.value for k in node.keywords])
            if node.func.attr in PASS_THROUGH:
                return look(node.func, node.func.value)
    return ""


def _is_event(node: ast.AST, fn: code.Function) -> bool:
    return isinstance(node, ast.Name) and node.id == "event" and "event" in fn.params \
        and "context" in fn.params and len(fn.params) == 2


def _is_request(module: code.Module, node: ast.AST, fn: code.Function) -> bool:
    if not isinstance(node, ast.Name):
        return False
    if module.dotted(node, fn) == "flask.request":
        return True
    state, annotation = module.lookup(node.id, fn)
    web = {"fastapi", "starlette", "django"} & module.imports
    return state == "param" and node.id == "request" and bool(web)


def check_untrusted(module: code.Module) -> list[Finding]:
    found, per_function = [], Counter()
    for value, fn in system_values(module):
        source = untrusted_part(module, value, fn)
        if not source:
            continue
        base = module.node_id(fn)
        per_function[base] += 1
        subject = base + (f" #{per_function[base]}" if per_function[base] > 1 else "")
        found.append(Finding(
            "prompt_optimizer", "PROMPT-UNTRUSTED-IN-SYSTEM", "security",
            "Outside text is placed in the system prompt", "high", "medium", subject,
            [Evidence(module.path, value.lineno, module.line(value.lineno))],
            f"Text from {source} becomes part of the system prompt. Models usually give that place the most "
            "weight, so someone could write text that changes the rules. Kelinix did not test this.",
            "Keep the system prompt fixed and pass outside text as a user message, marked as data.",
            "This lowers the risk but does not remove it. Limit what the model's answer is allowed to do."))
    return found


class PromptOptimizer:
    name = "prompt_optimizer"
    role = "Finds repeated or wordy prompt text and drafts a tighter version."
    needs = ("prompts", "python")

    def run(self, context: Context) -> Contribution:
        result = Contribution()
        count = 0
        prompt_files = {p for p in context.files if is_prompt_file(p) and not p.endswith(".py")}
        for path in sorted(context.files):
            try:
                prompts, module, error = prompts_in(path, context.files[path])
                findings = [f for p in prompts for f in check_prompt(p, context)]
                if module is not None:
                    findings += check_untrusted(module)
                    self.link(module, prompt_files, result)
            except Exception as err:             # one hostile file must not stop the others
                result.not_checked.append({"what": path, "why": f"The prompt could not be checked "
                                           f"({type(err).__name__})."})
                continue
            if error and not path.endswith(".py"):   # code_efficiency reports unreadable Python
                result.not_checked.append({"what": path, "why": error})
            for prompt in prompts:
                count += 1
                if prompt.literal is None:
                    result.nodes.append(Node(path, "prompt", "prompt_file", path, 1))
                if LOGIC.search(prompt.text):
                    result.not_checked.append({"what": prompt.subject, "why": "The template has its own "
                                               "logic, so repeated lines and text order were not checked."})
            pure = PurePosixPath(path)
            if pure.suffix.lower() in {".json", ".yaml", ".yml"} \
                    and any(p.lower() in {"prompts", "prompt"} for p in pure.parts[:-1]):
                result.not_checked.append({"what": path, "why": "Prompts inside JSON or YAML are not read."})
            result.findings += findings
        if count:
            result.notes.append(f"Read {count} prompt{'s' if count != 1 else ''} and found "
                                f"{len(result.findings)} candidate{'s' if len(result.findings) != 1 else ''}. "
                                "Token counts are estimates.")
            result.not_checked.append({"what": "Prompt meaning and answer quality",
                                       "why": "Meaning and answer quality were not tested. No model was called."})
        return result

    @staticmethod
    def link(module: code.Module, prompt_files: set[str], result: Contribution) -> None:
        for fn in module.functions:
            for call, _, _ in fn.calls:
                if module.dotted(call.func, fn) != "open" or not call.args:
                    continue
                name = call.args[0].value if isinstance(call.args[0], ast.Constant) else None
                if isinstance(name, str) and name in prompt_files:
                    result.edges.append(Edge(module.node_id(fn), name, "reads", module.path, call.lineno))


AGENT = PromptOptimizer()
