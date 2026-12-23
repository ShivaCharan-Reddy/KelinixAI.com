"""A small, careful reader for Terraform files (a subset of HCL).

It never runs Terraform and never raises on bad input. One pass turns the text into
tokens, a second builds blocks. Nesting is capped. Anything it cannot work out has
`literal = None`, meaning unknown: callers must not guess.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath

MAX_BLOCK_DEPTH = 40
MAX_VALUE_DEPTH = 12
MAX_ERRORS = 50
MAX_RESOLVE_STEPS = 10

IDENT = re.compile(r"[^\W\d][\w-]*")
NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
SPACE = re.compile(r"[ \t\r\ufeff]+")
HEREDOC = re.compile(r"<<(-?)[ \t]*([^\W\d][\w-]*)[ \t\r]*\n")
REF = re.compile(r"(?<![\w.-])(data\.)?([^\W\d][\w-]*)\.([^\W\d][\w-]*)")
SIMPLE = re.compile(r"(?:\"\$\{\s*)?(var|local)\.([^\W\d][\w-]*)(?:\s*\}\")?")
ESCAPE = re.compile(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)|\$\$\{|%%\{", re.S)
PLAIN = re.compile(r'[^"\\$%\n{}]+')
MARK = re.compile(r"[$%]")
SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
PAIRS = {"{": "}", "[": "]", "(": ")"}
OPEN, CLOSE = frozenset(PAIRS), frozenset(PAIRS.values())


@dataclass(frozen=True)
class Value:
    raw: str
    literal: object | None
    line: int
    refs: tuple[str, ...] = ()
    items: dict | None = None        # {key: Value} when this is a plain { ... } map
    start: int = 0                   # character positions in the file
    end: int = 0


@dataclass
class Block:
    kind: str
    labels: tuple[str, ...]
    attrs: dict[str, Value]
    blocks: list["Block"]
    path: str
    line: int
    end_line: int
    open: int = 0                    # position of "{" in the file
    close: int = 0                   # position of "}"

    @property
    def address(self) -> str:
        prefix = () if self.kind == "resource" else (self.kind,)
        return ".".join(prefix + self.labels)

    @property
    def type(self) -> str:
        return self.labels[0] if self.labels else ""

    def all(self, name: str) -> list["Block"]:
        return [b for b in self.blocks if b.kind == name]

    def first(self, name: str) -> "Block | None":
        return next((b for b in self.blocks if b.kind == name), None)

    def get(self, name: str) -> object | None:
        value = self.attrs.get(name)
        return None if value is None else value.literal

    def has_dynamic(self, name: str) -> bool:
        """True when a `dynamic` block may create `name` blocks we cannot see."""
        return any(b.kind == "dynamic" and b.labels[:1] == (name,) for b in self.blocks)


def resources(blocks: list[Block], type: str | None = None) -> list[Block]:
    return [b for b in blocks if b.kind == "resource" and type in (None, b.type)]


# ---------- Tokens ----------

@dataclass(slots=True)
class _Token:
    kind: str                        # ident number string heredoc punct newline
    start: int
    end: int
    line: int
    code: tuple[str, ...] = ()       # expression text inside ${...}
    text: str = ""


def _template(text: str, pos: int, end: int, quoted: bool) -> tuple[int, list[str], str]:
    """Read a string (after its opening quote) or a heredoc body.

    Returns (position after it, code found inside ${...}, error). The stack holds "s" for
    text and a brace count for code, so nested strings need no recursion.
    """
    stack: list = ["s" if quoted else "h"]
    code: list[str] = []
    while pos < end:
        top = stack[-1]
        char = text[pos]
        if top in ("s", "h"):
            if top == "s":
                plain = PLAIN.match(text, pos, end)
                if plain:
                    pos = plain.end()
                    continue
                if char == '"':
                    stack.pop()
                    pos += 1
                    if not stack:
                        return pos, code, ""
                    continue
                if char == "\n":
                    return pos, code, "a text value has no closing quote"
                if char == "\\":
                    pos += 2
                    continue
            else:
                mark = MARK.search(text, pos, end)
                if not mark:
                    return end, code, ""
                pos = mark.start()
                char = text[pos]
            if char in "$%":
                if text.startswith(char * 2 + "{", pos):
                    pos += 3
                    continue
                if text.startswith("{", pos + 1):
                    stack.append(1)
                    code.append(" ")
                    pos += 2
                    continue
            pos += 1
            continue
        if char == '"':
            stack.append("s")
        elif char == "{":
            stack[-1] += 1
        elif char == "}":
            stack[-1] -= 1
            if not stack[-1]:
                stack.pop()
        else:
            word = IDENT.match(text, pos, end)
            if word:
                code.append(word.group())
                pos = word.end()
                continue
            code.append(char)
        pos += 1
    return end, code, "" if stack == ["h"] else "a text value or ${...} is never closed"


def _lex(text: str, error) -> list[_Token]:
    tokens: list[_Token] = []
    pos, line, size = 0, 1, len(text)
    while pos < size:
        char = text[pos]
        if char == "\n":
            tokens.append(_Token("newline", pos, pos + 1, line))
            pos, line = pos + 1, line + 1
            continue
        match = SPACE.match(text, pos)
        if match:
            pos = match.end()
            continue
        if char == "#" or text.startswith("//", pos):
            end = text.find("\n", pos)
            pos = size if end < 0 else end
            continue
        if text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end < 0:
                error(line, "a /* comment is never closed; the rest of the file was not read")
                break
            line += text.count("\n", pos, end)
            pos = end + 2
            continue
        if char == '"':
            end, code, problem = _template(text, pos + 1, size, True)
            if problem:
                error(line, problem)
            tokens.append(_Token("string", pos, end, line, ("".join(code),) if code else (),
                                 "bad" if problem else ""))
            line += text.count("\n", pos, end)
            pos = end
            continue
        match = HEREDOC.match(text, pos) if char == "<" else None
        if match:
            body, word, cursor = match.end(), match.group(2), match.end()
            while cursor < size:
                stop = text.find("\n", cursor)
                stop = size if stop < 0 else stop
                if stop - cursor < len(word) + 200 and text[cursor:stop].strip() == word:
                    break
                cursor = stop + 1
            else:
                error(line, "a heredoc is never closed; the rest of the file was not read")
                break
            _, code, _ = _template(text, body, cursor, False)
            literal = None if code else text[body:cursor]
            end = cursor + len(text[cursor:stop].rstrip("\r"))
            tokens.append(_Token("heredoc", pos, end, line, ("".join(code),) if code else (),
                                 "" if literal is None else "literal"))
            line += text.count("\n", pos, end)
            pos = end
            continue
        match = IDENT.match(text, pos)
        kind = "ident"
        if not match:
            match, kind = NUMBER.match(text, pos), "number"
        if match:
            tokens.append(_Token(kind, pos, match.end(), line, text=match.group()))
            pos = match.end()
            continue
        tokens.append(_Token("punct", pos, pos + 1, line, text=char))
        pos += 1
    tokens.append(_Token("eof", size, size, line))
    return tokens


def _unquote(body: str) -> str | None:
    """Decode a quoted string. None when it holds ${...}, %{...} or a bad escape."""
    if "\\" not in body and "${" not in body and "%{" not in body:
        return body
    out, pos = [], 0
    for match in ESCAPE.finditer(body):
        out.append(body[pos:match.start()])
        if "${" in out[-1] or "%{" in out[-1]:
            return None
        pos = match.end()
        code = match.group(1)
        if code is None:
            out.append(match.group()[1:])
        elif code[0] in "uU" and len(code) > 1:
            number = int(code[1:], 16)
            if number > 0x10FFFF or 0xD800 <= number <= 0xDFFF:
                return None
            out.append(chr(number))
        elif code in SIMPLE_ESCAPES:
            out.append(SIMPLE_ESCAPES[code])
        else:
            return None
    rest = body[pos:]
    return None if "${" in rest or "%{" in rest else "".join(out) + rest


# ---------- Blocks and values ----------

class _Parser:
    def __init__(self, path: str, text: str):
        self.path, self.text = path, text
        self.errors: list[dict] = []
        self.tokens = _lex(text, self.error)
        self.i = 0

    def error(self, line: int, reason: str) -> None:
        if len(self.errors) < MAX_ERRORS:
            self.errors.append({"path": self.path, "line": line, "reason": reason})
        elif len(self.errors) == MAX_ERRORS:
            self.errors.append({"path": self.path, "line": line,
                                "reason": "more problems were found but not listed"})

    def skip(self) -> None:
        """Move past the rest of a broken statement, keeping brackets balanced."""
        self.i = self.expression_end(self.i)
        if self.tokens[self.i].kind == "newline":
            self.i += 1

    def expression_end(self, i: int) -> int:
        """Index of the token that ends the expression: newline, unmatched close, or end."""
        depth, begin = 0, i
        while True:
            token = self.tokens[i]
            if token.kind == "eof" and depth:
                self.error(self.tokens[begin].line, "a bracket is never closed, so the rest of "
                                                    "the file was not read")
            if token.kind == "eof" or token.kind == "newline" and not depth:
                return i
            if token.kind == "punct":
                if token.text in OPEN:
                    depth += 1
                elif token.text in CLOSE:
                    if not depth:
                        return i
                    depth -= 1
            i += 1

    def body(self, depth: int) -> tuple[dict[str, Value], list[Block], _Token, bool]:
        attrs: dict[str, Value] = {}
        blocks: list[Block] = []
        while True:
            token = self.tokens[self.i]
            if token.kind == "newline":
                self.i += 1
                continue
            if token.kind == "eof":
                return attrs, blocks, token, False
            if token.text == "}" and token.kind == "punct":
                self.i += 1
                if depth:
                    return attrs, blocks, token, True
                self.error(token.line, "unexpected }")
                continue
            if token.kind not in ("ident", "string"):
                self.error(token.line, "this line was not understood")
                start = self.i
                self.skip()
                self.i = max(self.i, start + 1)
                continue
            self.statement(token, attrs, blocks, depth)

    def statement(self, name: _Token, attrs: dict, blocks: list[Block], depth: int) -> None:
        self.i += 1
        after = self.tokens[self.i]
        if after.text == "=" and after.kind == "punct" and name.kind == "ident":
            start = self.i + 1
            end = self.expression_end(start)
            self.i = end
            if name.text in attrs:
                self.error(name.line, f"{name.text[:60]} is set twice")
            attrs[name.text] = self.value(start, end, name.line, 0)
            return
        labels: list[str] = []
        while self.tokens[self.i].kind in ("ident", "string"):
            token = self.tokens[self.i]
            label = token.text if token.kind == "ident" else (
                None if token.text == "bad" else _unquote(self.text[token.start + 1:token.end - 1]))
            labels.append(label if label is not None else "")
            self.i += 1
        opening = self.tokens[self.i]
        if name.kind != "ident" or opening.kind != "punct" or opening.text != "{":
            self.error(name.line, "this line was not understood")
            self.skip()
            return
        if depth >= MAX_BLOCK_DEPTH:
            self.error(name.line, f"blocks nested more than {MAX_BLOCK_DEPTH} deep were not read")
            self.skip()
            return
        self.i += 1
        inner_attrs, inner_blocks, closing, closed = self.body(depth + 1)
        needed = {"resource": 2, "data": 2, "module": 1, "variable": 1, "output": 1,
                  "provider": 1}.get(name.text if not depth else "", None)
        if needed is not None and (len(labels) != needed or any(
                len(x) > 200 or not IDENT.fullmatch(x) for x in labels)):
            self.error(name.line, f"this {name.text} block has an invalid name and was not read")
            return
        if not closed:
            if not depth:             # its end is unknown, so its contents are too
                self.error(name.line, "this block is never closed, so it and everything "
                                      "after it were not read")
            return
        blocks.append(Block(name.text, tuple(labels), inner_attrs, inner_blocks, self.path,
                            name.line, closing.line, opening.start, closing.start))

    def value(self, start: int, end: int, line: int, depth: int) -> Value:
        tokens = [t for t in self.tokens[start:end] if t.kind != "newline"]
        if not tokens:
            if not depth:
                self.error(line, "a setting has no value")
            return Value("", None, line)
        first, last = tokens[0], tokens[-1]
        raw = self.text[first.start:last.end]
        literal, items = None, None
        text = first.text
        if len(tokens) == 1:
            literal = self.scalar(first)
        elif len(tokens) == 2 and text == "-" and last.kind == "number":
            number = self.scalar(last)
            literal = None if number is None else -number
        elif text in ("[", "{") and self.closes(start, end, first):
            if depth >= MAX_VALUE_DEPTH:
                self.error(first.line, f"values nested more than {MAX_VALUE_DEPTH} deep "
                                       "were not read")
            elif text == "[":
                literal = self.list_literal(tokens, depth)
            else:
                items = self.map_items(start, end, depth)
        return Value(raw, literal, first.line, self.refs(tokens), items, first.start, last.end)

    def closes(self, start: int, end: int, first: _Token) -> bool:
        """True when the first bracket closes at the very last token."""
        depth = 0
        for index in range(start, end):
            token = self.tokens[index]
            if token.kind == "punct" and token.text in OPEN:
                depth += 1
            elif token.kind == "punct" and token.text in CLOSE:
                depth -= 1
                if not depth:
                    return all(t.kind == "newline" for t in self.tokens[index + 1:end])
        return False

    def scalar(self, token: _Token) -> object | None:
        if token.kind == "string":
            return None if token.text == "bad" \
                else _unquote(self.text[token.start + 1:token.end - 1])
        if token.kind == "heredoc":
            if token.text != "literal":
                return None
            raw = self.text[token.start:token.end]
            lines = raw.replace("\r\n", "\n").split("\n")[1:-1]
            if raw.startswith("<<-"):
                filled = [x for x in lines if x.strip()]
                cut = min((len(x) - len(x.lstrip()) for x in filled), default=0)
                lines = [x[cut:] for x in lines]
            return "".join(x + "\n" for x in lines)
        if token.kind == "number":
            try:
                if token.text.isdigit():
                    return int(token.text)
                number = float(token.text)
                return number if math.isfinite(number) else None
            except (ValueError, OverflowError):
                return None
        return {"true": True, "false": False}.get(token.text) if token.kind == "ident" else None

    def list_literal(self, tokens: list[_Token], depth: int) -> list | None:
        """A Python list when every element is a plain literal, else None."""
        stack: list[list] = [[]]
        want_value, negative = True, False
        for token in tokens[1:-1]:
            if token.kind == "punct":
                if token.text == "[" and want_value and not negative:
                    if len(stack) + depth >= MAX_VALUE_DEPTH:
                        self.error(token.line, f"values nested more than {MAX_VALUE_DEPTH} deep "
                                               "were not read")
                        return None
                    stack.append([])
                elif token.text == "]" and len(stack) > 1 and not negative:
                    done = stack.pop()
                    stack[-1].append(done)
                    want_value = False
                elif token.text == "," and not want_value:
                    want_value = True
                elif token.text == "-" and want_value and not negative:
                    negative = True
                else:
                    return None
                continue
            value = self.scalar(token)
            if value is None or not want_value or negative and token.kind != "number":
                return None
            stack[-1].append(-value if negative else value)
            want_value = negative = False
        return stack[0]

    def map_items(self, start: int, end: int, depth: int) -> dict | None:
        """{key: Value} for a plain map; None for a `for` expression or computed keys."""
        items: dict[str, Value] = {}
        i, stop = start, end
        while self.tokens[i].kind == "newline":
            i += 1
        i += 1
        while self.tokens[stop - 1].kind == "newline":
            stop -= 1
        stop -= 1
        while i < stop:
            token = self.tokens[i]
            if token.kind == "newline" or token.text == "," and token.kind == "punct":
                i += 1
                continue
            key = token.text if token.kind == "ident" else self.scalar(token)
            follows = self.tokens[i + 1]
            if not isinstance(key, str) or follows.kind != "punct" or follows.text not in "=:":
                return None
            begin, level, i = i + 2, 0, i + 2
            while i < stop:
                current = self.tokens[i]
                if current.kind == "punct":
                    if current.text in OPEN:
                        level += 1
                    elif current.text in CLOSE:
                        level -= 1
                    elif current.text == "," and not level:
                        break
                elif current.kind == "newline" and not level:
                    break
                i += 1
            items[key] = self.value(begin, i, token.line, depth + 1)
        return items

    def refs(self, tokens: list[_Token]) -> tuple[str, ...]:
        parts, last_end = [], None
        for token in tokens:
            if token.kind in ("string", "heredoc"):
                parts += [" ", *token.code, " "]
            else:
                if last_end is not None and token.start != last_end:
                    parts.append(" ")
                parts.append(token.text)
            last_end = token.end
        found = {}
        for match in REF.finditer("".join(parts)):
            if match.group(1):
                found[match.group()] = None
            elif "_" in match.group(2):          # resource types carry a provider prefix
                found[f"{match.group(2)}.{match.group(3)}"] = None
        return tuple(found)


def parse(path: str, text: str) -> tuple[list[Block], list[dict]]:
    """Return (top-level blocks, problems). A broken part is reported and left out."""
    try:
        parser = _Parser(path, text)
        blocks = parser.body(0)[1]
        return blocks, parser.errors
    except (RecursionError, ValueError, IndexError, MemoryError) as err:   # last resort
        return [], [{"path": path, "line": 0,
                     "reason": f"the file could not be read ({type(err).__name__})"}]


def is_downloaded(path: str) -> bool:
    """Copies of other people's modules that Terraform keeps in .terraform."""
    return ".terraform" in PurePosixPath(path).parts


def parse_files(files: dict[str, str]) -> tuple[list[Block], list[dict]]:
    """Parse every .tf file of a project except downloaded module copies."""
    blocks, errors = [], []
    for path in sorted(files):
        if path.endswith(".tf") and not is_downloaded(path):
            found, problems = parse(path, files[path])
            blocks += found
            errors += problems
    return blocks, errors


# ---------- Looking up variables and locals ----------

@dataclass(frozen=True)
class Resolved:
    state: str                       # known | absent | unknown
    value: object | None = None
    how: str = ""                    # "" when written directly, else where it came from
    source: Value | None = None      # the last expression reached
    where: str = ""                  # folder that expression was written in


def folder(path: str) -> str:
    return path.rpartition("/")[0]


class Scope:
    """All blocks of a project, looked up the way Terraform does: one folder, one module."""

    def __init__(self, blocks: list[Block], files: dict[str, str] | None = None):
        self.files = files or {}
        self.blocks = blocks
        self.variables: dict[tuple[str, str], Block] = {}
        self.locals: dict[tuple[str, str], Value] = {}
        self.by_address: dict[tuple[str, str], Block] = {}
        self.overridden: set[tuple[str, str]] = set()
        self.calls: dict[str, list[Block]] = {}      # folder of a local module -> callers
        self.unread_modules: list[Block] = []
        self.folders = {folder(b.path) for b in blocks}
        for block in blocks:
            here = folder(block.path)
            name = PurePosixPath(block.path).name
            if name == "override.tf" or name.endswith("_override.tf"):
                self.overridden.add((here, block.address))
            elif block.kind == "variable":
                self.variables[here, block.labels[0]] = block
            elif block.kind == "locals":
                for key, value in block.attrs.items():
                    self.locals[here, key] = value
            elif block.kind in ("resource", "data"):
                self.by_address.setdefault((here, block.address), block)
            elif block.kind == "module":
                target = _local_module(here, block.get("source"))
                if target is not None and target in self.folders:
                    self.calls.setdefault(target, []).append(block)
                else:
                    self.unread_modules.append(block)
        self.tfvars: dict[tuple[str, str], list[tuple[str, Value]]] = {}
        for path in sorted(self.files):
            if path.endswith(".tfvars") and not is_downloaded(path):
                parser = _Parser(path, self.files[path])
                for key, value in parser.body(0)[0].items():
                    self.tfvars.setdefault((folder(path), key), []).append((path, value))

    def resources(self, type: str | None = None) -> list[Block]:
        """Resources that exist: overrides, `count = 0` and unreadable copies are left out."""
        return [b for b in self.by_address.values()
                if b.kind == "resource" and type in (None, b.type)
                and (folder(b.path), b.address) not in self.overridden
                and self.copies(b)[0] != 0]

    def copies(self, block: Block) -> tuple[int | None, str]:
        """(how many copies, note). None means the number is not known from the files."""
        if "for_each" in block.attrs:
            return None, "one copy per for_each entry; the number was not worked out"
        if "count" not in block.attrs:
            return 1, ""
        got = self.number(block, "count")
        if got.state == "known" and 0 <= got.value <= 10_000 and got.value == int(got.value):
            return int(got.value), f"count = {int(got.value)}"
        return None, "the number of copies (count) is not known from these files"

    def resolve(self, block: Block, name: str) -> Resolved:
        value = block.attrs.get(name)
        return Resolved("absent") if value is None else self.follow(value, folder(block.path))

    def follow(self, value: Value, here: str) -> Resolved:
        """Follow plain var.x and local.x. Anything computed is unknown."""
        how = ""
        for _ in range(MAX_RESOLVE_STEPS):
            if value.literal is not None:
                return Resolved("known", value.literal, how, value, here)
            if value.raw == "null":
                return Resolved("absent", None, how, value, here)
            match = SIMPLE.fullmatch(value.raw) if len(value.raw) < 300 else None
            if not match:
                break
            kind, name = match.groups()
            if kind == "local":
                found = self.locals.get((here, name))
                if found is None:
                    break
                value, how = found, how or f"local value {name}"
                continue
            found, note, here = self._variable(here, name)
            if found is None:
                break
            value, how = found, note
        return Resolved("unknown", None, how, value, here)

    def _variable(self, here: str, name: str) -> tuple[Value | None, str, str]:
        block = self.variables.get((here, name))
        default = block.attrs.get("default") if block else None
        callers = self.calls.get(here, [])
        if callers:                                   # a module: the caller decides
            passed = [c.attrs.get(name) for c in callers]
            if any(passed):
                if len({(p.raw if p else None) for p in passed}) != 1 \
                        or len({folder(c.path) for c in callers}) != 1:
                    return None, "", here
                return passed[0], "value passed by the module call", folder(callers[0].path)
            return default, f"default value of variable {name}", here
        given = self.tfvars.get((here, name), [])
        # Which .tfvars file is used is chosen when Terraform runs, so they must all agree.
        # A default only counts as a rival when no automatically loaded file sets the value.
        if given:
            auto = any(PurePosixPath(p).name == "terraform.tfvars"
                       or p.endswith(".auto.tfvars") for p, _ in given)
            options = {v.raw for _, v in given}
            if not auto and default is not None:
                options.add(default.raw)
            if len(options) != 1:
                return None, "", here
            return given[0][1], f"value from {given[0][0]}", here
        return default, f"default value of variable {name}", here

    def number(self, block: Block, name: str) -> Resolved:
        """Like resolve, but only a sane number counts as known. Terraform accepts "90"."""
        got = self.resolve(block, name)
        if got.state != "known":
            return got
        value = got.value
        if isinstance(value, str) and len(value) < 30 and NUMBER.fullmatch(value.lstrip("-")):
            value = float(value)
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or abs(value) > 1e9:
            return replace(got, state="unknown", value=None)
        return replace(got, value=int(value) if value == int(value) else value)

    def refs(self, value: Value | None, here: str) -> tuple[str, ...]:
        """Resource addresses mentioned, also through a plain local or variable."""
        if value is None:
            return ()
        if value.refs:
            return value.refs
        got = self.follow(value, here)
        return got.source.refs if got.source and got.where == here else ()

    def points_to(self, block: Block, name: str) -> Block | None:
        """The single resource in the same folder that a setting refers to."""
        here = folder(block.path)
        found = [self.by_address[here, r] for r in self.refs(block.attrs.get(name), here)
                 if (here, r) in self.by_address]
        return found[0] if len(found) == 1 else None


def _local_module(here: str, source: object) -> str | None:
    if not isinstance(source, str) or not source.startswith(("./", "../")):
        return None
    parts = [p for p in here.split("/") if p]
    for part in source.split("/"):
        if part == "..":
            if not parts:
                return None
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return "/".join(parts)


def scope_for(context) -> Scope:
    """The Scope for an agent Context. Expects every block, not only resources."""
    blocks = context.resources or parse_files(context.files)[0]
    return Scope([b for b in blocks if not is_downloaded(b.path)], context.files)
