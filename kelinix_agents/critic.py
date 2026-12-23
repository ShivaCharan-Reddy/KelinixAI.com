"""Critic: tries to disprove each candidate with a different method from the one that found it.

The finders read a syntax tree or parsed Terraform. The critic reads raw text, looks in other
files, and looks for the facts that would make the finding wrong. Three outcomes:
  supported   the second method agrees and found nothing against it
  dismissed   something in the files contradicts it (kept and shown, with the reason)
  candidate   could not be checked independently, or needs data that files do not have
Text in a project can never talk the critic out of a finding: comments are not evidence.
"""
from __future__ import annotations

import copy
import re
from pathlib import PurePosixPath
from typing import Callable

from kelinix.rules import is_test_path

from .contracts import CANDIDATE, DISMISSED, SUPPORTED, Context, Contribution, Finding

Verdict = tuple[str, str]
MAX_BLOCKS = 2_000
MAX_SCAN = 400_000                       # characters of one file read by the text search
EXAMPLE_DIRS = {"example", "examples", "fixture", "fixtures", "testdata", "test", "tests"}

NEEDS_USAGE = {
    "COST-EBS-UNATTACHED": "whether the volume is attached or needed",
    "COST-NAT": "how much traffic uses the gateway and whether it is needed",
    "COST-INSTANCE-ALWAYS-ON": "how busy the machine is and whether something else stops it",
    "COST-ASG-CEILING": "how many machines the real peak needs",
    "COST-LAMBDA-MEMORY-TIMEOUT": "how much memory and time real runs use",
    "TOKEN-SAME-CALL": "whether several answers are wanted on purpose",
    "TOKEN-WHOLE-INPUT": "how long the files are",
    "PERF-LIST-LOOKUP": "how long the list is",
    "PERF-ROW-LOOP": "how many rows the table has",
}
CAP_WORDS = r"max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens"
LIMIT_HINT = re.compile(
    r"(?i)\b(?:max_|attempt|retries|tries|deadline|stop_after|time\.monotonic|time\.time)\w*")
RETENTION_COMMAND = re.compile(r"put[-_]retention[-_]policy|putRetentionPolicy", re.I)
FILLER = re.compile(
    r"(?i)please|kindly|very important|make sure|it is (?:very |really )?important|as an ai|"
    r"helpful assistant|remember (?:that|to)|note that|in order to|really|absolutely|basically")


# ---------- Raw text tools (deliberately not the parsers the finders use) ----------

def block_text(text: str, line: int) -> tuple[str, int]:
    """The braces block around a line, found by counting braces. Returns (text, first line)."""
    lines = text[:MAX_SCAN].split("\n")
    if not 0 < line <= len(lines):
        return "", 0
    start = line - 1
    while start > 0 and not re.match(r"(?:resource|module|data|variable)\b", lines[start]):
        start -= 1
    depth, out = 0, []
    for raw in lines[start:start + 2000]:
        bare = re.sub(r'"(?:[^"\\]|\\.)*"', '""', raw)
        bare = re.split(r"#|//", bare)[0]
        out.append(raw)
        depth += bare.count("{") - bare.count("}")
        if depth <= 0 and "{" in "".join(out):
            break
    return "\n".join(out), start + 1


def without_comments(text: str) -> str:
    return re.sub(r"(?m)^\s*(?:#|//).*$", "", re.sub(r"(?s)/\*.*?\*/", "", text))


def indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def loop_around(lines: list[str], line: int) -> tuple[int, str]:
    """The closest for/while above a line with smaller indentation. (0, "") if none."""
    if not 0 < line <= len(lines):
        return 0, ""
    own = lines[line - 1]
    if re.match(r"\s*(?:async\s+for|for|while)\b", own):
        return line, own.strip()
    level = indent(own)
    for number in range(line - 1, max(0, line - 400), -1):
        text = lines[number - 1]
        if not text.strip() or text.lstrip().startswith("#") or indent(text) >= level:
            continue
        level = indent(text)
        if re.match(r"\s*(?:async\s+for|for|while)\b", text):
            return number, text.strip()
        if re.match(r"\s*(?:async\s+def|def|class)\b", text):
            break
    return 0, ""


def loop_body(lines: list[str], start: int) -> str:
    level, out = indent(lines[start - 1]), []
    for text in lines[start:start + 400]:
        if text.strip() and indent(text) <= level:
            break
        out.append(re.sub(r"\s#.*$", "", text) if not text.lstrip().startswith("#") else "")
    return "\n".join(out)


def call_text(lines: list[str], line: int) -> str:
    """The call that starts on a line, found by counting brackets."""
    if not 0 < line <= len(lines):
        return ""
    depth, out = 0, []
    for raw in lines[line - 1:line + 80]:
        bare = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", '""', raw)
        out.append(bare)
        depth += sum(bare.count(c) for c in "([{") - sum(bare.count(c) for c in ")]}")
        if depth <= 0:
            break
    return "\n".join(out)


def whole_command(lines: list[str], number: int) -> str:
    """A shell command with its continued lines, or a call up to its closing bracket."""
    out, depth = [], 0
    for line in lines[number - 1:number + 12]:
        out.append(line.rstrip().rstrip("\\"))
        depth += line.count("(") - line.count(")")
        if depth <= 0 and not line.rstrip().endswith("\\"):
            break
    return " ".join(out)


# ---------- The critic ----------

class Critic:
    name = "critic"
    role = "Tries to disprove each candidate with a different method."
    needs = ("findings",)

    def run(self, context: Context) -> Contribution:
        result = Contribution()
        self.context = context
        self._line_cache, self._search_cache, self._block_cache = {}, {}, {}
        self._commands: list[tuple[str, int, str]] | None = None
        counts = {SUPPORTED: 0, DISMISSED: 0, CANDIDATE: 0}
        for finding in context.findings:
            try:
                status, detail = self.judge(finding)
            except (RecursionError, IndexError, KeyError, AttributeError) as err:
                status, detail = CANDIDATE, ("Could not check independently "
                                             f"({type(err).__name__}).")
            answer = copy.deepcopy(finding)
            answer.status = status
            answer.trail = [{"by": self.name, "action": status, "detail": detail}]
            counts[status] += 1
            result.findings.append(answer)
        return result

    def judge(self, f: Finding) -> Verdict:
        for check in (self._commented_out, self._example):
            if verdict := check(f):
                return verdict
        handler = getattr(self, "_" + f.rule.lower().replace("-", "_"), None)
        if f.rule in NEEDS_USAGE:
            against = handler(f) if handler else None
            return against or (CANDIDATE, "The files confirm the setting, but not "
                               f"{NEEDS_USAGE[f.rule]}. Usage data is needed, so this stays a "
                               "candidate.") if self._still_there(f) else self._unchecked()
        if handler is None:
            return self._unchecked()
        return handler(f)

    # Shared helpers ------------------------------------------------------
    @staticmethod
    def _unchecked(why: str = "") -> Verdict:
        return CANDIDATE, "Could not check this independently." + (f" {why}" if why else "")

    def _lines(self, path: str) -> list[str]:
        if path not in self._line_cache:
            self._line_cache[path] = self.context.files.get(path, "").split("\n")
        return self._line_cache[path]

    def _raw(self, f: Finding, index: int = 0) -> str:
        e = f.evidence[index]
        lines = self._lines(e.path)
        return lines[e.line - 1] if 0 < e.line <= len(lines) else ""

    def _block(self, f: Finding) -> str:
        e = f.evidence[0]
        return without_comments(block_text(self.context.files.get(e.path, ""), e.line)[0])

    def _still_there(self, f: Finding) -> bool:
        if "::" in f.subject:                    # about code, not a Terraform resource
            return bool(self._raw(f).strip())
        kind, _, name = f.subject.partition("@")[0].partition(".")
        return bool(name) and bool(re.search(
            rf'resource\s+"{re.escape(kind)}"\s+"{re.escape(name)}"', self._block(f)))

    def _search(self, pattern: str) -> tuple[str, int, str] | None:
        """First non-comment line in any file that matches."""
        if pattern not in self._search_cache:
            self._search_cache[pattern] = self._search_files(pattern)
        return self._search_cache[pattern]

    def _search_files(self, pattern: str) -> tuple[str, int, str] | None:
        regex = re.compile(pattern)
        for path in sorted(self.context.files):
            if path.endswith((".md", ".lock")):
                continue
            text = self.context.files[path][:MAX_SCAN]
            if not regex.search(text):
                continue
            for number, line in enumerate(text.split("\n"), 1):
                if len(line) < 5000 and not line.lstrip().startswith(("#", "//")) \
                        and regex.search(line):
                    return path, number, line
        return None

    def _block_that_mentions(self, kind: str, words: list[str]) -> tuple[str, int, str] | None:
        """A Terraform resource of this type whose raw text mentions one of the words."""
        if kind not in self._block_cache:
            self._block_cache[kind] = self._blocks_of(kind)
        for path, line, body in self._block_cache[kind]:
            if any(re.search(rf"{re.escape(w)}(?![\w-])", body) for w in words):
                return path, line, body
        return None

    def _blocks_of(self, kind: str) -> list[tuple[str, int, str]]:
        found = []
        for path in sorted(self.context.files):
            if not path.endswith(".tf"):
                continue
            text = self.context.files[path][:MAX_SCAN]
            for match in re.finditer(rf'(?m)^[ \t]*resource\s+"{kind}"', text):
                if len(found) >= MAX_BLOCKS:
                    return found
                line = text.count("\n", 0, match.end()) + 1
                found.append((path, line, without_comments(block_text(text, line)[0])))
        return found

    # Checks that apply to every rule -------------------------------------
    def _commented_out(self, f: Finding) -> Verdict | None:
        e = f.evidence[0]
        if e.kind in {"absence", "prompt"} or f.rule.startswith("SECRET") \
                or not e.path.endswith((".tf", ".py")):
            return None
        raw = self._raw(f)
        text = "\n".join(self._lines(e.path)[:e.line - 1])
        inside = e.path.endswith(".tf") and text.rfind("/*") > text.rfind("*/")
        if raw.lstrip().startswith("#") or inside \
                or (e.path.endswith(".tf") and raw.lstrip().startswith("//")):
            return DISMISSED, f"{e.path}:{e.line} is commented out, so it has no effect."
        return None

    def _example(self, f: Finding) -> Verdict | None:
        path = f.evidence[0].path
        if f.rule == "PY-DEBUG" and is_test_path(path):
            return DISMISSED, (f"{path} is a test file, and tests often switch debug mode on for "
                               "themselves.")
        if f.area == "security":                 # the original rules already lower these
            return None
        folders = {p.lower() for p in PurePosixPath(path).parts[:-1]}
        if is_test_path(path) or folders & EXAMPLE_DIRS:
            return DISMISSED, (f"{path} is in a test or example location, so it is unlikely to run "
                               "in production. If it is deployed, treat this as a real candidate.")
        return None

    # Infrastructure ------------------------------------------------------
    def _cost_log_retention(self, f: Finding) -> Verdict:
        if not self._still_there(f):
            return self._unchecked()
        body = self._block(f)
        ignored = re.search(r"ignore_changes\s*=\s*(?:all\b|\[[^\]]*\bretention_in_days\b)", body)
        body = re.sub(r"ignore_changes\s*=\s*(?:all\b|\[[^\]]*\])", "", body)
        if re.search(r"(?m)^\s*retention_in_days\s*=\s*[1-9]", body):
            return DISMISSED, "A text search found a retention period inside this block."
        if "retention_in_days" in body:
            return self._unchecked("The block has a retention setting whose value is not a plain "
                                   "number.")
        name = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', body)
        unclear = ""
        for path, line, command in self._retention_commands():
            groups = re.findall(r"""log[-_]?group[-_]?name["'\s=:,]+([^\s"',)]+)""", command, re.I)
            if name and name[1] in groups:
                days = re.search(r"""retention[-_]?in[-_]?days["'\s=:,]+([1-9]\d*)\b""", command, re.I)
                if days and ignored:
                    return DISMISSED, (f"{path}:{line} runs a command that keeps {name[1]} for "
                                       f"{days[1]} days, and the block tells Terraform to leave "
                                       "that value alone. Whether the command is really run was "
                                       "not tested.")
                if days:
                    return self._unchecked(f"{path}:{line} runs a command that keeps {name[1]} for "
                                           f"{days[1]} days, but the next Terraform run may undo "
                                           "it, because the block does not ignore that change.")
            if not name or not groups or name[1] in groups or any("$" in g or "{" in g
                                                                  for g in groups):
                unclear = unclear or f"{path}:{line}"
        if unclear:
            return self._unchecked(f"{unclear} sets log retention by a command; whether it covers "
                                   "this group is not clear.")
        return SUPPORTED, ("A text search of this block and every other file found no retention "
                           "period for it. One set in the AWS console would not show here.")

    def _retention_commands(self) -> list[tuple[str, int, str]]:
        """Commands in any file that set log retention outside the Terraform setting."""
        if self._commands is None:
            self._commands = []
            for path in sorted(self.context.files):
                text = self.context.files[path][:MAX_SCAN]
                if path.endswith(".md") or not RETENTION_COMMAND.search(text):
                    continue
                lines = ["" if x.lstrip().startswith(("#", "//")) else x for x in text.split("\n")]
                for number, line in enumerate(lines, 1):
                    if len(line) < 5000 and RETENTION_COMMAND.search(line) \
                            and len(self._commands) < MAX_BLOCKS:
                        self._commands.append((path, number, whole_command(lines, number)))
        return self._commands

    def _cost_s3_lifecycle(self, f: Finding) -> Verdict:
        if not self._still_there(f):
            return self._unchecked()
        body = self._block(f)
        if "lifecycle_rule" in body:
            return DISMISSED, "A text search found a lifecycle rule inside the bucket block."
        words = [f.subject.partition("@")[0]]
        name = re.search(r'(?m)^\s*bucket\s*=\s*"([^"$]+)"', body)
        if name:
            words.append(name[1])
        rule = self._block_that_mentions("aws_s3_bucket_lifecycle_configuration", words)
        if rule:
            if re.search(r"(?m)^\s*status\s*=\s*\"Disabled\"", rule[2]):
                return SUPPORTED, (f"{rule[0]}:{rule[1]} has a lifecycle rule for this bucket, but "
                                   "one of its rules is switched off.")
            if re.search(r"noncurrent_version_expiration|abort_incomplete_multipart", rule[2]):
                return self._unchecked(f"{rule[0]}:{rule[1]} has cleanup rules for this bucket; "
                                       "compare them with this finding.")
            return SUPPORTED, (f"{rule[0]}:{rule[1]} has a lifecycle rule for this bucket, but the "
                               "text has no cleanup of old versions or unfinished uploads.")
        if hit := self._search(r"put[-_]bucket[-_]lifecycle|LifecycleConfiguration\b"):
            return self._unchecked(f"{hit[0]}:{hit[1]} sets a lifecycle rule in another way; which "
                                   "bucket it covers is not clear.")
        return SUPPORTED, ("A text search of every Terraform file found no lifecycle rule that "
                           "mentions this bucket. A rule set in the console would not show here.")

    def _cost_ebs_gp2(self, f: Finding) -> Verdict:
        body = self._block(f)
        if re.search(r'=\s*"gp2"', body):
            return SUPPORTED, "The raw text of this block names gp2 as the volume type."
        if any(re.search(r'"gp2"', self._raw(f, i)) for i in range(len(f.evidence))):
            return SUPPORTED, "The raw text of the evidence names gp2 as the volume type."
        return self._unchecked("The volume type is not written as gp2 in this block.")

    def _cost_ebs_unattached(self, f: Finding) -> Verdict | None:
        hit = self._block_that_mentions("aws_volume_attachment", [f.subject.partition("@")[0]])
        return (DISMISSED, f"{hit[0]}:{hit[1]} attaches this volume.") if hit else None

    def _cost_nat(self, f: Finding) -> Verdict | None:
        return None

    def _cost_instance_always_on(self, f: Finding) -> Verdict | None:
        hit = self._search(r"(?i)stop[-_]instances|StopInstances|instance[-_ ]scheduler")
        return self._unchecked(f"{hit[0]}:{hit[1]} mentions stopping machines; whether it covers "
                               "this one is not clear. Usage data is needed.") if hit else None

    def _cost_databricks_autotermination(self, f: Finding) -> Verdict:
        body = self._block(f)
        found = re.search(r"(?m)^\s*autotermination_minutes\s*=\s*(\S+)", body)
        if found and re.fullmatch(r"[1-9]\d*", found[1]):
            return DISMISSED, f"The block sets auto termination to {found[1]} minutes."
        policy = re.search(r"(?m)^\s*policy_id\s*=", body)
        if policy:
            return self._unchecked("The cluster uses a policy, and the policy may set this value.")
        if found and found[1] == "0":
            return SUPPORTED, ("The raw text sets auto termination to 0, which switches it off, "
                               "and the block names no cluster policy that could override it.")
        return self._unchecked("The setting is missing or not a plain number, and the default for "
                               "clusters created by code was not confirmed.")

    def _cost_no_budget(self, f: Finding) -> Verdict:
        hit = self._search(r"aws_budgets_budget|AWS::Budgets::Budget|databricks_budget|"
                           r"aws_ce_anomaly|create[-_]budget\b|google_billing_budget|"
                           r"azurerm_consumption_budget")
        if hit:
            return DISMISSED, f"{hit[0]}:{hit[1]} sets up a budget or cost alert."
        return SUPPORTED, (f"A text search of all {len(self.context.files)} files found no budget "
                           "or cost alert. One made in the console would not show here.")

    # Python --------------------------------------------------------------
    def _loop_of(self, f: Finding) -> tuple[list[str], int, str]:
        e = f.evidence[0]
        lines = self._lines(e.path)
        for item in f.evidence:
            if item.path == e.path and item.line:
                start, text = loop_around(lines, item.line)
                if start:
                    return lines, start, text
        return lines, 0, ""

    def _perf_call_in_loop(self, f: Finding) -> Verdict:
        lines, start, header = self._loop_of(f)
        if not start:
            return self._unchecked("The indentation shows no loop around this line.")
        small = re.search(r"\bin\s+range\(\s*(\d+)\s*\)", header)
        if small and int(small[1]) <= 10:
            return DISMISSED, f"The loop on line {start} runs only {small[1]} times."
        fixed = re.search(r"\bin\s+[\[(]([^\[\]()]*)[\])]\s*:", header)
        if fixed and re.fullmatch(r"\s*(?:(?:'[^']*'|\"[^\"]*\"|\d+)\s*,?\s*){1,10}", fixed[1]):
            return DISMISSED, f"The loop on line {start} goes over a short fixed list."
        if re.search(r"\bsleep\(", loop_body(lines, start)):
            return self._unchecked(f"The loop on line {start} waits between calls, so it may be "
                                   "polling on purpose.")
        return SUPPORTED, (f"Indentation puts the call inside the loop on line {start}, and that "
                           "loop has no small fixed length. How many items it handles is not "
                           "known from the files.")

    def _limit_in_loop(self, f: Finding, what: str) -> Verdict:
        lines, start, header = self._loop_of(f)
        if not start:
            return self._unchecked("The indentation shows no loop around this line.")
        body = loop_body(lines, start)
        if header.startswith(("for", "async for")):
            return DISMISSED, f"Line {start} is a for loop, which ends when its items run out."
        counter = re.search(r"(?m)^\s*(\w+)\s*(?:\+=|-=)\s*\d+", body)
        exits = re.search(r"(?m)^\s*(?:raise|break)\b", body)
        if counter and (re.search(rf"\b{re.escape(counter[1])}\b", header)
                        or (exits and re.search(rf"\bif\b.*\b{re.escape(counter[1])}\b", body))):
            return DISMISSED, (f"The loop on line {start} counts with {counter[1]} and stops at a "
                               "limit.")
        hint = LIMIT_HINT.search(header + "\n" + body)
        if hint:
            return self._unchecked(f"The loop on line {start} mentions {hint[0]}, which could be a "
                                   "limit.")
        return SUPPORTED, (f"A text search of the loop on line {start} found no counter, deadline "
                           f"or attempt limit. {what}")

    def _rel_unbounded_retry(self, f: Finding) -> Verdict:
        return self._limit_in_loop(f, "How often the call fails is not known from the files.")

    def _cost_llm_unbounded_loop(self, f: Finding) -> Verdict:
        return self._limit_in_loop(f, "How long it really runs depends on the model's answers.")

    def _call_of(self, f: Finding) -> str:
        return call_text(self._lines(f.evidence[0].path), f.evidence[0].line)

    def _rel_no_timeout(self, f: Finding) -> Verdict:
        call = self._call_of(f)
        if "(" not in call:
            return self._unchecked()
        if re.search(r"\btimeout\w*\s*=", call):
            return DISMISSED, "The call's own text sets a timeout."
        if "**" in call:
            return self._unchecked("The call passes extra settings that could hold a timeout.")
        if hit := self._search(r"setdefaulttimeout\(|\.request\s*=\s*.*partial\(|"
                               r"class\s+\w*\(.*HTTPAdapter"):
            return self._unchecked(f"{hit[0]}:{hit[1]} changes how requests are sent and could set "
                                   "a timeout.")
        return SUPPORTED, ("The whole call was read as text and has no timeout, and no file sets a "
                           "default one.")

    def _cost_llm_no_output_cap(self, f: Finding) -> Verdict:
        call = self._call_of(f)
        if "(" not in call:
            return self._unchecked()
        if re.search(CAP_WORDS, call):
            return DISMISSED, "The call's own text sets an output limit."
        if "**" in call:
            return self._unchecked("The call passes extra settings that could hold a limit.")
        if hit := self._search(CAP_WORDS):
            return self._unchecked(f"{hit[0]}:{hit[1]} mentions an output limit; whether this call "
                                   "uses it is not clear.")
        return SUPPORTED, ("The whole call was read as text and has no output limit, and no other "
                           "file mentions one. The model still has its own maximum.")

    # Prompts -------------------------------------------------------------
    def _prompt_duplicate(self, f: Finding) -> Verdict:
        texts = [re.findall(r"[a-z']{3,}", self._raw(f, i).lower())
                 for i in range(len(f.evidence)) if f.evidence[i].line]
        texts = [set(t) for t in texts if t]
        best = max((len(a & b) / min(len(a), len(b))
                    for i, a in enumerate(texts) for b in texts[i + 1:]), default=0)
        if best >= 0.7:
            return SUPPORTED, (f"A separate word comparison found {best:.0%} of the shorter line's "
                               "words in the other line. Whether the repetition is on purpose is "
                               "for a person to judge.")
        line = self._raw(f).lower()
        sentences = [s.strip() for s in re.split(r"[.!?]", line) if len(s.strip()) > 12]
        if any(a in b for i, a in enumerate(sentences) for b in sentences[i + 1:]):
            return SUPPORTED, "A text comparison found the same sentence start twice in this line."
        return self._unchecked("A word comparison did not clearly show a repetition.")

    def _prompt_filler(self, f: Finding) -> Verdict:
        found = next((m for i in range(len(f.evidence))
                      if (m := FILLER.search(self._raw(f, i)))), None)
        if not found:
            return self._unchecked()
        return SUPPORTED, (f'A separate phrase search found "{found[0]}". Removing it is a small '
                           "saving, and the effect on answers was not tested.")

    def _prompt_cache_order(self, f: Finding) -> Verdict:
        e = f.evidence[0]
        if re.search(r"\{\{?[^{}]+\}?\}|\$\{", self._raw(f)) and e.line < len(self._lines(e.path)):
            return CANDIDATE, ("A text search confirms the order: changing text comes before fixed "
                               "text. Whether moving it saves money depends on prompt length and "
                               "on caching, which the files do not show, so this stays a candidate.")
        return self._unchecked()

    # Security ------------------------------------------------------------
    # Tokens and repeated work ---------------------------------------------
    def _token_history_grows(self, f: Finding) -> Verdict:
        found = re.search(r"messages\s*=\s*([\w.]+)|input\s*=\s*([\w.]+)",
                          call_text(self._lines(f.evidence[0].path), f.evidence[0].line))
        if not found:
            return self._unchecked()
        name = re.escape(found[1] or found[2])
        lines, line = self._lines(f.evidence[0].path), f.evidence[0].line
        first, last = 1, len(lines)
        if not name.startswith("self"):          # a local list: only this function matters
            first = next((n for n in range(line, 0, -1) if re.match(r"\s*(?:async\s+)?def\s", lines[n - 1])
                          and indent(lines[n - 1]) < indent(lines[line - 1])), 1)
            last = next((n - 1 for n in range(first + 1, len(lines) + 1) if lines[n - 1].strip()
                         and indent(lines[n - 1]) <= indent(lines[first - 1])
                         and not lines[n - 1].lstrip().startswith((")", "#"))), last) if first > 1 else last
        text = without_comments("\n".join(lines[first - 1:last])[:MAX_SCAN])
        shorter = re.search(rf"\w*(?:trim|truncat|compact|summar|prune|shorten)\w*\([^)\n]*{name}\b",
                            text, re.I)
        if shorter:
            return CANDIDATE, (f"The text has {shorter[0][:60]!r}, which may shorten the history. "
                               "Kelinix cannot tell, so this stays a candidate.")
        if re.search(rf"{name}\s*\[\s*-|{name}\[\d*:|del\s+{name}\[|{name}\.(?:pop|clear)\(", text):
            return CANDIDATE, ("Another part of the file cuts this list. Whether it happens in time is "
                               "not clear, so this stays a candidate.")
        return SUPPORTED, ("A text search around the call found nothing that shortens the list. How "
                           "long real conversations get is not known from the files.")

    def _token_json_indent(self, f: Finding) -> Verdict:
        return self._text_confirms(f, r"\bindent\s*=\s*[\d'\"]", "This is the same line, read as "
                                   "text, so it mainly rules out a reading error.")

    def _token_cache_not_set(self, f: Finding) -> Verdict:
        hit = self._search_files(r"cache_control|cachePoint")
        if hit:
            return CANDIDATE, (f"{hit[0]}:{hit[1]} does set a cache marker. It may cover this call, so "
                               "this stays a candidate.")
        return SUPPORTED, ("A text search of every file found no cache marker. Whether calls come often "
                           "enough to gain from one is not known from the files.")

    def _token_no_usage_log(self, f: Finding) -> Verdict:
        hit = self._search_files(r"(?i)input_tokens|prompt_tokens|total_tokens|usage_metadata|"
                                 r"langsmith|langfuse|helicone|litellm|mlflow")
        if hit:
            return DISMISSED, f"{hit[0]}:{hit[1]} names a token count or a tracking tool."
        return SUPPORTED, ("A text search of every file, not only Python, found no token count and none "
                           "of six common tracking tools.")

    def _perf_client_per_call(self, f: Finding) -> Verdict:
        lines, line = self._lines(f.evidence[0].path), f.evidence[0].line
        if loop_around(lines, line)[0]:
            return SUPPORTED, "Indentation puts this line inside a loop."
        width = indent(lines[line - 1])
        for number in range(line - 1, 0, -1):
            if lines[number - 1].strip() and indent(lines[number - 1]) < width \
                    and re.match(r"\s*(?:async\s+)?def\s+\w*handler\w*\(\s*event", lines[number - 1]):
                return SUPPORTED, f"Indentation puts this line inside the handler on line {number}."
        return self._unchecked()

    def _perf_repeated_read(self, f: Finding) -> Verdict:
        path = re.search(r'"([^"]{1,300})" has a fixed name', f.why)
        if not path:
            return self._unchecked()
        written = self._search(re.escape(path[1]) + r"['\"]\s*\)?\s*(?:,\s*(?:mode\s*=\s*)?['\"][wax+]"
                               r"|\.write_text)")
        if written:
            return DISMISSED, (f"{written[0]}:{written[1]} writes to the same file, so reading it again "
                               "may be needed.")
        return SUPPORTED, ("A text search found no code in this project that writes to the file. Another "
                           "program could still change it.")

    def _text_confirms(self, f: Finding, pattern: str, limit: str) -> Verdict:
        if re.search(pattern, call_text(self._lines(f.evidence[0].path), f.evidence[0].line)
                     + self._raw(f)):
            return SUPPORTED, f"A raw text search finds the same setting on this line. {limit}"
        return self._unchecked()

    def _py_debug(self, f: Finding) -> Verdict:
        e = f.evidence[0]
        lines = self._lines(e.path)
        guard = next((n for n, x in enumerate(lines[:e.line], 1)
                      if re.match(r"if\s+__name__\s*==", x)), 0)
        if guard and indent(self._raw(f)):
            return CANDIDATE, (f"It is below the check on line {guard}, so it applies only when the "
                               "file is started directly. How it is started in production is not "
                               "known.")
        for number, line in enumerate(lines[e.line:], e.line + 1):
            if re.match(r"DEBUG\s*=(?!=)", line) and re.match(r"DEBUG\s*=(?!=)", self._raw(f)) \
                    and "True" not in line:
                return DISMISSED, f"Line {number} sets DEBUG again, which replaces this value."
        return self._text_confirms(f, r"(?i)debug['\"\]]*\s*=\s*True",
                                   "Which settings production uses is not known.")

    def _py_shell(self, f: Finding) -> Verdict:
        e = f.evidence[0]
        lines = self._lines(e.path)
        raw = "\n".join(lines[e.line - 1:e.line + 5]).split("\n\n")[0]
        for name in dict.fromkeys(re.findall(r"\{(\w+)\}|[+%]\s*(\w+)|\(\s*(\w+)\s*,", raw)):
            word = next(n for n in name if n)
            for number in range(e.line - 1, max(0, e.line - 60), -1):
                if source := re.match(rf"\s*{re.escape(word)}\s*=\s*(.+)", lines[number - 1]):
                    if re.search(r"request\.|input\(|argv|environ", source[1]):
                        return SUPPORTED, (f"Line {number} fills {word} from outside the program. "
                                           "Whether someone can reach it was not tested.")
        return self._unchecked("Where the command text comes from is not clear from this file.")

    def _py_yaml(self, f: Finding) -> Verdict:
        return self._text_confirms(f, r"yaml\.(?:unsafe_)?load", "Whether the document can come "
                                   "from an untrusted person was not tested.")

    def _py_tls(self, f: Finding) -> Verdict:
        return self._text_confirms(f, r"verify\s*=\s*False|_create_unverified_context",
                                   "Whether the call is used in production was not tested.")

    def _py_pickle(self, f: Finding) -> Verdict:
        return CANDIDATE, ("The risk depends on where the data comes from, which the files do not "
                           "show. It stays a candidate.")

    def _secret(self, f: Finding) -> Verdict:
        if re.search(r"AKIAIOSFODNN7EXAMPLE", self._raw(f)):
            return DISMISSED, "This is the sample key from AWS documentation, not a live one."
        return CANDIDATE, ("Only its shape or name was checked. Kelinix never tries a credential, "
                           "so ask the owner whether it is live.")

    _secret_key = _secret_literal = _secret

    def _dep_unpinned(self, f: Finding) -> Verdict:
        found = re.match(r"\s*([A-Za-z0-9._-]+)", self._raw(f))
        if not found:
            return self._unchecked()
        name = re.escape(found[1])
        here = f.evidence[0].path
        for path in sorted(self.context.files):
            file = PurePosixPath(path).name
            if path == here or not (file.startswith(("requirements", "constraints"))
                                    or file.endswith(".lock")):
                continue
            if re.search(rf"(?im)^\s*{name}\s*==", self.context.files[path][:MAX_SCAN]):
                return CANDIDATE, (f"{path} pins an exact version of {found[1]}. If installs use "
                                   "that file, this is not a problem.")
        return SUPPORTED, ("A text search found no exact version for it in any other "
                           "requirements, constraints or lock file.")

    def _ci_unpinned(self, f: Finding) -> Verdict:
        if re.search(r"@[0-9a-f]{40}\b", self._raw(f)):
            return DISMISSED, "The line does contain a full commit ID."
        return SUPPORTED, "A text search of the line finds a tag or branch, not a full commit ID."

    # Loops across files --------------------------------------------------
    def _loop_trigger(self, f: Finding) -> Verdict:
        """Search the raw files for the bucket, the write and any guard, ignoring the map."""
        parts = f.subject.split(" -> ")
        bucket, functions = parts[0].partition("@")[0], [p.partition("@")[0] for p in parts[1:]]
        notice = self._block_that_mentions("aws_s3_bucket_notification", [bucket])
        writes = [e for e in f.evidence if e.path.endswith(".py")
                  and re.search(r"put_object|upload_file|upload_fileobj|copy_object|\.copy\(",
                                "\n".join(self._lines(e.path)[max(0, e.line - 1):e.line + 3]))]
        if not notice or not writes:
            return self._unchecked("The raw text did not show both the trigger and the write.")
        for write in writes:
            if guard := self._guard(write.path, write.line):
                return guard
        if functions[0] not in notice[2]:
            return self._unchecked("The notification text does not name the function directly.")
        write = writes[-1]
        return SUPPORTED, (
            f"A text search that ignores the project map found the same loop: {notice[0]}:"
            f"{notice[1]} names {bucket} and {functions[0]}, and {write.path}:{write.line} writes "
            "a file. It also found no check in that code that skips the function's own output. "
            "Whether AWS would stop it early was not tested.")

    def _guard(self, path: str, line: int) -> Verdict | None:
        """Code above the write that skips files by the ending or start the function gives them."""
        lines = self._lines(path)
        near = "\n".join(lines[line - 1:line + 4])
        own = set(re.findall(r"['\"]([^'\"]{2,100})['\"]", near))
        start = line - 1
        while start > 0 and not re.match(r"\s*(?:async\s+)?def\b", lines[start - 1]):
            start -= 1
        for number in range(start + 1, line):
            match = re.match(r"\s*if\s+(not\s+)?\S*\.(endswith|startswith)\(\s*['\"]([^'\"]+)['\"]"
                             r"\s*\)\s*:(.*)", lines[number - 1])
            if not match:
                continue
            leaves = re.match(r"\s*(?:continue|return)\b",
                              match[4] if match[4].strip() else (lines + [""])[number])
            test = getattr(str, match[2])
            if leaves and own and (
                    (not match[1] and any(test(word, match[3]) for word in own))):
                return DISMISSED, (f"{path}:{number} skips files named like the ones this function "
                                   "writes, so its own output does not cause more work. Each "
                                   "output still starts one short extra run.")
            if leaves:
                return self._unchecked(f"{path}:{number} skips some files by name. Whether that "
                                       "stops the loop is not clear.")
        return None


AGENT = Critic()
