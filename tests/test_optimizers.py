import json
import tempfile
import unittest
from pathlib import Path

from eval.score_agents import score
from kelinix.diffs import apply_changes, parse_diff
from kelinix_agents import token_optimizer
from kelinix_agents.contracts import CANDIDATE, Context, ProjectGraph
from kelinix_agents.coordinator import known_assumptions, run_project
from kelinix_agents.token_optimizer import average_history

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "token_app"
PRICES = json.loads((ROOT / "kelinix_agents" / "data" / "pricing.json").read_text(encoding="utf-8"))
SETUP = "from anthropic import Anthropic\nclient = Anthropic()\n"
CALL = "client.messages.create(model='m', max_tokens=9, messages={})"


def run(files, assumptions=None):
    files = {"app.py": files} if isinstance(files, str) else files
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve() / "p"
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode("utf-8"))
        return run_project(root, assumptions)


def rules(files):
    return {f["rule"] for f in run(files)["findings"] if f["agent"] in
            {"token_optimizer", "code_optimizer"}} - {"TOKEN-NO-USAGE-LOG"}


def chat(body, call="messages", before="    messages = []\n", loop="    for q in qs:\n"):
    return SETUP + "def chat(qs):\n" + before + loop + \
        "        messages.append({'role': 'user', 'content': q})\n" + body + \
        "        r = " + CALL.format(call) + "\n    return r\n"


class TokenRuleTests(unittest.TestCase):
    def test_growing_history(self):
        self.assertEqual(rules(chat("")), {"TOKEN-HISTORY-GROWS"})
        klass = SETUP + ("class Bot:\n    def __init__(self):\n        self.log = []\n"
                         "    def reset(self):\n        self.log = []\n"
                         "    def ask(self, q):\n        self.log.append(q)\n        return "
                         + CALL.format("self.log") + "\n")
        self.assertEqual(rules(klass), {"TOKEN-HISTORY-GROWS"})
        nested = SETUP + ("def f(users):\n    for u in users:\n        messages = []\n        while u.more():\n"
                          "            messages.append(u.next())\n            r = "
                          + CALL.format("messages") + "\n")
        self.assertEqual(rules(nested), {"TOKEN-HISTORY-GROWS"})

    def test_history_that_is_kept_short_is_fine(self):
        for code in (chat("        messages = messages[-10:]\n"), chat("        del messages[:-10]\n"),
                     chat("        if len(messages) > 9:\n            messages.pop(0)\n"),
                     chat("", call="messages[-10:]"),
                     chat("", loop="    for q in range(4):\n"),
                     chat("", before="", loop="    for q in qs:\n        messages = []\n")):
            with self.subTest(code=code):
                self.assertNotIn("TOKEN-HISTORY-GROWS", rules(code))

    def test_history_given_to_a_trimming_helper_stays_a_candidate(self):
        found = run(chat("        trim_history(messages)\n"))["findings"]
        item = next(f for f in found if f["rule"] == "TOKEN-HISTORY-GROWS")
        self.assertEqual((item["status"], item["confidence"]), (CANDIDATE, "medium"))

    def test_same_call_in_a_loop(self):
        fixed = SETUP + "def f(xs, p):\n    for x in xs:\n        print(x, {})\n"
        self.assertEqual(rules(fixed.format(CALL.format("p"))), {"TOKEN-SAME-CALL"})
        self.assertEqual(rules(fixed.format(CALL.format("[x]"))), set())
        self.assertEqual(rules(fixed.format(CALL.format("p.next()"))), set())

    def test_json_layout(self):
        code = "import json\n" + SETUP + "def f(d):\n    text = json.dumps(d@)\n    return " \
            + CALL.format("[{'role': 'user', 'content': text}]") + "\n"
        self.assertEqual(rules(code.replace("@", ", indent=2")), {"TOKEN-JSON-INDENT"})
        self.assertEqual(rules(code.replace("@", "")), set())
        self.assertEqual(rules(code.replace("@", ", indent=None")), set())
        unrelated = "import json\n" + SETUP + "def save(d, f):\n    f.write(json.dumps(d, indent=2))\n"
        self.assertEqual(rules(unrelated), set())

    def test_cache_marker(self):
        code = SETUP + "def f(q):\n    return client.messages.create(model='m', max_tokens=9, " \
            "system={}, messages=[q])\n"
        long, short = repr("Rule about returns. " * 120), repr("Be brief.")
        self.assertEqual(rules(code.format(long)), {"TOKEN-CACHE-NOT-SET"})
        self.assertEqual(rules(code.format(short)), set())
        marked = '[{"type": "text", "text": ' + long + ', "cache_control": {"type": "ephemeral"}}]'
        self.assertEqual(rules(code.format(marked)), set())
        openai = "from openai import OpenAI\nc = OpenAI()\ndef f(q):\n    return c.chat.completions." \
            "create(model='m', max_tokens=9, messages=[{'role': 'system', 'content': " + long + "}, q])\n"
        self.assertNotIn("TOKEN-CACHE-NOT-SET", rules(openai))

    def test_whole_file_input(self):
        code = SETUP + "def f(path):\n    text = open(path).read()\n@    return " \
            + CALL.format("[{'role': 'user', 'content': text}]") + "\n"
        self.assertEqual(rules(code.replace("@", "")), {"TOKEN-WHOLE-INPUT"})
        self.assertEqual(rules(code.replace("@", "    if len(text) > 9000: raise ValueError\n")), set())
        self.assertEqual(rules(code.replace("@", "").replace("text}]", "text[:9000]}]")), set())

    def test_usage_log(self):
        base = SETUP + "def f(q):\n    r = " + CALL.format("[q]") + "\n    {}\n"
        names = {f["rule"] for f in run(base.format("return r"))["findings"]}
        self.assertIn("TOKEN-NO-USAGE-LOG", names)
        names = {f["rule"] for f in run(base.format("print(r.usage)"))["findings"]}
        self.assertNotIn("TOKEN-NO-USAGE-LOG", names)


class SpeedRuleTests(unittest.TestCase):
    def test_list_lookup(self):
        code = "def f(xs, lines):\n    known = {}\n    return [x for x in xs if x in known]\n"
        self.assertEqual(rules(code.format("list(lines)")), {"PERF-LIST-LOOKUP"})
        self.assertEqual(rules(code.format("set(lines)")), set())
        self.assertEqual(rules(code.format("'abc'")), set())
        self.assertEqual(rules("def f(x, ys):\n    known = list(ys)\n    return x in known\n"), set())
        grows = "def f(xs):\n    seen = list()\n    for x in xs:\n        if x not in seen:\n" \
            "            seen.append(x)\n"
        self.assertEqual(rules(grows), set())

    def test_client_setup(self):
        loop = "import boto3\ndef f(xs):\n    for x in xs:\n        c = boto3.client('s3'{})\n"
        self.assertEqual(rules(loop.format("")), {"PERF-CLIENT-PER-CALL"})
        self.assertEqual(rules(loop.format(", region_name=x")), set())
        handler = "import boto3\ndef {}(event, context):\n    return boto3.client('s3')\n"
        self.assertEqual(rules(handler.format("lambda_handler")), {"PERF-CLIENT-PER-CALL"})
        self.assertEqual(rules(handler.format("make")), set())
        self.assertEqual(rules("import boto3\nc = boto3.client('s3')\n"), set())

    def test_repeated_read(self):
        code = "def load():\n    with open('a.txt') as h:\n        return h.read()\n" \
            "def f(xs):\n    for x in xs:\n        print(load())\n"
        self.assertEqual(rules(code), {"PERF-REPEATED-READ"})
        self.assertEqual(rules("from functools import cache\n@cache\n" + code), set())
        found = run(code + "def g():\n    open('a.txt', 'w').write('x')\n")["findings"]
        self.assertEqual([f["status"] for f in found if f["rule"] == "PERF-REPEATED-READ"], ["dismissed"])

    def test_row_loop(self):
        code = "import pandas as pd\ndef f(d):\n    for i, r in d.{}():\n        print(r)\n"
        self.assertEqual(rules(code.format("iterrows")), {"PERF-ROW-LOOP"})
        self.assertEqual(rules(code.format("itertuples")), set())

    def test_hostile_files_do_not_stop_the_run(self):
        record = run({"a.py": "x = " + "(" * 3000, "b.py": "x = a" + ".b" * 20000,
                      "c.py": chat(""), "d.py": "\ufeffimport os\r\nx = '\u202e'\r"})
        self.assertIn("TOKEN-HISTORY-GROWS", {f["rule"] for f in record["findings"]})
        self.assertFalse([a for a in record["agents"] if a["state"] == "failed"])


class PlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = run_project(SAMPLE)
        cls.plan = cls.record["token_plan"]

    def context(self, **values):
        return Context({}, {}, ProjectGraph(), [], assumptions=values, pricing=PRICES)

    def test_sample_findings(self):
        found = {(f["rule"], f["subject"].split("::")[-1]) for f in self.record["findings"]
                 if f["agent"] in {"token_optimizer", "code_optimizer"}}
        self.assertEqual(found, {
            ("TOKEN-HISTORY-GROWS", "chat"), ("TOKEN-CACHE-NOT-SET", "chat"),
            ("TOKEN-JSON-INDENT", "chat"), ("TOKEN-JSON-INDENT", "tag_order"),
            ("TOKEN-SAME-CALL", "greetings"), ("TOKEN-NO-USAGE-LOG", "project"),
            ("PERF-REPEATED-READ", "chat"), ("PERF-CLIENT-PER-CALL", "upload"),
            ("PERF-ROW-LOOP", "late_orders"), ("PERF-LIST-LOOKUP", "late_orders")})

    def test_average_history_by_counting(self):
        for turns, kept in ((1, 6), (5, 6), (20, 6), (20, 0), (7, 3)):
            context = self.context(token_turns=turns, token_per_turn=100)
            want = sum(100 * min(n, kept) for n in range(turns)) / turns
            self.assertAlmostEqual(average_history(context, kept), want)
            self.assertAlmostEqual(average_history(context), 100 * (turns - 1) / 2)

    def test_plan_arithmetic(self):
        tokens, plan = self.plan["tokens"], self.plan
        start = 10_000 * ((tokens["fixed"] + tokens["history"] + tokens["new"]) * 2
                          + tokens["output"] * 10) / 1e6
        self.assertAlmostEqual(plan["start"], start, places=1)
        for before, after in zip(plan["steps"], plan["steps"][1:]):
            self.assertEqual(before["after"], after["before"])
        self.assertEqual(plan["end"], plan["steps"][-1]["after"])
        self.assertTrue(all(s["trade_off"] for s in plan["steps"]))

    def test_choices_change_nothing_until_a_person_sets_them(self):
        steps = {s["id"]: s for s in self.plan["steps"]}
        for key in ("route", "batch"):
            self.assertEqual(steps[key]["basis"], "your_choice")
            self.assertEqual(steps[key]["before"], steps[key]["after"])
        plan = run_project(SAMPLE, {"token_batch_percent": 100.0})["token_plan"]
        step = next(s for s in plan["steps"] if s["id"] == "batch")
        self.assertAlmostEqual(step["after"], step["before"] / 2, places=1)

    def test_cache_is_not_oversold_when_calls_are_rare(self):
        cost = token_optimizer.cache_cost(self.context(token_cache_hit_percent=0), 2000)
        self.assertEqual(sum(cost.monthly), 0)

    def test_no_plan_without_model_calls(self):
        self.assertIsNone(run("print('hello')\n")["token_plan"])
        self.assertIn("token_turns", known_assumptions())

    def test_drafts_apply_and_were_rechecked(self):
        files = {p.relative_to(SAMPLE).as_posix(): p.read_text(encoding="utf-8")
                 for p in SAMPLE.rglob("*") if p.is_file()}
        titles = {p["title"] for p in self.record["proposals"]}
        self.assertEqual(titles, {"Mark the fixed instructions for reuse", "Tighten the prompt",
                                  "Read the file once and keep it", "Send the data without extra spaces"})
        for item in self.record["proposals"]:
            self.assertEqual(item["check"]["outcome"], "eligible_for_human_review")
            changed = apply_changes(files, parse_diff(item["diff"]))
            for path in item["allowed_paths"]:
                if path.endswith(".py"):
                    compile(changed[path], path, "exec")

    def test_cached_read_draft_really_works(self):
        item = next(p for p in self.record["proposals"] if p["title"].startswith("Read the file"))
        before = (SAMPLE / "app" / "assistant.py").read_text(encoding="utf-8")
        after = apply_changes({"app/assistant.py": before}, parse_diff(item["diff"]))["app/assistant.py"]
        after = after.replace("from anthropic import Anthropic\n", "Anthropic = lambda: None\n") \
            .replace("prompts/support.txt", str(SAMPLE / "prompts" / "support.txt").replace("\\", "/"))
        space = {}
        exec(compile(after, "patched", "exec"), space)
        self.assertIs(space["load_prompt"](), space["load_prompt"]())


class FrozenCaseTests(unittest.TestCase):
    def test_scores_have_not_silently_changed(self):
        result = score()
        self.assertEqual([result[k] for k in ("tp", "fp", "fn", "tn")], [26, 0, 3, 32])
        self.assertEqual(sorted(result["missed"]), ["loop-05", "ret-04", "trig-04"])


if __name__ == "__main__":
    unittest.main()
