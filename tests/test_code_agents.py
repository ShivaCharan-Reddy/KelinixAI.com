"""Tests for the code efficiency agent, the prompt optimizer and their draft fixes."""
import ast
import json
import textwrap
import time
import unittest
from pathlib import Path

from kelinix.diffs import apply_changes, parse_diff
from kelinix_agents import code_efficiency, fixes_code, prompt_optimizer
from kelinix_agents.contracts import CANDIDATE, Context, ProjectGraph
from kelinix_agents.prompt_optimizer import check_preserved, optimize

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "costly_app"
PRICING = json.loads((ROOT / "kelinix_agents/data/pricing.json").read_text(encoding="utf-8"))
KNOWLEDGE = json.loads((ROOT / "kelinix_agents/data/knowledge.json").read_text(encoding="utf-8"))


def context(files, **more):
    return Context(files, {}, ProjectGraph(), [], pricing=PRICING, **more)


def sample_files():
    return {p.relative_to(SAMPLE).as_posix(): p.read_text(encoding="utf-8")
            for p in sorted(SAMPLE.rglob("*")) if p.is_file() and p.suffix != ".pyc"}


def scan(source, path="app.py", **more):
    ctx = context({path: textwrap.dedent(source)}, **more)
    return code_efficiency.AGENT.run(ctx), ctx


def rules(source, **more):
    return sorted(f.rule for f in scan(source, **more)[0].findings)


def patched(finding, ctx):
    """Proposal and the files after its diff went through the real diff reader."""
    proposal = fixes_code.propose(finding, ctx)
    if proposal is None:
        return None, None
    return proposal, apply_changes(ctx.files, parse_diff(proposal.diff))


def prompt_scan(text, path="prompts/a.txt"):
    ctx = context({path: text})
    return prompt_optimizer.AGENT.run(ctx), ctx


BOTO = 'import boto3\ntable = boto3.resource("dynamodb").Table("t")\ns3 = boto3.client("s3")\n'
AI = "from openai import OpenAI\nclient = OpenAI()\n"
CREATE = 'client.chat.completions.create(model="m", messages=[], max_tokens=9)'


class SampleTests(unittest.TestCase):
    def setUp(self):
        self.ctx = context(sample_files())
        self.result = code_efficiency.AGENT.run(self.ctx)

    def test_finds_exactly_the_deliberate_code_problems(self):
        found = {(f.rule, f.subject.split("::")[1]) for f in self.result.findings}
        self.assertEqual(found, {
            ("COST-LLM-NO-OUTPUT-CAP", "summarize"), ("REL-UNBOUNDED-RETRY", "notify"),
            ("REL-NO-TIMEOUT", "notify"), ("COST-LLM-UNBOUNDED-LOOP", "refine_until_good"),
            ("PERF-CALL-IN-LOOP", "report")})

    def test_findings_follow_the_contract(self):
        known = {m["id"] for m in KNOWLEDGE["mistakes"]}
        findings = self.result.findings + prompt_optimizer.AGENT.run(self.ctx).findings
        self.assertEqual(len({f.id for f in findings}), len(findings))
        for finding in findings:
            self.assertEqual(finding.status, CANDIDATE)
            self.assertIn(finding.mistake_id, known)
            self.assertNotIn("\u2014", json.dumps(finding.to_dict(), ensure_ascii=False))
            for item in finding.evidence:
                self.assertIn(item.path, self.ctx.files)
                self.assertGreater(item.line, 0)
            if finding.cost:
                self.assertEqual(len(finding.cost.monthly), 12)
                self.assertTrue(all(k in PRICING["prices"] for k in finding.cost.price_keys))
                self.assertTrue(all(a["editable"] and a["key"] for a in finding.cost.assumptions))

    def test_map_has_both_sides_of_the_storage_loop(self):
        edges = {(e.source, e.target, e.relation) for e in self.result.edges}
        handler = "app/worker.py::handler"
        self.assertLessEqual({
            (handler, "env:BUCKET", "reads"), (handler, "env:BUCKET", "writes"),
            (handler, "app/worker.py::refine_until_good", "calls"),
            ("app/worker.py::summarize", "external:llm_api", "calls"),
            ("app/worker.py::notify", "external:http", "calls"),
            ("app/worker.py::report", "external:aws_api", "calls")}, edges)
        nodes = {n.id for n in self.result.nodes}
        self.assertTrue(all({s, t} <= nodes for s, t, _ in edges))

    def test_every_draft_applies_alone_and_solves_its_finding(self):
        for finding in self.result.findings:
            with self.subTest(finding.rule):
                proposal, files = patched(finding, self.ctx)
                if finding.rule == "PERF-CALL-IN-LOOP":
                    self.assertIsNone(proposal)
                    continue
                ast.parse(files["app/worker.py"])
                left = code_efficiency.AGENT.run(context(files)).findings
                self.assertNotIn(finding.id, {f.id for f in left})
                self.assertEqual(len(left), len(self.result.findings) - 1)
                self.assertTrue(proposal.needs_input)
                self.assertEqual(proposal.allowed_paths, ["app/worker.py"])

    def test_drafts_can_be_made_again_on_changed_files(self):
        files = dict(self.ctx.files)
        for finding in self.result.findings:
            proposal, after = patched(finding, context(files))
            files = after or files
        left = code_efficiency.AGENT.run(context(files)).findings
        self.assertEqual([f.rule for f in left], ["PERF-CALL-IN-LOOP"])

    def test_assumptions_change_the_example_cost(self):
        changed = code_efficiency.AGENT.run(context(sample_files(), assumptions={"llm_extra_rounds": 100}))
        cost = {f.rule: f.cost for f in changed.findings}
        self.assertAlmostEqual(cost["COST-LLM-UNBOUNDED-LOOP"].monthly[0], 90.0)
        self.assertTrue(cost["COST-LLM-UNBOUNDED-LOOP"].unbounded)
        self.assertAlmostEqual(cost["COST-LLM-NO-OUTPUT-CAP"].monthly[0], 35.0)
        self.assertIsNone(cost["PERF-CALL-IN-LOOP"])

    def test_no_prices_means_no_cost(self):
        ctx = Context(sample_files(), {}, ProjectGraph(), [])
        findings = code_efficiency.AGENT.run(ctx).findings + prompt_optimizer.AGENT.run(ctx).findings
        self.assertEqual(len(findings), 8)
        self.assertTrue(all(f.cost is None for f in findings))


class CallInLoopTests(unittest.TestCase):
    def test_batchable_call(self):
        result, _ = scan(BOTO + "def f(ids):\n    return [table.get_item(Key={'id': i}) for i in ids]\n")
        self.assertEqual(result.findings[0].rule, "PERF-CALL-IN-LOOP")
        self.assertIn("100 keys", result.findings[0].remediation)
        self.assertIn("UnprocessedKeys", result.findings[0].trade_off)

    def test_no_batch_is_claimed_where_none_is_known(self):
        result, _ = scan(BOTO + "def f(ks):\n    for k in ks:\n        s3.get_object(Bucket='b', Key=k)\n")
        self.assertEqual(result.findings[0].severity, "low")
        self.assertIn("no batch form", result.findings[0].remediation)

    def test_other_kinds(self):
        self.assertEqual(rules("import requests as r\ndef f(us):\n    for u in us:\n        x = r.get(u, timeout=3)\n"),
                         ["PERF-CALL-IN-LOOP"])
        self.assertEqual(rules(AI + f"def f(xs):\n    for x in xs:\n        y = {CREATE[:-1]}, user=x)\n"),
                         ["PERF-CALL-IN-LOOP"])
        self.assertEqual(rules("import psycopg2\nconn = psycopg2.connect('')\ncur = conn.cursor()\n"
                               "for i in load():\n    cur.execute('SELECT 1 WHERE id=%s', (i,))\n"),
                         ["PERF-CALL-IN-LOOP"])

    def test_not_flagged(self):
        quiet = {
            "event records": "def handler(event, context):\n    for r in event['Records']:\n"
                             "        table.get_item(Key={'id': r['id']})\n",
            "event records by name": "def handler(event, context):\n    rs = event.get('Records', [])\n"
                                     "    for r in rs:\n        table.get_item(Key={'id': r['id']})\n",
            "paginator": "def f():\n    for page in s3.get_paginator('list_objects_v2').paginate(Bucket='b'):\n"
                         "        print(page)\n",
            "batch": "def f(gs):\n    for g in gs:\n        boto3.client('dynamodb').batch_get_item(RequestItems=g)\n",
            "batch writer": "def f(xs):\n    with table.batch_writer() as b:\n        for x in xs:\n"
                            "            b.put_item(Item=x)\n",
            "same call each time": "import time\ndef f():\n    for _ in range(60):\n"
                                   "        table.get_item(Key={'id': 1})\n        time.sleep(1)\n",
            "polling": "import time\ndef f(k):\n    while True:\n        x = s3.head_object(Bucket='b', Key=k)\n"
                       "        time.sleep(5)\n        if x: return\n",
            "small fixed list": "def f():\n    for k in ('a', 'b'):\n        table.get_item(Key={'id': k})\n",
            "first one that works": "import requests\ndef f(us):\n    for u in us:\n"
                                    "        return requests.get(u, timeout=1)\n",
            "function made in a loop": "def f(ids):\n    for i in ids:\n        def g():\n"
                                       "            table.get_item(Key={'id': i})\n",
            "unknown client": "def f(ids, cache):\n    for i in ids:\n        cache.get_item(Key=i)\n",
            "conditional write": "def f(xs):\n    for x in xs:\n"
                                 "        table.put_item(Item=x, ConditionExpression='a')\n",
        }
        for name, source in quiet.items():
            with self.subTest(name):
                self.assertEqual(rules(BOTO + source), [])

    def test_shadowed_import_is_not_the_library(self):
        self.assertEqual(rules("import requests\ndef f(requests):\n    requests.get('x')\n"), [])


class RetryAndTimeoutTests(unittest.TestCase):
    HEAD = "import time\nimport requests\n"

    def test_retry_variants(self):
        loop = "def f(u):\n    n = 0\n    while True:\n{}"
        try_ = ("        try:\n            return requests.get(u, timeout=1)\n"
                "        except requests.RequestException{}\n")
        cases = {
            "plain": (try_.format(": pass"), True),
            "wait but no limit": (try_.format(":\n            time.sleep(1)"), True),
            "raises": (try_.format(":\n            raise"), False),
            "counter in handler": (try_.format(":\n            n += 1\n            if n > 3: raise"), False),
            "counter in loop": ("        n += 1\n        if n > 3: raise ValueError\n" + try_.format(": pass"), False),
            "deadline in handler": (try_.format(":\n            if time.time() > n: give_up()"), False),
            "deadline": ("        if time.time() > n: raise ValueError\n" + try_.format(": pass"), False),
        }
        for name, (body, flagged) in cases.items():
            with self.subTest(name):
                self.assertEqual("REL-UNBOUNDED-RETRY" in rules(self.HEAD + loop.format(body)), flagged)

    def test_loops_that_are_not_retries(self):
        for source in (
            "def ask():\n    while True:\n        try:\n            return int(input())\n"
            "        except ValueError:\n            continue\n",
            "def serve(q):\n    while True:\n        try:\n            requests.post(q.get(), timeout=1)\n"
            "        except Exception:\n            pass\n"):
            self.assertNotIn("REL-UNBOUNDED-RETRY", rules(self.HEAD + source))

    def test_timeouts(self):
        flagged = ["requests.get('u')", "requests.get('u', timeout=None)", "requests.Session().post('u')",
                   "httpx.get('u', timeout=None)", "httpx.Client(timeout=None)",
                   "urllib.request.urlopen('u')"]
        quiet = ["requests.get('u', timeout=(1, 2))", "requests.get('u', **k)", "httpx.get('u')",
                 "httpx.Client()", "urllib.request.urlopen('u', None, 5)", "cache.get('u')"]
        head = "import requests, httpx, urllib.request\n"
        for call in flagged:
            with self.subTest(call):
                result, ctx = scan(head + f"x = {call}\n")
                self.assertEqual([f.rule for f in result.findings], ["REL-NO-TIMEOUT"])
                _, files = patched(result.findings[0], ctx)
                self.assertIn("timeout=10", files["app.py"])
        for call in quiet:
            with self.subTest(call):
                self.assertEqual(rules(head + f"x = {call}\n"), [])

    def test_unseen_arguments_are_reported_as_unclear(self):
        result, _ = scan("import requests\nk = {}\nrequests.get('u', **k)\n")
        self.assertTrue(any(n["what"] == "app.py:3" for n in result.not_checked))

    def test_fixing_one_call_keeps_the_id_of_the_next(self):
        result, ctx = scan("import requests\ndef f():\n    requests.get('a')\n    requests.get('b')\n")
        first, second = result.findings
        _, files = patched(first, ctx)
        self.assertEqual([f.id for f in code_efficiency.AGENT.run(context(files)).findings], [second.id])

    def test_retry_draft_behaves(self):
        """Run only our own draft of our own source, with fake libraries."""
        source = ("import requests\n\ndef f(u):\n    while True:\n        try:\n"
                  "            return requests.post(u, timeout=1)\n        except OSError:\n            continue\n")
        result, ctx = scan(source)
        _, files = patched(result.findings[0], ctx)
        text = files["app.py"]
        self.assertIn("import requests\nimport time\n", text)
        calls, waits = [], []

        class Fake:
            @staticmethod
            def post(u, timeout):
                calls.append(u)
                raise OSError("down")

            @staticmethod
            def sleep(seconds):
                waits.append(seconds)
        scope = {}
        exec(text.replace("import requests\nimport time\n", ""), {"requests": Fake, "time": Fake}, scope)
        scope["f"].__globals__.update(requests=Fake, time=Fake)
        with self.assertRaisesRegex(OSError, "down"):
            scope["f"]("x")
        self.assertEqual((len(calls), waits), (5, [1, 2, 4, 8]))

    def test_retry_draft_in_async_code_and_with_existing_wait(self):
        body = ("async def f(c, u):\n    while True:\n        try:\n            return requests.get(u, timeout=1)\n"
                "        except OSError as err:\n            print(err)\n            {}\n")
        result, ctx = scan("import asyncio\nimport requests\n" + body.format("continue"))
        text = patched(result.findings[0], ctx)[1]["app.py"]
        self.assertIn("await asyncio.sleep(2 ** attempt)", text)
        result, ctx = scan("import time\nimport requests\n" + body.replace("async ", "")
                           .format("time.sleep(3)\n            continue"))
        text = patched(result.findings[0], ctx)[1]["app.py"]
        self.assertEqual(text.count("sleep("), 1)

    def test_no_retry_draft_when_the_shape_is_unusual(self):
        for extra in ("        finally:\n            print(1)\n", "        else:\n            break\n",
                      "        print(2)\n"):
            result, ctx = scan("import time, requests\ndef f(u):\n    while True:\n        try:\n"
                               "            return requests.get(u, timeout=1)\n        except OSError:\n"
                               "            continue\n" + extra)
            for finding in result.findings:
                self.assertIsNone(fixes_code.propose(finding, ctx), extra)


class ModelCallTests(unittest.TestCase):
    def test_output_limits(self):
        head = AI + 'import boto3\nrt = boto3.client("bedrock-runtime")\nimport anthropic\nan = anthropic.Anthropic()\n'
        cases = [
            ('client.chat.completions.create(model="m", messages=[])', "max_completion_tokens=1000"),
            ('client.chat.completions.create(model="m", max_tokens=None)', "max_tokens=1000"),
            ('client.responses.create(model="m", input="x")', "max_output_tokens=1000"),
            ('rt.converse(modelId="m", messages=[])', '{"maxTokens": 1000}'),
            ('rt.converse(modelId="m", inferenceConfig={"temperature": 0})', '{"maxTokens": 1000, "temperature": 0}'),
            ('client.chat.completions.create(model="m", max_tokens=5)', None),
            ('client.chat.completions.create(model="m", max_completion_tokens=5)', None),
            ('client.responses.create(model="m", max_output_tokens=N)', None),
            ('rt.converse(modelId="m", inferenceConfig={"maxTokens": 5})', None),
            ('rt.converse(modelId="m", inferenceConfig=CFG)', None),
            ('client.chat.completions.create(**kw)', None),
            ('an.messages.create(model="m", messages=[])', None),
            ('client.embeddings.create(input="x")', None),
        ]
        for call, expected in cases:
            with self.subTest(call):
                result, ctx = scan(head + f"r = {call}\n")
                self.assertEqual(len(result.findings), 0 if expected is None else 1)
                if expected:
                    self.assertIn(expected, patched(result.findings[0], ctx)[1]["app.py"])

    def test_unrelated_messages_create(self):
        self.assertEqual(rules("from twilio.rest import Client\nc = Client()\nc.messages.create(to='x')\n"), [])

    def test_loops_the_model_controls(self):
        helper = AI + f"def ask(x):\n    return {CREATE}\ndef again(x):\n    return ask(x)\n"
        flagged = {
            "through two helpers": "def f(d):\n    while 'TODO' in d:\n        d = again(d)\n    return d\n",
            "length of the answer": "def f(d):\n    while len(d) > 9:\n        d = ask(d)\n",
            "tool loop": "def f(ms):\n    while True:\n        r = ask(ms)\n        ms.append(r)\n"
                         "        if r.done:\n            break\n",
        }
        quiet = {
            "counter": "def f(d):\n    n = 0\n    while 'TODO' in d and n < 5:\n        d = ask(d)\n        n += 1\n",
            "counter exit": "def f(d):\n    n = 0\n    while True:\n        d = ask(d)\n        n += 1\n"
                            "        if d.ok or n == 5:\n            return d\n",
            "history length": "def f(ms):\n    while True:\n        r = ask(ms)\n        ms.append(r)\n"
                              "        if r.done or len(ms) > 20:\n            break\n",
            "for": "def f(d):\n    for _ in range(5):\n        d = ask(d)\n        if d.ok: break\n",
            "service": "def f(q):\n    while True:\n        ask(q.get())\n",
            "person": "def f():\n    while True:\n        q = input()\n        if q == 'x': break\n        ask(q)\n",
            "clock": "import time\ndef f(d, end):\n    while 'TODO' in d and time.time() < end:\n        d = ask(d)\n",
        }
        for name, source in flagged.items():
            with self.subTest(name):
                result, ctx = scan(helper + source)
                self.assertEqual([f.rule for f in result.findings], ["COST-LLM-UNBOUNDED-LOOP"])
                self.assertIn("raise RuntimeError", patched(result.findings[0], ctx)[1]["app.py"])
        for name, source in quiet.items():
            with self.subTest(name):
                self.assertEqual(rules(helper + source), [])

    def test_loop_draft_allows_a_good_answer_in_the_last_round(self):
        source = AI + (f"def ask(d):\n    return {CREATE}\n\ndef f(d):\n    while 'TODO' in d:\n"
                       "        d = ask(d)\n    return d\n")
        result, ctx = scan(source)
        text = patched(result.findings[0], ctx)[1]["app.py"].split("def f(d):", 1)[1]
        for needed, ok in ((5, True), (6, False)):
            answers = iter(["TODO"] * (needed - 1) + ["done"])
            scope = {"ask": lambda d: next(answers)}
            exec("def f(d):" + text, scope)
            if ok:
                self.assertEqual(scope["f"]("TODO"), "done")
            else:
                self.assertRaises(RuntimeError, scope["f"], "TODO")

    def test_loop_in_a_try_block_gets_no_draft(self):
        result, ctx = scan(AI + f"def ask(d):\n    return {CREATE}\ndef f(d):\n    try:\n"
                           "        while 'TODO' in d:\n            d = ask(d)\n    except Exception:\n        return d\n")
        self.assertIsNone(fixes_code.propose(result.findings[0], ctx))


class MapTests(unittest.TestCase):
    def test_where_buckets_come_from(self):
        result, _ = scan('''
            import os
            from os import environ, getenv
            from boto3 import client as make
            s3 = make("s3")
            OUT = os.getenv("OUT", "x")
            class Job:
                def __init__(self):
                    self.s3 = make("s3")
                    self.bucket = environ["SELF"]
                def go(self, name):
                    local = os.environ.get("LOCAL")
                    s3.upload_file("f", OUT, "k")
                    self.s3.upload_fileobj(open("f"), self.bucket, "k")
                    s3.download_file("literal", "k", "f")
                    s3.copy_object(Bucket=local, Key="k", CopySource={"Bucket": getenv("SRC"), "Key": "k"})
                    s3.put_object(Bucket=name, Key="k")
            ''')
        self.assertEqual({(e.source, e.target, e.relation) for e in result.edges},
                         {("app.py::Job.go", "env:OUT", "writes"), ("app.py::Job.go", "env:SELF", "writes"),
                          ("app.py::Job.go", "name:literal", "reads"), ("app.py::Job.go", "env:LOCAL", "writes"),
                          ("app.py::Job.go", "env:SRC", "reads")})

    def test_two_values_for_one_name_is_unknown(self):
        result, _ = scan(BOTO + "import os\nB = os.environ['A']\nB = os.environ['C']\ns3.put_object(Bucket=B, Key='k')\n")
        self.assertEqual(result.edges, [])


class EditTests(unittest.TestCase):
    def test_line_ends_and_wide_characters(self):
        source = "import requests\r\nx = '\u00e9\U0001f600', requests.get('\u65e5\u672c')  # \u00fc\r\n"
        result, ctx = scan(source)
        _, files = patched(result.findings[0], ctx)
        self.assertEqual(files["app.py"], source.replace("\u672c')", "\u672c', timeout=10)"))

    def test_awkward_brackets(self):
        for call in ("requests.get(('u'))", "requests.get(\n    'u',\n)", "requests.get('u',)",
                     "requests.get(\n    'u'  # note)\n)", "requests.get(*a)", "requests.get(u for u in 'x')"):
            with self.subTest(call):
                result, ctx = scan(f"import requests\na = []\n{call}\n")
                proposal, files = patched(result.findings[0], ctx)
                if files is None:
                    self.assertIn("for u in", call)
                else:
                    self.assertEqual(rules(files["app.py"]), [])

    def test_no_newline_at_the_end(self):
        result, ctx = scan("import requests\nrequests.get('u')")
        self.assertEqual(patched(result.findings[0], ctx)[1]["app.py"],
                         "import requests\nrequests.get('u', timeout=10)")

    def test_a_changed_file_gets_no_stale_draft(self):
        result, ctx = scan("import requests\nrequests.get('u')\n")
        self.assertIsNone(fixes_code.propose(result.findings[0], context({"app.py": "x = 1\n"})))
        self.assertIsNone(fixes_code.propose(result.findings[0], context({})))


class PromptTests(unittest.TestCase):
    def setUp(self):
        self.ctx = context(sample_files())
        self.text = self.ctx.files["prompts/summarize.txt"]
        self.result = prompt_optimizer.AGENT.run(self.ctx)

    def test_sample_findings_share_one_draft(self):
        self.assertEqual(sorted(f.rule for f in self.result.findings), sorted(prompt_optimizer.RULES))
        drafts = [fixes_code.propose(f, self.ctx) for f in self.result.findings]
        self.assertEqual(len({d.id for d in drafts}), 1)
        self.assertEqual(set(drafts[0].finding_ids), {f.id for f in self.result.findings})
        self.assertIn("Meaning and answer quality were not tested.", drafts[0].explanation)
        files = apply_changes(self.ctx.files, parse_diff(drafts[0].diff))
        self.assertEqual(files["prompts/summarize.txt"],
                         "You are a helpful assistant that summarizes clinic documents.\n"
                         "Always write the summary in plain English.\nDo not include patient names.\n"
                         "Keep the summary to five sentences or fewer.\n"
                         "If the document is unreadable, answer exactly: UNREADABLE.\n"
                         "Request received at {{timestamp}} for {{user_name}}.\n")
        self.assertEqual(prompt_optimizer.AGENT.run(context(files)).findings, [])

    def test_a_dismissed_finding_is_left_out_of_the_draft(self):
        findings = self.result.findings
        order = next(f for f in findings if f.rule == "PROMPT-CACHE-ORDER")
        other = next(f for f in findings if f.rule == "PROMPT-DUPLICATE")
        order.status = "dismissed"
        ctx = context(self.ctx.files, findings=tuple(findings))
        proposal, files = patched(other, ctx)
        self.assertNotIn(order.id, proposal.finding_ids)
        self.assertTrue(files["prompts/summarize.txt"].startswith("Request received at"))
        self.assertIsNone(fixes_code.propose(order, ctx))

    def test_sentences_that_must_stay_apart(self):
        pairs = [
            ("Do include patient names.", "Do not include patient names."),
            ("Write at most 5 sentences today.", "Write at most 6 sentences today."),
            ("Write at most five sentences today.", "Write at most six sentences today."),
            ('Answer with "yes" when sure.', 'Answer with "Yes" when sure.'),
            ("Greet the user {{first}} politely.", "Greet the user {{last}} politely."),
            ("Do not always include a title.", "Do not include a title."),
            ("Write the summary in plain English.", "Write the summary in plain French."),
            ("Translate from English to French now.", "Translate from French to English now."),
            ("Don't mention other people's names.", "Do mention other people's names."),
            ("Send the report to US.", "Send the report to us."),
            ("Use a table in answers.", "Use the table in answers."),
        ]
        for one, two in pairs:
            with self.subTest(one):
                text = f"{one}\n{two}\n"
                self.assertEqual(prompt_optimizer.find_duplicates(text), [])
                self.assertTrue(check_preserved(text, one + "\n"))
                self.assertTrue(check_preserved(text, two + "\n"))

    def test_repeats_that_are_not_waste(self):
        texts = {
            "sections": "# Email\nKeep the answer very short.\n# Chat\nKeep the answer very short.\n",
            "labels": "For invoices:\n- Use plain English words.\nFor letters:\n- Use plain English words.\n",
            "steps": "1. Wait for the user.\n2. Ask a question.\n3. Wait for the user.\n",
            "code": "```\nprint the same line\nprint the same line\n```\n",
            "examples": "User: tell me a joke\nAssistant: no thank you friend\nUser: tell me a joke\n",
            "wrapped line": "Do not include\npatient names or ages.\nPlease highlight\npatient names or ages.\n",
            "branches": "{% if a %}\nKeep the answer short.\n{% else %}\nKeep the answer short.\n{% endif %}\n",
            "leaned on": "Keep the answer short.\nUse plain words here.\nKeep the answer short.\nThis applies to titles.\n",
        }
        for name, text in texts.items():
            with self.subTest(name):
                removed = {u.start for u, _ in prompt_optimizer.find_duplicates(text)}
                self.assertEqual(removed, set())
                self.assertIsNone(optimize(text))

    def test_filler_is_removed_only_when_grammar_survives(self):
        plain = prompt_optimizer.plain
        self.assertEqual(plain("Make sure to answer in order to help."), "Answer to help.")
        for text in ("Make sure you are polite.", "Make sure that the text is short.", "Make sure to not shout.",
                     'Say "in order to" exactly.', "It is important that you have a source."):
            self.assertEqual(plain(text), text)

    def test_cache_order(self):
        fixed = "".join(f"Rule {n} says to describe topic number {n} in full.\n" for n in range(12))
        early, late = "Today is {date}.\n" + fixed, fixed + "Today is {date}.\n"
        result, _ = prompt_scan(early)
        self.assertEqual([f.rule for f in result.findings], ["PROMPT-CACHE-ORDER"])
        self.assertIn("too short", result.findings[0].why)
        self.assertIsNone(result.findings[0].cost)
        self.assertEqual(optimize(early), late)
        self.assertEqual(prompt_scan(late)[0].findings, [])
        self.assertEqual(prompt_scan("Hi {name}.\nBe brief.\n")[0].findings, [])
        for unsafe in ("Use the date above.\n", "# Rules\nBe kind to people.\n", "```\nx\n```\n"):
            self.assertIsNone(optimize(early + unsafe))

    def test_check_preserved_names_what_was_lost(self):
        before = 'Write 3 lines for {{name}}. Always say "hi there" first. Never guess.\n'
        self.assertEqual(check_preserved(before, before), [])
        lost = "\n".join(check_preserved(before, "Write lines.\n"))
        for part in ("{{name}}", "3", '"hi there"', "Never guess"):
            self.assertIn(part, lost)
        self.assertTrue(check_preserved("Always answer in full.\n", "Answer in full.\n"))
        self.assertTrue(check_preserved("# A\nBe very kind.\n# B\nBe very kind.\n", "# A\nBe very kind.\n# B\n"))

    def test_which_files_are_prompts(self):
        for path in ("prompts/a.txt", "x/prompts/b.md", "a.prompt", "a.prompt.md", "a.prompt.txt",
                     "system_prompt.txt", "prompt.txt"):
            self.assertTrue(prompt_optimizer.is_prompt_file(path), path)
        for path in ("notes.txt", "prompts/README.md", "prompts/a.png", "prompter.txt", "prompts.py", "impromptu.md"):
            self.assertFalse(prompt_optimizer.is_prompt_file(path), path)

    def test_long_prompt_inside_python(self):
        body = ("You are a clerk.\nDo not include patient names.\nWrite in short, clear and simple sentences for everyone.\n"
                "Mention the date of every visit you find in the document.\nDo not include patient names.\n"
                "List each medicine once.\n")
        source = f'{AI}RULES = """{body}"""\n{CREATE[:-1].replace("[]", "[MSG]")})\n'.replace(
            "MSG", '{"role": "system", "content": RULES}')
        ctx = context({"app.py": source})
        result = prompt_optimizer.AGENT.run(ctx)
        self.assertEqual([f.rule for f in result.findings], ["PROMPT-DUPLICATE"])
        self.assertEqual(source.split("\n")[result.findings[0].evidence[0].line - 1], "Do not include patient names.")
        _, files = patched(result.findings[0], ctx)
        ast.parse(files["app.py"])
        self.assertEqual(files["app.py"].count("Do not include patient names."), 1)
        escaped = context({"app.py": source.replace(body, body.replace("\n", "\\n"))})
        for finding in prompt_optimizer.AGENT.run(escaped).findings:
            self.assertIsNone(fixes_code.propose(finding, escaped))

    def test_outside_text_in_the_system_prompt(self):
        call = 'client.chat.completions.create(max_tokens=9, messages=[{"role": "ROLE", "content": VALUE}])'
        def found(value, role="system", head="from flask import request\n", body=""):
            source = f"{AI}{head}def h(event, context):\n    {body}\n    {call}\n".replace("ROLE", role) \
                .replace("VALUE", value)
            return [f.rule for f in prompt_optimizer.AGENT.run(context({"app.py": source})).findings]
        rule = ["PROMPT-UNTRUSTED-IN-SYSTEM"]
        self.assertEqual(found('f"Help {request.args[\'q\']}"'), rule)
        self.assertEqual(found('"Help " + t', body="t = event['body']"), rule)
        for value, options in (("'Help'", {}), ('f"Help {request.args}"', {"role": "user"}),
                               ('f"Help {clean(request.args)}"', {}), ('f"Help {name}"', {}),
                               ('f"Help {request.args}"', {"head": "import mine as request\n"}),
                               ("TEXTS[request.args['q']]", {})):
            self.assertEqual(found(value, **options), [], value)


class HostileInputTests(unittest.TestCase):
    AGENTS = (code_efficiency.AGENT, prompt_optimizer.AGENT)

    def run_all(self, files):
        started = time.monotonic()
        ctx = context(files)
        results = [agent.run(ctx) for agent in self.AGENTS]
        for finding in [f for r in results for f in r.findings][:6]:
            fixes_code.propose(finding, ctx)
        self.assertLess(time.monotonic() - started, 30)
        return results

    def test_unreadable_python(self):
        bad = {"a.py": "def f(:\n", "b.py": "x = 1\0", "c.py": "(" * 50_000, "d.py": "", "e.py": "\ufeffx = 1\r",
               "f.py": "x = " + "-" * 20_000 + "1", "g.py": "# \ud800\nx = 1\n", "h.py": "a" + ".b()" * 3000,
               "i.py": "x = " + "+".join(["1"] * 20_000)}
        code = self.run_all({**bad, "ok.py": "import requests\nrequests.get('u')\n"})[0]
        self.assertEqual([f.evidence[0].path for f in code.findings], ["ok.py"])
        named = {n["what"] for n in code.not_checked}
        self.assertLessEqual({"a.py", "b.py", "c.py"}, named)

    def test_large_python(self):
        code = self.run_all({
            "big.py": "x = 1\n" * 400_000,
            "many.py": AI + "".join(f"def f{n}(d):\n    while 'a' in d:\n        d = {CREATE}\n" for n in range(300)),
            "chain.py": "while c:\n" + "".join(f"    a{n} = a{n + 1}\n" for n in range(3000)),
            "long.py": "import requests\nrequests.get('" + "u" * 300_000 + "')\n"})[0]
        self.assertIn("big.py", {n["what"] for n in code.not_checked})
        self.assertEqual(len(code.findings), 301)
        self.assertTrue(all(len(e.text) <= 200 for f in code.findings for e in f.evidence))

    def test_strange_prompts(self):
        prompts = {
            "prompts/long.txt": "please " * 25_000, "prompts/braces.txt": "{" * 100_000,
            "prompts/quotes.txt": "\"'`" * 30_000, "prompts/dots.txt": "A. " * 50_000,
            "prompts/same.txt": "Do not include names.\n" * 8000, "prompts/huge.txt": "x" * 300_000,
            "prompts/filler.txt": "Make sure to " * 10_000, "prompts/empty.txt": "", "prompts/nul.txt": "\0\x1b[31m hi you.\n" * 3,
            "prompts/roles.txt": "".join(f"You are a helper {n}. " for n in range(5000)),
            "prompts/spaces.txt": "a" + " " * 150_000 + "b", "prompts/cr.txt": "a b c d.\ra b c d.\r"}
        result = self.run_all(prompts)[1]
        self.assertIn("prompts/huge.txt", {n["what"] for n in result.not_checked})
        self.assertTrue(all(e.text.isprintable() for f in result.findings for e in f.evidence))

    def test_secrets_are_masked(self):
        key = "AKIA" + "A" * 16
        code, prompt = self.run_all({
            "a.py": f"import requests\nrequests.get('https://u:hunter22@h/{key}')\n",
            "prompts/a.txt": f"Use the key {key} here.\nUse the key {key} here.\n"})
        shown = json.dumps([f.to_dict() for f in code.findings + prompt.findings])
        self.assertTrue(code.findings and prompt.findings)
        self.assertNotIn(key, shown)
        self.assertNotIn("hunter22", shown)


if __name__ == "__main__":
    unittest.main()
