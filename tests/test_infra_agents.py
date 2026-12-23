"""Tests for the infrastructure and cost agents. Run: python3 -m unittest tests.test_infra_agents"""
from __future__ import annotations

import json
import time
import unittest
from pathlib import Path

from kelinix.diffs import apply_changes, parse_diff
from kelinix_agents import cloud_cost, costs, fixes_infra, hcl, mapper, precautions
from kelinix_agents.contracts import (DISMISSED, Context, Edge, Evidence, Finding, Node,
                                      ProjectGraph)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "samples" / "costly_app"
KNOWLEDGE = json.loads((ROOT / "kelinix_agents/data/knowledge.json").read_text("utf-8"))


def context(files, findings=(), graph=None, **assumptions):
    if isinstance(files, str):
        files = {"main.tf": files}
    return Context(files, {}, graph or ProjectGraph(), hcl.parse_files(files)[0],
                   tuple(findings), assumptions)


def scan(files, **assumptions):
    return cloud_cost.AGENT.run(context(files, **assumptions))


def hits(files, rule=None, **assumptions):
    """Findings without the project-level budget one, unless asked for by rule."""
    return [f for f in scan(files, **assumptions).findings
            if (f.rule == rule if rule else f.rule != "COST-NO-BUDGET")]


def states(files, findings=(), graph=None):
    found = precautions.AGENT.run(context(files, findings, graph)).precautions
    return {p.id: p for p in found}


def sample():
    return {p.relative_to(SAMPLE).as_posix(): p.read_text("utf-8")
            for p in sorted(SAMPLE.rglob("*")) if p.is_file()}


def fix(files, rule):
    """Draft for the first finding of a rule and the files after applying it."""
    ctx = context(files)
    finding = next(f for f in cloud_cost.AGENT.run(ctx).findings if f.rule == rule)
    draft = fixes_infra.propose(finding, ctx)
    return draft, apply_changes(ctx.files, parse_diff(draft.diff)) if draft else None


LOG = 'resource "aws_cloudwatch_log_group" "api" {\n  name = "/app/api"\n}\n'
BUCKET = ('resource "aws_s3_bucket" "data" {\n  bucket = "demo-data"\n}\n'
          'resource "aws_s3_bucket_versioning" "data" {\n  bucket = aws_s3_bucket.data.id\n'
          '  versioning_configuration {\n    status = "Enabled"\n  }\n}\n')


def lifecycle(body, bucket="aws_s3_bucket.data.id"):
    return ('resource "aws_s3_bucket_lifecycle_configuration" "data" {\n'
            f'  bucket = {bucket}\n{body}}}\n')


class ParserTests(unittest.TestCase):
    def one(self, text):
        blocks, errors = hcl.parse("main.tf", text)
        self.assertEqual(errors, [])
        return blocks[0]

    def test_values_comments_and_positions(self):
        text = ('# note { "\nresource "aws_x" "y" { // open\n  a = 5 # five\n  b = -1.5\n'
                '  c = ["x", 2, [true]]\n  /* { \n */ d = "q\\"\\u00e9 $${x}"\n'
                '  e = "a-${var.z}"\n  f = null\n  g = [\n    1,\n    2,\n  ]\n}\n')
        block = self.one(text)
        self.assertEqual((block.address, block.line, block.end_line), ("aws_x.y", 2, 14))
        self.assertEqual([block.get(k) for k in "abcdefg"],
                         [5, -1.5, ["x", 2, [True]], 'q"\u00e9 ${x}', None, None, [1, 2]])
        self.assertEqual(block.attrs["d"].line, 7)
        value = block.attrs["a"]
        self.assertEqual(text[value.start:value.end], "5")
        self.assertEqual((text[block.open], text[block.close]), ("{", "}"))

    def test_expressions_are_unknown_but_keep_references(self):
        block = self.one('resource "aws_x" "y" {\n'
                         '  a = var.big ? aws_s3_bucket.a.id : data.aws_ami.b.id\n'
                         '  b = lookup(local.m, "aws_not.a_ref")\n'
                         '  c = "arn:${aws_sqs_queue.q[0].arn}/${upper("aws_no.t")}"\n'
                         '  d = [for s in aws_subnet.s : s.id]\n  e = 1 + 2\n}\n')
        self.assertTrue(all(v.literal is None for v in block.attrs.values()))
        self.assertEqual(block.attrs["a"].refs, ("aws_s3_bucket.a", "data.aws_ami.b"))
        self.assertEqual(block.attrs["b"].refs, ())
        self.assertEqual(block.attrs["c"].refs, ("aws_sqs_queue.q",))
        self.assertEqual(block.attrs["d"].refs, ("aws_subnet.s",))

    def test_maps_nested_blocks_and_one_line_blocks(self):
        block = self.one('resource "aws_x" "y" {\n  tags = { Name = "n", "a:b" : var.c }\n'
                         '  m = merge(var.t, { a = 1 })\n  filter {}\n  rule { days = 3 }\n'
                         '  dynamic "rule" {\n    for_each = var.r\n    content {}\n  }\n}\n')
        self.assertEqual(block.attrs["tags"].items["Name"].literal, "n")
        self.assertIsNone(block.attrs["tags"].items["a:b"].literal)
        self.assertIsNone(block.attrs["m"].items)
        self.assertEqual(block.first("rule").get("days"), 3)
        self.assertTrue(block.has_dynamic("rule"))
        self.assertFalse(block.has_dynamic("filter"))

    def test_heredocs(self):
        block = self.one('resource "aws_x" "y" {\n  a = <<-EOT\n    one }\n      two "\n    EOT\n'
                         '  b = <<E\n${aws_sqs_queue.q.arn}\nE\n  c = 1\n}\n')
        self.assertEqual(block.get("a"), 'one }\n  two "\n')
        self.assertIsNone(block.get("b"))
        self.assertEqual(block.attrs["b"].refs, ("aws_sqs_queue.q",))
        self.assertEqual((block.get("c"), block.attrs["c"].line), (1, 9))

    def test_crlf_bom_and_unicode(self):
        block = self.one('\ufeffresource "aws_x" "caf\u00e9" {\r\n  n = "\u00fc\U0001f600"\r\n}\r\n')
        self.assertEqual((block.address, block.get("n"), block.end_line),
                         ("aws_x.caf\u00e9", "\u00fc\U0001f600", 3))

    def test_malformed_input_is_reported_and_later_blocks_survive(self):
        for broken in ('x = "abc\n', "= 5\n", "]\n", "}\n", "foo bar\n", '"a" = 1\n', "a =\n",
                       'resource "aws_x" {\n}\n', 'resource "a\\nb" "c" {}\n', "x = [1\n]]\n",
                       "\0\x01\n"):
            blocks, errors = hcl.parse("main.tf", broken + LOG)
            self.assertTrue(errors, broken)
            self.assertIn("aws_cloudwatch_log_group.api", [b.address for b in blocks], broken)

    def test_unclosed_parts_are_reported_and_left_out(self):
        for broken in (LOG[:-2], 'a = <<EOT\nnever\n', '/* never', 'x = "${', "x = [",
                       'resource "aws_x" "y" {\n b {\n'):
            blocks, errors = hcl.parse("main.tf", broken)
            self.assertEqual(blocks, [], broken)
            self.assertTrue(errors, broken)

    def test_deep_nesting_is_capped(self):
        blocks, errors = hcl.parse("main.tf", "a {\n" * 60 + "}\n" * 60 + LOG)
        self.assertEqual(blocks[-1].address, "aws_cloudwatch_log_group.api")
        self.assertIn("nested", errors[0]["reason"])
        for value in ("[" * 50 + "]" * 50, "{a=" * 50 + "1" + "}" * 50):
            blocks, errors = hcl.parse("main.tf", f"b {{\n  x = {value}\n}}\n")
            self.assertIn("nested", errors[0]["reason"])
            self.assertIsNone(blocks[0].get("x"))

    def test_one_megabyte_inputs_finish(self):
        size = 1_000_000
        hard = [LOG * (size // len(LOG)), "x = " + "[" * size, 'x = "${\n' * (size // 8),
                "x = <<E\n" + "%{a}" * (size // 4) + "\nE\n", "a {\n" * (size // 4)]
        size = 200_000
        cases = hard + ["{" * size, "a {\n" * (size // 4), "x = " + "[" * size, '"' * size,
                 'x = "${\n' * (size // 8), "/*" * (size // 2), "x = <<E\n" * (size // 8),
                 "x = <<E\n" + "%{a}" * (size // 4) + "\nE\n", "x = " + "a_b." * (size // 4),
                 'x = "' + "\\" * size, 'x="a\n' * (size // 5), "}" * size, "x = " + "9" * size,
                 "x = <<" + " " * size]
        for text in cases:
            start = time.perf_counter()
            _, errors = hcl.parse("main.tf", text)
            self.assertLess(time.perf_counter() - start, 30, text[:10])  # generous on purpose
            self.assertLessEqual(len(errors), hcl.MAX_ERRORS + 1)

    def test_every_cut_of_the_sample_is_survivable(self):
        text = sample()["infra/main.tf"]
        for stop in range(0, len(text), 23):
            hcl.parse("main.tf", text[:stop])
            hcl.parse("main.tf", text[stop:])
            scan(text[:stop] + "\n" + text[stop + 5:])


class ScopeTests(unittest.TestCase):
    def retention(self, files):
        blocks = hcl.parse_files(files)[0]
        scope = hcl.Scope(blocks, files)
        group = next(b for b in blocks if b.type == "aws_cloudwatch_log_group")
        return scope.number(group, "retention_in_days")

    GROUP = 'resource "aws_cloudwatch_log_group" "a" {\n  retention_in_days = var.days\n}\n'

    def test_default_local_and_tfvars(self):
        default = 'variable "days" {\n  default = 7\n}\n'
        got = self.retention({"a.tf": self.GROUP + default})
        self.assertEqual((got.value, got.how), (7, "default value of variable days"))
        self.assertEqual(self.retention({"a.tf": self.GROUP + 'variable "days" {}\n'}).state,
                         "unknown")
        self.assertEqual(self.retention({"a.tf": self.GROUP}).state, "unknown")
        self.assertEqual(self.retention({"a.tf": self.GROUP + default,
                                         "terraform.tfvars": "days = 9\n"}).value, 9)
        self.assertEqual(self.retention({"a.tf": self.GROUP + default,
                                         "prod.tfvars": "days = 9\n"}).state, "unknown")
        self.assertEqual(self.retention({"a.tf": self.GROUP + 'variable "days" {\n  default = null'
                                                              "\n}\n"}).state, "absent")

    def test_module_callers_decide(self):
        files = {"m/a.tf": self.GROUP + 'variable "days" {\n  default = 0\n}\n',
                 "main.tf": 'module "x" {\n  source = "./m"\n  days = 30\n}\n'}
        self.assertEqual(self.retention(files).value, 30)
        files["main.tf"] += 'module "y" {\n  source = "./m"\n}\n'
        self.assertEqual(self.retention(files).state, "unknown")

    def test_loops_in_locals_end(self):
        text = ('locals {\n  a = local.b\n  b = local.a\n}\n'
                + self.GROUP.replace("var.days", "local.a"))
        self.assertEqual(self.retention({"a.tf": text}).state, "unknown")

    def test_numbers_must_be_sane(self):
        for raw, state in (('"30"', "known"), ("true", "unknown"), ("[1]", "unknown"),
                           ("1e300", "unknown"), ('"abc"', "unknown")):
            self.assertEqual(self.retention({"a.tf": self.GROUP.replace("var.days", raw)}).state,
                             state, raw)


class CostTests(unittest.TestCase):
    def test_shapes(self):
        ctx = context("")
        self.assertEqual(costs.flat(2.5), [2.5] * 12)
        growing = costs.accumulating(10, 0.03)
        self.assertEqual(len(growing), 12)
        self.assertEqual(growing, sorted(growing))
        self.assertLess(growing[0], growing[-1])
        self.assertEqual(costs.accumulating(10, 0.03, 9999), [0.0] * 12)
        self.assertEqual(costs.runaway(1, 1), [730.0] * 12)
        self.assertEqual(costs.price(ctx, "nat_gateway_hour"), 0.045)
        with self.assertRaises(KeyError):
            costs.price(ctx, "no_such_price")

    def test_prices_come_from_the_context(self):
        ctx = context("")
        for table in ({"prices": {"nat_gateway_hour": {"value": 9}}}, {"nat_gateway_hour": 9}):
            ctx.pricing = table
            self.assertEqual(costs.price(ctx, "nat_gateway_hour"), 9)

    def test_defaults_are_inside_their_limits(self):
        for key, item in costs.ASSUMPTIONS.items():
            self.assertTrue(item["min"] <= item["value"] <= item["max"], key)
            self.assertEqual(set(item), {"name", "value", "unit", "min", "max"})

    def test_overrides_are_clamped_and_bad_ones_ignored(self):
        self.assertEqual(costs.assume(context("", log_gb_per_day=-5), "log_gb_per_day"), 0)
        self.assertEqual(costs.assume(context("", log_gb_per_day=float("nan")),
                                      "log_gb_per_day"), 5)


class FindingTests(unittest.TestCase):
    def test_sample(self):
        found = {(f.rule, f.subject) for f in scan(sample()).findings}
        self.assertEqual(found, {
            ("COST-LOG-RETENTION", "aws_cloudwatch_log_group.summarizer"),
            ("COST-LOG-RETENTION", "aws_cloudwatch_log_group.importer"),
            ("COST-S3-LIFECYCLE", "aws_s3_bucket.uploads"),
            ("COST-EBS-GP2", "aws_instance.batch"), ("COST-EBS-GP2", "aws_ebs_volume.scratch"),
            ("COST-EBS-UNATTACHED", "aws_ebs_volume.scratch"), ("COST-NAT", "aws_nat_gateway.main"),
            ("COST-INSTANCE-ALWAYS-ON", "aws_instance.batch"),
            ("COST-ASG-CEILING", "aws_autoscaling_group.web"),
            ("COST-DATABRICKS-AUTOTERMINATION", "databricks_cluster.analytics"),
            ("COST-LAMBDA-MEMORY-TIMEOUT", "aws_lambda_function.summarizer"),
            ("COST-NO-BUDGET", "project")})

    def test_every_cost_is_traceable(self):
        known = {m["id"] for m in KNOWLEDGE["mistakes"]}
        for finding in scan(sample()).findings:
            self.assertTrue(finding.mistake_id in known | {""})
            self.assertEqual(finding.status, "candidate")
            if finding.cost is None:
                self.assertIn("No cost is shown", finding.why)
                continue
            self.assertEqual(len(finding.cost.monthly), 12)
            self.assertTrue(finding.cost.formula and finding.cost.price_keys)
            for item in finding.cost.assumptions:
                self.assertEqual(set(item), {"name", "value", "unit", "editable", "key"})
                self.assertEqual(item["editable"], item["key"] in costs.ASSUMPTIONS)

    def test_plain_words(self):
        for finding in scan(sample()).findings:
            for text in (finding.title, finding.why, finding.remediation, finding.trade_off):
                self.assertNotIn("\u2014", text)

    def test_log_retention(self):
        finding = hits(LOG)[0]
        self.assertEqual(finding.evidence[0].kind, "absence")
        self.assertIn("retention does not reduce that", finding.cost.summary)
        self.assertNotEqual(finding.cost.monthly, hits(LOG, log_gb_per_day=50)[0].cost.monthly)
        self.assertEqual(len(hits(LOG.replace("}", "  retention_in_days = 0\n}"))), 1)
        for line in ("retention_in_days = 14", 'log_group_class = "DELIVERY"', "count = 0"):
            self.assertEqual(hits(LOG.replace("}", f"  {line}\n}}")), [], line)

    def test_unknown_retention_is_noted_and_not_flagged(self):
        out = scan(LOG.replace("}", "  retention_in_days = var.keep\n}"))
        self.assertFalse([f for f in out.findings if f.rule == "COST-LOG-RETENTION"])
        self.assertIn("aws_cloudwatch_log_group.api", out.not_checked[0]["what"])

    def test_audit_logs_get_low_confidence_and_no_draft(self):
        text = LOG.replace("api", "audit")
        self.assertEqual(hits(text)[0].confidence, "low")
        self.assertIsNone(fix(text, "COST-LOG-RETENTION")[0])

    def test_count_and_for_each(self):
        one = hits(LOG)[0].cost.monthly[-1]
        three = hits(LOG.replace("}", "  count = 3\n}"))[0]
        self.assertAlmostEqual(three.cost.monthly[-1], one * 3, places=1)
        maybe = hits(LOG.replace("}", "  count = var.on ? 1 : 0\n}"))[0]
        self.assertEqual((maybe.confidence, maybe.cost.monthly[-1]), ("low", one))
        self.assertIn("for one copy", hits(LOG.replace("}", "  for_each = var.x\n}"))[0]
                      .cost.summary)

    def test_bucket_with_versions_and_no_rule(self):
        finding = hits(BUCKET)[0]
        self.assertEqual((finding.rule, finding.subject), ("COST-S3-LIFECYCLE",
                                                           "aws_s3_bucket.data"))
        inline = ('resource "aws_s3_bucket" "data" {\n  versioning {\n    enabled = true\n  }\n')
        self.assertEqual(len(hits(inline + "}\n")), 1)
        self.assertEqual(hits(inline + "  lifecycle_rule {\n    enabled = true\n    "
                              "noncurrent_version_expiration {\n      days = 9\n    }\n  }\n}\n"),
                         [])

    def test_bucket_that_is_fine_or_unknown(self):
        expire = ('  rule {\n    id = "x"\n    status = "Enabled"\n'
                  "    noncurrent_version_expiration {\n      noncurrent_days = 9\n    }\n  }\n")
        tier = expire.replace("expiration", "transition")
        for text in (BUCKET + lifecycle(expire), BUCKET + lifecycle(tier),
                     BUCKET + lifecycle(expire, '"demo-data"'),
                     BUCKET + lifecycle(expire, "var.bucket"),
                     BUCKET + lifecycle('  dynamic "rule" {\n    for_each = var.r\n  }\n'),
                     BUCKET.replace('"Enabled"', '"Suspended"'),
                     BUCKET.replace('"Enabled"', "var.status"),
                     'resource "aws_s3_bucket" "plain" {\n  bucket = "p"\n}\n'):
            self.assertEqual(hits(text), [], text)
        current_only = expire.replace("noncurrent_version_expiration", "expiration")
        self.assertEqual(len(hits(BUCKET + lifecycle(current_only))), 1)
        self.assertEqual(len(hits(BUCKET + lifecycle(expire.replace("Enabled", "Disabled")))), 1)

    def test_volumes(self):
        volume = 'resource "aws_ebs_volume" "d" {\n  size = 100\n  type = "gp3"\n}\n'
        finding = hits(volume)[0]
        self.assertEqual((finding.rule, finding.confidence, finding.cost.monthly[0]),
                         ("COST-EBS-UNATTACHED", "medium", 8.0))
        attach = ('resource "aws_volume_attachment" "d" {\n  volume_id = %s\n}\n')
        self.assertEqual(hits(volume + attach % "aws_ebs_volume.d.id"), [])
        self.assertEqual(hits(volume + attach % "var.other")[0].confidence, "low")
        self.assertEqual(hits(volume + 'output "v" {\n  value = aws_ebs_volume.d.id\n}\n'), [])
        self.assertEqual(hits(volume.replace("}", "  lifecycle {\n    prevent_destroy = true\n"
                                                  "  }\n}")), [])
        self.assertIsNone(hits(volume.replace("100", "var.size"))[0].cost)

    def test_gp2_in_templates_and_through_variables(self):
        text = ('resource "aws_launch_template" "t" {\n  block_device_mappings {\n    ebs {\n'
                '      volume_type = "gp2"\n      volume_size = 50\n    }\n  }\n}\n')
        self.assertIn("for each machine", hits(text)[0].cost.summary)
        self.assertEqual(hits(text.replace('"gp2"', "var.kind")), [])
        self.assertEqual(hits(text.replace('"gp2"', '"io2"')), [])

    def test_nat_advice_depends_on_use(self):
        nat = 'resource "aws_nat_gateway" "n" {\n  subnet_id = "s"\n}\n'
        self.assertNotIn("endpoint", hits(nat)[0].remediation)
        table = 'resource "aws_dynamodb_table" "t" {\n  name = "t"\n}\n'
        self.assertIn("uses DynamoDB.", hits(nat + table)[0].remediation)
        self.assertIn("not what you would save", hits(nat)[0].cost.summary)

    def machine(self, tags, extra=""):
        return ('resource "aws_instance" "m" {\n  instance_type = "t3.medium"\n'
                f"  tags = {tags}\n}}\n{extra}")

    def test_non_production_machine(self):
        finding = hits(self.machine('{ Environment = "dev" }'))[0]
        self.assertEqual((finding.rule, finding.confidence), ("COST-INSTANCE-ALWAYS-ON", "medium"))
        self.assertAlmostEqual(finding.cost.monthly[0], 510 * 0.0416, places=2)
        self.assertEqual(hits(self.machine('{ Name = "api-non-prod" }'))[0].confidence, "low")
        odd = self.machine('{ Env = "qa" }').replace("t3.medium", "x9.huge")
        self.assertIsNone(hits(odd)[0].cost)

    def test_machines_that_must_not_be_flagged(self):
        stop = ('resource "aws_scheduler_schedule" "s" {\n  name = "night-stop"\n'
                '  schedule_expression = "cron(0 20 * * ? *)"\n}\n')
        for text in (self.machine('{ Environment = "prod" }'), self.machine("{}"),
                     self.machine('{ Name = "latest-devices" }'),
                     self.machine("{ Environment = var.env }"),
                     self.machine("merge(var.tags, {})"),
                     self.machine('{ Env = "prod", Name = "dev-tools" }'),
                     self.machine('{ Env = "dev", AutoStop = "true" }'),
                     self.machine('{ Env = "dev" }', stop)):
            self.assertEqual(hits(text), [], text)

    def test_default_tags_from_the_provider(self):
        provider = ('provider "aws" {\n  default_tags {\n    tags = {\n      env = "staging"\n'
                    "    }\n  }\n}\n")
        finding = hits(self.machine("{}", provider))[0]
        self.assertEqual(finding.evidence[0].text, 'env = "staging"')

    def group(self, high, normal, extra=""):
        return (f'resource "aws_autoscaling_group" "g" {{\n  max_size = {high}\n'
                f"  desired_capacity = {normal}\n{extra}}}\n")

    def test_scaling_ceiling(self):
        self.assertIsNone(hits(self.group(200, 2))[0].cost)
        for high, normal in ((10, 1), (100, 50), ("var.max", 2), (19, 0)):
            self.assertEqual(hits(self.group(high, normal)), [])
        priced = self.group(100, 0, "  launch_template {\n    id = aws_launch_template.t.id\n  }\n")
        priced += 'resource "aws_launch_template" "t" {\n  instance_type = "t3.medium"\n}\n'
        finding = hits(priced)[0]
        self.assertAlmostEqual(finding.cost.monthly[0], 100 * 24 * 0.0416, places=2)
        self.assertIn("not expected spend", finding.cost.summary)

    def test_databricks(self):
        text = ('resource "databricks_cluster" "c" {\n  num_workers = 2\n%s}\n')
        self.assertEqual(hits(text % "  autotermination_minutes = 0\n")[0].severity, "high")
        missing = hits(text % "")[0]
        self.assertEqual((missing.confidence, missing.cost), ("low", None))
        for line in ("autotermination_minutes = 30", "autotermination_minutes = var.x",
                     "policy_id = var.policy"):
            self.assertEqual(hits(text % f"  {line}\n"), [], line)

    def test_lambda_needs_both(self):
        text = 'resource "aws_lambda_function" "f" {\n  memory_size = %s\n  timeout = %s\n}\n'
        self.assertEqual(len(hits(text % (3008, 900))), 1)
        for memory, timeout in ((512, 900), (3008, 60), (3008, "var.t")):
            self.assertEqual(hits(text % (memory, timeout)), [])

    def test_budget(self):
        rule = "COST-NO-BUDGET"
        self.assertEqual(len(hits(LOG, rule)), 1)
        for extra in ('resource "aws_budgets_budget" "b" {\n}\n',
                      'module "billing" {\n  source = "example/budget/aws"\n}\n'):
            self.assertEqual(hits(LOG + extra, rule), [])
        self.assertEqual(hits('variable "x" {}\n', rule), [])

    def test_module_files_overrides_and_downloads(self):
        self.assertEqual(hits({".terraform/modules/x/main.tf": LOG}), [])
        self.assertEqual(hits({"main.tf": LOG, "override.tf": LOG}), [])
        both = hits({"a/main.tf": LOG, "b/main.tf": LOG})
        self.assertEqual(len({f.id for f in both}), 2)
        self.assertEqual(hits({"tests/main.tf": LOG})[0].severity, "low")

    def test_secrets_are_masked(self):
        text = ('resource "aws_ebs_volume" "v" {\n'
                '  type = "gp2" # password = "hunter2hunter2"\n}\n')
        self.assertNotIn("hunter2hunter2", json.dumps([f.to_dict() for f in scan(text).findings]))


class MapperTests(unittest.TestCase):
    def edges(self, files):
        out = mapper.AGENT.run(context(files))
        return {(e.source, e.target, e.relation) for e in out.edges}, out

    def test_sample_map(self):
        edges, out = self.edges(sample())
        function = "aws_lambda_function.summarizer"
        self.assertIn(("aws_s3_bucket.uploads", function, "triggers"), edges)
        self.assertIn((function, f"{function}#env:BUCKET", "references"), edges)
        self.assertIn((f"{function}#env:BUCKET", "aws_s3_bucket.uploads", "references"), edges)
        self.assertEqual(out.requests[0]["to"], "connector")
        self.assertIn(("external", "env_var"), {(n.kind, n.type) for n in out.nodes})

    def test_other_triggers(self):
        text = ('resource "aws_lambda_function" "f" {\n  environment {\n    variables = {\n'
                '      OUT = "plain-name"\n      Q = local.q\n    }\n  }\n}\n'
                'locals {\n  q = aws_sqs_queue.q.url\n}\n'
                'resource "aws_s3_bucket" "b" {\n  bucket = "plain-name"\n}\n'
                'resource "aws_sqs_queue" "q" {}\n'
                'resource "aws_lambda_alias" "a" {\n'
                "  function_name = aws_lambda_function.f.function_name\n}\n"
                'resource "aws_lambda_event_source_mapping" "m" {\n'
                "  event_source_arn = aws_sqs_queue.q.arn\n"
                "  function_name = aws_lambda_alias.a.arn\n}\n"
                'resource "aws_cloudwatch_event_rule" "r" {}\n'
                'resource "aws_cloudwatch_event_target" "t" {\n'
                "  rule = aws_cloudwatch_event_rule.r.name\n  arn = aws_lambda_function.f.arn\n}\n"
                'resource "aws_s3_bucket_notification" "n" {\n  bucket = var.elsewhere\n'
                "  lambda_function {\n    lambda_function_arn = aws_lambda_function.f.arn\n  }\n}\n")
        edges, out = self.edges(text)
        function = "aws_lambda_function.f"
        for edge in (("aws_sqs_queue.q", function, "triggers"),
                     ("aws_cloudwatch_event_rule.r", function, "triggers"),
                     (f"{function}#env:OUT", "aws_s3_bucket.b", "references"),
                     (f"{function}#env:Q", "aws_sqs_queue.q", "references")):
            self.assertIn(edge, edges)
        self.assertEqual(len(out.not_checked), 1)

    def test_same_address_in_two_folders_is_not_merged(self):
        _, out = self.edges({"a/main.tf": LOG, "b/main.tf": LOG})
        self.assertEqual([n.id for n in out.nodes], ["aws_cloudwatch_log_group.api",
                                                     "aws_cloudwatch_log_group.api@b"])

    def test_limits_are_stated(self):
        _, out = self.edges({"main.tf": 'module "net" {\n  source = "example/vpc"\n}\n',
                             "x.tf.json": "{}", ".terraform/m/a.tf": LOG})
        self.assertEqual(len(out.not_checked), 3)


class PrecautionTests(unittest.TestCase):
    def test_all_fifteen_with_valid_states(self):
        for files in ({}, sample(), {"a.py": "x = 1\n"}):
            found = states(files)
            self.assertEqual(list(found), [p["id"] for p in KNOWLEDGE["precautions"]])
            self.assertLessEqual({p.state for p in found.values()},
                                 {"present", "missing", "partial", "not_applicable",
                                  "cannot_tell"})

    def test_sample(self):
        ctx = context(sample())
        found = states(sample(), cloud_cost.AGENT.run(ctx).findings)
        expected = {"budget_alert": "missing", "budget_action": "missing",
                    "anomaly_detection": "missing", "log_retention": "partial",
                    "storage_lifecycle": "partial", "concurrency_cap": "missing",
                    "autoscaling_max": "partial", "recursion_guard": "cannot_tell",
                    "queue_redrive": "not_applicable", "autotermination": "missing",
                    "tagging": "missing", "retry_cap": "cannot_tell"}
        self.assertEqual({k: found[k].state for k in expected}, expected)
        self.assertIn("these files", found["budget_alert"].detail)

    def test_budget_states(self):
        budget = 'resource "aws_budgets_budget" "b" {\n%s}\n'
        notify = '  notification {\n    subscriber_email_addresses = [var.mail]\n  }\n'
        self.assertEqual(states(LOG + budget % notify)["budget_alert"].state, "present")
        self.assertEqual(states(LOG + budget % "")["budget_alert"].state, "partial")

    def test_queue_and_recursion(self):
        dead = 'resource "aws_sqs_queue" "dead" {}\n'
        main = ('resource "aws_sqs_queue" "q" {\n  redrive_policy = jsonencode({\n'
                "    deadLetterTargetArn = aws_sqs_queue.dead.arn\n    maxReceiveCount = 5\n"
                "  })\n}\n")
        found = states(dead + main)["queue_redrive"]
        self.assertEqual((found.state, found.detail[:6]), ("present", "1 of 1"))
        self.assertEqual(states(dead)["queue_redrive"].state, "missing")
        guard = ('resource "aws_lambda_function" "f" {}\n'
                 'resource "aws_lambda_function_recursion_config" "f" {\n'
                 "  function_name = aws_lambda_function.f.function_name\n"
                 '  recursive_loop = "%s"\n}\n')
        self.assertEqual(states(guard % "Terminate")["recursion_guard"].state, "present")
        self.assertEqual(states(guard % "Allow")["recursion_guard"].state, "missing")

    def test_python_safeguards_follow_the_code_agents(self):
        code = {"a.py": "def f():\n    call()\n"}
        self.assertEqual(states(code)["request_timeout"].state, "cannot_tell")
        graph = ProjectGraph({"a.py::f": Node("a.py::f", "function", "python_function", "a.py", 1)},
                             [])
        self.assertEqual(states(code, graph=graph)["request_timeout"].state, "not_applicable")
        graph.edges.append(Edge("a.py::f", "external:http", "calls", "a.py", 2))
        self.assertEqual(states(code, graph=graph)["request_timeout"].state, "cannot_tell")
        finding = Finding("code_efficiency", "REL-NO-TIMEOUT", "reliability", "t", "medium", "high",
                          "a.py::f", [Evidence("a.py", 2, "call()")], "w", "r")
        self.assertEqual(states(code, [finding], graph)["request_timeout"].state, "missing")
        finding.status = DISMISSED
        self.assertEqual(states(code, [finding], graph)["request_timeout"].state, "cannot_tell")
        capped = {"a.py": "def f():\n    call(timeout=5)\n"}
        self.assertEqual(states(capped, graph=graph)["request_timeout"].state, "present")


class FixTests(unittest.TestCase):
    def test_sample_drafts_apply_and_resolve(self):
        ctx = context(sample())
        drafted = set()
        for finding in cloud_cost.AGENT.run(ctx).findings:
            draft = fixes_infra.propose(finding, ctx)
            if draft is None:
                continue
            drafted.add(finding.rule)
            after = apply_changes(ctx.files, parse_diff(draft.diff))
            self.assertEqual(hcl.parse_files(after)[1], [])
            self.assertNotIn(finding.id, {f.id for f in scan(after).findings})
            self.assertEqual([c.path for c in parse_diff(draft.diff)], draft.allowed_paths)
            self.assertTrue(draft.trade_off)
        self.assertEqual(drafted, {"COST-LOG-RETENTION", "COST-S3-LIFECYCLE", "COST-EBS-GP2",
                                   "COST-DATABRICKS-AUTOTERMINATION", "COST-NO-BUDGET"})
        self.assertEqual(ctx.files, sample())

    def test_lifecycle_never_expires_current_files(self):
        draft, after = fix(BUCKET, "COST-S3-LIFECYCLE")
        config = next(b for b in hcl.parse_files(after)[0]
                      if b.type == "aws_s3_bucket_lifecycle_configuration")
        rule = config.first("rule")
        self.assertIsNone(rule.first("expiration"))
        self.assertIsNone(rule.first("transition"))
        self.assertTrue(rule.first("abort_incomplete_multipart_upload"))
        self.assertEqual(len(draft.needs_input), 2)

    def test_lifecycle_extends_the_existing_rules(self):
        text = BUCKET + lifecycle('  rule {\n    id = "x"\n    status = "Enabled"\n'
                                  "    expiration {\n      days = 9\n    }\n  }\n")
        _, after = fix(text, "COST-S3-LIFECYCLE")
        configs = [b for b in hcl.parse_files(after)[0]
                   if b.type == "aws_s3_bucket_lifecycle_configuration"]
        self.assertEqual((len(configs), len(configs[0].all("rule"))), (1, 2))

    def test_windows_line_endings_and_missing_final_newline(self):
        for text in (LOG.replace("\n", "\r\n"), LOG.rstrip("\n"),
                     'resource "aws_cloudwatch_log_group" "api" {}\n',
                     'resource "aws_cloudwatch_log_group" "api" { name = "x" }'):
            _, after = fix(text, "COST-LOG-RETENTION")
            result = after["main.tf"]
            self.assertIn("retention_in_days = 90", result)
            if "\r\n" in text:
                self.assertNotIn("\n", result.replace("\r\n", ""))
        _, after = fix(BUCKET.replace("\n", "\r\n"), "COST-S3-LIFECYCLE")
        self.assertNotIn("\n", after["main.tf"].replace("\r\n", ""))

    def test_zero_is_replaced_and_period_is_valid(self):
        ctx = context(LOG.replace("}", "  retention_in_days = 0 # todo\n}"), log_retention_days=45)
        finding = next(f for f in cloud_cost.AGENT.run(ctx).findings
                       if f.rule == "COST-LOG-RETENTION")
        self.assertIn("+  retention_in_days = 60 # todo", fixes_infra.propose(finding, ctx).diff)

    def test_no_draft_when_unsafe(self):
        zero = LOG.replace("}", "  retention_in_days = var.d\n}") \
            + 'variable "d" {\n  default = 0\n}\n'
        self.assertIsNone(fix(zero, "COST-LOG-RETENTION")[0])
        for text in (BUCKET.replace("demo-data", "demo-tfstate"),
                     BUCKET.replace('"demo-data"\n', '"demo-data"\n  for_each = var.x\n'),
                     BUCKET.replace('"demo-data"\n', '"demo-data"\n  lifecycle {\n'
                                    "    prevent_destroy = true\n  }\n")):
            self.assertIsNone(fix(text, "COST-S3-LIFECYCLE")[0], text)
        for size in ("2000", "var.size"):
            volume = f'resource "aws_ebs_volume" "v" {{\n  type = "gp2"\n  size = {size}\n}}\n'
            self.assertIsNone(fix(volume, "COST-EBS-GP2")[0])

    def test_guardrails_file_is_new_and_leaves_values_to_people(self):
        draft, after = fix({"infra/main.tf": LOG}, "COST-NO-BUDGET")
        self.assertIn("--- /dev/null\n+++ b/infra/kelinix_guardrails.tf\n", draft.diff)
        blocks = hcl.parse_files(after)[0]
        variables = [b for b in blocks if b.kind == "variable"]
        self.assertEqual(len(variables), 2)
        self.assertTrue(all("default" not in b.attrs for b in variables))
        self.assertIsNone(fix({"main.tf": LOG, "kelinix_guardrails.tf": ""}, "COST-NO-BUDGET")[0])

    def test_unknown_or_stale_finding(self):
        ctx = context(LOG)
        finding = Finding("x", "COST-LOG-RETENTION", "cost", "t", "low", "low", "aws_x.gone",
                          [Evidence("main.tf", 1, "x")], "w", "r")
        self.assertIsNone(fixes_infra.propose(finding, ctx))
        finding.rule = "SOMETHING-ELSE"
        self.assertIsNone(fixes_infra.propose(finding, ctx))


if __name__ == "__main__":
    unittest.main()
