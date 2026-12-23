"""Reports which billing safeguards the files show: present, partial, missing or unknown.

"missing" always means "not found in these files". It may be set somewhere else.
"""
from __future__ import annotations

import re

from kelinix.rules import redact

from . import hcl
from .cloud_cost import Survey, budget_blocks, bucket_lifecycle
from .contracts import DISMISSED, REJECTED, Context, Contribution, Evidence, Finding, Precaution

OWNER_KEYS = {"owner", "team", "costcenter", "project", "service", "application", "app",
              "department", "businessunit"}
TAGGABLE = {"aws_instance", "aws_s3_bucket", "aws_lambda_function", "aws_nat_gateway",
            "aws_ebs_volume", "aws_db_instance", "aws_cloudwatch_log_group", "aws_sqs_queue",
            "aws_dynamodb_table", "aws_autoscaling_group", "databricks_cluster"}
NOT_HERE = "Not found in these files; it may be set elsewhere."
MAX_EVIDENCE = 5
PYTHON_CAPS = {
    "llm_output_cap": re.compile(r"\bmax_(?:output_|completion_)?tokens\b[\"']?\s*[=:]"),
    "llm_loop_cap": re.compile(r"\b(?:max_steps|max_iterations|max_turns|max_rounds)\b"),
    "request_timeout": re.compile(r"\btimeout\s*="),
    "retry_cap": re.compile(r"\b(?:max_retries|max_attempts|stop_after_attempt|max_tries)\b"),
}


def found_by(context: Context, rule: str) -> list[Finding]:
    """Findings of one rule that nobody has ruled out."""
    return [f for f in context.findings
            if f.rule == rule and f.status not in (DISMISSED, REJECTED)]


class PrecautionsAgent:
    name = "precautions"
    role = "Reports which safeguards against surprise bills are set up in the files."
    needs = ("terraform", "python")

    def run(self, context: Context) -> Contribution:
        survey = Survey(context)
        cloud = [b for b in survey.live
                 if b.type.startswith(("aws_", "databricks_", "google_", "azurerm_"))]
        out = Contribution()
        checks = (("budget_alert", self._budget_alert), ("budget_action", self._budget_action),
                  ("anomaly_detection", self._anomaly), ("log_retention", self._logs),
                  ("storage_lifecycle", self._storage), ("concurrency_cap", self._concurrency),
                  ("autoscaling_max", self._scaling), ("recursion_guard", self._recursion),
                  ("queue_redrive", self._redrive), ("autotermination", self._autotermination),
                  ("tagging", self._tagging))
        for id, check in checks:
            state, detail, evidence = check(survey, cloud)
            if state == "missing" and survey.scope.unread_modules:
                detail += (f" {len(survey.scope.unread_modules)} module(s) come from outside this "
                           "project and were not read.")
            out.precautions.append(Precaution(id, state, detail, evidence[:MAX_EVIDENCE]))
        for id in PYTHON_CAPS:
            out.precautions.append(self._python(id, context))
        counts = {}
        for item in out.precautions:
            counts[item.state] = counts.get(item.state, 0) + 1
        out.notes.append("Checked 15 safeguards: " + ", ".join(
            f"{n} {state.replace('_', ' ')}" for state, n in sorted(counts.items())) + ".")
        return out

    # ---------- shared ----------

    @staticmethod
    def _each(survey, blocks, test, noun: str, good: str):
        """Summarise a per-resource check. `test` returns True, False or None (unknown)."""
        results = [(b, test(b)) for b in blocks]
        yes = [b for b, r in results if r is True]
        no = [b for b, r in results if r is False]
        unknown = len(results) - len(yes) - len(no)
        detail = f"{len(yes)} of {len(results)} {noun} {good}."
        if unknown:
            detail += f" {unknown} could not be worked out from these files."
        evidence = [survey.line(b.path, b.line) for b in (no or yes)]
        if no:
            detail += " The rest may be covered outside these files."
            return ("partial" if yes else "missing"), detail, evidence
        return ("cannot_tell" if unknown else "present"), detail, evidence

    @staticmethod
    def _none(what: str):
        return "not_applicable", f"No {what} found in these files.", []

    # ---------- Terraform ----------

    def _budget_alert(self, survey, cloud):
        found = [b for b in budget_blocks(survey)
                 if b.type != "aws_ce_anomaly_subscription"]
        if not cloud:
            return self._none("cloud resources")
        if not found:
            return "missing", "No budget was found. " + NOT_HERE, []
        evidence = [survey.line(b.path, b.line) for b in found]

        def tells_someone(block) -> bool:
            if block.type == "aws_budgets_budget":
                return any(n.attrs.keys() & {"subscriber_email_addresses",
                                             "subscriber_sns_topic_arns"}
                           and n.get("subscriber_email_addresses") != []
                           for n in block.all("notification"))
            if block.type == "aws_cloudwatch_metric_alarm":
                return bool(block.attrs.get("alarm_actions")) and block.get("alarm_actions") != []
            if block.type == "databricks_budget":
                return any(c.all("action_configurations")
                           for c in block.all("alert_configurations"))
            return bool(block.blocks)

        if any(tells_someone(b) for b in found):
            return ("present", "A budget with an alert is defined. An alert is late and does not "
                    "stop spending.", evidence)
        return ("partial", "A budget is defined, but no one to notify was found in it.", evidence)

    def _budget_action(self, survey, cloud):
        found = survey.by_type["aws_budgets_budget_action"]
        if found:
            return ("present", "A budget action is defined. It should not be expected to stop "
                    "what is already running.", [survey.line(b.path, b.line) for b in found])
        if not cloud:
            return self._none("cloud resources")
        return "missing", "No automatic budget action was found. " + NOT_HERE, []

    def _anomaly(self, survey, cloud):
        alerts = survey.by_type["aws_ce_anomaly_subscription"]
        monitors = survey.by_type["aws_ce_anomaly_monitor"]
        evidence = [survey.line(b.path, b.line) for b in alerts + monitors]
        if alerts:
            return "present", "A cost anomaly alert is defined.", evidence
        if monitors:
            return ("partial", "A cost anomaly monitor is defined, but no alert subscription was "
                    "found.", evidence)
        if not any(b.type.startswith("aws_") for b in cloud):
            return self._none("AWS resources")
        return "missing", "No cost anomaly alert was found. " + NOT_HERE, []

    def _logs(self, survey, cloud):
        groups = survey.by_type["aws_cloudwatch_log_group"]
        functions = survey.by_type["aws_lambda_function"]
        if not groups:
            if functions:
                return ("cannot_tell", "Functions are defined but no log groups are. Log groups "
                        "made automatically keep logs for ever unless changed.",
                        [survey.line(b.path, b.line) for b in functions])
            return self._none("log groups")

        def limited(block):
            if survey.scope.resolve(block, "log_group_class").value == "DELIVERY":
                return True
            got = survey.scope.number(block, "retention_in_days")
            return None if got.state == "unknown" else bool(got.value)

        return self._each(survey, groups, limited, "log groups", "have a retention period")

    def _storage(self, survey, cloud):
        buckets = survey.by_type["aws_s3_bucket"]
        if not buckets:
            return self._none("storage buckets")

        def managed(block):
            state, holder = bucket_lifecycle(survey, block)
            if state == "incomplete":      # there are rules, though not for old versions
                rules = holder.all("rule") + holder.all("lifecycle_rule")
                return any(r.get("status") != "Disabled" and r.get("enabled") is not False
                           for r in rules)
            return {"managed": True, "none": False}.get(state)

        return self._each(survey, buckets, managed, "buckets", "have a lifecycle rule")

    def _concurrency(self, survey, cloud):
        functions = survey.by_type["aws_lambda_function"]
        if not functions:
            return self._none("Lambda functions")

        def capped(block):
            got = survey.scope.number(block, "reserved_concurrent_executions")
            return None if got.state == "unknown" else got.state == "known" and got.value >= 0

        return self._each(survey, functions, capped, "functions", "have a concurrency cap")

    def _scaling(self, survey, cloud):
        names = {"aws_autoscaling_group": "max_size", "aws_appautoscaling_target": "max_capacity"}
        found = [b for t in names for b in survey.by_type[t]]
        found += [b for b in survey.by_type["databricks_cluster"] if b.first("autoscale")]
        if not found:
            return self._none("scaling groups")

        def limited(block):
            holder = block.first("autoscale") if block.type == "databricks_cluster" else block
            got = survey.scope.number(holder, names.get(block.type, "max_workers"))
            return None if got.state == "unknown" else got.state == "known"

        state, detail, evidence = self._each(survey, found, limited, "scaling groups",
                                             "have a maximum")
        high = found_by(survey.context, "COST-ASG-CEILING")
        if high and state == "present":
            return ("partial", f"{detail} {len(high)} of them set far above the normal size, "
                    "which limits little.", [e for f in high for e in f.evidence])
        return state, detail, evidence

    def _recursion(self, survey, cloud):
        functions = survey.by_type["aws_lambda_function"]
        if not functions:
            return self._none("Lambda functions")
        settings = survey.by_type["aws_lambda_function_recursion_config"]
        off = [b for b in settings if b.get("recursive_loop") == "Allow"]
        limit = ("AWS loop detection is on by default, but it covers only some services and "
                 "software versions.")
        if off:
            return ("missing", f"Loop detection is turned off for {len(off)} function(s).",
                    [survey.line(b.path, b.line) for b in off])
        loops = found_by(survey.context, "LOOP-TRIGGER")
        if loops:
            return ("partial", "A possible loop was found, so input and output are not kept "
                    "apart. " + limit, [e for f in loops for e in f.evidence])
        if settings:
            on = [b for b in settings if b.get("recursive_loop") == "Terminate"]
            state = "present" if len(on) >= len(functions) else "partial"
            return (state, f"Loop detection is set for {len(on)} of {len(functions)} functions. "
                    "It covers only some services.",
                    [survey.line(b.path, b.line) for b in settings])
        return ("cannot_tell", "No loop setting was found in these files. " + limit,
                [survey.line(b.path, b.line) for b in functions])

    def _redrive(self, survey, cloud):
        queues = survey.by_type["aws_sqs_queue"]
        policies = survey.by_type["aws_sqs_queue_redrive_policy"]
        targets = set()                     # queues that hold failed messages for others
        for block in queues + policies:
            here = hcl.folder(block.path)
            for ref in survey.scope.refs(block.attrs.get("redrive_policy"), here):
                targets.add((here, ref))
        for block in survey.by_type["aws_sqs_queue_redrive_allow_policy"]:
            here = hcl.folder(block.path)
            targets |= {(here, r) for r in survey.scope.refs(block.attrs.get("queue_url"), here)}
        main = [b for b in queues if (hcl.folder(b.path), b.address) not in targets
                and "redrive_allow_policy" not in b.attrs]
        if not main:
            return self._none("message queues")

        def guarded(block):
            return "redrive_policy" in block.attrs or bool(
                survey.users_of(block, "aws_sqs_queue_redrive_policy"))

        return self._each(survey, main, guarded, "queues", "set failed messages aside")

    def _autotermination(self, survey, cloud):
        clusters = survey.by_type["databricks_cluster"]
        if not clusters:
            return self._none("Databricks clusters")

        def stops(block):
            got = survey.scope.number(block, "autotermination_minutes")
            # When absent, a cluster policy or a provider default may apply.
            return None if got.state != "known" else got.value > 0

        return self._each(survey, clusters, stops, "clusters", "stop when idle")

    def _tagging(self, survey, cloud):
        found = [b for b in cloud if b.type in TAGGABLE]
        if not found:
            return self._none("resources that this check covers")

        def owned(block):
            tags, known = survey.tags(block)
            keys = {**(tags or {}), **survey.default_tags(block)[0]}
            for part in block.all("tag"):          # scaling groups use tag blocks
                keys[str(part.get("key"))] = None
            if any(re.sub(r"[^a-z]", "", k.lower()) in OWNER_KEYS for k in keys):
                return True
            return False if known and not block.has_dynamic("tag") else None

        return self._each(survey, found, owned, "resources", "have an owner or cost tag")

    # ---------- Python, from what the code agents found ----------

    def _python(self, id: str, context: Context) -> Precaution:
        files = sorted(p for p in context.files if p.endswith(".py"))
        if not files:
            return Precaution(id, "not_applicable", "No Python code found in this project.")
        if not any(n.kind == "function" for n in context.graph.nodes.values()):
            return Precaution(id, "cannot_tell",
                              "The Python code was not mapped, so this was not checked.")
        rule, target, noun = {
            "llm_output_cap": ("COST-LLM-NO-OUTPUT-CAP", ("external:llm_api",), "model calls"),
            "llm_loop_cap": ("COST-LLM-UNBOUNDED-LOOP", ("external:llm_api",), "model calls"),
            "request_timeout": ("REL-NO-TIMEOUT", ("external:http",), "web requests"),
            "retry_cap": ("REL-UNBOUNDED-RETRY",
                          ("external:http", "external:llm_api", "external:aws_api"),
                          "remote calls"),
        }[id]
        problems = found_by(context, rule)
        shown = self._mentions(id, files, context)
        if problems:
            evidence = [f.evidence[0] for f in problems][:MAX_EVIDENCE]
            detail = f"{len(problems)} place(s) without this limit were found."
            if shown:
                detail += " Other code does set one."
            return Precaution(id, "partial" if shown else "missing", detail, evidence)
        if not any(e.target in target for e in context.graph.edges):
            return Precaution(id, "not_applicable", f"No {noun} found in the Python code.")
        if shown:
            return Precaution(id, "present", "A limit is set in the code, and no place without one "
                              "was found. Not every coding style can be checked.", shown)
        return Precaution(id, "cannot_tell", "No clear problem was found, but no limit was seen "
                          "either. A library default may apply.")

    @staticmethod
    def _mentions(id: str, files: list[str], context: Context) -> list[Evidence]:
        found = []
        for path in files:
            for number, line in enumerate(context.files[path].split("\n"), 1):
                if len(line) < 5000 and not line.lstrip().startswith("#") \
                        and PYTHON_CAPS[id].search(line) \
                        and not re.search(r"timeout\s*=\s*None", line):
                    found.append(Evidence(path, number, redact(line)))
                    if len(found) >= MAX_EVIDENCE:
                        return found
        return found


AGENT = PrecautionsAgent()
