"""Finds Terraform settings that commonly run up cost, with the arithmetic shown.

It reads files only. It cannot see traffic, use or a real bill, so every finding is a
candidate and every usage figure is an assumption a person can change.
"""
from __future__ import annotations

import re
from collections import defaultdict

from kelinix.rules import is_test_path, redact

from . import costs, hcl
from .contracts import Context, Contribution, CostModel, Evidence, Finding

ENV_KEYS = {"environment", "env", "stage"}
NON_PRODUCTION = {"dev", "develop", "development", "test", "testing", "qa", "uat", "stage",
                  "staging", "sandbox", "nonprod", "nonproduction", "preprod"}
PRODUCTION = {"prod", "production", "prd", "live"}
# Names that suggest old data is kept on purpose.
KEEP_WORDS = {"audit", "archive", "backup", "backups", "compliance", "legal", "tfstate",
              "state", "evidence", "forensics"}
SCHEDULE_TAGS = {"schedule", "autostop", "scheduled", "instancescheduler", "autoshutdown",
                 "offhours", "poweroff"}
BUDGET_TYPES = {"aws_budgets_budget", "aws_ce_anomaly_subscription", "databricks_budget",
                "google_billing_budget"}
CLOUD_PREFIXES = ("aws_", "databricks_", "google_", "azurerm_")
EBS_PRICES = {"gp2": "ebs_gp2_gb_month", "gp3": "ebs_gp3_gb_month"}
MAX_VOLUME_GB = 65_536
GP3_IOPS_LIMIT_GB = 1000        # above this, gp2 gives more than gp3's included 3,000 IOPS


def words(text: str) -> set[str]:
    parts = re.split(r"[^a-z0-9]+", text.lower()[:500])
    found = set(parts)
    # "non-prod" and "pre-prod" must not read as production.
    for first, second in zip(parts, parts[1:]):
        if first in ("non", "pre") and second in PRODUCTION:
            found = (found - {second}) | {first + "prod"}
    return found


def shape_of(name: str) -> str | None:
    found = words(name)
    if found & PRODUCTION:
        return "production"
    return "non-production" if found & NON_PRODUCTION else None


class Survey:
    """The project's blocks with the lookups the rules share, built once per run."""

    def __init__(self, context: Context):
        self.context = context
        self.scope = hcl.scope_for(context)
        self.lines = {p: t.split("\n") for p, t in context.files.items() if p.endswith(".tf")}
        self.searched = sorted(p for p in self.lines if not hcl.is_downloaded(p))
        self.live = self.scope.resources()
        self.by_type: dict[str, list[hcl.Block]] = defaultdict(list)
        self.users: dict[tuple[str, str], list[hcl.Block]] = defaultdict(list)
        for block in self.live:
            self.by_type[block.type].append(block)
        for block in self.scope.blocks:
            here = hcl.folder(block.path)
            for address in sorted(self._mentioned(block, here)):
                if address != block.address or block.kind != "resource":
                    self.users[here, address].append(block)

        self._default_tags: dict[str, tuple[dict, str]] = {}
        for block in self.scope.blocks:
            part = block.first("default_tags") if block.kind == "provider" else None
            if part is not None and "alias" not in block.attrs:
                self._default_tags[hcl.folder(block.path)] = (self.tags(part)[0] or {}, block.path)
        # Lifecycle rules whose bucket is given by plain name, or not known at all.
        self.lifecycle_by_name: dict[tuple[str, object], hcl.Block] = {}
        self.lifecycle_loose: dict[str, hcl.Block] = {}
        for config in self.by_type["aws_s3_bucket_lifecycle_configuration"]:
            here = hcl.folder(config.path)
            target = self.scope.resolve(config, "bucket")
            if isinstance(target.value, str):
                self.lifecycle_by_name[here, target.value] = config
            elif self.scope.points_to(config, "bucket") is None:
                self.lifecycle_loose[here] = config

    def _mentioned(self, block: hcl.Block, here: str) -> set[str]:
        found = {r for v in block.attrs.values() for r in self.scope.refs(v, here)}
        for part in block.blocks:
            found |= self._mentioned(part, here)
        return found

    def users_of(self, block: hcl.Block, type: str | None = None) -> list[hcl.Block]:
        return [b for b in self.users.get((hcl.folder(block.path), block.address), [])
                if type is None or b.kind == "resource" and b.type == type]

    def line(self, path: str, number: int) -> Evidence:
        lines = self.lines.get(path, [])
        text = lines[number - 1] if 0 < number <= len(lines) else ""
        return Evidence(path, number, redact(text), "config")

    def absent(self, block: hcl.Block, what: str) -> Evidence:
        count = len(self.searched)
        return Evidence(block.path, block.line, redact(
            f"{what}. Searched {count} Terraform file{'s' if count != 1 else ''}."), "absence")

    def tags(self, block: hcl.Block) -> tuple[dict | None, bool]:
        """(tags as {key: Value}, known). Tags built by a function are not known."""
        here = hcl.folder(block.path)
        for name in ("tags", "custom_tags"):
            if name in block.attrs:
                got = self.scope.follow(block.attrs[name], here)
                items = got.source.items if got.source else None
                return items, items is not None
        return {}, True

    def default_tags(self, block: hcl.Block) -> tuple[dict, str]:
        """(tags the provider adds to everything in this folder, file that says so)."""
        return self._default_tags.get(hcl.folder(block.path), ({}, ""))

    def environment(self, block: hcl.Block) -> tuple[str, str, Evidence] | None:
        """A guess: (kind, how it was guessed, evidence). None when nothing says."""
        here = hcl.folder(block.path)
        own, _ = self.tags(block)
        shared, shared_path = self.default_tags(block)
        for tags, path in ((own or {}, block.path), (shared, shared_path)):
            for key, value in tags.items():
                if key.lower() in ENV_KEYS:
                    got = self.scope.follow(value, here)
                    if got.state != "known" or not isinstance(got.value, str):
                        return None          # it is set, but not readable here: do not guess
                    kind = shape_of(got.value)
                    return kind and (kind, got.how or "its tag",
                                     self.line(path, value.line))
        name = (own or {}).get("Name")
        got = self.scope.follow(name, here) if name else None
        if got and isinstance(got.value, str) and shape_of(got.value):
            return shape_of(got.value), "its Name tag", self.line(block.path, name.line)
        kind = shape_of(block.labels[1].replace("_", "-"))
        return kind and (kind, "its resource name", self.line(block.path, block.line))

    def has_schedule(self, block: hcl.Block) -> str:
        """Why a stop schedule may exist, or "" when nothing in the files suggests one."""
        tags, known = self.tags(block)
        if not known:
            return "its tags are computed and may opt it in to a schedule"
        for key in {**(tags or {}), **self.default_tags(block)[0]}:
            if key.lower().replace("-", "").replace("_", "").replace(":", "") in SCHEDULE_TAGS:
                return "a tag suggests a stop schedule"
        for user in self.users_of(block):
            if user.type in ("aws_scheduler_schedule", "aws_cloudwatch_event_target",
                             "aws_autoscaling_schedule", "aws_ssm_association",
                             "aws_cloudwatch_metric_alarm"):
                return f"{user.address} refers to it"
        return self.stop_job

    @property
    def stop_job(self) -> str:
        if not hasattr(self, "_stop_job"):
            self._stop_job = ""
            for block in self.live:
                if block.type in ("aws_scheduler_schedule", "aws_cloudwatch_event_rule",
                                  "aws_cloudwatch_event_target", "aws_lambda_function",
                                  "aws_ssm_maintenance_window_task") \
                        and re.search(r"(?i)stop|shutdown|power.?off|off.?hours",
                                      "\n".join(self.lines.get(block.path, [])
                                                [block.line - 1:block.end_line])):
                    self._stop_job = f"{block.address} may stop machines"
                    break
        return self._stop_job


def protected(block: hcl.Block) -> bool:
    return any(p.get("prevent_destroy") is True for p in block.all("lifecycle"))


def kept_on_purpose(block: hcl.Block, name: object) -> bool:
    text = f"{block.labels[1]} {name if isinstance(name, str) else ''}"
    return bool(words(text.replace("_", "-")) & KEEP_WORDS)


def old_version_rule(rules: list[hcl.Block]) -> bool:
    """An enabled rule that expires old versions or moves them to a cheaper tier."""
    return any((r.first("noncurrent_version_expiration") or r.first("noncurrent_version_transition")
                or r.has_dynamic("noncurrent_version_expiration")
                or r.has_dynamic("noncurrent_version_transition"))
               and r.get("status") != "Disabled" and r.get("enabled") is not False
               for r in rules)


def bucket_lifecycle(survey: Survey, bucket: hcl.Block) -> tuple[str, hcl.Block | None]:
    """("none"|"managed"|"incomplete"|"unknown", the block holding the rules)."""
    scope = survey.scope
    inline = bucket.all("lifecycle_rule")
    if bucket.has_dynamic("lifecycle_rule"):
        return "unknown", bucket
    if inline:
        return ("managed" if old_version_rule(inline) else "incomplete"), bucket
    name = scope.resolve(bucket, "bucket")
    here = hcl.folder(bucket.path)
    owners = survey.users_of(bucket, "aws_s3_bucket_lifecycle_configuration")
    config = owners[0] if owners else None
    if config is None and isinstance(name.value, str):
        config = survey.lifecycle_by_name.get((here, name.value))
    if config is None and here in survey.lifecycle_loose:
        return "unknown", survey.lifecycle_loose[here]      # it may belong to this bucket
    if config is None:
        return "none", None
    if config.has_dynamic("rule"):
        return "unknown", config
    return ("managed" if old_version_rule(config.all("rule")) else "incomplete"), config


def gp2_volumes(survey: Survey, block: hcl.Block) -> list[tuple[hcl.Block, hcl.Resolved]]:
    """(block holding the volume settings, resolved type) for every gp2 volume."""
    if block.type == "aws_ebs_volume":
        holders = [(block, "type")]
    elif block.type in ("aws_instance", "aws_launch_configuration"):
        holders = [(b, "volume_type") for b in block.blocks
                   if b.kind in ("root_block_device", "ebs_block_device")]
    elif block.type == "aws_launch_template":
        holders = [(e, "volume_type") for m in block.all("block_device_mappings")
                   for e in m.all("ebs")]
    else:
        return []
    here = hcl.folder(block.path)
    out = []
    for holder, name in holders:
        value = holder.attrs.get(name)
        got = survey.scope.follow(value, here) if value else None
        if got and got.value == "gp2":
            out.append((holder, got))
    return out


class CloudCostAgent:
    name = "cloud_cost"
    role = "Finds cloud settings that commonly waste money and shows how the cost builds up."
    needs = ("terraform",)

    def run(self, context: Context) -> Contribution:
        out = Contribution()
        survey = Survey(context)
        for rule in (self._logs, self._buckets, self._gp2, self._unattached, self._nat,
                     self._always_on, self._ceiling, self._databricks, self._lambda, self._budget):
            rule(survey, out)
        for finding in out.findings:
            if is_test_path(finding.evidence[0].path) and finding.severity != "low":
                finding.severity = "low"
                finding.why += " Lowered to low because the file is in a test folder."
        priced = sum(f.cost is not None for f in out.findings)
        out.notes.append(f"Checked {len(survey.live)} resources and found {len(out.findings)} "
                         f"candidates, {priced} with a cost estimate.")
        return out

    # ---------- shared pieces ----------

    def _finding(self, survey: Survey, block: hcl.Block, rule: str, title: str, severity: str,
                 confidence: str, evidence: list[Evidence], why: str, remediation: str,
                 trade_off: str, mistake: str, cost: CostModel | None) -> Finding:
        copies, note = survey.scope.copies(block)
        if copies is None:
            why += f" This resource has {note}."
            if "count" in block.attrs and confidence != "low":
                confidence = "low"
                why += " It may not be created at all."
        return Finding(self.name, rule, "cost", title, severity, confidence, block.address,
                       evidence, why, remediation, trade_off, mistake, cost)

    @staticmethod
    def _model(survey: Survey, block: hcl.Block, summary: str, monthly: list[float],
               assumptions: list[dict], keys: list[str], formula: str) -> CostModel:
        copies, note = survey.scope.copies(block)
        if copies is None:
            summary += " This is for one copy; the number of copies is not known."
        elif copies > 1:
            monthly = [round(v * copies, 2) for v in monthly]
            formula = f"({formula}) x {copies} copies"
            summary += f" This covers {copies} copies."
            assumptions = assumptions + [costs.fact("Copies", copies, "resources", "copies")]
        return CostModel(summary, monthly, assumptions, keys, formula)

    @staticmethod
    def _unknown(out: Contribution, what: str, why: str) -> None:
        out.not_checked.append({"what": what, "why": why})

    # ---------- rules ----------

    def _logs(self, survey: Survey, out: Contribution) -> None:
        context = survey.context
        for block in survey.by_type["aws_cloudwatch_log_group"]:
            keep = survey.scope.number(block, "retention_in_days")
            if keep.state == "unknown":
                self._unknown(out, f"Log retention of {block.address}",
                              "It is set, but its value is not known from these files.")
                continue
            if keep.state == "known" and keep.value != 0:
                continue
            group_class = survey.scope.resolve(block, "log_group_class")
            if group_class.value == "DELIVERY":
                continue
            if keep.state == "known":
                how = f" The value comes from the {keep.how}." if keep.how else ""
                evidence = [survey.line(block.path, block.attrs["retention_in_days"].line)]
                why = "A retention of 0 means the logs are kept forever." + how
            else:
                evidence = [survey.absent(block, "No retention_in_days for this log group")]
                why = ("CloudWatch keeps logs for ever unless a retention period is set. It was "
                       "not found in these files; it may be set elsewhere.")
            daily = costs.assume(context, "log_gb_per_day")
            days = costs.assume(context, "log_retention_days")
            store = costs.price(context, "cloudwatch_logs_storage_gb_month")
            ingest = costs.price(context, "cloudwatch_logs_ingest_gb")
            keys = ["cloudwatch_logs_storage_gb_month"]
            intake = ""
            if group_class.state == "absent" or group_class.value == "STANDARD":
                keys.append("cloudwatch_logs_ingest_gb")
                intake = (f" Taking logs in costs about "
                          f"{costs.money(daily * costs.DAYS_PER_MONTH * ingest)} a month more, and "
                          "retention does not reduce that.")
            cost = self._model(
                survey, block,
                f"Storage beyond {days:g} days keeps growing at an assumed {daily:g} GB a day."
                + intake,
                costs.accumulating(daily, store, days),
                [costs.assumption(context, "log_gb_per_day"),
                 costs.assumption(context, "log_retention_days")], keys,
                f"month m: max(0, days so far at mid-month - {days:g}) x {daily:g} GB x ${store:g}")
            purpose = kept_on_purpose(block, survey.scope.resolve(block, "name").value)
            if purpose:
                why += " Its name suggests the logs may be kept on purpose."
            out.findings.append(self._finding(
                survey, block, "COST-LOG-RETENTION", "Logs are kept forever", "medium",
                "low" if purpose else "high", evidence, why,
                "Set retention_in_days to the shortest period that meets your needs. To cut the "
                "intake charge as well, log less.",
                "Logs older than the period are deleted for good. Check legal, audit and support "
                "needs first.", "no_log_retention", cost))

    def _buckets(self, survey: Survey, out: Contribution) -> None:
        scope, context = survey.scope, survey.context
        for bucket in survey.by_type["aws_s3_bucket"]:
            evidence = None
            for part in bucket.all("versioning"):
                if scope.follow(part.attrs["enabled"], hcl.folder(bucket.path)).value is True \
                        if "enabled" in part.attrs else False:
                    evidence = survey.line(bucket.path, part.attrs["enabled"].line)
            unknown = bucket.has_dynamic("versioning")
            for holder in survey.users_of(bucket, "aws_s3_bucket_versioning"):
                for part in holder.all("versioning_configuration"):
                    value = part.attrs.get("status")
                    got = scope.follow(value, hcl.folder(holder.path)) if value else None
                    if got and got.value == "Enabled":
                        evidence = survey.line(holder.path, value.line)
                    elif got and got.state == "unknown":
                        unknown = True
            if evidence is None:
                if unknown:
                    self._unknown(out, f"Old versions in {bucket.address}",
                                  "Whether versioning is on is not known from these files.")
                continue
            state, holder = bucket_lifecycle(survey, bucket)
            if state == "managed":
                continue
            if state == "unknown":
                self._unknown(out, f"Lifecycle rules of {bucket.address}",
                              f"{holder.address} has settings that are not known.")
                continue
            name = scope.resolve(bucket, "bucket").value
            locked = bucket.get("object_lock_enabled") is True or bool(
                survey.users_of(bucket, "aws_s3_bucket_object_lock_configuration"))
            purpose = kept_on_purpose(bucket, name) or locked or protected(bucket)
            absent = survey.absent(
                bucket if state == "none" else holder,
                "Versioning is on, but no lifecycle rule was found for this bucket"
                if state == "none" else "The lifecycle rules here do not remove old versions")
            why = ("With versioning on, every overwritten or deleted object stays as an old version "
                   "and is still charged for. No rule in these files removes old versions; one may "
                   "exist elsewhere.")
            if purpose:
                why += (" The name, a lock or prevent_destroy suggests old data may be kept on "
                        "purpose.")
            added = costs.assume(context, "s3_old_gb_per_month")
            days = costs.assume(context, "s3_old_version_days")
            rate = costs.price(context, "s3_standard_gb_month")
            cost = self._model(
                survey, bucket,
                f"An assumed {added:g} GB of old versions and unfinished uploads is added each "
                f"month. The estimate counts what is older than {days:g} days.",
                costs.accumulating(added / costs.DAYS_PER_MONTH, rate, days),
                [costs.assumption(context, "s3_old_gb_per_month"),
                 costs.assumption(context, "s3_old_version_days"),
                 costs.fact("Days in a month", round(costs.DAYS_PER_MONTH, 2), "days",
                            "days_per_month")],
                ["s3_standard_gb_month"],
                f"month m: max(0, days so far at mid-month - {days:g}) x {added:g} GB / "
                f"{costs.DAYS_PER_MONTH:.2f} x ${rate:g}")
            out.findings.append(self._finding(
                survey, bucket, "COST-S3-LIFECYCLE", "Old file versions are never cleaned up",
                "medium", "low" if purpose else "high", [absent, evidence], why,
                "Add a lifecycle rule that removes old versions after a set number of days and "
                "clears unfinished uploads. Current files are not touched.",
                "Old versions removed by the rule cannot be recovered. Check backup and legal "
                "needs first.", "no_lifecycle", cost))

    def _gp2(self, survey: Survey, out: Contribution) -> None:
        context, scope = survey.context, survey.scope
        old, new = (costs.price(context, EBS_PRICES[t]) for t in ("gp2", "gp3"))
        for block in survey.live:
            volumes = gp2_volumes(survey, block)
            if not volumes:
                continue
            size_name = "size" if block.type == "aws_ebs_volume" else "volume_size"
            here = hcl.folder(block.path)
            total, unknown, evidence = 0, False, []
            for holder, _ in volumes:
                value = holder.attrs.get("type" if holder is block else "volume_type")
                evidence.append(survey.line(block.path, value.line))
                size = scope.number(holder, size_name)
                if size.state == "known" and 0 < size.value <= MAX_VOLUME_GB:
                    total += size.value
                else:
                    unknown = True
            why = ("gp3 is the newer volume type and has a lower list price per GB. gp2 is "
                   "charged on the full size, used or not.")
            cost = None
            if unknown:
                why += " No cost is shown because a volume size is not in these files."
            else:
                per = "" if block.type in ("aws_ebs_volume", "aws_instance") \
                    else " for each machine started from it"
                cost = self._model(
                    survey, block, f"The price difference between gp2 and gp3 for {total:g} GB"
                    f"{per}. Extra gp3 speed, if needed, costs more and is not included.",
                    costs.flat(total * (old - new)),
                    [costs.fact("Volume size", total, "GB, from the file", "volume_gb")],
                    ["ebs_gp2_gb_month", "ebs_gp3_gb_month"],
                    f"{total:g} GB x (${old:g} - ${new:g})")
            out.findings.append(self._finding(
                survey, block, "COST-EBS-GP2", "Disk uses the older, dearer gp2 type", "low",
                "high", evidence, why, "Change the volume type to gp3.",
                "Large or busy gp2 volumes can be faster than the speed included with gp3. "
                "Compare real use first, and set gp3 speed if needed. If the volume is not used at "
                "all, removing it saves more than changing its type.", "older_storage_type", cost))

    def _unattached(self, survey: Survey, out: Contribution) -> None:
        context, scope = survey.context, survey.scope
        loose = {hcl.folder(a.path) for a in survey.by_type["aws_volume_attachment"]
                 if scope.points_to(a, "volume_id") is None}
        for block in survey.by_type["aws_ebs_volume"]:
            users = [u for u in survey.users_of(block)
                     if u.type not in ("aws_ebs_snapshot", "aws_dlm_lifecycle_policy")]
            if any(u.type == "aws_volume_attachment" for u in users):
                continue
            if users:
                self._unknown(out, f"Whether {block.address} is attached",
                              f"{users[0].address or users[0].kind} uses it, so it may be attached "
                              "from outside these files.")
                continue
            if protected(block):
                self._unknown(out, f"Whether {block.address} is still needed",
                              "It is marked prevent_destroy, so someone chose to keep it.")
                continue
            kind = scope.resolve(block, "type")
            size = scope.number(block, "size")
            key = EBS_PRICES.get(kind.value) if isinstance(kind.value, str) else None
            why = ("No attachment for this volume was found in these files. It may be attached "
                   "elsewhere. A volume is charged on its full size even when nothing uses it.")
            cost = None
            if key and size.state == "known" and 0 < size.value <= MAX_VOLUME_GB:
                rate = costs.price(context, key)
                cost = self._model(
                    survey, block, f"The full list price of {size.value:g} GB, if the volume is "
                    "really unused.", costs.flat(size.value * rate),
                    [costs.fact("Volume size", size.value, "GB, from the file", "volume_gb")],
                    [key], f"{size.value:g} GB x ${rate:g}")
            else:
                why += " No cost is shown because its size or a price for its type is not known."
            out.findings.append(self._finding(
                survey, block, "COST-EBS-UNATTACHED", "Disk with no attachment in these files",
                "medium", "low" if hcl.folder(block.path) in loose else "medium",
                [survey.absent(block, "No aws_volume_attachment refers to this volume"),
                 survey.line(block.path, block.line)],
                why, "Check in the AWS console whether anything uses the volume. If not, take a "
                "snapshot and delete it.",
                "Deleting a volume removes its data. Snapshots are charged too.",
                "orphaned_storage", cost))

    def _nat(self, survey: Survey, out: Contribution) -> None:
        context = survey.context
        gateways = survey.by_type["aws_nat_gateway"]
        if not gateways:
            return
        services = [label for label, kind, word in
                    (("S3", "aws_s3_bucket", "s3"), ("DynamoDB", "aws_dynamodb_table", "dynamodb"))
                    if survey.by_type[kind] or any(
                        "boto3" in text and re.search(rf"[\"']{word}[\"']", text)
                        for path, text in context.files.items() if path.endswith(".py"))]
        hourly, per_gb = (costs.price(context, k) for k in ("nat_gateway_hour", "nat_gateway_gb"))
        traffic = costs.assume(context, "nat_gb_per_month")
        for block in gateways:
            advice = ("Check whether this gateway is needed, for example at night in a test "
                      "environment.")
            if services:
                advice += (f" The project uses {' and '.join(services)}. A gateway endpoint is an "
                           "option for that traffic, so it need not pass through NAT.")
            cost = self._model(
                survey, block, f"The running cost of the gateway with an assumed {traffic:g} GB a "
                "month. This is what it costs, not what you would save.",
                costs.flat(costs.HOURS_PER_MONTH * hourly + traffic * per_gb),
                [costs.month_fact(), costs.assumption(context, "nat_gb_per_month")],
                ["nat_gateway_hour", "nat_gateway_gb"],
                f"{costs.HOURS_PER_MONTH} hours x ${hourly:g} + {traffic:g} GB x ${per_gb:g}")
            out.findings.append(self._finding(
                survey, block, "COST-NAT", "NAT gateway is charged every hour, busy or idle", "low",
                "medium", [survey.line(block.path, block.line)],
                "A NAT gateway has an hourly charge and a charge for each GB. Many projects need "
                "one, so this is a cost to check and not proof of a mistake.", advice,
                "Without a NAT gateway, private machines lose internet access unless another route "
                "exists.", "nat_traffic", cost))

    def _always_on(self, survey: Survey, out: Contribution) -> None:
        context, scope = survey.context, survey.scope
        for block in survey.by_type["aws_instance"] + survey.by_type["aws_db_instance"]:
            guess = survey.environment(block)
            if not guess or guess[0] != "non-production":
                continue
            schedule = survey.has_schedule(block)
            if schedule:
                self._unknown(out, f"Whether {block.address} stops when not needed",
                              f"{schedule[0].upper()}{schedule[1:]}, which was not checked more.")
                continue
            database = block.type == "aws_db_instance"
            size = scope.resolve(block, "instance_class" if database else "instance_type")
            key = self._machine_price(context, size, "rds_" if database else "ec2_")
            needed = costs.assume(context, "nonprod_hours_needed")
            why = (f"This looks like a non-production machine, a guess from {guess[1]}. No stop "
                   "schedule was found in these files; one may exist elsewhere. A running machine "
                   "is charged every hour, used or not.")
            cost = None
            if key and not (database and scope.resolve(block, "multi_az").value is True):
                rate = costs.price(context, key)
                cost = self._model(
                    survey, block, f"The hours beyond an assumed {needed:g} needed each month.",
                    costs.flat((costs.HOURS_PER_MONTH - needed) * rate),
                    [costs.month_fact(), costs.assumption(context, "nonprod_hours_needed")], [key],
                    f"({costs.HOURS_PER_MONTH} - {needed:g}) hours x ${rate:g}")
            else:
                why += " No cost is shown because there is no price here for this machine type."
            out.findings.append(self._finding(
                survey, block, "COST-INSTANCE-ALWAYS-ON",
                "Non-production machine with no stop schedule", "medium",
                "medium" if guess[1] == "its tag" else "low",
                [guess[2], survey.absent(block, "No schedule that stops this machine")], why,
                "If it is not needed all day, stop it on a schedule or start it only for the job.",
                "Work that runs outside the schedule will fail. Attached disks are still charged "
                "while a machine is stopped."
                + (" AWS starts a stopped database again after seven days." if database else ""),
                "idle_compute", cost))

    @staticmethod
    def _machine_price(context: Context, size: hcl.Resolved, prefix: str) -> str | None:
        if not isinstance(size.value, str) or len(size.value) > 40:
            return None
        key = f"{prefix}{size.value.replace('.', '_')}_hour"
        try:
            costs.price(context, key)
        except KeyError:
            return None
        return key

    def _ceiling(self, survey: Survey, out: Contribution) -> None:
        context, scope = survey.context, survey.scope
        for block in survey.by_type["aws_autoscaling_group"]:
            top = scope.number(block, "max_size")
            normal = scope.number(block, "desired_capacity")
            if normal.state == "absent":
                normal = scope.number(block, "min_size")
            if top.state != "known" or normal.state != "known":
                self._unknown(out, f"Scaling limits of {block.address}",
                              "The maximum or the normal size is not known from these files.")
                continue
            if top.value < 20 or top.value < 10 * max(normal.value, 1):
                continue
            extra = top.value - normal.value
            why = (f"The group normally runs {normal.value:g} machines but may grow to "
                   f"{top.value:g}. A fault, a traffic spike or abuse could start them all before "
                   "anyone notices.")
            key = None
            for part in block.all("launch_template"):
                template = scope.points_to(part, "id") or scope.points_to(part, "name")
                if template is not None and template.type == "aws_launch_template":
                    key = self._machine_price(
                        context, scope.resolve(template, "instance_type"), "ec2_")
            if "launch_configuration" in block.attrs:
                template = scope.points_to(block, "launch_configuration")
                if template is not None:
                    key = self._machine_price(
                        context, scope.resolve(template, "instance_type"), "ec2_")
            cost = None
            if key and not block.first("mixed_instances_policy"):
                rate = costs.price(context, key)
                hours = costs.assume(context, "asg_hours_at_ceiling")
                cost = self._model(
                    survey, block, f"Exposure, not expected spend: {extra:g} extra machines for an "
                    f"assumed {hours:g} hours a month. A full month at the maximum would be about "
                    f"{costs.money(extra * rate * costs.HOURS_PER_MONTH)} for one group.",
                    costs.flat(extra * rate * hours),
                    [costs.fact("Machines above the normal size", extra, "machines, from the file",
                                "extra_machines"),
                     costs.assumption(context, "asg_hours_at_ceiling")], [key],
                    f"{extra:g} machines x {hours:g} hours x ${rate:g}")
            else:
                why += (" No cost is shown because the machine type, or a price for it, is not "
                        "known from these files.")
            evidence = [survey.line(block.path, block.attrs["max_size"].line)]
            for name in ("desired_capacity", "min_size"):
                if name in block.attrs:
                    evidence.append(survey.line(block.path, block.attrs[name].line))
                    break
            out.findings.append(self._finding(
                survey, block, "COST-ASG-CEILING", "Scaling limit is far above normal size", "high",
                "medium", evidence, why,
                "Set max_size from your real peak plus a margin, and add an alarm for when the "
                "group nears it.",
                "Too low a maximum can slow or drop real traffic at a peak.",
                "unbounded_scaling", cost))

    def _databricks(self, survey: Survey, out: Contribution) -> None:
        context, scope = survey.context, survey.scope
        for block in survey.by_type["databricks_cluster"]:
            idle = scope.number(block, "autotermination_minutes")
            if idle.state == "unknown":
                self._unknown(out, f"Auto termination of {block.address}",
                              "It is set, but its value is not known from these files.")
                continue
            if idle.state == "known" and idle.value != 0:
                continue
            if idle.state == "absent":
                if "policy_id" in block.attrs:
                    self._unknown(out, f"Auto termination of {block.address}",
                                  "It is not set here, but a cluster policy may set it.")
                    continue
                out.findings.append(self._finding(
                    survey, block, "COST-DATABRICKS-AUTOTERMINATION",
                    "Cluster does not say when to stop if idle", "low", "low",
                    [survey.absent(block, "No autotermination_minutes for this cluster")],
                    "The setting was not found in these files. Your provider version may apply a "
                    "default, which was not checked. No cost is shown for that reason.",
                    "Set autotermination_minutes so the stop time is clear to everyone.",
                    "A cluster that stops takes a few minutes to start again.",
                    "no_autotermination", None))
                continue
            how = f" The value comes from the {idle.how}." if idle.how else ""
            nodes, note = self._idle_nodes(scope, block)
            node_type = scope.resolve(block, "node_type_id")
            key = self._machine_price(context, node_type, "ec2_")
            why = ("A value of 0 turns off auto termination, so an idle cluster keeps running and "
                   "is charged until someone stops it." + how)
            cost = None
            if nodes:
                needed = costs.assume(context, "cluster_hours_needed")
                units = costs.assume(context, "dbu_per_node_hour")
                dbu = costs.price(context, "databricks_dbu_all_purpose")
                rate = costs.price(context, key) if key else 0.0
                machine = f" + ${rate:g} machine" if key else ""
                cost = self._model(
                    survey, block, f"Idle hours beyond an assumed {needed:g} in use, for {note}. "
                    + ("Databricks and machine charges are both included." if key else
                       "Only the Databricks charge is included; no price is known here for the "
                       "machine type."),
                    costs.flat((costs.HOURS_PER_MONTH - needed) * nodes * (units * dbu + rate)),
                    [costs.month_fact(), costs.assumption(context, "cluster_hours_needed"),
                     costs.assumption(context, "dbu_per_node_hour"),
                     costs.fact("Nodes while idle", nodes, "nodes, from the file", "idle_nodes")],
                    ["databricks_dbu_all_purpose"] + ([key] if key else []),
                    f"({costs.HOURS_PER_MONTH} - {needed:g}) hours x {nodes:g} nodes x "
                    f"({units:g} DBU x ${dbu:g}{machine})")
            else:
                why += " No cost is shown because the number of nodes is not known."
            out.findings.append(self._finding(
                survey, block, "COST-DATABRICKS-AUTOTERMINATION",
                "Cluster never stops when idle", "high", "high",
                [survey.line(block.path, block.attrs["autotermination_minutes"].line)], why,
                "Set autotermination_minutes, for example to 60.",
                "The cluster takes a few minutes to start again, and data held in its memory is "
                "lost when it stops.", "no_autotermination", cost))

    @staticmethod
    def _idle_nodes(scope: hcl.Scope, block: hcl.Block) -> tuple[int | None, str]:
        part = block.first("autoscale")
        workers = scope.number(part or block, "num_workers" if part is None else "min_workers")
        if block.has_dynamic("autoscale") or workers.state == "unknown" \
                or workers.state == "absent" and part is not None \
                or not 0 <= (workers.value or 0) <= 10_000:
            return None, ""
        count = int(workers.value or 0)
        return count + 1, f"{count} workers and one driver"

    def _lambda(self, survey: Survey, out: Contribution) -> None:
        context, scope = survey.context, survey.scope
        for block in survey.by_type["aws_lambda_function"]:
            memory, timeout = (scope.number(block, n) for n in ("memory_size", "timeout"))
            if memory.state != "known" or timeout.state != "known" \
                    or not 2048 <= memory.value <= 10_240 or not 810 <= timeout.value <= 900:
                continue
            stuck = costs.assume(context, "lambda_stuck_runs")
            rate = costs.price(context, "lambda_gb_second")
            size = memory.value / 1024
            cost = self._model(
                survey, block, f"Exposure if an assumed {stuck:g} runs a month hang until the "
                "timeout. Normal runs are not counted.",
                costs.flat(stuck * timeout.value * size * rate),
                [costs.assumption(context, "lambda_stuck_runs"),
                 costs.fact("Memory", memory.value, "MB, from the file", "memory_mb"),
                 costs.fact("Timeout", timeout.value, "seconds, from the file", "timeout_s")],
                ["lambda_gb_second"],
                f"{stuck:g} runs x {timeout.value:g} s x {size:g} GB x ${rate:g}")
            out.findings.append(self._finding(
                survey, block, "COST-LAMBDA-MEMORY-TIMEOUT",
                "High memory together with a near-maximum timeout", "low", "low",
                [survey.line(block.path, block.attrs["memory_size"].line),
                 survey.line(block.path, block.attrs["timeout"].line)],
                "A function is charged for its memory for as long as it runs. A stuck run would "
                "hold all of it until the timeout. The files cannot show whether this much is "
                "needed.",
                "Check real run time and memory use in CloudWatch, then lower both with a margin.",
                "Less memory also means less processor speed, so runs can take longer. Too short a "
                "timeout stops valid work.", "oversized_compute", cost))

    def _budget(self, survey: Survey, out: Contribution) -> None:
        cloud = [b for b in survey.live if b.type.startswith(CLOUD_PREFIXES)]
        if not cloud or budget_blocks(survey):
            return
        for module in survey.scope.unread_modules:
            if words(f"{module.labels[0]} {module.get('source')}".replace("_", "-")) \
                    & {"budget", "budgets", "billing", "guardrails"}:
                self._unknown(out, "Whether a budget alert exists",
                              f"Module {module.labels[0]} may contain one, but it was not read.")
                return
        roots = [b for b in cloud if hcl.folder(b.path) not in survey.scope.calls
                 and not is_test_path(b.path)]
        aws = [b for b in roots if b.type.startswith("aws_")]
        block = min(aws or roots or cloud, key=lambda b: (b.path, b.line))
        out.findings.append(Finding(
            self.name, "COST-NO-BUDGET", "cost", "No budget or cost alert in these files", "medium",
            "medium", "project", [survey.absent(block, "No budget or cost alert resource")],
            "Without an alert, a costly mistake can run until the bill arrives. An alert may "
            "already exist in the cloud console; these files cannot show that. No cost is shown "
            "because this adds no charge itself. It only delays noticing other problems.",
            "Add a monthly budget that emails a person who can act on it.",
            "A budget only warns, often many hours late. It does not stop spending.",
            "no_budget_alert", None))


def budget_blocks(survey: Survey) -> list[hcl.Block]:
    found = [b for b in survey.live if b.type in BUDGET_TYPES
             or b.type.startswith("azurerm_consumption_budget")]
    return found + [b for b in survey.by_type["aws_cloudwatch_metric_alarm"]
                    if b.get("metric_name") == "EstimatedCharges"]


AGENT = CloudCostAgent()
