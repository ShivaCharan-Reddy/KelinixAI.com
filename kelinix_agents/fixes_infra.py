"""Drafts small Terraform edits for cost findings. A person approves or rejects each one.

An edit is offered only when it is clear and safe. Every draft is applied to a copy in
memory and checked again; if the finding is still there, or a new one appears, no draft
is returned.
"""
from __future__ import annotations

import re
from dataclasses import replace

from kelinix.diffs import DiffError, apply_changes, parse_diff
from kelinix.review import make_diff

from . import costs, hcl
from .cloud_cost import (AGENT as COST_AGENT, GP3_IOPS_LIMIT_GB, Survey, bucket_lifecycle,
                         gp2_volumes, kept_on_purpose, protected)
from .contracts import Context, Finding, Proposal

GUARDRAILS = "kelinix_guardrails.tf"
LOG_DAYS = (1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192,
            2557, 2922, 3288, 3653)              # the values CloudWatch Logs accepts
IDLE_MINUTES = 60
UPLOAD_DAYS = 7

GUARDRAILS_TEXT = '''\
# Added after review of a Kelinix suggestion. A budget warns; it does not stop spending.
variable "kelinix_monthly_budget_usd" {
  description = "Monthly spend, in US dollars, that should trigger a warning"
  type        = number
}

variable "kelinix_budget_alert_email" {
  description = "Person or team who can act on a cost warning"
  type        = string
}

resource "aws_budgets_budget" "kelinix_monthly" {
  name         = "kelinix-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.kelinix_monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.kelinix_budget_alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.kelinix_budget_alert_email]
  }
}
'''


def propose(finding: Finding, context: Context) -> Proposal | None:
    """A draft change for a cloud_cost finding, or None when only advice is safe."""
    maker = {"COST-LOG-RETENTION": _log_retention, "COST-S3-LIFECYCLE": _lifecycle,
             "COST-EBS-GP2": _gp3, "COST-DATABRICKS-AUTOTERMINATION": _autotermination,
             "COST-NO-BUDGET": _budget}.get(finding.rule)
    if maker is None:
        return None
    survey = _remember(context, "_infra_survey", lambda: Survey(context))
    if finding.rule == "COST-NO-BUDGET":
        return maker(finding, context, survey)
    path = finding.evidence[0].path
    # Lifecycle evidence can sit in the file of the rules, so search the whole folder.
    block = survey.scope.by_address.get((hcl.folder(path), finding.subject))
    if block is None or block.path not in context.files:
        return None
    return maker(finding, context, survey, block)


def _remember(context: Context, name: str, build):
    """Work shared by every draft for one Context, kept on it so it is freed with it."""
    if name not in context.__dict__:
        context.__dict__[name] = build()
    return context.__dict__[name]


# ---------- Editing text ----------

def _newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _splice(text: str, edits: list[tuple[int, int, str]]) -> str:
    for start, end, new in sorted(edits, reverse=True):
        text = text[:start] + new + text[end:]
    return text


def _insert_in_block(text: str, block: hcl.Block, lines: list[str]) -> str | None:
    """Add lines at the end of a block, keeping the file's own line endings."""
    end = _newline(text)
    margin = re.match(r"[ \t]*", text[text.rfind("\n", 0, block.open) + 1:]).group()
    added = "".join(f"{margin}  {line}{end}" if line else end for line in lines)
    if "\n" not in text[block.open:block.close]:            # written on one line
        inside = text[block.open + 1:block.close].strip()
        kept = f"{margin}  {inside}{end}" if inside else ""
        return text[:block.open + 1] + end + kept + added + margin + text[block.close:]
    start = text.rfind("\n", 0, block.close) + 1
    if text[start:block.close].strip():
        return None                                          # "}" shares a line with a setting
    return text[:start] + added + text[start:]


def _insert_after(text: str, block: hcl.Block, lines: list[str]) -> str | None:
    """Add a new top-level block after an existing one."""
    end = _newline(text)
    stop = text.find("\n", block.close)
    rest = text[block.close + 1:len(text) if stop < 0 else stop].strip()
    if rest and not rest.startswith(("#", "//")):
        return None
    new = end.join(lines) + end
    if stop < 0:
        return text + end + end + new
    return text[:stop + 1] + end + new + text[stop + 1:]


def _finish(finding: Finding, context: Context, path: str, after: str | None, title: str,
            explanation: str, trade_off: str, needs_input: list[str]) -> Proposal | None:
    """Build the diff and test it on a copy: it must apply, parse and resolve the finding."""
    before = context.files.get(path, "")
    if after is None or after == before:
        return None
    diff = make_diff(path, before, after)
    if path not in context.files:
        diff = diff.replace(f"--- a/{path}", "--- /dev/null", 1)
    try:
        files = apply_changes(context.files, parse_diff(diff))
    except DiffError:
        return None

    def scan(some: dict[str, str]) -> tuple[set[str], int]:
        blocks, errors = hcl.parse_files(some)
        copy = replace(context, files=some, resources=blocks)
        return {f.id for f in COST_AGENT.run(copy).findings}, len(errors)

    old, old_errors = _remember(context, "_infra_scan", lambda: scan(context.files))
    new, new_errors = scan(files)
    if new_errors > old_errors:
        return None
    if finding.id not in old or finding.id in new or new - old:
        return None
    return Proposal([finding.id], title, diff, [path], explanation, trade_off, needs_input)


# ---------- One maker per rule ----------

def _log_retention(finding, context, survey, block) -> Proposal | None:
    if kept_on_purpose(block, survey.scope.resolve(block, "name").value):
        return None                         # an audit log: how long to keep it is not ours to say
    text = context.files[block.path]
    wanted = costs.assume(context, "log_retention_days")
    days = next((d for d in LOG_DAYS if d >= wanted), LOG_DAYS[-1])
    value = block.attrs.get("retention_in_days")
    if value is None:
        after = _insert_in_block(text, block, [f"retention_in_days = {days}"])
    elif value.literal is not None:
        after = _splice(text, [(value.start, value.end, str(days))])
    else:
        return None                         # set through a variable: changing it may affect others
    return _finish(
        finding, context, block.path, after, f"Keep these logs for {days} days",
        f"Sets a retention period of {days} days on {block.address}. This stops storage from "
        "growing without end. It does not lower the charge for taking logs in.",
        f"Logs older than {days} days, including existing ones, are deleted for good. Check legal "
        "and audit duties first.",
        [f"Retention period: {days} days is an example. Confirm how long you must keep logs."])


def _lifecycle(finding, context, survey, bucket) -> Proposal | None:
    scope = survey.scope
    if kept_on_purpose(bucket, scope.resolve(bucket, "bucket").value) or protected(bucket) \
            or {"count", "for_each"} & bucket.attrs.keys() \
            or bucket.get("object_lock_enabled") is True \
            or survey.users_of(bucket, "aws_s3_bucket_object_lock_configuration"):
        return None
    if bucket.all("versioning"):
        return None                         # old provider style; a separate resource may conflict
    state, holder = bucket_lifecycle(survey, bucket)
    days = int(costs.assume(context, "s3_old_version_days"))
    old_versions = ["  noncurrent_version_expiration {", f"    noncurrent_days = {days}", "  }"]
    uploads = ["  abort_incomplete_multipart_upload {",
               f"    days_after_initiation = {UPLOAD_DAYS}", "  }"]
    rule = ["rule {", '  id     = "kelinix-clean-old-versions"', '  status = "Enabled"',
            "  filter {}", *old_versions]
    clears = " and clears uploads left unfinished for " + f"{UPLOAD_DAYS} days"
    if state == "none":
        label = bucket.labels[1]
        address = f"aws_s3_bucket_lifecycle_configuration.{label}"
        if (hcl.folder(bucket.path), address) in scope.by_address:
            return None
        versioning = survey.users_of(bucket, "aws_s3_bucket_versioning")
        if len(versioning) != 1:
            return None
        rule += [*uploads, "}"]
        new = [f'resource "aws_s3_bucket_lifecycle_configuration" "{label}" {{',
               f"  bucket     = {bucket.address}.id",
               f"  depends_on = [{versioning[0].address}]",
               *(f"  {line}" for line in rule), "}"]
        path = bucket.path
        after = _insert_after(context.files[path], bucket, new)
    elif state == "incomplete" and holder is not bucket \
            and not {"count", "for_each"} & holder.attrs.keys():
        path = holder.path
        if any(r.first("abort_incomplete_multipart_upload") for r in holder.all("rule")):
            clears = ""
        else:
            rule += uploads
        after = _insert_in_block(context.files[path], holder, rule + ["}"])
    else:
        return None
    return _finish(
        finding, context, path, after, "Remove old file versions after a set time",
        f"Removes object versions {days} days after they are replaced or deleted{clears}. Current "
        "files are not expired by this rule.",
        f"Old versions past {days} days cannot be recovered, which weakens protection against "
        "mistaken deletes. Check backup and legal duties first.",
        [f"Days to keep old versions: {days} is an example."]
        + ([f"Days before clearing unfinished uploads: {UPLOAD_DAYS} is an example."]
           if clears else []))


def _gp3(finding, context, survey, block) -> Proposal | None:
    volumes = gp2_volumes(survey, block)
    if not volumes:
        return None
    edits = []
    for holder, _ in volumes:
        own = holder is block
        value = holder.attrs["type" if own else "volume_type"]
        size = survey.scope.number(holder, "size" if own else "volume_size")
        if value.literal != "gp2" or size.state != "known" or size.value > GP3_IOPS_LIMIT_GB:
            return None                     # set elsewhere, or gp3 may be slower
        if {"iops", "throughput"} & holder.attrs.keys():
            return None
        edits.append((value.start, value.end, '"gp3"'))
    return _finish(
        finding, context, block.path, _splice(context.files[block.path], edits),
        "Change gp2 storage to gp3",
        f"Changes {len(edits)} volume type setting(s) on {block.address} from gp2 to gp3, which "
        "has a lower list price per GB.",
        "gp3 includes a fixed speed. A volume that needs more must have it set, at extra cost. "
        "Review the Terraform plan: it should show an update and not a replacement.", [])


def _autotermination(finding, context, survey, block) -> Proposal | None:
    value = block.attrs.get("autotermination_minutes")
    text = context.files[block.path]
    if value is None:
        after = _insert_in_block(text, block, [f"autotermination_minutes = {IDLE_MINUTES}"])
    elif value.literal is not None:
        after = _splice(text, [(value.start, value.end, str(IDLE_MINUTES))])
    else:
        return None
    return _finish(
        finding, context, block.path, after, f"Stop the cluster after {IDLE_MINUTES} idle minutes",
        f"Sets autotermination_minutes to {IDLE_MINUTES} on {block.address}, so it stops when no "
        "one is using it.",
        "The next user waits a few minutes for it to start, and data held in its memory is lost. "
        "Check that nothing depends on it always being on.",
        [f"Idle time: {IDLE_MINUTES} minutes is an example."])


def _budget(finding, context, survey) -> Proposal | None:
    where = hcl.folder(finding.evidence[0].path)
    if where in survey.scope.calls or not any(
            b.type.startswith("aws_") and hcl.folder(b.path) == where for b in survey.live):
        return None
    path = f"{where}/{GUARDRAILS}" if where else GUARDRAILS
    taken = path in context.files or (where, "aws_budgets_budget.kelinix_monthly") \
        in survey.scope.by_address or any(
            (where, name) in survey.scope.variables
            for name in ("kelinix_monthly_budget_usd", "kelinix_budget_alert_email"))
    if taken:
        return None
    return _finish(
        finding, context, path, GUARDRAILS_TEXT, "Add a monthly budget with email warnings",
        "Adds one new file with a monthly AWS budget. It warns at 80% of actual spend and when "
        "the forecast passes 100%.",
        "Warnings can arrive many hours late and do not stop spending. Terraform will ask for the "
        "two new values, so automated runs fail until they are set. The budget covers the whole "
        "AWS account.",
        ["Monthly budget in US dollars (kelinix_monthly_budget_usd)",
         "Email address for warnings (kelinix_budget_alert_email)"])
