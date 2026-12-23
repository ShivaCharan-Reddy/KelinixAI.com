"""Price lookup and what-if arithmetic. Nothing here predicts a real bill.

Three shapes, and they must not be mixed:
  flat          the same extra cost every month (an idle gateway)
  accumulating  each month adds to what is already stored (logs without expiry)
  runaway       usage with no natural ceiling (a loop that feeds itself)
"""
from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path

MONTHS = 12
HOURS_PER_MONTH = 730          # 365 days x 24 hours / 12
DAYS_PER_MONTH = 365 / 12


def _item(name: str, value: float, unit: str, low: float, high: float) -> dict:
    return {"name": name, "value": value, "unit": unit, "min": low, "max": high}


# Every editable default. None of these was measured in the scanned project.
ASSUMPTIONS: dict[str, dict] = {
    # Infrastructure
    "log_gb_per_day": _item("Logs written by one log group", 5, "GB a day", 0, 100_000),
    "log_retention_days": _item("Days of logs worth keeping", 90, "days", 1, 3653),
    "s3_old_gb_per_month": _item("Old versions and unfinished uploads added to one bucket",
                                 100, "GB a month", 0, 1_000_000),
    "s3_old_version_days": _item("Days to keep an old object version", 30, "days", 1, 3650),
    "nat_gb_per_month": _item("Traffic through one NAT gateway", 100, "GB a month", 0, 10_000_000),
    "nonprod_hours_needed": _item("Hours a non-production machine is really needed", 220,
                                  "hours a month", 0, HOURS_PER_MONTH),
    "asg_hours_at_ceiling": _item("Hours a scaling group stays at its maximum", 24,
                                  "hours a month", 0, HOURS_PER_MONTH),
    "cluster_hours_needed": _item("Hours a Databricks cluster is really in use", 220,
                                  "hours a month", 0, HOURS_PER_MONTH),
    "dbu_per_node_hour": _item("Databricks units used by one node", 0.7, "DBU an hour", 0, 100),
    "lambda_stuck_runs": _item("Function runs that hang until the timeout", 100,
                               "runs a month", 0, 100_000_000),
    # Code, prompts and loops (used by the other agents)
    "loop_runs_per_hour": _item("Extra function runs started by a loop", 1000,
                                "runs an hour", 0, 10_000_000),
    "loop_seconds_per_run": _item("Time one looping run takes", 5, "seconds", 0, 900),
    "runs_per_month": _item("Times this code runs", 1000, "runs a month", 0, 1_000_000_000),
    "items_per_run": _item("Items handled in one run", 100, "items", 0, 10_000_000),
    "failures_per_month": _item("Calls that keep failing", 10, "failures a month", 0, 10_000_000),
    "retries_per_failure": _item("Extra tries for each failure", 1000, "tries", 0, 100_000_000),
    "stuck_calls_per_month": _item("Calls that never answer", 10, "calls a month", 0, 10_000_000),
    "llm_calls_per_month": _item("Model calls", 10_000, "calls a month", 0, 1_000_000_000),
    "llm_input_tokens": _item("Input tokens in one model call", 2000, "tokens", 0, 10_000_000),
    "llm_output_tokens": _item("Useful output tokens in one model call", 500, "tokens",
                               0, 1_000_000),
    "llm_long_output_tokens": _item("Output tokens when no limit is set", 2000, "tokens",
                                    0, 1_000_000),
    "llm_loop_steps": _item("Extra model calls in a loop that does not stop", 50,
                            "calls a run", 0, 10_000_000),
}


@lru_cache(maxsize=1)
def _default_prices() -> dict:
    path = Path(__file__).with_name("data") / "pricing.json"
    return json.loads(path.read_text(encoding="utf-8"))["prices"]


def price(context, key: str) -> float:
    """List price for a key in data/pricing.json. KeyError for an unknown key."""
    table = context.pricing or {}
    table = table.get("prices", table)
    entry = table.get(key, None)
    if entry is None:
        entry = _default_prices()[key]
    return float(entry["value"] if isinstance(entry, dict) else entry)


def assume(context, key: str) -> float:
    """The person's value for an assumption, or the default."""
    item = ASSUMPTIONS[key]
    value = context.assumptions.get(key, item["value"])
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        value = item["value"]
    return min(max(value, item["min"]), item["max"])


def assumption(context, key: str) -> dict:
    """An assumption in the form CostModel.assumptions uses."""
    item = ASSUMPTIONS[key]
    return {"name": item["name"], "value": assume(context, key), "unit": item["unit"],
            "editable": True, "key": key}


def fact(name: str, value: float | str, unit: str, key: str) -> dict:
    """A fixed input shown next to the assumptions: read from a file, or a convention."""
    return {"name": name, "value": value, "unit": unit, "editable": False, "key": key}


def month_fact() -> dict:
    return fact("Hours in a month", HOURS_PER_MONTH, "hours", "hours_per_month")


def flat(per_month: float) -> list[float]:
    return [round(max(per_month, 0.0), 2)] * MONTHS


def accumulating(units_per_day: float, unit_price: float, keep_days: float = 0) -> list[float]:
    """Storage that is never cleaned up, less what cleanup after `keep_days` would keep.

    A stored unit is billed for the average amount held in the month, so month m uses
    the age reached at its middle. `unit_price` is per unit-month.
    """
    out = []
    for month in range(MONTHS):
        days = DAYS_PER_MONTH * (month + 0.5)
        out.append(round(max(days - keep_days, 0.0) * units_per_day * unit_price, 2))
    return out


def runaway(units_per_hour: float, unit_price: float) -> list[float]:
    """Cost if nobody stops it, at a steady assumed rate. Use CostModel(unbounded=True)."""
    return flat(units_per_hour * HOURS_PER_MONTH * unit_price)


def money(amount: float) -> str:
    return f"${amount:,.2f}" if amount < 100 else f"${amount:,.0f}"
