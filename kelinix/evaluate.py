"""Compare detectors on labelled cases, with honest uncertainty."""
from __future__ import annotations

import json
from math import comb, sqrt
from pathlib import Path, PurePosixPath

from .baseline import baseline_debug_lines
from .report import seal, write_json
from .rules import scan_files

# How other tools' rule numbers map to our categories.
BANDIT = {"B201": "debug", "B602": "shell", "B605": "shell", "B307": "eval", "B102": "eval",
          "B506": "yaml", "B301": "pickle", "B501": "tls", "B323": "tls",
          "B105": "secret", "B106": "secret", "B107": "secret"}
RUFF = {"S201": "debug", "S602": "shell", "S605": "shell", "S307": "eval", "S102": "eval",
        "S506": "yaml", "S301": "pickle", "S501": "tls", "S323": "tls",
        "S105": "secret", "S106": "secret", "S107": "secret"}


def wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% interval for a proportion; behaves sensibly for small samples."""
    if total == 0:
        return None
    p = successes / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    half = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(only_a: int, only_b: int) -> float:
    """Two-sided exact p-value for paired right/wrong results on the same cases."""
    n = only_a + only_b
    if n == 0:
        return 1.0
    tail = sum(comb(n, k) for k in range(min(only_a, only_b) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def score(cases: list[dict], flagged: set[str]) -> dict:
    tp = sum(c["vulnerable"] and c["id"] in flagged for c in cases)
    fn = sum(c["vulnerable"] and c["id"] not in flagged for c in cases)
    fp = sum(not c["vulnerable"] and c["id"] in flagged for c in cases)
    tn = len(cases) - tp - fn - fp
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "precision_95ci": wilson(tp, tp + fp),
            "recall": tp / (tp + fn) if tp + fn else None,
            "recall_95ci": wilson(tp, tp + fn),
            "missed": [c["id"] for c in cases if c["vulnerable"] and c["id"] not in flagged],
            "false_alarms": [c["id"] for c in cases
                             if not c["vulnerable"] and c["id"] in flagged]}


def load_cases(path: str | Path) -> list[dict]:
    cases = json.loads(Path(path).read_text(encoding="utf-8"))["cases"]
    if len({c["id"] for c in cases}) != len(cases):
        raise ValueError("case IDs must be unique")
    return cases


def export_cases(cases: list[dict], folder: Path) -> None:
    """Write one file per case so that other scanners can read the same inputs."""
    folder.mkdir(parents=True, exist_ok=True)
    for case in cases:
        (folder / f"{case['id']}.py").write_text(case["code"], encoding="utf-8")


def kelinix_flags(cases: list[dict]) -> set[str]:
    return {c["id"] for c in cases
            if any(f.category == c["category"]
                   for f in scan_files({f"{c['id']}.py": c["code"]})[0])}


def external_flags(cases: list[dict], pairs: list[tuple[str, str | None]]) -> set[str]:
    wanted = {c["id"]: c["category"] for c in cases}
    return {stem for name, category in pairs
            if (stem := PurePosixPath(name.replace("\\", "/")).stem) in wanted
            and wanted[stem] == category}


def _pct(value: float | None, interval) -> str:
    return "n/a" if value is None else \
        f"{value:.0%} (95% CI {interval[0]:.0%} to {interval[1]:.0%})"


def run_evaluation(cases_file: str, out: str, bandit_json: str | None = None,
                   ruff_json: str | None = None) -> dict:
    cases = load_cases(cases_file)
    out_dir = Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)
    export_cases(cases, out_dir / "case_files")
    debug = [c for c in cases if c["category"] == "debug"]

    tools = {"kelinix_poc": kelinix_flags(cases)}
    if bandit_json:
        data = json.loads(Path(bandit_json).read_text(encoding="utf-8"))["results"]
        tools["bandit"] = external_flags(
            cases, [(r["filename"], BANDIT.get(r["test_id"])) for r in data])
    if ruff_json:
        data = json.loads(Path(ruff_json).read_text(encoding="utf-8"))
        tools["ruff_s_rules"] = external_flags(
            cases, [(r["filename"], RUFF.get(r["code"] or "")) for r in data])

    baseline = {c["id"] for c in debug if baseline_debug_lines(c["code"])}
    right = {name: {c["id"] for c in debug if (c["id"] in flags) == c["vulnerable"]}
             for name, flags in (("poc", tools["kelinix_poc"]), ("base", baseline))}
    only_poc, only_base = len(right["poc"] - right["base"]), len(right["base"] - right["poc"])

    record = seal("evaluation", {
        "warning": "Cases were written by the same author as the rules and are few. "
                   "This is a regression check, not evidence of real-world accuracy.",
        "debug_rule_only": {
            "cases": len(debug),
            "lexical_baseline_reconstructed": score(debug, baseline),
            **{name: score(debug, flags) for name, flags in tools.items()},
            "poc_vs_baseline_mcnemar": {"only_poc_right": only_poc,
                                        "only_baseline_right": only_base,
                                        "p_value": mcnemar_exact(only_poc, only_base)}},
        "all_python_categories": {
            "cases": len(cases), **{name: score(cases, flags) for name, flags in tools.items()}},
    })
    write_json(out_dir / "evaluation.json", record)
    for title in ("debug_rule_only", "all_python_categories"):
        print(f"\n{title} ({record[title]['cases']} cases)")
        for name, result in record[title].items():
            if isinstance(result, dict) and "tp" in result:
                print(f"  {name:32} precision "
                      f"{_pct(result['precision'], result['precision_95ci'])}, recall "
                      f"{_pct(result['recall'], result['recall_95ci'])}")
    test = record["debug_rule_only"]["poc_vs_baseline_mcnemar"]
    print(f"\nPaired test, DEBUG cases: only POC right {only_poc}, only baseline right "
          f"{only_base}, p = {test['p_value']:.3f}")
    print(record["warning"])
    return record
