"""Score the agents on eval/agent_cases.json. Open it and press Run.

The labels were written by a separate AI reviewer from the rule names and the contract, before it
read the rule code. That review was stopped before it finished, so its author never ran them.
Do not edit a label to improve a score.
"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from kelinix.evaluate import wilson  # noqa: E402
from kelinix_agents.coordinator import run_project  # noqa: E402


def score(path=ROOT / "eval" / "agent_cases.json"):
    result = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "missed": [], "false_alarms": []}
    for case in json.loads(Path(path).read_text(encoding="utf-8"))["cases"]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve() / "project"
            for name, text in case["files"].items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            found = any(f["rule"] == case["rule"] and f["status"] != "dismissed"
                        for f in run_project(root)["findings"])
        kind = ("tp" if found else "fn") if case["expected"] else ("fp" if found else "tn")
        result[kind] += 1
        if kind in ("fn", "fp"):
            result["missed" if kind == "fn" else "false_alarms"].append(case["id"])
    return result


if __name__ == "__main__":
    r = score()
    for name, part, whole in (("Precision", r["tp"], r["tp"] + r["fp"]),
                              ("Recall", r["tp"], r["tp"] + r["fn"])):
        low, high = wilson(part, whole)
        print(f"{name}: {part} of {whole} = {part / whole:.0%} (95% interval {low:.0%} to {high:.0%})")
    print("Missed:", r["missed"], "\nFalse alarms:", r["false_alarms"])
