"""Open this file in VS Code and press the Run button. No installs, no network."""
from pathlib import Path

from kelinix.cli import cmd_decide, cmd_propose, cmd_review, cmd_scan
from kelinix.evaluate import run_evaluation

HERE = Path(__file__).resolve().parent
APP = str(HERE / "samples" / "vulnerable_app")
CHANGES = HERE / "samples" / "changes"
OUT = HERE / "output"
POLICY = str(HERE / "samples" / "policy.json")


def main() -> None:
    print("1. Scan the sample app")
    scan = cmd_scan(APP, str(OUT / "scan"))

    print("\n2. Draft a fix for one DEBUG finding and check it")
    finding = next(f for f in scan["findings"] if f["path"] == "settings.py"
                   and f["auto_proposal_available"])
    cmd_propose(APP, finding["fingerprint"], str(OUT / "proposal"), POLICY)

    print("\n3. Check three incoming changes for the task 'Add a /health endpoint'")
    for name in ("focused", "overreaching", "path_escape"):
        cmd_review(APP, str(CHANGES / f"{name}.diff"), str(CHANGES / "intent.json"),
                   str(OUT / "reviews"), POLICY, name=name)

    print("\n4. Record a human decision (demo data)")
    cmd_decide(APP, str(OUT / "reviews" / "focused.json"), str(CHANGES / "focused.diff"),
               "approve", "Demo reviewer", "Sample decision made by run_demo.py",
               str(OUT / "decision"))

    print("\n5. Measure against the labelled cases")
    run_evaluation(str(HERE / "eval" / "cases.json"), str(OUT / "evaluation"))
    print(f"\nDone. Open the .html files in {OUT}")


if __name__ == "__main__":
    main()
