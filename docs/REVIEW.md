# Review status

**No independent review of this version was completed.** A separate Claude agent started one on 23 December 2026 (UTC) and was stopped before it wrote a report or any tests. What follows was run by the lead session, which also wrote parts of the code.

## What the reviewer left

61 small labeled projects in `eval/agent_cases.json`, 29 with a problem and 32 without. The file says the labels were written from the rule names and the contract, before reading the rule code. The reviewer never ran them as far as the files show.

## Result of running them

| Measure | Result | 95% interval |
|---|---|---|
| Problems found | 26 of 29 (90%) | 74% to 96% |
| Reports that were right | 26 of 26 (100%) | 87% to 100% |

No label was changed. Each case checks only the one rule it names, so a wrong report from another rule would not show here. The token and repeated-work rules came later and are not covered.

Missed:

- `loop-05`: a sqlite query for each item. sqlite is not a recognized database client.
- `ret-04`: a retry decorator with no stop condition. Only hand-written retry loops are read.
- `trig-04`: a function that puts messages back on the queue that starts it. Only S3 bucket loops are followed.

These cases were written by an AI model of the same family as the builders. They are not evidence of accuracy on real projects.

## Not reviewed independently

- Attacks on the local server, the export step and file handling. The builders wrote tests for these, and those pass.
- Whether the drafted Terraform and Python fixes work in a real account. No Terraform, cloud service or AI model was called.
- The token plan, its arithmetic and the wording of its evidence, beyond the lead's own tests.
- The interface with a screen reader, on a real phone, or in a browser other than Chromium.

## Test status

- Python 3.13 on Linux: 245 tests ran, all passed, none skipped. This includes the browser tests, in Chromium only.
- Python 3.11 and 3.12: runs of this final version were started and stopped before a result was read. Treat both as untested.
- Windows and macOS: not tested.
- The final zip was not unpacked and tested again.
