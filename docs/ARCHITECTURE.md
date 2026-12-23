# How Kelinix works

Kelinix is a team of small fixed programs, called agents, that read a copy of one project and argue about what is wrong with it. None of them is an AI model. Their main job is optimization: fewer tokens, less repeated work in code, and no missing limits that let a cloud bill run away.

```
 your project (read only)
        |
   snapshot in memory -----------------------------+
        |                                          |
   COORDINATOR  plans, dispatches, passes requests, stops at limits
        |
        +--> project mapper ------+   Terraform: what exists, what starts what
        +--> code efficiency -----+   Python: loops, retries, timeouts, model calls
        +--> tokens --------------+   history, caching, repeated calls, and the token plan
        +--> repeated work -------+   setup, file reads, lookups, row-by-row tables
        +--> cloud cost ----------+   settings that waste money, 12-month what-ifs
        +--> prompt text ---------+   repeated or wordy instructions
        +--> security ------------+   the original ten rules
        |                         |
        |                 SHARED BOARD (findings, map, requests, log)
        |                         |
        +--> connector <----------+   joins cloud settings and code (trigger loops)
        +--> precautions              15 safeguards: present, missing or unknown
        +--> critic                   tries to disprove each candidate
        +--> fix planner              smallest safe edit, or guidance only
        +--> change checker           applies the edit in memory, runs agents again
        |
   YOU verify or reject issues, approve or reject fixes
        |
   patch file + copies of changed files in output/   (the project is never written)
```

## What makes it a team and not one script

- **Choice.** The coordinator picks agents from what the project contains and says why others were not needed.
- **Requests.** An agent can ask for work. The mapper sees a bucket start a function and asks the connector to check whether that function writes back to the same bucket.
- **Reaction.** An agent runs again only if what it is given changed. Precautions run again after the critic changes a status.
- **Disagreement.** The critic must use a different method from the finder and can dismiss a finding. Dismissed findings stay visible with the reason.
- **Limits.** At most 6 rounds, 60 tasks and about 60 seconds, checked between tasks.
- **No self-approval.** Agents can only raise candidates under their own name. The coordinator drops anything else and logs it.

There is no learning, no free-form planning and no conversation. A language model could later fill one role behind the same interface, such as wording explanations. Its output would be a candidate like any other.

## From candidate to verified

| Status | Who sets it | Meaning |
|---|---|---|
| Candidate | A finding agent | One rule matched |
| Supported | Critic | A second method agreed and found no counter-evidence. Still not proof |
| Dismissed | Critic | Counter-evidence was found |
| Verified | A named person | Someone confirmed it is a real issue |
| Rejected | A named person | Someone said it is not an issue |

How strong "supported" is depends on the rule. Some checks search other files for a setting made elsewhere. Others, such as gp2 disks, filler words and the simple security rules, only read the same line in a different way, which mainly rules out parser mistakes. Findings that need real usage, such as idle machines, NAT gateways and unattached disks, can never be marked supported.

## Interfaces

`kelinix_agents/contracts.py` holds every type the agents share.

| Interface | Shape |
|---|---|
| Agent | `name`, `role`, `needs`, `run(Context) -> Contribution` |
| Context | Files, inventory, project map, parsed Terraform, findings so far, assumptions, prices, knowledge. All in memory |
| Contribution | Findings, precautions, proposals, map items, requests, notes, things not checked |
| Finding | Evidence lines, reason, remediation, trade-off, optional cost model, status, and a trail of who did what |
| Cost model | 12 monthly values, the assumptions, the price keys, the arithmetic, and whether there is no limit |
| Run record | JSON with everything above, saved to `output/` and shown in the browser |

To add an agent, write a module with an `AGENT` object and register it in `coordinator.py`.

The browser can ask for a fixed list of actions: run, verdict, proposal, export, plus the original scan, propose, review, decide and evaluate. It cannot name a folder, a command or an output location.

## Cost figures

Every figure is list price times assumptions you can edit. Three shapes are kept apart:

- **Flat:** the same each month, such as a disk nobody uses.
- **Growing:** more each month, such as logs that never expire.
- **No limit found:** loops and retries. These are never added to a chart or a total.

The token plan is separate. It takes one average model call and applies the layers in order, so each step works on what is left. It leaves out savings that cannot be worked out from files, and choices such as a smaller model change nothing until you set them.

`data/pricing.json` records where each price came from. Prices marked "assumed" were not confirmed on a vendor page.

## Privacy and safety

- Files are read into memory. Links are not followed, and project code is never run or imported.
- Known secret patterns are hidden on the page and in saved run records. Patch files are exact copies and can contain secrets that were already in the project.
- Nothing is sent anywhere. The server listens on this computer only and needs a session key.
- Approval names a person, is tied to one exact change, and is checked again if the project changed.

## Built and planned

| Part | State |
|---|---|
| Twelve working agents and a coordinator, for AWS and Databricks Terraform, Python and prompt files | Built |
| Token plan: eight layers in order, with editable assumptions | Built as a what-if. Token counts are estimates |
| Smaller models and batches | A what-if you set yourself. Finding suitable calls is planned |
| Real token counts, profiling and measured answer quality | Planned |
| Trigger loops through S3 buckets | Built. Other services are listed as not checked |
| Cost what-ifs with editable assumptions | Built, from files only |
| Reading real bills, usage or cloud accounts | Planned |
| Prompt cleanup that keeps every instruction | Built |
| Testing answer quality and searching for better prompts with a model | Planned |
| Running a project's own tests in a sealed environment | Planned |
| CloudFormation, CDK, Azure, Google Cloud, other languages | Planned |
| Repeat scans, alerts, pull requests, deployment, rollback | Planned |
| Any use of an AI model | Planned, optional |

## How it was built

Six Claude agents were started for this version. Five finished: research, infrastructure and cost, code and prompts, coordination and checking, and frontend. The sixth, an independent reviewer, was stopped before it reported. It left only its labeled test cases.

The lead session wrote the shared contract, joined the parts and fixed defects. It then built the token agent, the repeated-work agent, the token plan and their screen by itself. Those later parts have had no independent review. `docs/REVIEW.md` has the details. The builders are separate from the agents inside Kelinix.
