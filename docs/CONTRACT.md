# Build contract

Everyone builds to `kelinix_agents/contracts.py`. Do not change it; ask the lead instead.

## Ground rules

- Python 3.11+ standard library only. No new dependencies, no network, no subprocess, no execution or import of scanned code. Nothing in a scanned project is trusted: it may be malformed, huge or hostile. No input may crash an agent.
- `kelinix/` (the original engine) and `tests/test_kelinix.py` must stay byte-for-byte unchanged. Reuse them.
- Evidence text must go through `kelinix.rules.redact`. Paths are relative POSIX paths.
- Say only what was checked. Cost figures are what-ifs with visible assumptions, never predictions of a real bill. Savings are never promised.
- Plain, short English in every user-facing string. No jargon, no hype, no em dashes.
- Edit only the files you own. Run only your own test file plus `tests/test_kelinix.py`. Create no other files in the project. Do not spawn agents.

## Product agents (what runs inside Kelinix)

These are fixed programs, not language models. "Agent" means: one job, own inputs and outputs, chosen and re-tasked by a coordinator based on what is found, and unable to approve its own work.

| Agent id | Job | Module | Owner |
|---|---|---|---|
| coordinator | Plans tasks from the inventory, dispatches, handles requests between agents, stops at limits | coordinator.py | 4 |
| mapper | Builds the project map from Terraform | mapper.py | 2 |
| cloud_cost | Finds costly infrastructure and models accumulation | cloud_cost.py, costs.py | 2 |
| precautions | Reports which billing safeguards are present, missing or unknown | precautions.py | 2 |
| code_efficiency | Finds slow or costly Python patterns and adds code edges to the map | code_efficiency.py | 3 |
| prompt_optimizer | Finds prompt waste and drafts a tighter version | prompt_optimizer.py | 3 |
| security | Wraps the original ten rules as findings | security.py | 4 |
| connector | Joins infrastructure and code, for example a trigger loop | connector.py | 4 |
| critic | Tries to disprove each candidate with a different method | critic.py | 4 |
| fix_planner | Turns findings into small diffs using fixes_infra.py (2) and fixes_code.py (3) | fix_planner.py | 4 |
| change_checker | Applies each diff in memory, re-runs the agents, applies policy | change_checker.py | 4 |

Each agent class lives in its module as `AGENT = ClassName()` with `name`, `role`, `needs`, `run(context) -> Contribution`.

## Infrastructure parsing (agent 2)

`kelinix_agents/hcl.py`:
- `parse(path: str, text: str) -> tuple[list[Block], list[dict]]` never raises. Errors are `{"path","line","reason"}`.
- `Block(kind, labels: tuple[str,...], attrs: dict[str, Value], blocks: list[Block], path, line, end_line)`; property `address` ("aws_s3_bucket.uploads" for resources, "data.x.y" for data).
- `Value(raw: str, literal: object | None, line: int, refs: tuple[str,...])`: `literal` is a Python str/int/float/bool/list when fully literal, else None. `refs` are resource addresses mentioned.
- Helpers: `resources(blocks, type=None)`, `block.first("name")`, `block.all("name")` (nested blocks), `block.get("attr")` -> literal or None.
- Must handle: comments (#, //, /* */), heredocs, nested blocks, maps, lists, strings with interpolation, function calls, conditionals, dynamic blocks (unknown content), `count`/`for_each`, unusual formatting. Unknown is unknown: never guess a value. A variable with a literal default may be resolved, marked in the evidence as "default value".

`costs.py`: `price(context, key) -> float`; accumulation helpers returning 12 monthly values. `ASSUMPTIONS: dict[key, {"name","value","unit","min","max"}]` holds every editable default. `context.assumptions` overrides by key (already validated as finite numbers inside min and max by the coordinator).

## Map conventions

- Terraform resources: `Node(id=address, kind="resource", type=<tf type>)`.
- Bucket notification: `Edge(bucket, lambda, "triggers")`. SQS event source: `Edge(queue, lambda, "triggers")`. Schedule rules likewise.
- Lambda environment: `Edge(lambda, "<lambda address>#env:NAME", "references")` and `Edge("<lambda address>#env:NAME", <resource>, "references")`. Give the env node kind "external", type "env_var".
- Python functions: `Node("app/worker.py::handler", "function", "python_function")`. Calls inside one file: `Edge(f, g, "calls")`.
- Code writes or reads a store named by an environment variable: `Edge(function, "env:NAME", "writes"|"reads")`; by literal name: target `"name:<bucket>"`.
- Model calls: `Edge(function, "external:llm_api", "calls")`. HTTP: `"external:http"`. Per-item AWS calls: `"external:aws_api"`.
- `connector` matches `aws_lambda_function.handler = "worker.handler"` to a file whose path ends in `worker.py` with that function; if several match, it says "cannot tell".

## Rules (ids are fixed; add others only if well supported)

Infrastructure (2): COST-LOG-RETENTION, COST-S3-LIFECYCLE (versioned or multipart without expiry), COST-EBS-GP2 (gp2 to gp3), COST-EBS-UNATTACHED, COST-NAT, COST-INSTANCE-ALWAYS-ON (non-production tag with no schedule in the files), COST-ASG-CEILING (max far above desired), COST-DATABRICKS-AUTOTERMINATION (0 or missing), COST-LAMBDA-MEMORY-TIMEOUT (high memory with near-maximum timeout), COST-NO-BUDGET (project level).
Code (3): PERF-CALL-IN-LOOP, REL-UNBOUNDED-RETRY, REL-NO-TIMEOUT, COST-LLM-NO-OUTPUT-CAP, COST-LLM-UNBOUNDED-LOOP, plus others only if precise.
Prompt (3): PROMPT-DUPLICATE, PROMPT-FILLER, PROMPT-CACHE-ORDER (changing text placed before fixed text).
Security (4): original rule ids. Cross-layer (4): LOOP-TRIGGER.

A finding about something missing uses `Evidence(kind="absence", line=<line of the resource>)` and says which files were searched. "Not found in these files" is not "does not exist": it may be set elsewhere. Say so.

## Fixes

`fixes_infra.propose(finding, context) -> Proposal | None` (2), `fixes_code.propose(finding, context) -> Proposal | None` (3). Diffs are made with `kelinix.review.make_diff(path, before, after)`; new files with before = "" must use a `--- /dev/null` header that `kelinix.diffs.parse_diff` accepts. Smallest edit that addresses the finding. Never invent business values: use a conservative example and list it in `needs_input`. Return None when a safe edit is not clear. The budget proposal adds a new file `<infra dir>/kelinix_guardrails.tf` with an `aws_budgets_budget` using variables without defaults for amount and email.
A prompt proposal must keep every distinct instruction. State: "Meaning and answer quality were not tested."

## Run record (agent 4 writes, agent 5 reads)

`coordinator.run_project(root: Path, assumptions: dict | None, policy: dict | None) -> dict`, sealed with `kelinix.report.seal("agent_run", ...)`:

```
{ "kind": "agent_run", "created_utc", "record_sha256", "target_name",
  "project_manifest_sha256", "target_unchanged": bool,
  "agents": [{"name","role","state": "ran|not_needed|failed","reason","runs": int,"ms": int,"candidates": int}],
  "activity": [{"seq","round","from","to","type": "plan|task|result|request|verdict|proposal|check|limit","text","about": id|null}],
  "inventory": {...original inventory...},
  "graph": {"nodes":[...],"edges":[...]},
  "findings": [Finding.to_dict()],       sorted: status, severity, yearly cost
  "precautions": [asdict(Precaution) + {"name","what_it_does","limit"}],
  "proposals": [asdict(Proposal) + {"check": {"outcome": "blocked|eligible_for_human_review","blocking_reasons":[],"reviewer_notes":[],"resolved":[finding ids],"introduced":[titles],"not_checked":[]}}],
  "cost": {"currency","series":[{"finding_id","title","monthly":[12],"unbounded"}],"assumptions":[{"key","name","value","unit","min","max","default"}],"prices":[{"key","value","unit","source","checked","note"}],"note"},
  "coverage": {"skipped":[],"parse_failures":[],"not_checked":[{"what","why","agent"}]} }
```

## Web API (agent 4 in kelinix_ui/service.py and server.py; agent 5 calls it)

All POST, same token and rules as today, all return the full state.
- `/api/run {project, assumptions?: {key: number}}`
- `/api/verdict {project, finding, verdict: "verified"|"rejected", reviewer, reason}`
- `/api/proposal {project, proposal, decision: "approve"|"reject", reviewer, reason, read_diff: true}`; approval re-checks that the project and diff are unchanged and policy did not block.
- `/api/export {project}` combines approved proposals, re-checks them together, and writes `kelinix.patch` plus copies of only the changed files under `output/ui/.../patched/`. The original project is never written.

Each project in the state gains: `"run": <run record with verdicts applied, secrets masked>|null`, `"verdicts": {finding_id: {...}}`, `"proposal_decisions": {proposal_id: {...}}`, `"export": {"folder","files":[...],"check":{...}}|null`. Existing fields stay.
A person's verdict changes a finding to verified or rejected and adds to its `trail`. A new run on unchanged evidence keeps the verdict; if the evidence changed the verdict is dropped and the activity log says so.

## Sample

`samples/costly_app` is the end-to-end sample. Its deliberate problems include a loop across Terraform and Python (bucket triggers function, function writes to the same bucket). It also contains things that are fine and must not be flagged: the `exports` bucket, the `audit` log group, and the bounded `wait_for_job` polling loop.
