# KelinixAI.com (Security and Optimization Research PoC)

I'm exploring Kelinix to help developers find issues and review fixes. This is an early proof of concept, not a finished security product.

It is a proof of concept that runs only on your computer. It reads AWS and Databricks Terraform, Python and prompt files. A team of small fixed programs, called agents, does the work. None of them is an AI model, and Kelinix never changes your project.

## Security and optimization, with human review

**Security:** Kelinix flags possible issues and shows evidence. It can flag Python debug mode. Review each finding and test fixes. It cannot guarantee protection.

**Optimization:** It looks for repeated prompt and code work. It also checks selected cloud cost risks. It suggests options such as reducing context or caching. Check the results before using them.

**Savings:** The token plan uses assumed prices and four characters per token. It does not read a real bill. No real savings have been measured.

**Workflow:** Choose an authorized project and run the checks. Review proposed changes and export a patched copy. Kelinix does not change the original. Broader plug-and-play integrations remain a goal.

**Testing:** Claude reported 245 passing tests on Linux, Python 3.13 and Chromium. Mac, Windows and the final ZIP were not retested. Independent review was incomplete. The synthetic evaluation excluded the newer optimization rules. See `docs/REVIEW.md` for details.

## Look at it first, without installing anything

Double-click `demo_page.html`. It shows real output from four made-up sample projects. Running and decisions are switched off in it.

## Run it

You need Python 3.11 or newer and VS Code with Microsoft's Python extension. There is nothing else to install.

1. Unzip the folder. In VS Code choose **File > Open Folder** and pick `kelinix-poc`.
2. Open `run_ui.py` and press the **Run** button (the triangle, top right). Your browser opens Kelinix.
3. Press **Run the agents**. The sample AI support app has deliberate waste.
4. Open **Tokens and code**. It shows where tokens are paid for twice, and what each layer could change.
5. Choose **Sample cloud app** in the Project list and run the agents again. Open **Issues** and read the first one. It joins Terraform settings with Python code to find a function that can start itself.
6. Open **What it could cost**, change an assumption and run again.
7. Open **Fixes**, read a change, approve it, then press **Create patched copy**.
8. Press **Stop Kelinix** when you are done.

If no browser opens, copy the address from the VS Code panel. Do not share it: it contains the key to this session.

| Screen | What it shows |
|---|---|
| Project | The first issues to deal with |
| Tokens and code | Token plan, token layers and code layers: built or planned, evidence and trade-offs |
| How it was found | Each agent's job, and the log of what they did and asked each other |
| Issues | Evidence, reason, cost what-if, second check, remediation and trade-off. You verify or reject |
| What it could cost | 12-month what-ifs, editable assumptions, and where each price came from |
| Precautions | 15 safeguards against surprise bills, what each does and its limit |
| Fixes | Each drafted change, its checks, and your decision |
| Findings, Review a change, Accuracy | The original security scan |
| Coverage, Built and planned | What was not checked, and what does not exist yet |

### Add your own project

Open `projects.json` in VS Code and copy one of the entries. Change `id`, `name`, `path`, `authorized_by` and `authorized_on`, set `demo` to `false`, and set `changes` to `[]`. Remove the `policy` line to use the built-in policy. On Windows write paths with forward slashes, such as `C:/work/my-app`. Then run `run_ui.py` again.

Only check code you are allowed to check. The page cannot open a folder that is not in this file.

## Read more

- `docs/ARCHITECTURE.md`: the agents, how they work together, their interfaces, and what is built or planned
- `docs/RESEARCH.md`: the sources behind the rules, prices and precautions
- `docs/REVIEW.md`: what was and was not reviewed, accuracy numbers and known misses
- `docs/CONTRACT.md`: the contract the builders worked to

## Limits

- Kelinix reads files. It cannot see real usage, traffic, discounts, bills, or settings made in a console.
- Token counts are estimated at 4 characters each. No AI model is called, so answer quality is never tested.
- Cost figures are list prices times assumptions. They are not forecasts or promised savings. Several prices are marked "assumed".
- "Supported" means a second method agreed. It is not proof.
- Drafted fixes were checked by reading them again, not by running Terraform or your code.
- Known secret patterns are hidden on the page and in run records. Patch files are exact copies, so treat the `output` folder as confidential.
- Large projects can reach the 60 second limit. Kelinix then says what it did not finish.
- It is for one person on one computer. Names and authorizations are not verified.

## Tests

Open `run_tests.py` and press **Run**. The last line should start with `OK`. Browser tests are skipped if Playwright and Chromium are not installed.

# The original security scan

## Commands, if you prefer them

Run these from the `kelinix-poc` folder.

```
python -m kelinix scan     --target samples/vulnerable_app --out output/scan
python -m kelinix propose  --target samples/vulnerable_app --finding ID --out output/proposal
python -m kelinix review   --target samples/vulnerable_app --diff samples/changes/overreaching.diff --intent samples/changes/intent.json --policy samples/policy.json --out output/reviews
python -m kelinix decide   --target samples/vulnerable_app --review output/reviews/review.json --diff CHANGE.diff --decision approve --reviewer NAME --reason TEXT --out output/decision
python -m kelinix evaluate --cases eval/cases.json --out output/evaluation
```

Exit codes: 0 finished, 1 error, 2 change blocked by policy.

## Files

```
kelinix-poc/
  run_ui.py              starts Kelinix in your browser
  demo_page.html         saved demo; opens without Python
  projects.json          the only projects Kelinix may open
  run_tests.py           runs every test
  run_demo.py            the original security scan, without the frontend
  kelinix_agents/
    contracts.py         the types every agent shares
    coordinator.py       plans and runs the agents
    mapper.py, hcl.py    project map and Terraform reader
    cloud_cost.py, costs.py, precautions.py, fixes_infra.py
    code_efficiency.py, prompt_optimizer.py, fixes_code.py
    token_optimizer.py, code_optimizer.py, fixes_optimize.py
    connector.py, critic.py, fix_planner.py, change_checker.py, security.py
    data/                prices and knowledge, with sources
  kelinix/               the original security engine, unchanged
  kelinix_ui/            the local server and the page
  samples/               four made-up projects with deliberate mistakes
  eval/                  labeled cases, score_agents.py, bench_optimizations.py
  tests/
  docs/
```

## Compare it with your existing prototype

`baseline.py` is rebuilt from a written description of the prototype. Replace the body of `baseline_debug_lines` with your real rule first.

Then run the `evaluate` command, `run_demo.py`, or **Measure** on the Accuracy screen. It writes one file per case to `output/evaluation/case_files`, so you can point any other scanner at the same inputs. Bandit and Ruff results can be added with `--bandit-json` and `--ruff-json`.

Results on 22 December 2026 with Bandit 1.9.4 and Ruff 0.16.9 (security rules only):

| Tool | DEBUG cases found (of 10) | DEBUG false alarms (of 10) | All cases found (of 26) | All false alarms (of 27) |
|---|---|---|---|---|
| Reconstructed lexical rule | 2 | 3 | not applicable | not applicable |
| This proof of concept | 7 | 1 | 19 | 5 |
| Bandit | 2 | 0 | 12 | 7 |
| Ruff | 2 | 0 | 12 | 7 |

Do not read this as "better than Bandit". The cases and the rules have the same author, and 20 of the 53 cases are about DEBUG, the area this tool targets. Bandit covers far more than these seven categories.
