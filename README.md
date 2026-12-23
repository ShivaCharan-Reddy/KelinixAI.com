# Kelinix proof of concept

A local, read-only checker for Python projects, with a browser frontend. It lists what is in a project, reports risky patterns, reviews a proposed code change against its stated task, and records a person's decision. It never changes the project it looks at.

It is a small set of fixed rules. It has no AI, and a clean result does not mean a project is safe.

## Look at it first, without installing anything

Double-click `demo_page.html`. It is a saved copy of the frontend with real output from the two sample projects. Scanning and decisions are switched off in it.

## Run the frontend

You need Python 3.11 or newer (tested on 3.11, 3.12 and 3.13 on Linux) and VS Code with Microsoft's Python extension. There is nothing else to install.

1. Unzip the folder. In VS Code choose **File > Open Folder** and pick `kelinix-poc`.
2. Open `run_ui.py` and press the **Run** button (the triangle, top right). Your browser opens Kelinix.
3. Press **Scan project**. Then go through **Findings**, **Coverage** and **Review a change**.
4. Press **Stop Kelinix** on the page when you are done.

If no browser opens, copy the address from the VS Code panel. Do not share that address: it contains the key to this session.

| Screen | What it shows |
|---|---|
| Project | Who authorized the scan, the inventory, and opening or saving a `scan.json` |
| Findings | Each candidate issue with its line, confidence, how it was found and suggested remediation |
| Coverage | Skipped items with reasons, which checks ran on each file, and what is never checked |
| Review a change | Seven steps from choosing a change to the decision |
| Accuracy | Results on the labeled test snippets |
| Built and planned | What works today, and how verification, monitoring and prompt optimization would work |

### Add your own project

Open `projects.json` in VS Code and copy one of the entries. Change `id`, `name`, `path`, `authorized_by` and `authorized_on`, set `demo` to `false`, and set `changes` to `[]`. On Windows write paths with forward slashes, such as `C:/work/my-app`. Then run `run_ui.py` again.

Only scan code you are allowed to scan. The page cannot open a folder that is not in this file.

### How the frontend is protected

- It listens only on this computer, and refuses other websites and requests without the session key.
- The page can ask for five fixed actions: scan, draft, check a change, decide and measure. It cannot send a command, a folder or an output location.
- It loads nothing from the internet. The research links open only if you click them.
- Results are saved in `output/ui`, never in the scanned project.

## Run it without the frontend

Open `run_demo.py` and press **Run**. It runs every step on the first sample and saves pages in `output/`. Open `run_tests.py` and press **Run** to run the tests. The last line should start with `OK`.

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
  run_ui.py              starts the frontend
  demo_page.html         saved demo of the frontend; opens without Python
  projects.json          the only projects the frontend may open
  run_demo.py            runs every step on the first sample
  run_tests.py           runs all tests
  kelinix/
    intake.py            read-only file reading with size limits; links are not followed
    inventory.py         languages, manifests, imports
    rules.py             ten rules, redaction, list of what is not covered
    diffs.py             strict diff parsing, applied in memory only
    review.py            checks a change; drafts the DEBUG fix
    policy.py            independent block or review decision
    report.py            JSON evidence and HTML pages
    baseline.py          stand-in for the earlier lexical DEBUG rule
    evaluate.py          precision, recall, intervals, paired test
    cli.py, models.py    commands and shared data types
  kelinix_ui/            the frontend, kept apart so the analysis code has no network modules
    service.py           the five allowed actions
    server.py            the local server and its checks
    static/              page, styles, script, and the text for planned features
    snapshot.py          builds demo_page.html
  build_demo_page.py     rebuilds demo_page.html after you edit the frontend
  samples/               two weak sample apps, three incoming changes, policy, task intent
  eval/cases.json        53 labelled snippets
  tests/                 29 original tests, 21 frontend tests, 6 optional browser tests
```

## What exists and what does not

| Capability | State |
|---|---|
| Inventory, ten rules, redacted evidence, list of areas not tested | Implemented |
| One automatic draft: a literal `DEBUG` value from True to False | Implemented |
| Change review: scope, new dependencies, removed tests, protected paths, newly introduced findings | Implemented |
| Static re-check in memory | Implemented |
| Human decision tied to the exact diff and project state | Implemented |
| Browser frontend that uses the real output, plus scan.json import | Implemented |
| Running a project's tests in an isolated container | Not built |
| AI explanations or AI-written fixes | Not built |
| GitHub, cloud, identity or monitoring connections | Not built |
| Known-vulnerable dependency lookup | Not built |
| Repeated scans and monitoring | Not built |
| Prompt optimization | Not built; there are no prompts to optimize |
| Applying, deploying or rolling back changes | Not built, by design |

## Limits to know about

- The change review cannot tell whether AI wrote something. It treats every author the same.
- "Unrelated" means outside the paths listed in the intent file. An unrelated edit inside an allowed file passes. In path patterns `*` also matches subfolders.
- The policy check is a separate module, not a separate security boundary. Someone who can edit this tool can change it.
- Record hashes reveal accidental edits. They are not signatures, and the reviewer name is not verified.
- Secret redaction covers the patterns in `rules.py` and can miss others. The frontend hides them in changes, but the saved `.diff`, review `.json` and review `.html` files are not redacted.
- The authorization in `projects.json` is a statement by whoever wrote it. Kelinix requires it but cannot verify it.
- The frontend is for one person on one computer. It has no accounts, and other programs running under your login are not kept out.
- An imported `scan.json` is checked for its shape and hash. Neither proves where it came from.
- The browser tests need Playwright and Chromium. They are skipped if those are not installed. Only Chromium was tested, with no screen-reader test.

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
