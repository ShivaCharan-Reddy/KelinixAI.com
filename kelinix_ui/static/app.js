"use strict";
(() => {
  const SNAPSHOT = window.KELINIX_SNAPSHOT || null;
  const CONTENT = window.KELINIX_CONTENT;
  const GROUPS = [["Agents", [["project", "Project"], ["tokens", "Tokens and code"], ["activity", "How it was found"], ["issues", "Issues"],
    ["costs", "What it could cost"], ["precautions", "Precautions"], ["fixes", "Fixes"]]],
  ["Security scan", [["findings", "Findings"], ["changes", "Review a change"], ["accuracy", "Accuracy"]]],
  ["About Kelinix", [["coverage", "Coverage"], ["vision", "Built and planned"]]]];
  const VIEWS = GROUPS.flatMap(([, views]) => views);
  const STATES = { built: "Built", part: "Partly built", planned: "Planned" };
  const LEVELS = ["high", "medium", "low"];
  let state = SNAPSHOT || { projects: [], evaluation: null };
  let view = "project", projectId = "", picked = "", openReview = "", imported = null, busy = false;
  let filters = { severity: "", confidence: "", words: "" };
  let issuePicked = "", issueFilters = { area: "", status: "", severity: "", words: "" };
  let logAgent = "", logKind = "", fixPicked = "", lastName = "";
  let costMode = "sum", month = 12, plotted = null, drafts = {}, showTable = false;
  const phone = window.matchMedia("(max-width: 600px)");
  let token = "";

  // Text from a scanned project is only ever added as text, never as HTML.
  function el(tag, props, ...kids) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : value);
    }
    node.append(...kids.flat(3).filter((k) => k !== null && k !== undefined && k !== false));
    return node;
  }
  const $ = (id) => document.getElementById(id);
  const p = (...kids) => el("p", null, kids);
  const list = (items) => el("ul", { class: "plain" }, items.map((i) => el("li", null, i)));
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
  const tag = (kind, words) => el("span", { class: `tag ${kind}` }, words || STATES[kind]);
  const facts = (rows) => el("dl", { class: "facts" },
    rows.map(([k, v]) => [el("dt", null, k), el("dd", null, v)]));
  const note = (kind, ...kids) => el("div", { class: `note ${kind}` }, kids);
  function table(caption, heads, rows) {
    // Rows stack on a phone. Explicit roles keep them a table for screen readers.
    return el("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": caption },
      el("table", { role: "table" }, el("caption", null, caption),
        el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, heads.map((h) => el("th", { scope: "col", role: "columnheader" }, h)))),
        el("tbody", { role: "rowgroup" }, rows.map((r) => el("tr", { role: "row" }, r.map((c, i) => el("td", { role: "cell" },
          el("span", { class: "cell-name", "aria-hidden": "true" }, heads[i]), el("div", null, c))))))));
  }
  function say(words, bad) {
    const box = $("status");
    box.className = bad ? "status bad" : "status";
    box.textContent = words;
    clearTimeout(say.timer);
    if (!bad) say.timer = setTimeout(() => { box.textContent = ""; }, 6000);
  }
  const level = (value) => (LEVELS.includes(value) ? value : "low");
  const project = () => state.projects.find((x) => x.id === projectId) || state.projects[0];
  const scanRecord = () => (imported ? imported.record : project()?.scan?.record);

  // Talking to the local server ------------------------------------------
  async function call(action, body, done) {
    if (SNAPSHOT || busy) return;
    busy = true;
    const button = document.activeElement;
    document.querySelectorAll("main button").forEach((b) => { b.disabled = true; });
    say("Working…");
    try {
      const response = await fetch(`/api/${action}`, {
        method: body ? "POST" : "GET",
        headers: { "X-Kelinix-Token": token, ...(body ? { "Content-Type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "The request failed.");
      busy = false;
      if (data.projects) state = data;
      done(data);
    } catch (error) {
      busy = false;
      const offline = error instanceof TypeError;
      say(offline ? "Kelinix is not running. Press Run on run_ui.py again." : error.message, true);
      document.querySelectorAll("main button").forEach((b) => { b.disabled = b.dataset.off === "1"; });
      if (button && button.isConnected) button.focus();
    }
  }
  const only = SNAPSHOT ? { disabled: true, "data-off": "1", title: "Not available in the saved demo" } : {};
  const button = (words, onclick, kind, extra) =>
    el("button", { type: "button", class: kind, onclick, ...(extra || {}) }, words);
  const scanNow = () => call("scan", { project: project().id }, () => {
    imported = null; picked = "";
    render();
    say(`Scan finished. ${plural(scanRecord().findings.length, "candidate finding")}.`);
  });

  // Reading a saved record -------------------------------------------------
  // Same text as Python's json.dumps(sort_keys=True, ensure_ascii=True), so hashes can match.
  function canonical(value) {
    if (Array.isArray(value)) return `[${value.map(canonical).join(", ")}]`;
    if (value && typeof value === "object") {
      return `{${Object.keys(value).sort().map((k) => `${canonical(k)}: ${canonical(value[k])}`).join(", ")}}`;
    }
    return JSON.stringify(value).replace(/[\u007f-\uffff]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  }
  async function recordHash(record) {
    if (!globalThis.crypto || !crypto.subtle) return null;
    const body = { ...record };
    delete body.record_sha256;
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(body)));
    return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  function checkScan(r) {
    const words = (o, keys) => o && typeof o === "object" && keys.every((k) => typeof o[k] === "string");
    const rows = (x, keys) => Array.isArray(x) && x.every((o) => words(o, keys));
    const inv = r && r.inventory;
    return words(r, ["kind", "target_name", "tool_version", "created_utc", "project_manifest_sha256", "record_sha256"])
      && r.kind === "scan"
      && rows(r.findings, ["rule_id", "category", "title", "severity", "confidence", "path", "evidence", "why", "remediation", "status", "fingerprint"])
      && r.findings.every((f) => Number.isInteger(f.line) && LEVELS.includes(f.severity) && LEVELS.includes(f.confidence))
      && rows(r.skipped, ["path", "reason"]) && rows(r.parse_failures, ["path", "reason"])
      && Array.isArray(r.not_covered) && r.not_covered.every((x) => typeof x === "string")
      && inv && Number.isInteger(inv.files_read) && inv.languages && typeof inv.languages === "object"
      && inv.python_top_level_imports && typeof inv.python_top_level_imports === "object"
      && Array.isArray(inv.manifests) && Array.isArray(inv.ci_workflows);
  }
  async function importFile(event) {
    const file = event.target.files[0];
    event.target.value = "";
    if (!file) return;
    try {
      if (file.size > 10_000_000) throw new Error("That file is larger than 10 MB.");
      const record = JSON.parse(await file.text());
      if (!checkScan(record)) throw new Error("That is not a Kelinix scan. Choose a scan.json file.");
      const hash = await recordHash(record);
      imported = { record, name: file.name, intact: hash === null ? null : hash === record.record_sha256 };
      picked = "";
      go("findings");
      say(`Opened ${file.name}. It stayed in this browser tab.`);
    } catch (error) {
      say(error instanceof SyntaxError ? "That file is not valid JSON." : error.message, true);
    }
  }
  function save(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
    const link = el("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // Screens -----------------------------------------------------------------
  function needScan(title) {
    return [el("h1", { tabindex: "-1" }, title), p("This project has not been scanned in this session."),
      el("div", { class: "actions" }, button("Scan project", scanNow, "", only))];
  }
  function projectView() {
    const it = project(), record = scanRecord();
    const out = [el("h1", { tabindex: "-1" }, imported ? "Imported scan" : it.name)];
    if (imported) out.push(facts([["File", imported.name], ["Project name", record.target_name]]));
    else {
      out.push(facts([["Folder", el("code", null, it.path)], ["Authorized by", it.authorized_by],
        ["Authorized on", it.authorized_on]]),
      p("The authorization comes from projects.json. Kelinix requires it but does not verify it."));
    }
    if (!imported) out.push(el("div", { class: "actions" }, runButton()), runSummary(),
      el("h2", null, "Security scan only"),
      p("The first version of Kelinix: ten fixed rules, without cost, precautions or a second check. The agents already include these rules."));
    out.push(el("div", { class: "actions" },
      imported ? button("Close imported file", () => { imported = null; render(); })
        : button(record ? "Scan again" : "Scan project", scanNow, "second", only),
      record && button("Download scan.json", () => save("scan.json", JSON.stringify(record, null, 2)), "second"),
      el("label", { class: "import" }, "Open a saved scan.json ",
        el("input", { type: "file", id: "import", accept: ".json,application/json", onchange: importFile }))));
    if (!record) {
      return out;
    }
    const inv = record.inventory, names = Object.entries(inv.languages).map(([k, v]) => `${k} (${v})`);
    const count = (s) => record.findings.filter((f) => f.severity === s).length;
    return [...out, el("h3", null, "Inventory"), facts([
      ["Files read", String(inv.files_read)],
      ["Not read", record.skipped.length ? el("a", { href: "#coverage" }, plural(record.skipped.length, "item")) : "None"],
      ["File types", names.join(", ") || "None"], ["Dependency files", inv.manifests.join(", ") || "None"],
      ["Workflows", inv.ci_workflows.join(", ") || "None"],
      ["Python imports", Object.keys(inv.python_top_level_imports).join(", ") || "None"]]),
    el("h3", null, "Scan result"),
    record.findings.length
      ? p(el("a", { href: "#findings" }, plural(record.findings.length, "candidate finding")), ": ",
        LEVELS.map((s) => `${count(s)} ${s}`).join(", "), ". A person still has to judge each one.")
      : p("No rule matched. That does not mean the project is safe."),
    facts([["Scanned", record.created_utc.replace("T", " ").replace("+00:00", " UTC")],
      ["Project files", record.target_unchanged === true ? "Same before and after the scan" : "Changed during the scan. Scan again."],
      ["Record check", imported ? (imported.intact === null ? "Not available in this browser"
        : imported.intact ? "Matches its hash. This finds accidental edits; it is not a signature."
          : "Does not match its hash. The file was edited or damaged.") : SNAPSHOT ? "Created when this demo was saved" : "Created in this session"]])];
  }

  const CONFIDENCE = { high: "The code clearly matches the pattern.",
    medium: "The code matches, but harmless uses are common.",
    low: "Mostly a hint. Check it before spending time on it." };
  function findingDetail(f) {
    const syntax = f.rule_id.startsWith("PY-"), fixable = f.auto_proposal_available === true;
    return el("article", { class: "detail", "aria-labelledby": "detail-title" },
      el("h2", { id: "detail-title", tabindex: "-1" }, f.title),
      el("h3", null, "Evidence"),
      el("p", null, el("code", null, `${f.path}, line ${f.line}`)),
      el("pre", { class: "evidence" }, el("span", { class: "ln" }, String(f.line)), reveal(f.evidence) || "(empty line)"),
      facts([["Severity if real", el("strong", { class: level(f.severity) }, f.severity)],
        ["Confidence", [el("strong", null, f.confidence), `. ${CONFIDENCE[level(f.confidence)]}`]],
        ["Status", f.status], ["Rule", `${f.rule_id} (finding ${f.fingerprint})`]]),
      el("h3", null, "How it was found"),
      p(syntax ? "The file was read as Python code structure, so comments and plain text are ignored. The structure at this line matched the rule."
        : "The text of this line matched the rule. The tool does not know how the value is used.",
      " Known secret patterns are hidden before the line is shown."),
      el("h3", null, "Why it could matter"), p(f.why),
      el("h3", null, "Suggested remediation"), p(f.remediation),
      p("This is general guidance written with the rule. It has not been tested on this project."),
      fixable && SNAPSHOT && !imported ? p("Drafts for the high-severity cases are saved under ", el("a", { href: "#changes" }, "Review a change"), ".")
        : fixable && !imported ? el("div", { class: "actions" },
        button("Draft a one-word fix", () => call("propose", { project: project().id, finding: f.fingerprint },
          (d) => { openReview = d.opened_review; go("changes"); say("Draft created. The project was not changed."); }), "", only))
        : p(fixable ? "A draft fix needs the project itself, not an imported file." : "No automatic draft exists for this rule."));
  }
  function findingsView() {
    const record = scanRecord();
    if (!record) return needScan("Findings");
    const words = filters.words.trim().toLowerCase();
    const shown = record.findings.filter((f) => (!filters.severity || f.severity === filters.severity)
      && (!filters.confidence || f.confidence === filters.confidence)
      && (!words || `${f.title} ${f.path} ${f.rule_id}`.toLowerCase().includes(words)));
    const current = shown.find((f) => f.fingerprint === picked) || shown[0];
    const choose = (id, label, key) => el("div", null, el("label", { for: id }, label),
      el("select", { id, onchange: (e) => { filters[key] = e.target.value; render(id); } },
        [["", "All"], ...LEVELS.map((x) => [x, x])].map(([v, t]) =>
          el("option", { value: v, selected: filters[key] === v }, t))));
    return [el("h1", { tabindex: "-1" }, "Findings"),
      p("These are candidates from pattern matching. None has been shown to be exploitable."),
      el("div", { class: "filters", role: "search" }, choose("f-sev", "Severity", "severity"),
        choose("f-con", "Confidence", "confidence"),
        el("div", null, el("label", { for: "f-words" }, "File, rule or title"),
          el("input", { type: "text", id: "f-words", value: filters.words,
            oninput: (e) => { filters.words = e.target.value; render("f-words"); } }))),
      el("p", { "aria-live": "polite" }, `Showing ${shown.length} of ${record.findings.length}`),
      current ? el("div", { class: "split" },
        el("ul", { class: "finding-list", "aria-label": "Findings" }, shown.map((f) => el("li", null,
          el("button", { type: "button", "aria-pressed": String(f === current),
            onclick: () => { picked = f.fingerprint; render("detail-title"); } },
          el("b", null, f.title), el("span", null, `${f.path}:${f.line}`),
          el("span", { class: level(f.severity) }, `${f.severity} severity, ${f.confidence} confidence`))))),
        findingDetail(current))
        : p(record.findings.length ? "No finding matches these filters." : "No rule matched. That does not mean the project is safe.")];
  }

  function runCoverage(r) {
    const c = r.coverage;
    return [p("What the agents looked at, what they skipped, and what they could not check."),
      el("h2", null, "Not checked by the agents"),
      c.not_checked.length ? table("Things the agents could not check", ["What", "Why", "Agent"], c.not_checked.map((x) => [reveal(x.what), reveal(x.why), agentName(x.agent)])) : p("No agent reported a gap."),
      el("h2", null, "Files skipped or only partly read"),
      c.skipped.length + c.parse_failures.length ? table("Files the agents could not use fully", ["Item", "Reason", "Effect"],
        [...c.skipped.map((s) => [el("code", null, reveal(s.path)), s.reason, "Not checked at all"]),
          ...c.parse_failures.map((s) => [el("code", null, reveal(s.path) + (s.line ? `:${s.line}` : "")), s.reason, "Checked only in part"])]) : p("No file was skipped.")];
  }
  function coverageView() {
    const record = scanRecord(), r = run();
    if (!record && !r) return needRun("Coverage");
    if (!record) return [el("h1", { tabindex: "-1" }, "Coverage"), runCoverage(r)];
    const files = imported ? null : project().scan.files;
    const thin = files ? files.filter((f) => f.secrets_only) : [];
    return [el("h1", { tabindex: "-1" }, "Coverage"),
      p("What Kelinix looked at, what it skipped, and what it cannot check."),
      r && [runCoverage(r), el("h2", null, "Security scan coverage")],
      el(r ? "h3" : "h2", null, "Skipped or not fully checked"),
      record.skipped.length + record.parse_failures.length
        ? table("Items with no check or a partial check", ["Item", "Reason", "Effect"],
          [...record.skipped.map((s) => [el("code", null, s.path), s.reason, "Not checked at all"]),
            ...record.parse_failures.map((s) => [el("code", null, s.path), s.reason, "Python rules did not run"])])
        : p("Nothing was skipped."),
      el(r ? "h3" : "h2", null, "Files checked"),
      files ? [thin.length > 0 && p(`${plural(thin.length, "file")} had only a check for secret patterns, because no other rules exist for that file type.`),
        table("Checks that ran on each file", ["File", "Checks"], files.map((f) => [el("code", null, f.path), f.checks.join(", ")]))]
        : p(imported ? "A saved scan.json does not list the checks for each file." : "The project changed after the scan. Scan again to see this list."),
      el(r ? "h3" : "h2", null, "Never checked by the security rules"), list(record.not_covered)];
  }

  function diffBlock(text) {
    const lines = text.replace(/\r/g, "").split("\n");
    if (lines.at(-1) === "") lines.pop();
    return el("pre", { class: "diff", tabindex: "0", role: "region", "aria-label": "Proposed change. Lines starting with plus are added, minus are removed." },
      lines.slice(0, 5000).map((line) => el("span", { class: /^(---|\+\+\+|@@|diff )/.test(line) ? "head"
        : line[0] === "+" ? "add" : line[0] === "-" ? "del" : null },
      reveal(line || " "))),
      lines.length > 5000 && el("span", { class: "head" }, "Only the first 5,000 lines are shown."));
  }
  function checkRows(r) {
    const f = r.facts, pol = r.policy, stopped = f.error, parsed = f.files.length > 0;
    const good = (w) => el("span", { class: "verdict-pass" }, w), bad = (w) => el("span", { class: "verdict-fail" }, w);
    const none = () => [el("span", { class: "verdict-none" }, "Not checked"), "An earlier check stopped the review"];
    const row = (name, ran, problems, clean) => [name, ...(ran ? (problems.length ? [bad("Problem"), list(problems)] : [good("Clear"), clean]) : none())];
    const at = (x) => `${x.rule_id} (${x.severity}) at ${x.path}:${x.line}`;
    const small = f.files.length <= pol.max_files && f.changed_lines <= pol.max_changed_lines;
    return [
      row("Change can be read and applied", true, stopped ? [f.error] : [], "Fits the current files exactly"),
      row("Stays inside the stated task", parsed, f.scope.length ? f.out_of_scope : ["No allowed paths were given"], `Allowed: ${f.scope.join(", ")}`),
      row("Size limits", parsed, small ? [] : [`${f.files.length} files and ${f.changed_lines} lines`], `${plural(f.files.length, "file")}, ${plural(f.changed_lines, "line")}`),
      row("New or changed dependencies", !stopped, f.new_dependencies, "None"),
      row("Tests removed", !stopped, f.removed_tests, "None"),
      row("New findings after the change", !stopped, f.introduced.map(at), "None"),
      row("Files can still be analyzed", !stopped, f.new_parse_failures, "Yes")];
  }
  function changesView() {
    const head = el("h1", { tabindex: "-1" }, "Review a change");
    if (imported) return [head, p("An imported scan has no project to compare a change with. Close it first."),
      el("div", { class: "actions" }, button("Close imported file", () => { imported = null; render(); }))];
    const it = project(), item = it.reviews.find((r) => r.id === openReview) || it.reviews.at(-1);
    const opened = (d) => { openReview = d.opened_review; render("review-title"); say("Checks finished. The project was not changed."); };
    const start = (body) => call("review", { project: it.id, ...body }, opened);
    const steps = [el("li", null, el("h2", null, "Choose a change"),
      p("Kelinix cannot tell who or what wrote a change. Every change gets the same checks."),
      it.changes.length > 0 && !SNAPSHOT && el("div", null, it.changes.map((c) =>
        el("div", { class: "choice" }, button("Check", () => start({ change: c.id }), "second", { "aria-label": `Check: ${c.name}` }), el("span", null, c.name)))),
      !it.changes.length && !it.reviews.length && p("This project has no listed changes. Draft a fix from a finding, or paste a change."),
      it.reviews.length > 0 && el("fieldset", null, el("legend", null, SNAPSHOT ? "Checked for this demo" : "Checked in this session"),
        it.reviews.map((r) => el("label", { class: "choice" },
          el("input", { type: "radio", name: "review", checked: r === item, onchange: () => { openReview = r.id; render("review-title"); } }),
          el("span", null, `${r.title} (${r.source})`)))),
      !SNAPSHOT && el("details", null, el("summary", null, "Paste a change"),
        el("form", { onsubmit: (e) => { e.preventDefault(); const d = new FormData(e.target);
          start({ goal: d.get("goal"), allowed_paths: d.get("paths"), diff: d.get("diff").replace(/\r\n/g, "\n") }); } },
        el("div", { class: "field" }, el("label", { for: "goal" }, "What was the task?"), el("input", { type: "text", id: "goal", name: "goal", required: true, maxlength: "2000" })),
        el("div", { class: "field" }, el("label", { for: "paths" }, "Files it may touch"), el("small", { id: "paths-help" }, "One per line. A * matches anything, including subfolders."),
          el("textarea", { id: "paths", name: "paths", rows: "3", required: true, "aria-describedby": "paths-help" })),
        el("div", { class: "field" }, el("label", { for: "diff" }, "The change, as a unified diff"), el("small", { id: "diff-help" }, "GitHub shows this when you add .diff to a pull request address."),
          el("textarea", { id: "diff", name: "diff", rows: "8", class: "mono", required: true, "aria-describedby": "diff-help" })),
        el("button", { type: "submit" }, "Check this change"))))];
    if (item) {
      const r = item.record, blocked = r.decision.outcome === "blocked", v = r.verification;
      steps.push(
        el("li", null, el("h2", { id: "review-title", tabindex: "-1" }, "Read the change"),
          facts([["Task", r.goal], ["May touch", r.facts.scope.join(", ") || "Nothing listed"], ["Source", item.source]]), diffBlock(item.diff),
          item.diff_masked && p("Text that looks like a secret is hidden here. The saved file is exact and may contain it.")),
        el("li", null, el("h2", null, "See what was checked"), p(r.facts.error ? "Kelinix could not apply this change, so most checks did not run. No code was run."
            : "Kelinix applied the change to a copy in memory and scanned it again. No code was run."),
          table("Checks on this change", ["Check", "Result", "Detail"], checkRows(r)),
          r.facts.resolved.length > 0 && p("No longer detected after the change: ", r.facts.resolved.map((x) => `${x.rule_id} at ${x.path}:${x.line}`).join(", "), ".")),
        el("li", null, el("h2", null, "Read the policy result"),
          blocked ? note("bad", el("p", null, el("strong", null, "Blocked. "), "This change cannot be approved here."), list(r.decision.blocking_reasons))
            : note("ok", el("p", null, el("strong", null, "Ready for a person to review. "), "Policy found no reason to block it. That is not an approval.")),
          r.decision.reviewer_notes.length > 0 && [el("h3", null, "Also look at"), list(r.decision.reviewer_notes)]),
        el("li", null, el("h2", null, "Know what was not checked"), list(v.not_checked)),
        el("li", { id: "decision-box" }, el("h2", null, "Decide"), decision(it, item, blocked)),
        el("li", { class: "planned" }, el("h2", null, "Release it yourself ", tag("planned", "Outside Kelinix")),
          p("Kelinix stops at the decision. Apply an approved change through your own pull request, tests, gradual release and rollback plan."),
          item.saved_as && p("The exact change is saved at ", el("code", null, item.saved_as), "."),
          !item.diff_masked && el("div", { class: "actions" }, button("Download the change", () => save("change.diff", item.diff), "second"))));
    }
    return [head, el("ol", { class: "steps" }, steps)];
  }
  function decision(it, item, blocked) {
    if (item.decision) {
      const d = item.decision;
      return note(d.decision === "approve" ? "ok" : "bad", el("p", null, el("strong", null, d.decision === "approve" ? "Approved" : "Rejected"), ` by ${d.reviewer}: ${d.reason}`),
        el("p", null, `Kelinix has not changed the project. ${d.next_step}`));
    }
    if (SNAPSHOT) return p("Decisions are switched off in the saved demo. Run run_ui.py to record one.");
    const send = (choice) => {
      const form = $("decide");
      if (!form.reportValidity()) return;
      call("decide", { project: it.id, review: item.id, decision: choice, reviewer: form.reviewer.value, reason: form.reason.value, read_diff: form.read.checked },
        () => { render("review-title"); $("decision-box").scrollIntoView({ block: "center" }); say("Decision recorded. The project was not changed."); });
    };
    return el("form", { id: "decide", onsubmit: (e) => e.preventDefault() },
      el("div", { class: "field" }, el("label", { for: "reviewer" }, "Your name"), el("small", { id: "name-help" }, "Saved with the decision. Kelinix does not verify it."),
        el("input", { type: "text", id: "reviewer", name: "reviewer", required: true, maxlength: "200", autocomplete: "name", "aria-describedby": "name-help" })),
      el("div", { class: "field" }, el("label", { for: "reason" }, "Reason"), el("input", { type: "text", id: "reason", name: "reason", required: true, maxlength: "2000" })),
      el("label", { class: "choice" }, el("input", { type: "checkbox", name: "read", required: true }), el("span", null, "I read the whole change")),
      blocked && p("Policy blocked this change, so only rejection is available."),
      el("div", { class: "actions" }, !blocked && button("Approve", () => send("approve")), button("Reject", () => send("reject"), "second")));
  }

  function accuracyView() {
    const e = state.evaluation, pct = (x) => (x === null ? "n/a" : `${Math.round(x * 100)}%`);
    const range = (x) => (x ? ` (likely ${pct(x[0])} to ${pct(x[1])})` : "");
    const names = { kelinix_poc: "This proof of concept", lexical_baseline_reconstructed: "Earlier DEBUG rule, rebuilt from its description" };
    const rows = (set) => Object.entries(set).filter(([, v]) => v && v.tp !== undefined).map(([k, v]) => [names[k] || k,
      `${v.tp} of ${v.tp + v.fn}`, `${v.fp} of ${v.fp + v.tn}`, pct(v.precision) + range(v.precision_95ci), pct(v.recall) + range(v.recall_95ci)]);
    const heads = ["Tool", "Problems found", "False alarms", "Precision", "Recall"];
    return [el("h1", { tabindex: "-1" }, "Accuracy"),
      p("Runs the original security rules on 53 small labeled snippets that come with this project."),
      p("How often the cost, prompt and precaution agents are right on real projects has not been measured."),
      note("", p(el("strong", null, "Do not use these numbers to judge real-world accuracy. "), "The same author wrote the rules and the snippets, and there are few of them.")),
      el("div", { class: "actions" }, button(e ? "Measure again" : "Measure", () => call("evaluate", {}, () => { render(); say("Measurement finished."); }), "", only)),
      e && [el("h2", null, "DEBUG snippets only"), table(plural(e.debug_rule_only.cases, "snippet"), heads, rows(e.debug_rule_only)),
        el("h2", null, "All rule types in the test set"), table(plural(e.all_python_categories.cases, "snippet"), heads, rows(e.all_python_categories)),
        el("h2", null, "Problems it missed"), list(e.all_python_categories.kelinix_poc.missed), p("Look these up by name in eval/cases.json."),
        p("Precision is the share of alerts that were right. Recall is the share of problems that were found. The ranges are 95% intervals.")]];
  }

  function visionView() {
    const c = CONTENT;
    return [el("h1", { tabindex: "-1" }, "Built and planned"),
      p("Solid edges mean something works today. Dashed edges mean it does not exist yet."),
      p(tag("built"), " ", tag("part"), " ", tag("planned")),
      el("h2", null, "The full journey"),
      table("Each step today and in the plan", ["Step", "State", "Works today", "Planned"], c.journey.map((j) => [el("strong", null, j.name), tag(j.state), j.today, j.next])),
      el("h2", null, "How verification would work"),
      p("Steps 1 to 3 run today. Steps 4 to 7 would add real test runs."),
      el("ol", { class: "steps small" }, c.verification.map((s) => el("li", { class: s.state }, el("h3", null, s.title, " ", tag(s.state)), p(s.text)))),
      el("h2", null, "How monitoring would work ", tag("planned")),
      el("div", { class: "planned-box" }, el("ol", null, c.monitoring.steps.map((s) => el("li", null, s))),
        p(tag("sketch", "Made-up example"), " No monitoring data exists."),
        table("Illustration of one finding over time", ["When", "Finding", "Status"], c.monitoring.example)),
      el("h2", null, "Prompt optimization"),
      p("Prompt optimization means testing and improving the instructions given to an AI. Only the text cleanup works today."),
      table("Prompt work today and in the plan", ["Part", "State", "What it means"], c.prompts.today.map((x) => [el("strong", null, x.name), tag(x.state), x.text])),
      el("h3", null, "How measuring prompts would work ", tag("planned")),
      el("div", { class: "planned-box" }, el("ol", { class: "steps small" }, c.prompts.steps.map((s) => el("li", { class: "planned" }, el("h4", null, s.title), p(s.text)))),
        el("h4", null, "Security limits"), list(c.prompts.risks), p("No scores are shown because no prompt has been tested with a model.")),
      el("h2", null, "Tools that already do part of this"),
      p("If you only need one of these jobs, start with these tools. Kelinix puts infrastructure, Python and prompt files in one offline review. Nobody has measured whether that finds more."),
      table("Overlap with existing tools", ["Tool", "What it does", "Overlap"], c.tools.map((t) => [linkTo(t.url, t.name), t.does, t.overlap])),
      el("h2", null, "Research behind these choices"),
      p("These links open public websites. Kelinix never contacts them itself."),
      el("ul", { class: "plain" }, c.sources.map(([name, url, why]) => el("li", null, el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, name), `. ${why}`)))];
  }

  // Agent run: helpers -------------------------------------------------------
  const run = () => (imported ? null : project()?.run || null);
  const AREAS = { cost: "Cost", performance: "Speed", prompt: "Prompts", reliability: "Reliability", security: "Security" };
  const STATUS = {
    candidate: ["Candidate", "One agent matched a pattern. Nothing else has confirmed it yet."],
    supported: ["Supported", "A second check, using another method, agreed and found nothing against it. For simple rules it re-reads the same line. It is still not proven."],
    verified: ["Verified", "A named person says this is a real issue."],
    dismissed: ["Dismissed", "The second check found a reason to doubt it. It stays here so you can disagree."],
    rejected: ["Rejected", "A named person says this is not an issue."] };
  const CLOSED = ["dismissed", "rejected"];
  const status = (f) => el("span", { class: `state ${STATUS[f.status] ? f.status : ""}` }, STATUS[f.status]?.[0] || f.status);
  const agentName = (id) => (!id ? "Everyone" : CONTENT.agents[id] || String(id).replaceAll("_", " "));
  // Hidden characters can disguise code, so show them.
  const reveal = (text) => String(text).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufeff]|\udb40[\udc00-\udfff]/g,
    (c) => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);
  const linkTo = (url, words) => (String(url).startsWith("https:")
    ? el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, words) : words);
  const sum = (values) => values.reduce((a, b) => a + b, 0);
  function money(value) {
    if (!Number.isFinite(value)) return "Not known";
    const digits = value !== 0 && Math.abs(value) < 100 ? 2 : 0;
    const words = value.toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits });
    if (value > 0 && value < 0.01) return "Under $0.01";
    return run()?.cost.currency === "USD" ? `$${words}` : `${words} ${run()?.cost.currency || ""}`.trim();
  }
  const yearly = (f) => (f.cost ? sum(f.cost.monthly) : 0);
  // Optimization leads. Security has its own group after it. Closed issues sink to the end.
  const byConsequence = (a, b) => CLOSED.includes(a.status) - CLOSED.includes(b.status)
    || (b.cost?.unbounded === true) - (a.cost?.unbounded === true)
    || LEVELS.indexOf(a.severity) - LEVELS.indexOf(b.severity) || yearly(b) - yearly(a)
    || a.title.localeCompare(b.title);
  // Two issues can share a title, so add what each one is about.
  const label = (f) => (run().findings.filter((x) => x.title === f.title).length > 1 ? `${f.title}: ${f.subject}` : f.title);
  const fixLabel = (x) => (run().proposals.filter((y) => y.title === x.title).length > 1 && issueById(x.finding_ids[0])
    ? `${x.title}: ${issueById(x.finding_ids[0]).subject}` : x.title);
  const issueById = (id) => run().findings.find((f) => f.id === id);
  const openIssue = (id) => { issuePicked = id; issueFilters = { area: "", status: "", severity: "", words: "" }; go("issues"); };
  const issueLink = (f, words) => button(words || label(f), () => openIssue(f.id), "link");
  const consequence = (f) => (f.cost?.unbounded ? "No limit found" : f.cost && yearly(f) > 0
    ? `What-if: ${money(yearly(f))} over 12 months` : "No cost worked out");
  // Keep the person's own assumptions when the agents run again.
  const overrides = () => Object.fromEntries((run()?.cost.assumptions || [])
    .filter((a) => a.value !== a.default).map((a) => [a.key, a.value]));
  const runNow = (assumptions, done) => call("run", { project: project().id, assumptions }, () => {
    imported = null; drafts = {};
    render(done);
    const next = $(done || "first-title") || document.querySelector("main h1");
    next.focus();
    const live = run().findings.filter((f) => !CLOSED.includes(f.status)).length;
    say(`The agents finished. ${plural(live, "issue")} to look at. The project was not changed.`);
  });
  const runButton = () => button(run() ? "Run the agents again" : "Run the agents", () => runNow(overrides()), "", only);
  function needRun(title) {
    return [el("h1", { tabindex: "-1" }, title), imported
      ? [p("An imported scan holds security findings only. Close it to see the agent results."),
        el("div", { class: "actions" }, button("Close imported file", () => { imported = null; render(); }))]
      : [p("The agents have not run on this project in this session."), el("div", { class: "actions" }, runButton())]];
  }
  const nameField = () => el("div", { class: "field" }, el("label", { for: "reviewer" }, "Your name"),
    el("small", { id: "name-help" }, "Saved with the decision. Kelinix does not verify it."),
    el("input", { type: "text", id: "reviewer", name: "reviewer", required: true, maxlength: "200", autocomplete: "name", value: lastName, "aria-describedby": "name-help" }));
  const reasonField = () => el("div", { class: "field" }, el("label", { for: "reason" }, "Reason"),
    el("input", { type: "text", id: "reason", name: "reason", required: true, maxlength: "2000" }));
  const pickList = (label, items, current, choose) => el("ul", { class: "finding-list", "aria-label": label },
    items.map(({ id, head, lines }) => el("li", null, el("button", { type: "button", "aria-pressed": String(id === current),
      onclick: () => choose(id) }, el("b", null, head), lines.map((line) => el("span", null, line))))));
  const backToList = () => button("Back to the list", () => {
    const chosen = document.querySelector(".finding-list [aria-pressed=true]");
    chosen.focus(); chosen.scrollIntoView({ block: "center" }); }, "second narrow-only");
  const option = (value, words, now) => el("option", { value, selected: now === value }, words);
  const chooser = (id, label, choices, now, onpick) => el("div", null, el("label", { for: id }, label),
    el("select", { id, onchange: (e) => { onpick(e.target.value); render(id); } },
      [["", "All"], ...choices].map(([v, words]) => option(v, words, now))));

  // Agent run: short result on the project page --------------------------------
  function runSummary() {
    const r = run();
    if (!r) {
      return [el("h2", null, "What happens when you run the agents"), el("ol", null, CONTENT.runSteps.map((x) => el("li", null, x))),
        p("The agents are fixed programs with one job each. They are not an AI model. Nothing in the project is run or changed.")];
    }
    const live = r.findings.filter((f) => !CLOSED.includes(f.status)).sort(byConsequence);
    const money12 = live.filter((f) => f.area !== "security"), first = [...money12, ...live.filter((f) => f.area === "security")].slice(0, 5);
    const count = (s) => r.findings.filter((f) => f.status === s).length;
    const missing = r.precautions.filter((x) => x.state === "missing").length;
    return [el("h2", { id: "first-title", tabindex: "-1" }, "Deal with these first"),
      first.length ? [p("Cost and waste come first: issues with no limit found, then by severity, then by what-if cost."),
        el("ol", { class: "first-list" }, first.map((f) => el("li", null, el("h3", null, issueLink(f)),
          el("p", null, status(f), " ", el("span", { class: level(f.severity) }, `${f.severity} severity`), `. ${consequence(f)}.`),
          p(f.why)))),
        live.length > first.length && p(button(`See all ${live.length} open issues`, () => { issuePicked = ""; go("issues"); }, "link"))]
        : p("The agents found nothing to report. That does not mean the project is free of problems."),
      el("h2", null, "This run"), facts([
        ["Issues", Object.keys(STATUS).filter(count).map((s) => `${count(s)} ${s}`).join(", ") || "None"],
        ["Precautions", [el("a", { href: "#precautions" }, `${missing} missing`), ` of ${r.precautions.length} checked`]],
        ["Fixes drafted", el("a", { href: "#fixes" }, String(r.proposals.length))],
        ["Not checked", el("a", { href: "#coverage" }, plural(r.coverage.not_checked.length + r.coverage.skipped.length + r.coverage.parse_failures.length, "item"))],
        ["Finished", when(r.created_utc)],
        ["Project files", r.target_unchanged === true ? "Same before and after the run" : "Changed during the run. Run the agents again."]]),
      el("div", { class: "actions" }, button("See how these were found", () => go("activity"), "second"),
        button("Download run record", () => save("run.json", JSON.stringify(r, null, 2)), "second"))];
  }
  const when = (utc) => String(utc).replace("T", " ").replace(/\.\d+/, "").replace(/\+00:00|Z$/, " UTC");

  // Agent run: activity --------------------------------------------------------
  const KINDS = { plan: "Plan", task: "Task", result: "Result", request: "Request", verdict: "Verdict", proposal: "Fix drafted", check: "Fix checked", limit: "Limit" };
  const RAN = { ran: "Ran", not_needed: "Not needed", failed: "Failed" };
  function activityView() {
    const r = run();
    if (!r) return needRun("How it was found");
    const shown = r.activity.filter((a) => (!logAgent || a.from === logAgent || a.to === logAgent) && (!logKind || a.type === logKind));
    const rounds = [...new Set(shown.map((a) => a.round))];
    const about = (a) => {
      const f = a.about && issueById(a.about), fix = a.about && r.proposals.find((x) => x.id === a.about);
      return f ? el("span", { class: "about" }, "About: ", issueLink(f)) : fix ? el("span", { class: "about" }, "About: ",
        button(fixLabel(fix), () => { fixPicked = fix.id; go("fixes"); }, "link")) : null;
    };
    const total = (kind) => r.activity.filter((a) => a.type === kind).length;
    return [el("h1", { tabindex: "-1" }, "How it was found"),
      p("Each agent is a fixed program with one job. None of them is an AI model, and none can approve its own work. The coordinator decides who runs next, based on what is in the project and what the others found."),
      el("h2", null, "The agents"),
      table("What each agent did in this run", ["Agent", "Job", "State", "Runs", "Issues raised"], r.agents.map((a) => [
        el("strong", null, agentName(a.name)), a.role,
        [el("span", { class: a.state === "failed" ? "verdict-fail" : a.state === "ran" ? "verdict-pass" : "verdict-none" }, RAN[a.state] || a.state),
          a.reason && el("span", { class: "sub" }, a.reason)], String(a.runs), String(a.candidates)])),
      el("h2", null, "Activity log"),
      p(`Written by the coordinator while it worked, in this order. This run has ${plural(total("request"), "request")} from one agent to another and ${plural(total("verdict"), "verdict")} from the second check.`),
      el("div", { class: "filters", role: "search" },
        chooser("log-agent", "Agent", [...new Set(r.activity.flatMap((a) => [a.from, a.to]).filter((a) => a && a !== "board"))].map((a) => [a, agentName(a)]), logAgent, (v) => { logAgent = v; }),
        chooser("log-kind", "Entry type", [...new Set(r.activity.map((a) => a.type))].map((t) => [t, KINDS[t] || t]), logKind, (v) => { logKind = v; })),
      el("p", { "aria-live": "polite" }, `Showing ${shown.length} of ${r.activity.length} entries`),
      !shown.length && p("No entry matches these filters."),
      rounds.map((n) => [el("h3", { class: "round" }, n ? `Round ${n}` : "Before the first round"), el("ol", { class: "log" }, shown.filter((a) => a.round === n).map((a) =>
        el("li", { class: ["request", "verdict", "limit"].includes(a.type) ? `mark-${a.type}` : null },
          el("span", { class: "seq", "aria-hidden": "true" }, String(a.seq)),
          el("div", null, el("p", { class: "who" }, el("strong", null, KINDS[a.type] || a.type), ` ${agentName(a.from)}`,
            a.to && a.to !== a.from && a.to !== "board" ? ` to ${agentName(a.to)}` : ""), el("p", null, reveal(a.text)), about(a)))))]),
      r.graph.edges.length > 0 && el("details", null, el("summary", null, `Links found between files (${r.graph.edges.length})`),
        p("Agents used this map to join infrastructure and code."),
        table("Links in the project map", ["From", "Link", "To", "Where"], r.graph.edges.slice(0, 300).map((e) => [
          el("code", null, reveal(e.source)), e.relation, el("code", null, reveal(e.target)), el("code", null, `${e.path}:${e.line}`)])),
        r.graph.edges.length > 300 && p("Only the first 300 are shown. The downloaded run record has them all."))];
  }

  // Agent run: issues ------------------------------------------------------------
  const EVIDENCE = { code: "Code", config: "Configuration", absence: "Missing in the files read", graph: "Link between files", prompt: "Prompt text" };
  function issueDetail(f) {
    const known = CONTENT.mistakes[f.mistake_id], fixes = run().proposals.filter((x) => x.finding_ids.includes(f.id));
    const [, meaning] = STATUS[f.status] || ["", ""], files = new Set(f.evidence.map((e) => e.path)).size;
    const more = files > 1 ? `The evidence is spread over ${files} files. Read the parts in order.` : "";
    return el("article", { class: "detail", "aria-labelledby": "detail-title" }, backToList(),
      el("h2", { id: "detail-title", tabindex: "-1" }, label(f)),
      el("p", null, status(f), ` ${meaning}`),
      facts([["Severity if real", el("strong", { class: level(f.severity) }, f.severity)],
        ["Confidence", [el("strong", null, f.confidence), `. ${CONFIDENCE[level(f.confidence)]}`]],
        ["About", el("code", null, reveal(f.subject))],
        ["Found by", `${agentName(f.agent)}, rule ${f.rule}`]]),
      el("h3", null, "Evidence"), more && p(more),
      el("ol", { class: "proof" }, f.evidence.map((e) => el("li", null,
        el("p", null, el("strong", null, EVIDENCE[e.kind] || e.kind), " at ", el("code", null, e.line ? `${e.path}, line ${e.line}` : e.path)),
        ["absence", "graph"].includes(e.kind) ? el("p", { class: "evidence words" }, reveal(e.text))
          : el("pre", { class: "evidence" }, e.line > 0 && el("span", { class: "ln" }, String(e.line)), reveal(e.text) || "(empty line)")))),
      el("h3", null, "Why it matters here"), p(f.why),
      known && [el("h3", null, "Why this mistake happens"), p(known.why), el("h3", null, "How it adds up"), p(known.grows),
        known.sources.length ? p("Sources: ", known.sources.map(([name, url], i) => [i ? ", " : "", linkTo(url, name)]), ".")
          : p("No source was checked for this explanation. It is engineering reasoning.")],
      f.cost && [el("h3", null, "What it could cost"),
        f.cost.unbounded && note("bad", el("p", null, el("strong", null, "No limit found. "), "Kelinix found no counter or cap for this. Something else, such as a function timeout or AWS loop detection, may still stop it.")),
        p(f.cost.summary), facts([["Arithmetic", f.cost.formula],
          !f.cost.unbounded && ["Month 1 and month 12", `${money(f.cost.monthly[0])} and ${money(f.cost.monthly.at(-1))}`]].filter(Boolean)),
        el("p", null, "This is a what-if, not a forecast of your bill. ", el("a", { href: "#costs" }, "See and change the assumptions"), ".")],
      el("h3", null, "How it was checked"),
      !f.trail.some((t) => t.by === "critic") && p("No second check has looked at this one."),
      f.trail.length > 0 && el("ol", { class: "trail" }, f.trail.map((t) => el("li", null, el("strong", null, agentName(t.by)), `, ${String(t.action).replaceAll("_", " ")}. `, reveal(t.detail)))),
      el("h3", null, "Suggested remediation"), p(f.remediation),
      f.trade_off && [el("h3", null, "What the fix could cost or break"), p(f.trade_off)],
      fixes.length ? el("div", { class: "actions" }, fixes.map((x) => button("Read the drafted fix", () => { fixPicked = x.id; go("fixes"); }, "second", fixes.length > 1 ? { "aria-label": `Read the drafted fix: ${fixLabel(x)}` } : {})))
        : p("No fix was drafted for this one, because no safe small edit was clear."),
      el("h3", null, "Your verdict"), verdictForm(f));
  }
  function verdictForm(f) {
    const past = project().verdicts?.[f.id];
    const said = past && note(f.status === "verified" ? "ok" : "", el("p", null, el("strong", null, STATUS[f.status]?.[0] || "Decided"), ` by ${past.reviewer}: ${past.reason}`));
    if (SNAPSHOT) return [said, p("Verdicts are switched off in the saved demo. Run run_ui.py to record one.")];
    const send = (verdict) => {
      const form = $("verdict");
      if (!form.reportValidity()) return;
      lastName = form.reviewer.value;
      issuePicked = f.id;
      call("verdict", { project: project().id, finding: f.id, verdict, reviewer: form.reviewer.value, reason: form.reason.value },
        () => { render("detail-title"); say(verdict === "verified" ? "Recorded as a real issue." : "Recorded as not an issue."); });
    };
    return [said, p(past ? "You can record a new verdict if this one is wrong." : "Only a person can verify an issue. Check the evidence against how the project is really used."),
      el("form", { id: "verdict", onsubmit: (e) => e.preventDefault() }, nameField(), reasonField(),
        el("div", { class: "actions" }, button("Verify: it is a real issue", () => send("verified")),
          button("Reject: it is not an issue", () => send("rejected"), "second")))];
  }
  function issuesView() {
    const r = run();
    if (!r) return needRun("Issues");
    const want = issueFilters, words = want.words.trim().toLowerCase();
    const shown = r.findings.filter((f) => (!want.area || f.area === want.area) && (!want.status || f.status === want.status)
      && (!want.severity || f.severity === want.severity)
      && (!words || [f.title, f.subject, f.rule, ...f.evidence.map((e) => e.path)].join(" ").toLowerCase().includes(words))).sort(byConsequence);
    const groups = [["Cost and optimization", shown.filter((f) => f.area !== "security")], ["Security", shown.filter((f) => f.area === "security")]].filter(([, x]) => x.length);
    const order = groups.flatMap(([, x]) => x), current = order.find((f) => f.id === issuePicked) || order[0];
    const pick = (id, label, key, choices) => chooser(id, label, choices, want[key], (v) => { want[key] = v; });
    return [el("h1", { tabindex: "-1" }, "Issues"),
      p("Agents can raise a candidate and a second check can support or dismiss it. Only a person can verify it."),
      el("details", null, el("summary", null, "What each status means"), facts(Object.values(STATUS).map(([a, b]) => [a, b]))),
      el("div", { class: "filters", role: "search" }, pick("i-area", "Area", "area", Object.entries(AREAS)),
        pick("i-status", "Status", "status", Object.entries(STATUS).map(([k, v]) => [k, v[0]])),
        pick("i-sev", "Severity", "severity", LEVELS.map((x) => [x, x[0].toUpperCase() + x.slice(1)])),
        el("div", null, el("label", { for: "i-words" }, "Title, file or resource"),
          el("input", { type: "text", id: "i-words", value: want.words, oninput: (e) => { want.words = e.target.value; render("i-words"); } }))),
      el("p", { "aria-live": "polite" }, `Showing ${shown.length} of ${r.findings.length}`),
      current ? el("div", { class: "split" }, el("div", null, groups.map(([name, items]) => [el("h2", { class: "group" }, `${name} (${items.length})`),
        pickList(name, items.map((f) => ({ id: f.id, head: label(f), lines: [[status(f), " ", el("span", { class: `inline ${level(f.severity)}` }, `${f.severity} severity`)],
          `${AREAS[f.area] || f.area}. ${consequence(f)}`, reveal(f.evidence[0].path)] })), current.id, (id) => { issuePicked = id; render("detail-title"); })])),
      issueDetail(current)) : p(r.findings.length ? "No issue matches these filters." : "The agents found nothing to report. That does not mean the project is free of problems.")];
  }

  // Agent run: cost over time ------------------------------------------------------
  const MAX_LINES = 5;
  function svg(tag, props, ...kids) {
    const node = document.createElementNS(CONTENT.svg, tag);
    for (const [key, value] of Object.entries(props || {})) node.setAttribute(key, value);
    node.append(...kids.flat(3).filter(Boolean));
    return node;
  }
  function chartLines() {
    const series = run().cost.series.filter((s) => !s.unbounded && sum(s.monthly) > 0)
      .map((s) => { const finding = issueById(s.finding_id); return { ...s, finding, title: finding ? label(finding) : s.title }; }).filter((s) => !s.finding || !CLOSED.includes(s.finding.status))
      .sort((a, b) => sum(b.monthly) - sum(a.monthly));
    if (!plotted) { plotted = {}; 
      // Start with the largest, and make sure one that grows over time is among them.
      const start = series.slice(0, 4), grows = (s) => s.monthly[11] > s.monthly[0];
      if (start.length === 4 && !start.some(grows) && series.some(grows)) start[3] = series.find(grows);
      start.forEach((s, i) => { plotted[s.finding_id] = i + 1; }); }
    return series;
  }
  // Each line keeps its color and number while others come and go.
  function toggleLine(id, on) {
    if (!on) delete plotted[id];
    else plotted[id] = [1, 2, 3, 4, 5].find((n) => !Object.values(plotted).includes(n));
  }
  function costChart(lines) {
    const W = phone.matches ? 340 : 720, H = phone.matches ? 260 : 320, left = phone.matches ? 46 : 60, right = 36, top = 16, bottom = 34;
    const values = lines.map((s) => (costMode === "each" ? s.monthly : s.monthly.map((_, i) => sum(s.monthly.slice(0, i + 1)))));
    const peak = Math.max(...values.flat(), 0.01), power = 10 ** Math.floor(Math.log10(peak / 4));
    const step = [1, 2, 2.5, 5, 10].map((n) => n * power).find((n) => n * 4 >= peak), max = Math.ceil(peak / step) * step;
    const x = (i) => left + (i / 11) * (W - left - right), y = (v) => H - bottom - (v / max) * (H - top - bottom);
    const ticks = Array.from({ length: Math.round(max / step) + 1 }, (_, i) => i * step);
    const tick = (v) => (step < 1 ? `$${v.toFixed(2)}` : max >= 10000 && v ? `$${v / 1000}K` : `$${v.toLocaleString("en-US")}`);
    const ends = lines.map((s, i) => ({ s, at: y(values[i][11]), to: y(values[i][11]) })).sort((a, b) => a.at - b.at);
    ends.forEach((e, i) => { if (i) e.to = Math.max(e.to, ends[i - 1].to + 16); });
    for (let i = ends.length - 1, floor = H - bottom + 4; i >= 0; i -= 1, floor -= 16) ends[i].to = Math.min(ends[i].to, floor);
    const cross = svg("line", { class: "cross", y1: top, y2: H - bottom }), dots = lines.map((s) => svg("circle", { class: `dot s${plotted[s.finding_id]}`, r: 5 }));
    const readout = el("dl", { class: "readout", "aria-live": "polite" }), slider = el("input", { type: "range", id: "month", min: "1", max: "12", value: String(month) });
    const title = el("p", { class: "readout-title" });
    const move = (n) => {
      month = Math.min(12, Math.max(1, n));
      slider.value = String(month);
      slider.setAttribute("aria-valuetext", `Month ${month}`);
      cross.setAttribute("x1", x(month - 1)); cross.setAttribute("x2", x(month - 1));
      dots.forEach((d, i) => { d.setAttribute("cx", x(month - 1)); d.setAttribute("cy", y(values[i][month - 1])); });
      title.textContent = costMode === "each" ? `Extra cost in month ${month}` : `Added up by the end of month ${month}`;
      readout.replaceChildren(...lines.flatMap((s, i) => [el("dt", null, key(s.finding_id), s.title), el("dd", null, money(values[i][month - 1]))]));
    };
    slider.addEventListener("input", () => move(Number(slider.value)));
    const picture = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": `Line chart of the what-if cost of ${plural(lines.length, "issue")} over 12 months. The same numbers are in the table below.` },
      ticks.map((v) => [svg("line", { class: "grid", x1: left, x2: W - right, y1: y(v), y2: y(v) }), svg("text", { class: "tick end", x: left - 8, y: y(v) + 4 }, tick(v))]),
      Array.from({ length: 12 }, (_, i) => (phone.matches && i % 2 && i !== 11 ? null : phone.matches && i === 10 ? null : svg("text", { class: "tick mid", x: x(i), y: H - bottom + 18 }, String(i + 1)))),
      cross, lines.map((s, i) => svg("polyline", { class: `line s${plotted[s.finding_id]}`, points: values[i].map((v, m) => `${x(m)},${y(v)}`).join(" ") })), dots,
      ends.map((e) => [svg("line", { class: "lead", x1: W - right + 3, y1: e.at, x2: W - right + 16, y2: e.to }),
        svg("text", { class: "endname", x: W - right + 19, y: e.to + 5 }, String(plotted[e.s.finding_id]))]));
    picture.addEventListener("pointermove", (e) => {
      const box = picture.getBoundingClientRect(), at = ((e.clientX - box.left) / box.width) * W;
      const near = Math.round(((at - left) / (W - left - right)) * 11) + 1;
      if (Math.min(12, Math.max(1, near)) !== month) move(near);
    });
    move(month);
    const heads = ["Month", ...lines.map((s) => `${plotted[s.finding_id]}. ${s.title}`)];
    return [el("figure", { class: "chart-box" }, picture, el("figcaption", null, "Months of doing nothing"),
      el("div", { class: "field" }, el("label", { for: "month" }, "Month to read"), slider), title, readout),
    el("details", { open: showTable, ontoggle: (e) => { showTable = e.target.open; } }, el("summary", null, "Show the same numbers as a table"),
      table(costMode === "each" ? "What-if extra cost in each month" : "What-if cost added up so far", heads,
        Array.from({ length: 12 }, (_, m) => [String(m + 1), ...values.map((v) => money(v[m]))])))];
  }
  const key = (id) => el("span", { class: `key k${plotted[id]}` }, String(plotted[id]));
  function assumptionForm(r, all = r.cost.assumptions, focus = "costs-title") {
    const live = r.findings.filter((f) => f.cost && !CLOSED.includes(f.status));
    const users = (a) => live.filter((f) => f.cost.assumptions.some((x) => x.key === a.key));
    const used = all.filter((a) => focus !== "costs-title" || users(a).length), spare = all.filter((a) => !used.includes(a));
    const field = (a) => el("div", { class: "field" }, el("label", { for: `a-${a.key}` }, a.name),
      el("small", { id: `a-${a.key}-help` }, `In ${a.unit}, from ${a.min.toLocaleString("en-US")} to ${a.max.toLocaleString("en-US")}. Default ${a.default.toLocaleString("en-US")}.`,
        users(a).length > 0 && ` Used by: ${users(a).map(label).join("; ")}.`),
      el("input", { type: "number", id: `a-${a.key}`, name: a.key, min: String(a.min), max: String(a.max), step: "any", required: true, disabled: Boolean(SNAPSHOT),
        value: drafts[a.key] ?? String(a.value), "aria-describedby": `a-${a.key}-help`, oninput: (e) => { drafts[a.key] = e.target.value; } }));
    const submit = (e) => {
      e.preventDefault();
      const chosen = {};
      for (const a of [...r.cost.assumptions, ...(r.token_plan?.assumptions || [])]) {
        const value = Number(drafts[a.key] ?? a.value);
        if (value !== a.default) chosen[a.key] = value;
      }
      runNow(chosen, focus);
    };
    return el("form", { id: "assume", onsubmit: submit }, el("div", { class: "grid2" }, used.map(field)),
      spare.length > 0 && el("details", null, el("summary", null, `${spare.length} more that no open issue uses`), el("div", { class: "grid2" }, spare.map(field))),
      SNAPSHOT ? p("Changing these is switched off in the saved demo.") : [p("Kelinix runs the agents again with your numbers."),
        el("div", { class: "actions" }, el("button", { type: "submit" }, "Work it out again"),
          button("Use the defaults", () => runNow({}, focus), "second"))]);
  }
  // Agent run: tokens and code ------------------------------------------------------------
  const BASIS = { found: ["Found here", "ok"], not_found: ["Not found", ""], your_choice: ["Your choice", ""], in_place: ["In place", "ok"] };
  function planChart(plan) {
    const rows = [["Today", plan.start, ""], ...plan.steps.map((s) => [s.name, s.after, s.id])], H = 34, W = 680, left = 300;
    const most = Math.max(...rows.map((x) => x[1]), 0.01);
    return svg("svg", { viewBox: `0 0 ${W} ${rows.length * H}`, class: "plan", role: "img", "aria-label": `What-if model cost a month: ${money(plan.start)} today, ${money(plan.end)} after every layer. The table below has each step.` },
      rows.map(([name, value], i) => [svg("text", { x: 0, y: i * H + 21, class: "tick" }, name),
        svg("rect", { x: left, y: i * H + 7, width: Math.max((value / most) * (W - left - 90), 1), height: H - 14, class: i ? "bar after" : "bar" }),
        svg("text", { x: left + (value / most) * (W - left - 90) + 8, y: i * H + 21, class: "tick" }, money(value))]));
  }
  function layerTable(caption, layers, r) {
    const count = (l) => l.rules.reduce((n, rule) => n + r.findings.filter((f) => f.rule === rule && !CLOSED.includes(f.status)).length, 0);
    return table(caption, ["Layer", "State", "Works today", "Planned", "Evidence", "Trade-off", "Open here"], layers.map((l) => [el("strong", null, l.name), tag(l.state), l.today, l.next,
      [l.evidence, l.sources.length > 0 && " ", l.sources.map(([name, url], i) => [i ? ", " : "", linkTo(url, name)])], l.trade_off, l.rules.length ? String(count(l)) : "Not checked"]));
  }
  function tokensView() {
    const r = run();
    if (!r) return needRun("Tokens and code");
    const plan = r.token_plan, mine = r.findings.filter((f) => ["token_optimizer", "code_optimizer", "code_efficiency", "prompt_optimizer"].includes(f.agent) && !CLOSED.includes(f.status));
    return [el("h1", { id: "tokens-title", tabindex: "-1" }, "Tokens and code"),
      p("Where model calls and Python code do paid work twice, and what each layer could change."),
      el("h2", null, "Found in this project"),
      mine.length ? el("ul", { class: "plain" }, mine.map((f) => el("li", null, issueLink(f), " ", status(f), ` ${f.evidence[0].path}`)))
        : p("No token or code issue is open."),
      el("h2", null, "Token plan"),
      !plan ? p("No model call was found in the Python files, so there is nothing to plan.") : [
        note("", el("p", null, el("strong", null, "This is a what-if. "), plan.note)),
        p(`One average call: ${plan.tokens.fixed.toLocaleString("en-US")} fixed, ${plan.tokens.history.toLocaleString("en-US")} history, ${plan.tokens.new.toLocaleString("en-US")} new and ${plan.tokens.output.toLocaleString("en-US")} output tokens.`),
        planChart(plan),
        table("Layers in order. Each one works on what the layers before it left", ["Layer", "Here", "Before", "After", "Why", "Trade-off"], plan.steps.map((s) => [el("strong", null, s.name),
          (BASIS[s.basis] || [s.basis])[0], money(s.before), money(s.after), s.why, s.trade_off])),
        el("h3", null, "Model calls it looked at"),
        table("Model calls found in the code", ["Place", "Fixed tokens, estimated", "Output limit", "In a loop"], plan.calls.map((c) => [el("code", null, `${c.path}:${c.line}`), c.fixed_tokens ? c.fixed_tokens.toLocaleString("en-US") : "None found",
          c.output_limit === null ? "Cannot tell" : c.output_limit ? "Yes" : "No", c.in_loop ? "Yes" : "No"])),
        el("h3", null, "Numbers you can change"), assumptionForm(r, plan.assumptions, "tokens-title"),
        table("Prices used in the plan", ["Item", "Price", "Confirmed?"], plan.prices.map((x) => [x.key.replaceAll("_", " "), `${x.value} ${x.unit}`,
          x.checked === "assumed" || !x.source ? el("strong", { class: "medium" }, "Assumed, not confirmed") : linkTo(x.source, "Read on the vendor's page")]))],
      el("h2", null, "Token layers"), p("What Kelinix can do for each layer, and what the evidence says. Fewer tokens do not always mean lower cost or better results, so measure both."),
      layerTable("Token optimization layers", CONTENT.tokenLayers, r),
      el("h2", null, "Code layers"), p("Kelinix points at patterns. Only a profiler on real data shows which code is slow."),
      layerTable("Code optimization layers", CONTENT.codeLayers, r)];
  }
  function costsView() {
    const r = run();
    if (!r) return needRun("What it could cost");
    const series = chartLines(), lines = series.filter((s) => plotted[s.finding_id]).sort((a, b) => plotted[a.finding_id] - plotted[b.finding_id]);
    const full = lines.length >= MAX_LINES;
    const endless = r.cost.series.filter((s) => s.unbounded).map((s) => [s, issueById(s.finding_id)]).filter(([, f]) => !f || !CLOSED.includes(f.status));
    const mode = (value, words) => el("label", { class: "choice" }, el("input", { type: "radio", name: "mode", id: `mode-${value}`, checked: costMode === value,
      onchange: () => { costMode = value; render(`mode-${value}`); } }), el("span", null, words));
    return [el("h1", { id: "costs-title", tabindex: "-1" }, "What it could cost"),
      note("", el("p", null, el("strong", null, "These are what-ifs, not your bill. "), "Kelinix has not seen your bills or usage. It multiplies list prices by the assumptions below. Fixing an issue may save less than shown, or nothing.")),
      endless.length > 0 && [el("h2", null, "No limit found"),
        p("Kelinix found no counter or cap for these, so they are kept off the chart and out of every sum. Look at them first."),
        el("ul", { class: "endless" }, endless.map(([s, f]) => el("li", null, el("h3", null, f ? issueLink(f) : s.title), f && el("p", null, status(f)), f?.cost && [p(f.cost.summary), el("p", { class: "sub" }, f.cost.formula)])))],
      el("h2", null, "Costs that add up month by month"),
      !series.length ? p("No open issue has a cost that can be worked out.") : [
        el("div", { class: "filters" }, mode("sum", "Added up so far"), mode("each", "Each month")),
        lines.length ? costChart(lines) : p("Choose at least one issue below to draw the chart."),
        el("h3", null, "Issues on the chart"),
        p(`Choose up to ${MAX_LINES}. Do not add the rows together: some issues overlap, and fixing one can change another.`),
        table("Issues with a what-if cost", ["Show", "Issue", "Status", "Month 1", "Month 12", "12 months added up"], series.map((s) => {
          const on = Boolean(plotted[s.finding_id]), id = `line-${s.finding_id}`;
          return [el("label", { class: "pick", for: id }, el("input", { type: "checkbox", id, checked: on, disabled: !on && full, "aria-label": `Show on chart: ${s.title}`,
            onchange: (e) => { toggleLine(s.finding_id, e.target.checked); render(id); } }), on && key(s.finding_id)),
          s.finding ? issueLink(s.finding) : s.title, s.finding ? status(s.finding) : "", money(s.monthly[0]), money(s.monthly[11]), money(sum(s.monthly))];
        }))],
      el("h2", null, "Assumptions you can change"),
      r.cost.assumptions.length ? assumptionForm(r) : p("No assumption was needed."),
      el("h2", null, "Prices used"), p(r.cost.note),
      r.cost.prices.length > 0 && table("List prices and where they come from", ["Item", "Price", "Confirmed?", "Note"], r.cost.prices.map((x) => [
        el("span", null, x.key.replaceAll("_", " ")), `${x.value} ${x.unit}`,
        x.checked === "assumed" || !x.source ? el("strong", { class: "medium" }, "Assumed, not confirmed") : linkTo(x.source, "Read on the vendor's page"), x.note]))];
  }

  // Agent run: precautions ------------------------------------------------------------
  const GUARD = [["missing", "Missing", "Not found in the files read. It may be set somewhere else."], ["partial", "Partly in place", "Present in some places but not all."],
    ["cannot_tell", "Cannot tell", "The files do not show it either way. Check it yourself."], ["present", "In place", "Found in the files. That does not prove it is active in your account."],
    ["not_applicable", "Does not apply", "Nothing in this project needs it."]];
  function precautionsView() {
    const r = run();
    if (!r) return needRun("Precautions");
    return [el("h1", { tabindex: "-1" }, "Precautions"),
      p("Safeguards that keep a mistake from becoming a large bill. Each one has a limit, so use more than one."),
      p("A hard limit in the design is the strongest. Automatic cleanup comes next. An alert alone is the weakest, because it arrives late and needs someone to act."),
      el("p", null, GUARD.map(([id, name]) => [name, r.precautions.filter((x) => x.state === id).length]).filter(([, n]) => n).map(([name, n]) => `${name}: ${n}`).join(". "), "."),
      GUARD.map(([id, name, meaning]) => {
        const items = r.precautions.filter((x) => x.state === id);
        return items.length > 0 && el("section", { "aria-labelledby": `g-${id}` }, el("h2", { id: `g-${id}` }, `${name} (${items.length})`), p(meaning),
          el("ul", { class: `guards ${id}` }, items.map((x) => el("li", null, el("h3", null, x.name), p(reveal(x.detail)),
            facts([["What it does", x.what_it_does], ["Its limit", x.limit],
              x.evidence.length > 0 && ["Seen at", x.evidence.map((e, i) => [i ? ", " : "", el("code", null, e.line ? `${e.path}:${e.line}` : e.path)])],
              CONTENT.precautionSources[x.id] && ["Source", CONTENT.precautionSources[x.id].map(([title, url], i) => [i ? ", " : "", linkTo(url, title)])]].filter(Boolean))))));
      })];
  }

  // Agent run: fixes --------------------------------------------------------------------
  const FIX_STATE = (fix) => {
    const d = project().proposal_decisions?.[fix.id];
    return d ? (d.decision === "approve" ? "Approved" : "Rejected") : fix.check?.outcome === "blocked" ? "Blocked by policy" : "Waiting for you";
  };
  const titleOf = (id) => (issueById(id) ? label(issueById(id)) : id);
  const plain = (x) => (typeof x === "string" ? x : x && typeof x === "object" ? Object.values(x).filter((v) => typeof v !== "object").join(": ") : String(x));
  function checkTable(check, targets) {
    const good = (w) => el("span", { class: "verdict-pass" }, w), bad = (w) => el("span", { class: "verdict-fail" }, w);
    const left = targets.filter((id) => !check.resolved.includes(id)), extra = check.resolved.filter((id) => !targets.includes(id));
    return table("Checks on this change", ["Check", "Result", "Detail"], [
      targets.length > 0 && ["Is the issue gone?", left.length ? bad("Still detected") : good("No longer detected"), list((left.length ? left : targets).map(titleOf))],
      extra.length > 0 && ["Other issues gone", good("Yes"), list(extra.map(titleOf))],
      ["New issues", check.introduced.length ? bad("Found") : good("None found"), check.introduced.length ? list(check.introduced.map(plain)) : "The agents looked at the changed copy again"],
      ["Written policy", check.outcome === "blocked" ? bad("Blocked") : good("Not blocked"), check.blocking_reasons.length ? list(check.blocking_reasons.map(plain)) : "This is not an approval"]].filter(Boolean));
  }
  function fixDetail(fix) {
    // The values to fill in have their own step, so do not repeat them here.
    const notes = fix.check.reviewer_notes.map(plain).filter((n) => !n.startsWith("A person must fill in or confirm:"));
    const check = fix.check, blocked = check.outcome === "blocked", done = project().proposal_decisions?.[fix.id];
    return el("article", { class: "detail", "aria-labelledby": "fix-title" }, backToList(),
      el("h2", { id: "fix-title", tabindex: "-1" }, fixLabel(fix)), p(fix.explanation),
      facts([["For", fix.finding_ids.map((id, i) => [i ? ", " : "", issueById(id) ? issueLink(issueById(id)) : id])], ["May touch", fix.allowed_paths.join(", ")], ["State", el("strong", null, FIX_STATE(fix))]]),
      el("ol", { class: "steps" },
        el("li", null, el("h3", null, "Read the change"), diffBlock(fix.diff), fix.diff.includes("[REDACTED]") && p("Text that looks like a secret is hidden here."),
          el("p", null, el("strong", null, "What it could cost or break: "), fix.trade_off || "Nothing was noted. Check it yourself.")),
        el("li", null, el("h3", null, "Values you must fill in"), fix.needs_input.length ? [note("", p("The draft uses examples or leaves these empty. Kelinix does not know the right values."), list(fix.needs_input.map(plain)))] : p("None.")),
        el("li", null, el("h3", null, "See what was checked"), p("The change was applied to a copy in memory and the agents ran again. No project code was run."),
          checkTable(check, fix.finding_ids), notes.length > 0 && [el("p", null, el("strong", null, "Also look at")), list(notes)],
          check.not_checked.length > 0 && [el("p", null, el("strong", null, "Not checked")), list(check.not_checked.map(plain))]),
        el("li", null, el("h3", null, "Decide"), done && note(done.decision === "approve" ? "ok" : "bad", el("p", null, el("strong", null, done.decision === "approve" ? "Approved" : "Rejected"), ` by ${done.reviewer}: ${done.reason}`)),
          done && !SNAPSHOT ? el("details", null, el("summary", null, "Change this decision"), fixForm(fix, blocked)) : !done && fixForm(fix, blocked))));
  }
  function fixForm(fix, blocked) {
    if (SNAPSHOT) return p("Decisions are switched off in the saved demo. Run run_ui.py to record one.");
    const send = (choice) => {
      const form = $("fix-form");
      if (!form.reportValidity()) return;
      lastName = form.reviewer.value;
      fixPicked = fix.id;
      call("proposal", { project: project().id, proposal: fix.id, decision: choice, reviewer: form.reviewer.value, reason: form.reason.value, read_diff: form.read.checked },
        () => { render("fix-title"); say(`${choice === "approve" ? "Approval" : "Rejection"} recorded. The project was not changed.`); });
    };
    return el("form", { id: "fix-form", onsubmit: (e) => e.preventDefault() }, nameField(), reasonField(),
      el("label", { class: "choice" }, el("input", { type: "checkbox", name: "read", required: true }), el("span", null, "I read the whole change")),
      blocked && p("Policy blocked this change, so only rejection is available."),
      el("div", { class: "actions" }, !blocked && button("Approve", () => send("approve")), button("Reject", () => send("reject"), "second")));
  }
  function exportBox() {
    const it = project(), approved = run().proposals.filter((x) => it.proposal_decisions?.[x.id]?.decision === "approve"), done = it.export;
    const needed = [...new Set(approved.flatMap((x) => x.needs_input.map(plain)))];
    return el("section", { class: "export", "aria-labelledby": "export-title" }, el("h2", { id: "export-title", tabindex: "-1" }, "Create a patched copy"),
      p("Kelinix combines the changes you approved, checks them together and saves a patch file plus copies of the changed files. Your original project is not changed."),
      p(approved.length ? `Approved so far: ${approved.map(fixLabel).join("; ")}.` : "Approve at least one fix first."),
      el("div", { class: "actions" }, button("Create patched copy", () => call("export", { project: it.id }, () => { render("export-title"); say(project().export ? "Patched copy saved. The original project was not changed." : "Nothing was saved."); }), "", SNAPSHOT ? only : approved.length ? {} : { disabled: true, "data-off": "1" })),
      done && [note("ok", el("p", null, el("strong", null, "Saved in "), el("code", null, done.folder)), list(done.files.map((f) => el("code", null, plain(f)))), needed.length > 0 && [p("Before you use it, check or fill in:"), list(needed)], p("Apply the patch yourself, run your own tests, and release it through your normal process.")),
        done.check && [el("h3", null, "Checked together"), checkTable({ resolved: [], introduced: [], blocking_reasons: [], ...done.check }, approved.flatMap((x) => x.finding_ids)),
          done.check.not_checked?.length > 0 && [el("p", null, el("strong", null, "Not checked")), list(done.check.not_checked.map(plain))]]]);
  }
  function fixesView() {
    const r = run();
    if (!r) return needRun("Fixes");
    const rank = (x) => Math.min(...x.finding_ids.map((id) => r.findings.filter((f) => f.area !== "security").sort(byConsequence).findIndex((f) => f.id === id)).map((i) => (i < 0 ? 999 : i)));
    const items = [...r.proposals].sort((a, b) => rank(a) - rank(b)), current = items.find((x) => x.id === fixPicked) || items[0];
    return [el("h1", { tabindex: "-1" }, "Fixes"),
      p("Drafts made from fixed templates. You read, approve or reject each one. Kelinix never edits your project."),
      items.length ? [el("div", { class: "split" }, pickList("Fixes", items.map((x) => ({ id: x.id, head: fixLabel(x), lines: [FIX_STATE(x), x.allowed_paths.join(", ")] })), current.id,
        (id) => { fixPicked = id; render("fix-title"); }), fixDetail(current)), exportBox()] : p("No fix was drafted. The issues page still has written advice for each issue.")];
  }

  // Page frame --------------------------------------------------------------
  const SCREENS = { project: projectView, tokens: tokensView, activity: activityView, issues: issuesView, costs: costsView,
    precautions: precautionsView, fixes: fixesView, findings: findingsView, coverage: coverageView,
    changes: changesView, accuracy: accuracyView, vision: visionView };
  function render(focusId) {
    const it = project(), old = focusId && $(focusId), caret = old && old.selectionStart;
    $("project").replaceChildren(...state.projects.map((x) => el("option", { value: x.id, selected: x === it }, x.name)));
    $("nav").replaceChildren(...GROUPS.flatMap(([group, views], i) => [el("p", { class: "nav-group", id: `nav-${i}` }, group),
      el("ul", { "aria-labelledby": `nav-${i}` }, views.map(([id, name]) => el("li", null,
        el("a", { href: `#${id}`, "aria-current": id === view ? "page" : null }, name))))]));
    $("banner").replaceChildren(...(view === "vision" ? [el("strong", null, "Product vision. "), "This page mixes working and planned features. Each one is labeled."]
      : view === "accuracy" ? [el("strong", null, "Test data. "), "Small snippets written for this project."]
        : imported ? [el("strong", null, "Imported file. "), `${imported.name} was not scanned in this session.`]
          : it.demo ? [el("strong", null, "Demo data. "), "This sample app is made up and has deliberate problems. The results are real output."]
            : [el("strong", null, "Your project. "), "Kelinix reads it and never changes it."]),
    ...(SNAPSHOT ? [` Saved demo from ${SNAPSHOT.created}. Running, scanning and decisions are switched off.`] : []));
    const main = $("main");
    main.replaceChildren(...SCREENS[view]().flat(3).filter(Boolean));
    document.title = `${VIEWS.find((v) => v[0] === view)[1]} - Kelinix`;
    const next = focusId && $(focusId);
    if (next) {
      next.focus();
      if (caret !== null && caret !== undefined && next.setSelectionRange) next.setSelectionRange(caret, caret);
    }
  }
  function go(name) {
    if (location.hash === `#${name}`) { view = name; show(); } else location.hash = name;
  }
  function show() {
    render();
    window.scrollTo(0, 0);
    const title = document.querySelector("main h1");
    if (title) title.focus({ preventScroll: true });
  }
  window.addEventListener("hashchange", () => {
    const name = location.hash.slice(1);
    if (SCREENS[name]) { view = name; $("status").textContent = ""; show(); }
  });
  $("skip").addEventListener("click", (e) => { e.preventDefault(); $("main").focus(); });
  $("project").addEventListener("change", (e) => {
    projectId = e.target.value; imported = null; picked = ""; openReview = "";
    issuePicked = ""; fixPicked = ""; logAgent = ""; logKind = ""; plotted = null; drafts = {};
    issueFilters = { area: "", status: "", severity: "", words: "" };
    render();
    say(`Now showing ${project().name}.`);
  });
  phone.addEventListener("change", () => { if (view === "costs" && run()) render(); });
  $("stop").addEventListener("click", () => {
    if (!window.confirm("Stop Kelinix? Results already saved in the output folder are kept.")) return;
    call("stop", {}, () => {
      document.querySelector(".shell").replaceChildren(el("main", null, el("h1", null, "Kelinix has stopped"), p("You can close this tab. To start again, run run_ui.py.")));
    });
  });

  const given = /^#token=([\w-]+)$/.exec(location.hash);
  try {
    if (given) sessionStorage.setItem("kelinix-token", given[1]);
    token = sessionStorage.getItem("kelinix-token") || "";
  } catch { token = given ? given[1] : ""; }
  if (given) history.replaceState(null, "", "/#project");
  const first = location.hash.slice(1);
  if (SCREENS[first]) view = first;
  if (SNAPSHOT) { $("stop").hidden = true; render(); } else call("state", null, () => { $("status").textContent = ""; render(); });
})();
