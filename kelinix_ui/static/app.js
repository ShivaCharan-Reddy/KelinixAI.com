"use strict";
(() => {
  const SNAPSHOT = window.KELINIX_SNAPSHOT || null;
  const CONTENT = window.KELINIX_CONTENT;
  const VIEWS = [["project", "Project"], ["findings", "Findings"], ["coverage", "Coverage"],
    ["changes", "Review a change"], ["accuracy", "Accuracy"], ["vision", "Built and planned"]];
  const STATES = { built: "Built", part: "Partly built", planned: "Planned" };
  const LEVELS = ["high", "medium", "low"];
  let state = SNAPSHOT || { projects: [], evaluation: null };
  let view = "project", projectId = "", picked = "", openReview = "", imported = null, busy = false;
  let filters = { severity: "", confidence: "", words: "" };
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
    return el("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": caption },
      el("table", null, el("caption", null, caption),
        el("thead", null, el("tr", null, heads.map((h) => el("th", { scope: "col" }, h)))),
        el("tbody", null, rows.map((r) => el("tr", null, r.map((c) => el("td", null, c)))))));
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
    out.push(el("div", { class: "actions" },
      imported ? button("Close imported file", () => { imported = null; render(); })
        : button(record ? "Scan again" : "Scan project", scanNow, "", only),
      record && button("Download scan.json", () => save("scan.json", JSON.stringify(record, null, 2)), "second"),
      el("label", { class: "import" }, "Open a saved scan.json ",
        el("input", { type: "file", id: "import", accept: ".json,application/json", onchange: importFile }))));
    if (!record) {
      return [...out, el("h2", null, "What a scan does"), el("ol", null,
        ["Reads the files without running or changing them.", "Lists what is in the project and what was skipped.",
          "Compares each file with ten fixed rules.", "Shows matches for a person to judge."]
          .map((x) => el("li", null, x)))];
    }
    const inv = record.inventory, names = Object.entries(inv.languages).map(([k, v]) => `${k} (${v})`);
    const count = (s) => record.findings.filter((f) => f.severity === s).length;
    return [...out, el("h2", null, "Inventory"), facts([
      ["Files read", String(inv.files_read)],
      ["Not read", record.skipped.length ? el("a", { href: "#coverage" }, plural(record.skipped.length, "item")) : "None"],
      ["File types", names.join(", ") || "None"], ["Dependency files", inv.manifests.join(", ") || "None"],
      ["Workflows", inv.ci_workflows.join(", ") || "None"],
      ["Python imports", Object.keys(inv.python_top_level_imports).join(", ") || "None"]]),
    el("h2", null, "Scan result"),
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
      el("pre", { class: "evidence" }, el("span", { class: "ln" }, String(f.line)), f.evidence || "(empty line)"),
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

  function coverageView() {
    const record = scanRecord();
    if (!record) return needScan("Coverage");
    const files = imported ? null : project().scan.files;
    const thin = files ? files.filter((f) => f.secrets_only) : [];
    return [el("h1", { tabindex: "-1" }, "Coverage"),
      p("What Kelinix looked at, what it skipped, and what it cannot check."),
      el("h2", null, "Skipped or not fully checked"),
      record.skipped.length + record.parse_failures.length
        ? table("Items with no check or a partial check", ["Item", "Reason", "Effect"],
          [...record.skipped.map((s) => [el("code", null, s.path), s.reason, "Not checked at all"]),
            ...record.parse_failures.map((s) => [el("code", null, s.path), s.reason, "Python rules did not run"])])
        : p("Nothing was skipped."),
      el("h2", null, "Files checked"),
      files ? [thin.length > 0 && p(`${plural(thin.length, "file")} had only a check for secret patterns, because no other rules exist for that file type.`),
        table("Checks that ran on each file", ["File", "Checks"], files.map((f) => [el("code", null, f.path), f.checks.join(", ")]))]
        : p(imported ? "A saved scan.json does not list the checks for each file." : "The project changed after the scan. Scan again to see this list."),
      el("h2", null, "Never checked by this proof of concept"), list(record.not_covered)];
  }

  function diffBlock(text) {
    const lines = text.replace(/\r/g, "").split("\n");
    if (lines.at(-1) === "") lines.pop();
    return el("pre", { class: "diff", tabindex: "0", role: "region", "aria-label": "Proposed change. Lines starting with plus are added, minus are removed." },
      lines.slice(0, 5000).map((line) => el("span", { class: /^(---|\+\+\+|@@|diff )/.test(line) ? "head"
        : line[0] === "+" ? "add" : line[0] === "-" ? "del" : null },
      // Hidden characters can disguise code, so show them.
      (line || " ").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g,
        (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`))),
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
        el("li", null, el("h2", null, "Decide"), decision(it, item, blocked)),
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
      p("Runs the rules on 53 small labeled snippets that come with this project."),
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
      el("h2", null, "How prompt optimization would work ", tag("planned")),
      p("Prompt optimization means testing and improving the instructions given to an AI. It only makes sense once Kelinix uses AI, which it does not today."),
      el("div", { class: "planned-box" }, el("ol", { class: "steps small" }, c.prompts.steps.map((s) => el("li", { class: "planned" }, el("h3", null, s.title), p(s.text)))),
        el("h3", null, "Security limits"), list(c.prompts.risks), p("No scores are shown because no prompt has been tested.")),
      el("h2", null, "Research behind these choices"),
      p("These links open public websites. Kelinix never contacts them itself."),
      el("ul", { class: "plain" }, c.sources.map(([name, url, why]) => el("li", null, el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, name), `. ${why}`)))];
  }

  // Page frame --------------------------------------------------------------
  const SCREENS = { project: projectView, findings: findingsView, coverage: coverageView,
    changes: changesView, accuracy: accuracyView, vision: visionView };
  function render(focusId) {
    const it = project(), old = focusId && $(focusId), caret = old && old.selectionStart;
    $("project").replaceChildren(...state.projects.map((x) => el("option", { value: x.id, selected: x === it }, x.name)));
    $("nav").replaceChildren(...VIEWS.map(([id, name]) => el("li", null,
      el("a", { href: `#${id}`, "aria-current": id === view ? "page" : null }, name))));
    $("banner").replaceChildren(...(view === "vision" ? [el("strong", null, "Product vision. "), "This page mixes working and planned features. Each one is labeled."]
      : view === "accuracy" ? [el("strong", null, "Test data. "), "Small snippets written for this project."]
        : imported ? [el("strong", null, "Imported file. "), `${imported.name} was not scanned in this session.`]
          : it.demo ? [el("strong", null, "Demo data. "), "This sample app is made up and has deliberate problems. The scan results are real output."]
            : [el("strong", null, "Your project. "), "Kelinix reads it and never changes it."]),
    ...(SNAPSHOT ? [` Saved demo from ${SNAPSHOT.created}. Scanning and decisions are switched off.`] : []));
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
    render();
    say(`Now showing ${project().name}.`);
  });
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
