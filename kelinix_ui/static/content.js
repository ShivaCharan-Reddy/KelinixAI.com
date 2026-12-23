"use strict";
// Fixed text for the product vision page. Nothing here is a scan result.
window.KELINIX_CONTENT = {
  journey: [
    { name: "Authorize", state: "part",
      today: "Only folders listed in projects.json can be opened. Each needs a name and date for who allowed it. Kelinix does not check that this is true.",
      next: "Signed permission with an expiry date, and read-only access to a repository." },
    { name: "Take inventory", state: "built",
      today: "Counts files, languages, manifests, workflows and Python imports. Lists everything it skipped.",
      next: "Services, databases, cloud accounts and AI agents, with the links between them." },
    { name: "Find candidate issues", state: "part",
      today: "Ten fixed rules, mostly for Python. Results are pattern matches, not proven problems.",
      next: "Established open-source scanners alongside these rules, more languages, and a known-vulnerability lookup." },
    { name: "Explain and rank", state: "part",
      today: "Fixed explanations. Sorted by severity, then confidence.",
      next: "Business context from the customer, a reviewer's verdict on each finding, and optional AI explanations." },
    { name: "Suggest a fix", state: "part",
      today: "Written guidance for every finding. One automatic draft: DEBUG from True to False.",
      next: "A few more narrow templates. Later, optional AI drafts that pass the same checks." },
    { name: "Verify", state: "part",
      today: "Scans a copy in memory with the change applied. No project code runs.",
      next: "The project's own tests, run in a sealed environment. Nothing like this exists yet." },
    { name: "Human decision", state: "built",
      today: "A person approves or rejects one exact change. The name they enter is not verified.",
      next: "Sign-in, signed records and a second reviewer for risky changes." },
    { name: "Release and roll back", state: "planned",
      today: "Nothing. The customer applies approved changes in their own process.",
      next: "A draft pull request at most. Releasing and rolling back stay with the customer." },
    { name: "Monitor", state: "planned",
      today: "Nothing. Kelinix looks once, when you ask.",
      next: "Repeat scans that show what is new, fixed or back again." },
    { name: "Improve prompts", state: "planned",
      today: "Nothing. The proof of concept has no AI and no prompts.",
      next: "Test and improve the prompts used for AI explanations or AI coding rules, with a person approving each version." }
  ],
  verification: [
    { state: "built", title: "Apply the change to a copy in memory", text: "The project folder is not touched." },
    { state: "built", title: "Scan before and after", text: "The difference shows which findings disappeared and which are new." },
    { state: "built", title: "Apply the written policy", text: "Policy can block a change. It can never approve one." },
    { state: "planned", title: "Start a sealed, throwaway environment", text: "No network, no secrets, and limits on time and memory." },
    { state: "planned", title: "Run the project's own tests, before and after", text: "A test that already failed is not blamed on the change." },
    { state: "planned", title: "Run a check made for this finding", text: "It should fail before the fix and pass after it." },
    { state: "planned", title: "Report what was and was not shown", text: "Passing means these checks passed. It does not mean the project is secure." }
  ],
  monitoring: {
    steps: [
      "The customer chooses a schedule or an event, such as each merge.",
      "Kelinix scans again and matches findings to the earlier scan.",
      "Each finding becomes new, still open, fixed or back again.",
      "Only new or returning problems notify someone. The rest wait in a summary.",
      "A person decides what to do. Kelinix changes nothing."
    ],
    example: [
      ["Week 1", "DEBUG on in settings.py", "New"],
      ["Week 2", "DEBUG on in settings.py", "Still open"],
      ["Week 3", "DEBUG on in settings.py", "Fixed"],
      ["Week 6", "DEBUG on in settings.py", "Back again, notify the owner"]
    ]
  },
  prompts: {
    steps: [
      { title: "Choose one job and one measure", text: "For example: explain a finding without inventing facts, or write code that adds no new findings." },
      { title: "Collect checked examples", text: "People label them. Split by project into three sets: improve, choose and final test." },
      { title: "Record the starting point", text: "Compare against today's fixed explanations. If AI is not better, do not use it." },
      { title: "Try new wordings", text: "A tool proposes prompt versions using feedback from failed examples." },
      { title: "Test on unseen projects, several times", text: "Use the final set once. Report the spread, not the best run." },
      { title: "Attack it", text: "Hide instructions in code and comments. Check that the prompt still holds and leaks nothing." },
      { title: "A person approves the new version", text: "It is reviewed like code, stored with its test results, and can be undone." }
    ],
    risks: [
      "Tampered feedback can steer a prompt toward unsafe behavior, so feedback needs the same protection as code.",
      "A prompt can fit the test examples and then do worse on real work.",
      "A better prompt lowers risk. It does not replace limited access, policy checks or human approval.",
      "Sending code to an AI service needs the customer's clear permission first."
    ]
  },
  sources: [
    ["Lessons from Building Static Analysis Tools at Google (2018)", "https://6826.csail.mit.edu/2020/papers/google-analysis-cacm.pdf", "Findings must be understandable, actionable and trusted. Shaped the finding page."],
    ["GitHub: code scanning alerts", "https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning-alerts", "Shows location, tool, severity and guidance together, and labels test code."],
    ["DefectDojo: finding status definitions", "https://docs.defectdojo.com/triage_findings/findings_workflows/finding_status_definitions/", "Separates an active finding from one a person has verified."],
    ["OWASP: prompt injection", "https://genai.owasp.org/llmrisk/llm01-prompt-injection/", "Supports least access and human approval for any future AI step."],
    ["GEPA prompt optimizer (2025, revised 2026)", "https://arxiv.org/abs/2507.19457", "One method for proposing better prompts from written feedback."],
    ["SecureForge (May 2026)", "https://arxiv.org/abs/2605.08382", "Combines static analysis with prompt optimization for safer AI-written code."],
    ["Measuring prompt-level overfitting (October 2026)", "https://arxiv.org/abs/2610.12601", "Supports unseen test data and repeated runs."],
    ["Are My Optimized Prompts Compromised? (2026)", "https://arxiv.org/abs/2510.14381", "Shows that tampered feedback is a real attack on prompt optimizers."]
  ]
};
