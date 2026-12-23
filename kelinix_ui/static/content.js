"use strict";
// Fixed text for the pages. Nothing here is a scan result.
window.KELINIX_CONTENT = {
  svg: "http://www.w3.org/2000/svg",
  agents: { coordinator: "Coordinator", mapper: "Project mapper", cloud_cost: "Cloud cost", precautions: "Precautions",
    code_efficiency: "Code efficiency", token_optimizer: "Tokens", code_optimizer: "Repeated work", prompt_optimizer: "Prompt text", security: "Security", connector: "Connector",
    critic: "Second check", fix_planner: "Fix planner", change_checker: "Change checker", person: "A person" },
  runSteps: [
    "Kelinix reads the files and notes what it skipped.",
    "The coordinator picks the agents this project needs: cloud cost, code, prompts, precautions, security.",
    "Agents raise candidate issues and can ask each other for more, for example to join a Terraform file to a Python file.",
    "A second check tries to disprove each candidate.",
    "Small fixes are drafted and tested on a copy in memory.",
    "You judge the issues and approve or reject each fix."
  ],
  // Short text for each kind of mistake, from docs/RESEARCH.md and knowledge.json. Ids must match knowledge.json.
  mistakes: {
    no_log_retention: { why: "CloudWatch keeps logs forever unless someone sets a retention period.",
      grows: "Each month's logs are added to all earlier months, so storage cost rises even when traffic does not. Taking logs in is charged separately and is often the larger part.",
      sources: [["Working with log groups and log streams", "https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html"], ["Amazon CloudWatch pricing", "https://aws.amazon.com/cloudwatch/pricing/"]] },
    no_lifecycle: { why: "Cleanup is a separate setting, and leftover upload parts or old versions are easy to miss.",
      grows: "Old objects, old versions and unfinished upload parts can stay until something deletes them.",
      sources: [["Lifecycle configuration to delete incomplete multipart uploads", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpu-abort-incomplete-mpu-lifecycle-config.html"]] },
    idle_compute: { why: "Test environments and one-off machines are left on because no one owns shutting them down.",
      grows: "Hourly charges continue around the clock, whether or not any work is done.",
      sources: [["Cost Optimization Hub", "https://docs.aws.amazon.com/cost-management/latest/userguide/cost-optimization-hub.html"]] },
    oversized_compute: { why: "Sizes are guessed early, padded for safety and never revisited.",
      grows: "The unused share is paid for every hour. Files alone cannot prove a machine is too big. That needs usage data.",
      sources: [["Cost Optimization Hub", "https://docs.aws.amazon.com/cost-management/latest/userguide/cost-optimization-hub.html"]] },
    no_autotermination: { why: "The inactivity setting is left out or set to zero in infrastructure code.",
      grows: "An unused cluster can keep charging for Databricks and for the machines under it until someone stops it.",
      sources: [["Databricks compute configuration reference", "https://docs.databricks.com/aws/en/compute/configure"]] },
    nat_traffic: { why: "Private networks send all outgoing traffic through the gateway, including traffic a VPC endpoint could carry.",
      grows: "The hourly charge runs even when idle, and every GB that passes through adds more.",
      sources: [["Amazon VPC pricing", "https://aws.amazon.com/vpc/pricing/"]] },
    orphaned_storage: { why: "Deleting an instance does not always delete what was attached to it.",
      grows: "A volume is charged for its full size until it is released. An unused public address costs the same as one in use.",
      sources: [["Amazon EBS pricing", "https://aws.amazon.com/ebs/pricing/"], ["Amazon VPC pricing", "https://aws.amazon.com/vpc/pricing/"]] },
    older_storage_type: { why: "An older disk type stays in copied examples and long-lived templates.",
      grows: "gp2 has a higher price per GB than gp3 on the AWS price list, and the difference is charged every month.",
      sources: [["Amazon EBS pricing", "https://aws.amazon.com/ebs/pricing/"]] },
    history_growth: { why: "The simplest chat loop adds every message to one list and sends the list.",
      grows: "Each call pays again for everything said before, so input grows with the square of the conversation length.",
      sources: [["Effective context engineering for AI agents", "https://anthropic.com/engineering/effective-context-engineering-for-ai-agents"], ["Beyond Token Savings: context compression in LLM agents", "https://arxiv.org/abs/2609.32961"]] },
    uncached_prefix: { why: "Some providers need an explicit marker, and prompts work without it.",
      grows: "Every call pays full price for text the provider could have reused.",
      sources: [["Prompt caching (Claude API)", "https://platform.claude.com/docs/en/build-with-claude/prompt-caching"], ["Prompt caching (OpenAI API)", "https://developers.openai.com/api/docs/guides/prompt-caching"]] },
    verbose_payload: { why: "Code written for people to read is reused to build prompts.",
      grows: "The extra characters are paid for on every call.",
      sources: [["Latency optimization (OpenAI API)", "https://developers.openai.com/api/docs/guides/latency-optimization"]] },
    repeated_model_call: { why: "A call is placed inside a loop although nothing in it changes.",
      grows: "Cost is multiplied by the number of rounds.",
      sources: [["Latency optimization (OpenAI API)", "https://developers.openai.com/api/docs/guides/latency-optimization"]] },
    no_token_log: { why: "Replies carry token counts, but nothing forces code to keep them.",
      grows: "A costly feature or a sudden jump stays hidden until the invoice.",
      sources: [] },
    unbounded_input: { why: "It works on small test files.",
      grows: "One large file can cost as much as many normal ones.",
      sources: [["Latency optimization (OpenAI API)", "https://developers.openai.com/api/docs/guides/latency-optimization"]] },
    list_lookup: { why: "It is fast with test data.",
      grows: "Work grows with the two sizes multiplied. In Lambda and on clusters, time is money.",
      sources: [] },
    client_setup: { why: "Examples often create the client next to where it is used.",
      grows: "Setup time is added to each run, and Lambda bills run time.",
      sources: [["Best practices for AWS Lambda functions", "https://docs.aws.amazon.com/lambda/latest/dg/best-practices.html"]] },
    repeated_read: { why: "A small helper hides the file access.",
      grows: "Usually a small cost for each call. It matters most in busy loops.",
      sources: [["Best practices for AWS Lambda functions", "https://docs.aws.amazon.com/lambda/latest/dg/best-practices.html"]] },
    row_loop: { why: "It mirrors how people describe the task.",
      grows: "Run time grows with every row, and larger machines are bought to make up for it.",
      sources: [["pandas user guide: iteration", "https://pandas.pydata.org/docs/user_guide/basics.html"]] },
    recursive_trigger: { why: "Output is written to the same bucket, queue or topic that starts the function.",
      grows: "Each run starts more runs. AWS stops some loops after about 16 runs, but it does not see loops that pass through other services, such as DynamoDB.",
      sources: [["Lambda recursive loop detection", "https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html"]] },
    unbounded_scaling: { why: "The maximum is omitted or set very high to avoid throttling.",
      grows: "A spike, a bug or abuse multiplies the hourly charge until someone steps in.",
      sources: [] },
    unbounded_retry: { why: "A retry loop is added to make things more reliable, without a point where it stops.",
      grows: "One lasting failure becomes a stream of paid calls. It multiplies when several layers retry.",
      sources: [] },
    call_in_loop: { why: "Calling once per item is simplest to write, and small test data hides the cost.",
      grows: "Requests and waiting time grow with the number of items. One call for many items would grow far more slowly.",
      sources: [] },
    no_timeout: { why: "Library defaults are assumed to be safe.",
      grows: "One stuck service keeps paid compute waiting, and callers may retry on top.",
      sources: [] },
    llm_no_output_cap: { why: "The limit is optional in some APIs or left at a high value.",
      grows: "Output costs five times as much as input on the example price list, so long answers lead the cost.",
      sources: [["Claude API pricing", "https://platform.claude.com/docs/en/about-claude/pricing"], ["OWASP LLM10:2025 Unbounded Consumption", "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"]] },
    llm_unbounded_loop: { why: "The loop relies on the model deciding that it has finished.",
      grows: "If each step sends the whole history again, input grows roughly with the square of the number of steps.",
      sources: [["OWASP LLM10:2025 Unbounded Consumption", "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"], ["Claude API pricing", "https://platform.claude.com/docs/en/about-claude/pricing"]] },
    prompt_bloat: { why: "Instructions and examples are added but rarely removed.",
      grows: "Every call pays again for the same text, unless caching applies.",
      sources: [["Claude API pricing", "https://platform.claude.com/docs/en/about-claude/pricing"]] },
    no_budget_alert: { why: "Billing is seen as someone else's job until the first surprise.",
      grows: "A mistake can run until the invoice arrives. That happened to Troy Hunt in 2022.",
      sources: [["How I Got Pwned by My Cloud Costs (Troy Hunt)", "https://www.troyhunt.com/how-i-got-pwned-by-my-cloud-costs/"], ["Managing your costs with AWS Budgets", "https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html"]] }
  },
  precautionSources: {
    budget_alert: [["Managing your costs with AWS Budgets", "https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html"], ["Databricks budgets", "https://docs.databricks.com/aws/en/admin/account-settings/budgets"]],
    budget_action: [["Managing your costs with AWS Budgets", "https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html"], ["Databricks budgets", "https://docs.databricks.com/aws/en/admin/account-settings/budgets"]],
    anomaly_detection: [["Getting started with AWS Cost Anomaly Detection", "https://docs.aws.amazon.com/cost-management/latest/userguide/getting-started-ad.html"]],
    log_retention: [["Working with log groups and log streams", "https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html"], ["Amazon CloudWatch pricing", "https://aws.amazon.com/cloudwatch/pricing/"]],
    storage_lifecycle: [["Lifecycle configuration to delete incomplete multipart uploads", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpu-abort-incomplete-mpu-lifecycle-config.html"]],
    autoscaling_max: [["Databricks compute configuration reference", "https://docs.databricks.com/aws/en/compute/configure"]],
    recursion_guard: [["Lambda recursive loop detection", "https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html"]],
    autotermination: [["Databricks compute configuration reference", "https://docs.databricks.com/aws/en/compute/configure"]],
    tagging: [["Databricks budgets", "https://docs.databricks.com/aws/en/admin/account-settings/budgets"]],
    llm_output_cap: [["Claude API pricing", "https://platform.claude.com/docs/en/about-claude/pricing"], ["OWASP LLM10:2025 Unbounded Consumption", "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"]],
    llm_loop_cap: [["OWASP LLM10:2025 Unbounded Consumption", "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"]],
    request_timeout: [["OWASP LLM10:2025 Unbounded Consumption", "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"]]
  },
  tokenLayers: [
  {
    "name": "Make fewer calls",
    "state": "part",
    "today": "Finds the same call repeated in a loop, and one call per item.",
    "next": "Reuse stored answers. Join small jobs into one call.",
    "evidence": "A vendor guide advises fewer requests, and ordinary code where the answer is known.",
    "sources": [
      [
        "OpenAI guide",
        "https://developers.openai.com/api/docs/guides/latency-optimization"
      ]
    ],
    "trade_off": "Stored answers can be out of date.",
    "rules": [
      "TOKEN-SAME-CALL"
    ]
  },
  {
    "name": "Tidy the instructions",
    "state": "built",
    "today": "Finds repeated and filler text and drafts a shorter version that keeps every rule, number and quote.",
    "next": "Stronger, model-based compression with a quality test.",
    "evidence": "One study found that the compression methods it tested raised made-up answers. Kelinix removes only repeats and filler.",
    "sources": [
      [
        "Prompt compression study (2025)",
        "https://arxiv.org/abs/2505.00019"
      ]
    ],
    "trade_off": "Shorter wording can change answers. Savings on short prompts are small.",
    "rules": [
      "PROMPT-DUPLICATE",
      "PROMPT-FILLER"
    ]
  },
  {
    "name": "Trim the history",
    "state": "part",
    "today": "Finds conversations that are sent again in full and shows the what-if cost.",
    "next": "Drafts for trimming or summaries, with a test of task success.",
    "evidence": "In one large study, policies using about a third of the tokens took 20 to 80% longer. Similar scores hid different solved tasks.",
    "sources": [
      [
        "Compression study (Sept 2026)",
        "https://arxiv.org/abs/2609.32961"
      ]
    ],
    "trade_off": "The model forgets what is removed.",
    "rules": [
      "TOKEN-HISTORY-GROWS"
    ]
  },
  {
    "name": "Send only what is needed",
    "state": "part",
    "today": "Finds extra layout in JSON and whole files sent without a size check. Drafts the JSON fix.",
    "next": "Pick the most useful passages, and check that answers stay right.",
    "evidence": "A vendor guide advises filtering and trimming context.",
    "sources": [
      [
        "OpenAI guide",
        "https://developers.openai.com/api/docs/guides/latency-optimization"
      ]
    ],
    "trade_off": "The part left out may hold the answer.",
    "rules": [
      "TOKEN-JSON-INDENT",
      "TOKEN-WHOLE-INPUT"
    ]
  },
  {
    "name": "Reuse fixed text",
    "state": "part",
    "today": "Finds long fixed instructions without a marker (Claude) and changing text placed first. Drafts the marker.",
    "next": "Cache the history too, and read real hit rates.",
    "evidence": "Reads cost a tenth of input or less, and a write costs 1.25 times. Any change before the marker loses the match.",
    "sources": [
      [
        "Claude docs",
        "https://platform.claude.com/docs/en/build-with-claude/prompt-caching"
      ],
      [
        "OpenAI docs",
        "https://developers.openai.com/api/docs/guides/prompt-caching"
      ]
    ],
    "trade_off": "Rare calls cost more, not less. Short prompts are not cached.",
    "rules": [
      "TOKEN-CACHE-NOT-SET",
      "PROMPT-CACHE-ORDER"
    ]
  },
  {
    "name": "Limit the answer",
    "state": "part",
    "today": "Finds calls with no output limit and loops that only the model can end. Drafts both.",
    "next": "Shorter answer formats and thinking settings.",
    "evidence": "Output costs five times input on the price list used here.",
    "sources": [
      [
        "Claude prices",
        "https://platform.claude.com/docs/en/about-claude/pricing"
      ]
    ],
    "trade_off": "Long answers are cut off.",
    "rules": [
      "COST-LLM-NO-OUTPUT-CAP",
      "COST-LLM-UNBOUNDED-LOOP"
    ]
  },
  {
    "name": "Use a smaller model where it is enough",
    "state": "planned",
    "today": "Only a what-if you set yourself.",
    "next": "Test which calls a smaller model answers well, then route them.",
    "evidence": "The authors of one router report cutting cost by more than half in some cases without losing quality.",
    "sources": [
      [
        "RouteLLM (2024)",
        "https://arxiv.org/abs/2406.18665"
      ]
    ],
    "trade_off": "Wrong routing gives worse answers.",
    "rules": []
  },
  {
    "name": "Run work that can wait in batches",
    "state": "planned",
    "today": "Only a what-if you set yourself.",
    "next": "Find jobs that nobody waits for.",
    "evidence": "Batch requests are half price on the price list used here.",
    "sources": [
      [
        "Claude prices",
        "https://platform.claude.com/docs/en/about-claude/pricing"
      ]
    ],
    "trade_off": "Results can take up to a day.",
    "rules": []
  },
  {
    "name": "Measure",
    "state": "part",
    "today": "Finds projects that never read token counts.",
    "next": "Read usage logs and compare them with the plan.",
    "evidence": "In a study of four agents, only 24.4% of comparisons kept success while cutting total cost. Measure cost and success together.",
    "sources": [
      [
        "Agent cost study (Oct 2026)",
        "https://arxiv.org/abs/2610.11602"
      ]
    ],
    "trade_off": "A little logging. Do not log prompt text.",
    "rules": [
      "TOKEN-NO-USAGE-LOG"
    ]
  }
],
  codeLayers: [
  {
    "name": "Fewer remote calls",
    "state": "built",
    "today": "Finds one call per item, and names the batch call when one exists.",
    "next": "Follow calls through other files.",
    "evidence": "Batch limits come from background knowledge, not from pages opened for this project.",
    "sources": [],
    "trade_off": "Batch replies can fail in part.",
    "rules": [
      "PERF-CALL-IN-LOOP"
    ]
  },
  {
    "name": "Set up once",
    "state": "built",
    "today": "Finds clients created in a loop or inside a Lambda handler.",
    "next": "Drafts that move the setup.",
    "evidence": "AWS advises setting up clients outside the handler, because it cuts billed run time.",
    "sources": [
      [
        "AWS Lambda guide",
        "https://docs.aws.amazon.com/lambda/latest/dg/best-practices.html"
      ]
    ],
    "trade_off": "Do not keep one user's data in a shared client.",
    "rules": [
      "PERF-CLIENT-PER-CALL"
    ]
  },
  {
    "name": "Limits and timeouts",
    "state": "built",
    "today": "Finds endless retries and web calls without a time limit. Drafts both.",
    "next": "Follow retry libraries.",
    "evidence": "Each try costs compute time and calls. This is reasoning, not a measured saving.",
    "sources": [],
    "trade_off": "A limit turns a silent hang into an error.",
    "rules": [
      "REL-UNBOUNDED-RETRY",
      "REL-NO-TIMEOUT"
    ]
  },
  {
    "name": "Better lookups",
    "state": "built",
    "today": "Finds lists searched inside loops.",
    "next": "Drafts, once item types are known.",
    "evidence": "Measured here: 2 times faster for 10 items and about 90 times for 1,000. Run eval/bench_optimizations.py on your computer.",
    "sources": [],
    "trade_off": "Items must be hashable.",
    "rules": [
      "PERF-LIST-LOOKUP"
    ]
  },
  {
    "name": "Keep results",
    "state": "built",
    "today": "Finds the same fixed file read again and again. Drafts the change.",
    "next": "Repeated queries and calculations.",
    "evidence": "Measured here: about 0.02 ms saved for each read of a small local file. That is tiny.",
    "sources": [],
    "trade_off": "Changes to the file are not noticed until restart.",
    "rules": [
      "PERF-REPEATED-READ"
    ]
  },
  {
    "name": "Whole columns, not rows",
    "state": "built",
    "today": "Finds pandas tables worked through with iterrows.",
    "next": "Spark patterns, such as pulling all rows to one machine.",
    "evidence": "The pandas guide calls row by row work slow and says itertuples is a lot faster.",
    "sources": [
      [
        "pandas guide",
        "https://pandas.pydata.org/docs/user_guide/basics.html"
      ]
    ],
    "trade_off": "Results need testing.",
    "rules": [
      "PERF-ROW-LOOP"
    ]
  },
  {
    "name": "Do independent work at the same time",
    "state": "planned",
    "today": "Nothing.",
    "next": "Find waits that do not depend on each other.",
    "evidence": "A vendor guide advises running independent lookups together.",
    "sources": [
      [
        "OpenAI guide",
        "https://developers.openai.com/api/docs/guides/latency-optimization"
      ]
    ],
    "trade_off": "Can hit rate limits.",
    "rules": []
  },
  {
    "name": "Profile real runs",
    "state": "planned",
    "today": "Nothing. Kelinix never runs project code.",
    "next": "Read a profile you made, and rank issues by real time.",
    "evidence": "No evidence yet that these patterns matter in your project.",
    "sources": [],
    "trade_off": "Needs a realistic test.",
    "rules": []
  }
],
  journey: [
    { name: "Authorize", state: "part",
      today: "Only folders listed in projects.json can be opened. Each needs a name and date for who allowed it. Kelinix does not check that this is true.",
      next: "Signed permission with an expiry date, and read-only access to a repository." },
    { name: "Take inventory", state: "built",
      today: "Counts files, languages, manifests, workflows and Python imports. Lists everything it skipped.",
      next: "Real cloud accounts and running services." },
    { name: "Coordinate the agents", state: "built",
      today: "A coordinator picks fixed programs to run, passes requests between them, logs each step and stops at set limits. No AI model is used.",
      next: "Optional AI agents for the parts fixed rules cannot judge, under the same limits." },
    { name: "Find costly mistakes", state: "part",
      today: "Fixed checks for Terraform (mostly AWS and Databricks), Python and prompt files, including links between them.",
      next: "More clouds and languages, with accuracy measured on real projects." },
    { name: "Find security issues", state: "part",
      today: "Ten fixed rules, mostly for Python. Results are pattern matches, not proven problems.",
      next: "Established open-source scanners alongside these rules, and a known-vulnerability lookup." },
    { name: "Check each candidate", state: "part",
      today: "A second check looks for evidence against each candidate in the same files. It cannot see how the project runs.",
      next: "Evidence from real usage, with the owner's permission." },
    { name: "Work out what it could cost", state: "part",
      today: "What-ifs from the files, list prices and assumptions you can change.",
      next: "Reading real bills and usage, so estimates can be compared with facts." },
    { name: "Check precautions", state: "part",
      today: "Looks for budgets, retention, limits and timeouts in the files. It cannot see settings made elsewhere.",
      next: "A read-only check of the cloud account itself." },
    { name: "Suggest a fix", state: "part",
      today: "Written advice for every issue, and small drafts from fixed templates for some of them.",
      next: "More templates. Later, optional AI drafts that pass the same checks." },
    { name: "Save tokens", state: "part",
      today: "Finds repeated history, uncached instructions, repeated calls and more, and works out a what-if for each layer. Counts are estimates.",
      next: "Real token counts, smaller models and batches, each with a quality test." },
    { name: "Speed up code", state: "part",
      today: "Finds repeated setup, reads, remote calls and slow lookups in Python.",
      next: "Real profiles, other languages and work done at the same time." },
    { name: "Clean up prompt text", state: "built",
      today: "Finds repeated lines, filler and changing text that blocks caching, and drafts a shorter version.",
      next: "Longer and more complex prompts." },
    { name: "Verify", state: "part",
      today: "Checks a copy in memory with the change applied. No project code runs.",
      next: "The project's own tests, run in a sealed environment. Nothing like this exists yet." },
    { name: "Human decision", state: "built",
      today: "A person verifies or rejects each issue, and approves or rejects each exact change. The name they enter is not verified.",
      next: "Sign-in, signed records and a second reviewer for risky changes." },
    { name: "Release and roll back", state: "planned",
      today: "Nothing. Kelinix can save a patched copy. The customer applies it in their own process.",
      next: "A draft pull request at most. Releasing and rolling back stay with the customer." },
    { name: "Monitor", state: "planned",
      today: "Nothing. Kelinix looks once, when you ask.",
      next: "Repeat runs that show what is new, fixed or back again, and spending alerts." },
    { name: "Improve prompts", state: "planned",
      today: "Nothing beyond the text cleanup above. No AI model is used, so the quality of answers is not measured.",
      next: "Test prompt versions against a model on checked examples, with a person approving each version." }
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
    today: [
      { name: "Clean up the text", state: "built", text: "Finds repeated instructions, filler and changing text placed before fixed text. Drafts a shorter version that a person approves. Meaning and answer quality are not tested." },
      { name: "Work out the cost", state: "part", text: "A what-if from an estimated token count, list prices and your assumptions." },
      { name: "Measure quality with a model", state: "planned", text: "Nothing today. Kelinix does not call any model, so it cannot say whether a shorter prompt works as well." },
      { name: "Search for better wording", state: "planned", text: "Nothing today. It needs checked examples and quality measurement first." }
    ],
    steps: [
      { title: "Choose one job and one measure", text: "For example: summarize a document without leaving out a required fact." },
      { title: "Collect checked examples", text: "People label them. Split by project into three sets: improve, choose and final test." },
      { title: "Record the starting point", text: "Measure today's prompt first. If a new one is not better, do not use it." },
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
  tools: [
    { name: "Infracost", url: "https://www.infracost.io/docs/", does: "Estimates cost from infrastructure code and checks cost policies before deploy.", overlap: "Very high for Terraform, and more mature than Kelinix." },
    { name: "AWS Cost Optimization Hub", url: "https://docs.aws.amazon.com/cost-management/latest/userguide/cost-optimization-hub.html", does: "Recommends removing or resizing resources that already run in your account.", overlap: "High. It has usage evidence that Kelinix lacks." },
    { name: "Checkov", url: "https://www.checkov.io/1.Welcome/What%20is%20Checkov.html", does: "Checks infrastructure code for security and compliance problems.", overlap: "High for Terraform security, with far more rules." }
  ],
  sources: [
    ["Flexera: 2026 cloud survey (press release)", "https://www.flexera.com/about-us/press-center/flexera-finds-cloud-value-is-rising-while-ai-waste-grows", "People surveyed put waste at 29% of cloud spend. A self-report from a company that sells cost tools."],
    ["Troy Hunt: How I got pwned by my cloud costs (2022)", "https://www.troyhunt.com/how-i-got-pwned-by-my-cloud-costs/", "A first-hand account of a cost that grew for about a month before the invoice showed it."],
    ["AWS: managing costs with AWS Budgets", "https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html", "Shows that budget data arrives hours late. Shaped the limits on the Precautions page."],
    ["OWASP: unbounded consumption", "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/", "Describes how paid AI services can be driven into heavy cost."],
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
