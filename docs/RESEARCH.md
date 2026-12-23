# Research behind Kelinix

Collected 22 December 2026. Pages were read through a web reader that returns extracts, so no source is claimed as read in full. Sources 19 to 29 were added on 23 December 2026 (UTC). Statements marked *(reasoning)* have no source behind them. Vendor surveys are self-interested: Flexera sells cost-management software and Atlassian sells developer tools.

## What goes wrong

Flexera's 2026 survey of more than 750 cloud decision-makers and users puts wasted cloud spend at 29%, the first rise in five years, and its headline links waste to AI [1]. This is what respondents estimate, not audited billing. The release wording is loose; we read 29% as the wasted share, as trade-press headlines do. It does not define "waste", so do not apply 29% to a particular project.

The mistakes Kelinix looks for fall into four groups:

- **Left running:** idle or oversized compute, clusters that never stop, NAT gateways, unattached volumes and idle addresses. AWS's own recommendation service covers idle deletion and rightsizing, which shows these are recognized problems [2].
- **Never cleaned up:** logs without a retention period, unfinished uploads, old object versions and snapshots.
- **No upper limit:** functions that trigger themselves, uncapped scaling or retries, and model or agent loops. OWASP describes "denial of wallet", where pay-per-use AI services are driven into heavy cost [3].
- **More work than needed:** one remote call per item, missing timeouts, long repeated prompts and long outputs *(reasoning)*.

We found no source that ranks these mistakes by how often they occur or how much each costs.

## Where time goes

Atlassian surveyed 3,500 developers and managers in six countries in 2025. Half of developers reported losing at least 10 hours a week, and 90% at least 6. Finding information, adapting to new technology and switching between tools were leading causes. Coding took 16% of their time [4]. These are self-reports.

Design consequence *(reasoning)*: a finding should carry its location, evidence, cost logic and next step together, so the reader does not have to search elsewhere. Whether Kelinix saves time has not been measured.

## How a neglected issue becomes a bill

| Issue | Documented behavior | Worked example at list price |
|---|---|---|
| Logs without retention | Kept indefinitely by default [5]; $0.50/GB in, $0.03/GB-month stored [6] | 10 GB a day adds about $152 a month in ingestion. Stored logs reach about $110 a month after a year and keep rising |
| Idle NAT gateway | $0.045 an hour plus $0.045/GB [7] | About $33 a month before any traffic |
| Unused public IPv4 | $0.005 an hour, idle or in use [7] | About $3.65 a month each |
| Unattached 500 GB gp3 volume | Billed on provisioned size until released [8] | $40 a month |
| Agent resending its history | $2 input, $10 output per million tokens on the illustrative model [9] | 50 steps adding 2,000 tokens each send 2.55 million input tokens, about $5.10 a run, against $0.20 if each token were sent once |

A month is taken as 730 hours. The log example treats stored size as equal to ingested size, which may overstate storage. Free tiers are ignored.

There are three cost shapes, and Kelinix should not mix them: **flat** (an idle gateway), **accumulating** (logs) and **runaway** (loops). The log example also shows that the obvious fix is not always the main saving: retention limits storage, but ingestion was the larger charge in the first year.

S3 lifecycle rules can remove unfinished multipart uploads after a set number of days [10]. The extract did not state how leftover parts are billed.

## Incidents

**Troy Hunt, Pwned Passwords (Azure, December 2021 to January 2022).** Files grew past a 15 GB cache limit, so Cloudflare stopped caching them and downloads hit his storage account directly. He reported more than AU$11,000 above normal. The spike began around 20 December, but he reviewed the invoice about 20 January. He then blocked the traffic and added a daily egress alert and budget alerts [11]. The trigger was an ordinary size change crossing a limit, not an obviously faulty line of code. Kelinix would probably not have caught it.

This is the only incident we verified from a first-hand account. An attempt to open a well-known Firebase and Cloud Run account failed, so its figures are left out.

## Precautions and their limits

| Precaution | Helps with | Limit |
|---|---|---|
| AWS Budgets | Alerts on actual or forecast spend | Standard budgets update up to three times a day, typically 8-12 hours apart; spending can pass the threshold first. AI cost budgets update within minutes and can block new Bedrock requests [12] |
| Budget actions | Can deny new resources through IAM [12] | Do not assume this stops what is already running *(reasoning)* |
| Cost Anomaly Detection | Alerts on unusual spend, possibly within 24 hours of setup [13] | Described as alerting; its regular delay was not confirmed |
| Lambda loop detection | On by default; stops a chain after about 16 invocations | Needs minimum SDK versions; misses loops involving other services such as DynamoDB [14] |
| Log retention | Stops storage charges on expired events | Deletion typically takes up to 72 hours [5]; ingestion still bills |
| Databricks auto termination | Stops compute after a period without commands [15] | The default for code-created clusters was not confirmed |
| Databricks budgets | Alerts at list price, optionally by tag | Emails can lag 24 hours; blocking is only for Unity Gateway budgets and is approximate [16] |
| Rate limits, quotas, timeouts | Listed by OWASP for LLM applications [3] | Output caps are not listed by name in the extract |

Concurrency caps, dead-letter queues, retry limits and provider spend limits are sensible, but their documentation was not opened. Caps limit the *rate* or *size* of a mistake, not necessarily the total.

**Order of defense** *(reasoning)*: first a hard limit in the design, then automatic cleanup, then an alert. An alert alone is the weakest, because it needs late data and an available person.

**Prompt cost.** On the Claude price list, a five-minute cache write costs 1.25 times normal input and a cache read costs 0.05 to 0.1 times, depending on the model. Batch processing is half price [9]. Caching therefore pays off from the first reuse within the window, but costs more if the prompt is never reused. Output costs five times input, so shortening answers can matter more than shortening prompts. A shorter prompt can also reduce quality; Kelinix cannot judge that without an evaluation.

## Existing tools and overlap

| Tool | Documented role | Timing and access | Overlap |
|---|---|---|---|
| Infracost [17] | Cost estimates and policy checks for infrastructure code; can offer fixes | Before deploy; free API key | **Very high** for Terraform, and more mature |
| Cost Optimization Hub, using Compute Optimizer [2] | Idle, rightsizing and commitment recommendations | After deploy; AWS account | High, with account evidence Kelinix lacks |
| Checkov [18] | Static security and compliance checks, over 750 policies | Works on code files | High for Terraform security; page does not mention cost |

Trusted Advisor, tfsec, OpenCost/Kubecost and Cloud Custodian also overlap in places, but their pages were not opened. `knowledge.json` describes them from background knowledge and says so.

Teams that need only Terraform costs or security should start with these established tools. Kelinix combines infrastructure, Python and prompt files in one offline review. We did not establish that this combination is unique, or that it finds more.

## Token optimization

Added by the lead session on 23 December 2026 (UTC). "Extract" means only a search result or abstract was read.

| Layer | What the evidence says | Trade-off |
|---|---|---|
| Fewer calls | A vendor guide advises fewer requests, and ordinary code where the answer is known [19] | Stored answers go stale |
| Tidy instructions | One study found the compression methods it tested increased made-up answers (extract) [20] | Shorter wording can change answers |
| Trim history | In about 35,000 agent runs, policies using a third of the tokens took 20 to 80% longer on one benchmark, and similar scores hid different solved tasks (abstract) [21] | The model forgets what is removed |
| Reuse fixed text | Claude: reads cost 0.1 times input or less, a five-minute write 1.25 times, minimum 512 to 4,096 tokens by model [22]. OpenAI: 1,024 tokens for recent models, and the start of the prompt must match exactly [23] | Rare calls cost more |
| Limit output | Output costs five times input on the price list used here [9] | Answers are cut off |
| Smaller model | One router's authors report cost cut by more than half in some cases without losing quality (abstract) [24] | Wrong routing gives worse answers |
| Batches | Half price on the price list used here [9] | Up to a day's wait |
| Measure | In a study of four agents on a security task, 24.4% of matched comparisons kept success and lowered total cost (abstract) [25] | A little logging |

**Main lesson:** fewer tokens do not guarantee lower cost, faster work or equal answers. Kelinix therefore shows a what-if, never a saving, and says that quality was not tested.

**History grows fast.** If each call adds 500 tokens and all of it is sent again, 20 calls resend 95,000 tokens and 50 calls resend 612,500. That is arithmetic, not a measurement.

## Code optimization

| Pattern | Evidence |
|---|---|
| One remote call per item | A study of web applications lists 34 database-access patterns that hurt performance (extract) [26]. Batch limits come from background knowledge |
| Client set up for every call | AWS advises setup outside the handler, because it cuts billed run time [27] |
| Row-by-row tables | The pandas guide calls iteration generally slow, and `itertuples` a lot faster than `iterrows` [28] |
| List searched in a loop | Measured in the build environment: 2.4 times slower than a set for 10 items, about 90 times for 1,000 |
| Same file read again | Measured: about 0.02 ms saved for each read of a small file. Tiny |

Adding text with `+=` in a loop is often listed as a mistake. We left it out, because the advice we found was anecdotal and one study says advice about Python idioms is often contradictory (extract) [29].

Run `eval/bench_optimizations.py` to repeat the measurements on your computer.

## Evidence vs hypotheses vs unknowns

**Evidence:** the documented defaults, prices, delays and exclusions cited above, plus one first-hand incident.

**Hypotheses to test:** reviewing three file types together finds useful problems; showing cost logic beside evidence speeds up decisions; precaution checks prevent incidents.

**Unknown:** Kelinix's precision and recall on real projects; how common each mistake is; actual savings. Static files cannot show utilization, traffic or discounts. Idle and oversized findings must therefore stay *candidates* until checked against real usage, and every dollar figure needs its assumptions shown.

Prices for S3, Lambda, EC2, RDS, SQS and Databricks in `pricing.json` were **not** confirmed and are marked `assumed`.

## Sources

All were read in part on 22 December 2026. Documentation and price pages are undated.

1. Flexera press release, 18 March 2026. https://www.flexera.com/about-us/press-center/flexera-finds-cloud-value-is-rising-while-ai-waste-grows
2. AWS, Cost Optimization Hub. https://docs.aws.amazon.com/cost-management/latest/userguide/cost-optimization-hub.html
3. OWASP, LLM10:2025 Unbounded Consumption. https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/
4. Atlassian, developer experience report, 9 July 2025. https://www.atlassian.com/blog/developer/developer-experience-report-2025
5. AWS, log groups and streams. https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html
6. AWS, CloudWatch pricing. https://aws.amazon.com/cloudwatch/pricing/
7. AWS, VPC pricing (NAT example is US East, Ohio). https://aws.amazon.com/vpc/pricing/
8. AWS, EBS pricing (example region not named). https://aws.amazon.com/ebs/pricing/
9. Anthropic, Claude pricing. https://platform.claude.com/docs/en/about-claude/pricing
10. AWS, incomplete multipart uploads. https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpu-abort-incomplete-mpu-lifecycle-config.html
11. Troy Hunt, 24 January 2022. https://www.troyhunt.com/how-i-got-pwned-by-my-cloud-costs/
12. AWS, Budgets. https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html
13. AWS, Cost Anomaly Detection. https://docs.aws.amazon.com/cost-management/latest/userguide/getting-started-ad.html
14. AWS, Lambda recursive loop detection. https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html
15. Databricks, compute configuration. https://docs.databricks.com/aws/en/compute/configure
16. Databricks, budgets. https://docs.databricks.com/aws/en/admin/account-settings/budgets
17. Infracost documentation. https://www.infracost.io/docs/
18. Checkov, overview. https://www.checkov.io/1.Welcome/What%20is%20Checkov.html
19. OpenAI, latency optimization. https://developers.openai.com/api/docs/guides/latency-optimization
20. Empirical study on prompt compression, arXiv 2505.00019, 2025. https://arxiv.org/abs/2505.00019
21. Beyond Token Savings, arXiv 2609.32961, 26 September 2026. https://arxiv.org/abs/2609.32961
22. Anthropic, prompt caching. https://platform.claude.com/docs/en/build-with-claude/prompt-caching
23. OpenAI, prompt caching. https://developers.openai.com/api/docs/guides/prompt-caching
24. RouteLLM, arXiv 2406.18665, revised 23 February 2025. https://arxiv.org/abs/2406.18665
25. Where Do the Tokens Go?, arXiv 2610.11602, 8 October 2026. https://arxiv.org/abs/2610.11602
26. Database-access performance antipatterns. https://par.nsf.gov/servlets/purl/10277614
27. AWS, Lambda best practices. https://docs.aws.amazon.com/lambda/latest/dg/best-practices.html
28. pandas user guide. https://pandas.pydata.org/docs/user_guide/basics.html
29. Faster or Slower? Python idioms, arXiv 2301.12633. https://arxiv.org/abs/2301.12633
