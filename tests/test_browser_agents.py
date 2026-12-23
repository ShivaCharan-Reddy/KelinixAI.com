"""Clicks through the agent screens with real output from the sample cloud app.

The page tests are skipped unless Playwright and Chromium are already installed.
"""
import json
import re
import tempfile
import unittest
from pathlib import Path
from threading import Thread

from kelinix.intake import take_snapshot
from kelinix_ui.server import STATIC, LocalServer
from kelinix_ui.service import Service
from kelinix_ui.snapshot import build

try:
    from playwright.sync_api import Error, sync_playwright
except ImportError:
    sync_playwright = None

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "costly_app"
VIEWS = ("project", "activity", "issues", "costs", "precautions", "fixes", "findings", "changes",
         "accuracy", "coverage", "vision")


class ContentTests(unittest.TestCase):
    def test_page_text_covers_every_known_mistake_and_its_sources(self):
        text = (STATIC / "content.js").read_text(encoding="utf-8")
        data = json.loads((ROOT / "kelinix_agents" / "data" / "knowledge.json")
                          .read_text(encoding="utf-8"))
        for kind in data["mistakes"]:
            with self.subTest(mistake=kind["id"]):
                entry = re.search(rf"\n    {kind['id']}: \{{(.*?)\}}", text, re.S)
                self.assertIsNotNone(entry)
                for source in kind["source_ids"]:
                    self.assertIn(data["sources"][source]["url"], entry.group(1))


@unittest.skipIf(sync_playwright is None, "Playwright is not installed (optional)")
class AgentScreens(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = sync_playwright().start()
        cls.addClassCleanup(cls.driver.stop)
        try:
            cls.browser = cls.driver.chromium.launch()
        except Error as err:
            raise unittest.SkipTest("Chromium is not installed (optional)") from err
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.out = Path(holder.name).resolve() / "out"
        self.before = take_snapshot(SAMPLE).manifest
        self.service = Service(ROOT / "projects.json", self.out, ROOT / "eval" / "cases.json")
        self.server = LocalServer(self.service)
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(20000)
        self.problems, self.requests = [], []
        self.page.on("pageerror", lambda e: self.problems.append(str(e)))
        self.page.on("console", lambda m: m.type == "error" and self.problems.append(m.text))
        self.page.on("request", lambda r: self.requests.append(r.url))
        self.page.goto(self.server.url)
        self.page.get_by_label("Project", exact=True).select_option("sample-costly-app")
        self.click("Run the agents")
        self.heading("Deal with these first")

    def tearDown(self):
        self.assertEqual(self.problems, [])
        local = (f"http://127.0.0.1:{self.server.server_port}/", "blob:")
        self.assertEqual([u for u in self.requests if not u.startswith(local)], [])
        self.assertEqual(self.before, take_snapshot(SAMPLE).manifest, "the sample was changed")

    def click(self, name, role="button"):
        self.page.get_by_role(role, name=name, exact=True).click()

    def heading(self, name):
        self.page.get_by_role("heading", name=name, exact=True).first.wait_for()

    def view(self):
        state = self.service.state()
        return next(p for p in state["projects"] if p["id"] == "sample-costly-app")

    def open(self, name, heading=None):
        self.click(name, "link")
        self.heading(heading or name)
        self.assertEqual(self.page.evaluate("document.activeElement.tagName"), "H1")

    def test_first_issue_is_the_one_without_a_limit(self):
        first = self.page.locator(".first-list > li")
        self.assertLessEqual(first.count(), 5)
        self.assertIn("No limit found", first.first.inner_text())

    def test_log_shows_the_recorded_order_and_filters(self):
        run = self.view()["run"]
        self.open("How it was found")
        rows = self.page.locator(".log > li")
        self.assertEqual([int(x) for x in self.page.locator(".log .seq").all_inner_texts()],
                         [a["seq"] for a in run["activity"]])
        self.assertEqual(self.page.locator(".log .mark-request").count(),
                         sum(a["type"] == "request" for a in run["activity"]))
        self.page.get_by_label("Agent", exact=True).select_option("critic")
        expected = sum("critic" in (a["from"], a["to"]) for a in run["activity"])
        self.assertGreater(expected, 0)
        self.assertEqual(rows.count(), expected)

    def test_issue_joins_files_and_takes_a_verdict(self):
        run = self.view()["run"]
        loop = next(f for f in run["findings"] if f["rule"] == "LOOP-TRIGGER")
        self.open("Issues")
        page = self.page
        page.get_by_text(f"Showing {len(run['findings'])} of {len(run['findings'])}").wait_for()
        page.get_by_label("Title, file or resource").press_sequentially("loop-trigger")
        page.get_by_text(f"Showing 1 of {len(run['findings'])}").wait_for()
        proof = page.locator(".proof").inner_text()
        for path in {e["path"] for e in loop["evidence"]}:
            self.assertIn(path, proof)
        self.assertGreater(len({e["path"] for e in loop["evidence"]}), 1)
        self.click("Verify: it is a real issue")            # name and reason are empty
        self.assertEqual(self.view()["verdicts"], {})
        page.get_by_label("Your name").fill("Ann")
        page.get_by_label("Reason").fill("Same bucket <b>twice</b>")
        self.click("Verify: it is a real issue")
        page.get_by_text("by Ann: Same bucket <b>twice</b>").wait_for()
        self.assertEqual(page.evaluate("document.activeElement.id"), "detail-title")
        self.assertEqual(page.locator("main b b").count(), 0)
        self.assertEqual(page.locator(".detail > p .state").first.inner_text(), "Verified")

    def test_dismissed_issues_stay_visible_but_off_the_first_list(self):
        run = self.view()["run"]
        closed = [f for f in run["findings"] if f["status"] == "dismissed"]
        titles = self.page.locator(".first-list h3").all_inner_texts()
        still_open = {f["title"] for f in run["findings"] if f["status"] != "dismissed"}
        self.assertTrue(set(titles) <= still_open)
        self.open("Issues")
        self.page.get_by_label("Status").select_option("dismissed")
        self.page.get_by_text(f"Showing {len(closed)} of {len(run['findings'])}").wait_for()

    def test_chart_table_and_assumptions_agree_with_the_record(self):
        page, run = self.page, self.view()["run"]
        self.open("What it could cost")
        limited = [s for s in run["cost"]["series"] if not s["unbounded"] and sum(s["monthly"]) > 0]
        page.locator("svg.chart").wait_for()
        self.assertEqual(page.locator("svg.chart polyline").count(), min(4, len(limited)))
        shown = page.locator(".readout").inner_text()
        for series in run["cost"]["series"]:
            if series["unbounded"]:
                self.assertNotIn(series["title"], shown)
        page.get_by_label("Month to read").focus()
        page.keyboard.press("ArrowLeft")
        page.get_by_text("Added up by the end of month 11").wait_for()
        page.get_by_text("Show the same numbers as a table").click()
        self.assertEqual(page.get_by_role("table", name="What-if cost added up so far")
                         .locator("tbody tr").count(), 12)
        item = next(a for a in run["cost"]["assumptions"]
                    if any(x["key"] == a["key"] for f in run["findings"] if f["cost"]
                           and f["status"] != "dismissed" for x in f["cost"]["assumptions"]))
        box = page.locator(f"[id='a-{item['key']}']")
        box.fill(str(item["max"] * 10 + 1))
        self.click("Work it out again")                     # outside the range, so not sent
        self.assertEqual(self.view()["run"]["record_sha256"], run["record_sha256"])
        box.fill(str(item["max"]))
        self.click("Work it out again")
        page.get_by_text("The agents finished.").wait_for()
        now = {a["key"]: a["value"] for a in self.view()["run"]["cost"]["assumptions"]}
        self.assertEqual(now[item["key"]], item["max"])
        self.assertEqual(float(box.input_value()), item["max"])

    def test_every_precaution_shows_its_limit(self):
        self.open("Precautions")
        text = self.page.locator("main").inner_text()
        for item in self.view()["run"]["precautions"]:
            self.assertIn(item["name"], text)
            self.assertIn(item["limit"], text)

    def test_approve_a_fix_and_save_a_patched_copy(self):
        page = self.page
        self.open("Fixes")
        self.assertTrue(page.get_by_role("button", name="Create patched copy").is_disabled())
        page.locator(".finding-list button", has_text="Waiting for you").first.click()
        page.get_by_label("Your name").fill("Ann")
        page.get_by_label("Reason").fill("Reads well")
        self.click("Approve")                               # box not ticked, so nothing is sent
        self.assertEqual(self.view()["proposal_decisions"], {})
        page.get_by_label("I read the whole change").check()
        self.click("Approve")
        page.get_by_text("by Ann: Reads well").wait_for()
        self.click("Create patched copy")
        page.get_by_text("Saved in").wait_for()
        self.assertTrue(list(self.out.rglob("kelinix.patch")))

    def test_token_screen_reruns_with_changed_numbers(self):
        page = self.page
        page.get_by_label("Project", exact=True).select_option("sample-token-app")
        page.get_by_role("button", name="Run the agents", exact=True).click()
        page.get_by_role("heading", name="Deal with these first").wait_for()
        self.open("Tokens and code")
        page.get_by_text("This is a what-if.").wait_for()
        page.get_by_label("Calls that can wait up to a day").fill("100")
        page.get_by_role("button", name="Work it out again", exact=True).click()
        page.get_by_text("Set to 100% of calls.").wait_for()
        plan = self.service.runs["sample-token-app"]["token_plan"]
        step = next(s for s in plan["steps"] if s["id"] == "batch")
        self.assertLess(step["after"], step["before"])

    def test_blocked_fix_offers_only_rejection(self):
        # No sample fix is blocked, so mark one as blocked in the stored run.
        item = self.service.runs["sample-costly-app"]["proposals"][0]
        item["check"].update(outcome="blocked", blocking_reasons=["Adds a new problem"])
        self.page.reload()
        self.page.get_by_label("Project", exact=True).select_option("sample-costly-app")
        self.open("Fixes")
        self.page.locator(".finding-list button", has_text="Blocked by policy").click()
        self.page.get_by_text("Adds a new problem").wait_for()
        self.assertEqual(self.page.get_by_role("button", name="Approve", exact=True).count(), 0)
        self.assertEqual(self.page.get_by_role("button", name="Reject", exact=True).count(), 1)

    def test_hostile_text_is_shown_as_text_with_hidden_characters_visible(self):
        run = self.service.runs["sample-costly-app"]
        hostile = "<img src=x onerror=alert(1)>\u202e\u200b"
        run["findings"][0]["evidence"][0]["text"] = hostile
        run["proposals"][0]["diff"] += f"+{hostile}\n"
        run["activity"][0]["text"] = hostile
        page = self.page
        page.reload()
        page.get_by_label("Project", exact=True).select_option("sample-costly-app")
        title = run["findings"][0]["title"]
        for name in ("How it was found", "Issues", "Fixes"):
            self.open(name)
            if name != "How it was found":
                pick = title if name == "Issues" else run["proposals"][0]["title"]
                page.locator(".finding-list button", has_text=pick).first.click()
            page.get_by_text("<img src=x onerror=alert(1)>[U+202E][U+200B]").wait_for()
            self.assertEqual(page.locator("main img").count(), 0)

    def test_saved_demo_shows_results_but_takes_no_decisions(self):
        target = self.out.parent / "demo.html"
        build(ROOT / "projects.json", ROOT / "eval" / "cases.json", target)
        page = self.browser.new_page(viewport={"width": 360, "height": 740})
        self.addCleanup(page.close)
        page.on("pageerror", lambda e: self.problems.append(str(e)))
        page.on("console", lambda m: m.type == "error" and self.problems.append(m.text))
        page.goto(target.as_uri())
        self.assertTrue(page.get_by_role("button", name="Run the agents again").is_disabled())
        for name, words in (("Issues", "Verdicts are switched off"),
                            ("What it could cost", "Changing these is switched off"),
                            ("Fixes", "Decisions are switched off")):
            page.get_by_role("link", name=name, exact=True).click()
            page.locator("main").get_by_text(words).wait_for()
            self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 360)
        self.assertTrue(page.get_by_role("button", name="Create patched copy").is_disabled())

    def test_every_screen_fits_a_phone_and_labels_its_fields(self):
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        for name in VIEWS:
            page.evaluate("name => { location.hash = name; }", name)
            page.wait_for_function("name => document.querySelector('nav [aria-current]')"
                                   ".hash === '#' + name", arg=name)
            with self.subTest(view=name):
                self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 360)
                self.assertEqual(page.evaluate(
                    "[...document.querySelectorAll('main input, main select, main textarea')]"
                    ".filter(x => !x.labels.length && !x.getAttribute('aria-label')).length"), 0)
                self.assertEqual(page.evaluate(
                    "(() => { const ids = [...document.querySelectorAll('[id]')].map(x => x.id);"
                    " return ids.length - new Set(ids).size; })()"), 0)


if __name__ == "__main__":
    unittest.main()
