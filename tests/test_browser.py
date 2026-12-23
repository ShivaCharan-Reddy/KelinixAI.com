"""Clicks through the real page. Skipped unless Playwright and Chromium are already installed."""
import json
import tempfile
import unittest
from pathlib import Path
from threading import Thread

from kelinix.cli import cmd_scan
from kelinix_ui.server import LocalServer
from kelinix_ui.service import Service

try:
    from playwright.sync_api import Error, sync_playwright
except ImportError:
    sync_playwright = None

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipIf(sync_playwright is None, "Playwright is not installed (optional)")
class BrowserTests(unittest.TestCase):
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
        self.tmp = Path(holder.name).resolve()
        self.server = LocalServer(Service(ROOT / "projects.json", self.tmp / "out",
                                          ROOT / "eval" / "cases.json"))
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(8000)
        self.problems, self.requests = [], []
        self.page.on("pageerror", lambda e: self.problems.append(str(e)))
        self.page.on("console", lambda m: m.type == "error" and self.problems.append(m.text))
        self.page.on("request", lambda r: self.requests.append(r.url))

    def tearDown(self):
        self.assertEqual(self.problems, [])
        local = (f"http://127.0.0.1:{self.server.server_port}/", "file:", "blob:")
        outside = [u for u in self.requests if not u.startswith(local)]
        self.assertEqual(outside, [])

    def click(self, name, role="button"):
        self.page.get_by_role(role, name=name, exact=True).click()

    def heading(self, name):
        self.page.get_by_role("heading", name=name, exact=True).first.wait_for()

    def test_whole_journey(self):
        page = self.page
        page.goto(self.server.url)
        page.get_by_label("Project", exact=True).select_option("sample-web-app")
        self.heading("Sample web app")
        self.assertNotIn("token", page.url)
        self.click("Scan project")
        page.get_by_text("Scan finished. 8 candidate findings.").wait_for()
        self.click("Findings", "link")
        self.heading("Findings")
        self.assertEqual(page.evaluate("document.activeElement.tagName"), "H1")
        page.get_by_text("Showing 8 of 8").wait_for()
        page.get_by_label("Severity").select_option("medium")
        page.get_by_text("Showing 2 of 8").wait_for()
        page.get_by_label("Severity").select_option("")
        page.get_by_label("File, rule or title").press_sequentially("settings")
        page.get_by_text("Showing 2 of 8").wait_for()
        self.click("Draft a one-word fix")
        self.heading("Read the policy result")
        page.get_by_text("Ready for a person to review.").wait_for()
        page.get_by_label("Your name").fill("Ann")
        page.get_by_label("Reason").fill("Safe default")
        self.click("Approve")                       # box not ticked, so nothing is sent
        self.assertEqual(page.get_by_text("Approved by Ann").count(), 0)
        page.get_by_label("I read the whole change").check()
        self.click("Approve")
        page.get_by_text("by Ann: Safe default").wait_for()

    def test_blocked_change_offers_only_rejection(self):
        page = self.page
        page.goto(self.server.url)
        page.get_by_label("Project", exact=True).select_option("sample-web-app")
        self.heading("Sample web app")
        self.click("Review a change", "link")
        self.click("Check: Tries to write outside the project")
        self.heading("Decide")
        self.assertEqual(page.get_by_role("button", name="Approve", exact=True).count(), 0)
        self.assertGreaterEqual(page.get_by_text("Not checked", exact=True).count(), 6)

    def test_import_checks_hash_and_shows_hostile_text_as_text(self):
        target = self.tmp / "target"
        target.mkdir()
        (target / "a.py").write_text(
            "DEBUG = True  # <img src=x onerror=alert(1)> \u00e9\u4e2d\U0001f600\n", encoding="utf-8")
        cmd_scan(str(target), str(self.tmp / "scan"))
        good = self.tmp / "scan" / "scan.json"
        page = self.page
        page.goto(self.server.url)
        page.get_by_label("Project", exact=True).select_option("sample-web-app")
        self.heading("Sample web app")
        page.set_input_files("#import", str(good))
        page.get_by_text("<img src=x onerror=alert(1)>").wait_for()
        self.assertEqual(page.locator("main img").count(), 0)
        self.click("Project", "link")
        page.get_by_text("Matches its hash.").wait_for()
        record = json.loads(good.read_text(encoding="utf-8"))
        record["findings"][0]["severity"] = "low"
        edited = self.tmp / "edited.json"
        edited.write_text(json.dumps(record), encoding="utf-8")
        page.set_input_files("#import", str(edited))
        self.heading("Findings")
        self.click("Project", "link")
        page.get_by_text("Does not match its hash.").wait_for()
        bad = self.tmp / "bad.json"
        bad.write_text('{"kind": "scan", "findings": [1]}', encoding="utf-8")
        page.set_input_files("#import", str(bad))
        page.get_by_text("That is not a Kelinix scan.").wait_for()

    def test_every_screen_fits_a_phone(self):
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        page.goto((ROOT / "demo_page.html").as_uri())
        for name in ("Project", "Findings", "Coverage", "Review a change", "Accuracy",
                     "Built and planned"):
            self.click(name, "link")
            with self.subTest(name=name):
                self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 360)

    def test_saved_demo_cannot_scan_or_decide(self):
        page = self.page
        page.goto((ROOT / "demo_page.html").as_uri())
        page.get_by_label("Project", exact=True).select_option("sample-web-app")
        self.assertTrue(page.get_by_role("button", name="Scan again").is_disabled())
        self.click("Review a change", "link")
        page.get_by_text("Decisions are switched off in the saved demo.").wait_for()

    def test_stop_button(self):
        page = self.page
        page.on("dialog", lambda d: d.accept())
        page.goto(self.server.url)
        page.get_by_label("Project", exact=True).select_option("sample-web-app")
        self.heading("Sample web app")
        self.click("Stop Kelinix")
        self.heading("Kelinix has stopped")


if __name__ == "__main__":
    unittest.main()
