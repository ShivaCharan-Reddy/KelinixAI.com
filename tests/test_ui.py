import ast
import http.client
import json
import re
import tempfile
import unittest
from pathlib import Path
from threading import Thread

from kelinix.intake import IntakeError, take_snapshot
from kelinix.report import record_hash
from kelinix_ui.server import STATIC, LocalServer
from kelinix_ui.service import RequestError, Service, load_projects, mask
from kelinix_ui.snapshot import build, collect

ROOT = Path(__file__).resolve().parent.parent
CONFIG, CASES = ROOT / "projects.json", ROOT / "eval" / "cases.json"
SAMPLES = [ROOT / "samples" / "vulnerable_app", ROOT / "samples" / "mixed_app"]


class ServerCase(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.out = Path(holder.name).resolve()
        self.before = [take_snapshot(p).manifest for p in SAMPLES]
        self.server = LocalServer(Service(CONFIG, self.out, CASES))
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def tearDown(self):
        self.assertEqual(self.before, [take_snapshot(p).manifest for p in SAMPLES],
                         "a sample project was changed")

    def ask(self, method, path, body=None, headers=None, raw=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=20)
        send = {"X-Kelinix-Token": self.server.token, "Content-Type": "application/json",
                **(headers or {})}
        data = raw if raw is not None else json.dumps(body) if body is not None else None
        connection.request(method, path, data, {k: v for k, v in send.items() if v is not None})
        response = connection.getresponse()
        text = response.read().decode("utf-8")
        connection.close()
        return response, json.loads(text) if "json" in response.headers["Content-Type"] else text

    def do(self, action, **body):
        response, data = self.ask("POST", f"/api/{action}", {"project": "sample-web-app", **body})
        return response.status, data

    @staticmethod
    def project(data, key="sample-web-app"):
        return next(p for p in data["projects"] if p["id"] == key)


class WorkflowTests(ServerCase):
    def test_scan_shows_the_same_record_that_was_saved(self):
        status, data = self.do("scan")
        self.assertEqual(status, 200)
        shown = self.project(data)["scan"]["record"]
        saved = json.loads(next(self.out.rglob("scan.json")).read_text(encoding="utf-8"))
        self.assertEqual(shown, saved)
        self.assertEqual(shown["record_sha256"], record_hash(shown))
        self.assertEqual(len(shown["findings"]), 8)

    def test_second_sample_reports_skipped_and_partial_files(self):
        _, data = self.do("scan", project="sample-appointments")
        scan = self.project(data, "sample-appointments")["scan"]
        self.assertEqual({s["path"] for s in scan["record"]["skipped"]},
                         {"node_modules", "assets/logo.png"})
        self.assertEqual(scan["record"]["parse_failures"][0]["path"], "legacy/export_old.py")
        files = {f["path"]: f for f in scan["files"]}
        self.assertTrue(files["web/app.js"]["secrets_only"])
        self.assertTrue(files["legacy/export_old.py"]["partial"])
        self.assertEqual(files["intake.py"]["checks"], ["secret patterns", "Python rules"])

    def test_draft_then_approve_changes_nothing_in_the_project(self):
        _, data = self.do("scan")
        finding = next(f for f in self.project(data)["scan"]["record"]["findings"]
                       if f["path"] == "settings.py" and f["auto_proposal_available"])
        _, data = self.do("propose", finding=finding["fingerprint"])
        item = self.project(data)["reviews"][0]
        self.assertIn("+DEBUG = False", item["diff"])
        answer = {"review": data["opened_review"], "reviewer": "Ann", "reason": "Safe default",
                  "decision": "approve"}
        self.assertEqual(self.do("decide", **answer)[0], 400)      # did not confirm reading
        status, data = self.do("decide", read_diff=True, **answer)
        self.assertEqual(status, 200)
        self.assertFalse(self.project(data)["reviews"][0]["decision"]["applied_by_kelinix"])
        self.assertEqual(self.do("decide", read_diff=True, **answer)[0], 400)  # only once

    def test_blocked_change_cannot_be_approved_but_can_be_rejected(self):
        _, data = self.do("review", change="overreaching")
        answer = {"review": data["opened_review"], "reviewer": "Ann", "reason": "Too broad",
                  "read_diff": True}
        status, error = self.do("decide", decision="approve", **answer)
        self.assertEqual(status, 400)
        self.assertIn("Policy blocked", error["error"])
        self.assertEqual(self.do("decide", decision="reject", **answer)[0], 200)

    def test_pasted_change_is_checked(self):
        diff = "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+DEBUG = True\n"
        status, data = self.do("review", goal="Add a file", allowed_paths="new.py\n", diff=diff)
        self.assertEqual(status, 200)
        record = self.project(data)["reviews"][0]["record"]
        self.assertEqual(record["decision"]["outcome"], "blocked")
        self.assertEqual(record["facts"]["introduced"][0]["rule_id"], "PY-DEBUG")
        self.assertEqual(self.do("review", goal="x", allowed_paths=" ", diff=diff)[0], 400)

    def test_accuracy_page_uses_the_real_evaluation(self):
        _, data = self.do("evaluate")
        result = data["evaluation"]["all_python_categories"]["kelinix_poc"]
        self.assertEqual((result["tp"], result["fp"]), (19, 5))


    def test_secrets_near_a_change_are_hidden_on_the_page_but_kept_in_the_file(self):
        _, data = self.do("scan")
        finding = next(f for f in self.project(data)["scan"]["record"]["findings"]
                       if f["path"] == "settings.py" and f["auto_proposal_available"])
        _, data = self.do("propose", finding=finding["fingerprint"])
        item = self.project(data)["reviews"][0]
        self.assertNotIn("Fake-sample-pw-2026", json.dumps(data))
        self.assertTrue(item["diff_masked"])
        self.assertIn(' DB_PASSWORD = "[REDACTED]"', item["diff"])
        saved = next(self.out.rglob("proposal.diff")).read_text(encoding="utf-8")
        self.assertIn("Fake-sample-pw-2026", saved)
        line = "+pkg @ https://user:hunter22@host/x\n" + "+" + "A" * 6000
        self.assertEqual(mask({"a": [line, 3]}),
                         {"a": ["+pkg @ https://user:[REDACTED]@host/x\n+[LONG LINE HIDDEN]", 3]})


class ServerSafetyTests(ServerCase):
    def test_only_this_computer(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_other_websites_are_refused(self):
        for headers in ({"Host": "evil.example"}, {"Origin": "https://evil.example"},
                        {"Origin": "null"}):
            with self.subTest(headers=headers):
                self.assertEqual(self.ask("GET", "/", headers=headers)[0].status, 403)
                self.assertEqual(self.ask("POST", "/api/scan", {}, headers)[0].status, 403)

    def test_token_and_json_are_required(self):
        for token in (None, "", "wrong", "\u00e9"):
            self.assertEqual(self.ask("GET", "/api/state", headers={"X-Kelinix-Token": token}
                                      )[0].status, 401)
            self.assertEqual(self.ask("POST", "/api/scan", {}, {"X-Kelinix-Token": token}
                                      )[0].status, 401)
        self.assertEqual(self.ask("POST", "/api/scan", {}, {"Content-Type": "text/plain"}
                                  )[0].status, 415)
        self.assertNotIn(self.server.token, self.ask("GET", "/")[1])

    def test_only_listed_files_are_served(self):
        for path in ("/projects.json", "/../projects.json", "/%2e%2e/run_ui.py", "/app.js/..",
                     "//etc/passwd", "/output"):
            with self.subTest(path=path):
                self.assertEqual(self.ask("GET", path)[0].status, 404)

    def test_requests_cannot_choose_folders_or_commands(self):
        for body in ({"project": "/etc"}, {"project": "../"}, {"project": ["x"]}, {},
                     {"project": None, "target": "/etc", "path": "/etc"}):
            with self.subTest(body=body):
                self.assertEqual(self.ask("POST", "/api/scan", body)[0].status, 400)
        self.assertEqual(self.ask("POST", "/api/run", {})[0].status, 404)
        self.assertEqual(self.do("review", change="../../etc")[0], 400)
        self.assertEqual(self.do("review", change=["focused"])[0], 400)

    def test_bad_bodies_get_a_clear_answer(self):
        self.assertEqual(self.ask("POST", "/api/scan", raw="{")[0].status, 400)
        self.assertEqual(self.ask("POST", "/api/scan", raw="[]")[0].status, 400)
        self.assertEqual(self.ask("POST", "/api/scan", raw="[" * 100_000)[0].status, 400)
        self.assertEqual(self.ask("POST", "/api/scan", raw="{}",
                                  headers={"Content-Length": "99999999"})[0].status, 413)
        self.assertEqual(self.do("scan")[0], 200)

    def test_security_headers(self):
        response, _ = self.ask("GET", "/")
        policy = response.headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertNotIn("unsafe", policy)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")

    def test_ui_code_starts_no_programs_and_makes_no_requests(self):
        banned = {"subprocess", "urllib", "requests", "ctypes", "importlib", "runpy", "webbrowser",
                  "ftplib", "smtplib", "socket"}
        for path in (ROOT / "kelinix_ui").glob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                self.assertFalse({n.split(".")[0] for n in names} & banned, path.name)


class ProjectListTests(unittest.TestCase):
    def check(self, **changes):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (base / "app").mkdir()
            (base / "app" / "p.json").write_text("{}", encoding="utf-8")
            entry = {"id": "a", "name": "A", "path": "app", "authorized_by": "Ann",
                     "authorized_on": "2026-01-01", **changes}
            (base / "projects.json").write_text(json.dumps({"projects": [entry]}), encoding="utf-8")
            return load_projects(base / "projects.json"), base

    def test_authorization_is_required(self):
        self.assertIn("a", self.check()[0])
        for bad in ({"authorized_by": " "}, {"authorized_on": "yesterday"}, {"id": "../x"},
                    {"path": "missing"}, {"policy": "app/p.json"}):
            with self.subTest(bad=bad), self.assertRaises((RequestError, IntakeError)):
                self.check(**bad)

    def test_output_inside_a_project_is_refused(self):
        with self.assertRaises(IntakeError):
            Service(CONFIG, SAMPLES[0] / "out", CASES)


class PageTests(unittest.TestCase):
    def text(self, name):
        return (STATIC / name).read_text(encoding="utf-8")

    def test_no_outside_resources_or_unsafe_html(self):
        for name in ("index.html", "app.css", "app.js"):
            self.assertNotRegex(self.text(name), r"(?i)https?://|@import", name)
        self.assertNotIn("url(", self.text("app.css"))
        self.assertNotRegex(self.text("app.js"),
                            r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(")
        self.assertEqual(re.findall(r"fetch\(([^,]+),", self.text("app.js")), ["`/api/${action}`"])

    def test_missing_features_are_marked_planned(self):
        text = self.text("content.js")
        for step in ("Release and roll back", "Monitor", "Improve prompts"):
            self.assertRegex(text, rf'name: "{step}", state: "planned"')
        self.assertEqual(text.count('state: "built", title'), 3)
        self.assertRegex(text, r'name: "Measure quality with a model", state: "planned"')
        self.assertIn("No AI model is used", text)

    def test_saved_demo_is_self_contained_and_current(self):
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "demo.html"
            build(CONFIG, CASES, page)
            text = page.read_text(encoding="utf-8")
        shipped = (ROOT / "demo_page.html").read_text(encoding="utf-8")
        for html in (text, shipped):
            self.assertNotRegex(html, r'<(?:script|link|img)[^>]+(?:src|href)=')
            self.assertNotIn(str(ROOT), html)
            self.assertNotIn("Fake-sample-pw-2026", html)
        for name in ("app.js", "app.css", "content.js"):
            self.assertIn(self.text(name), shipped, "run build_demo_page.py again")

    def test_saved_demo_refuses_real_projects(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (base / "app").mkdir()
            (base / "projects.json").write_text(json.dumps({"projects": [
                {"id": "a", "name": "A", "path": "app", "authorized_by": "Ann",
                 "authorized_on": "2026-01-01"}]}), encoding="utf-8")
            with self.assertRaises(RequestError):
                collect(base / "projects.json", CASES)


if __name__ == "__main__":
    unittest.main()
