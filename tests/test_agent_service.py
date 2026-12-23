"""The four agent requests of the local page: run, verdict, proposal and export."""
import http.client
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from threading import Thread

from kelinix.diffs import apply_changes, parse_diff
from kelinix.intake import take_snapshot
from kelinix.report import record_hash
from kelinix_agents.contracts import stable_id
from kelinix_ui.server import LocalServer
from kelinix_ui.service import RequestError, Service
from kelinix_ui.snapshot import collect

ROOT = Path(__file__).resolve().parent.parent
CONFIG, CASES = ROOT / "projects.json", ROOT / "eval" / "cases.json"
SECRET = "Fake-sample-pw-2026"
ANN = {"reviewer": "Ann", "reason": "Checked with the team"}


class AgentServiceCase(unittest.TestCase):
    sample = "costly_app"

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.base = Path(holder.name).resolve()
        self.app = self.base / "app"
        shutil.copytree(ROOT / "samples" / self.sample, self.app,
                        ignore=shutil.ignore_patterns("__pycache__"))
        (self.base / "projects.json").write_text(json.dumps({"projects": [
            {"id": "p", "name": "P", "path": "app", "authorized_by": "Ann",
             "authorized_on": "2026-01-01"}]}), encoding="utf-8")
        self.out = self.base / "output"
        self.service = Service(self.base / "projects.json", self.out, CASES)

    def call(self, action, **body):
        return getattr(self.service, action)({"project": "p", **body})["projects"][0]

    def run_agents(self, **body):
        return self.call("run", **body)

    @staticmethod
    def of_rule(view, rule):
        return next(f for f in view["run"]["findings"] if f["rule"] == rule)

    def approve(self, view, *rules):
        for rule in rules:
            fid = self.of_rule(view, rule)["id"]
            pid = next(p["id"] for p in view["run"]["proposals"] if fid in p["finding_ids"])
            view = self.call("decide_proposal", proposal=pid, decision="approve", read_diff=True,
                             **ANN)
        return view


class RunTests(AgentServiceCase):
    def test_state_starts_empty_and_run_fills_it(self):
        empty = self.service.state()["projects"][0]
        self.assertEqual((empty["run"], empty["verdicts"], empty["proposal_decisions"],
                          empty["export"]), (None, {}, {}, None))
        with self.assertRaisesRegex(RequestError, "Run the agents"):
            self.call("verdict", finding="x", verdict="verified", **ANN)
        view = self.run_agents()
        saved = json.loads(next(self.out.rglob("run.json")).read_text(encoding="utf-8"))
        self.assertEqual(saved["record_sha256"], record_hash(saved))
        self.assertEqual(saved["findings"], view["run"]["findings"])

    def test_assumptions_change_the_figures_and_are_checked(self):
        def figure(view):
            return self.of_rule(view, "LOOP-TRIGGER")["cost"]["monthly"][0]
        low = figure(self.run_agents(assumptions={"loop_runs_per_hour": 10}))
        self.assertLess(low, figure(self.run_agents()))
        for bad in ({"x": 1}, {"loop_runs_per_hour": -1}, {"loop_runs_per_hour": "9"}, [], "a"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.run_agents(assumptions=bad)


class VerdictTests(AgentServiceCase):
    def test_verdict_is_applied_kept_and_dropped_when_evidence_changes(self):
        view = self.run_agents()
        loop = self.of_rule(view, "LOOP-TRIGGER")
        nat = self.of_rule(view, "COST-NAT")
        self.call("verdict", finding=loop["id"], verdict="verified", **ANN)
        view = self.call("verdict", finding=nat["id"], verdict="rejected", **ANN)
        self.assertEqual(self.of_rule(view, "LOOP-TRIGGER")["status"], "verified")
        self.assertEqual(view["run"]["findings"][0]["rule"], "LOOP-TRIGGER")
        self.assertEqual(self.of_rule(view, "LOOP-TRIGGER")["trail"][-1],
                         {"by": "Ann", "action": "verified", "detail": ANN["reason"]})
        self.assertNotIn(nat["id"], {s["finding_id"] for s in view["run"]["cost"]["series"]})

        path = self.app / "infra" / "compute.tf"            # moving lines is not new evidence
        path.write_text("\n\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
        view = self.run_agents()
        self.assertEqual(set(view["verdicts"]), {loop["id"], nat["id"]})

        code = self.app / "app" / "worker.py"
        code.write_text(code.read_text(encoding="utf-8").replace(".summary.json", ".sum.json"),
                        encoding="utf-8")
        view = self.run_agents()
        self.assertEqual(set(view["verdicts"]), {nat["id"]})
        self.assertEqual(self.of_rule(view, "LOOP-TRIGGER")["status"], "supported")
        self.assertIn("the evidence changed", view["run"]["activity"][-1]["text"])

    def test_bad_verdicts_are_refused(self):
        fid = self.run_agents()["run"]["findings"][0]["id"]
        for body in ({"finding": "nope", "verdict": "verified", **ANN},
                     {"finding": [fid], "verdict": "verified", **ANN},
                     {"finding": fid, "verdict": "supported", **ANN},
                     {"finding": fid, "verdict": "verified", "reviewer": " ", "reason": "x"},
                     {"finding": fid, "verdict": "verified", "reviewer": "Ann"},
                     {"finding": fid, "verdict": "verified", "reviewer": "A" * 201, "reason": "x"},
                     {"finding": fid, "verdict": "verified", "reviewer": 5, "reason": "x"}):
            with self.subTest(body=body), self.assertRaises(RequestError):
                self.call("verdict", **body)
        self.assertEqual(self.service.state()["projects"][0]["verdicts"], {})


class ApprovalTests(AgentServiceCase):
    def proposal(self, view, rule="COST-LOG-RETENTION"):
        fid = self.of_rule(view, rule)["id"]
        return next(p for p in view["run"]["proposals"] if fid in p["finding_ids"])["id"]

    def test_approval_needs_a_person_who_read_the_change(self):
        pid = self.proposal(self.run_agents())
        good = {"proposal": pid, "decision": "approve", "read_diff": True, **ANN}
        for bad in ({"read_diff": False}, {"read_diff": "true"}, {"reviewer": ""}, {"reason": None},
                    {"decision": "yes"}, {"proposal": "x"}):
            with self.subTest(bad=bad), self.assertRaises(RequestError):
                self.call("decide_proposal", **{**good, **bad})
        view = self.call("decide_proposal", **good)
        self.assertEqual(view["proposal_decisions"][pid]["decision"], "approve")
        self.assertFalse(view["proposal_decisions"][pid]["applied_by_kelinix"])

    def test_approval_is_refused_after_the_project_changed(self):
        pid = self.proposal(self.run_agents())
        (self.app / "new.py").write_text("x = 1\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed after this run"):
            self.call("decide_proposal", proposal=pid, decision="approve", read_diff=True, **ANN)

    def test_approval_is_refused_when_policy_blocked_or_the_diff_was_altered(self):
        view = self.run_agents()
        pid = self.proposal(view)
        item = next(p for p in self.service.runs["p"]["proposals"] if p["id"] == pid)
        answer = {"proposal": pid, "decision": "approve", "read_diff": True, **ANN}
        item["diff"] = item["diff"].replace("90", "91")
        with self.assertRaisesRegex(RequestError, "not the one that was checked"):
            self.call("decide_proposal", **answer)
        item["check"]["outcome"] = "blocked"
        with self.assertRaisesRegex(RequestError, "Policy blocked"):
            self.call("decide_proposal", **answer)
        view = self.call("decide_proposal", **{**answer, "decision": "reject"})
        self.assertEqual(view["proposal_decisions"][pid]["decision"], "reject")

    def test_approval_is_refused_for_a_rejected_finding(self):
        view = self.run_agents()
        fid = self.of_rule(view, "COST-LOG-RETENTION")["id"]
        self.call("verdict", finding=fid, verdict="rejected", **ANN)
        with self.assertRaisesRegex(RequestError, "rejected the finding"):
            self.approve(view, "COST-LOG-RETENTION")


class ExportTests(AgentServiceCase):
    def test_export_joins_changes_and_leaves_the_project_alone(self):
        before = take_snapshot(self.app)
        view = self.run_agents()
        with self.assertRaisesRegex(RequestError, "Approve at least one"):
            self.call("export")
        view = self.approve(view, "COST-LOG-RETENTION", "COST-S3-LIFECYCLE", "COST-NO-BUDGET",
                            "REL-UNBOUNDED-RETRY", "REL-NO-TIMEOUT")
        self.assertIsNone(view["export"])
        done = self.call("export")["export"]
        self.assertEqual(take_snapshot(self.app).manifest, before.manifest)
        self.assertEqual(done["check"]["outcome"], "eligible_for_human_review")
        self.assertEqual(done["check"]["introduced"], [])
        self.assertEqual(len(done["check"]["resolved"]), 5)
        folder = self.base / done["folder"]
        self.assertIn(self.out, folder.parents)
        self.assertEqual({p.relative_to(folder).as_posix() for p in folder.rglob("*")
                          if p.is_file()}, set(done["files"]))
        self.assertIn("patched/infra/kelinix_guardrails.tf", done["files"])
        self.assertNotIn("patched/infra/compute.tf", done["files"])
        patch = (folder / "kelinix.patch").read_bytes().decode("utf-8")
        after = apply_changes(before.files, parse_diff(patch))
        for name in done["files"]:
            if name.startswith("patched/"):
                path = name.partition("/")[2]
                self.assertEqual((folder / name).read_bytes().decode("utf-8"), after[path])
        code = after["app/worker.py"]
        self.assertIn("timeout=", code)
        self.assertNotIn("while True:", code)
        compile(code, "worker.py", "exec")

    def test_all_eligible_drafts_can_be_joined_or_say_why_not(self):
        view = self.run_agents()
        for item in view["run"]["proposals"]:
            if item["check"]["outcome"] != "blocked":
                view = self.call("decide_proposal", proposal=item["id"], decision="approve",
                                 read_diff=True, **ANN)
        try:
            done = self.call("export")["export"]
            self.assertEqual(done["check"]["introduced"], [])
        except ValueError as err:
            self.assertRegex(str(err), "same lines|do not pass")
            self.assertEqual(list(self.out.rglob("kelinix.patch")), [])

    def test_conflicting_changes_are_reported_and_nothing_is_written(self):
        view = self.approve(self.run_agents(), "COST-LOG-RETENTION")
        run = self.service.runs["p"]
        first = next(p for p in run["proposals"] if p["id"] in view["proposal_decisions"])
        rival = {**first, "title": "Keep for 7 days", "diff": first["diff"].replace("90", "7")}
        rival["id"] = stable_id("proposal", *rival["finding_ids"], rival["diff"])
        run["proposals"].append(rival)
        self.call("decide_proposal", proposal=rival["id"], decision="approve", read_diff=True,
                  **ANN)
        with self.assertRaisesRegex(ValueError, "same lines of infra/main.tf.*Reject one"):
            self.call("export")
        self.assertEqual(list(self.out.rglob("kelinix.patch")), [])
        self.call("decide_proposal", proposal=rival["id"], decision="reject", read_diff=True, **ANN)
        self.assertIsNotNone(self.call("export")["export"])

    def test_a_new_decision_or_a_changed_project_clears_the_export(self):
        view = self.approve(self.run_agents(), "COST-LOG-RETENTION")
        self.assertIsNotNone(self.call("export")["export"])
        self.assertIsNotNone(self.run_agents()["export"])          # nothing changed
        self.assertIsNone(self.approve(view, "COST-NO-BUDGET")["export"])
        self.call("export")
        (self.app / "new.py").write_text("x = 1\n", encoding="utf-8")
        with self.assertRaisesRegex(RequestError, "changed after this run"):
            self.call("export")
        view = self.run_agents()
        self.assertEqual((view["export"], view["proposal_decisions"]), (None, {}))


class SecretTests(AgentServiceCase):
    sample = "vulnerable_app"

    def test_secrets_never_reach_the_page_or_the_saved_run(self):
        view = self.run_agents()
        item = next(p for p in view["run"]["proposals"] if "settings.py" in p["diff"])
        self.assertTrue(item["diff_masked"])
        self.assertIn("[REDACTED]", item["diff"])
        view = self.call("decide_proposal", proposal=item["id"], decision="approve",
                         read_diff=True, reviewer="Ann", reason=f'password = "{SECRET}"')
        done = self.call("export")["export"]
        self.assertNotIn(SECRET, json.dumps(self.service.state()))
        self.assertNotIn(SECRET, next(self.out.rglob("run.json")).read_text(encoding="utf-8"))
        patched = self.base / done["folder"] / "patched" / "settings.py"
        self.assertIn(SECRET, patched.read_text(encoding="utf-8"))     # an exact local copy


class HttpTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.server = LocalServer(Service(CONFIG, Path(holder.name).resolve(), CASES))
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, path, body, token=None):
        link = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=60)
        link.request("POST", path, json.dumps(body), {
            "X-Kelinix-Token": self.server.token if token is None else token,
            "Content-Type": "application/json"})
        answer = link.getresponse()
        data = json.loads(answer.read())
        link.close()
        return answer.status, data

    def test_the_four_requests(self):
        before = take_snapshot(ROOT / "samples" / "costly_app").manifest
        key = "sample-costly-app"
        for path in ("run", "verdict", "proposal", "export"):
            self.assertEqual(self.ask(f"/api/{path}", {"project": key}, "wrong")[0], 401)
            self.assertEqual(self.ask(f"/api/{path}", {"project": "/etc"})[0], 404)
        self.assertEqual(self.ask("/api/verdict", {"project": key})[0], 400)
        status, data = self.ask("/api/run", {"project": key})
        self.assertEqual(status, 200)
        run = next(p for p in data["projects"] if p["id"] == key)["run"]
        self.assertEqual(self.ask("/api/run", {"project": key, "assumptions": {"a": 1}})[0], 400)
        status, _ = self.ask("/api/verdict", {"project": key, "finding": run["findings"][0]["id"],
                                              "verdict": "verified", **ANN})
        self.assertEqual(status, 200)
        ready = next(p for p in run["proposals"] if p["check"]["outcome"] != "blocked")
        status, _ = self.ask("/api/proposal", {"project": key, "proposal": ready["id"],
                                               "decision": "approve", "read_diff": True, **ANN})
        self.assertEqual(status, 200)
        status, data = self.ask("/api/export", {"project": key})
        self.assertEqual(status, 200)
        exported = next(p for p in data["projects"] if p["id"] == key)["export"]
        self.assertIn("kelinix.patch", exported["files"])
        self.assertEqual(before, take_snapshot(ROOT / "samples" / "costly_app").manifest)

    def test_saved_demo_has_runs_but_no_human_answers(self):
        state = collect(CONFIG, CASES)
        for project in state["projects"]:
            self.assertEqual(project["run"]["kind"], "agent_run")
            self.assertEqual((project["verdicts"], project["proposal_decisions"],
                              project["export"]), ({}, {}, None))
            self.assertFalse({f["status"] for f in project["run"]["findings"]}
                             & {"verified", "rejected"})
        self.assertNotIn(SECRET, json.dumps(state))
        self.assertNotIn(str(ROOT), json.dumps(state))


if __name__ == "__main__":
    unittest.main()
