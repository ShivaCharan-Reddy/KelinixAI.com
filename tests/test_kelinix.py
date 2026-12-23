import ast
import json
import os
import random
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kelinix.cli import cmd_decide, cmd_propose, cmd_review, cmd_scan, main
from kelinix.diffs import DiffError, apply_changes, parse_diff
from kelinix.evaluate import load_cases, mcnemar_exact, score, kelinix_flags, wilson
from kelinix.intake import IntakeError, resolve_target, take_snapshot
from kelinix.policy import DEFAULT_POLICY, load_policy
from kelinix.review import make_diff, review_change
from kelinix.rules import redact, scan_files

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "samples" / "vulnerable_app"
CHANGES = ROOT / "samples" / "changes"


def ids(code, path="a.py"):
    return [f.rule_id for f in scan_files({path: code})[0]]


class TempCase(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name).resolve()
        self.target = self.tmp / "project"
        self.target.mkdir()
        self.out = self.tmp / "out"

    def write(self, name, text):
        path = self.target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
        return path


class ReadOnlyTests(TempCase):
    def test_every_command_leaves_the_project_unchanged_and_offline(self):
        before = take_snapshot(APP).manifest
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network used")):
            scan = cmd_scan(str(APP), str(self.out))
            finding = next(f for f in scan["findings"] if f["auto_proposal_available"])
            cmd_propose(str(APP), finding["fingerprint"], str(self.out))
            cmd_review(str(APP), str(CHANGES / "focused.diff"),
                       str(CHANGES / "intent.json"), str(self.out))
        self.assertTrue(scan["target_unchanged"])
        self.assertEqual(before, take_snapshot(APP).manifest)

    def test_source_has_no_network_or_process_modules(self):
        banned = {"socket", "http", "urllib", "requests", "subprocess", "ftplib", "smtplib",
                  "ssl", "asyncio", "ctypes", "importlib", "runpy"}
        for path in (ROOT / "kelinix").glob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                self.assertFalse({n.split(".")[0] for n in names} & banned, path.name)

    def test_project_code_is_never_executed(self):
        marker = self.tmp / "ran"
        self.write("evil.py", f"open({str(marker)!r}, 'w').write('x')\n")
        self.write("conftest.py", f"open({str(marker)!r}, 'w').write('x')\n")
        cmd_scan(str(self.target), str(self.out))
        self.assertFalse(marker.exists())

    def test_output_and_policy_inside_project_are_refused(self):
        self.write("policy.json", '{"max_files": 999}')
        diff = self.tmp / "d.diff"
        diff.write_text("--- /dev/null\n+++ b/x.py\n@@ -0,0 +1 @@\n+x = 1\n", encoding="utf-8")
        intent = CHANGES / "intent.json"
        with self.assertRaises(IntakeError):
            cmd_scan(str(self.target), str(self.target / "out"))
        self.assertFalse((self.target / "out").exists())
        with self.assertRaises(IntakeError):
            cmd_review(str(self.target), str(diff), str(intent), str(self.out),
                       str(self.target / "policy.json"))

    def test_symlinks_are_not_followed(self):
        (self.tmp / "private.py").write_text("DEBUG = True\n", encoding="utf-8")
        try:
            os.symlink(self.tmp / "private.py", self.target / "link.py")
            os.symlink(self.tmp, self.target / "folder", target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are not available here")
        snap = take_snapshot(resolve_target(self.target))
        self.assertEqual(snap.files, {})
        self.assertEqual({s["path"] for s in snap.skipped}, {"link.py", "folder"})


class CoverageHonestyTests(TempCase):
    def test_unreadable_content_is_reported_not_hidden(self):
        self.write("broken.py", "def (:\n")
        (self.target / "blob.bin").write_bytes(b"\xff\xfe\x00")
        self.write("node_modules/x.js", "1")
        record = cmd_scan(str(self.target), str(self.out))
        self.assertEqual({s["path"] for s in record["skipped"]}, {"blob.bin", "node_modules"})
        self.assertEqual(record["parse_failures"][0]["path"], "broken.py")
        self.assertTrue(record["not_covered"])

    def test_deeply_nested_code_does_not_crash(self):
        findings, failures = scan_files({"deep.py": "x = " + "(" * 5000 + ")" * 5000,
                                         "ok.py": "DEBUG = True\n",
                                         "chain.py": "x = a" + ".b" * 20000 + "\n"})
        self.assertIn("PY-DEBUG", [f.rule_id for f in findings])
        self.assertIn("deep.py", [f["path"] for f in failures])

    def test_no_finding_claims_exploitability(self):
        for finding in scan_files(take_snapshot(APP).files)[0]:
            self.assertIn("not tested", finding.status)


class RuleTests(unittest.TestCase):
    def test_comments_and_strings_are_ignored(self):
        self.assertEqual(ids('# DEBUG = True\nX = """\nDEBUG = True\n"""\n'), [])

    def test_workflow_pinning(self):
        path = ".github/workflows/ci.yml"
        self.assertEqual(ids("      - uses: a/b@v4\n", path), ["CI-UNPINNED"])
        self.assertEqual(ids("      - uses: a/b@" + "a" * 40 + "\n", path), [])
        self.assertEqual(ids("      - uses: ./local\n", path), [])

    def test_fingerprint_survives_moved_code(self):
        first = scan_files({"a.py": "DEBUG = True\n"})[0][0]
        moved = scan_files({"a.py": "\n\n\nDEBUG = True\n"})[0][0]
        self.assertEqual(first.fingerprint, moved.fingerprint)
        self.assertNotEqual(first.line, moved.line)

    def test_secrets_are_redacted(self):
        for line, value in [('password = "Hunter2-long"', "Hunter2-long"),
                            ("k = 'AKIAIOSFODNN7EXAMPLE'", "AKIAIOSFODNN7EXAMPLE"),
                            ("d = 'postgres://u:pw123456@h/db'", "pw123456")]:
            self.assertNotIn(value, redact(line))
        self.assertNotIn("\x1b", redact("x = '\x1b[31m'"))


class DiffTests(unittest.TestCase):
    def test_round_trip_on_random_edits(self):
        rng = random.Random(7)
        for _ in range(1500):
            old = [rng.choice(["a", "b", "", "  c", "-d", "+e", "\\x"])
                   for _ in range(rng.randint(1, 14))]
            new = [x for x in old if rng.random() > 0.2]
            for _ in range(rng.randint(0, 3)):
                new.insert(rng.randint(0, len(new)), rng.choice(["new", "", "@@ x"]))
            before = "\n".join(old) + rng.choice(["", "\n"])
            after = "\n".join(new) + rng.choice(["", "\n"])
            if before == after or not after.strip() or not before.strip():
                continue
            result = apply_changes({"f": before}, parse_diff(make_diff("f", before, after)))
            self.assertEqual(result["f"], after)

    def test_windows_line_endings_are_kept(self):
        before, after = "a = 1\r\nDEBUG = True\r\n", "a = 1\r\nDEBUG = False\r\n"
        result = apply_changes({"f": before}, parse_diff(make_diff("f", before, after)))
        self.assertEqual(result["f"], after)

    def test_unsafe_or_unusual_diffs_are_refused(self):
        body = "@@ -0,0 +1 @@\n+x\n"
        bad = ["--- /dev/null\n+++ b/../x\n" + body, "--- /dev/null\n+++ /etc/x\n" + body,
               "--- /dev/null\n+++ b/.git/hooks/x\n" + body,
               "--- /dev/null\n+++ b/C:\\x\n" + body,
               "diff --git a/x b/y\nrename from x\nrename to y\n",
               "Binary files a/x and b/x differ\n", "--- a/x\n+++ b/y\n" + body,
               "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n a\n", "nothing here\n",
               "diff --git a/e b/e\nnew file mode 100644\nindex 0..1\n",
               "diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n" + body]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(DiffError):
                parse_diff(text)

    def test_wrong_context_is_refused(self):
        diff = make_diff("f", "a\nb\n", "a\nc\n")
        with self.assertRaises(DiffError):
            apply_changes({"f": "a\nDIFFERENT\n"}, parse_diff(diff))


class ReviewTests(TempCase):
    def review(self, diff, allowed=("*",), policy=None):
        return review_change(take_snapshot(self.target), diff,
                             {"goal": "g", "allowed_paths": list(allowed)},
                             {**DEFAULT_POLICY, **(policy or {})})

    def test_sample_changes(self):
        results = {}
        for name in ("focused", "overreaching", "path_escape"):
            results[name] = cmd_review(str(APP), str(CHANGES / f"{name}.diff"),
                                       str(CHANGES / "intent.json"), str(self.out))
        self.assertEqual(results["focused"]["decision"]["outcome"], "eligible_for_human_review")
        self.assertEqual(results["path_escape"]["decision"]["outcome"], "blocked")
        reasons = "\n".join(results["overreaching"]["decision"]["blocking_reasons"])
        for expected in ("Outside the declared task: client.py", "dependency", "Removes tests",
                         "PY-TLS"):
            self.assertIn(expected, reasons)

    def test_existing_findings_are_not_blamed_on_the_change(self):
        self.write("a.py", "DEBUG = True\nx = 1\n")
        diff = make_diff("a.py", "DEBUG = True\nx = 1\n", "import os\nDEBUG = True\nx = os.sep\n")
        self.assertEqual(self.review(diff)["facts"]["introduced"], [])

    def test_broken_code_protected_paths_and_empty_scope_are_blocked(self):
        self.write("a.py", "x = 1\n")
        broken = make_diff("a.py", "x = 1\n", "x = (\n")
        self.assertEqual(self.review(broken)["decision"]["outcome"], "blocked")
        workflow = "--- /dev/null\n+++ b/.github/workflows/x.yml\n@@ -0,0 +1 @@\n+on: push\n"
        self.assertEqual(self.review(workflow)["decision"]["outcome"], "blocked")
        ok = make_diff("a.py", "x = 1\n", "x = 2\n")
        self.assertEqual(self.review(ok)["decision"]["outcome"], "eligible_for_human_review")
        self.assertEqual(self.review(ok, allowed=())["decision"]["outcome"], "blocked")

    def test_proposal_changes_one_token(self):
        for code in ("DEBUG = True\n", "é = 'é'; DEBUG = True  # True\n",
                     "DEBUG = True\nDEBUG = True\n", "DEBUG = True"):
            with self.subTest(code=code):
                self.write("s.py", code)
                scan = cmd_scan(str(self.target), str(self.out))
                rec = cmd_propose(str(self.target), scan["findings"][0]["fingerprint"],
                                  str(self.out))
                self.assertEqual(rec["decision"]["outcome"], "eligible_for_human_review")
                diff = (self.out / "proposal.diff").read_bytes().decode("utf-8")
                after = apply_changes({"s.py": code}, parse_diff(diff))["s.py"]
                self.assertEqual(after, code.replace("True", "False", 1))

    def test_policy_file_is_validated(self):
        path = self.tmp / "p.json"
        for text in ('{"typo": 1}', '{"max_files": "9"}', "[]", '{"block_new_findings_at": "x"}'):
            path.write_text(text, encoding="utf-8")
            with self.subTest(text=text), self.assertRaises(ValueError):
                load_policy(path)


class DecisionTests(TempCase):
    def prepare(self, name="d", after="x = 2\n"):
        self.write("a.py", "x = 1\n")
        self.diff = self.tmp / "c.diff"
        self.diff.write_bytes(make_diff("a.py", "x = 1\n", after).encode())
        intent = self.tmp / "i.json"
        intent.write_text('{"goal": "g", "allowed_paths": ["a.py"]}', encoding="utf-8")
        cmd_review(str(self.target), str(self.diff), str(intent), str(self.out), name=name)
        return self.out / f"{name}.json"

    def decide(self, review, choice="approve"):
        return cmd_decide(str(self.target), str(review), str(self.diff), choice, "Ann", "ok",
                          str(self.out))

    def test_approval_is_recorded_and_not_applied(self):
        record = self.decide(self.prepare())
        self.assertFalse(record["applied_by_kelinix"])
        self.assertEqual((self.target / "a.py").read_text(), "x = 1\n")

    def test_approval_is_refused_when_anything_changed(self):
        review = self.prepare()
        self.write("a.py", "x = 1\n# edited later\n")
        with self.assertRaisesRegex(ValueError, "changed after"):
            self.decide(review)
        review = self.prepare()
        self.diff.write_bytes(make_diff("a.py", "x = 1\n", "x = 3\n").encode())
        with self.assertRaisesRegex(ValueError, "not the diff"):
            self.decide(review)

    def test_blocked_or_edited_reviews_cannot_be_approved(self):
        review = self.prepare(after="x = eval(y)\n")
        with self.assertRaisesRegex(ValueError, "blocked"):
            self.decide(review)
        self.assertEqual(self.decide(review, "reject")["decision"], "reject")
        data = json.loads(review.read_text())
        data["decision"]["outcome"] = "eligible_for_human_review"
        review.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "edited"):
            self.decide(review)


class ReportTests(TempCase):
    def test_hostile_content_is_escaped(self):
        self.write("a.py", "DEBUG = True  # <script>alert(1)</script>\n")
        cmd_scan(str(self.target), str(self.out))
        html = (self.out / "scan.html").read_text(encoding="utf-8")
        self.assertNotIn("<script", html)
        self.assertIn("&lt;script&gt;", html)

    def test_secret_values_never_reach_scan_output(self):
        cmd_scan(str(APP), str(self.out))
        for path in self.out.iterdir():
            self.assertNotIn("Fake-sample-pw-2026", path.read_text(encoding="utf-8"))


class EvaluationTests(unittest.TestCase):
    def test_statistics_against_known_values(self):
        low, high = wilson(8, 10)
        self.assertAlmostEqual(low, 0.4902, places=3)
        self.assertAlmostEqual(high, 0.9433, places=3)
        self.assertAlmostEqual(mcnemar_exact(1, 9), 0.021484, places=5)
        self.assertEqual(mcnemar_exact(0, 0), 1.0)

    def test_scores_have_not_silently_changed(self):
        """Includes known misses, so an 'improvement' must be a deliberate update."""
        cases = load_cases(ROOT / "eval" / "cases.json")
        result = score(cases, kelinix_flags(cases))
        self.assertEqual((result["tp"], result["fp"], result["fn"], result["tn"]),
                         (19, 5, 7, 22))


class CommandLineTests(TempCase):
    def test_exit_codes(self):
        base = ["review", "--target", str(APP), "--intent", str(CHANGES / "intent.json"),
                "--out", str(self.out), "--diff"]
        self.assertEqual(main(base + [str(CHANGES / "focused.diff")]), 0)
        self.assertEqual(main(base + [str(CHANGES / "overreaching.diff")]), 2)
        self.assertEqual(main(["scan", "--target", str(self.tmp / "none"),
                               "--out", str(self.out)]), 1)


if __name__ == "__main__":
    unittest.main()
