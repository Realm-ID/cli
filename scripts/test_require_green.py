#!/usr/bin/env python3
"""scripts/require_green.py: a commit may be tagged only when every ci.yml run on it is green.

A fake `gh` goes first on PATH. It answers ONLY the two read calls the script is allowed to make
(its argument list must match exactly, so no `--jq`, no `--paginate`), logs every call, and exits 99
for anything else. Nothing here reaches the network. A refusal test asserts the exact exit code and
the message, because a missing script also exits 2. This file never imports the script under test.

Usage:  python3 scripts/test_require_green.py
"""
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(HERE, "require_green.py")
SCRATCH = os.path.join(ROOT, ".scratch", "test-tmp")
REPO = "Realm-ID/cli"
SHA = "0123456789abcdef0123456789abcdef01234567"
STRAY = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL", "TAG", "VERSION")

FAKE_GH = """#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(os.path.join(here, "calls.log"), "a") as fh:
    fh.write(json.dumps(args) + "\\n")
scenario = json.load(open(os.path.join(here, "scenario.json")))
key = args[1] if len(args) == 2 and args[0] == "api" else None
resp = scenario.get("responses", {}).get(key) if key else None
if resp is None:
    sys.stderr.write("fake gh: unexpected call: %r\\n" % (args,))
    sys.exit(99)
if resp.get("stderr"):
    sys.stderr.write(resp["stderr"])
body = resp.get("raw")
if body is None:
    body = json.dumps(resp.get("json"))
sys.stdout.write(body)
sys.exit(resp.get("rc", 0))
"""


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in STRAY and not k.startswith("PUSH_")}
    env.update(extra)
    return env


def runs_url(sha=SHA, repo=REPO):
    return f"repos/{repo}/actions/runs?head_sha={sha}&per_page=100"


def jobs_url(run_id, repo=REPO):
    return f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"


def run(id=101, **kw):
    r = {"id": id, "path": ".github/workflows/ci.yml", "head_sha": SHA, "event": "push", "head_branch": "main",
         "status": "completed", "conclusion": "success", "run_attempt": 1}
    r.update(kw)
    return r


def jobs(*pairs):
    return {"total_count": len(pairs), "jobs": [{"name": n, "status": "completed", "conclusion": c} for n, c in pairs]}


GREEN_JOBS = jobs(("lint", "success"), ("all green", "success"))


class GhCase(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        self.bin = tempfile.mkdtemp(dir=SCRATCH)
        self.addCleanup(shutil.rmtree, self.bin, True)
        with open(os.path.join(self.bin, "gh"), "w") as fh:
            fh.write(FAKE_GH)
        os.chmod(os.path.join(self.bin, "gh"), 0o755)
        self.responses = {}

    def answer(self, runs, total=None, **job_answers):
        """The runs call answers `runs`; job_answers maps a run id (as `j<id>`) to a jobs body."""
        self.responses[runs_url()] = {"json": {"total_count": len(runs) if total is None else total,
                                               "workflow_runs": runs}}
        for key, body in job_answers.items():
            self.responses[jobs_url(key[1:])] = {"json": body}

    def run_script(self, sha=SHA, repo=REPO, extra=(), path=None, args=None):
        self.assertTrue(os.path.exists(SCRIPT), "no scripts/require_green.py")
        with open(os.path.join(self.bin, "scenario.json"), "w") as fh:
            json.dump({"responses": self.responses}, fh)
        e = clean_env(PATH=self.bin + os.pathsep + os.environ["PATH"] if path is None else path)
        cmd = [sys.executable, SCRIPT, *(args if args is not None else ["--sha", sha, "--repo", repo, *extra])]
        r = subprocess.run(cmd, capture_output=True, text=True, env=e)
        r.all = r.stdout + r.stderr
        return r

    def calls(self):
        p = os.path.join(self.bin, "calls.log")
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return [json.loads(line) for line in fh.read().splitlines()]

    def assertExit(self, r, code, *needles):
        self.assertEqual(r.returncode, code, r.all)
        for n in needles:
            self.assertIn(n, r.all)

    def assertNoVerdictOk(self, r):
        self.assertNotIn("require-green: OK", r.all)


class TestAccepted(GhCase):
    def test_one_green_push_run(self):
        self.answer([run(101)], j101=GREEN_JOBS)
        r = self.run_script()
        self.assertExit(r, 0, f"require-green: OK {SHA[:12]}: 1 of 1 runs green", "  run 101 push attempt 1: success")

    def test_it_makes_exactly_the_two_documented_calls_and_no_more(self):
        self.answer([run(101)], j101=GREEN_JOBS)
        r = self.run_script()
        self.assertExit(r, 0)
        self.assertEqual(self.calls(), [["api", runs_url()], ["api", jobs_url(101)]])

    def test_a_push_run_green_on_its_second_attempt_shows_the_attempt(self):
        self.answer([run(101, run_attempt=2)], j101=GREEN_JOBS)
        r = self.run_script()
        self.assertExit(r, 0, f"require-green: OK {SHA[:12]}: 1 of 1 runs green", "  run 101 push attempt 2: success")

    def test_a_green_manual_run_alone_passes_the_cli_pin_commit_case(self):
        self.answer([run(202, event="workflow_dispatch", head_branch="main")], j202=GREEN_JOBS)
        r = self.run_script()
        self.assertExit(r, 0, f"require-green: OK {SHA[:12]}: 1 of 1 runs green",
                        "  run 202 workflow_dispatch attempt 1: success")

    def test_a_red_manual_run_on_another_branch_does_not_block_a_green_main(self):
        self.answer([run(101), run(202, event="workflow_dispatch", head_branch="some-branch", conclusion="failure")],
                    j101=GREEN_JOBS)
        self.assertExit(self.run_script(), 0, "1 of 1 runs green")

    def test_a_green_push_run_and_a_green_manual_run_both_count(self):
        self.answer([run(101), run(202, event="workflow_dispatch")], j101=GREEN_JOBS, j202=GREEN_JOBS)
        r = self.run_script()
        self.assertExit(r, 0, f"require-green: OK {SHA[:12]}: 2 of 2 runs green",
                        "  run 101 push attempt 1: success", "  run 202 workflow_dispatch attempt 1: success")
        self.assertEqual(len(self.calls()), 3)

    def test_runs_that_do_not_count_are_ignored_even_when_red(self):
        runs = [run(101),
                run(301, event="pull_request", head_branch="feature", conclusion="failure"),
                run(302, event="push", head_branch="v1.2.3", conclusion="failure"),
                run(303, event="push", head_branch="feature", conclusion="failure"),
                run(304, path=".github/workflows/release.yml", conclusion="failure"),
                run(305, head_sha="f" * 40, conclusion="failure"),
                run(306, event="schedule", conclusion="failure")]
        self.answer(runs, j101=GREEN_JOBS)
        r = self.run_script()
        self.assertExit(r, 0, f"require-green: OK {SHA[:12]}: 1 of 1 runs green")
        self.assertEqual(self.calls(), [["api", runs_url()], ["api", jobs_url(101)]])

    def test_the_workflow_option_names_another_file(self):
        self.answer([run(101), run(102, path=".github/workflows/other.yml")], j102=GREEN_JOBS)
        r = self.run_script(extra=["--workflow", "other.yml"])
        self.assertExit(r, 0, f"require-green: OK {SHA[:12]}: 1 of 1 runs green", "  run 102 push attempt 1: success")

    def test_other_jobs_do_not_matter_only_all_green_does(self):
        self.answer([run(101)], j101=jobs(("lint", "failure"), ("all green", "success")))
        self.assertExit(self.run_script(), 0, "1 of 1 runs green")


class TestNoCountedRun(GhCase):
    MANUAL = "gh workflow run ci.yml -R Realm-ID/cli --ref main"

    def assertNoRun(self, r):
        self.assertExit(r, 1, f"require-green: REFUSED {SHA[:12]}: no ci.yml run", self.MANUAL,
                        "only if this commit is the tip of main")

    def test_no_run_at_all(self):
        self.answer([])
        r = self.run_script()
        self.assertNoRun(r)
        self.assertEqual(self.calls(), [["api", runs_url()]])

    def test_only_a_tag_run(self):
        self.answer([run(101, event="push", head_branch="v1.2.3")])
        self.assertNoRun(self.run_script())

    def test_only_a_green_manual_run_on_another_branch(self):
        """Owner ruling 2026-12-16: only runs on main count, so an unmerged commit cannot be tagged."""
        self.answer([run(202, event="workflow_dispatch", head_branch="some-branch")], j202=GREEN_JOBS)
        self.assertNoRun(self.run_script())

    def test_only_a_pull_request_run(self):
        self.answer([run(101, event="pull_request", head_branch="feature")])
        self.assertNoRun(self.run_script())

    def test_only_a_run_of_another_workflow(self):
        self.answer([run(101, path=".github/workflows/release.yml")])
        self.assertNoRun(self.run_script())

    def test_only_a_run_of_another_commit(self):
        self.answer([run(101, head_sha="f" * 40)])
        self.assertNoRun(self.run_script())

    def test_only_a_push_run_on_a_branch_other_than_main(self):
        self.answer([run(101, event="push", head_branch="feature")])
        self.assertNoRun(self.run_script())


class TestRefused(GhCase):
    def test_a_run_that_is_still_running(self):
        for status in ("in_progress", "queued", "waiting", "requested"):
            self.answer([run(101, status=status, conclusion=None)])
            r = self.run_script()
            self.assertExit(r, 1, f"run 101 is still {status}")
        self.assertEqual([c for c in self.calls() if "jobs" in c[1]], [], "asked for jobs of an unfinished run")

    def test_no_waiting_and_no_retry(self):
        self.answer([run(101, status="in_progress", conclusion=None)])
        r = self.run_script()
        self.assertExit(r, 1, "run 101 is still in_progress")
        self.assertEqual(self.calls(), [["api", runs_url()]])

    def test_a_re_run_in_progress_counts_as_unfinished(self):
        self.answer([run(101, status="in_progress", conclusion=None, run_attempt=2)])
        self.assertExit(self.run_script(), 1, "run 101 is still in_progress")

    def test_a_red_run(self):
        self.answer([run(101, conclusion="failure")])
        r = self.run_script()
        self.assertExit(r, 1, "run 101 is failure", "re-run that run on GitHub, or push a fix")
        self.assertEqual(self.calls(), [["api", runs_url()]])

    def test_a_cancelled_run(self):
        self.answer([run(101, conclusion="cancelled")])
        self.assertExit(self.run_script(), 1, "run 101 is cancelled", "re-run that run on GitHub, or push a fix")

    def test_skipped_neutral_and_timed_out_are_not_green(self):
        for conclusion in ("skipped", "neutral", "timed_out", "action_required"):
            self.answer([run(101, conclusion=conclusion)])
            self.assertExit(self.run_script(), 1, f"run 101 is {conclusion}")

    def test_a_red_push_run_is_not_cleared_by_a_later_green_manual_run(self):
        self.answer([run(101, conclusion="failure", created_at="2026-12-15T10:00:00Z"),
                     run(202, event="workflow_dispatch", created_at="2026-12-15T11:00:00Z")], j202=GREEN_JOBS)
        self.assertExit(self.run_script(), 1, "run 101 is failure", "re-run that run on GitHub, or push a fix")

    def test_the_order_of_the_answer_does_not_matter(self):
        self.answer([run(202, event="workflow_dispatch"), run(101, conclusion="failure")], j202=GREEN_JOBS)
        self.assertExit(self.run_script(), 1, "run 101 is failure")

    def test_a_green_push_run_is_not_enough_when_a_manual_run_is_red(self):
        self.answer([run(101), run(202, event="workflow_dispatch", conclusion="failure")], j101=GREEN_JOBS)
        self.assertExit(self.run_script(), 1, "run 202 is failure", "re-run that run on GitHub, or push a fix")

    def test_all_green_skipped(self):
        self.answer([run(101)], j101=jobs(("lint", "success"), ("all green", "skipped")))
        self.assertExit(self.run_script(), 1, "run 101: job 'all green' is skipped")

    def test_all_green_absent(self):
        self.answer([run(101)], j101=jobs(("lint", "success"), ("test", "success")))
        self.assertExit(self.run_script(), 1, "run 101: job 'all green' is absent")

    def test_all_green_failed(self):
        self.answer([run(101)], j101=jobs(("all green", "failure")))
        self.assertExit(self.run_script(), 1, "run 101: job 'all green' is failure")

    def test_all_green_neutral_is_not_green(self):
        self.answer([run(101)], j101=jobs(("all green", "neutral")))
        self.assertExit(self.run_script(), 1, "run 101: job 'all green' is neutral")

    def test_a_job_with_a_different_case_name_is_absent(self):
        self.answer([run(101)], j101=jobs(("All Green", "success")))
        self.assertExit(self.run_script(), 1, "run 101: job 'all green' is absent")

    def test_two_jobs_named_all_green_are_not_exactly_one(self):
        self.answer([run(101)], j101=jobs(("all green", "success"), ("all green", "success")))
        r = self.run_script()
        self.assertExit(r, 1, "run 101")
        self.assertNoVerdictOk(r)

    def test_the_jobs_call_is_made_once_per_green_looking_run(self):
        self.answer([run(101), run(202, event="workflow_dispatch")], j101=GREEN_JOBS,
                    j202=jobs(("all green", "skipped")))
        r = self.run_script()
        self.assertExit(r, 1, "run 202: job 'all green' is skipped")
        self.assertEqual(sorted(c[1] for c in self.calls() if "jobs" in c[1]), sorted([jobs_url(101), jobs_url(202)]))


class TestUnusableInput(GhCase):
    def test_a_short_commit_id_is_refused_before_any_call(self):
        self.answer([])
        r = self.run_script(sha="15e84d80")
        self.assertExit(r, 2, "require-green: --sha must be the full 40-character commit id")
        self.assertEqual(self.calls(), [])

    def test_a_40_character_id_that_is_not_hex_is_refused(self):
        self.answer([])
        r = self.run_script(sha="g" * 40)
        self.assertExit(r, 2, "require-green: --sha must be the full 40-character commit id")
        self.assertEqual(self.calls(), [])

    def test_a_branch_name_is_refused(self):
        r = self.run_script(sha="main")
        self.assertExit(r, 2, "require-green: --sha must be the full 40-character commit id")
        self.assertEqual(self.calls(), [])

    def test_gh_not_installed(self):
        empty = tempfile.mkdtemp(dir=SCRATCH)
        self.addCleanup(shutil.rmtree, empty, True)
        r = self.run_script(path=empty)
        self.assertExit(r, 2, "require-green: CANNOT VERIFY: gh is not installed")

    def test_gh_logged_out_exit_4(self):
        self.responses[runs_url()] = {"rc": 4, "raw": "", "stderr": "authentication required\n"}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY", "gh auth login")
        self.assertNoVerdictOk(r)

    def test_a_network_error_is_cannot_verify_with_gh_stderr(self):
        self.responses[runs_url()] = {"rc": 1, "raw": "", "stderr": "error connecting to api.github.com marker-neterr\n"}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY", "marker-neterr")

    def test_any_other_gh_failure_is_cannot_verify_with_gh_stderr(self):
        self.responses[runs_url()] = {"rc": 1, "raw": "", "stderr": "HTTP 502: bad gateway marker-502\n"}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY", "marker-502")

    def test_a_failing_jobs_call_is_cannot_verify_not_a_verdict(self):
        self.answer([run(101)])
        self.responses[jobs_url(101)] = {"rc": 1, "raw": "", "stderr": "HTTP 500 marker-jobs\n"}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY", "marker-jobs")
        self.assertNoVerdictOk(r)

    def test_an_answer_that_is_not_json_is_cannot_verify(self):
        self.responses[runs_url()] = {"rc": 0, "raw": "<html>not json</html>"}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY")
        self.assertNoVerdictOk(r)

    def test_a_jobs_answer_that_is_not_json_is_cannot_verify(self):
        self.answer([run(101)])
        self.responses[jobs_url(101)] = {"rc": 0, "raw": "not json"}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY")
        self.assertNoVerdictOk(r)

    def test_an_answer_that_is_a_json_list_is_cannot_verify_not_a_traceback(self):
        self.responses[runs_url()] = {"rc": 0, "json": []}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY")
        self.assertNotIn("Traceback", r.all)

    def test_a_jobs_answer_that_is_a_json_list_is_cannot_verify(self):
        self.answer([run(101)])
        self.responses[jobs_url(101)] = {"rc": 0, "json": []}
        r = self.run_script()
        self.assertExit(r, 2, "require-green: CANNOT VERIFY")
        self.assertNotIn("Traceback", r.all)

    def test_a_total_count_larger_than_the_list_gives_no_verdict(self):
        """The message is not fixed by the contract; the gh calls prove the script ran."""
        self.answer([run(101)], total=3, j101=GREEN_JOBS)
        r = self.run_script()
        self.assertEqual(r.returncode, 2, r.all)
        self.assertIn("require-green:", r.all)
        self.assertNoVerdictOk(r)
        self.assertEqual(self.calls()[0], ["api", runs_url()], "the script did not ask gh")

    def test_an_unexpected_call_would_exit_99_so_the_fake_is_strict(self):
        self.answer([run(101)], j101=GREEN_JOBS)
        with open(os.path.join(self.bin, "scenario.json"), "w") as fh:
            json.dump({"responses": self.responses}, fh)
        for argv in (["run", "list", "--json", "x"], ["api", runs_url() + "&x=1"], ["api", "--paginate", runs_url()],
                     ["api", runs_url(), "--jq", ".total_count"]):
            r = subprocess.run([os.path.join(self.bin, "gh"), *argv], capture_output=True, text=True)
            self.assertEqual(r.returncode, 99, argv)
        r = subprocess.run([os.path.join(self.bin, "gh"), "api", runs_url()], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)


class TestSource(unittest.TestCase):
    def test_stdlib_only(self):
        self.assertTrue(os.path.exists(SCRIPT), "no scripts/require_green.py")
        with open(SCRIPT) as fh:
            tree = ast.parse(fh.read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module:
                mods.add(n.module.split(".")[0])
        self.assertEqual(sorted(m for m in mods if m not in sys.stdlib_module_names), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
