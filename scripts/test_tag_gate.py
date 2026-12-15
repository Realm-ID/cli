#!/usr/bin/env python3
"""scripts/tag_gate.py refuses a release tag that is not releasable.

The gate reads TAG, PUSH_TAG_COUNT and PUSH_TAGS_FILE from the environment and, per tag, checks the
form, that it is annotated, that `make release-check` passes in a throwaway clone at the tagged
commit, and that `scripts/require_green.py` finds a green CI run for that commit.

Each test runs a COPY of tag_gate.py (the pusher's copy) from a temporary scripts/ directory that
holds a stub require_green.py, so the gate's own logic is judged alone. Two tests run the real
adjacent require_green.py with a fake `gh`. The fixture's own Makefile has a `release-check` that
records which commit's files it read. A refusal test asserts the exact exit code and the message.
Nothing here imports the script under test, and nothing reaches the network.

Usage:  python3 scripts/test_tag_gate.py
"""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TAG_GATE = os.path.join(HERE, "tag_gate.py")
SCRATCH = os.path.join(ROOT, ".scratch", "test-tmp")
REPO = "example-org/example-repo"
ZERO = "0" * 40
STRAY = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL", "TAG", "VERSION")


def _git_local_vars():
    out = subprocess.run(["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True)
    return out.stdout.split()


def clean_env(**extra):
    drop = set(_git_local_vars()) | set(STRAY) | {"RELEASE_CHECK_PUSHING_TAG"}
    env = {k: v for k, v in os.environ.items() if k not in drop and not k.startswith("PUSH_")}
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env.update(extra)
    return env


def git(cwd, *args):
    return subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True,
                          env=clean_env(), check=True).stdout.strip()


# `release-check` records what it saw. RC_RECORD names the log, set by the test. `marker.txt` holds
# a label per commit; the value `fail` makes the recipe fail after printing a recognisable line.
FIXTURE_MAKEFILE = """.PHONY: release-check
release-check:
\t@echo "VERSION=$(VERSION) PUSHING=$$RELEASE_CHECK_PUSHING_TAG marker=$$(cat marker.txt)" >> "$$RC_RECORD"
\t@echo "head=$$(git rev-parse HEAD) pwd=$$(pwd -P) origin=$$(git remote get-url origin)" >> "$$RC_RECORD"
\t@echo "gitvars=$$(env | grep -c '^GIT_') pushvars=$$(env | grep -c '^PUSH_') tagenv=$$TAG" >> "$$RC_RECORD"
\t@echo "RC-OUTPUT-LINE marker=$$(cat marker.txt)"
\t@test "$$(cat marker.txt)" != fail
"""

# A stand-in for require_green.py: records its arguments, fails for the shas named in RG_FAIL.
STUB_REQUIRE_GREEN = """#!/usr/bin/env python3
import os, sys
with open(os.environ["RG_RECORD"], "a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
args = dict(zip(sys.argv[1::2], sys.argv[2::2]))
if args.get("--sha") in os.environ.get("RG_FAIL", "").split():
    print("STUB-RG-OUTPUT-LINE no ci.yml run for " + args["--sha"])
    sys.exit(1)
print("stub require_green ok")
"""


class GateCase(unittest.TestCase):
    def tmp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        d = tempfile.mkdtemp(dir=SCRATCH)
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def write(self, d, name, text):
        with open(os.path.join(d, name), "w") as fh:
            fh.write(text)

    def setUp(self):
        self.origin = self.tmp()                       # the repo's own origin (a local bare repo)
        git(self.origin, "init", "-q", "--bare")
        self.dir = self.tmp()                          # the fixture, `--root`
        d = self.dir
        git(d, "init", "-q", "-b", "main")
        for k, v in (("user.email", "t@example.invalid"), ("user.name", "t"), ("tag.annotate", "false"),
                     ("tag.gpgSign", "false"), ("commit.gpgSign", "false")):
            git(d, "config", k, v)
        git(d, "remote", "add", "origin", self.origin)
        self.write(d, ".gitignore", ".scratch/\n")
        self.write(d, "Makefile", FIXTURE_MAKEFILE)
        self.commits = {}
        self.commit("first")
        # the pusher's scripts/ dir: a COPY of the script under test, plus the stub
        self.scripts = self.tmp()
        self.have_script = os.path.exists(TAG_GATE)
        if self.have_script:
            shutil.copy(TAG_GATE, os.path.join(self.scripts, "tag_gate.py"))
        self.write(self.scripts, "require_green.py", STUB_REQUIRE_GREEN)
        self.rc_record = os.path.join(self.tmp(), "rc.log")
        self.rg_record = os.path.join(self.tmp(), "rg.log")

    def commit(self, label, marker=None):
        self.write(self.dir, "marker.txt", (marker or label) + "\n")
        git(self.dir, "add", ".")
        git(self.dir, "commit", "-q", "-m", label)
        self.commits[label] = git(self.dir, "rev-parse", "HEAD")
        return self.commits[label]

    def tag(self, name, label=None, annotated=True):
        commit = self.commits[label] if label else "HEAD"
        if annotated:
            git(self.dir, "tag", "-a", name, "-m", name, commit)
        else:
            git(self.dir, "tag", name, commit)

    def sha(self, label):
        return self.commits[label]

    def lines_file(self, rows):
        p = os.path.join(self.tmp(), "tags")
        with open(p, "w") as fh:
            for row in rows:
                fh.write(("\t".join(row) if isinstance(row, (list, tuple)) else row) + "\n")
        return p

    def gate_row(self, tag, label, kind="tag"):
        return (tag, self.sha(label), kind)

    def run_gate(self, rows=None, count=None, script=None, args=None, **env):
        """Run tag_gate.py. `rows` become the tags file; `count` defaults to len(rows)."""
        script = script or os.path.join(self.scripts, "tag_gate.py")
        self.assertTrue(os.path.exists(TAG_GATE), "no scripts/tag_gate.py")
        e = clean_env(RC_RECORD=self.rc_record, RG_RECORD=self.rg_record)
        if rows is not None:
            e["PUSH_TAGS_FILE"] = self.lines_file(rows)
            e["PUSH_TAG_COUNT"] = str(len(rows) if count is None else count)
        elif count is not None:
            e["PUSH_TAG_COUNT"] = str(count)
        e.update(env)
        for k in [k for k, v in e.items() if v is None]:
            del e[k]
        cmd = [sys.executable, script, "--root", self.dir, "--repo", REPO] if args is None else [sys.executable, script, *args]
        r = subprocess.run(cmd, capture_output=True, text=True, env=e)
        r.all = r.stdout + r.stderr
        return r

    def assertExit(self, r, code, *needles):
        self.assertEqual(r.returncode, code, r.all)
        for n in needles:
            self.assertIn(n, r.all)

    def rc_log(self):
        if not os.path.exists(self.rc_record):
            return ""
        with open(self.rc_record) as fh:
            return fh.read()

    def rg_log(self):
        if not os.path.exists(self.rg_record):
            return []
        with open(self.rg_record) as fh:
            return fh.read().splitlines()

    def clones_left(self):
        s = os.path.join(self.dir, ".scratch")
        return [n for n in (os.listdir(s) if os.path.isdir(s) else []) if n.startswith("tag-gate.")]


class TestInputs(GateCase):
    def test_stdlib_only(self):
        self.assertTrue(os.path.exists(TAG_GATE), "no scripts/tag_gate.py")
        with open(TAG_GATE) as fh:
            tree = ast.parse(fh.read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module:
                mods.add(n.module.split(".")[0])
        self.assertEqual(sorted(m for m in mods if m not in sys.stdlib_module_names), [])

    def test_tag_forms_table_is_at_the_top_of_the_file(self):
        self.assertTrue(os.path.exists(TAG_GATE), "no scripts/tag_gate.py")
        with open(TAG_GATE) as fh:
            self.assertIn("TAG_FORMS", fh.read())

    def test_tag_with_a_count_is_refused(self):
        self.tag("v1.0.0")
        r = self.run_gate(TAG="v1.0.0", PUSH_TAG_COUNT="1")
        self.assertExit(r, 2, "tag-gate: TAG cannot be combined with PUSH_TAG_COUNT or PUSH_TAGS_FILE")

    def test_tag_with_a_file_is_refused(self):
        self.tag("v1.0.0")
        r = self.run_gate(TAG="v1.0.0", PUSH_TAGS_FILE=self.lines_file([]))
        self.assertExit(r, 2, "tag-gate: TAG cannot be combined with PUSH_TAG_COUNT or PUSH_TAGS_FILE")

    def test_tag_with_both_is_refused(self):
        self.tag("v1.0.0")
        r = self.run_gate([self.gate_row("v1.0.0", "first")], TAG="v1.0.0")
        self.assertExit(r, 2, "tag-gate: TAG cannot be combined with PUSH_TAG_COUNT or PUSH_TAGS_FILE")

    def test_tag_alone_that_does_not_exist_is_refused(self):
        r = self.run_gate(TAG="v9.9.9")
        self.assertExit(r, 2, "tag-gate: tag 'v9.9.9' does not exist")

    def test_tag_alone_resolves_the_tag_in_the_root_and_passes(self):
        self.tag("v1.0.0")
        r = self.run_gate(TAG="v1.0.0")
        self.assertExit(r, 0, "tag-gate: examined 1 of 1 tags")
        self.assertNotIn("refused", r.all.split("examined")[-1])
        self.assertIn("marker=first", self.rc_log())
        self.assertRegex(self.rc_log(), r"tagenv=\n")      # TAG is not passed on to release-check
        self.assertEqual(self.rg_log(), [f"--sha {self.sha('first')} --repo {REPO}"])

    def test_tag_alone_lightweight_is_refused(self):
        self.tag("v1.0.0", annotated=False)
        r = self.run_gate(TAG="v1.0.0")
        self.assertExit(r, 1, "tag-gate: REFUSED v1.0.0: lightweight tag")

    def test_an_empty_tag_is_the_same_as_unset(self):
        r = self.run_gate(count=0, TAG="")
        self.assertExit(r, 0, "tag-gate: examined 0 of 0 tags")

    def test_neither_tag_nor_count_is_refused_with_a_hint(self):
        r = self.run_gate()
        self.assertExit(r, 2, "tag-gate: PUSH_TAG_COUNT is not set", "PUSH_TAG_COUNT=0")

    def test_an_empty_count_is_the_same_as_unset(self):
        r = self.run_gate(PUSH_TAG_COUNT="")
        self.assertExit(r, 2, "tag-gate: PUSH_TAG_COUNT is not set", "PUSH_TAG_COUNT=0")

    def test_count_that_is_not_a_number_is_refused(self):
        for bad in ("abc", "-1", "1.5", "1 2", "0x1"):
            r = self.run_gate(PUSH_TAG_COUNT=bad)
            self.assertExit(r, 2, "tag-gate: PUSH_TAG_COUNT is not a number")

    def test_count_zero_by_hand_passes_with_zero_of_zero(self):
        r = self.run_gate(PUSH_TAG_COUNT="0")
        self.assertExit(r, 0, "tag-gate: examined 0 of 0 tags")
        self.assertEqual((self.rc_log(), self.rg_log()), ("", []))

    def test_count_zero_with_an_empty_file_passes(self):
        r = self.run_gate([], count=0)
        self.assertExit(r, 0, "tag-gate: examined 0 of 0 tags")

    def test_count_zero_with_a_file_variable_naming_a_missing_file_is_refused(self):
        r = self.run_gate(PUSH_TAG_COUNT="0", PUSH_TAGS_FILE=os.path.join(self.tmp(), "nope"))
        self.assertExit(r, 2, "tag-gate: PUSH_TAGS_FILE is missing")

    def test_count_one_without_a_file_variable_is_refused(self):
        r = self.run_gate(PUSH_TAG_COUNT="1")
        self.assertExit(r, 2, "tag-gate: PUSH_TAGS_FILE is missing")

    def test_count_one_with_a_missing_file_is_refused(self):
        r = self.run_gate(PUSH_TAG_COUNT="1", PUSH_TAGS_FILE=os.path.join(self.tmp(), "nope"))
        self.assertExit(r, 2, "tag-gate: PUSH_TAGS_FILE is missing")

    def test_count_one_with_an_empty_file_is_refused(self):
        r = self.run_gate([], count=1)
        self.assertExit(r, 2, "tag-gate: PUSH_TAG_COUNT is 1 but the tags file has 0")

    def test_count_one_with_two_lines_is_refused(self):
        self.tag("v1.0.0")
        self.tag("v1.0.1")
        r = self.run_gate([self.gate_row("v1.0.0", "first"), self.gate_row("v1.0.1", "first")], count=1)
        self.assertExit(r, 2, "tag-gate: PUSH_TAG_COUNT is 1 but the tags file has 2")
        self.assertEqual(self.rc_log(), "")

    def test_count_two_with_one_line_is_refused(self):
        self.tag("v1.0.0")
        r = self.run_gate([self.gate_row("v1.0.0", "first")], count=2)
        self.assertExit(r, 2, "tag-gate: PUSH_TAG_COUNT is 2 but the tags file has 1")

    def test_a_line_with_too_few_fields_is_refused(self):
        r = self.run_gate([("v1.0.0", self.sha("first"))])
        self.assertExit(r, 2, "tag-gate: cannot read tags line")

    def test_a_line_with_too_many_fields_is_refused(self):
        r = self.run_gate([("v1.0.0", self.sha("first"), "tag", "extra")])
        self.assertExit(r, 2, "tag-gate: cannot read tags line")

    def test_a_line_split_by_spaces_instead_of_a_tab_is_refused(self):
        r = self.run_gate([f"v1.0.0 {self.sha('first')} tag"])
        self.assertExit(r, 2, "tag-gate: cannot read tags line")


class TestPerTag(GateCase):
    def test_a_release_tag_that_passes_everything(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertExit(r, 0)
        self.assertRegex(r.all, r"(?m)^tag-gate: examined 1 of 1 tags$")
        self.assertNotIn("REFUSED", r.all)

    def test_release_check_gets_the_version_and_the_pushing_tag(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertExit(r, 0)
        self.assertIn("VERSION=1.2.3 PUSHING=v1.2.3", self.rc_log())

    def test_require_green_gets_the_commit_and_the_repo(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertExit(r, 0)
        self.assertEqual(self.rg_log(), [f"--sha {self.sha('first')} --repo {REPO}"])

    def test_unknown_forms_are_refused_and_nothing_else_runs(self):
        for name in ("v1.0", "v1.0.0-rc1", "V1.0.0", "release-1", "1.0.0", "v1.0.0.0", "go/v1.0.0"):
            self.tag(name.replace("/", "-"))
            r = self.run_gate([(name, self.sha("first"), "tag")])
            self.assertExit(r, 1, f"tag-gate: REFUSED {name}: unknown tag form",
                            f"  fix it, then delete the local tag: git tag -d {name}",
                            "tag-gate: examined 1 of 1 tags, 1 refused")
        self.assertEqual((self.rc_log(), self.rg_log()), ("", []))

    def test_a_lightweight_tag_is_refused_before_anything_runs(self):
        self.tag("v1.2.3", annotated=False)
        r = self.run_gate([self.gate_row("v1.2.3", "first", "commit")])
        self.assertExit(r, 1, "tag-gate: REFUSED v1.2.3: lightweight tag",
                        "  fix it, then delete the local tag: git tag -d v1.2.3",
                        "tag-gate: examined 1 of 1 tags, 1 refused")
        self.assertEqual((self.rc_log(), self.rg_log()), ("", []))

    def test_form_is_judged_before_annotation(self):
        r = self.run_gate([("v1.0", self.sha("first"), "commit")])
        self.assertExit(r, 1, "tag-gate: REFUSED v1.0: unknown tag form")
        self.assertNotIn("lightweight", r.all)

    def test_a_tag_that_peels_to_no_commit_is_refused_before_anything_runs(self):
        # The hook writes `-` as the commit when the pushed object does not peel to a commit.
        r = self.run_gate([("v1.2.3", "-", "tag")])
        self.assertExit(r, 1, "tag-gate: REFUSED v1.2.3: not a commit",
                        "  fix it, then delete the local tag: git tag -d v1.2.3",
                        "tag-gate: examined 1 of 1 tags, 1 refused")
        self.assertEqual((self.rc_log(), self.rg_log()), ("", []))

    def test_not_a_commit_is_judged_after_the_form_and_before_annotation(self):
        r = self.run_gate([("v1.0", "-", "commit"), ("v1.2.3", "-", "commit")])
        self.assertExit(r, 1, "tag-gate: REFUSED v1.0: unknown tag form",
                        "tag-gate: REFUSED v1.2.3: not a commit",
                        "tag-gate: examined 2 of 2 tags, 2 refused")
        self.assertNotIn("lightweight", r.all)

    def test_annotation_is_judged_before_release_check(self):
        self.commit("bad", marker="fail")
        r = self.run_gate([self.gate_row("v1.2.3", "bad", "commit")])
        self.assertExit(r, 1, "tag-gate: REFUSED v1.2.3: lightweight tag")
        self.assertEqual(self.rc_log(), "")

    def test_a_failing_release_check_is_refused_with_its_output(self):
        self.commit("bad", marker="fail")
        self.tag("v1.2.3", "bad")
        r = self.run_gate([self.gate_row("v1.2.3", "bad")])
        self.assertExit(r, 1, "tag-gate: REFUSED v1.2.3: release-check failed", "RC-OUTPUT-LINE marker=fail",
                        "  fix it, then delete the local tag: git tag -d v1.2.3",
                        "tag-gate: examined 1 of 1 tags, 1 refused")

    def test_release_check_is_judged_before_ci_and_ci_is_not_asked(self):
        self.commit("bad", marker="fail")
        self.tag("v1.2.3", "bad")
        r = self.run_gate([self.gate_row("v1.2.3", "bad")], RG_FAIL=self.sha("bad"))
        self.assertExit(r, 1, "release-check failed")
        self.assertNotIn("CI is not green", r.all)
        self.assertEqual(self.rg_log(), [])

    def test_ci_that_is_not_green_is_refused_with_its_output(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")], RG_FAIL=self.sha("first"))
        self.assertExit(r, 1, "tag-gate: REFUSED v1.2.3: CI is not green",
                        "STUB-RG-OUTPUT-LINE no ci.yml run for " + self.sha("first"),
                        "  fix it, then delete the local tag: git tag -d v1.2.3",
                        "tag-gate: examined 1 of 1 tags, 1 refused")

    def test_other_tags_are_still_judged_after_one_is_refused(self):
        self.commit("second")
        self.commit("bad", marker="fail")
        self.commit("fourth")
        self.tag("v1.0.0", "first")
        self.tag("v1.0.1", "bad")
        self.tag("v1.0.2", "fourth")
        rows = [self.gate_row("v1.0.0", "first"), self.gate_row("v1.0.1", "bad"), self.gate_row("v1.0.2", "fourth")]
        r = self.run_gate(rows)
        self.assertExit(r, 1, "tag-gate: REFUSED v1.0.1: release-check failed", "tag-gate: examined 3 of 3 tags, 1 refused")
        self.assertEqual(r.all.count("REFUSED"), 1)
        self.assertIn("marker=first", self.rc_log())
        self.assertIn("marker=fourth", self.rc_log())
        self.assertEqual(len(self.rg_log()), 2)

    def test_two_refusals_are_counted(self):
        self.tag("v1.0.0", annotated=False)
        rows = [self.gate_row("v1.0.0", "first", "commit"), ("junk", self.sha("first"), "tag")]
        r = self.run_gate(rows)
        self.assertExit(r, 1, "REFUSED v1.0.0: lightweight tag", "REFUSED junk: unknown tag form",
                        "tag-gate: examined 2 of 2 tags, 2 refused")

    def test_a_tag_stops_at_its_first_refusal(self):
        self.commit("bad", marker="fail")
        self.tag("v1.0.0", "bad")
        r = self.run_gate([self.gate_row("v1.0.0", "bad")], RG_FAIL=self.sha("bad"))
        self.assertEqual(r.all.count("REFUSED v1.0.0"), 1)


class TestTaggedCommitNotCheckedOut(GateCase):
    def moved_on_and_dirty(self):
        self.tag("v1.2.3", "first")
        self.commit("later", marker="later-head")
        self.write(self.dir, "marker.txt", "dirty-working-copy\n")
        self.write(self.dir, "untracked.txt", "x")
        self.head_before = git(self.dir, "rev-parse", "HEAD")

    def test_an_older_green_commit_passes_with_head_moved_on_and_the_tree_dirty(self):
        self.moved_on_and_dirty()
        r = self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertExit(r, 0, "tag-gate: examined 1 of 1 tags")

    def test_release_check_reads_the_tagged_commits_files(self):
        self.moved_on_and_dirty()
        r = self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertExit(r, 0)
        log = self.rc_log()
        self.assertIn("marker=first", log)
        self.assertNotIn("later-head", log)
        self.assertNotIn("dirty-working-copy", log)
        self.assertIn(f"head={self.sha('first')} ", log)

    def test_the_working_tree_and_head_are_untouched(self):
        self.moved_on_and_dirty()
        self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertEqual(git(self.dir, "rev-parse", "HEAD"), self.head_before)
        with open(os.path.join(self.dir, "marker.txt")) as fh:
            self.assertEqual(fh.read(), "dirty-working-copy\n")
        self.assertTrue(os.path.exists(os.path.join(self.dir, "untracked.txt")))

    def test_the_gate_asks_about_the_tagged_commit_not_head(self):
        self.moved_on_and_dirty()
        self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertEqual(self.rg_log(), [f"--sha {self.sha('first')} --repo {REPO}"])


class TestThrowawayClone(GateCase):
    def test_the_clone_lives_under_scratch_and_is_checked_out_detached_at_the_commit(self):
        self.tag("v1.2.3")
        self.run_gate([self.gate_row("v1.2.3", "first")])
        m = re.search(r"pwd=(\S+)", self.rc_log())
        self.assertIsNotNone(m, "release-check did not run")
        want = os.path.join(os.path.realpath(self.dir), ".scratch")
        self.assertRegex(m.group(1), "^" + re.escape(want) + r"/tag-gate\.[^/]+/repo$")
        self.assertNotEqual(os.path.realpath(m.group(1)), os.path.realpath(self.dir))

    def test_the_clones_origin_is_the_repos_own_origin(self):
        self.tag("v1.2.3")
        self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertIn(f"origin={self.origin}", self.rc_log())

    def test_the_clone_is_deleted_after_success(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")])
        self.assertExit(r, 0)
        self.assertIn("pwd=", self.rc_log())
        self.assertEqual(self.clones_left(), [])

    def test_the_clone_is_deleted_after_a_failed_release_check(self):
        self.commit("bad", marker="fail")
        self.tag("v1.2.3", "bad")
        r = self.run_gate([self.gate_row("v1.2.3", "bad")])
        self.assertExit(r, 1, "release-check failed")
        self.assertIn("pwd=", self.rc_log())
        self.assertEqual(self.clones_left(), [])

    def test_the_clone_is_deleted_after_a_ci_refusal(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")], RG_FAIL=self.sha("first"))
        self.assertExit(r, 1, "CI is not green")
        self.assertEqual(self.clones_left(), [])

    def test_release_check_sees_no_git_make_tag_or_push_variables(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")], GIT_MARKER="1", GIT_EDITOR="true", PUSH_KIND="tag")
        self.assertExit(r, 0)
        self.assertIn("gitvars=0 pushvars=0 tagenv=", self.rc_log())
        self.assertNotIn("tagenv=v", self.rc_log())

    def test_makeflags_n_in_the_environment_does_not_turn_release_check_into_a_dry_run(self):
        self.tag("v1.2.3")
        r = self.run_gate([self.gate_row("v1.2.3", "first")], MAKEFLAGS="n")
        self.assertExit(r, 0)
        self.assertIn("marker=first", self.rc_log(), "MAKEFLAGS=n made release-check a dry run")

    def test_gnumakeflags_i_does_not_hide_a_failing_release_check(self):
        self.commit("bad", marker="fail")
        self.tag("v1.2.3", "bad")
        r = self.run_gate([self.gate_row("v1.2.3", "bad")], GNUMAKEFLAGS="-i")
        self.assertExit(r, 1, "tag-gate: REFUSED v1.2.3: release-check failed")


class FakeGhCase(GateCase):
    """Real adjacent require_green.py, with a fake `gh` that answers green or nothing."""
    def fake_gh(self, runs):
        b = self.tmp()
        path = os.path.join(b, "gh")
        with open(path, "w") as fh:
            fh.write("""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
d = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "answers.json")))
if len(a) == 2 and a[0] == "api" and a[1] in d:
    print(json.dumps(d[a[1]]))
    sys.exit(0)
sys.stderr.write("fake gh: unexpected call: %r\\n" % (a,))
sys.exit(99)
""")
        os.chmod(path, 0o755)
        with open(os.path.join(b, "answers.json"), "w") as fh:
            json.dump(runs, fh)
        return b

    def answers(self, sha, green):
        key = f"repos/{REPO}/actions/runs?head_sha={sha}&per_page=100"
        if not green:
            return {key: {"total_count": 0, "workflow_runs": []}}
        run = {"id": 7, "path": ".github/workflows/ci.yml", "head_sha": sha, "event": "push",
               "head_branch": "main", "status": "completed", "conclusion": "success", "run_attempt": 1}
        return {key: {"total_count": 1, "workflow_runs": [run]},
                f"repos/{REPO}/actions/runs/7/jobs?per_page=100":
                    {"total_count": 1, "jobs": [{"name": "all green", "status": "completed", "conclusion": "success"}]}}


class TestEndToEnd(FakeGhCase):
    def run_real(self, green):
        """cli's own scripts/tag_gate.py, so its adjacent require_green.py is the one that runs."""
        self.tag("v1.2.3")
        b = self.fake_gh(self.answers(self.sha("first"), green))
        return self.run_gate([self.gate_row("v1.2.3", "first")], script=TAG_GATE, PATH=b + os.pathsep + os.environ["PATH"])

    def test_the_pushers_adjacent_require_green_is_used_and_passes_on_a_green_run(self):
        self.assertTrue(os.path.exists(os.path.join(HERE, "require_green.py")), "no scripts/require_green.py")
        r = self.run_real(True)
        self.assertExit(r, 0, "tag-gate: examined 1 of 1 tags")

    def test_a_commit_with_no_ci_run_is_refused_by_the_real_require_green(self):
        self.assertTrue(os.path.exists(os.path.join(HERE, "require_green.py")), "no scripts/require_green.py")
        r = self.run_real(False)
        self.assertExit(r, 1, "tag-gate: REFUSED v1.2.3: CI is not green", "require-green: REFUSED",
                        "no ci.yml run", "tag-gate: examined 1 of 1 tags, 1 refused")

    def test_the_tagged_commits_own_require_green_is_never_used(self):
        """The pusher's copy decides: a tagged commit cannot vouch for itself."""
        self.write(self.dir, "scripts-marker", "x")
        os.makedirs(os.path.join(self.dir, "scripts"))
        self.write(os.path.join(self.dir, "scripts"), "require_green.py", "import sys\nprint('TAGGED-COMMIT-COPY')\nsys.exit(1)\n")
        git(self.dir, "add", ".")
        git(self.dir, "commit", "-q", "-m", "with a hostile copy")
        self.commits["hostile"] = git(self.dir, "rev-parse", "HEAD")
        self.tag("v1.2.3", "hostile")
        r = self.run_gate([self.gate_row("v1.2.3", "hostile")])      # the stub beside the copied script
        self.assertExit(r, 0)
        self.assertNotIn("TAGGED-COMMIT-COPY", r.all)
        self.assertEqual(self.rg_log(), [f"--sha {self.sha('hostile')} --repo {REPO}"])


class TestMakefilePin(unittest.TestCase):
    def make(self, *args):
        env = clean_env()
        return subprocess.run(["make", *args], cwd=ROOT, capture_output=True, text=True, env=env)

    def test_tag_gate_recipe_is_exactly_the_script_with_root_and_repo(self):
        r = self.make("-n", "tag-gate")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip().splitlines(), ["python3 scripts/tag_gate.py --root . --repo Realm-ID/cli"])

    def test_tag_gate_is_in_local_checks_and_only_there(self):
        hd = tempfile.mkdtemp(dir=self._scratch())
        self.addCleanup(shutil.rmtree, hd, True)
        helper = os.path.join(hd, "print.mk")
        with open(helper, "w") as fh:
            fh.write("print-%:\n\t@echo '$($*)'\n")
        out = {}
        for name in ("LOCAL_CHECKS", "PREPUSH_CHECKS", "CI_ONLY_CHECKS"):
            r = subprocess.run(["make", "-s", "-f", os.path.join(ROOT, "Makefile"), "-f", helper, "print-" + name],
                               cwd=ROOT, capture_output=True, text=True, env=clean_env())
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotEqual(r.stdout.strip(), "", f"{name} is empty or undefined in the Makefile")
            out[name] = r.stdout.split()
        self.assertIn("tag-gate", out["LOCAL_CHECKS"])
        self.assertNotIn("tag-gate", out["PREPUSH_CHECKS"] + out["CI_ONLY_CHECKS"])

    def _scratch(self):
        os.makedirs(SCRATCH, exist_ok=True)
        return SCRATCH


if __name__ == "__main__":
    unittest.main(verbosity=2)
