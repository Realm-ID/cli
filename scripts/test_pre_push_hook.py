#!/usr/bin/env python3
"""The pre-push hook (.githooks/pre-push) gates the COMMIT BEING PUSHED and hands `make prepush`
the data it needs: the ranges, the tags, a count and a kind.

Ported from the reference hook tests, extended for cli: tags may go alone, a branch and a tag may
not go together, the REMOTE ref (not the local one) decides what is a tag, and the hook clears the
make and PUSH_* variables a shell could carry in.

A refusal test asserts the exit code AND the message, because a missing script also exits non-zero.
The hook is run as a subprocess; this file never imports anything under test.

Usage:  python3 scripts/test_pre_push_hook.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOOK = os.path.join(ROOT, ".githooks", "pre-push")
SCRATCH = os.path.join(ROOT, ".scratch", "test-tmp")
ZERO = "0" * 40
URL = "https://example.invalid/x.git"
# Names a shell may carry into the hook that must never reach make.
STRAY = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL", "TAG", "VERSION")
PUSH_VARS = ("PUSH_RANGES_FILE", "PUSH_TAGS_FILE", "PUSH_TAG_COUNT", "PUSH_KIND")


def _git_local_vars():
    out = subprocess.run(["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True)
    return out.stdout.split()


def clean_env(**extra):
    """The ambient environment minus everything that could leak in when this file runs inside a
    git hook or under make: git's local vars, the make family, TAG/VERSION and every PUSH_*."""
    drop = set(_git_local_vars()) | set(STRAY) | {"PRE_PUSH_GATE", "REALMID_SKIP_PREPUSH"}
    env = {k: v for k, v in os.environ.items() if k not in drop and not k.startswith("PUSH_")}
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env.update(extra)
    return env


def git(cwd, *args):
    return subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True,
                          env=clean_env(), check=True).stdout.strip()


MAKEFILE = """GATE_RC ?= 0
.PHONY: prepush
prepush:
\t@mkdir -p .scratch
\t@echo ran > .scratch/ran
\t@printf '%s' "$$PUSH_TAG_COUNT" > .scratch/count
\t@printf '%s' "$$PUSH_KIND" > .scratch/kind
\t@printf '%s' "$$TAG" > .scratch/tagenv
\t@exit $(GATE_RC)
"""


class HookCase(unittest.TestCase):
    def tmp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        d = tempfile.mkdtemp(dir=SCRATCH)
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def write(self, d, name, text):
        with open(os.path.join(d, name), "w") as fh:
            fh.write(text)

    def repo(self):
        """A fixture repo: .gitignore with .scratch/, a Makefile, two more commits. HEAD~1 exists."""
        d = self.tmp()
        git(d, "init", "-q", "-b", "main")
        for k, v in (("user.email", "t@example.invalid"), ("user.name", "t"), ("tag.annotate", "false"),
                     ("tag.gpgSign", "false"), ("commit.gpgSign", "false")):
            git(d, "config", k, v)
        self.write(d, ".gitignore", ".scratch/\n")
        self.write(d, "Makefile", MAKEFILE)
        self.write(d, "a", "a")
        git(d, "add", ".")
        git(d, "commit", "-q", "-m", "a")
        self.write(d, "b", "b")
        git(d, "add", "b")
        git(d, "commit", "-q", "-m", "b")
        return d

    def commit(self, d, name="c"):
        self.write(d, name, name)
        git(d, "add", name)
        git(d, "commit", "-q", "-m", name)
        return git(d, "rev-parse", "HEAD")

    def head(self, d):
        return git(d, "rev-parse", "HEAD")

    def fake_make(self, gate="true"):
        """A dir holding a `make` that records what it saw, then runs `gate`. The hook has no seam
        for replacing its gate, so the tests put this first on PATH. The hook deletes both of its
        files on exit, so the fake copies them aside while it runs."""
        b = self.tmp()
        path = os.path.join(b, "make")
        with open(path, "w") as fh:
            fh.write(f"""#!/usr/bin/env bash
rec="$(dirname "$0")"
printf 'called\\n' >> "$rec/calls"
printf '%s\\n' "$@" > "$rec/argv"
env > "$rec/env"
pwd -P > "$rec/pwd"
for v in PUSH_RANGES_FILE PUSH_TAGS_FILE; do
  p="${{!v:-}}"
  if [ -n "$p" ] && [ -f "$p" ]; then printf '%s' "$p" > "$rec/$v.path"; cp "$p" "$rec/$v"; fi
done
{gate}
""")
        os.chmod(path, 0o755)
        return b

    def run_hook(self, d, stdin, args=("origin", URL), gate="true", real_make=False, cwd=None, **env):
        self.assertTrue(os.path.exists(HOOK), "no .githooks/pre-push")
        e = clean_env(**env)
        b = None
        if not real_make:
            b = self.fake_make(gate)
            e["PATH"] = b + os.pathsep + e["PATH"]
        r = subprocess.run([HOOK, *args], cwd=cwd or d, input=stdin, capture_output=True, text=True, env=e)
        r.bindir = b
        r.fixture = d
        return r

    def push(self, d, *refspecs, gate="true"):
        """A real `git push` to a local bare repo with the hook installed through core.hooksPath."""
        self.assertTrue(os.path.exists(HOOK), "no .githooks/pre-push")
        bare = self.tmp()
        git(bare, "init", "-q", "--bare")
        git(d, "config", "core.hooksPath", os.path.dirname(HOOK))
        e = clean_env()
        b = self.fake_make(gate)
        e["PATH"] = b + os.pathsep + e["PATH"]
        r = subprocess.run(["git", "-C", d, "push", bare, *refspecs], capture_output=True, text=True, env=e)
        r.bindir = b
        r.bare = bare
        return r

    # ---- reading what the fake make saw ----
    def rec(self, r, name):
        path = os.path.join(r.bindir, name)
        if not os.path.exists(path):
            self.fail(f"make did not record '{name}' (make not run, or the hook did not provide it); "
                      f"hook stderr: {r.stderr.strip()}")
        with open(path) as fh:
            return fh.read()

    def made_called(self, r):
        return os.path.exists(os.path.join(r.bindir, "calls"))

    def make_env(self, r):
        class Env(dict):
            def __missing__(s, key):
                raise AssertionError(f"{key} is not in make's environment; hook stderr: {r.stderr.strip()}")
        env = Env()
        for line in self.rec(r, "env").splitlines():
            m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", line)
            if m:
                env[m.group(1)] = m.group(2)
        return env

    def ranges(self, r):
        self.assertTrue(os.path.exists(os.path.join(r.bindir, "PUSH_RANGES_FILE")),
                        "make saw no PUSH_RANGES_FILE file; hook stderr: " + r.stderr.strip())
        return self.rec(r, "PUSH_RANGES_FILE").splitlines()

    def tags(self, r):
        self.assertTrue(os.path.exists(os.path.join(r.bindir, "PUSH_TAGS_FILE")),
                        "make saw no PUSH_TAGS_FILE file; hook stderr: " + r.stderr.strip())
        return [line.split("\t") for line in self.rec(r, "PUSH_TAGS_FILE").splitlines()]

    def stdin_branch(self, d, name="main", remote_sha=ZERO):
        h = self.head(d)
        return f"refs/heads/{name} {h} refs/heads/{name} {remote_sha}\n"

    def stdin_tag(self, local_ref, local_sha, name, remote_sha=ZERO):
        return f"{local_ref} {local_sha} refs/tags/{name} {remote_sha}\n"

    def assertRefused(self, r, *needles):
        self.assertEqual(r.returncode, 1, r.stderr)
        for n in needles:
            self.assertIn(n, r.stderr)
        if r.bindir:
            self.assertFalse(self.made_called(r), "make ran although the hook refused")

    def no_hook_files_left(self, d):
        s = os.path.join(d, ".scratch")
        left = [n for n in (os.listdir(s) if os.path.isdir(s) else []) if n.startswith("pre-push-")]
        self.assertEqual(left, [], "hook left temporary files behind")


class TestHookBasics(HookCase):
    def test_hook_is_executable_bash_with_strict_mode(self):
        self.assertTrue(os.path.exists(HOOK), "no .githooks/pre-push")
        self.assertTrue(os.access(HOOK, os.X_OK), "hook is not executable")
        with open(HOOK) as fh:
            text = fh.read()
        self.assertTrue(text.startswith("#!") and "bash" in text.splitlines()[0], text.splitlines()[0])
        self.assertIn("set -euo pipefail", text)

    def test_passes_when_clean_head_and_gate_green(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_gate_runs_exactly_make_prepush(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rec(r, "argv").split(), ["prepush"])

    def test_make_runs_in_the_repo_top_even_from_a_subdirectory(self):
        d = self.repo()
        os.makedirs(os.path.join(d, "sub"))
        r = self.run_hook(d, self.stdin_branch(d), cwd=os.path.join(d, "sub"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rec(r, "pwd").strip(), os.path.realpath(d))

    def test_make_output_goes_to_stderr_not_stdout(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d), gate="echo marker-from-make")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("marker-from-make", r.stderr)
        self.assertNotIn("marker-from-make", r.stdout)

    def test_gate_failure_blocks_the_push_with_the_failure_message(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d), gate="false")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("pre-push: gate FAILED", r.stderr)
        self.assertIn("`make prepush PUSH_TAG_COUNT=0`", r.stderr)
        self.assertIn("suites run in GitHub CI", r.stderr)
        self.assertNotIn("make tag-gate", r.stderr)

    def test_gate_failure_on_a_tag_push_names_the_tag_gate_for_each_tag(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        git(d, "tag", "v1.0.1")
        stdin = (self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0")
                 + self.stdin_tag("refs/tags/v1.0.1", self.head(d), "v1.0.1"))
        r = self.run_hook(d, stdin, gate="false")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("pre-push: gate FAILED", r.stderr)
        self.assertIn("`make tag-gate TAG=v1.0.0`", r.stderr)
        self.assertIn("`make tag-gate TAG=v1.0.1`", r.stderr)
        self.assertNotIn("make prepush", r.stderr)

    def test_a_stray_pre_push_gate_variable_does_not_replace_the_gate(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d), gate="false", PRE_PUSH_GATE="true")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("gate FAILED", r.stderr)

    def test_hook_file_names_no_bypass(self):
        self.assertTrue(os.path.exists(HOOK), "no .githooks/pre-push")
        with open(HOOK) as fh:
            text = fh.read().lower()
        for word in ("no-verify", "skip_prepush", "bypass"):
            self.assertNotIn(word, text, f"the hook file names a bypass: {word}")

    def test_no_output_of_the_hook_names_a_bypass(self):
        d = self.repo()
        outs = [self.run_hook(d, self.stdin_branch(d), gate="false")]
        outs.append(self.run_hook(d, self.stdin_branch(d, "old", ZERO).replace(self.head(d), git(d, "rev-parse", "HEAD~1"))))
        self.write(d, "a", "dirty")
        outs.append(self.run_hook(d, self.stdin_branch(d)))
        both = f"refs/heads/main {self.head(d)} refs/heads/main {ZERO}\n" + self.stdin_tag("refs/tags/v1", self.head(d), "v1")
        outs.append(self.run_hook(d, both))
        for r in outs:
            self.assertNotEqual(r.stderr, "", "a run produced no output to check")
            text = (r.stderr + r.stdout).lower()
            for word in ("no-verify", "skip_prepush", "bypass"):
                self.assertNotIn(word, text)


class TestHookRefusals(HookCase):
    def test_h1_refuses_a_branch_ref_that_is_not_head(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        r = self.run_hook(d, f"refs/heads/old {older} refs/heads/old {ZERO}\n")
        self.assertRefused(r, f"pre-push: refusing. 'refs/heads/old' is {older[:12]} but HEAD is {self.head(d)[:12]}")

    def test_h2_refuses_a_dirty_tree_for_a_branch_push(self):
        d = self.repo()
        self.write(d, "a", "changed")
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertRefused(r, "pre-push: refusing. The working tree is dirty")

    def test_h2_an_untracked_file_is_dirty_too(self):
        d = self.repo()
        self.write(d, "untracked", "x")
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertRefused(r, "pre-push: refusing. The working tree is dirty")

    def test_h1_checks_every_branch_ref_not_only_the_first(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        stdin = self.stdin_branch(d, "main") + f"refs/heads/old {older} refs/heads/old {ZERO}\n"
        r = self.run_hook(d, stdin)
        self.assertRefused(r, f"pre-push: refusing. 'refs/heads/old' is {older[:12]} but HEAD is {self.head(d)[:12]}")

    def test_h2_an_untracked_file_is_dirty_even_when_the_repo_hides_untracked_files(self):
        d = self.repo()
        git(d, "config", "status.showUntrackedFiles", "no")
        self.write(d, "untracked", "x")
        self.assertEqual(git(d, "status", "--porcelain"), "", "fixture: the repo setting must hide the file")
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertRefused(r, "pre-push: refusing. The working tree is dirty")

    def test_h1_comes_before_h2(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        self.write(d, "a", "changed")
        r = self.run_hook(d, f"refs/heads/old {older} refs/heads/old {ZERO}\n")
        self.assertRefused(r, "but HEAD is")
        self.assertNotIn("working tree is dirty", r.stderr)

    def test_h3_refuses_a_branch_and_a_tag_in_one_push(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        stdin = self.stdin_branch(d) + self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0")
        r = self.run_hook(d, stdin)
        self.assertRefused(r, "pre-push: refusing. A branch and a tag cannot go in one push",
                           "push the branch, wait for green CI, then push the tag")

    def test_h3_comes_before_h1_and_h2(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        git(d, "tag", "v1.0.0")
        self.write(d, "a", "changed")
        stdin = (f"refs/heads/old {older} refs/heads/old {ZERO}\n"
                 + self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"))
        r = self.run_hook(d, stdin)
        self.assertRefused(r, "A branch and a tag cannot go in one push")
        self.assertNotIn("but HEAD is", r.stderr)
        self.assertNotIn("working tree is dirty", r.stderr)

    def test_h3_through_a_real_push_nothing_reaches_the_remote(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        r = self.push(d, "refs/heads/main", "refs/tags/v1.0.0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("A branch and a tag cannot go in one push", r.stderr)
        self.assertEqual(subprocess.run(["git", "-C", r.bare, "for-each-ref"], capture_output=True, text=True,
                                        env=clean_env()).stdout, "")

    def test_a_refusal_leaves_no_temporary_files(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        both = self.stdin_branch(d) + self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0")
        r = self.run_hook(d, both)
        self.assertRefused(r, "cannot go in one push")
        self.write(d, "a", "changed")
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertRefused(r, "working tree is dirty")
        self.no_hook_files_left(d)

    def test_deletion_only_push_needs_no_gate(self):
        d = self.repo()
        r = self.run_hook(d, f"(delete) {ZERO} refs/heads/x {self.head(d)}\n", gate="false")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.made_called(r))

    def test_tag_deletion_only_push_needs_no_gate(self):
        d = self.repo()
        r = self.run_hook(d, f"(delete) {ZERO} refs/tags/v1.0.0 {self.head(d)}\n", gate="false")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.made_called(r))

    def test_empty_stdin_needs_no_gate(self):
        d = self.repo()
        r = self.run_hook(d, "", gate="false")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.made_called(r))

    def test_a_deleted_branch_does_not_make_a_tag_push_a_mixed_push(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        stdin = (f"(delete) {ZERO} refs/heads/gone {self.head(d)}\n"
                 + self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"))
        r = self.run_hook(d, stdin)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.make_env(r)["PUSH_KIND"], "tag")
        self.assertEqual(self.make_env(r)["PUSH_TAG_COUNT"], "1")


class TestHookTagPushes(HookCase):
    def test_tag_only_push_is_allowed_on_a_dirty_tree(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        self.write(d, "a", "changed")
        self.write(d, "untracked", "x")
        r = self.run_hook(d, self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.make_env(r)["PUSH_KIND"], "tag")

    def test_tag_only_push_is_allowed_when_the_tag_is_not_on_head(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        git(d, "tag", "v0.9.0", older)
        r = self.run_hook(d, self.stdin_tag("refs/tags/v0.9.0", older, "v0.9.0"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tags(r), [["v0.9.0", older, "commit"]])

    def test_annotated_tag_on_an_older_commit_is_allowed_and_peeled(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        git(d, "tag", "-a", "v0.9.0", "-m", "old", older)
        obj = git(d, "rev-parse", "refs/tags/v0.9.0")
        self.assertNotEqual(obj, older)
        r = self.run_hook(d, self.stdin_tag("refs/tags/v0.9.0", obj, "v0.9.0"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tags(r), [["v0.9.0", older, "tag"]])

    def test_tags_file_line_for_a_lightweight_tag(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        r = self.run_hook(d, self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rec(r, "PUSH_TAGS_FILE"), f"v1.0.0\t{self.head(d)}\tcommit\n")

    def test_tags_file_line_for_an_annotated_tag(self):
        d = self.repo()
        git(d, "tag", "-a", "v1.0.0", "-m", "release")
        obj = git(d, "rev-parse", "refs/tags/v1.0.0")
        r = self.run_hook(d, self.stdin_tag("refs/tags/v1.0.0", obj, "v1.0.0"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rec(r, "PUSH_TAGS_FILE"), f"v1.0.0\t{self.head(d)}\ttag\n")

    def test_a_tag_that_does_not_peel_to_a_commit_has_a_dash_for_its_commit(self):
        d = self.repo()
        git(d, "tag", "-a", "treetag", "-m", "tree", "HEAD^{tree}")
        obj = git(d, "rev-parse", "refs/tags/treetag")
        r = self.run_hook(d, self.stdin_tag("refs/tags/treetag", obj, "treetag"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tags(r), [["treetag", "-", "tag"]])

    def test_two_tags_give_count_two_and_two_lines_and_two_ranges(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        git(d, "tag", "v1.0.0", older)
        git(d, "tag", "v1.0.1")
        stdin = (self.stdin_tag("refs/tags/v1.0.0", older, "v1.0.0")
                 + self.stdin_tag("refs/tags/v1.0.1", self.head(d), "v1.0.1"))
        r = self.run_hook(d, stdin)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.make_env(r)["PUSH_TAG_COUNT"], "2")
        self.assertEqual(self.tags(r), [["v1.0.0", older, "commit"], ["v1.0.1", self.head(d), "commit"]])
        self.assertEqual(len(self.ranges(r)), 2)

    def test_tag_count_ignores_deleted_tags(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        stdin = (f"(delete) {ZERO} refs/tags/v0.1.0 {self.head(d)}\n"
                 + self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"))
        r = self.run_hook(d, stdin)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.make_env(r)["PUSH_TAG_COUNT"], "1")
        self.assertEqual(len(self.tags(r)), 1)

    def test_remote_ref_decides_a_lightweight_tag_pushed_under_another_name(self):
        """`git push origin v1.0.0:refs/tags/v1.0.1` sends local refs/tags/v1.0.0."""
        d = self.repo()
        git(d, "tag", "v1.0.0")
        self.write(d, "a", "dirty")          # a branch-style gate would refuse this
        r = self.push(d, "v1.0.0:refs/tags/v1.0.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tags(r), [["v1.0.1", self.head(d), "commit"]])
        self.assertEqual(self.make_env(r)["PUSH_KIND"], "tag")

    def test_remote_ref_decides_head_pushed_as_a_tag(self):
        d = self.repo()
        self.write(d, "a", "dirty")
        r = self.push(d, "HEAD:refs/tags/v1.0.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tags(r), [["v1.0.2", self.head(d), "commit"]])
        env = self.make_env(r)
        self.assertEqual((env["PUSH_KIND"], env["PUSH_TAG_COUNT"]), ("tag", "1"))

    def test_remote_ref_decides_when_the_local_ref_is_a_branch(self):
        d = self.repo()
        self.write(d, "a", "dirty")
        r = self.run_hook(d, f"refs/heads/main {self.head(d)} refs/tags/v1.0.3 {ZERO}\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tags(r), [["v1.0.3", self.head(d), "commit"]])

    def test_a_local_tag_pushed_to_a_remote_branch_is_a_branch_push(self):
        d = self.repo()
        older = git(d, "rev-parse", "HEAD~1")
        git(d, "tag", "v0.9.0", older)
        r = self.run_hook(d, f"refs/tags/v0.9.0 {older} refs/heads/x {ZERO}\n")
        self.assertRefused(r, f"'refs/tags/v0.9.0' is {older[:12]} but HEAD is {self.head(d)[:12]}")

    def test_real_tag_push_lands_on_the_remote(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        r = self.push(d, "refs/tags/v1.0.0")
        self.assertEqual(r.returncode, 0, r.stderr)
        refs = subprocess.run(["git", "-C", r.bare, "for-each-ref", "--format=%(refname)"],
                              capture_output=True, text=True, env=clean_env()).stdout.split()
        self.assertEqual(refs, ["refs/tags/v1.0.0"])


class TestHookTemporaryFiles(HookCase):
    def check_files(self, r, d):
        env = self.make_env(r)
        for var, prefix in (("PUSH_RANGES_FILE", "pre-push-ranges."), ("PUSH_TAGS_FILE", "pre-push-tags.")):
            path = env.get(var, "")
            self.assertTrue(os.path.isabs(path), f"{var} is not an absolute path: {path!r}")
            self.assertEqual(os.path.dirname(os.path.realpath(path)), os.path.join(os.path.realpath(d), ".scratch"))
            self.assertTrue(os.path.basename(path).startswith(prefix), path)
            self.assertTrue(os.path.exists(os.path.join(r.bindir, var)), f"{var}: no file while make ran")
            self.assertFalse(os.path.exists(path), f"hook left {path} behind")
        self.no_hook_files_left(d)

    def test_both_files_exist_while_make_runs_and_are_gone_after(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.check_files(r, d)

    def test_both_files_are_gone_after_a_failed_gate(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d), gate="false")
        self.assertEqual(r.returncode, 1)
        self.check_files(r, d)

    def test_both_files_are_gone_after_a_tag_push(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        r = self.run_hook(d, self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.check_files(r, d)

    def test_tags_file_exists_and_is_empty_on_a_branch_push(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rec(r, "PUSH_TAGS_FILE"), "")
        env = self.make_env(r)
        self.assertEqual((env["PUSH_KIND"], env["PUSH_TAG_COUNT"]), ("branch", "0"))

    def test_the_fixture_stays_clean_with_the_hook_files_in_scratch(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d), gate="git status --porcelain > \"$rec/status\"")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rec(r, "status"), "")


class TestHookEnvironment(HookCase):
    def test_git_env_is_scrubbed_before_make_runs(self):
        d = self.repo()
        leaked = {"GIT_DIR": os.path.join(d, ".git"), "GIT_INDEX_FILE": os.path.join(d, ".git", "index")}
        r = self.run_hook(d, self.stdin_branch(d), **leaked)
        self.assertEqual(r.returncode, 0, r.stderr)
        env = self.make_env(r)
        for name in _git_local_vars():
            self.assertNotIn(name, env, f"{name} reached make")

    def test_make_family_tag_and_version_never_reach_make(self):
        d = self.repo()
        stray = {"MAKEFLAGS": "k", "MFLAGS": "-k", "GNUMAKEFLAGS": "-k", "MAKEFILES": "/nonexistent.mk",
                 "MAKEOVERRIDES": "x", "MAKELEVEL": "3", "TAG": "v9.9.9", "VERSION": "9.9.9"}
        r = self.run_hook(d, self.stdin_branch(d), **stray)
        self.assertEqual(r.returncode, 0, r.stderr)
        env = self.make_env(r)
        for name in stray:
            self.assertNotIn(name, env, f"{name} reached make")

    def test_stray_push_variables_are_overwritten(self):
        d = self.repo()
        r = self.run_hook(d, self.stdin_branch(d), PUSH_KIND="tag", PUSH_TAG_COUNT="7",
                          PUSH_RANGES_FILE="/nonexistent/ranges", PUSH_TAGS_FILE="/nonexistent/tags")
        self.assertEqual(r.returncode, 0, r.stderr)
        env = self.make_env(r)
        self.assertEqual((env["PUSH_KIND"], env["PUSH_TAG_COUNT"]), ("branch", "0"))
        self.assertNotIn("nonexistent", env["PUSH_RANGES_FILE"] + env["PUSH_TAGS_FILE"])
        self.assertTrue(os.path.exists(os.path.join(r.bindir, "PUSH_RANGES_FILE")))
        self.assertTrue(os.path.exists(os.path.join(r.bindir, "PUSH_TAGS_FILE")))

    def test_stray_push_kind_cannot_turn_a_tag_push_into_a_branch_push_or_back(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        r = self.run_hook(d, self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"),
                          PUSH_KIND="branch", PUSH_TAG_COUNT="0")
        self.assertEqual(r.returncode, 0, r.stderr)
        env = self.make_env(r)
        self.assertEqual((env["PUSH_KIND"], env["PUSH_TAG_COUNT"]), ("tag", "1"))

    # The four below use REAL make and a fixture Makefile whose recipe records what it saw, because
    # a fake make would hide what these variables do to the real one.
    def real(self, d, stdin, **env):
        return self.run_hook(d, stdin, real_make=True, **env)

    def seen(self, d, name):
        path = os.path.join(d, ".scratch", name)
        if not os.path.exists(path):
            return None
        with open(path) as fh:
            return fh.read()

    def test_real_make_with_makeflags_n_still_runs_the_recipe(self):
        d = self.repo()
        r = self.real(d, self.stdin_branch(d), MAKEFLAGS="n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.seen(d, "ran"), "ran\n", "MAKEFLAGS=n made the gate a dry run")

    def test_real_make_with_makeflags_n_still_fails_a_failing_gate(self):
        d = self.repo()
        r = self.real(d, self.stdin_branch(d), MAKEFLAGS="n", GATE_RC="1")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("pre-push: gate FAILED", r.stderr)

    def test_real_make_with_gnumakeflags_i_still_fails_a_failing_gate(self):
        d = self.repo()
        r = self.real(d, self.stdin_branch(d), GNUMAKEFLAGS="-i", GATE_RC="1")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("pre-push: gate FAILED", r.stderr)
        self.assertEqual(self.seen(d, "ran"), "ran\n")

    def test_real_make_makeflags_cannot_override_the_push_tag_count(self):
        d = self.repo()
        git(d, "tag", "v1.0.0")
        r = self.real(d, self.stdin_tag("refs/tags/v1.0.0", self.head(d), "v1.0.0"),
                      MAKEFLAGS="PUSH_TAG_COUNT=0")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.seen(d, "count"), "1", "MAKEFLAGS beat the hook's own count")
        self.assertEqual(self.seen(d, "kind"), "tag")

    def test_real_make_a_stray_tag_is_not_in_the_recipes_environment(self):
        d = self.repo()
        r = self.real(d, self.stdin_branch(d), TAG="v9.9.9")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.seen(d, "tagenv"), "", "a stray TAG reached the recipe")

    def test_real_make_gets_the_right_count_and_kind_for_a_branch_push(self):
        d = self.repo()
        r = self.real(d, self.stdin_branch(d), PUSH_TAG_COUNT="5", PUSH_KIND="tag")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.seen(d, "count"), self.seen(d, "kind")), ("0", "branch"))


class TestHookRanges(HookCase):
    """The six push shapes, plus tags."""

    def test_updated_branch_is_remote_sha_dotdot_local_sha(self):
        d = self.repo()
        old = git(d, "rev-parse", "HEAD~1")
        r = self.run_hook(d, self.stdin_branch(d, remote_sha=old))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ranges(r), [f"{old}..{self.head(d)}"])

    def test_new_branch_to_a_named_remote_excludes_that_remotes_refs(self):
        d = self.repo()
        git(d, "remote", "add", "origin", URL)
        r = self.run_hook(d, self.stdin_branch(d), args=("origin", URL))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ranges(r), [f"{self.head(d)} --not --remotes=origin"])

    def test_push_to_a_path_or_url_excludes_every_remote_tracking_ref(self):
        d = self.repo()
        base = self.head(d)
        git(d, "remote", "add", "origin", URL)
        git(d, "update-ref", "refs/remotes/origin/main", base)
        head = self.commit(d)
        for url in ("/some/bare/path.git", "file:///some/bare/path.git"):
            r = self.run_hook(d, f"refs/heads/feat {head} refs/heads/feat {ZERO}\n", args=(url, url))
            self.assertEqual(r.returncode, 0, r.stderr)
            rng = self.ranges(r)
            self.assertEqual(rng, [f"{head} --not --remotes"])
            self.assertEqual(git(d, "rev-list", *rng[0].split()).split(), [head])

    def test_real_push_to_a_bare_path(self):
        d = self.repo()
        git(d, "update-ref", "refs/remotes/origin/main", self.head(d))
        head = self.commit(d)
        r = self.push(d, "refs/heads/main")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ranges(r), [f"{head} --not --remotes"])

    def test_force_push_with_a_remote_sha_not_present_locally_is_the_new_branch_form(self):
        d = self.repo()
        git(d, "remote", "add", "origin", URL)
        unknown = "1234567890abcdef1234567890abcdef12345678"
        r = self.run_hook(d, self.stdin_branch(d, remote_sha=unknown), args=("origin", URL))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ranges(r), [f"{self.head(d)} --not --remotes=origin"])

    def test_tag_push_is_peeled_to_its_commit(self):
        d = self.repo()
        head = self.head(d)
        git(d, "tag", "-a", "v1.0.0", "-m", "release")
        obj = git(d, "rev-parse", "refs/tags/v1.0.0")
        self.assertNotEqual(obj, head)
        git(d, "remote", "add", "origin", URL)
        r = self.run_hook(d, self.stdin_tag("refs/tags/v1.0.0", obj, "v1.0.0"), args=("origin", URL))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ranges(r), [f"{head} --not --remotes=origin"])

    def test_a_deletion_and_a_branch_in_one_push_give_exactly_one_range(self):
        d = self.repo()
        git(d, "remote", "add", "origin", URL)
        stdin = f"(delete) {ZERO} refs/heads/gone {self.head(d)}\n" + self.stdin_branch(d)
        r = self.run_hook(d, stdin, args=("origin", URL))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ranges(r), [f"{self.head(d)} --not --remotes=origin"])


class TestPrepushRecipe(HookCase):
    """The real Makefile `prepush` recipe, run by the real make with a fake `make` first on PATH
    that logs the target the recipe hands it. The lists come from make, not from this file, so the
    tag gate (LOCAL_CHECKS may or may not carry it) can be reverted alone."""

    REAL_MAKE = shutil.which("make")

    def make_var(self, name):
        r = subprocess.run([self.REAL_MAKE, "-s", "-C", ROOT, "-f", "Makefile", "-f", "/dev/stdin", f"print-{name}"],
                           capture_output=True, text=True, input="print-%: ; @echo $($*)\n", env=clean_env())
        self.assertEqual(r.returncode, 0, r.stderr)
        words = r.stdout.split()
        self.assertTrue(words, f"Makefile variable {name} is empty")
        return words

    def run_recipe(self, fail_at=None, **env):
        b = self.tmp()
        log = os.path.join(b, "log")
        with open(os.path.join(b, "make"), "w") as fh:
            fh.write(f"""#!/bin/sh
for a in "$@"; do t="$a"; done
echo "$t" >> "{log}"
[ "$t" = "$FAKE_FAIL_AT" ] && exit 1
exit 0
""")
        os.chmod(os.path.join(b, "make"), 0o755)
        e = clean_env(FAKE_FAIL_AT=fail_at or "-none-", **env)
        e["PATH"] = b + os.pathsep + e["PATH"]
        r = subprocess.run([self.REAL_MAKE, "-C", ROOT, "prepush"], capture_output=True, text=True, env=e)
        r.ran = open(log).read().split() if os.path.exists(log) else []
        return r

    def test_the_prepush_checks_are_the_contract_list(self):
        self.assertEqual(self.make_var("PREPUSH_CHECKS"),
                         ["gofmt", "vet", "changelog-order", "workflow-lint", "workflow-parity", "todo-hygiene"])

    def test_a_branch_push_runs_the_prepush_checks_then_the_local_checks_in_order(self):
        want = self.make_var("PREPUSH_CHECKS") + self.make_var("LOCAL_CHECKS")
        for kind in ({}, {"PUSH_KIND": "branch"}):
            r = self.run_recipe(**kind)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.ran, want)
            self.assertNotIn("skipped", r.stdout)

    def test_the_ok_line_counts_every_check(self):
        n = len(self.make_var("PREPUSH_CHECKS") + self.make_var("LOCAL_CHECKS"))
        r = self.run_recipe(PUSH_KIND="branch")
        self.assertRegex(r.stdout, rf"prepush: OK, {n} of {n} checks ran and passed, \d+s")

    def test_a_tag_push_runs_exactly_the_local_checks_and_says_lint_was_skipped(self):
        local = self.make_var("LOCAL_CHECKS")
        r = self.run_recipe(PUSH_KIND="tag")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.ran, local)
        self.assertIn("tag-only push: lint checks skipped", r.stdout)
        self.assertRegex(r.stdout, rf"prepush: OK, {len(local)} of {len(local)} checks ran and passed")

    def test_a_bad_push_kind_fails_with_its_message_and_runs_nothing(self):
        for kind in ("both", "TAG"):
            r = self.run_recipe(PUSH_KIND=kind)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(f"prepush: PUSH_KIND must be branch or tag, got '{kind}'", r.stdout)
            self.assertEqual(r.ran, [], "a check ran for a bad PUSH_KIND")

    def test_a_failing_check_stops_the_loop_and_names_how_many_passed(self):
        order = self.make_var("PREPUSH_CHECKS") + self.make_var("LOCAL_CHECKS")
        total = len(order)
        for i in (0, 3):
            r = self.run_recipe(fail_at=order[i], PUSH_KIND="branch")
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertEqual(r.ran, order[:i + 1], "the loop went past the failing check")
            self.assertIn(f"prepush: FAILED at target '{order[i]}' ({i} of {total} checks passed before it)", r.stdout)
            self.assertNotIn("prepush: OK", r.stdout)

    def test_a_failing_check_on_a_tag_push_counts_against_the_local_list(self):
        local = self.make_var("LOCAL_CHECKS")
        r = self.run_recipe(fail_at=local[-1], PUSH_KIND="tag")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.ran, local)
        self.assertIn(f"prepush: FAILED at target '{local[-1]}' ({len(local) - 1} of {len(local)} checks passed before it)",
                      r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
