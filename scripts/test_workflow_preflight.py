#!/usr/bin/env python3
# VENDORED from claude-config skills/workflow-preflight @ 34782bab44e0 — edit canonical, not this copy
"""Tests for workflow_preflight.py (W1: lint + parity) — stdlib + PyYAML, no runner to install.

Fixtures are synthetic repos built in temp dirs (no checked-in tree, so the vendored copy of
this file runs anywhere). lint tests use the REAL actionlint/shellcheck on PATH, pinned to
whatever version is installed, and stub binaries for the refusal / canary cases.

  T1 lint    version refusal, SC2086 canary, SHA pins, 0-examined
  T2 parity  T2a UNMAPPED first, then every finding code, the exit-2 cases, the positive control
  T3 refs    T3a-T3j, --static, the Q4/Q7/Q8 grades; dispatch-check reads the workflow at the remote ref
             (the network is a stand-in `gh` script and a names fixture: no real network)
  T6 vendor  vendor.sh --check passes on a clean copy and fails on a one-line tamper
"""
import contextlib
import datetime
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHA = "a" * 40


def load():
    spec = importlib.util.spec_from_file_location("workflow_preflight", HERE / "workflow_preflight.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def tool_version(cmd, flag, prefix=""):
    out = subprocess.run([cmd, flag], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if prefix and line.startswith(prefix):
            return line.split(":", 1)[1].strip()
    return out.splitlines()[0].strip()


CI_GOOD = f"""name: ci
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}  # v4
      - run: make test
"""


class Base(unittest.TestCase):
    def setUp(self):
        env = unittest.mock.patch.dict(os.environ)  # a CI runner's own variables must not change a verdict
        env.start()
        self.addCleanup(env.stop)
        for var in ("GITHUB_ACTIONS", "CI"):
            os.environ.pop(var, None)
        self.m = load()
        # The seam defaults (calls-by-default plan, W2 part 1): no test reaches the network by accident. A class
        # that wants a network function installs its own after super().setUp(); the tool's real ones are kept.
        self.real_net = {n: getattr(self.m, n, None) for n in ("resolve_ref", "fetch_callee_text", "remote_tag_sha", "read_callees", "read_org_tags")}
        self.net_used = []

        def unexpected(name):
            def f(*a, **k):
                self.net_used.append(name)
                raise AssertionError(f"unexpected network use: {name}{a!r}")
            return f
        self.m.read_org_tags = lambda tags=(): {"status": "refused", "why": "test default", "tags": {}, "refs": set(tags)}
        self.m.read_callees = lambda repo, tags=(), shas=(): {"status": "refused", "why": "test default", "tags": {}, "missing": []}
        for n in ("resolve_ref", "fetch_callee_text", "remote_tag_sha"):
            setattr(self.m, n, unexpected(n))
        self.addCleanup(lambda: self.assertEqual(self.net_used, [], "a test used a network function it did not stub"))
        self.tree = Path(tempfile.mkdtemp(prefix="workflow-preflight-"))
        self.addCleanup(shutil.rmtree, self.tree, ignore_errors=True)
        (self.tree / ".github" / "workflows").mkdir(parents=True)

    def wf(self, name, text):
        (self.tree / ".github" / "workflows" / name).write_text(text)

    def cfg(self, **kw):
        (self.tree / ".workflow-preflight.json").write_text(json.dumps(kw))

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = self.m.main(list(argv) + ["--root", str(self.tree)])
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue() + err.getvalue()

    def stub(self, name, body):
        p = self.tree / "bin" / name
        p.parent.mkdir(exist_ok=True)
        p.write_text("#!/bin/sh\n" + body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        return str(p)


class LintTests(Base):
    def pins(self):
        return {"actionlint": tool_version("actionlint", "-version"),
                "shellcheck": tool_version("shellcheck", "--version", "version")}

    def test_clean(self):
        self.wf("ci.yml", CI_GOOD)
        self.cfg(tools=self.pins())
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 0, out)
        self.assertIn("examined:", out)
        self.assertIn("1 uses:", out)

    def test_wrong_actionlint_version_refused(self):
        self.wf("ci.yml", CI_GOOD)
        self.cfg(tools=self.pins())
        stub = self.stub("actionlint", 'echo 0.0.1\n')
        rc, out = self.run_cli("lint", "--actionlint", stub)
        self.assertEqual(rc, 2, out)
        self.assertIn("version mismatch", out)

    def test_wrong_shellcheck_version_refused(self):
        self.wf("ci.yml", CI_GOOD)
        self.cfg(tools=self.pins())
        stub = self.stub("shellcheck", 'echo "version: 0.0.1"\n')
        rc, out = self.run_cli("lint", "--shellcheck", stub)
        self.assertEqual(rc, 2, out)
        self.assertIn("version mismatch", out)

    def test_canary_fails_when_shellcheck_reports_nothing(self):
        self.wf("ci.yml", CI_GOOD)
        pins = self.pins()
        self.cfg(tools=pins)
        stub = self.stub("shellcheck", f'case "$1" in --version) echo "version: {pins["shellcheck"]}";; *) echo "[]";; esac\n')
        rc, out = self.run_cli("lint", "--shellcheck", stub)
        self.assertEqual(rc, 2, out)
        self.assertIn("canary", out)

    def test_unpinned_action_is_a_finding(self):
        self.wf("ci.yml", CI_GOOD.replace(SHA + "  # v4", "v4"))
        self.cfg(tools=self.pins())
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 1, out)
        self.assertIn("UNPINNED", out)

    def test_local_docker_and_reusable_uses_are_not_third_party(self):
        self.wf("ci.yml", CI_GOOD + "  call:\n    uses: o/r/.github/workflows/x.yml@v1\n"
                "  loc:\n    uses: ./.github/workflows/y.yml\n")
        self.wf("y.yml", "on: workflow_call\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
        self.cfg(tools=self.pins())
        # the remote call is read by the calls stage (W3) through the gh path: answered from stubs, unused today
        self.m.resolve_ref = lambda gh, repo, ref: SHA
        self.m.fetch_callee_text = lambda gh, repo, path, sha: "on: workflow_call\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: echo hi\n"
        rc, out = self.run_cli("lint")
        self.assertNotIn("UNPINNED", out)

    def test_zero_uses_lines_exit_2(self):
        self.wf("ci.yml", "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
        self.cfg(tools=self.pins())
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 2, out)
        self.assertIn("0 uses:", out)

    def test_actionlint_findings_exit_1(self):
        self.wf("ci.yml", CI_GOOD.replace("make test", "echo ${{ bogus.thing }}"))
        self.cfg(tools=self.pins())
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 1, out)
        self.assertIn("ACTIONLINT", out)

    def test_shellcheck_findings_reach_the_output(self):
        self.wf("ci.yml", CI_GOOD.replace("make test", "echo $FOO"))
        self.cfg(tools=self.pins())
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 1, out)
        self.assertIn("SC2086", out)

    def test_no_workflows_exit_2(self):
        self.cfg(tools=self.pins())
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 2, out)

    def test_lint_needs_tool_pins(self):
        self.wf("ci.yml", CI_GOOD)
        self.cfg(tools={"actionlint": self.pins()["actionlint"]})
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 2, out)
        self.assertIn("shellcheck", out)


def ci(go_version=None, extra_steps="", on="[push, pull_request]", jobs=("test",), run="make test"):
    s = f"name: ci\non: {on}\njobs:\n"
    for j in jobs:
        s += f"  {j}:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA}\n"
        if go_version:
            s += f"      - uses: actions/setup-go@{SHA}\n        with:\n          go-version: '{go_version}'\n"
        s += f"      - run: {run}\n{extra_steps}"
    return s


class ParityTests(Base):
    # ---- T2a: the first red test
    def test_t2a_unmapped_job_is_a_finding(self):
        self.wf("ci.yml", ci(jobs=("test", "integration")))
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("UNMAPPED ci.yml:integration", out)

    def test_clean_by_construction(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("examined: 1 workflows, 1 in-scope jobs, 1 mapped, 0 waived", out)

    def test_waiver_without_reason_exit_2(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"waiver": "ci-only"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)
        self.assertIn("NO_REASON", out)

    def test_short_reason_exit_2(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"waiver": "ci-only", "reason": "too short"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)
        self.assertIn("NO_REASON", out)

    def test_unknown_waiver_kind_exit_2(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"waiver": "whatever", "reason": "x" * 30}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)

    def test_waiver_counts_as_waived(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"waiver": "ci-only", "reason": "needs a Windows runner here"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("0 mapped, 1 waived", out)

    def test_stale_entry(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}, "ci.yml:gone": {"local": "make gone"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("STALE ci.yml:gone", out)

    def test_diverged_when_ci_step_is_not_the_mapped_command(self):
        self.wf("ci.yml", ci(run="go test ./..."))
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("DIVERGED ci.yml:test", out)

    def test_install_and_run_action_is_diverged_unless_waived(self):
        extra = f"      - uses: raven-actions/actionlint@{SHA}\n"
        self.wf("ci.yml", ci(extra_steps=extra))
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("raven-actions/actionlint", out)
        self.cfg(jobs={"ci.yml:test": {"waiver": "ci-only", "reason": "uses an install-and-run action"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)

    def test_pin_drift_blocks_without_adoption_date(self):
        self.wf("ci.yml", ci(go_version="1.26.0"))
        self.cfg(toolchain={"go": "1.27.2"}, jobs={"ci.yml:test": {"local": "make test"}})
        self.m.local_go_version = lambda: "1.27.2"
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT", out)

    def test_pin_drift_warns_inside_14_days_then_blocks(self):
        self.wf("ci.yml", ci(go_version="1.26.0"))
        self.cfg(toolchain={"go": "1.27.2"}, adopted="2026-10-10",
                 jobs={"ci.yml:test": {"local": "make test"}})
        self.m.local_go_version = lambda: "1.27.2"
        self.m.today = lambda: datetime.date(2026, 10, 20)
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN PIN_DRIFT", out)
        self.m.today = lambda: datetime.date(2026, 10, 25)  # day 15
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT", out)

    # A matrix leg was invisible: `go-version: ${{ matrix.go }}` was skipped as an expression
    # (a consumer's cli repo found `go-version: ['1.27']` by hand, 2026-10-21).
    def matrix_wf(self, matrix, field="go-version: ${{ matrix.go }}", use="actions/setup-go"):
        return ("name: ci\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                f"    strategy:\n      matrix:\n{matrix}"
                f"    steps:\n      - uses: {use}@{SHA}\n        with:\n          {field}\n"
                "      - run: make test\n")

    def parity_go(self, wf, tools=None):
        self.wf("ci.yml", wf)
        self.cfg(toolchain={"go": "1.27.2"}, tools=tools or {}, jobs={"ci.yml:test": {"local": "make test"}})
        self.m.local_go_version = lambda: "1.27.2"
        return self.run_cli("parity")

    def test_matrix_list_value_drift_is_found(self):
        rc, out = self.parity_go(self.matrix_wf("        go: ['1.27', '1.27.2']\n"))
        self.assertEqual(rc, 1, out)
        self.assertIn("go-version (matrix.go) is 1.27, config pins 1.27.2", out)
        self.assertNotIn("is 1.27.2,", out)

    def test_matrix_include_value_drift_is_found(self):
        rc, out = self.parity_go(self.matrix_wf("        go: ['1.27.2']\n        include:\n          - go: '1.26.0'\n"))
        self.assertEqual(rc, 1, out)
        self.assertIn("go-version (matrix.go) is 1.26.0", out)

    def test_matrix_all_matching_is_clean(self):
        rc, out = self.parity_go(self.matrix_wf("        go: ['1.27.2']\n        os: [a, b]\n"))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("PIN_DRIFT", out)

    def test_non_matrix_expression_still_skipped(self):
        rc, out = self.parity_go(self.matrix_wf("        go: ['1.26.0']\n", field="go-version: ${{ env.GO }}"))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("PIN_DRIFT", out)

    def test_matrix_golangci_lint_action_version(self):
        rc, out = self.parity_go(self.matrix_wf("        lint: [v2.5.0]\n", field="version: ${{ matrix.lint }}",
                                                use="golangci/golangci-lint-action"),
                                 tools={"golangci-lint": "2.15.0"})
        self.assertEqual(rc, 1, out)
        self.assertIn("golangci-lint version (matrix.lint) is v2.5.0", out)

    def test_tool_pin_drift_in_run_text(self):
        self.wf("ci.yml", ci(extra_steps="      - run: go install github.com/rhysd/actionlint/cmd/actionlint@v1.6.0\n"))
        self.cfg(tools={"actionlint": "1.7.12"}, jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT", out)

    def test_shellcheck_version_is_not_attributed_to_actionlint(self):
        """Consumer A 2026-10-20: ci.yml: actionlint version is 0.11.0 (shellcheck's), config pins 1.7.12."""
        extra = (f"      - uses: raven-actions/actionlint@{SHA}\n        with:\n          version: 1.7.12\n"
                 "      - name: Install shellcheck\n        env:\n          SC_VERSION: v0.11.0\n"
                 "        run: |\n          echo \"actionlint shells out to shellcheck v0.11.0\"\n"
                 "          curl -sSL \"https://example.invalid/shellcheck-${SC_VERSION}.tar.xz\" | tar xJ\n")
        self.wf("ci.yml", ci(extra_steps=extra))
        self.cfg(tools={"actionlint": "1.7.12"}, jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertNotIn("actionlint version is 0.11.0", out)
        self.assertNotIn("PIN_DRIFT", out)

    def _raven_job(self, raven_version):
        """Consumer A 2026-10-20 fixture, verbatim shape: job `lint` in ci.yml."""
        return ("name: ci\non: [push, pull_request]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - name: install pinned shellcheck\n        env:\n          SC_VERSION: v0.11.0\n"
                "        run: echo installing\n"
                f"      - uses: raven-actions/actionlint@{SHA}\n        with:\n"
                f"          version: {raven_version}\n"
                "          flags: -shellcheck=${{ runner.temp }}/shellcheck-v0.11.0/shellcheck\n"
                # the canary step of consumer A (commit 734bf7e): actionlint and a hyphen-bound shellcheck-v0.11.0 in ONE run text
                "      - name: canary\n        shell: bash\n        run: |\n"
                "          out=$(\"$RUNNER_TEMP/actionlint-1.7.12/actionlint\" "
                "-shellcheck=\"$RUNNER_TEMP/shellcheck-v0.11.0/shellcheck\" .github/workflows/canary.yml 2>&1 || true)\n")

    def test_consumer_a_raven_flags_shellcheck_path_is_not_actionlint_version(self):
        self.wf("ci.yml", self._raven_job("1.7.12"))
        self.cfg(tools={"actionlint": "1.7.12", "shellcheck": "0.11.0"}, jobs={"ci.yml:lint": {"waiver": "ci-only", "reason": "uses an install-and-run action"}})
        rc, out = self.run_cli("parity")
        self.assertNotIn("PIN_DRIFT", out)
        self.assertEqual(rc, 0, out)

    def test_consumer_a_raven_real_actionlint_drift_still_fires(self):
        self.wf("ci.yml", self._raven_job("1.7.11"))
        self.cfg(tools={"actionlint": "1.7.12", "shellcheck": "0.11.0"}, jobs={"ci.yml:lint": {"waiver": "ci-only", "reason": "uses an install-and-run action"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("actionlint version is 1.7.11", out)
        self.assertNotIn("shellcheck version is", out)

    def test_other_tool_name_between_tool_and_version_still_pins_that_tool(self):
        self.wf("ci.yml", ci(extra_steps="      - run: echo actionlint and shellcheck v0.11.0\n"))
        self.cfg(tools={"shellcheck": "0.9.0"}, jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertIn("shellcheck version is 0.11.0", out)

    def test_golangci_lint_action_version_drift(self):
        extra = f"      - uses: golangci/golangci-lint-action@{SHA}\n        with:\n          version: v1.50.0\n"
        self.wf("ci.yml", ci(extra_steps=extra))
        self.cfg(tools={"golangci-lint": "2.1.6"}, jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT", out)

    def test_pins_that_agree_are_clean(self):
        self.wf("ci.yml", ci(go_version="1.27.2"))
        self.cfg(toolchain={"go": "1.27.2"}, jobs={"ci.yml:test": {"local": "make test"}})
        self.m.local_go_version = lambda: "1.27.2"
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)

    def test_toolchain_drift(self):
        self.wf("ci.yml", ci(go_version="1.27.2"))
        self.cfg(toolchain={"go": "1.27.2"}, jobs={"ci.yml:test": {"local": "make test"}})
        self.m.local_go_version = lambda: "1.25.0"
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("TOOLCHAIN_DRIFT", out)

    def test_toolchain_unreadable_is_exit_2(self):
        self.wf("ci.yml", ci(go_version="1.27.2"))
        self.cfg(toolchain={"go": "1.27.2"}, jobs={"ci.yml:test": {"local": "make test"}})
        self.m.local_go_version = lambda: None
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)

    def test_zero_in_scope_jobs_with_pr_workflow_exit_2(self):
        self.wf("ci.yml", "name: ci\non: pull_request\njobs: {}\n")
        self.cfg(jobs={})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)
        self.assertIn("0 in-scope jobs", out)

    def test_no_workflows_exit_2(self):
        self.cfg(jobs={})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)

    def test_dispatch_only_workflow_is_out_of_scope(self):
        self.wf("ci.yml", ci())
        self.wf("sync.yml", ci(on="workflow_dispatch", jobs=("sync",)))
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 in-scope jobs", out)

    def test_on_mapping_form_is_in_scope(self):
        self.wf("ci.yml", ci(on="\n  pull_request:\n    paths: ['a/**']"))
        self.cfg(jobs={})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("UNMAPPED", out)

    def test_non_make_local_without_marker_is_no_proof(self):
        self.wf("ci.yml", ci(run="./scripts/it.sh"))
        self.cfg(jobs={"ci.yml:test": {"local": "./scripts/it.sh"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("NO_PROOF ci.yml:test", out)

    def test_marker_checked_against_gate_log(self):
        self.wf("ci.yml", ci(run="./scripts/it.sh"))
        self.cfg(jobs={"ci.yml:test": {"local": "./scripts/it.sh", "marker": "it"}})
        log = self.tree / "gate.log"
        log.write_text("running\n")
        rc, out = self.run_cli("parity", "--gate-log", str(log))
        self.assertEqual(rc, 1, out)
        self.assertIn("NO_MARKER ci.yml:test", out)
        log.write_text("running\n::preflight-step::it\n")
        rc, out = self.run_cli("parity", "--gate-log", str(log))
        self.assertEqual(rc, 0, out)

    def test_marker_without_log_is_listed_unverified(self):
        self.wf("ci.yml", ci(run="./scripts/it.sh"))
        self.cfg(jobs={"ci.yml:test": {"local": "./scripts/it.sh", "marker": "it"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("unverified", out)

    def test_markers_mode_requires_marker_even_for_make(self):
        self.wf("ci.yml", ci())
        self.cfg(parity_mode="markers", jobs={"ci.yml:test": {"local": "make test"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("NO_PROOF", out)

    def test_opt_in_slow_waiver_is_reported_as_not_run_locally(self):
        self.wf("ci.yml", ci(jobs=("test", "integration")))
        self.cfg(jobs={"ci.yml:test": {"local": "make test"},
                       "ci.yml:integration": {"waiver": "opt-in-slow", "reason": "compose suite, ten minutes"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 CI job(s) not run locally: ci.yml:integration", out)

    def test_paths_must_be_a_list(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"local": "make test", "paths": "src/**"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)

    def test_unknown_config_key_exit_2(self):
        self.wf("ci.yml", ci())
        self.cfg(jobz={})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)

    def test_unknown_entry_key_exit_2(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"local": "make test", "bogus": 1}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)

    def test_missing_config_exit_2(self):
        self.wf("ci.yml", ci())
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)
        self.assertIn(".workflow-preflight.json", out)

    def test_unparseable_workflow_exit_2(self):
        self.wf("ci.yml", "on: [push\n  : bad")
        self.cfg(jobs={})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 2, out)


ORG = "Just-Git-Dev/reusable-workflows"
TAGSHA = "c" * 40
NO_INPUT_CALLEE = "on: workflow_call\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"


class ScratchIgnoreTests(Base):
    """F-036: `.scratch/` must be ignored by the repo itself, not only by the laptop's global excludes."""

    def setUp(self):
        super().setUp()
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}})
        self.gitenv = {k: v for k, v in os.environ.items() if k not in self.git_local_vars()}
        self.gitenv.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        self.git("init", "-q")

    @staticmethod
    def git_local_vars():
        return set(subprocess.run(["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True).stdout.split())

    def git(self, *args, env=None):
        return subprocess.run(["git", "-C", str(self.tree), *args], capture_output=True, text=True,
                              env=env or self.gitenv)

    def gitignore(self, text):
        (self.tree / ".gitignore").write_text(text)

    def test_global_excludes_only_is_a_finding(self):
        excludes = self.tree.parent / (self.tree.name + "-excludes")
        excludes.write_text(".scratch/\n")
        gcfg = self.tree.parent / (self.tree.name + "-gitconfig")
        gcfg.write_text(f"[core]\n\texcludesFile = {excludes}\n")
        self.addCleanup(excludes.unlink)
        self.addCleanup(gcfg.unlink)
        # positive control: under that global config git really does ignore it
        self.assertEqual(self.git("check-ignore", "-q", ".scratch/probe",
                                  env={**self.gitenv, "GIT_CONFIG_GLOBAL": str(gcfg)}).returncode, 0)
        with unittest.mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(gcfg)}):
            rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("SCRATCH_NOT_IGNORED", out)
        self.assertIn("add the line `.scratch/` to this repo's .gitignore", out)
        self.assertIn("GIT_CONFIG_GLOBAL=/dev/null git check-ignore -q .scratch/probe", out)

    def test_not_ignored_anywhere_is_a_finding(self):
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("SCRATCH_NOT_IGNORED", out)

    def test_repo_gitignore_forms_are_clean(self):
        for form in (".scratch/", "/.scratch", "**/.scratch/", ".scratch*", "node_modules/\n.scratch/\n"):
            with self.subTest(form=form):
                self.gitignore(form + "\n")
                rc, out = self.run_cli("parity")
                self.assertEqual(rc, 0, out)
                self.assertNotIn("SCRATCH_NOT_IGNORED", out)
                self.assertIn("scratch-ignore: .scratch/ ignored by .gitignore", out)

    def test_negation_after_ignore_is_a_finding(self):
        self.gitignore(".scratch/\n!.scratch/\n")
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("SCRATCH_NOT_IGNORED", out)

    def test_info_exclude_only_is_a_finding(self):
        (self.tree / ".git" / "info").mkdir(exist_ok=True)
        (self.tree / ".git" / "info" / "exclude").write_text(".scratch/\n")
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("SCRATCH_NOT_IGNORED", out)
        self.assertIn(".git/info/exclude", out)

    def test_hook_git_dir_does_not_redirect_the_check(self):
        # inside a git hook GIT_DIR names the hooked repo; the check must still read --root
        # (a GIT_DIR that does not exist makes an unscrubbed git fail, so only a scrub passes)
        self.gitignore(".scratch/\n")
        with unittest.mock.patch.dict(os.environ, {"GIT_DIR": str(self.tree / "no-such.git")}):
            rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("scratch-ignore: .scratch/ ignored by .gitignore", out)

    def test_not_a_git_repo_is_skipped_with_a_reason(self):
        shutil.rmtree(self.tree / ".git")
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        self.assertIn("scratch-ignore: skipped", out)
        self.assertNotIn("SCRATCH_NOT_IGNORED", out)


def job_yaml(jid, setup, version, extra=""):
    return (f"  {jid}:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA}\n"
            f"      - uses: actions/{setup}@{SHA}\n        with:\n          {setup.split('-')[1]}-version: '{version}'\n"
            f"      - run: make {jid}\n{extra}")


class ToolchainOverrideTests(Base):
    """Ruling 1 (2026-10-21): a per-job toolchain override with a reason."""

    def go_cli(self, **kw):
        self.wf("release.yml", "on: push\njobs:\n" + job_yaml("build", "setup-go", "1.27.2")
                + job_yaml("min-go", "setup-go", "1.23"))
        jobs = {"release.yml:build": {"local": "make build"}, "release.yml:min-go": {"local": "make min-go"}}
        self.cfg(toolchain={"go": "1.27.2"}, jobs=jobs, **kw)
        self.m.local_go_version = lambda: "1.27.2"
        return self.run_cli("parity")

    def test_without_override_the_old_job_drifts(self):
        rc, out = self.go_cli()
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT", out)

    def test_cli_release_go_123_job_passes_with_override(self):
        rc, out = self.go_cli(toolchain_overrides={
            "release.yml:min-go": {"go": "1.23", "reason": "go.mod minimum-version build"}})
        self.assertEqual(rc, 0, out)

    def test_override_does_not_excuse_other_jobs(self):
        # the override names min-go, but `build` drifts to 1.23 too: still a finding
        self.wf("release.yml", "on: push\njobs:\n" + job_yaml("build", "setup-go", "1.23")
                + job_yaml("min-go", "setup-go", "1.23"))
        self.cfg(toolchain={"go": "1.27.2"},
                 toolchain_overrides={"release.yml:min-go": {"go": "1.23", "reason": "go.mod minimum-version build"}},
                 jobs={"release.yml:build": {"local": "make build"}, "release.yml:min-go": {"local": "make min-go"}})
        self.m.local_go_version = lambda: "1.27.2"
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT release.yml", out)

    def test_override_job_on_a_third_version_still_drifts(self):
        self.wf("release.yml", "on: push\njobs:\n" + job_yaml("min-go", "setup-go", "1.22"))
        self.cfg(toolchain={"go": "1.27.2"},
                 toolchain_overrides={"release.yml:min-go": {"go": "1.23", "reason": "go.mod minimum-version build"}},
                 jobs={"release.yml:min-go": {"local": "make min-go"}})
        self.m.local_go_version = lambda: "1.27.2"
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT", out)

    def test_sdk_node_20_ci_and_node_22_publish(self):
        self.wf("ci.yml", "on: push\njobs:\n" + job_yaml("test", "setup-node", "20")
                + job_yaml("publish", "setup-node", "22"))
        self.cfg(toolchain={"node": "22"},
                 toolchain_overrides={"ci.yml:test": {"node": "20", "reason": "sdk supports Node 20 as its minimum"}},
                 jobs={"ci.yml:test": {"local": "make test"}, "ci.yml:publish": {"local": "make publish"}})
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)
        # the publish job moving to 20 is NOT excused by the CI job's override
        self.wf("ci.yml", "on: push\njobs:\n" + job_yaml("test", "setup-node", "20")
                + job_yaml("publish", "setup-node", "20"))
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("PIN_DRIFT", out)

    def test_missing_reason_exit_2(self):
        rc, out = self.go_cli(toolchain_overrides={"release.yml:min-go": {"go": "1.23"}})
        self.assertEqual(rc, 2, out)
        self.assertIn("NO_REASON", out)

    def test_short_reason_exit_2(self):
        rc, out = self.go_cli(toolchain_overrides={"release.yml:min-go": {"go": "1.23", "reason": "too short"}})
        self.assertEqual(rc, 2, out)
        self.assertIn("NO_REASON", out)

    def test_malformed_override_exit_2(self):
        for bad in ({"release.yml:min-go": {"reason": "r" * 25}},
                    {"release.yml:min-go": {"go": "1.23", "node": "20", "reason": "r" * 25}},
                    {"release.yml:min-go": {"rust": "1.80", "reason": "r" * 25}},
                    {"min-go": {"go": "1.23", "reason": "r" * 25}}):
            rc, out = self.go_cli(toolchain_overrides=bad)
            self.assertEqual(rc, 2, f"{bad}: {out}")

    def test_override_for_missing_job_is_stale(self):
        rc, out = self.go_cli(toolchain_overrides={
            "release.yml:min-go": {"go": "1.23", "reason": "go.mod minimum-version build"},
            "release.yml:gone": {"go": "1.23", "reason": "go.mod minimum-version build"}})
        self.assertEqual(rc, 1, out)
        self.assertIn("STALE release.yml:gone", out)

    def test_override_equal_to_toolchain_is_redundant(self):
        self.wf("release.yml", "on: push\njobs:\n" + job_yaml("build", "setup-go", "1.27.2"))
        self.cfg(toolchain={"go": "1.27.2"},
                 toolchain_overrides={"release.yml:build": {"go": "1.27.2", "reason": "pointless but long enough"}},
                 jobs={"release.yml:build": {"local": "make build"}})
        self.m.local_go_version = lambda: "1.27.2"
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 1, out)
        self.assertIn("REDUNDANT_OVERRIDE release.yml:build", out)


class OrgTagPinTests(Base):
    """Ruling 2 (2026-10-21): tag or tag-commit SHA for Just-Git-Dev/reusable-workflows."""

    def setUp(self):
        super().setUp()
        self.calls = []
        self.online = {"v3.8.1": TAGSHA}

        def fake(tag):
            self.calls.append(tag)
            return self.online.get(tag)
        self.m.remote_tag_sha = fake
        # `lint` also runs the calls stage once W3 lands: the one remote workflow call here (test_exact_tag...) is
        # read through the gh path, answered from a stub; unused on a tool that has no such stage.
        self.m.resolve_ref = lambda gh, repo, ref: TAGSHA
        self.m.fetch_callee_text = lambda gh, repo, path, sha: NO_INPUT_CALLEE

    def lint(self, uses_line):
        self.wf("ci.yml", CI_GOOD + f"      - uses: {uses_line}\n")
        self.cfg(tools={"actionlint": tool_version("actionlint", "-version"),
                        "shellcheck": tool_version("shellcheck", "--version", "version")})
        return self.run_cli("lint")

    def test_exact_tag_passes_for_action_and_workflow(self):
        rc, out = self.lint(f"{ORG}/actions/deploy@v3.8.1")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("UNPINNED", out)
        self.wf("ci.yml", CI_GOOD + f"  call:\n    uses: {ORG}/.github/workflows/x.yml@v3.8.1\n")
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 0, out)

    def test_sha_with_matching_tag_comment_passes_and_is_verified(self):
        rc, out = self.lint(f"{ORG}/actions/deploy@{TAGSHA}  # v3.8.1")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.calls, ["v3.8.1"])
        self.assertNotIn("NOT verified", out)

    def test_sha_without_tag_comment_is_a_finding(self):
        rc, out = self.lint(f"{ORG}/actions/deploy@{TAGSHA}")
        self.assertEqual(rc, 1, out)
        self.assertIn("NO_TAG_COMMENT", out)

    def test_floating_ref_is_unpinned(self):
        for ref in ("v3", "main", "v3.8"):
            rc, out = self.lint(f"{ORG}/actions/deploy@{ref}")
            self.assertEqual(rc, 1, f"{ref}: {out}")
            self.assertIn("UNPINNED", out)

    def test_tag_sha_mismatch_is_a_finding(self):
        rc, out = self.lint(f"{ORG}/actions/deploy@{'d' * 40}  # v3.8.1")
        self.assertEqual(rc, 1, out)
        self.assertIn("TAG_SHA_MISMATCH", out)

    def test_nonexistent_tag_is_a_mismatch(self):
        rc, out = self.lint(f"{ORG}/actions/deploy@{TAGSHA}  # v9.9.9")
        self.assertEqual(rc, 1, out)
        self.assertIn("TAG_SHA_MISMATCH", out)

    def test_offline_warns_loudly_and_does_not_fail(self):
        def down(tag):
            raise self.m.NetworkUnavailable("no route")
        self.m.remote_tag_sha = down
        rc, out = self.lint(f"{ORG}/actions/deploy@{TAGSHA}  # v3.8.1")
        self.assertEqual(rc, 0, out)
        self.assertIn("tag/SHA NOT verified (offline)", out)

    def test_offline_flag_skips_network_and_warns(self):
        self.lint(f"{ORG}/actions/deploy@{TAGSHA}  # v3.8.1")
        self.calls.clear()
        rc, out = self.run_cli("lint", "--offline")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.calls, [])
        self.assertIn("tag/SHA NOT verified (offline)", out)

    def test_other_third_party_still_needs_a_sha(self):
        rc, out = self.lint("other-org/some-action@v1.2.3")
        self.assertEqual(rc, 1, out)
        self.assertIn("UNPINNED", out)

    def test_lookalike_org_is_third_party(self):
        rc, out = self.lint("Just-Git-Dev/reusable-workflows-evil/actions/x@v3.8.1")
        self.assertEqual(rc, 1, out)
        self.assertIn("UNPINNED", out)

    def test_remote_tag_sha_parses_peeled_ls_remote(self):
        m = load()
        t, p = "b" * 40, "c" * 40
        real = m.subprocess.run

        class R:
            returncode = 0
            stdout = f"{t}\trefs/tags/v3.8.1\n{p}\trefs/tags/v3.8.1^{{}}\n"
            stderr = ""
        m.subprocess.run = lambda *a, **k: R()
        try:
            self.assertEqual(m.remote_tag_sha("v3.8.1"), p)
            R.stdout = f"{t}\trefs/tags/v3.8.1\n"  # lightweight tag
            self.assertEqual(m.remote_tag_sha("v3.8.1"), t)
            R.stdout = ""
            self.assertIsNone(m.remote_tag_sha("v3.8.1"))
            R.returncode, R.stderr = 128, "fatal: unable to access"
            with self.assertRaises(m.NetworkUnavailable):
                m.remote_tag_sha("v3.8.1")
        finally:
            m.subprocess.run = real


class CliTests(Base):
    def test_subprocess_entry_point(self):
        self.wf("ci.yml", ci(jobs=("test", "integration")))
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}})
        p = subprocess.run([sys.executable, str(HERE / "workflow_preflight.py"), "parity", "--root", str(self.tree)],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("examined:", p.stdout)


def trig_wf(on, jobs):
    return f"name: t\non:\n{on}\njobs:\n{jobs}\n"


TEST_JOB = "  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n"
PUSH_MAIN = "  push:\n    branches: [main]\n"
PUSH_MAIN_PATHS = "  push:\n    branches: [main]\n    paths: ['infra/**']\n"
WAIVER_OK = {"class": "outward", "paths": ["infra/**"], "reason": "applies policy from a committed file"}


class TriggersTests(Base):
    """D8 (ci-trigger-policy §7 item 1): the `triggers` check. Opt-in via {"triggers": {"enforce": true}}."""

    def go(self, enforce=True, **kw):
        base = {"triggers": {"enforce": True}} if enforce else {}
        base.update(kw)
        self.cfg(**base)
        return self.run_cli("triggers")

    # SCHEDULE_INPUTS (github-actions 3f): dispatch input defaults do not apply on schedule/push.
    SCHED = "  schedule:\n    - cron: '0 3 * * *'\n"

    def _si(self, on, job_if="${{ inputs.run_e2e }}", default="        default: true\n", step=False):
        d = "  workflow_dispatch:\n    inputs:\n      run_e2e:\n        type: boolean\n" + default
        if step:
            job = (f"  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - name: pw\n        if: {job_if}\n"
                   "        run: make e2e\n")
        else:
            job = f"  e2e:\n    if: {job_if}\n    runs-on: ubuntu-latest\n    steps:\n      - run: make e2e\n"
        return trig_wf(d + on, job)

    def test_schedule_inputs_job_if_flagged(self):
        self.wf("test.yml", self._si(self.SCHED))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("SCHEDULE_INPUTS test.yml:e2e", out)
        self.assertIn("inputs.run_e2e", out)
        self.assertIn("triggers: examined 1 workflows, 1 findings", out)

    def test_schedule_inputs_event_name_not_flagged(self):
        self.wf("test.yml", self._si(self.SCHED, "${{ github.event_name != 'workflow_dispatch' || inputs.run_e2e }}"))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_schedule_inputs_push_flagged(self):
        self.wf("test.yml", self._si("  push:\n    tags: ['v*']\n"))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("SCHEDULE_INPUTS test.yml:e2e", out)

    def test_schedule_inputs_dispatch_only_not_flagged(self):
        self.wf("test.yml", self._si(""))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_schedule_inputs_no_default_not_flagged(self):
        self.wf("test.yml", self._si(self.SCHED, default=""))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_schedule_inputs_empty_like_default_not_flagged(self):
        # '' off-dispatch behaves exactly like a false/empty/0 default: nothing differs, nothing to flag.
        # NOT the string 'false': it is truthy in an expression, so '' does differ from it.
        for dflt in ("false", "''", "0"):
            with self.subTest(default=dflt):
                self.wf("test.yml", self._si(self.SCHED, default=f"        default: {dflt}\n"))
                rc, out = self.go()
                self.assertEqual(rc, 0, out)

    def test_schedule_inputs_string_default_flagged(self):
        self.wf("test.yml", self._si(self.SCHED, job_if="${{ inputs.run_e2e == 'prod' }}",
                                     default="        default: prod\n"))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("SCHEDULE_INPUTS test.yml:e2e", out)

    def test_schedule_inputs_step_if_flagged(self):
        self.wf("test.yml", self._si(self.SCHED, step=True))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("SCHEDULE_INPUTS test.yml:e2e:step pw", out)

    def test_schedule_inputs_uses_job_if_flagged(self):
        d = "  workflow_dispatch:\n    inputs:\n      run_e2e:\n        default: true\n" + self.SCHED
        job = "  call:\n    if: ${{ inputs.run_e2e }}\n    uses: o/r/.github/workflows/x.yml@v1.0.0\n"
        self.wf("test.yml", trig_wf(d, job))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("SCHEDULE_INPUTS test.yml:call", out)

    def test_schedule_inputs_unenforced_warns(self):
        self.wf("test.yml", self._si(self.SCHED))
        rc, out = self.go(enforce=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN SCHEDULE_INPUTS test.yml:e2e", out)

    def test_push_main_on_test_workflow_flagged(self):
        self.wf("tests.yml", trig_wf(PUSH_MAIN, TEST_JOB))
        rc, out = self.go(jobs={"tests.yml:test": {"local": "make test"}})
        self.assertEqual(rc, 1, out)
        self.assertIn("PUSH_MAIN tests.yml:test", out)
        self.assertIn("rule 3", out)
        self.assertIn("triggers: examined 1 workflows, 1 findings", out)

    def test_bare_push_flagged(self):
        self.wf("tests.yml", trig_wf("  push:\n", TEST_JOB))
        rc, out = self.go(jobs={"tests.yml:test": {"local": "make test"}})
        self.assertEqual(rc, 1, out)
        self.assertIn("PUSH_MAIN tests.yml:test", out)

    def test_tag_only_push_not_flagged(self):
        self.wf("tests.yml", trig_wf("  push:\n    tags: ['v*']\n", TEST_JOB))
        rc, out = self.go(jobs={"tests.yml:test": {"local": "make test"}})
        self.assertEqual(rc, 0, out)

    def test_build_class_by_docker_build(self):
        job = "  img:\n    runs-on: ubuntu-latest\n    steps:\n      - run: docker build -t x .\n"
        self.wf("image.yml", trig_wf(PUSH_MAIN, job))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("PUSH_MAIN image.yml:img", out)
        self.assertIn("rule 5", out)

    def test_build_class_by_build_push_action(self):
        job = (f"  img:\n    runs-on: ubuntu-latest\n    steps:\n"
               f"      - uses: docker/build-push-action@{SHA}\n")
        self.wf("image.yml", trig_wf(PUSH_MAIN, job))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)

    def test_build_class_by_build_only_input(self):
        job = "  img:\n    uses: o/r/.github/workflows/x.yml@v1.0.0\n    with:\n      build_only: true\n"
        self.wf("image.yml", trig_wf(PUSH_MAIN, job))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)

    def test_unclassed_workflow_push_main_not_flagged(self):
        job = "  notify:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        self.wf("notify.yml", trig_wf(PUSH_MAIN, job))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_waiver_accepted(self):
        self.wf("alerts.yml", trig_wf(PUSH_MAIN_PATHS, TEST_JOB))
        rc, out = self.go(jobs={"alerts.yml:test": {"local": "make test"}},
                          trigger_waivers={"alerts.yml": WAIVER_OK})
        self.assertEqual(rc, 0, out)
        self.assertIn("triggers: examined 1 workflows, 0 findings", out)

    def test_waiver_short_reason_rejected(self):
        self.wf("alerts.yml", trig_wf(PUSH_MAIN_PATHS, TEST_JOB))
        rc, out = self.go(jobs={"alerts.yml:test": {"local": "make test"}},
                          trigger_waivers={"alerts.yml": dict(WAIVER_OK, reason="too short")})
        self.assertEqual(rc, 1, out)
        self.assertIn("WAIVER_INVALID alerts.yml", out)
        self.assertIn("PUSH_MAIN alerts.yml:test", out)

    def test_waiver_bad_class_rejected(self):
        self.wf("alerts.yml", trig_wf(PUSH_MAIN_PATHS, TEST_JOB))
        rc, out = self.go(jobs={"alerts.yml:test": {"local": "make test"}},
                          trigger_waivers={"alerts.yml": dict(WAIVER_OK, **{"class": "because"})})
        self.assertEqual(rc, 1, out)
        self.assertIn("WAIVER_INVALID alerts.yml", out)

    def test_waived_push_main_without_paths_flagged(self):
        self.wf("alerts.yml", trig_wf(PUSH_MAIN, TEST_JOB))
        rc, out = self.go(jobs={"alerts.yml:test": {"local": "make test"}},
                          trigger_waivers={"alerts.yml": WAIVER_OK})
        self.assertEqual(rc, 1, out)
        self.assertIn("NO_PATHS alerts.yml", out)
        self.assertIn("rule 9", out)

    def test_schedule_on_local_job_flagged(self):
        self.wf("nightly.yml", trig_wf("  schedule:\n    - cron: '0 3 * * 1'", TEST_JOB))
        rc, out = self.go(jobs={"nightly.yml:test": {"local": "make test"}})
        self.assertEqual(rc, 1, out)
        self.assertIn("SCHEDULE nightly.yml:test", out)
        self.assertIn("rule 8", out)

    def test_schedule_on_event_less_job_ok(self):
        job = "  backup:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./backup.sh\n"
        self.wf("backup.yml", trig_wf("  schedule:\n    - cron: '0 3 * * 1'", job))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_pr_and_push_main_together_flagged(self):
        self.wf("ci.yml", trig_wf("  pull_request:\n" + PUSH_MAIN, TEST_JOB))
        rc, out = self.go(jobs={"ci.yml:test": {"local": "make test"}})
        self.assertEqual(rc, 1, out)
        self.assertIn("PR_AND_PUSH ci.yml", out)
        self.assertIn("rule 1", out)

    def test_pr_and_push_main_unclassed_still_flagged(self):
        job = "  notify:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        self.wf("n.yml", trig_wf("  pull_request:\n" + PUSH_MAIN_PATHS, job))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("PR_AND_PUSH n.yml", out)

    def test_deploy_without_test_verdict_flagged(self):
        job = "  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gcloud run deploy api --image x\n"
        self.wf("deploy.yml", trig_wf("  workflow_dispatch:", job))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("DEPLOY_NO_TEST deploy.yml:ship", out)
        self.assertIn("rule 10", out)

    def test_deploy_with_needs_on_marked_test_job_ok(self):
        jobs = TEST_JOB + ("  mid:\n    needs: [test]\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
                           "  ship:\n    needs: mid\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm publish\n")
        self.wf("publish.yml", trig_wf("  workflow_dispatch:", jobs))
        rc, out = self.go(test_jobs=["publish.yml:test"])
        self.assertEqual(rc, 0, out)

    def test_deploy_needs_unmarked_job_flagged(self):
        jobs = TEST_JOB + ("  ship:\n    needs: test\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm publish\n")
        self.wf("publish.yml", trig_wf("  workflow_dispatch:", jobs))
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("DEPLOY_NO_TEST publish.yml:ship", out)
        self.assertIn("test_jobs", out)

    def test_deploy_with_await_step_ok(self):
        job = ("  ship:\n    runs-on: ubuntu-latest\n    steps:\n"
               "      - name: Await tests on this commit\n        run: ./await-checks.sh\n"
               "      - run: gh release create v1\n")
        self.wf("release.yml", trig_wf("  workflow_dispatch:", job))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_non_deploy_file_not_checked_for_rule_10(self):
        job = "  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm publish\n"
        self.wf("misc.yml", trig_wf("  workflow_dispatch:", job))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_paths_filter_on_contract_workflow_flagged(self):
        self.wf("contract.yml", trig_wf("  pull_request:\n    paths: ['api/**']", TEST_JOB))
        rc, out = self.go(contract_jobs=["contract.yml:test"])
        self.assertEqual(rc, 1, out)
        self.assertIn("CONTRACT_PATHS contract.yml:test", out)
        self.assertIn("rule 7", out)

    def test_contract_workflow_without_paths_ok(self):
        self.wf("contract.yml", trig_wf("  pull_request:", TEST_JOB))
        rc, out = self.go(contract_jobs=["contract.yml:test"])
        self.assertEqual(rc, 0, out)

    def test_paths_filter_on_other_workflow_ok(self):
        self.wf("other.yml", trig_wf("  pull_request:\n    paths: ['api/**']", TEST_JOB))
        rc, out = self.go(contract_jobs=["contract.yml:test"])
        self.assertEqual(rc, 0, out)

    def test_not_enforced_is_warning_only(self):
        self.wf("tests.yml", trig_wf(PUSH_MAIN, TEST_JOB))
        rc, out = self.go(enforce=False, jobs={"tests.yml:test": {"local": "make test"}})
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN PUSH_MAIN tests.yml:test", out)
        self.assertIn("triggers: examined 1 workflows, 1 findings", out)

    def test_enforce_false_explicit_is_warning_only(self):
        self.wf("tests.yml", trig_wf(PUSH_MAIN, TEST_JOB))
        rc, out = self.go(enforce=False, jobs={"tests.yml:test": {"local": "make test"}},
                          triggers={"enforce": False})
        self.assertEqual(rc, 0, out)

    def test_enforced_with_zero_workflows_fails(self):
        rc, out = self.go()
        self.assertEqual(rc, 2, out)
        self.assertIn("examined 0 workflows", out)

    def test_bad_triggers_config_exit_2(self):
        self.wf("tests.yml", trig_wf(PUSH_MAIN, TEST_JOB))
        rc, out = self.go(enforce=False, triggers={"enforce": "yes"})
        self.assertEqual(rc, 2, out)

    def test_existing_commands_accept_new_keys(self):
        self.wf("ci.yml", ci())
        self.cfg(jobs={"ci.yml:test": {"local": "make test"}}, triggers={"enforce": True},
                 trigger_waivers={}, test_jobs=[], contract_jobs=[])
        rc, out = self.run_cli("parity")
        self.assertEqual(rc, 0, out)


CALLEE = """on:
  workflow_call:
    inputs:
      env_name: {type: string, required: true}
      dry_run: {type: boolean, default: false}
      retries: {type: number, required: false}
    secrets:
      TOKEN: {required: true}
      EXTRA: {required: false}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""


class CallsTests(Base):
    """W3 `calls`: the reusable-workflow contract (spec 3.4). Remote fetches are stubbed."""

    def setUp(self):
        super().setUp()
        self.resolved, self.fetched = [], []
        self.remote = {"v1.2.3": "e" * 40, "v1": "f" * 40, "main": "9" * 40}
        self.text = CALLEE
        self.fail = None

        def resolve(gh, repo, ref):
            self.resolved.append((repo, ref))
            if self.fail:
                raise self.m.CalleeUnavailable(*self.fail)
            if re.fullmatch(r"[0-9a-f]{40}", ref):
                return ref
            if ref not in self.remote:
                raise self.m.CalleeUnavailable("bad_ref", f"{ref} does not exist in {repo}")
            return self.remote[ref]

        def fetch(gh, repo, path, sha):
            self.fetched.append((repo, path, sha))
            return self.text
        self.m.resolve_ref = resolve
        self.m.fetch_callee_text = fetch
        self.m.remote_tag_sha = lambda tag: self.remote.get(tag)

    def caller(self, with_=None, secrets=None, ref="v1.2.3", uses=None):
        w = "".join(f"      {k}: {v}\n" for k, v in (with_ if with_ is not None else {"env_name": "stage"}).items())
        s = ""
        if secrets == "inherit":
            s = "    secrets: inherit\n"
        elif secrets is not None:
            s = "    secrets:\n" + "".join(f"      {k}: {v}\n" for k, v in secrets.items())
        u = uses or f"{ORG}/.github/workflows/x.yml@{ref}"
        self.wf("c.yml", f"on: workflow_dispatch\njobs:\n  call:\n    uses: {u}\n"
                         + (f"    with:\n{w}" if w else "") + s)

    def calls(self, *extra, repo="my-org/r"):
        return self.run_cli("calls", "--repo", repo, *extra)

    def test_clean_call_passes_and_prints_examined(self):
        self.caller(secrets={"TOKEN": "${{ secrets.T }}"})
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.assertIn("examined 1 calls (1 remote checked, 0 local left to actionlint), 1 callee contracts", out)

    def test_unpinned_main(self):
        self.caller(ref="main", secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("UNPINNED", out)

    def test_legacy_alias_v1(self):
        self.caller(ref="v1", secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("LEGACY_ALIAS", out)
        self.assertNotIn("UNPINNED", out)

    def test_exact_tag_and_commented_sha_both_pass(self):
        self.caller(ref="e" * 40 + "  # v1.2.3", secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("UNPINNED", out)

    def test_sha_whose_comment_tag_points_elsewhere(self):
        self.caller(ref="d" * 40 + "  # v1.2.3", secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("TAG_SHA_MISMATCH", out)

    def test_nonexistent_tag_is_bad_ref(self):
        self.caller(ref="v9.9.9", secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)

    def test_missing_required_input(self):
        self.caller(with_={}, secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("MISSING_INPUT", out)
        self.assertIn("env_name", out)

    def test_unknown_input(self):
        self.caller(with_={"env_name": "s", "bogus": "1"}, secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("UNKNOWN_INPUT", out)
        self.assertIn("bogus", out)

    def test_input_type_literals(self):
        self.caller(with_={"env_name": "s", "dry_run": "maybe", "retries": "many"}, secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("INPUT_TYPE"), 2, out)
        self.caller(with_={"env_name": "s", "dry_run": "true", "retries": "3"}, secrets={"TOKEN": "x"})
        self.assertEqual(self.calls()[0], 0)
        self.caller(with_={"env_name": "true", "dry_run": "${{ inputs.d }}"}, secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)  # YAML bool true into a string input
        self.assertIn("INPUT_TYPE", out)

    def test_missing_secret(self):
        self.caller(secrets={})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("MISSING_SECRET", out)
        self.assertIn("TOKEN", out)

    def test_unknown_secret(self):
        self.caller(secrets={"TOKEN": "x", "NOPE": "y"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("UNKNOWN_SECRET", out)

    def test_inherit_same_org_satisfies_required_secret(self):
        self.caller(secrets="inherit", uses="my-org/rw/.github/workflows/x.yml@" + "e" * 40)
        self.assertEqual(self.calls()[0], 0)

    def test_inherit_cross_org_flags_only_when_callee_requires_a_secret(self):
        self.caller(secrets="inherit")
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("INHERIT_CROSS_ORG", out)
        self.assertNotIn("MISSING_SECRET", out)
        self.text = CALLEE.replace("TOKEN: {required: true}", "TOKEN: {required: false}")
        shutil.rmtree(self.tree / ".scratch")  # the contract is cached by (repo, sha)
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)

    def test_unfetchable_callee_is_cannot_verify_never_a_pass(self):
        self.caller(secrets={"TOKEN": "x"})
        self.fail = ("cannot", "HTTP 404")
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_local_callee_is_left_to_actionlint(self):
        self.wf("callee.yml", CALLEE)
        self.wf("c.yml", "on: workflow_dispatch\njobs:\n  call:\n    uses: ./.github/workflows/callee.yml\n"
                         "    with:\n      nope: 1\n")
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        for code in ("UNKNOWN_INPUT", "MISSING_INPUT", "MISSING_SECRET", "MISSING_CALLEE"):
            self.assertNotIn(code, out)
        self.assertIn("examined 1 calls (0 remote checked, 1 local left to actionlint), 0 callee contracts", out)
        self.assertEqual(self.fetched, [])

    def test_inherit_with_unknown_caller_org_is_cannot_verify(self):
        self.caller(secrets="inherit")
        self.m.repo_slug = lambda root: None
        rc, out = self.run_cli("calls")
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)
        self.assertIn("--repo", out)

    def test_tag_comment_belongs_to_its_own_line(self):
        u = f"{ORG}/.github/workflows/x.yml@" + "d" * 40
        self.wf("c.yml", "on: workflow_dispatch\njobs:\n"
                f"  a:\n    uses: {u}\n    with: {{env_name: s}}\n    secrets: {{TOKEN: x}}\n"
                f"  b:\n    uses: {u} # v1.2.3\n    with: {{env_name: s}}\n    secrets: {{TOKEN: x}}\n")
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("TAG_SHA_MISMATCH"), 1, out)
        self.assertIn("TAG_SHA_MISMATCH c.yml:b", out)

    def test_yaml11_booleans_are_strings_like_github(self):
        self.caller(with_={"env_name": "no", "dry_run": "yes"}, secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("INPUT_TYPE"), 1, out)  # dry_run=yes is a string for a boolean input
        self.assertIn("with.dry_run", out)
        self.assertNotIn("with.env_name", out)

    def test_duplicate_job_ids_fail_the_self_check(self):
        u = f"{ORG}/.github/workflows/x.yml@v1.2.3"
        job = f"    uses: {u}\n    with: {{env_name: s}}\n    secrets: {{TOKEN: x}}\n"
        self.wf("c.yml", f"on: workflow_dispatch\njobs:\n  a:\n{job}  a:\n{job}")
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("2 uses: lines", out)
        self.assertIn("1 calls", out)

    def test_uses_text_inside_a_run_block_is_not_a_call(self):
        self.wf("c.yml", "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n"
                         f"          uses: {ORG}/.github/workflows/x.yml@v1\n")
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)

    def test_corrupt_cache_file_is_refetched_and_writes_are_atomic(self):
        self.caller(ref="e" * 40 + "  # v1.2.3", secrets={"TOKEN": "x"})
        self.assertEqual(self.calls()[0], 0)
        cdir = self.tree / ".scratch" / "workflow-preflight"
        (cf,) = list(cdir.iterdir())
        cf.write_text("on: [unclosed\n  - : :")
        self.assertEqual(self.calls()[0], 0)
        self.assertEqual(len(self.fetched), 2, self.fetched)
        self.assertIn("workflow_call", cf.read_text())
        self.assertEqual([p.name for p in cdir.iterdir()], [cf.name])  # no temp file left behind
        seen, real = [], os.replace
        self.m.os.replace = lambda a, b: (seen.append((a, b)), real(a, b))[1]
        self.addCleanup(setattr, self.m.os, "replace", real)
        cf.unlink()
        self.calls()
        self.assertEqual(len(seen), 1, seen)

    def test_cache_hit_by_repo_and_sha(self):
        self.caller(ref="e" * 40 + "  # v1.2.3", secrets={"TOKEN": "x"})
        self.calls()
        self.calls()
        self.assertEqual(len(self.fetched), 1, self.fetched)
        self.assertTrue(any((self.tree / ".scratch" / "workflow-preflight").iterdir()))

    def test_zero_calls_with_reusable_uses_lines_is_exit_2(self):
        self.caller(secrets={"TOKEN": "x"})
        self.m.reusable_calls = lambda wfs: []
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("examined 0 calls", out)

    def test_repo_without_calls_is_ok_and_says_so(self):
        self.wf("ci.yml", CI_GOOD)
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.assertIn("examined 0 calls (0 remote checked, 0 local left to actionlint), 0 callee contracts", out)


# A `gh` that answers per request path from STUB_DIR/routes.json and FAILS (exit 99) on any request it
# was not told about, so a wrong path or a fetch at the wrong ref cannot pass by accident.
GH_ROUTES_STUB = r'''#!/usr/bin/env python3
import json, os, sys
d = os.environ["STUB_DIR"]
args = sys.argv[1:]
open(os.path.join(d, "requests.jsonl"), "a").write(json.dumps(args) + "\n")
path = next((a for a in args[1:] if a.startswith("repos/")), "")
r = json.load(open(os.path.join(d, "routes.json"))).get(path)
if r is None:
    sys.stderr.write("UNEXPECTED REQUEST: %s\n" % path)
    sys.exit(99)
sys.stderr.write(r.get("err", ""))
sys.stdout.write(r.get("out", ""))
sys.exit(r.get("rc", 0))
'''

SHA_E, SHA_D = "e" * 40, "d" * 40
TAG_JQ = '.object.type + " " + .object.sha'


class GhFacingCallsTests(Base):
    """`calls` through the REAL _gh_api/resolve_ref/fetch_callee_text, against a request-checking gh stub."""

    def setUp(self):
        super().setUp()
        self.m.resolve_ref = self.real_net["resolve_ref"]  # this class drives the REAL gh path against a gh stub
        self.m.fetch_callee_text = self.real_net["fetch_callee_text"]
        self.m.remote_tag_sha = lambda tag: {"v1.2.3": SHA_E}.get(tag)
        self.dir = self.tree / "stub"
        self.dir.mkdir()
        gh = self.dir / "gh"
        gh.write_text(GH_ROUTES_STUB)
        gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
        os.environ["STUB_DIR"] = str(self.dir)
        self.addCleanup(os.environ.pop, "STUB_DIR", None)
        self.gh = str(gh)
        self.routes = {}

    def serve(self, **routes):
        self.routes.update({k.replace("__", "/"): v for k, v in routes.items()})

    def put(self, path, out="", rc=0, err=""):
        self.routes[path] = {"out": out, "rc": rc, "err": err}

    def requests(self):
        f = self.dir / "requests.jsonl"
        return [json.loads(ln)[1:] for ln in f.read_text().splitlines()] if f.exists() else []

    def call(self, ref, third_party=False):
        u = ("other-org/rw" if third_party else ORG) + f"/.github/workflows/x.yml@{ref}"
        self.wf("c.yml", f"on: workflow_dispatch\njobs:\n  call:\n    uses: {u}\n"
                         "    with: {env_name: s}\n    secrets: {TOKEN: x}\n")
        (self.dir / "routes.json").write_text(json.dumps(self.routes))
        return self.run_cli("calls", "--repo", "my-org/r", "--gh", self.gh)

    RAW = ["-H", "Accept: application/vnd.github.raw+json"]
    WF = f"repos/{ORG}/contents/.github/workflows/x.yml"

    def test_tag_resolves_via_git_ref_tags_then_fetches_at_the_sha(self):
        self.put(f"repos/{ORG}/git/ref/tags/v1.2.3", f"commit {SHA_E}\n")
        self.put(f"{self.WF}?ref={SHA_E}", CALLEE)
        rc, out = self.call("v1.2.3")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.requests(), [
            [f"repos/{ORG}/git/ref/tags/v1.2.3", "--jq", TAG_JQ],
            self.RAW + [f"{self.WF}?ref={SHA_E}"]])

    def test_annotated_tag_is_dereferenced_to_its_commit(self):
        self.put(f"repos/{ORG}/git/ref/tags/v1.2.3", f"tag {SHA_D}\n")
        self.put(f"repos/{ORG}/git/tags/{SHA_D}", f"commit {SHA_E}\n")
        self.put(f"{self.WF}?ref={SHA_E}", CALLEE)
        rc, out = self.call("v1.2.3")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.requests()[:2], [
            [f"repos/{ORG}/git/ref/tags/v1.2.3", "--jq", TAG_JQ],
            [f"repos/{ORG}/git/tags/{SHA_D}", "--jq", TAG_JQ]])
        self.assertEqual(self.requests()[2], self.RAW + [f"{self.WF}?ref={SHA_E}"])

    def test_branch_named_like_a_tag_is_bad_ref_not_a_tag(self):
        self.put(f"repos/{ORG}/git/ref/tags/v1.2.3", rc=1, err="gh: Not Found (HTTP 404)")
        self.put(f"repos/{ORG}", ORG)  # the repo itself answers
        rc, out = self.call("v1.2.3")
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)
        self.assertNotIn("CANNOT-VERIFY", out)
        self.assertEqual(self.requests(), [
            [f"repos/{ORG}/git/ref/tags/v1.2.3", "--jq", TAG_JQ],
            [f"repos/{ORG}", "--jq", ".full_name"]])

    def test_unreachable_repo_is_cannot_verify_not_bad_ref(self):
        self.put(f"repos/{ORG}/git/ref/tags/v1.2.3", rc=1, err="gh: Not Found (HTTP 404)")
        self.put(f"repos/{ORG}", rc=1, err="gh: Not Found (HTTP 404)")
        rc, out = self.call("v1.2.3")
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)
        self.assertNotIn("BAD_REF", out)

    def test_non_tag_ref_is_quoted_into_the_commits_url(self):
        self.put("repos/other-org/rw/commits/release%2F1", SHA_E + "\n")
        self.put(f"repos/other-org/rw/contents/.github/workflows/x.yml?ref={SHA_E}", CALLEE)
        rc, out = self.call("release/1", third_party=True)
        self.assertEqual(self.requests()[0], ["repos/other-org/rw/commits/release%2F1", "--jq", ".sha"])
        self.assertEqual(self.requests()[1], self.RAW + [f"repos/other-org/rw/contents/.github/workflows/x.yml?ref={SHA_E}"])

    def test_pinned_sha_is_fetched_directly_and_cached(self):
        self.put(f"{self.WF}?ref={SHA_E}", CALLEE)
        rc, out = self.call(SHA_E + "  # v1.2.3")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.requests(), [self.RAW + [f"{self.WF}?ref={SHA_E}"]])
        os.remove(self.dir / "requests.jsonl")
        rc, out = self.call(SHA_E + "  # v1.2.3")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.requests(), [])

    def test_nonexistent_sha_is_bad_ref(self):
        self.put(f"{self.WF}?ref={SHA_D}", rc=1, err="gh: No commit found for the ref (HTTP 404)")
        self.put(f"repos/{ORG}/commits/{SHA_D}", rc=1, err="gh: No commit found (HTTP 422)")
        self.put(f"repos/{ORG}", ORG)
        rc, out = self.call(SHA_D)
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)
        self.assertNotIn("CANNOT-VERIFY", out)

    def test_fetch_failure_on_an_existing_commit_is_cannot_verify(self):
        self.put(f"{self.WF}?ref={SHA_D}", rc=1, err="gh: Not Found (HTTP 404)")
        self.put(f"repos/{ORG}/commits/{SHA_D}", SHA_D + "\n")
        rc, out = self.call(SHA_D)
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_gh_fallback_resolves_once_per_repo_ref(self):
        """The private-repo path: 5 calls to one repo@tag are resolved with one tag lookup (2 requests: ref, tag object)."""
        self.put(f"repos/{ORG}/git/ref/tags/v1.2.3", f"tag {SHA_D}\n")
        self.put(f"repos/{ORG}/git/tags/{SHA_D}", f"commit {SHA_E}\n")
        self.put(f"{self.WF}?ref={SHA_E}", CALLEE)
        job = f"    uses: {ORG}/.github/workflows/x.yml@v1.2.3\n    with: {{env_name: s}}\n    secrets: {{TOKEN: x}}\n"
        self.wf("c.yml", "on: workflow_dispatch\njobs:\n" + "".join(f"  j{i}:\n{job}" for i in range(5)))
        (self.dir / "routes.json").write_text(json.dumps(self.routes))
        rc, out = self.run_cli("calls", "--repo", "my-org/r", "--gh", self.gh)
        refs = [a for r in self.requests() for a in r if "git/ref/tags/" in a or "git/tags/" in a]
        self.assertEqual(len(refs), 2, f"{len(refs)} ref requests for 5 calls to one repo@tag, expected 2")
        self.assertEqual(rc, 0, out)

    def test_an_unexpected_request_fails_the_stub(self):
        rc, out = self.call("v1.2.3")  # no routes at all
        self.assertEqual(rc, 2, out)
        self.assertEqual(self.requests()[0][0], f"repos/{ORG}/git/ref/tags/v1.2.3")


# Intentional canary: a value that must NEVER appear in any output; the tests write it into fixtures to prove it is not echoed.
SECRET_VALUE = "SUPER-SECRET-VALUE-8841"

# A stand-in for `gh api` (the injectable network): serves the names fixture and workflow files from
# STUB_DIR. Without --jq it prints the REAL API shape, values included, so a tool that forgets to
# project names at fetch time leaks them into the output and T3h catches it.
GH_STUB = r'''#!/usr/bin/env python3
import json, os, sys
d = os.environ["STUB_DIR"]
args = sys.argv[1:]
open(os.path.join(d, "calls.log"), "a").write(" ".join(args) + "\n")
path = next((a for a in args[1:] if a.startswith("repos/")), "")
fp = os.path.join(d, "fail.json")
for k, code in (json.load(open(fp)) if os.path.exists(fp) else {}).items():
    if k in path:
        sys.stderr.write("gh: HTTP %s\n" % code)
        sys.exit(1)
if "/contents/.github/workflows/" in path:
    wf, _, ref = path.split("/contents/.github/workflows/")[1].partition("?ref=")
    f = os.path.join(d, "contents", ref or "_default", wf)
    if not os.path.exists(f):
        sys.stderr.write("gh: Not Found (HTTP 404)\n")
        sys.exit(1)
    sys.stdout.write(open(f).read())
    sys.exit(0)
names = json.load(open(os.path.join(d, "names.json")))
tail = path.split("/", 3)[3].split("?")[0]
parts = tail.split("/")
if tail == "actions/secrets": key, items = "secrets", names["repo"]["secrets"]
elif tail == "actions/variables": key, items = "variables", names["repo"]["variables"]
elif tail == "actions/organization-secrets": key, items = "secrets", names["org"]["secrets"]
elif tail == "actions/organization-variables": key, items = "variables", names["org"]["variables"]
elif tail == "dependabot/secrets": key, items = "secrets", names.get("dependabot", [])
elif tail == "environments": key, items = "environments", list(names["environments"])
elif parts[0] == "environments" and parts[2] in ("secrets", "variables"):
    key, items = parts[2], names["environments"][parts[1]][parts[2]]
else:
    sys.stderr.write("gh: Not Found (HTTP 404)\n")
    sys.exit(1)
items = [i if isinstance(i, dict) else {"name": i, "value": "v"} for i in items]
if "--jq" in args:
    for i in items:
        print(i["name"])
else:
    print(json.dumps({"total_count": len(items), key: items}))
'''


def refs_wf(expr, environment=None, on="workflow_dispatch", extra_step=""):
    env = f"    environment: {environment}\n" if environment else ""
    return (f"on: {on}\njobs:\n  sync:\n    runs-on: ubuntu-latest\n{env}    steps:\n"
            f"      - run: echo hi\n        env:\n          K: ${{{{ {expr} }}}}\n{extra_step}")


class RefsBase(Base):
    def names(self, repo_names=(), repo_v=(), org_names=(), org_v=(), envs=None, errors=None, dependabot=None):
        n = {"repo": {"secrets": list(repo_names), "variables": list(repo_v)},
             "org": {"secrets": list(org_names), "variables": list(org_v)},
             "environments": {e: {"secrets": list(v.get("secrets", [])), "variables": list(v.get("variables", []))}
                              for e, v in (envs or {}).items()},
             "errors": errors or {}}
        if dependabot is not None:
            n["dependabot"] = dependabot
        p = self.tree / "names.json"
        p.write_text(json.dumps(n))
        return str(p)

    def refs(self, names=None, *extra, repo="o/r"):
        argv = ["refs", "--repo", repo]
        if names is not None:
            argv += ["--names-file", names]
        return self.run_cli(*argv, *extra)

    def stub_gh(self):
        d = self.tree / "stub"
        (d / "contents").mkdir(parents=True, exist_ok=True)
        gh = d / "gh"
        gh.write_text(GH_STUB)
        gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
        os.environ["STUB_DIR"] = str(d)
        self.addCleanup(os.environ.pop, "STUB_DIR", None)
        return d, str(gh)


class RefsTests(RefsBase):
    def test_T3a_missing_secret_is_a_finding(self):
        self.wf("rotate.yml", refs_wf("secrets.R2_ACCESS_KEY_ID"))
        rc, out = self.refs(self.names(repo_names=["OTHER"]))
        self.assertEqual(rc, 1, out)
        self.assertIn("MISSING", out)
        self.assertIn("R2_ACCESS_KEY_ID", out)

    def test_present_in_repo_or_org_is_clean_and_prints_the_positive_control(self):
        self.wf("a.yml", refs_wf("secrets.A_KEY") + "          V: ${{ vars.B_VAR }}\n")
        rc, out = self.refs(self.names(repo_names=["A_KEY"], org_v=["B_VAR"]))
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"examined: 1 workflows, 1 jobs, 2 references \(1 secrets, 1 vars, 0 dynamic, 0 optional, 0 GITHUB_TOKEN\)")
        self.assertIn("live names: repo 1/0, org-visible 0/1", out)

    def test_names_compare_case_insensitively_and_bracket_form_is_read(self):
        self.wf("a.yml", refs_wf("secrets['a_key']"))
        rc, out = self.refs(self.names(repo_names=["A_KEY"]))
        self.assertEqual(rc, 0, out)
        self.wf("a.yml", refs_wf("secrets['NOPE']"))
        rc, out = self.refs(self.names(repo_names=["A_KEY"]))
        self.assertEqual(rc, 1, out)
        self.assertIn("MISSING", out)

    def test_a_quoted_literal_is_not_a_reference(self):
        self.wf("a.yml", refs_wf("format('{0}', 'secrets.NOT_A_REF')") + "          R: ${{ secrets.REAL }}\n")
        rc, out = self.refs(self.names(repo_names=["REAL"]))
        self.assertEqual(rc, 0, out)
        self.assertIn("1 references", out)

    def test_T3b_env_scoped_name_in_the_wrong_environment(self):
        self.wf("d.yml", refs_wf("secrets.DB_PASSWORD", environment="prod"))
        n = self.names(envs={"stage": {"secrets": ["DB_PASSWORD"]}, "prod": {}})
        rc, out = self.refs(n)
        self.assertEqual(rc, 1, out)
        self.assertIn("ENV_MISMATCH", out)
        n = self.names(envs={"stage": {"secrets": ["DB_PASSWORD"]}, "prod": {"secrets": ["DB_PASSWORD"]}})
        rc, out = self.refs(n)
        self.assertEqual(rc, 0, out)

    def test_a_job_with_no_environment_does_not_see_an_environment_name(self):
        self.wf("d.yml", refs_wf("secrets.DB_PASSWORD"))
        rc, out = self.refs(self.names(envs={"stage": {"secrets": ["DB_PASSWORD"]}}))
        self.assertEqual(rc, 1, out)
        self.assertIn("ENV_MISMATCH", out)

    def test_T3c_calling_job_with_reads_an_env_only_var(self):
        self.wf("rel.yml", "on: workflow_dispatch\njobs:\n  call:\n    uses: o/rw/.github/workflows/rf.yml@v1.0.0\n"
                           "    with:\n      app-id: ${{ vars.RELEASE_APP_ID }}\n")
        rc, out = self.refs(self.names(envs={"release": {"variables": ["RELEASE_APP_ID"]}}))
        self.assertEqual(rc, 1, out)
        self.assertIn("ENV_ONLY_AT_CALLER", out)
        rc, out = self.refs(self.names(repo_v=["RELEASE_APP_ID"]))
        self.assertEqual(rc, 0, out)

    def test_calling_job_never_gets_the_callees_environment(self):
        # even a literal environment name elsewhere in the file does not extend a calling job's scope
        self.wf("rel.yml", "on: workflow_dispatch\njobs:\n  call:\n    uses: o/rw/.github/workflows/rf.yml@v1.0.0\n"
                           "    with:\n      x: ${{ vars.ONLY_PROD }}\n")
        rc, out = self.refs(self.names(envs={"prod": {"variables": ["ONLY_PROD"]}}))
        self.assertIn("ENV_ONLY_AT_CALLER", out)

    def test_Q7_env_secret_passed_by_name_is_unproven_not_missing(self):
        self.wf("rel.yml", "on: workflow_dispatch\njobs:\n  call:\n    uses: o/rw/.github/workflows/rf.yml@v1.0.0\n"
                           "    secrets:\n      KEY: ${{ secrets.RELEASE_APP_KEY }}\n")
        n = self.names(envs={"release": {"secrets": ["RELEASE_APP_KEY"]}})
        self.cfg(adopted=datetime.date.today().isoformat())
        rc, out = self.refs(n)
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN UNPROVEN", out)
        self.assertNotIn("MISSING", out)
        # owner ruling 2026-10-21: UNPROVEN warns until proven and never escalates on a deadline
        self.cfg()  # no `adopted`
        rc, out = self.refs(n)
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN UNPROVEN", out)
        self.cfg(adopted="2020-01-01")  # long past the 14-day window
        rc, out = self.refs(n)
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN UNPROVEN", out)

    def test_T3d_cross_org_inherit(self):
        wf = ("on: workflow_dispatch\njobs:\n  call:\n    uses: %s/rw/.github/workflows/rf.yml@v1.0.0\n"
              "    secrets: inherit\n")
        self.wf("rel.yml", wf % "other-org")
        rc, out = self.refs(self.names(), repo="my-org/r")
        self.assertEqual(rc, 1, out)
        self.assertIn("INHERIT_CROSS_ORG", out)
        self.wf("rel.yml", wf % "my-org")
        rc, out = self.refs(self.names(), repo="my-org/r")
        self.assertEqual(rc, 0, out)

    def test_T3e_dynamic_secret_needs_a_waiver(self):
        self.wf("d.yml", refs_wf("secrets[inputs.n]"))
        n = self.names()
        rc, out = self.refs(n)
        self.assertEqual(rc, 1, out)
        self.assertIn("DYNAMIC", out)
        self.assertIn("1 dynamic", out)
        self.cfg(refs={"dynamic": {"d.yml:sync": "name comes from a workflow_dispatch choice input"}})
        rc, out = self.refs(n)
        self.assertEqual(rc, 0, out)
        self.assertIn("1 dynamic", out)
        self.cfg(adopted=datetime.date.today().isoformat())
        rc, out = self.refs(n)
        self.assertEqual((rc, "WARN DYNAMIC" in out), (0, True), out)

    def test_dynamic_environment_each_waived_value_is_checked(self):
        self.wf("d.yml", refs_wf("secrets.DB", environment="${{ inputs.target }}"))
        n = self.names(envs={"stage": {"secrets": ["DB"]}, "prod": {}})
        rc, out = self.refs(n)
        self.assertEqual(rc, 1, out)
        self.assertIn("DYNAMIC_ENV", out)
        self.cfg(refs={"dynamic_env": {"d.yml:sync": {"values": ["stage", "prod"],
                                                      "reason": "target is a choice input: stage or prod"}}})
        rc, out = self.refs(n)
        self.assertEqual(rc, 1, out)
        self.assertNotIn("DYNAMIC_ENV", out)
        self.assertRegex(out, r"ENV_MISMATCH.*prod|prod.*ENV_MISMATCH")

    def test_T3f_github_token_is_skipped_and_counted(self):
        self.wf("a.yml", refs_wf("secrets.GITHUB_TOKEN"))
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 0, out)
        self.assertIn("1 GITHUB_TOKEN", out)

    def test_T3g_text_holds_secrets_but_the_parser_found_none(self):
        self.wf("a.yml", "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
                         "      - run: echo secrets.X are not expressions here\n")
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 2, out)
        self.assertIn("0 references", out)

    def test_no_workflows_is_exit_2(self):
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 2, out)

    def test_T3h_no_variable_value_appears_anywhere(self):
        self.wf("a.yml", refs_wf("vars.MODE") + "          S: ${{ secrets.NOPE }}\n")
        n = self.names(repo_v=[{"name": "MODE", "value": SECRET_VALUE}], org_names=[{"name": "ORG", "value": SECRET_VALUE}])
        rc, out = self.refs(n)
        self.assertEqual(rc, 1, out)
        self.assertNotIn(SECRET_VALUE, out)
        # the live path: through a gh stand-in that returns values unless the tool projects names with --jq
        d, gh = self.stub_gh()
        (d / "names.json").write_text(json.dumps({
            "repo": {"secrets": [], "variables": [{"name": "MODE", "value": SECRET_VALUE}]},
            "org": {"secrets": [], "variables": [{"name": "OV", "value": SECRET_VALUE}]},
            "environments": {"stage": {"secrets": [], "variables": [{"name": "SV", "value": SECRET_VALUE}]}}}))
        rc, out = self.refs(None, "--gh", gh)
        self.assertEqual(rc, 1, out)
        self.assertNotIn(SECRET_VALUE, out)
        calls = (d / "calls.log").read_text()
        self.assertEqual(calls.count("api"), len(calls.splitlines()), calls)
        self.assertTrue(all("--jq" in c for c in calls.splitlines()), calls)
        for f in self.tree.rglob("*"):
            if f.is_file() and f.name not in ("names.json", "gh") and ".github" not in f.parts:
                self.assertNotIn(SECRET_VALUE, f.read_text(errors="ignore"), f)

    def test_T3i_a_403_is_cannot_verify_never_clean(self):
        self.wf("a.yml", refs_wf("secrets.A_KEY"))
        rc, out = self.refs(self.names(repo_names=["A_KEY"], errors={"repo.secrets": 403}))
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)
        self.assertIn("403", out)
        self.assertNotIn("ok:", out)
        d, gh = self.stub_gh()
        (d / "fail.json").write_text(json.dumps({"actions/secrets": 403}))
        (d / "names.json").write_text(json.dumps({"repo": {"secrets": ["A_KEY"], "variables": []},
                                                  "org": {"secrets": [], "variables": []}, "environments": {}}))
        rc, out = self.refs(None, "--gh", gh)
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_missing_gh_is_cannot_verify(self):
        self.wf("a.yml", refs_wf("secrets.A_KEY"))
        rc, out = self.refs(None, "--gh", str(self.tree / "no-such-gh"))
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_T3j_emptiness_guard_makes_the_reference_optional(self):
        guard = "      - if: secrets.SLACK_URL != ''\n        run: echo notify\n        env:\n          U: ${{ secrets.SLACK_URL }}\n"
        self.wf("a.yml", refs_wf("secrets.A_KEY", extra_step=guard))
        rc, out = self.refs(self.names(repo_names=["A_KEY"]))
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"2 optional|, 2 optional")
        self.assertNotIn("MISSING", out)

    def test_config_optional_covers_the_rest_and_needs_a_reason(self):
        self.wf("a.yml", refs_wf("secrets.SOMETIMES"))
        self.cfg(refs={"optional": {"SOMETIMES": "only set on forks that publish"}})
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 0, out)
        self.assertIn("1 optional", out)
        self.cfg(refs={"optional": {"SOMETIMES": "short"}})
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 2, out)
        self.cfg(refs={"surprise": {}})
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 2, out)

    def test_static_makes_no_network_call_and_checks_syntax_only(self):
        self.wf("d.yml", refs_wf("secrets[inputs.n]") + "          M: ${{ secrets.ANYTHING }}\n")
        d, gh = self.stub_gh()
        rc, out = self.refs(None, "--static", "--gh", gh)
        self.assertEqual(rc, 1, out)
        self.assertIn("DYNAMIC", out)
        self.assertNotIn("MISSING", out)
        self.assertFalse((d / "calls.log").exists())
        self.wf("d.yml", refs_wf("secrets.ANYTHING"))
        rc, out = self.refs(None, "--static", "--gh", str(self.tree / "no-such-gh"))
        self.assertEqual(rc, 0, out)

    def test_callee_only_workflow_is_counted_not_resolved(self):
        self.wf("c.yml", "on:\n  workflow_call:\n    secrets:\n      TOK:\n        required: true\n"
                         "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
                         "        env:\n          T: ${{ secrets.TOK }}\n          V: ${{ vars.CALLER_VAR }}\n")
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 0, out)
        self.assertIn("2 in callee-only workflows", out)

    def test_declared_workflow_call_secret_is_not_looked_up(self):
        self.wf("c.yml", "on:\n  workflow_dispatch:\n  workflow_call:\n    secrets:\n      TOK:\n        required: true\n"
                         "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
                         "        env:\n          T: ${{ secrets.TOK }}\n")
        rc, out = self.refs(self.names())
        self.assertEqual(rc, 0, out)

    def test_Q8_pull_request_secret_absent_from_dependabot_store_warns_only(self):
        self.wf("pr.yml", refs_wf("secrets.A_KEY", on="pull_request"))
        rc, out = self.refs(self.names(repo_names=["A_KEY"], dependabot=[]))
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN DEPENDABOT_GAP", out)
        rc, out = self.refs(self.names(repo_names=["A_KEY"], dependabot=["A_KEY"]))
        self.assertNotIn("DEPENDABOT_GAP", out)


DISPATCH_REMOTE = refs_wf("secrets.R2_ACCESS_KEY_ID").replace(
    "on: workflow_dispatch",
    "on:\n  workflow_dispatch:\n    inputs:\n      mode:\n        type: choice\n        options: [dry, apply]\n"
    "        required: true\n      note:\n        type: string\n")
DISPATCH_LOCAL = refs_wf("secrets.PRESENT")


class DispatchCheckTests(RefsBase):
    def setup_remote(self, remote=DISPATCH_REMOTE, slot_names=("PRESENT",)):
        d, gh = self.stub_gh()
        (d / "contents" / "main").mkdir(parents=True, exist_ok=True)
        (d / "contents" / "main" / "x.yml").write_text(remote)
        (d / "names.json").write_text(json.dumps({"repo": {"secrets": list(slot_names), "variables": []},
                                                  "org": {"secrets": [], "variables": []}, "environments": {}}))
        self.wf("x.yml", DISPATCH_LOCAL)  # the checked-out file differs from the remote one
        return d, gh

    def dc(self, gh, *extra):
        return self.run_cli("dispatch-check", "-R", "o/r", "x.yml", "--ref", "main", "--gh", gh, *extra)

    def test_the_remote_workflow_decides_not_the_local_file(self):
        d, gh = self.setup_remote()
        rc, out = self.dc(gh, "-f", "mode=dry")
        self.assertEqual(rc, 1, out)
        self.assertIn("MISSING", out)
        self.assertIn("R2_ACCESS_KEY_ID", out)
        self.assertIn("contents/.github/workflows/x.yml?ref=main", (d / "calls.log").read_text())
        self.assertIn("named-slots: 1", out)

    def test_passes_when_the_remote_names_resolve(self):
        d, gh = self.setup_remote(slot_names=("R2_ACCESS_KEY_ID",))
        rc, out = self.dc(gh, "-f", "mode=dry")
        self.assertEqual(rc, 0, out)

    def test_input_checks(self):
        d, gh = self.setup_remote(slot_names=("R2_ACCESS_KEY_ID",))
        rc, out = self.dc(gh, "-f", "mode=dry", "-f", "bogus=1")
        self.assertEqual((rc, "UNKNOWN_DISPATCH_INPUT" in out), (1, True), out)
        rc, out = self.dc(gh)
        self.assertEqual((rc, "MISSING_DISPATCH_INPUT" in out), (1, True), out)
        rc, out = self.dc(gh, "-f", "mode=explode")
        self.assertEqual((rc, "BAD_CHOICE" in out), (1, True), out)

    def test_workflow_without_dispatch_trigger(self):
        d, gh = self.setup_remote(remote=refs_wf("secrets.PRESENT", on="push"))
        rc, out = self.dc(gh)
        self.assertEqual((rc, "NOT_DISPATCHABLE" in out), (1, True), out)

    def test_unreadable_remote_workflow_is_cannot_verify(self):
        d, gh = self.setup_remote()
        rc, out = self.run_cli("dispatch-check", "-R", "o/r", "x.yml", "--ref", "nope", "--gh", gh)
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_cannot_verify_names_still_reports_how_many_secrets_are_named(self):
        d, gh = self.setup_remote()
        (d / "fail.json").write_text(json.dumps({"actions/secrets": 403}))
        rc, out = self.dc(gh, "-f", "mode=dry")
        self.assertEqual(rc, 2, out)
        self.assertIn("named-slots: 1", out)

    def test_another_repos_config_is_not_used(self):
        d, gh = self.setup_remote()
        self.cfg(refs={"optional": {"R2_ACCESS_KEY_ID": "this repo's waiver, not the target's"}})
        rc, out = self.dc(gh, "-f", "mode=dry")
        self.assertEqual(rc, 1, out)
        rc, out = self.dc(gh, "-f", "mode=dry", "--config", str(self.tree / ".workflow-preflight.json"))
        self.assertEqual(rc, 0, out)


@unittest.skipUnless((HERE / "vendor.sh").is_file(),
                     "SKIPPED: vendor.sh is not beside this test (a vendored copy); "
                     "the vendor tests run only from the canonical skill checkout")
class CommandCallsImportTests(unittest.TestCase):
    """X1/X2: the checker imports the shared module at the top, loudly when it is missing."""

    def test_missing_module_message_and_exit_code(self):
        d = Path(tempfile.mkdtemp(prefix="workflow-preflight-alone-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        (d / "workflow_preflight.py").write_text((HERE / "workflow_preflight.py").read_text())
        p = subprocess.run([sys.executable, str(d / "workflow_preflight.py"), "lint"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("error: command_calls.py is missing beside workflow_preflight.py; re-run vendor.sh, "
                      "or copy command_calls.py beside it", p.stderr)

    def test_other_import_failure_is_not_reported_as_missing_file(self):
        d = Path(tempfile.mkdtemp(prefix="workflow-preflight-bad-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        (d / "workflow_preflight.py").write_text((HERE / "workflow_preflight.py").read_text())
        (d / "command_calls.py").write_text("import a_module_that_does_not_exist_here\n")
        p = subprocess.run([sys.executable, str(d / "workflow_preflight.py"), "lint"], capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("a_module_that_does_not_exist_here", p.stderr)
        self.assertNotIn("is missing beside", p.stderr)

    def test_moved_names_are_the_modules_objects(self):
        m = load()
        import command_calls
        for n in ("Fatal", "parse_workflow_text", "SLUG_RE", "repo_slug", "GCLOUD_DEPLOY_RE", "yaml"):
            self.assertIs(getattr(m, n), getattr(command_calls, n), n)

    def test_sys_path_insert_is_once(self):
        load()
        before = list(sys.path)
        load()
        self.assertEqual(sys.path, before)


@unittest.skipUnless((HERE / "vendor.sh").is_file(),
                     "SKIPPED: vendor.sh is not beside this test (a vendored copy); "
                     "the vendor tests run only from the canonical skill checkout")
class VendorTests(unittest.TestCase):
    """T6: vendor.sh must exist next to the script. In a vendored copy it does not, so the class
    is skipped with the reason above (reported by unittest, never silently missing)."""

    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="workflow-preflight-vendor-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)

    def vendor(self, *args):
        return subprocess.run(["bash", str(HERE / "vendor.sh"), str(self.repo), *args], capture_output=True, text=True)

    def test_check_passes_on_clean_copy_and_fails_on_tamper(self):
        p = self.vendor()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        p = self.vendor("--check")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("compared 7 file(s), 0 drifted", p.stdout)
        for f in ("laptop_status.sh", "hookaudit.py", "test_hookaudit.py", "command_calls.py", "test_command_calls.py"):
            self.assertTrue((self.repo / "scripts" / f).is_file(), f)
        v = self.repo / "scripts" / "workflow_preflight.py"
        v.write_text(v.read_text() + "# tamper\n")
        p = self.vendor("--check")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("DRIFT", p.stdout)

    def test_check_on_absent_copy_exit_2(self):
        p = self.vendor("--check")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_deleted_stamp_reads_as_drift(self):
        self.vendor()
        v = self.repo / "scripts" / "workflow_preflight.py"
        lines = v.read_text().splitlines(keepends=True)
        del lines[1]
        v.write_text("".join(lines))
        p = self.vendor("--check")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)


@unittest.skipUnless((HERE / "vendor.sh").is_file(),
                     "SKIPPED: vendor.sh is not beside this test (a vendored copy); "
                     "the vendored-shape test runs only from the canonical skill checkout")
class VendoredShapeTests(unittest.TestCase):
    """RCA prevention (2026-12-11, "VendorTests lost its vendored-copy skip"): the file set of vendor.sh, copied
    WITHOUT vendor.sh and without fixtures, must pass its own tests, as a repo that carries a vendored copy runs
    them. A canonical-only test that lost its skip is red here, not only in the repos."""

    def test_the_vendored_file_set_passes_its_own_tests_without_vendor_sh(self):
        m = re.search(r"^files=\(([^)]*)\)", (HERE / "vendor.sh").read_text(), re.M)
        self.assertIsNotNone(m, "no files=(...) list in vendor.sh")
        names = m.group(1).split()
        self.assertGreaterEqual(len(names), 7, names)
        d = Path(tempfile.mkdtemp(prefix="workflow-preflight-vendored-shape-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for n in names:
            shutil.copy(HERE / n, d / n)
        self.assertFalse((d / "vendor.sh").exists())
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        p = subprocess.run([sys.executable, "-m", "unittest", "discover", "-p", "test_*.py"], cwd=d, env=env,
                           capture_output=True, text=True, timeout=900)
        tail = "\n".join((p.stdout + p.stderr).splitlines()[-40:])
        ran = re.search(r"^Ran (\d+) tests?", p.stderr, re.M)
        self.assertIsNotNone(ran, tail)
        self.assertGreater(int(ran.group(1)), 0, tail)
        self.assertEqual(p.returncode, 0, tail)
        self.assertIn("skipped=", p.stderr, tail)  # the canonical-only classes were skipped, not run and not missing


def rn_wf(*jobs):
    """jobs: (id, runs_on or None, [run lines], needs or None). runs_on is written verbatim as YAML."""
    out = ["name: t", "on: workflow_dispatch", "jobs:"]
    for jid, ro, runs, needs in jobs:
        out.append(f"  {jid}:")
        if ro is not None:
            out.append(f"    runs-on: {ro}")
        if needs:
            out.append(f"    needs: [{', '.join(needs)}]")
        out.append("    steps:")
        for r in runs:
            out.append(f"      - run: {r}")
    return "\n".join(out) + "\n"


SAVE, LOAD, INSPECT_ID = "docker save -o x.tar img", "docker load -i x.tar", "docker image inspect --format '{{.Id}}' img"


class RunnersTests(Base):
    """`runners`: ubuntu-latest / Playwright / docker image-ID guard. Report-only unless enforced."""

    def go(self, enforce=False, waivers=None, **kw):
        r = {"enforce": enforce}
        if waivers is not None:
            r["waivers"] = waivers
        self.cfg(runners=r, **kw)
        return self.run_cli("runners")

    def codes(self, out):
        return sorted(re.findall(r"^(?:WARN )?([A-Z_]+) \S+:", out, re.M))

    def test_latest_playwright(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-latest", ["npx playwright install --with-deps chrome"], None)))
        rc, out = self.go()
        self.assertEqual(self.codes(out), ["LATEST_PLAYWRIGHT"], out)
        self.assertIn("WARN LATEST_PLAYWRIGHT a.yml:e2e", out)
        self.assertEqual(rc, 0, out)

    def test_latest_playwright_via_uses_and_env(self):
        self.wf("a.yml", "on: push\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n"
                         "      - uses: microsoft/playwright-github-action@v1\n")
        self.wf("b.yml", "on: push\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n"
                         "      - run: make e2e\n        env:\n          RUNNER: playwright\n")
        rc, out = self.go()
        self.assertIn("LATEST_PLAYWRIGHT a.yml:e2e", out)
        self.assertIn("LATEST_PLAYWRIGHT b.yml:e2e", out)

    def test_latest_playwright_when_runs_on_unset(self):
        self.wf("a.yml", rn_wf(("e2e", None, ["npx playwright test"], None)))
        rc, out = self.go()
        self.assertIn("LATEST_PLAYWRIGHT a.yml:e2e", out)

    def test_latest_image_io_each_verb(self):
        self.wf("a.yml", rn_wf(("s", "ubuntu-latest", [SAVE], None)))
        self.wf("b.yml", rn_wf(("l", "ubuntu-latest", [LOAD], None)))
        self.wf("c.yml", rn_wf(("i", "ubuntu-latest", ["docker image inspect img"], None)))
        rc, out = self.go()
        for k in ("a.yml:s", "b.yml:l", "c.yml:i"):
            self.assertIn(f"LATEST_IMAGE_IO {k}", out)

    def test_lone_pull_on_latest_is_allowed(self):
        self.wf("a.yml", rn_wf(("apply", "ubuntu-latest", ["docker pull img"], None)))
        rc, out = self.go()
        self.assertEqual(self.codes(out), [], out)
        self.assertIn("examined 1 jobs", out)

    def test_runner_split(self):
        self.wf("a.yml", rn_wf(("images", "ubuntu-24.04", [SAVE], None),
                               ("smoke", "ubuntu-22.04", [LOAD], ["images"])))
        rc, out = self.go()
        self.assertEqual(self.codes(out), ["RUNNER_SPLIT"], out)
        self.assertIn("RUNNER_SPLIT a.yml:smoke", out)

    def test_runner_split_checks_every_loader(self):
        # the release-gate case: a third job downloads+loads the tarball on a different label
        self.wf("a.yml", rn_wf(("images", "ubuntu-24.04", [SAVE], None),
                               ("e2e", "ubuntu-24.04", [LOAD], ["images"]),
                               ("push", "ubuntu-22.04", [LOAD, INSPECT_ID], ["e2e"])))
        rc, out = self.go()
        self.assertIn("RUNNER_SPLIT a.yml:push", out)
        self.assertNotIn("RUNNER_SPLIT a.yml:e2e", out)  # push reaches images only transitively, via e2e

    def test_runner_split_needs_must_link(self):
        self.wf("a.yml", rn_wf(("images", "ubuntu-24.04", [SAVE], None),
                               ("smoke", "ubuntu-22.04", [LOAD], None)))
        rc, out = self.go()
        self.assertNotIn("RUNNER_SPLIT", out)

    def test_runner_split_list_label_set(self):
        self.wf("a.yml", rn_wf(("images", "[self-hosted, linux]", [SAVE], None),
                               ("smoke", "[linux, self-hosted]", [LOAD], ["images"])))
        self.wf("b.yml", rn_wf(("images", "[self-hosted, linux]", [SAVE], None),
                               ("smoke", "[self-hosted, arm64]", [LOAD], ["images"])))
        rc, out = self.go()
        self.assertNotIn("RUNNER_SPLIT a.yml", out)
        self.assertIn("RUNNER_SPLIT b.yml:smoke", out)

    def test_id_compare_after_load(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-24.04", [LOAD, INSPECT_ID], None)))
        rc, out = self.go()
        self.assertEqual(self.codes(out), ["ID_COMPARE"], out)
        self.assertIn("ID_COMPARE a.yml:e2e", out)

    def test_id_read_without_load_is_fine(self):
        self.wf("a.yml", rn_wf(("images", "ubuntu-24.04", [INSPECT_ID, SAVE], None)))
        rc, out = self.go()
        self.assertEqual(self.codes(out), [], out)

    def test_id_before_load_is_fine(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-24.04", [INSPECT_ID, LOAD], None)))
        rc, out = self.go()
        self.assertNotIn("ID_COMPARE", out)

    def test_unresolved_expression(self):
        self.wf("a.yml", rn_wf(("e2e", "${{ inputs.runner }}", ["npx playwright test"], None)))
        self.wf("b.yml", rn_wf(("echo", "${{ inputs.runner }}", ["echo hi"], None)))
        rc, out = self.go()
        self.assertIn("UNRESOLVED a.yml:e2e", out)
        self.assertNotIn("b.yml:echo", out)
        self.assertEqual(rc, 0)

    def test_unresolved_saver_loader_pair(self):
        self.wf("a.yml", rn_wf(("images", "${{ inputs.r }}", [SAVE], None),
                               ("smoke", "ubuntu-24.04", [LOAD], ["images"])))
        rc, out = self.go()
        self.assertIn("UNRESOLVED a.yml:images", out)
        self.assertNotIn("RUNNER_SPLIT", out)

    def test_unresolved_stays_a_finding_when_enforced(self):
        self.wf("a.yml", rn_wf(("e2e", "${{ inputs.runner }}", ["npx playwright test"], None)))
        rc, out = self.go(enforce=True)
        self.assertEqual(rc, 1, out)

    def test_negative_pinned_both(self):
        self.wf("a.yml", rn_wf(("images", "ubuntu-24.04", [SAVE], None),
                               ("smoke", "ubuntu-24.04", ["docker load -i x.tar", "docker image inspect img"], ["images"])))
        rc, out = self.go()
        self.assertEqual(self.codes(out), [], out)
        self.assertIn("examined 2 jobs in 1 workflows, 0 findings", out)

    def test_negative_playwright_no_docker_pinned(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-24.04", ["npx playwright test"], None)))
        rc, out = self.go(enforce=True)
        self.assertEqual((rc, self.codes(out)), (0, []), out)

    def test_reusable_call_job_examined_not_flagged(self):
        self.wf("a.yml", "on: push\njobs:\n  call:\n    uses: o/r/.github/workflows/x.yml@v1\n"
                         "    with:\n      browser: playwright\n")
        rc, out = self.go()
        self.assertEqual((rc, self.codes(out)), (0, []), out)
        self.assertIn("examined 1 jobs", out)

    def test_enforce_off_warns_exit_0(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-latest", ["npx playwright test"], None)))
        rc, out = self.go(enforce=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN LATEST_PLAYWRIGHT", out)
        self.assertIn("runners: examined 1 jobs in 1 workflows, 1 findings", out)

    def test_enforce_default_is_off(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-latest", ["npx playwright test"], None)))
        self.cfg()
        rc, out = self.run_cli("runners")
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN LATEST_PLAYWRIGHT", out)

    def test_enforce_on_exit_1(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-latest", ["npx playwright test"], None)))
        rc, out = self.go(enforce=True)
        self.assertEqual(rc, 1, out)
        self.assertNotIn("WARN LATEST_PLAYWRIGHT", out)
        self.assertIn("LATEST_PLAYWRIGHT a.yml:e2e", out)

    def test_zero_jobs_exit_2(self):
        for enforce in (False, True):
            self.wf("a.yml", "on: push\njobs: {}\n")
            rc, out = self.go(enforce=enforce)
            self.assertEqual(rc, 2, out)
            self.assertIn("examined 0 jobs", out)

    def test_valid_waiver_suppresses_only_its_finding(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-latest", ["npx playwright test", LOAD, INSPECT_ID], None)))
        wv = [{"job": "a.yml:e2e", "code": "LATEST_PLAYWRIGHT", "reason": "waiting on upstream playwright 26.04"}]
        rc, out = self.go(enforce=True, waivers=wv)
        self.assertNotIn("LATEST_PLAYWRIGHT", out)
        self.assertIn("LATEST_IMAGE_IO a.yml:e2e", out)
        self.assertIn("ID_COMPARE a.yml:e2e", out)
        self.assertEqual(rc, 1)

    def test_short_reason_waiver_invalid_and_covers_nothing(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-latest", ["npx playwright test"], None)))
        wv = [{"job": "a.yml:e2e", "code": "LATEST_PLAYWRIGHT", "reason": "too short"}]
        rc, out = self.go(enforce=True, waivers=wv)
        self.assertIn("WAIVER_INVALID", out)
        self.assertIn("LATEST_PLAYWRIGHT a.yml:e2e", out)
        self.assertEqual(rc, 1)

    def test_bad_waiver_shapes_invalid(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-24.04", ["echo"], None)))
        long = "a reason that is long enough"
        for wv in ({"job": "a.yml:e2e", "code": "NOPE", "reason": long},
                   {"job": "nocolon", "code": "ID_COMPARE", "reason": long},
                   {"job": "a.yml:e2e", "code": "ID_COMPARE", "reason": long, "extra": 1}, "str"):
            rc, out = self.go(waivers=[wv])
            self.assertIn("WAIVER_INVALID", out, wv)
            self.assertEqual(rc, 0)

    def test_bad_runners_config_exit_2(self):
        self.wf("a.yml", rn_wf(("e2e", "ubuntu-24.04", ["echo"], None)))
        for bad in ({"enforce": "yes"}, {"nope": 1}, "x", {"waivers": "x"}):
            self.cfg(runners=bad)
            rc, out = self.run_cli("runners")
            self.assertEqual(rc, 2, (bad, out))

    # --- ported from a consumer's prior-art guard (check-runner-labels.py) ---
    def test_prior_art_ports(self):
        cases = [  # (jobs, expected codes) -- the table, not the prior art, decides
            ([("e2e", "ubuntu-24.04", ["npx playwright test"], None)], []),
            ([("images", "ubuntu-latest", [SAVE], None), ("smoke", "ubuntu-24.04", [LOAD], ["images"])],
             ["LATEST_IMAGE_IO", "RUNNER_SPLIT"]),
            ([("images", "ubuntu-latest", [SAVE], None), ("smoke", "ubuntu-latest", [LOAD], ["images"])],
             ["LATEST_IMAGE_IO", "LATEST_IMAGE_IO"]),
            ([("images", "ubuntu-24.04", ["docker image inspect img"], None),
              ("smoke", "ubuntu-24.04", [LOAD], ["images"]), ("other", "ubuntu-latest", ["echo x"], None)], []),
            ([("apply", "ubuntu-latest", ["docker pull img"], None)], []),
            ([("call", None, [LOAD], None)], ["LATEST_IMAGE_IO"]),  # differs: unset runs-on counts as latest
        ]
        for i, (jobs, want) in enumerate(cases):
            self.wf(f"c{i}.yml", rn_wf(*jobs))
            rc, out = self.go()
            got = sorted(re.findall(rf"^WARN ([A-Z_]+) c{i}\.yml:", out, re.M))
            self.assertEqual(got, want, (i, out))

    # --- real consumer workflows (fixtures copied from two commits of one repo) ---
    def real(self, fixture):
        src = HERE / "fixtures" / fixture
        if not src.is_file():
            self.skipTest("fixtures/ not vendored")
        self.wf("e2e.yml", src.read_text())
        return self.go()

    def test_real_pre_fix_split(self):
        rc, out = self.real("consumer-e2e-split.yml")
        self.assertEqual(self.codes(out), ["ID_COMPARE", "LATEST_IMAGE_IO", "RUNNER_SPLIT"], out)
        self.assertIn("LATEST_IMAGE_IO e2e.yml:images", out)
        self.assertIn("RUNNER_SPLIT e2e.yml:e2e", out)

    def test_real_post_fix_only_id_compare(self):
        rc, out = self.real("consumer-e2e-pinned.yml")
        self.assertEqual(self.codes(out), ["ID_COMPARE"], out)


class NextVersionSelfCalleeTests(CallsTests):
    """`calls`: a callee in the repo's OWN repository pinned at the repo's NEXT version (its stamp) is read
    from the working tree while that tag is not cut yet (owner ruling 2026-12-05, "allow next version")."""

    def setUp(self):
        super().setUp()
        self.remote["v6.5.1"] = "a" * 40
        self.wf("stamp.yml", "on: workflow_dispatch\nenv:\n  WORKFLOW_VERSION: v6.6.0\n"
                             "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
        self.wf("x.yml", CALLEE)
        self.set_cfg()

    def set_cfg(self, **over):
        sc = {"repo": ORG, "version_file": ".github/workflows/stamp.yml"}
        sc.update(over)
        self.cfg(self_callee=sc)

    def caller(self, ref="v6.6.0", uses=None):
        super().caller(ref=ref, uses=uses, secrets={"TOKEN": "x"})

    def calls(self):
        return self.run_cli("calls", "--repo", "my-org/r")

    def test_next_version_self_callee_passes_from_working_tree(self):
        self.caller()
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.fetched, [])
        self.assertIn("NEXT-VERSION self-callee c.yml:call", out)
        self.assertIn("1 resolved from the working tree", out)

    def test_working_tree_contract_is_still_checked(self):
        self.caller()
        self.wf("x.yml", CALLEE.replace("TOKEN: {required: true}", "TOKEN: {required: true}\n      NEED: {required: true}"))
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("MISSING_SECRET", out)

    def test_file_missing_in_working_tree_fails(self):
        self.caller()
        (self.tree / ".github" / "workflows" / "x.yml").unlink()
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)
        self.assertNotIn("NEXT-VERSION", out)

    def test_other_version_fails(self):
        self.caller(ref="v6.7.0")
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)
        self.assertNotIn("NEXT-VERSION", out)

    def test_other_repo_callee_is_unaffected(self):
        self.caller(uses="other-org/lib/.github/workflows/x.yml@v6.6.0")
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)
        self.assertNotIn("NEXT-VERSION", out)

    def test_tag_already_exists_uses_the_real_check(self):
        self.remote["v6.6.0"] = "b" * 40
        self.caller()
        self.text = CALLEE.replace("TOKEN: {required: true}", "TOKEN: {required: true}\n      NEED: {required: true}")
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)  # the fetched contract needs NEED; the tree file would pass
        self.assertIn("MISSING_SECRET", out)
        self.assertEqual(len(self.fetched), 1)
        self.assertNotIn("NEXT-VERSION", out)

    def test_config_absent_is_unchanged(self):
        self.caller()
        (self.tree / ".workflow-preflight.json").unlink()
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)

    def test_config_without_self_callee_is_unchanged(self):
        self.caller()
        self.cfg(local_gate="make ci")
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)

    def test_offline_tag_lookup_does_not_resolve_from_tree(self):
        self.caller()
        self.fail = ("cannot", "offline")
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_unreadable_version_file_is_cannot_verify(self):
        self.caller()
        self.set_cfg(version_file=".github/workflows/nope.yml")
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)


KEYED = """on:
  workflow_call:
    inputs:
      environment: {type: string, default: release}
    secrets:
      APP_KEY: {required: true}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/create-github-app-token@0123456789012345678901234567890123456789
        with:
          app-id: "1"
          private-key: ${{ secrets.APP_KEY }}
"""
UNKEYED = KEYED.replace("private-key: ${{ secrets.APP_KEY }}", "private-key: ${{ secrets.OTHER }}")
NESTING = """on:
  workflow_call:
    inputs:
      environment: {type: string, default: release}
    secrets:
      OUTER_KEY: {required: true}
jobs:
  inner:
    uses: ./.github/workflows/inner.yml
    secrets:
      APP_KEY: ${{ secrets.OUTER_KEY }}
"""
COMPOSITE = """on:
  workflow_call:
    inputs:
      environment: {type: string, default: release}
    secrets:
      APP_KEY: {required: true}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: ./actions/mint
        with:
          key: ${{ secrets.APP_KEY }}
"""
MINT_ACTION = """runs:
  using: composite
  steps:
    - uses: actions/create-github-app-token@0123456789012345678901234567890123456789
      with:
        private-key: ${{ inputs.key }}
"""


class AppKeyTests(CallsTests):
    """`calls` with `app_keys` configured: the secret named in the config must reach an App-token mint in
    the callee at its pinned ref, under the callee's own secret name, with an allowed non-empty environment."""

    def setUp(self):
        super().setUp()
        self.text = KEYED
        self.files = {}
        self.cfg(app_keys={"RELEASE_APP_KEY": {"environments": ["release"]}})

        def fetch(gh, repo, path, sha):
            self.fetched.append((repo, path, sha))
            if path == ".github/workflows/x.yml":
                return self.text
            if path in self.files:
                return self.files[path]
            raise self.m.CalleeUnavailable("cannot", f"cannot read {path}: 404")
        self.m.fetch_callee_text = fetch

    def key_caller(self, name="APP_KEY", with_=None, secrets=None):
        self.caller(with_=with_ if with_ is not None else {},
                    secrets=secrets if secrets is not None else {name: "${{ secrets.RELEASE_APP_KEY }}"})

    def test_listed_workflow_right_name_allowed_env_passes(self):
        self.key_caller()
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)

    def test_explicit_allowed_environment_passes(self):
        self.key_caller(with_={"environment": "release"})
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)

    def test_key_to_workflow_without_key_input_fails(self):
        self.text = UNKEYED
        self.key_caller()
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("APP_KEY_NO_RECIPIENT", out)

    def test_wrong_secret_name_fails(self):
        self.text = KEYED.replace("      APP_KEY: {required: true}", "      APP_KEY: {required: true}\n      TOKEN: {required: false}")
        self.key_caller(name="TOKEN")
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("APP_KEY_WRONG_SECRET", out)

    def test_environment_not_allowed_fails(self):
        self.key_caller(with_={"environment": "stage"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("APP_KEY_ENV", out)

    def test_environment_empty_fails(self):
        self.text = KEYED.replace("default: release", "default: ''")
        self.key_caller()
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("APP_KEY_ENV", out)

    def test_same_org_inherit_to_key_workflow_fails(self):
        self.caller(with_={}, secrets="inherit")
        rc, out = self.calls(repo="just-git-dev/r")
        self.assertEqual(rc, 1, out)
        self.assertIn("APP_KEY_INHERIT", out)

    def test_same_org_inherit_to_workflow_without_key_is_unchanged(self):
        self.text = UNKEYED
        self.caller(with_={}, secrets="inherit")
        rc, out = self.calls(repo="just-git-dev/r")
        self.assertEqual(rc, 0, out)

    def test_nested_workflow_is_traced(self):
        self.text = NESTING
        self.files[".github/workflows/inner.yml"] = KEYED
        self.key_caller(name="OUTER_KEY")
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("APP_KEY_", out)

    def test_composite_action_is_traced(self):
        self.text = COMPOSITE
        self.files["actions/mint/action.yml"] = MINT_ACTION
        self.key_caller()
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)

    def test_unreadable_nested_callee_is_cannot_verify_not_pass(self):
        self.text = NESTING
        self.key_caller(name="OUTER_KEY")
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_no_app_keys_config_is_inert(self):
        self.cfg(local_gate="make ci")
        self.text = UNKEYED
        self.key_caller()
        rc, out = self.calls()
        self.assertNotIn("APP_KEY_", out)
        self.assertEqual(rc, 0, out)

    def test_other_secrets_are_not_checked(self):
        self.text = UNKEYED
        self.caller(with_={}, secrets={"APP_KEY": "${{ secrets.SOMETHING_ELSE }}"})
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("APP_KEY_", out)

    def test_expression_environment_fails(self):
        self.key_caller(with_={"environment": "${{ inputs.env }}"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("APP_KEY_ENV", out)

    def test_inherit_unknown_caller_org_is_cannot_verify(self):
        self.text = KEYED.replace("required: true", "required: false")  # optional: only the key trace can object
        self.caller(with_={}, secrets="inherit")
        rc, out = self.calls(repo="")
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_inherit_unknown_caller_org_without_key_is_not_flagged(self):
        self.text = UNKEYED.replace("required: true", "required: false")
        self.caller(with_={}, secrets="inherit")
        rc, out = self.calls(repo="")
        self.assertEqual(rc, 0, out)

    def test_inherit_cross_org_adds_no_app_key_finding(self):
        self.caller(with_={}, secrets="inherit")
        rc, out = self.calls()  # caller org my-org, callee org Just-Git-Dev
        self.assertNotIn("APP_KEY_", out)

    def test_lowercase_secret_reference_is_recognised(self):
        self.key_caller(secrets={"APP_KEY": "${{ secrets.release_app_key }}"})
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.key_caller(secrets={"APP_KEY": "${{ secrets.release_app_key }}"}, with_={"environment": "stage"})
        rc, out = self.calls()
        self.assertIn("APP_KEY_ENV", out)

    def test_lowercase_passed_secret_name_is_not_wrong_secret(self):
        self.key_caller(name="app_key")
        rc, out = self.calls()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("APP_KEY_WRONG_SECRET", out)

    def test_environment_input_name_is_case_insensitive(self):
        self.key_caller(with_={"Environment": "stage"})
        rc, out = self.calls()
        self.assertEqual(rc, 1, out)
        self.assertIn("APP_KEY_ENV", out)

    def test_passed_secret_unresolved_is_cannot_verify_even_if_another_is_found(self):
        self.text = NESTING.replace("      OUTER_KEY: {required: true}",
                                    "      OUTER_KEY: {required: true}\n      APP_KEY: {required: false}").replace(
            "jobs:\n", "jobs:\n  direct:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/create-github-app-token@"
            "0123456789012345678901234567890123456789\n        with:\n          private-key: ${{ secrets.APP_KEY }}\n", 1)
        self.key_caller(name="OUTER_KEY")  # inner.yml is not fetchable
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("CANNOT-VERIFY", out)

    def test_bad_app_keys_config_is_rejected(self):
        self.cfg(app_keys={"K": {"environments": []}})
        self.key_caller()
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertIn("app_keys", out)


for _n in dir(CallsTests):  # reuse CallsTests' setUp stubs only; its own tests are not re-run here
    if _n.startswith("test_"):
        setattr(NextVersionSelfCalleeTests, _n, None)
        setattr(AppKeyTests, _n, getattr(AppKeyTests, _n) if _n in AppKeyTests.__dict__ else None)


class CachesTests(Base):
    """`caches`: a build cache restored in a publish/deploy job. Report-only unless enforced."""

    def go(self, enforce=False, waivers=None, **kw):
        r = {"enforce": enforce}
        if waivers is not None:
            r["waivers"] = waivers
        self.cfg(caches=r, **kw)
        return self.run_cli("caches")

    def job(self, perms="id-token: write", steps="", wf_perms=""):
        p = f"    permissions:\n      {perms}\n" if perms else ""
        return (f"on: workflow_call\n{wf_perms}jobs:\n  deploy:\n    runs-on: ubuntu-24.04\n{p}"
                f"    steps:\n{steps}")

    GO = "      - uses: actions/setup-go@v5\n"
    LONG = "a reason that is long enough"

    def test_setup_go_default_cache_in_id_token_job(self):
        self.wf("a.yml", self.job(steps=self.GO))
        rc, out = self.go(enforce=True)
        self.assertIn("PUBLISH_CACHE a.yml:deploy", out)
        self.assertIn("caches: examined 1 jobs in 1 workflows, 1 findings", out)
        self.assertEqual(rc, 1, out)

    def test_report_only_by_default_warns_exit_0(self):
        self.wf("a.yml", self.job(steps=self.GO))
        rc, out = self.go()
        self.assertIn("WARN PUBLISH_CACHE a.yml:deploy", out)
        self.assertEqual(rc, 0, out)

    def test_test_only_job_with_cache_is_quiet(self):
        self.wf("a.yml", self.job(perms="contents: read", steps=self.GO))
        rc, out = self.go(enforce=True)
        self.assertNotIn("PUBLISH_CACHE", out)
        self.assertEqual(rc, 0, out)

    def test_cache_false_is_quiet(self):
        self.wf("a.yml", self.job(steps=self.GO + "        with:\n          cache: false\n"))
        rc, out = self.go(enforce=True)
        self.assertNotIn("PUBLISH_CACHE", out)
        self.assertEqual(rc, 0, out)

    def test_setup_node_and_python_need_a_cache_key(self):
        self.wf("a.yml", self.job(steps="      - uses: actions/setup-node@v4\n      - uses: actions/setup-python@v5\n"))
        self.assertNotIn("PUBLISH_CACHE", self.go(enforce=True)[1])
        self.wf("a.yml", self.job(steps="      - uses: actions/setup-node@v4\n        with:\n          cache: npm\n"))
        self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1])
        self.wf("a.yml", self.job(steps="      - uses: actions/setup-python@v5\n        with:\n          cache: pip\n"))
        self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1])

    def test_setup_node_package_manager_cache_default_from_v5(self):
        node = "      - uses: actions/setup-node@v5\n"
        self.wf("a.yml", self.job(steps=node))
        self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1])
        self.wf("a.yml", self.job(steps=node + "        with:\n          package-manager-cache: false\n"))
        self.assertNotIn("PUBLISH_CACHE", self.go(enforce=True)[1])
        self.wf("a.yml", self.job(steps=node + "        with:\n          package-manager-cache: ${{ inputs.p }}\n"))
        self.assertIn("UNRESOLVED a.yml:deploy", self.go(enforce=True)[1])
        sha = "      - uses: actions/setup-node@" + "a" * 40 + "  # v7.1.0\n"
        self.wf("a.yml", self.job(steps=sha))
        self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1])

    def test_actions_cache_and_restore(self):
        for u in ("actions/cache@v4", "actions/cache/restore@v4"):
            self.wf("a.yml", self.job(steps=f"      - uses: {u}\n        with:\n          path: x\n          key: k\n"))
            self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1], u)

    def test_buildx_cache_from_gha(self):
        step = ("      - uses: docker/build-push-action@v6\n        with:\n          push: false\n"
                "          cache-from: type=gha\n")
        self.wf("a.yml", self.job(steps=step))
        self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1])
        self.wf("a.yml", self.job(steps=step.replace("type=gha", "type=registry,ref=x")))
        self.assertNotIn("PUBLISH_CACHE", self.go(enforce=True)[1])

    def test_expression_cache_is_unresolved(self):
        self.wf("a.yml", self.job(steps=self.GO + "        with:\n          cache: ${{ inputs.c }}\n"))
        rc, out = self.go(enforce=True)
        self.assertIn("UNRESOLVED a.yml:deploy", out)
        self.assertNotIn("PUBLISH_CACHE", out)
        self.assertEqual(rc, 1, out)

    def test_buildx_expression_cache_from_is_unresolved_even_if_it_names_gha(self):
        # An opt-in input (`inputs.build_cache && 'type=gha' || ''`) is decided by the caller at
        # run time; the checker cannot tell on from off, so it reports UNRESOLVED, not PUBLISH_CACHE.
        step = ("      - uses: docker/build-push-action@v6\n        with:\n          push: true\n"
                "          cache-from: ${{ inputs.build_cache && 'type=gha' || '' }}\n")
        self.wf("a.yml", self.job(steps=step))
        rc, out = self.go(enforce=True)
        self.assertIn("UNRESOLVED a.yml:deploy", out)
        self.assertNotIn("PUBLISH_CACHE", out)

    def test_publish_predicate(self):
        gh = "      - run: gh release create v1\n"
        cases = [  # (perms, steps, publish?)
            ("packages: write", "", True),
            ("contents: write", "", False),
            ("contents: write", gh, True),
            ("contents: write", "      - run: git tag v1 && git push --tags\n", True),
            ("contents: write", "      - uses: softprops/action-gh-release@v2\n", True),
            ("contents: read", gh, False),
            ("contents: read", "      - run: docker push img\n", True),
            ("contents: read", "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n", True),
            ("contents: read", "      - run: gcloud run deploy svc --image x\n", True),
            ("contents: read", "      - run: gcloud functions deploy f\n", True),
            ("contents: read", "      - run: gcloud app deploy\n", True),
            ("contents: read", "      - run: gcloud deploy releases create r\n", True),
            ("contents: read", "      - run: gcloud run services update s\n", True),
            ("contents: read", "      - run: gcloud run services list\n", False),
        ]
        for perms, steps, want in cases:
            self.wf("a.yml", self.job(perms=perms, steps=self.GO + steps))
            out = self.go(enforce=True)[1]
            self.assertEqual("PUBLISH_CACHE a.yml:deploy" in out, want, (perms, steps, out))

    def test_workflow_level_permissions_are_the_fallback(self):
        self.wf("a.yml", self.job(perms="", steps=self.GO, wf_perms="permissions:\n  id-token: write\n"))
        self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1])
        # job-level permissions win over workflow-level
        self.wf("a.yml", self.job(perms="contents: read", steps=self.GO, wf_perms="permissions:\n  id-token: write\n"))
        self.assertNotIn("PUBLISH_CACHE", self.go(enforce=True)[1])

    def test_write_all_counts_as_all_writes(self):
        self.wf("a.yml", self.job(perms="", steps=self.GO, wf_perms="permissions: write-all\n"))
        self.assertIn("PUBLISH_CACHE a.yml:deploy", self.go(enforce=True)[1])

    def test_reusable_call_job_is_not_checked(self):
        self.wf("a.yml", "on: push\njobs:\n  call:\n    uses: o/r/.github/workflows/x.yml@v1\n"
                         "    permissions:\n      id-token: write\n")
        rc, out = self.go(enforce=True)
        self.assertNotIn("PUBLISH_CACHE", out)
        self.assertEqual(rc, 0, out)

    def test_valid_waiver_suppresses(self):
        self.wf("a.yml", self.job(steps=self.GO))
        wv = [{"job": "a.yml:deploy", "code": "PUBLISH_CACHE", "reason": self.LONG}]
        rc, out = self.go(enforce=True, waivers=wv)
        self.assertNotIn("PUBLISH_CACHE", out)
        self.assertEqual(rc, 0, out)

    def test_bad_waivers_invalid_and_cover_nothing(self):
        self.wf("a.yml", self.job(steps=self.GO))
        for wv in ({"job": "a.yml:deploy", "code": "PUBLISH_CACHE", "reason": "short"},
                   {"job": "a.yml:deploy", "code": "NOPE", "reason": self.LONG},
                   {"job": "nocolon", "code": "PUBLISH_CACHE", "reason": self.LONG},
                   {"job": "a.yml:deploy", "code": "PUBLISH_CACHE", "reason": self.LONG, "x": 1}, "str"):
            rc, out = self.go(enforce=True, waivers=[wv])
            self.assertIn("WAIVER_INVALID", out, wv)
            self.assertEqual(rc, 1)

    def test_bad_config_exit_2(self):
        self.wf("a.yml", self.job(steps=self.GO))
        for bad in ({"enforce": "yes"}, {"nope": 1}, "x", {"waivers": "x"}):
            self.cfg(caches=bad)
            rc, out = self.run_cli("caches")
            self.assertEqual(rc, 2, (bad, out))

    def test_zero_jobs_exit_2(self):
        self.wf("a.yml", "on: push\njobs: {}\n")
        rc, out = self.go()
        self.assertEqual(rc, 2, out)
        self.assertIn("examined 0 jobs", out)


# ---------------------------------------------------------------- rw_pins (pin groups, holds, guard)

RW_REASON = "a reason that is long enough"


def sha_of(tag):
    """A deterministic fake commit SHA for a release tag; RwPinsBase's fake remote agrees with it."""
    return hashlib.sha1(tag.encode()).hexdigest()


def tagref(path, tag):
    return f"{ORG}/{path}@{tag}"


def shaput(path, tag, sha=None):
    return f"{ORG}/{path}@{sha or sha_of(tag)}  # {tag}"


def grp(*members, **kw):
    return {"members": list(members), "reason": RW_REASON, **kw}


def hold(member, ref, reason=RW_REASON):
    return {"member": member, "ref": ref, "reason": reason}


class RwPinsBase(Base):
    """A git fixture (git init now, git add at lint time) and a fake tag lookup that agrees with sha_of()."""

    def setUp(self):
        super().setUp()
        self.online = {}

        def fake(tag):
            return self.online.get(tag, sha_of(tag))
        self.m.remote_tag_sha = fake
        self.git("init", "-q")

    def git(self, *args, cwd=None):
        env = dict(os.environ)
        for n in subprocess.run(["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True).stdout.split():
            env.pop(n, None)
        p = subprocess.run(["git", *args], cwd=cwd or self.tree, env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def track(self):
        self.git("add", "-A")

    def put(self, rel, text):
        p = self.tree / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text)

    def rwwf(self, name, *uses):
        steps = "".join(f"      - uses: {u}\n" for u in uses)
        self.wf(name, "name: w\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n" + steps)

    def action(self, rel, *uses):
        steps = "".join(f"    - uses: {u}\n" for u in uses)
        self.put(rel, "name: a\nruns:\n  using: composite\n  steps:\n" + steps)

    def lint(self, rw, *argv, track=True):
        self.cfg(tools={"actionlint": tool_version("actionlint", "-version"),
                        "shellcheck": tool_version("shellcheck", "--version", "version")},
                 rw_pins=rw)
        if track:
            self.track()
        return self.run_cli("lint", *argv)

    def summary(self, out):
        m = re.search(r"; (rw_pins: .*)", out)
        return m.group(1) if m else None


class RwPinsConfigTests(RwPinsBase):
    """Stage A: the `rw_pins` config surface. Each error test asserts its OWN message text."""

    def setUp(self):
        super().setUp()
        self.rwwf("ci.yml", tagref("actions/x", "v1.0.0"))

    def bad(self, rw):
        rc, out = self.lint(rw)
        self.assertEqual(rc, 2, out)
        return out

    def test_a1_valid_config_is_accepted(self):
        self.rwwf("release.yml", tagref("actions/a", "v6.5.0"))
        self.rwwf("release-pr.yml", tagref("actions/b", "v6.5.0"))
        self.rwwf("repos-deploy-scope.yml", tagref("actions/c", "v5.1.1"))
        self.rwwf("ci.yml", tagref("actions/image-identity", "v2.0.0"))
        full = {"groups": {"release-flow": grp("file:release.yml", "file:release-pr.yml", min="v6.5.0"),
                           "image-identity": grp("rw:actions/image-identity")},
                "holds": [hold("file:repos-deploy-scope.yml", "v5.1.1")],
                "ungrouped": "free", "hardcoded": {"enforce": False}}
        for rw in (full, {}):
            rc, out = self.lint(rw)
            self.assertEqual(rc, 0, out)
            self.assertNotIn("unknown key", out)

    def test_a2_unknown_sub_key(self):
        out = self.bad({"grupos": {}})
        self.assertIn("grupos", out)
        self.assertIn("rw_pins", out)

    def test_a3_bad_member_prefix(self):
        for bad in ("bogus:x", "file:", "rw:", "release.yml"):
            out = self.bad({"groups": {"g1": grp(bad)}})
            self.assertIn("rw_pins.groups['g1']", out, bad)
            self.assertIn("member", out)
            self.assertIn(repr(bad), out)

    def test_a4_same_member_twice(self):
        out = self.bad({"groups": {"grp-alpha": grp("file:release.yml"), "grp-beta": grp("file:release.yml")}})
        self.assertIn("grp-alpha", out)
        self.assertIn("grp-beta", out)
        self.assertIn("member", out)
        out = self.bad({"groups": {"grp-alpha": grp("file:release.yml"), "grp-beta": grp("file:.github/workflows/release.yml")}})
        self.assertIn("grp-alpha", out)
        self.assertIn("grp-beta", out)
        out = self.bad({"holds": [hold("rw:actions/x", "v1.0.0"), hold("rw:actions/x", "v1.0.0")]})
        self.assertIn("rw_pins.holds[0]", out)
        self.assertIn("rw_pins.holds[1]", out)

    def test_a5_reason_missing_or_short(self):
        for reason in (None, "x" * 19):
            g = grp("file:release.yml")
            if reason is None:
                del g["reason"]
            else:
                g["reason"] = reason
            out = self.bad({"groups": {"g1": g}})
            self.assertIn("NO_REASON rw_pins.groups['g1']", out)
            self.assertIn("reason", out)
            h = hold("file:release.yml", "v1.0.0", reason or "x")
            if reason is None:
                del h["reason"]
            else:
                h["reason"] = reason
            out = self.bad({"holds": [h]})
            self.assertIn("NO_REASON rw_pins.holds[0] (file:release.yml)", out)

    def test_a6_malformed_min_and_ref(self):
        out = self.bad({"groups": {"g1": grp("file:release.yml", min="v6.5")}})
        self.assertIn("rw_pins.groups['g1']", out)
        self.assertIn("'v6.5'", out)
        out = self.bad({"holds": [hold("file:release.yml", "main")]})
        self.assertIn("rw_pins.holds[0] (file:release.yml)", out)
        self.assertIn("'main'", out)

    def test_a7_bad_ungrouped_and_hardcoded(self):
        out = self.bad({"ungrouped": "maybe"})
        self.assertIn("rw_pins.ungrouped", out)
        self.assertIn("'maybe'", out)
        for bad in ({"enforce": "yes"}, {}, {"enforce": True, "x": 1}):
            out = self.bad({"hardcoded": bad})
            self.assertIn("rw_pins.hardcoded", out, bad)

    def test_a8_shape_rules(self):
        cases = [
            ({"groups": {"g1": {"reason": RW_REASON}}}, "rw_pins.groups['g1']", "members"),
            ({"groups": {"g1": grp()}}, "rw_pins.groups['g1']", "members"),
            ({"groups": {"ungrouped": grp("file:a.yml")}}, "rw_pins.groups['ungrouped']", "reserved"),
            ({"groups": {"my group": grp("file:a.yml")}}, "rw_pins.groups['my group']", "name"),
            ({"groups": []}, "rw_pins.groups", "object"),
            ({"holds": {}}, "rw_pins.holds", "list"),
            ({"holds": [{**hold("file:a.yml", "v1.0.0"), "extra": 1}]}, "rw_pins.holds[0] (file:a.yml)", "extra"),
        ]
        for rw, entry, word in cases:
            out = self.bad(rw)
            self.assertIn(entry, out, rw)
            self.assertIn(word, out, rw)


class RwPinsTests(RwPinsBase):
    """Stage B: the pin pass, the overlap check, the guard and the summary."""

    def go(self, rw, *argv, track=True):
        return self.lint(rw, *argv, track=track)

    def rc(self, got, want, out):
        """The exit-code check runs AFTER the test's text assertions (cleanups run last), so a test is red on
        the pin-pass text it expects and not on the exit code alone."""
        self.addCleanup(self.assertEqual, got, want, out)

    def line(self, out, prefix):
        hits = [ln for ln in out.splitlines() if ln.startswith(prefix)]
        self.assertTrue(hits, f"no line starting {prefix!r} in:\n{out}")
        return hits[0]

    def release2(self, a, b):
        self.rwwf("release.yml", a, b)

    # ---- B1-B7: the group checks
    def test_b1_split_in_a_file_group(self):
        self.release2(tagref("actions/a", "v7.1.0"), tagref("actions/b", "v7.2.0"))
        rc, out = self.go({"groups": {"release-flow": grp("file:release.yml")}})
        self.rc(rc, 1, out)
        ln = self.line(out, "PIN_SPLIT release-flow")
        self.assertIn("release.yml:7", ln)
        self.assertIn("release.yml:8", ln)

    def test_b2_tag_and_sha_form_of_one_release_do_not_split(self):
        self.rwwf("a.yml", tagref("actions/x", "v7.1.0"))
        self.rwwf("b.yml", shaput("actions/y", "v7.1.0"))
        rc, out = self.go({"groups": {"g": grp("file:a.yml", "file:b.yml")}})
        self.rc(rc, 0, out)
        self.assertNotIn("PIN_SPLIT", out)
        self.assertIn("rw_pins: 2 RW refs", out)
        self.assertIn("1 groups", out)

    def test_b3_same_tag_comment_two_shas(self):
        self.release2(shaput("actions/a", "v7.1.0"), shaput("actions/b", "v7.1.0", sha="d" * 40))
        rc, out = self.go({"groups": {"g": grp("file:release.yml")}}, "--offline")
        self.rc(rc, 1, out)
        self.assertIn("PIN_SPLIT g", out)

    def test_b4_floor_with_tag_pin(self):
        self.rwwf("release.yml", tagref("actions/a", "v6.4.0"))
        rc, out = self.go({"groups": {"g": grp("file:release.yml", min="v6.5.0")}})
        self.rc(rc, 1, out)
        self.assertIn("PIN_FLOOR g", out)

    def test_b5_floor_with_sha_and_comment(self):
        self.rwwf("release.yml", shaput("actions/a", "v6.4.0"))
        rc, out = self.go({"groups": {"g": grp("file:release.yml", min="v6.5.0")}})
        self.rc(rc, 1, out)
        self.assertIn("PIN_FLOOR g", out)

    def test_b6_numeric_compare_both_directions(self):
        self.rwwf("release.yml", tagref("actions/a", "v6.10.0"))
        rc, out = self.go({"groups": {"g": grp("file:release.yml", min="v6.9.0")}})
        self.rc(rc, 0, out)
        self.assertIn("1 groups", out)
        self.rwwf("release.yml", tagref("actions/a", "v6.9.0"))
        rc, out = self.go({"groups": {"g": grp("file:release.yml", min="v6.10.0")}})
        self.rc(rc, 1, out)
        self.assertIn("PIN_FLOOR g", out)

    def test_b7_one_member_of_two_matches_nothing(self):
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"))
        rc, out = self.go({"groups": {"release-flow": grp("file:release.yml", "file:release-pr.yml")}})
        self.rc(rc, 1, out)
        self.assertIn("STALE_PIN_MEMBER release-flow: file:release-pr.yml", out)

    # ---- B8, B12, B27: the overlap check
    def test_b8_ref_in_two_groups(self):
        self.rwwf("release.yml", tagref("actions/x", "v7.1.0"))
        rc, out = self.go({"groups": {"grp-alpha": grp("file:release.yml"), "grp-beta": grp("rw:actions/x")}})
        self.rc(rc, 2, out)
        self.assertIn("grp-alpha", out)
        self.assertIn("grp-beta", out)
        self.assertIn("rw_pins", out)
        self.assertIn("overlap", out)

    def test_b12_ref_in_two_holds(self):
        self.rwwf("release.yml", tagref("actions/x", "v7.1.0"))
        rc, out = self.go({"holds": [hold("file:release.yml", "v7.1.0"), hold("rw:actions/x", "v7.1.0")]})
        self.rc(rc, 2, out)
        self.assertIn("file:release.yml", out)
        self.assertIn("rw:actions/x", out)
        self.assertIn("overlap", out)

    def test_b27_ref_in_two_groups_and_held(self):
        self.rwwf("release.yml", tagref("actions/x", "v7.1.0"))
        rc, out = self.go({"groups": {"grp-alpha": grp("file:release.yml"), "grp-beta": grp("rw:actions/x")},
                           "holds": [hold("rw:actions/x", "v7.1.0")]})
        self.rc(rc, 2, out)
        self.assertIn("grp-alpha", out)
        self.assertIn("grp-beta", out)
        self.assertIn("overlap", out)

    # ---- B9-B15, B30, B31: holds and ungrouped
    def test_b9_hold_inside_a_file_group_then_moved(self):
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"), tagref("actions/b", "v7.1.0"), tagref("actions/x", "v5.1.1"))
        rw = {"groups": {"g": grp("file:release.yml")}, "holds": [hold("rw:actions/x", "v5.1.1")]}
        rc, out = self.go(rw)
        self.rc(rc, 0, out)
        self.assertIn("1 holds covering 1 refs", out)
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"), tagref("actions/b", "v7.1.0"), tagref("actions/x", "v5.2.0"))
        rc, out = self.go(rw)
        self.rc(rc, 1, out)
        self.assertIn("HOLD_MOVED rw:actions/x", out)

    def test_b10_hold_matching_nothing(self):
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"))
        rc, out = self.go({"holds": [hold("rw:actions/nothing", "v1.0.0")]})
        self.rc(rc, 1, out)
        self.assertIn("STALE_HOLD rw:actions/nothing", out)

    def test_b11_hold_equal_to_its_groups_tag(self):
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"), tagref("actions/b", "v7.1.0"))
        rc, out = self.go({"groups": {"g": grp("file:release.yml")}, "holds": [hold("rw:actions/b", "v7.1.0")]})
        self.rc(rc, 1, out)
        self.assertIn("REDUNDANT_HOLD rw:actions/b", out)

    def test_b13_ungrouped_one_with_mixed_refs(self):
        uses = [tagref(f"actions/a{i}", "v6.5.1") for i in range(6)] + [tagref("actions/odd", "v5.1.1")]
        self.rwwf("release.yml", *uses)
        rc, out = self.go({"ungrouped": "one"})
        self.rc(rc, 1, out)
        self.assertIn("PIN_SPLIT ungrouped", out)

    def test_b14_ungrouped_one_with_a_hold_on_the_odd_ref(self):
        uses = [tagref(f"actions/a{i}", "v6.5.1") for i in range(6)] + [tagref("actions/odd", "v5.1.1")]
        self.rwwf("release.yml", *uses)
        rc, out = self.go({"ungrouped": "one", "holds": [hold("rw:actions/odd", "v5.1.1")]})
        self.rc(rc, 0, out)
        self.assertIn("1 holds covering 1 refs, 6 ungrouped", out)

    def test_b15_group_emptied_by_holds(self):
        self.rwwf("release.yml", tagref("actions/x", "v5.1.1"))
        rc, out = self.go({"groups": {"g": grp("file:release.yml")}, "holds": [hold("rw:actions/x", "v5.1.1")]})
        self.rc(rc, 1, out)
        self.assertIn("STALE_PIN_MEMBER g: all 1 refs are held", out)

    def test_b30_hold_on_a_ref_in_no_group_is_never_redundant(self):
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"), tagref("actions/x", "v7.1.0"))
        rc, out = self.go({"holds": [hold("rw:actions/x", "v7.1.0")]})
        self.rc(rc, 0, out)
        self.assertNotIn("REDUNDANT_HOLD", out)
        self.assertIn("1 holds covering 1 refs", out)

    def test_b31_hold_whose_group_is_split_without_it(self):
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"), tagref("actions/b", "v7.2.0"), tagref("actions/x", "v7.1.0"))
        rc, out = self.go({"groups": {"g": grp("file:release.yml")}, "holds": [hold("rw:actions/x", "v7.1.0")]})
        self.rc(rc, 1, out)
        self.assertIn("PIN_SPLIT g", out)
        self.assertNotIn("REDUNDANT_HOLD", out)

    # ---- B16, B17, B26: action files
    def test_b16_tracked_action_file_joins_an_rw_group(self):
        self.rwwf("release.yml", tagref("actions/x", "v7.1.0"))
        self.action(".github/actions/setup/action.yml", tagref("actions/x", "v7.2.0"))
        rc, out = self.go({"groups": {"g": grp("rw:actions/x")}})
        self.rc(rc, 1, out)
        self.assertIn("PIN_SPLIT g", self.line(out, "PIN_SPLIT g"))
        self.assertIn(".github/actions/setup/action.yml", self.line(out, "PIN_SPLIT g"))
        self.assertIn("1 in action files", out)

    def test_b17_untracked_action_file_is_not_scanned(self):
        self.rwwf("release.yml", tagref("actions/x", "v7.1.0"))
        self.track()
        self.action(".github/actions/setup/action.yml", tagref("actions/x", "v7.2.0"))
        rc, out = self.go({"groups": {"g": grp("rw:actions/x")}}, track=False)
        self.rc(rc, 0, out)
        self.assertIn("0 in action files", out)

    def test_b26_action_file_reads_only_its_rw_refs(self):
        self.wf("ci.yml", CI_GOOD)
        rc, base = self.go({})
        self.rc(rc, 0, base)
        self.action(".github/actions/setup/action.yml", "actions/setup-node@v4", tagref("actions/x", "v7.1.0"))
        rc, out = self.go({})
        self.rc(rc, 0, out)
        self.assertNotIn("UNPINNED", out)
        self.assertIn("1 in action files", out)
        pick = lambda t: re.search(r"examined: [^;\n]*", t).group(0)
        self.assertEqual(pick(out), pick(base))

    # ---- B18: offline
    def test_b18_offline_warns_that_sha_comments_are_unproven(self):
        self.rwwf("a.yml", shaput("actions/x", "v7.1.0"))
        self.rwwf("b.yml", tagref("actions/y", "v7.1.0"))
        rc, out = self.go({"groups": {"g": grp("file:a.yml", "file:b.yml")}}, "--offline")
        self.rc(rc, 0, out)
        self.assertIn("1 pin-group comparison(s) rest on an unverified # vX.Y.Z comment (CANNOT-VERIFY offline)", out)

    # ---- B19-B22, B28, B29: the hardcoded-pin guard
    def live_wf(self):
        self.rwwf("release.yml", shaput("actions/x", "v7.1.0"))

    def test_b19_live_sha_in_a_test_file_warns_then_enforces(self):
        self.live_wf()
        self.put("tests/test_pins.py", f"# pin\nPIN = '{sha_of('v7.1.0')}'\n")
        rc, out = self.go({})
        self.rc(rc, 0, out)
        self.assertIn("WARN HARDCODED_PIN tests/test_pins.py:2", out)
        rc, out = self.go({"hardcoded": {"enforce": True}})
        self.rc(rc, 1, out)
        self.assertIn("HARDCODED_PIN tests/test_pins.py:2", out)

    def test_b20_live_tag_in_a_file_naming_the_repo(self):
        self.live_wf()
        self.put("tests/test_pins.py",
                 '# about reusable-workflows\nA = "v7.1.0"\nB = r" # v7\\.1\\.0\\n"\nC = "v7.1.01"\n')
        rc, out = self.go({})
        self.rc(rc, 0, out)
        self.assertIn("HARDCODED_PIN tests/test_pins.py:2", out)
        self.assertIn("HARDCODED_PIN tests/test_pins.py:3", out)
        self.assertNotIn("test_pins.py:4", out)

    def test_b21_vendored_file_is_skipped(self):
        self.live_wf()
        self.put("scripts/test_vendored.py",
                 "#!/usr/bin/env python3\n# VENDORED from claude-config skills/workflow-preflight @abcdef123456\n"
                 'X = "reusable-workflows v7.1.0"\n')
        rc, out = self.go({})
        self.rc(rc, 0, out)
        self.assertNotIn("HARDCODED_PIN", out)
        self.assertIn("0 test files read (1 vendored skipped", out)

    def test_b22_live_tag_in_a_file_that_never_names_the_repo(self):
        self.live_wf()
        self.put("tests/test_other.py", 'X = "v7.1.0"\n')
        rc, out = self.go({})
        self.rc(rc, 0, out)
        self.assertNotIn("HARDCODED_PIN", out)
        self.assertIn("1 test files read", out)

    def test_b28_missing_non_utf8_and_non_ascii_test_files(self):
        self.live_wf()
        live = sha_of("v7.1.0")
        self.put("tests/test_gone.py", "x = 1\n")
        self.put("tests/test_bin.py", b"\xff\xfe\n" + live.encode() + b"\n")
        self.put("tests/test_\u00e9.py", f"P = '{live}'\n")
        self.track()
        (self.tree / "tests/test_gone.py").unlink()
        rc, out = self.go({}, track=False)
        self.assertNotIn("Traceback", out)
        self.assertIn("1 missing", out)
        self.assertIn("HARDCODED_PIN tests/test_bin.py:2", out)
        self.assertIn("HARDCODED_PIN tests/test_\u00e9.py:1", out)

    def test_b29_enforce_with_no_test_files_is_exit_2(self):
        self.live_wf()
        rc, out = self.go({"hardcoded": {"enforce": True}})
        self.rc(rc, 2, out)
        self.assertIn("0 test files read", out)

    # ---- B23: the git precondition
    def test_b23_root_is_not_a_git_top_level(self):
        bare = Path(tempfile.mkdtemp(prefix="workflow-preflight-bare-"))
        parent = Path(tempfile.mkdtemp(prefix="workflow-preflight-parent-"))
        self.addCleanup(shutil.rmtree, bare, ignore_errors=True)
        self.addCleanup(shutil.rmtree, parent, ignore_errors=True)
        self.git("init", "-q", cwd=parent)
        sub = parent / "sub"
        for t in (bare, sub):
            (t / ".github" / "workflows").mkdir(parents=True)
            (t / ".github" / "workflows" / "ci.yml").write_text(CI_GOOD)
            self.tree = t
            rc, out = self.lint({}, track=False)
            self.rc(rc, 2, out)
            self.assertIn("CANNOT-VERIFY", out)
            self.assertIn(t.name, out)

    # ---- B24, B25: the summary
    def test_b24_summary_counts(self):
        self.wf("ci.yml", CI_GOOD)
        self.rwwf("release.yml", tagref("actions/a", "v7.1.0"), shaput("actions/b", "v7.1.0"), tagref("actions/c", "v5.1.1"))
        self.action(".github/actions/setup/action.yml", tagref("actions/d", "v3.0.0"))
        self.put("tests/test_a.py", "x = 1\n")
        self.put("tests/test_v.py", "#!/usr/bin/env python3\n# VENDORED from claude-config skills/workflow-preflight @abcdef123456\n")
        rc, out = self.go({"groups": {"g": grp("file:release.yml")}, "holds": [hold("rw:actions/c", "v5.1.1")]})
        self.rc(rc, 0, out)
        self.assertIn("; rw_pins: 4 RW refs (3 in workflows, 1 in action files, 0 unresolved), 1 groups, "
                      "1 holds covering 1 refs, 1 ungrouped, 1 test files read (1 vendored skipped, 0 missing)", out)

    def test_b25_positive_control_groups_hold_and_floor_together(self):
        self.release2(tagref("actions/a", "v6.5.1"), shaput("actions/b", "v6.5.1"))
        self.rwwf("other.yml", tagref("actions/x", "v5.1.1"), tagref("actions/img", "v2.0.0"))
        self.put("tests/test_ok.py", "x = 1\n")
        rc, out = self.go({"groups": {"release-flow": grp("file:release.yml", min="v6.5.0"),
                                      "image": grp("rw:actions/img")},
                           "holds": [hold("rw:actions/x", "v5.1.1")]})
        self.rc(rc, 0, out)
        self.assertEqual(self.summary(out),
                         "rw_pins: 4 RW refs (4 in workflows, 0 in action files, 0 unresolved), 2 groups, "
                         "1 holds covering 1 refs, 0 ungrouped, 1 test files read (0 vendored skipped, 0 missing)")


class RwPinsGuardTests(RwPinsBase):
    """Regression guards, NOT reds: each names the mutation that proves it. G1-G3 and K1 are green by design
    (G2, G3 and K1 also lean on text only the pin pass prints, so they are red until stage B exists)."""

    def test_g1_no_key_gives_todays_summary(self):  # mutation: print the rw_pins text unconditionally
        self.wf("ci.yml", CI_GOOD)
        self.rwwf("r.yml", tagref("actions/x", "v7.1.0"))
        self.cfg(tools={"actionlint": tool_version("actionlint", "-version"),
                        "shellcheck": tool_version("shellcheck", "--version", "version")})
        self.track()
        rc, out = self.run_cli("lint")
        self.assertEqual(rc, 0, out)
        self.assertIn("examined: 2 workflows, 2 uses: lines (2 third-party checked)\n", out)
        self.assertNotIn("rw_pins", out)
        self.assertNotIn("HARDCODED_PIN", out)

    def test_g2_a_hex_that_is_not_a_live_pin_is_no_hit(self):  # mutation: flag any 40-hex
        self.rwwf("r.yml", shaput("actions/x", "v7.1.0"))
        self.put("tests/test_x.py", f"A = '{sha_of('v7.1.0')}'\nB = '{'e' * 40}'\n")
        rc, out = self.lint({})
        self.assertEqual(rc, 0, out)
        self.assertIn("HARDCODED_PIN tests/test_x.py:1", out)
        self.assertNotIn("test_x.py:2", out)

    def test_g3_uses_inside_a_printf_is_not_a_ref(self):  # mutation: un-anchor USES_RE
        self.wf("ci.yml", CI_GOOD + f"      - run: |\n          printf 'uses: {tagref('actions/x', 'v2.6.0')}'\n")
        rc, out = self.lint({})
        self.assertEqual(rc, 0, out)
        self.assertIn("rw_pins: 0 RW refs", out)

    def test_k1_a_run_block_line_starting_with_uses_is_read_as_a_ref(self):
        # Pins a KNOWN LIMIT (SKILL.md): a later fix must be a visible change to this test.
        self.wf("ci.yml", CI_GOOD + f"      - run: |\n          uses: {tagref('actions/x', 'v2.6.0')}\n")
        rc, out = self.lint({})
        self.assertIn("rw_pins: 1 RW refs", out)


# ---------------------------------------------------------------- secret-reads (rules 7-8)

WFD = ".github/workflows/"
SR_WARN = "      - uses: google-github-actions/auth@v2\n        with:\n          service_account: ${{ %s }}\n"
SR_BLIND = SR_WARN % "vars.RELEASER_SA"
SR_ROT = SR_WARN % "vars.ROTATOR_SA"
SR_READ = "gcloud secrets versions access latest --secret=db-url"
SR_DEPLOY = "gcloud run deploy svc --image=img"
SR_LONG = "a reason that is long enough"
X_ACTION = "name: x\nruns:\n  using: composite\n  steps:\n    - run: bash \"$GITHUB_ACTION_PATH/x.sh\"\n      shell: bash\n"


def sr_run(*lines):
    return "      - run: |\n" + "".join("          " + ln + "\n" for ln in lines)


def sr_wf(steps, extra="", jid="j"):
    return f"on: push\njobs:\n  {jid}:\n    runs-on: ubuntu-24.04\n{extra}    steps:\n{steps}"


def sr_summary(n, m, a=0, s=0, u=0, i=0, g=0, p=0, k=0, empty=False):
    return (f"secret-reads: examined {n} jobs in {m} workflows ({a} local actions, {s} scripts followed, "
            f"{u} references not followed, {i} reads with unknown identity, {g} unclassified calls in scope, "
            f"{p} blind identities passed to other-repo callees not followed), {k} findings"
            + ("; blind list empty" if empty else ""))


class SecretReadsTests(Base):
    """`secret-reads` (rules 7-8): the CLI over command_calls.calls() / reach(). Every test asserts the summary
    line with its exact counts, or one of the exact texts of the plan's S5."""

    def put(self, rel, text):
        p = self.tree / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def go(self, blind=("vars.RELEASER_SA",), enforce=False, waivers=None, *flags, **kw):
        r = {"enforce": enforce}
        if blind is not None:
            r["blind_identities"] = list(blind)
        if waivers is not None:
            r["waivers"] = waivers
        self.cfg(secret_reads=r, **kw)
        return self.run_cli("secret-reads", *flags)

    def lines(self, out):
        return out.splitlines()

    def finds(self, out, code=None):
        return [ln for ln in self.lines(out) if re.match(r"(WARN )?(BLIND_READ|DEPLOY_READ|UNRESOLVED|BLIND_STALE|WAIVER_INVALID)\b", ln)
                and (code is None or re.match(rf"(WARN )?{code}\b", ln))]

    def has_summary(self, out, *a, **kw):
        want = sr_summary(*a, **kw)
        self.assertIn(want, self.lines(out), out)

    def at(self, rel, needle):
        for n, ln in enumerate((self.tree / rel).read_text().splitlines(), 1):
            if needle in ln:
                return n
        raise AssertionError(f"{needle!r} not in {rel}")

    def one(self, steps, extra="", name="w.yml", jid="j", keep=False, **kw):
        """keep: a second job, `keep`, whose blind login keeps the default blind entry from reading BLIND_STALE."""
        text = sr_wf(steps, extra, jid)
        if keep:
            text += "  keep:\n    runs-on: ubuntu-24.04\n    steps:\n" + SR_BLIND + sr_run("true")
        self.wf(name, text)
        return self.go(**kw)

    # --- config, exit codes, zero jobs (exact texts)
    def test_missing_config_is_the_shared_error(self):
        self.wf("w.yml", sr_wf(sr_run("true")))
        rc, out = self.run_cli("secret-reads")
        self.assertEqual(rc, 2, out)
        self.assertIn("is absent; .workflow-preflight.json is required (see SKILL.md)", out)
        self.assertNotIn("secret-reads: examined", out)

    def test_unknown_subkey_exits_2_with_the_exact_text(self):
        want = ("error: secret_reads must be an object with keys 'enforce' (boolean), 'blind_identities' "
                "(list of strings) and 'waivers' (list)")
        for bad in ({"enforce": True, "bogus": 1}, {"enforce": "yes"}, {"blind_identities": [1]},
                    {"blind_identities": "vars.X"}, {"waivers": {}}, [] ):
            self.wf("w.yml", sr_wf(sr_run("true")))
            self.cfg(secret_reads=bad)
            rc, out = self.run_cli("secret-reads")
            self.assertEqual(rc, 2, (bad, out))
            self.assertIn(want, self.lines(out), (bad, out))

    def test_zero_jobs_no_workflows_exits_2_with_the_whole_line(self):
        self.cfg(secret_reads={})
        rc, out = self.run_cli("secret-reads")
        self.assertEqual(rc, 2, out)
        self.assertIn("secret-reads: examined 0 jobs in 0 workflows", self.lines(out))
        self.assertIn("FAIL: examined 0 jobs; a guard that looked at nothing proves nothing", self.lines(out))

    def test_zero_jobs_in_a_workflow_counts_the_workflow(self):
        self.wf("w.yml", "on: push\njobs: {}\n")
        rc, out = self.go()
        self.assertEqual(rc, 2, out)
        self.assertIn("secret-reads: examined 0 jobs in 1 workflows", self.lines(out))

    def test_zero_jobs_also_fails_the_identities_and_unclassified_modes(self):
        self.cfg(secret_reads={})
        for flag in ("--identities", "--unclassified"):
            rc, out = self.run_cli("secret-reads", flag)
            self.assertEqual(rc, 2, (flag, out))
            self.assertIn("secret-reads: examined 0 jobs in 0 workflows", self.lines(out))

    def test_identities_and_unclassified_exclude_each_other(self):
        self.wf("w.yml", sr_wf(sr_run("true")))
        rc, out = self.go(None, False, None, "--identities", "--unclassified")
        self.assertEqual(rc, 2, out)
        self.assertIn("not allowed with argument", out)
        self.assertNotIn("secret-reads: examined", out)

    def test_empty_blind_list_summary_ends_with_blind_list_empty(self):
        rc, out = self.one(sr_run("true"), blind=None)
        self.assertEqual(rc, 0, out)
        self.has_summary(out, 1, 1, empty=True)
        rc, out = self.one(sr_run("true"), blind=[])
        self.has_summary(out, 1, 1, empty=True)

    def test_nonempty_blind_list_summary_has_no_suffix(self):
        rc, out = self.one(sr_run("true") + SR_BLIND)
        self.has_summary(out, 1, 1, empty=False)
        self.assertFalse(any("blind list empty" in ln for ln in self.lines(out)), out)

    def test_exact_counts_of_every_summary_field(self):
        self.put(".github/actions/x/action.yml", X_ACTION)
        self.put(".github/actions/x/x.sh", "#!/usr/bin/env bash\ntrue\n")
        a = (SR_ROT + "      - uses: ./.github/actions/x\n      - uses: some/other-action@v1\n"
             + sr_run("npm run build", 'gcloud "${c[@]}" describe'))
        text = sr_wf(a, jid="a") + "  b:\n    runs-on: ubuntu-24.04\n    steps:\n" + sr_run(SR_READ)
        text += ("  c:\n    uses: other/repo/.github/workflows/dep.yml@v1\n    with:\n"
                 "      service_account: ${{ vars.RELEASER_SA }}\n")
        self.wf("w.yml", text)
        rc, out = self.go()
        self.has_summary(out, 3, 1, a=1, s=1, u=2, i=1, g=1, p=1, k=1)
        self.assertEqual(len(self.finds(out)), 1, out)
        self.assertIn("UNRESOLVED w.yml:b: identity unknown at a secret read at .github/workflows/w.yml:%d" % self.at(WFD + "w.yml", SR_READ), out)

    # --- BLIND_READ
    def wipe(self, sa="vars.RELEASER_SA", **kw):
        self.put(".github/actions/x/action.yml", X_ACTION)
        self.put(".github/actions/x/x.sh", "#!/usr/bin/env bash\n" + SR_READ + "\n")
        return self.one(SR_WARN % sa + "      - uses: ./.github/actions/x\n", name="wipe.yml", jid="wipe", **kw)

    def test_wipe_shape_is_a_blind_read_with_its_exact_text(self):
        rc, out = self.wipe(enforce=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("BLIND_READ wipe.yml:wipe: logged in as vars.RELEASER_SA, declared secret-blind, reaches a secret "
                      "read at .github/actions/x/x.sh:2", self.lines(out))
        self.has_summary(out, 1, 1, a=1, s=1, k=1)

    def test_report_only_by_default_warns_and_exits_0(self):
        rc, out = self.wipe()
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, out)
        self.assertTrue(self.finds(out, "BLIND_READ")[0].startswith("WARN BLIND_READ wipe.yml:wipe:"), out)
        self.assertIn("note: secret-reads is not enforced for this repo", out)
        self.has_summary(out, 1, 1, a=1, s=1, k=1)

    def test_blind_patterns_expression_and_literal_alike(self):
        cases = [("vars.RELEASER_SA", "vars.RELEASER_SA"), ("needs.config.outputs.releaser_sa", "needs.*.outputs.releaser_sa"),
                 ("needs.guard.outputs.releaser_sa", "needs.*.outputs.releaser_sa"),
                 ("ci-releaser@example.invalid", "*-releaser@*")]
        for ident, pat in cases:
            rc, out = self.one(SR_WARN % ident + sr_run(SR_READ), blind=[pat], enforce=True)
            self.assertEqual(rc, 1, (ident, out))
            self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, (ident, out))
            self.has_summary(out, 1, 1, k=1)

    def test_a_pattern_that_does_not_match_is_not_blind(self):
        rc, out = self.one(SR_ROT + sr_run(SR_READ), blind=["vars.RELEASER_SA", "needs.*.outputs.releaser_sa"])
        self.assertEqual(self.finds(out, "BLIND_READ"), [], out)
        self.assertEqual(len(self.finds(out, "BLIND_STALE")), 2, out)

    def test_other_identity_negatives_are_clean(self):
        for body in ("gcloud run services update s --set-secrets=A=b:latest", "gcloud run services update s --update-secrets=A=b:1",
                     "gcloud secrets versions list db", "gcloud secrets versions add db --data-file=f",
                     "gcloud secrets versions disable 1 --secret=db", "gcloud secrets describe db"):
            rc, out = self.one(SR_BLIND + sr_run(body))
            self.assertEqual(self.finds(out), [], (body, out))
            self.has_summary(out, 1, 1, g=0, k=0)
        rc, out = self.one(SR_BLIND + sr_run("true"))
        self.assertEqual(self.finds(out), [], out)

    def test_a_login_after_the_read_leaves_the_read_unknown(self):
        rc, out = self.one(sr_run(SR_READ) + SR_BLIND, blind=None)
        self.assertEqual(self.finds(out), [], out)
        self.has_summary(out, 1, 1, i=1, empty=True)

    def test_the_read_in_another_job_is_not_the_logins_read(self):
        text = (sr_wf(SR_BLIND + sr_run("true"), jid="a") + "  b:\n    runs-on: ubuntu-24.04\n    steps:\n" + SR_ROT + sr_run(SR_READ))
        self.wf("w.yml", text)
        rc, out = self.go()
        self.assertEqual(self.finds(out, "BLIND_READ"), [], out)
        self.has_summary(out, 2, 1, k=0)

    def test_unknown_identity_is_unresolved_with_a_blind_list(self):
        cases = {
            "no service_account": ("      - uses: google-github-actions/auth@v2\n        with:\n          workload_identity_provider: p\n" + sr_run(SR_READ)),
            "credentials_json": ("      - uses: google-github-actions/auth@v2\n        with:\n          credentials_json: ${{ secrets.K }}\n" + sr_run(SR_READ)),
            "activate": SR_ROT + sr_run("gcloud auth activate-service-account --key-file=k", SR_READ),
            "no auth": sr_run(SR_READ),
        }
        for label, steps in cases.items():
            rc, out = self.one(steps, enforce=True, keep=True)
            self.assertEqual(rc, 1, (label, out))
            self.assertEqual(len(self.finds(out, "UNRESOLVED")), 1, (label, out))
            self.assertIn("UNRESOLVED w.yml:j: identity unknown at a secret read at .github/workflows/w.yml:", out)
            self.has_summary(out, 2, 1, i=1, k=1)
            rc, out = self.one(steps, blind=None, enforce=True, keep=True)
            self.assertEqual(rc, 0, (label, out))
            self.assertEqual(self.finds(out), [], (label, out))
            self.has_summary(out, 2, 1, i=1, empty=True)

    def test_unknown_is_never_not_blind_even_after_a_known_login(self):
        rc, out = self.one(SR_BLIND + sr_run("gcloud auth activate-service-account --key-file=k", SR_READ), enforce=True)
        self.assertEqual(self.finds(out, "BLIND_READ"), [], out)
        self.assertEqual(len(self.finds(out, "UNRESOLVED")), 1, out)

    def test_composite_input_bound_from_with(self):
        self.put(".github/actions/y/action.yml", "name: y\ninputs:\n  sa:\n    required: true\nruns:\n  using: composite\n  steps:\n"
                 "    - uses: google-github-actions/auth@v2\n      with:\n        service_account: ${{ inputs.sa }}\n"
                 "    - run: " + SR_READ + "\n      shell: bash\n")
        rc, out = self.one("      - uses: ./.github/actions/y\n        with:\n          sa: ${{ vars.RELEASER_SA }}\n", enforce=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("BLIND_READ w.yml:j: logged in as vars.RELEASER_SA, declared secret-blind, reaches a secret read at .github/actions/y/action.yml:", out)
        self.has_summary(out, 1, 1, a=1, k=1)

    def test_impersonation_flag_and_job_env_make_the_identity(self):
        rc, out = self.one(SR_ROT + sr_run("gcloud secrets versions access latest --secret=db --impersonate-service-account=${{ vars.RELEASER_SA }}"), enforce=True)
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, out)
        rc, out = self.one(SR_ROT + sr_run(SR_READ), extra="    env:\n      CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT: ${{ vars.RELEASER_SA }}\n", enforce=True)
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, out)
        self.has_summary(out, 1, 1, k=1)

    # --- DEPLOY_READ
    def test_deploy_and_read_in_one_job(self):
        rc, out = self.one(sr_run(SR_DEPLOY, SR_READ), blind=None, enforce=True)
        d, r = self.at(WFD + "w.yml", SR_DEPLOY), self.at(WFD + "w.yml", SR_READ)
        self.assertEqual(rc, 1, out)
        self.assertIn(f"DEPLOY_READ w.yml:j: runs a deploy command at .github/workflows/w.yml:{d} and reads a secret value at "
                      f".github/workflows/w.yml:{r}", self.lines(out))
        self.has_summary(out, 1, 1, i=1, k=1, empty=True)

    def test_deploy_read_clean_cases(self):
        cases = [("gcloud run services update s --update-secrets=A=b:1", 0), (SR_READ, 1), (SR_DEPLOY, 0)]
        for body, unknown in cases:
            rc, out = self.one(sr_run(body), blind=None)
            self.assertEqual(self.finds(out, "DEPLOY_READ"), [], (body, out))
            self.has_summary(out, 1, 1, i=unknown, empty=True)
        rc, out = self.one(sr_run("# " + SR_DEPLOY, 'echo "' + SR_DEPLOY + '"', SR_READ), blind=None)
        self.assertEqual(self.finds(out, "DEPLOY_READ"), [], out)
        self.has_summary(out, 1, 1, i=1, empty=True)

    def test_echoed_command_substitution_is_a_read(self):
        rc, out = self.one(sr_run(SR_DEPLOY, 'echo "$(' + SR_READ + ')"'), blind=None)
        self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, out)

    def test_deploy_in_a_followed_script_plus_read(self):
        self.put("d.sh", "#!/usr/bin/env bash\n" + SR_DEPLOY + "\n")
        rc, out = self.one(sr_run("bash d.sh", SR_READ), blind=None)
        self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, out)
        self.has_summary(out, 1, 1, s=1, i=1, k=1, empty=True)

    def test_array_built_deploys_plus_read(self):
        bodies = [
            ["if [ -n \"$A\" ]; then set -- gcloud run deploy s; else set -- gcloud secrets versions access v; fi", '"$@"'],
            ["set -- gcloud run services update s", 'set -- "$@" --update-labels k=v', '"$@"', SR_READ],
            ["args=(gcloud run deploy s)", 'args+=("$f")', 'set -- "${args[@]}"', '"$@"', SR_READ],
            ["gcloud --project \"$P\" run deploy s", SR_READ],
            ["gcloud --project=p run deploy s", SR_READ],
        ]
        for b in bodies:
            rc, out = self.one(sr_run(*b), blind=None)
            self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, (b, out))
            self.assertEqual(len(self.finds(out, "UNRESOLVED")), 0, (b, out))
            self.has_summary(out, 1, 1, i=1, k=1, empty=True)

    def test_deploy_cloudrun_action_plus_a_read(self):
        rc, out = self.one("      - uses: google-github-actions/deploy-cloudrun@v2\n" + sr_run(SR_READ), blind=None, enforce=True)
        self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, out)
        self.assertIn("DEPLOY_READ w.yml:j: runs a deploy command at .github/workflows/w.yml:6 and reads a secret value at "
                      ".github/workflows/w.yml:8", self.lines(out))
        self.has_summary(out, 1, 1, i=1, g=0, k=1, empty=True)

    def real(self, fixture):
        src = HERE / "fixtures" / "secret-reads" / fixture
        if not src.is_file():
            self.skipTest("fixtures/ not vendored")
        return src.read_text()

    def test_real_fixtures_are_deploy_reads(self):
        for fx, job in (("deploy-cloud-run.yml", "deploy"), ("cloud-run-update.yml", "update")):
            self.wf(fx, self.real(fx))
            rc, out = self.go(blind=None, enforce=True)
            self.assertEqual(rc, 1, (fx, out))
            self.assertEqual([x for x in self.finds(out, "DEPLOY_READ") if f" {fx}:{job}:" in x].__len__(), 1, (fx, out))
            self.assertEqual(self.finds(out, "UNRESOLVED"), [], (fx, out))
            (self.tree / WFD / fx).unlink()

    def test_real_update_fixture_without_the_warning_echo_is_still_a_deploy_read(self):
        text = self.real("cloud-run-update.yml")
        kept = [ln for ln in text.splitlines(keepends=True) if "but nothing mounts it; it is ignored for the pin" not in ln]
        self.assertLess(len(kept), len(text.splitlines()))
        self.wf("cloud-run-update.yml", "".join(kept))
        rc, out = self.go(blind=None, enforce=True)
        self.assertEqual(rc, 1, out)
        self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, out)
        self.assertIn("DEPLOY_READ cloud-run-update.yml:update:", out)

    # --- UNRESOLVED
    def test_unresolved_clause_i_blind_login_no_read_no_deploy(self):
        rc, out = self.one(SR_BLIND + sr_run('gcloud "${c[@]}"'), enforce=True)
        n = self.at(WFD + "w.yml", 'gcloud "${c[@]}"')
        self.assertEqual(rc, 1, out)
        self.assertIn(f"UNRESOLVED w.yml:j: unclassified call under a blind or unknown identity at .github/workflows/w.yml:{n}", self.lines(out))
        self.has_summary(out, 1, 1, g=1, k=1)

    def test_unresolved_clause_i_with_an_empty_list_only_counts(self):
        rc, out = self.one(SR_BLIND + sr_run('gcloud "${c[@]}"'), blind=None, enforce=True)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.finds(out), [], out)
        self.has_summary(out, 1, 1, g=1, empty=True)

    def test_unresolved_clause_i_fires_under_an_unknown_identity(self):
        rc, out = self.one(sr_run('gcloud "${c[@]}"'), enforce=True, keep=True)
        self.assertIn("UNRESOLVED w.yml:j: unclassified call under a blind or unknown identity at .github/workflows/w.yml:", out)
        self.has_summary(out, 2, 1, g=1, k=1)

    def test_unresolved_clause_i_does_not_fire_under_a_known_safe_identity(self):
        rc, out = self.one(SR_ROT + sr_run('gcloud "${c[@]}"'), enforce=True, keep=True)
        self.assertEqual(self.finds(out, "UNRESOLVED"), [], out)
        self.has_summary(out, 2, 1, g=1, k=0)

    def test_unresolved_clause_ii_in_a_deploying_job_with_either_list(self):
        for blind in (["vars.RELEASER_SA"], None):
            rc, out = self.one(SR_ROT + sr_run(SR_DEPLOY, 'gcloud "${c[@]}"'), blind=blind, enforce=True, keep=blind is not None)
            n = self.at(WFD + "w.yml", 'gcloud "${c[@]}"')
            self.assertEqual(rc, 1, out)
            self.assertIn(f"UNRESOLVED w.yml:j: unclassified call in a job that deploys at .github/workflows/w.yml:{n}", self.lines(out))
            self.assertEqual(len(self.finds(out)), 1, out)
            self.has_summary(out, 1 if blind is None else 2, 1, g=1, k=1, empty=blind is None)

    def test_unresolved_clause_iii_in_a_reading_job_without_a_deploy(self):
        rc, out = self.one(SR_ROT + sr_run(SR_READ, 'gcloud "${c[@]}"'), enforce=True, keep=True)
        n = self.at(WFD + "w.yml", 'gcloud "${c[@]}"')
        self.assertEqual(rc, 1, out)
        self.assertIn(f"UNRESOLVED w.yml:j: unclassified call in a job that reads a secret at .github/workflows/w.yml:{n}", self.lines(out))
        self.assertEqual(len(self.finds(out)), 1, out)
        self.has_summary(out, 2, 1, g=1, k=1)

    def test_unresolved_clause_iii_is_not_used_when_the_job_deploys(self):
        rc, out = self.one(SR_ROT + sr_run(SR_READ, SR_DEPLOY, 'gcloud "${c[@]}"'), blind=None)
        self.assertEqual(len([x for x in self.finds(out, "UNRESOLVED") if "reads a secret" in x]), 0, out)
        self.assertEqual(len([x for x in self.finds(out, "UNRESOLVED") if "that deploys" in x]), 1, out)

    def test_unknown_kind_tool_variable_is_in_scope(self):
        rc, out = self.one(SR_ROT + sr_run(SR_DEPLOY, 'set -- "$TOOL" run deploy; "$@"'), blind=None)
        self.assertEqual(len(self.finds(out, "UNRESOLVED")), 1, out)
        self.has_summary(out, 1, 1, g=1, k=1, empty=True)

    def test_helm_set_dash_dash_is_no_call(self):
        rc, out = self.one(SR_ROT + sr_run(SR_DEPLOY, "set -- helm upgrade r c", '"$@"'), blind=None)
        self.assertEqual(self.finds(out), [], out)
        self.has_summary(out, 1, 1, empty=True)

    def test_npx_line_is_no_call_beside_one_gcloud_unresolved(self):
        rc, out = self.one(SR_BLIND + sr_run(SR_DEPLOY, 'npx --yes "$X" deploy', 'gcloud "${c[@]}"'), enforce=True)
        self.assertEqual(len(self.finds(out, "UNRESOLVED")), 1, out)
        self.has_summary(out, 1, 1, u=0, g=1, k=1)

    def scope_job(self):
        return SR_BLIND + sr_run(SR_DEPLOY, 'set -- helm upgrade r c; "$@"',
                                 "curl -s https://monitoring.googleapis.com/v3/projects/p/timeSeries", 'gcloud "${c[@]}"')

    def test_scope_filter_keeps_other_kinds_out_of_g(self):
        import command_calls
        self.wf("w.yml", sr_wf(self.scope_job()))
        rc, plain = self.go(enforce=True)
        self.has_summary(plain, 1, 1, g=1, k=1)
        with unittest.mock.patch.dict(command_calls.DETECTORS), unittest.mock.patch.dict(
                command_calls.TRIGGERS, {("word", "helm"): "k8s", ("host", "monitoring.googleapis.com"): "rest"}):
            command_calls.DETECTORS["k8s"] = lambda site: (tuple(site.words[:2]), True, "")
            self.assertEqual(len(command_calls.calls(self.tree, self.tree / WFD / "w.yml")), 4)  # deploy, helm, rest, gcloud
            rc, wide = self.go(enforce=True)
        self.assertEqual(plain, wide)
        self.assertEqual(len(self.finds(wide, "UNRESOLVED")), 1, wide)

    def test_secretmanager_rest_call_with_no_row_is_in_scope(self):
        rc, out = self.one(SR_ROT + sr_run("curl -s https://secretmanager.googleapis.com/v1/projects/p/secrets/s"), blind=None)
        self.has_summary(out, 1, 1, g=1, empty=True)

    def test_a_row_added_for_another_host_does_not_widen_the_scope(self):
        import command_calls
        row = command_calls.RestRow("monitoring.googleapis.com", re.compile(r"/timeSeries$"), ("monitoring", "read"))
        scope = repr(command_calls.SECRET_READ_SCOPE)
        with unittest.mock.patch.object(command_calls, "REST_ROWS", list(command_calls.REST_ROWS) + [row]), \
                unittest.mock.patch.dict(command_calls.TRIGGERS, {("host", "monitoring.googleapis.com"): "rest"}):
            rc, out = self.one(SR_ROT + sr_run("curl -s https://monitoring.googleapis.com/v3/projects/p/timeSeries",
                                               "curl -s https://monitoring.googleapis.com/v3/other"), blind=None)
            self.assertEqual(repr(command_calls.SECRET_READ_SCOPE), scope)
        self.has_summary(out, 1, 1, g=0, empty=True)

    def test_pkg_runner_kind_is_out_of_scope(self):
        import command_calls
        with unittest.mock.patch.dict(command_calls.DETECTORS), unittest.mock.patch.dict(
                command_calls.TRIGGERS, {("word", "npx"): "pkg-runner"}):
            command_calls.DETECTORS["pkg-runner"] = lambda site: ((), False, "cannot resolve the package")
            rc, out = self.one(SR_ROT + sr_run(SR_DEPLOY, "npx --yes tool deploy"), blind=None)
        self.has_summary(out, 1, 1, g=0, empty=True)

    def test_unclassified_lists_in_scope_calls_only_sorted(self):
        text = (sr_wf(SR_ROT + sr_run('gcloud "${b[@]}"', "true", 'gcloud "${c[@]}"'), jid="z")
                + "  a:\n    runs-on: ubuntu-24.04\n    steps:\n" + sr_run('gcloud "${d[@]}"', "set -- helm upgrade r c", '"$@"'))
        self.wf("w.yml", text)
        rc, out = self.go(None, False, None, "--unclassified")
        self.assertEqual(rc, 0, out)
        want = [f"w.yml:a {WFD}w.yml:{self.at(WFD + 'w.yml', '${d[@]}')}", f"w.yml:z {WFD}w.yml:{self.at(WFD + 'w.yml', '${b[@]}')}",
                f"w.yml:z {WFD}w.yml:{self.at(WFD + 'w.yml', '${c[@]}')}"]
        self.assertEqual(self.lines(out), [sr_summary(2, 1, g=3, empty=True)] + want, out)

    def test_unclassified_mode_prints_no_findings_and_no_status_line(self):
        rc, out = self.one(sr_run(SR_DEPLOY, SR_READ, 'gcloud "${c[@]}"'), enforce=True, blind=None)
        rc, out = self.go(None, True, None, "--unclassified")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.lines(out), [sr_summary(1, 1, i=1, g=1, k=2, empty=True),
                                           f"w.yml:j {WFD}w.yml:{self.at(WFD + 'w.yml', '${c[@]}')}"], out)
        self.assertNotIn("DEPLOY_READ", out)
        self.assertNotIn("ok:", out)
        self.assertNotIn("FAIL:", out)

    # --- --identities, P
    def test_identities_three_groups_sorted_with_counts_exit_0_with_findings(self):
        text = (sr_wf(SR_BLIND + sr_run(SR_READ), jid="a") + "  b:\n    runs-on: ubuntu-24.04\n    steps:\n" + SR_BLIND + sr_run("true")
                + "  c:\n    runs-on: ubuntu-24.04\n    steps:\n" + SR_ROT
                + sr_run("gcloud run services list --impersonate-service-account=${{ vars.OTHER_SA }}")
                + "  d:\n    uses: other/repo/.github/workflows/dep.yml@v1\n    with:\n      service_account: ${{ vars.HANDED_SA }}\n"
                + "      region: europe\n  e:\n    uses: other/repo/.github/workflows/dep.yml@v1\n    with:\n"
                "      service_account: ${{ vars.HANDED_SA }}\n  f:\n    uses: other/repo/.github/workflows/dep.yml@v1\n    with:\n"
                "      who: ${{ vars.RELEASER_SA }}\n")
        self.wf("w.yml", text)
        rc, out = self.go(["vars.RELEASER_SA", "vars.HANDED_SA"], True, None, "--identities")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.lines(out), [
            sr_summary(6, 1, p=3, k=1),
            "logins:", "2 vars.RELEASER_SA", "1 vars.ROTATOR_SA",
            "impersonated:", "1 vars.OTHER_SA",
            "passed to other repos:", "2 service_account=vars.HANDED_SA -> other/repo/.github/workflows/dep.yml",
            "1 who=vars.RELEASER_SA -> other/repo/.github/workflows/dep.yml"], out)

    def test_identities_prints_all_three_headers_when_empty(self):
        rc, out = self.one(sr_run("true"), blind=None)
        rc, out = self.go(None, False, None, "--identities")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.lines(out), [sr_summary(1, 1, empty=True), "logins:", "impersonated:", "passed to other repos:"], out)

    def test_identities_lists_a_login_the_repo_only_hands_over(self):
        self.wf("w.yml", "on: push\njobs:\n  d:\n    uses: other/repo/.github/workflows/dep.yml@v1\n    with:\n"
                "      deploy_sa: ci-releaser@example.invalid\n")
        rc, out = self.go(["*-releaser@*"], False, None, "--identities")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 deploy_sa=ci-releaser@example.invalid -> other/repo/.github/workflows/dep.yml", out)
        self.has_summary(out, 1, 1, p=1)

    def test_hand_off_to_another_repo_raises_p_only_and_names_the_workflow(self):
        self.wf("w.yml", "on: push\njobs:\n  d:\n    uses: other/repo/.github/workflows/dep.yml@v1\n    with:\n"
                "      service_account: ${{ vars.RELEASER_SA }}\n")
        rc, out = self.go(enforce=True)
        self.assertEqual(rc, 0, out)
        self.has_summary(out, 1, 1, p=1)
        self.assertEqual(self.finds(out), [], out)

    def test_hand_off_without_a_blind_value_is_not_counted(self):
        self.wf("w.yml", "on: push\njobs:\n  d:\n    uses: other/repo/.github/workflows/dep.yml@v1\n    with:\n"
                "      service_account: ${{ vars.ROTATOR_SA }}\n      x: ${{ vars.RELEASER_SA }}z\n")
        rc, out = self.go()
        self.has_summary(out, 1, 1, p=0, k=1)  # k: the entry matches no with value exactly, BLIND_STALE
        self.assertEqual(len(self.finds(out, "BLIND_STALE")), 1, out)

    # --- same-repo reusable workflows
    CALLEE = ("on:\n  workflow_call:\n    inputs:\n      sa:\n        type: string\n"
              "jobs:\n  read:\n    runs-on: ubuntu-24.04\n    steps:\n"
              "      - uses: google-github-actions/auth@v2\n        with:\n          service_account: ${{ inputs.sa }}\n"
              "      - run: " + SR_READ + "\n")

    def caller(self, jobs):
        return "on: push\njobs:\n" + jobs

    CALL = "  {n}:\n    uses: ./.github/workflows/callee.yml\n    with:\n      sa: ${{{{ vars.RELEASER_SA }}}}\n"

    def test_blind_login_through_a_same_repo_call_is_one_finding_per_caller_job(self):
        self.put(WFD + "callee.yml", self.CALLEE)
        self.wf("caller.yml", self.caller(self.CALL.format(n="one") + self.CALL.format(n="two")))
        rc, out = self.go(enforce=True)
        n = self.at(WFD + "callee.yml", SR_READ)
        self.assertEqual(rc, 1, out)
        for j in ("one", "two"):
            self.assertIn(f"BLIND_READ caller.yml:{j}: logged in as vars.RELEASER_SA, declared secret-blind, reaches a secret "
                          f"read at .github/workflows/callee.yml:{n} (in callee.yml:read)", self.lines(out))
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 2, out)
        self.has_summary(out, 3, 2, k=2)

    def test_a_waiver_on_the_caller_key_covers_the_traveling_finding(self):
        self.put(WFD + "callee.yml", self.CALLEE)
        self.wf("caller.yml", self.caller(self.CALL.format(n="one")))
        wv = [{"job": "caller.yml:one", "code": "BLIND_READ", "reason": SR_LONG}]
        rc, out = self.go(enforce=True, waivers=wv)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.finds(out), [], out)
        self.has_summary(out, 2, 2, k=0)

    def test_an_unbound_callee_input_is_an_unknown_identity(self):
        self.put(WFD + "callee.yml", self.CALLEE)
        self.wf("caller.yml", self.caller("  one:\n    uses: ./.github/workflows/callee.yml\n"))
        rc, out = self.go(["vars.RELEASER_SA", "vars.X"], enforce=True)
        self.assertIn("UNRESOLVED caller.yml:one: identity unknown at a secret read at .github/workflows/callee.yml:", out)
        self.assertIn("(in callee.yml:read)", out)
        self.assertEqual(len(self.finds(out, "BLIND_STALE")), 2, out)

    def test_a_declared_default_binds_the_callee_input(self):
        self.put(WFD + "callee.yml", self.CALLEE.replace("type: string", "type: string\n        default: ${{ vars.RELEASER_SA }}"))
        self.wf("caller.yml", self.caller("  one:\n    uses: ./.github/workflows/callee.yml\n"))
        rc, out = self.go(enforce=True)
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, out)
        self.assertIn("BLIND_READ caller.yml:one:", out)

    def test_same_repo_call_by_own_slug_at_any_ref(self):
        self.put(WFD + "callee.yml", self.CALLEE)
        self.wf("caller.yml", self.caller("  one:\n    uses: own/repo/.github/workflows/callee.yml@v1.2.3\n    with:\n"
                                          "      sa: ${{ vars.RELEASER_SA }}\n"))
        rc, out = self.go(enforce=True, self_callee={"repo": "own/repo", "version_file": "V"})
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, out)
        self.has_summary(out, 2, 2, k=1)

    def test_a_literal_identity_in_the_callee_is_judged_on_the_callee_key_only(self):
        callee = ("on: workflow_call\njobs:\n  read:\n    runs-on: ubuntu-24.04\n    steps:\n" + SR_BLIND + sr_run(SR_READ))
        self.put(WFD + "callee.yml", callee)
        self.wf("caller.yml", self.caller("  one:\n    uses: ./.github/workflows/callee.yml\n"))
        rc, out = self.go(enforce=True)
        self.assertEqual([x.split(":")[0] for x in self.finds(out, "BLIND_READ")], ["BLIND_READ callee.yml"], out)
        self.has_summary(out, 2, 2, k=1)

    def test_callee_jobs_are_never_merged(self):
        callee = ("on: workflow_call\njobs:\n  dep:\n    runs-on: ubuntu-24.04\n    steps:\n" + sr_run(SR_DEPLOY)
                  + "  rd:\n    runs-on: ubuntu-24.04\n    steps:\n" + sr_run(SR_READ))
        self.put(WFD + "callee.yml", callee)
        self.wf("caller.yml", self.caller("  one:\n    uses: ./.github/workflows/callee.yml\n"))
        rc, out = self.go(None, True)
        self.assertEqual(self.finds(out, "DEPLOY_READ"), [], out)
        self.has_summary(out, 3, 2, i=1, empty=True)

    def test_a_callee_deploy_read_is_reported_once_on_the_callee_key(self):
        callee = "on: workflow_call\njobs:\n  both:\n    runs-on: ubuntu-24.04\n    steps:\n" + sr_run(SR_DEPLOY, SR_READ)
        self.put(WFD + "callee.yml", callee)
        self.wf("caller.yml", self.caller("  one:\n    uses: ./.github/workflows/callee.yml\n  two:\n    uses: ./.github/workflows/callee.yml\n"))
        rc, out = self.go(None, True)
        self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, out)
        self.assertIn("DEPLOY_READ callee.yml:both:", out)
        self.has_summary(out, 3, 2, i=1, k=1, empty=True)

    # --- BLIND_STALE, waivers, enforce
    def test_blind_stale_for_an_entry_matching_nothing(self):
        rc, out = self.one(SR_ROT + sr_run("true"), blind=["vars.GONE"], enforce=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("BLIND_STALE vars.GONE: matches no login, impersonation or with: value", self.lines(out))
        self.has_summary(out, 1, 1, k=1)

    def test_a_blind_entry_used_only_through_impersonation_is_not_stale(self):
        rc, out = self.one(SR_ROT + sr_run("gcloud run services list --impersonate-service-account=${{ vars.RELEASER_SA }}"), enforce=True)
        self.assertEqual(self.finds(out, "BLIND_STALE"), [], out)
        self.assertEqual(rc, 0, out)
        self.has_summary(out, 1, 1, k=0)
        env = "    env:\n      CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT: ${{ vars.RELEASER_SA }}\n"
        rc, out = self.one(SR_ROT + sr_run("true"), extra=env, enforce=True)
        self.assertEqual(self.finds(out, "BLIND_STALE"), [], out)
        self.has_summary(out, 1, 1, k=0)

    def test_a_blind_entry_matching_only_a_job_level_with_value_is_not_stale(self):
        self.wf("w.yml", "on: push\njobs:\n  d:\n    uses: ./.github/workflows/c.yml\n    with:\n      sa: ${{ vars.RELEASER_SA }}\n")
        self.put(WFD + "c.yml", "on: workflow_call\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    steps:\n" + sr_run("true"))
        rc, out = self.go(enforce=True)
        self.assertEqual(self.finds(out, "BLIND_STALE"), [], out)
        self.has_summary(out, 2, 2, k=0)

    def test_blind_stale_follows_enforce_and_cannot_be_waived(self):
        wv = [{"job": "w.yml:vars.GONE", "code": "BLIND_STALE", "reason": SR_LONG}]
        rc, out = self.one(sr_run("true"), blind=["vars.GONE"], enforce=True, waivers=wv)
        self.assertEqual(rc, 1, out)
        self.assertEqual(len(self.finds(out, "BLIND_STALE")), 1, out)
        self.assertEqual(len(self.finds(out, "WAIVER_INVALID")), 1, out)
        self.has_summary(out, 1, 1, k=2)
        rc, out = self.one(sr_run("true"), blind=["vars.GONE"], enforce=False)
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.finds(out, "BLIND_STALE")[0].startswith("WARN BLIND_STALE vars.GONE"), out)

    def test_a_valid_waiver_removes_the_finding(self):
        wv = [{"job": "w.yml:j", "code": "DEPLOY_READ", "reason": SR_LONG}]
        rc, out = self.one(sr_run(SR_DEPLOY, SR_READ), blind=None, enforce=True, waivers=wv)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.finds(out), [], out)
        self.has_summary(out, 1, 1, i=1, k=0, empty=True)

    def test_a_waiver_for_another_code_or_job_covers_nothing(self):
        for wv in ({"job": "w.yml:j", "code": "BLIND_READ", "reason": SR_LONG}, {"job": "w.yml:other", "code": "DEPLOY_READ", "reason": SR_LONG}):
            rc, out = self.one(sr_run(SR_DEPLOY, SR_READ), blind=None, enforce=True, waivers=[wv])
            self.assertEqual(rc, 1, out)
            self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, out)

    def test_invalid_waivers_cover_nothing_and_are_reported(self):
        bad = [({"job": "w.yml:j", "code": "DEPLOY_READ", "reason": "short"}, "reason needs at least 20 characters"),
               ({"job": "w.yml:j", "code": "NOPE", "reason": SR_LONG}, "code must be one of ['BLIND_READ', 'DEPLOY_READ', 'UNRESOLVED']"),
               ({"job": "w.yml", "code": "DEPLOY_READ", "reason": SR_LONG}, "job must be '<workflow file>:<job id>'"),
               ({"job": "w.yml:j", "code": "DEPLOY_READ", "reason": SR_LONG, "extra": 1}, "unknown waiver key(s) ['extra']")]
        for wv, msg in bad:
            rc, out = self.one(sr_run(SR_DEPLOY, SR_READ), blind=None, enforce=True, waivers=[wv])
            self.assertEqual(rc, 1, (wv, out))
            self.assertEqual(len(self.finds(out, "DEPLOY_READ")), 1, (wv, out))
            self.assertIn(msg, out)
            self.assertEqual(len(self.finds(out, "WAIVER_INVALID")), 1, (wv, out))
            self.has_summary(out, 1, 1, i=1, k=2, empty=True)

    def test_enforce_false_warns_and_true_fails(self):
        rc, out = self.one(sr_run(SR_DEPLOY, SR_READ), blind=None, enforce=False)
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(re.findall(r"^WARN DEPLOY_READ w\.yml:j:", out, re.M)), 1, out)
        rc, out = self.one(sr_run(SR_DEPLOY, SR_READ), blind=None, enforce=True)
        self.assertEqual(rc, 1, out)
        self.assertEqual(len(re.findall(r"^DEPLOY_READ w\.yml:j:", out, re.M)), 1, out)
        self.assertIn("FAIL: 1 finding(s), 0 warning(s)", out)

    # --- seeded control (d): an own-slug uses whose script reads
    def own_uses_repo(self):
        self.put(".github/actions/y/action.yml", X_ACTION.replace("x.sh", "y.sh"))
        self.put(".github/actions/y/y.sh", "#!/usr/bin/env bash\n" + SR_READ + "\n")
        self.wf("w.yml", sr_wf(SR_BLIND + "      - uses: own/repo/.github/actions/y@v1\n"))

    def test_own_slug_uses_is_reached_with_self_callee_repo(self):
        self.own_uses_repo()
        rc, out = self.go(enforce=True, self_callee={"repo": "own/repo", "version_file": "V"})
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, out)
        self.has_summary(out, 1, 1, a=1, s=1, k=1)

    def test_own_slug_uses_is_reached_with_only_an_origin_remote(self):
        self.own_uses_repo()
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env["GIT_CONFIG_GLOBAL"] = os.devnull
        subprocess.run(["git", "init", "-q", str(self.tree)], check=True, env=env)
        subprocess.run(["git", "-C", str(self.tree), "remote", "add", "origin", "https://github.com/own/repo.git"], check=True, env=env)
        rc, out = self.go(enforce=True)
        self.assertEqual(len(self.finds(out, "BLIND_READ")), 1, out)
        self.has_summary(out, 1, 1, a=1, s=1, k=1)

    def test_own_slug_uses_without_a_slug_counts_in_u(self):
        self.own_uses_repo()
        rc, out = self.go(enforce=True)
        self.assertEqual(self.finds(out, "BLIND_READ"), [], out)
        self.has_summary(out, 1, 1, u=1, k=0)


class SelfPinVerifierTests(Base):
    """A repo that names its own verifier (`self_callee.verifier`) has its pins INTO ITSELF checked by that
    command, not by "the comment tag points at this SHA"; and an own pin at a commit only the clone has is
    read from the clone (owner ruling 2026-12-12, reusable-workflows sha-stamp plan Q2)."""

    OWN = ORG
    PIN = "1" * 40
    OTHER = "other-org/lib"

    def setUp(self):
        super().setUp()
        self.fetched, self.remote = [], {"v7.1.1": "9" * 40}
        self.text = CALLEE

        def fetch(gh, repo, path, sha):
            self.fetched.append((repo, path, sha))
            if self.text is None:
                raise self.m.CalleeUnavailable("bad_ref", f"{sha} does not resolve in {repo}")
            return self.text
        self.m.resolve_ref = lambda gh, repo, ref: ref if re.fullmatch(r"[0-9a-f]{40}", ref) else self.remote[ref]
        self.m.fetch_callee_text = fetch
        self.m.remote_tag_sha = lambda tag: self.remote.get(tag)
        self.own = self.OWN
        self.real_repo_slug = self.m.repo_slug
        self.m.repo_slug = lambda root: self.own
        p = unittest.mock.patch.dict(os.environ)
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("GITHUB_REPOSITORY", None)
        # A pre-push hook in a linked worktree exports GIT_DIR; any bare `git` this class runs (test_5e's
        # `git init <foreign>`) would re-init that gitdir and set core.bare=true on the main repo. Strip
        # every GIT_* here (restored by the patch above); GitEnvLeakFromHookTests holds it.
        for k in [k for k in os.environ if k.startswith("GIT_")]:
            del os.environ[k]
        self.wf("stamp.yml", "on: workflow_dispatch\nenv:\n  WORKFLOW_VERSION: v9.0.0\n"
                             "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
        # the verifier prints the count line of spec 3.2a: one own pin of the canonical shape per test
        (self.tree / "Makefile").write_text("ci: version-sweep other\nversion-sweep:\n\t@echo own-pins-examined: 1\nother:\n\t@true\n")
        self.git("init", "-q")

    def git(self, *a):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        return subprocess.run(["git", "-C", str(self.tree), "-c", "user.name=t", "-c", "user.email=t@t",
                               "-c", "commit.gpgsign=false", *a], capture_output=True, text=True, check=True, env=env).stdout.strip()

    def setcfg(self, verifier="make version-sweep", repo=None, gate="make ci", **extra):
        sc = {"repo": repo or self.OWN, "version_file": ".github/workflows/stamp.yml"}
        if verifier:
            sc["verifier"] = verifier
        kw = {"self_callee": sc, "tools": {"actionlint": tool_version("actionlint", "-version"),
                                           "shellcheck": tool_version("shellcheck", "--version", "version")}}
        if gate:
            kw["local_gate"] = gate
        self.cfg(**kw, **extra)

    def lint(self, uses_line):
        # a `workflow_call` workflow: only those are read by the verifier, so only their own pins are deferred
        ci = CI_GOOD.replace("on: [push, pull_request]\n", "on:\n  push:\n  pull_request:\n  workflow_call:\n")
        self.wf("ci.yml", ci + f"      - uses: {uses_line}\n")
        return self.run_cli("lint")

    def call(self, ref, comment="# v7.1.1", repo=None):
        self.wf("c.yml", f"on:\n  workflow_dispatch:\n  workflow_call:\njobs:\n  call:\n    uses: {repo or self.OWN}/.github/workflows/x.yml@{ref}  {comment}\n"
                         "    with:\n      env_name: stage\n    secrets:\n      TOKEN: x\n")
        return self.run_cli("calls", "--repo", "my-org/r")

    def test_1_own_pin_with_wrong_or_missing_tag_is_deferred_in_lint_and_calls(self):
        self.setcfg()
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v7.1.1")  # v7.1.1 points at 9999...
        self.assertEqual(rc, 0, out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)
        self.assertIn("1 own SHA pin(s) into", out)
        self.assertIn("make version-sweep", out)
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v9.9.9")  # tag does not exist yet
        self.assertEqual(rc, 0, out)
        self.wf("ci.yml", CI_GOOD)
        for comment in ("# v7.1.1", "# v9.9.9"):
            rc, out = self.call(self.PIN, comment)
            self.assertEqual(rc, 0, out)
            self.assertIn("1 own SHA pin(s) into", out)
            self.assertIn("make version-sweep", out)

    def test_lint_runs_verifier_once(self):
        """Option R: lint's own pin check runs the verifier; the calls stage reuses that result (note: `not re-run`)."""
        self.setcfg()
        (self.tree / "Makefile").write_text(
            "ci: version-sweep other\nversion-sweep:\n\t@echo run >> counter.txt; "
            f"echo own-pins-examined: $$(cat .github/workflows/*.yml | grep -c '@{self.PIN}')\nother:\n\t@true\n")
        ci = CI_GOOD.replace("on: [push, pull_request]\n", "on:\n  push:\n  pull_request:\n  workflow_call:\n")
        self.wf("ci.yml", ci + f"      - uses: {self.OWN}/actions/deploy@{self.PIN}  # v7.1.1\n")
        self.wf("c.yml", f"on:\n  workflow_dispatch:\n  workflow_call:\njobs:\n  call:\n    uses: {self.OWN}/.github/workflows/x.yml@{self.PIN}  # v7.1.1\n"
                         "    with:\n      env_name: stage\n    secrets:\n      TOKEN: x\n")
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertEqual((self.tree / "counter.txt").read_text().split(), ["run"], f"verifier runs: {out}")
        notes = [ln for ln in out.splitlines() if "not tag-checked here" in ln]
        self.assertEqual(sum(1 for ln in notes if re.search(r"\(\d+\.\ds\)$", ln)), 1, out)
        self.assertEqual(sum(1 for ln in notes if ln.endswith("(the run above, not re-run)")), 1, out)
        self.assertEqual(rc, 0, out)

    def test_1b_deferred_pin_still_needs_a_tag_comment(self):
        self.setcfg()
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}")
        self.assertEqual(rc, 1, out)
        self.assertIn("NO_TAG_COMMENT", out)

    def test_2_same_pin_without_config_still_fails(self):
        self.setcfg(verifier=None)
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v7.1.1")
        self.assertEqual(rc, 1, out)
        self.assertIn("TAG_SHA_MISMATCH", out)
        self.wf("ci.yml", CI_GOOD)
        rc, out = self.call(self.PIN)
        self.assertEqual(rc, 1, out)
        self.assertIn("TAG_SHA_MISMATCH", out)
        self.cfg(local_gate="make ci")  # no self_callee at all
        rc, out = self.call(self.PIN)
        self.assertIn("TAG_SHA_MISMATCH", out)

    def test_3_pin_into_another_repo_is_unchanged(self):
        self.setcfg()
        rc, out = self.call(self.PIN, repo=self.OTHER)
        self.assertNotIn("own SHA pin", out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)  # only the org repo's comments are tag-checked at all
        # a CALLER with its own valid verifier config still gets the tag rule on its pins of the org repo
        self.own = self.OTHER
        self.setcfg(repo=self.OTHER)
        rc, out = self.lint(f"{ORG}/actions/deploy@{self.PIN}  # v7.1.1")
        self.assertEqual(rc, 1, out)
        self.assertIn("TAG_SHA_MISMATCH", out)
        self.assertNotIn("own SHA pin", out)
        self.wf("ci.yml", CI_GOOD)
        rc, out = self.call(self.PIN, repo=ORG)
        self.assertEqual(rc, 1, out)
        self.assertIn("TAG_SHA_MISMATCH", out)
        self.assertNotIn("own SHA pin", out)

    def test_3b_caller_does_not_read_an_org_repo_sha_from_its_own_clone(self):
        self.own = self.OTHER
        self.setcfg(repo=self.OTHER)
        (self.tree / ".github" / "workflows" / "x.yml").write_text(CALLEE)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c1")
        sha = self.git("rev-parse", "HEAD")
        self.wf("c.yml", f"on: workflow_dispatch\njobs:\n  call:\n    uses: {ORG}/.github/workflows/x.yml@{sha}  # v7.1.1\n"
                         "    with:\n      env_name: stage\n    secrets:\n      TOKEN: x\n")
        self.run_cli("calls", "--repo", "my-org/r")
        self.assertEqual([f[2] for f in self.fetched], [sha])  # asked GitHub, not the clone

    def test_4_own_callee_at_a_local_only_sha_is_read_from_the_clone(self):
        self.setcfg()
        (self.tree / ".github" / "workflows" / "x.yml").write_text(CALLEE)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c1")
        sha = self.git("rev-parse", "HEAD")
        self.wf("x.yml", CALLEE.replace("TOKEN: {required: true}", "TOKEN: {required: true}\n      NEED: {required: true}"))
        rc, out = self.call(sha, "# v7.1.1")
        self.assertEqual(rc, 0, out)  # contract of the COMMITTED file (no NEED), not the edited tree
        self.assertEqual(self.fetched, [])

    def test_5_self_callee_that_is_not_the_clones_repo_is_a_config_error(self):
        self.own = self.OTHER
        self.setcfg()  # verifier on a repo that is not this clone's
        self.wf("ci.yml", CI_GOOD)
        for argv in (("lint",), ("calls", "--repo", "my-org/r")):
            rc, out = self.run_cli(*argv)
            self.assertEqual(rc, 2, out)
            self.assertIn("self_callee", out)
            self.assertIn("own repo", out)

    def test_5b_origin_wins_over_github_repository(self):
        self.setcfg()
        os.environ["GITHUB_REPOSITORY"] = self.OWN  # a caller's clone run with the RW repo's env var
        self.own = self.OTHER                       # origin says it is not
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v7.1.1")
        self.assertEqual(rc, 2, out)
        self.assertIn("disagree", out)
        self.own = self.OWN                         # origin right, env var wrong: also a disagreement
        os.environ["GITHUB_REPOSITORY"] = self.OTHER
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v7.1.1")
        self.assertEqual(rc, 2, out)
        self.assertIn("disagree", out)
        os.environ["GITHUB_REPOSITORY"] = self.OWN.upper()  # agree (case-insensitive)
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v7.1.1")
        self.assertEqual(rc, 0, out)

    def test_5c_github_repository_is_used_only_when_there_is_no_origin(self):
        self.setcfg()
        self.own = None
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v7.1.1")
        self.assertEqual(rc, 2, out)
        os.environ["GITHUB_REPOSITORY"] = self.OWN
        rc, out = self.lint(f"{self.OWN}/actions/deploy@{self.PIN}  # v7.1.1")
        self.assertEqual(rc, 0, out)

    def test_5d_local_reads_follow_the_same_identity_rule(self):
        self.setcfg(verifier=None)
        (self.tree / ".github" / "workflows" / "x.yml").write_text(CALLEE)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c1")
        sha = self.git("rev-parse", "HEAD")
        self.own = self.OTHER
        self.remote["v7.1.1"] = sha  # no verifier, so the tag rule applies and is satisfied
        os.environ["GITHUB_REPOSITORY"] = self.OWN
        rc, out = self.call(sha)  # no verifier: a disagreement only means "not own", so GitHub is asked
        self.assertEqual(rc, 0, out)
        self.assertEqual([f[2] for f in self.fetched], [sha])
        self.fetched.clear()
        self.setcfg()  # with a verifier the disagreement is a config error
        rc, out = self.call(sha)
        self.assertEqual(rc, 2, out)
        self.assertIn("disagree", out)
        self.assertEqual(self.fetched, [])

    def test_4c_an_annotated_tag_object_sha_is_not_a_commit(self):
        self.setcfg()
        (self.tree / ".github" / "workflows" / "x.yml").write_text(CALLEE)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c1")
        self.git("tag", "-a", "-m", "t", "t1")
        tagobj = self.git("rev-parse", "t1")
        self.assertNotEqual(tagobj, self.git("rev-parse", "HEAD"))
        self.call(tagobj)
        self.assertEqual([f[2] for f in self.fetched], [tagobj])

    def test_5e_a_foreign_git_dir_in_the_environment_is_not_read(self):
        self.setcfg()
        foreign = Path(tempfile.mkdtemp(prefix="workflow-preflight-foreign-"))
        self.addCleanup(shutil.rmtree, foreign, ignore_errors=True)
        subprocess.run(["git", "init", "-q", str(foreign)], check=True)
        (self.tree / ".github" / "workflows" / "x.yml").write_text(CALLEE)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c1")
        sha = self.git("rev-parse", "HEAD")
        os.environ["GIT_DIR"] = str(foreign / ".git")
        self.m.repo_slug = self.real_repo_slug  # the real one: its `git config` must not see GIT_DIR either
        self.git("remote", "add", "origin", f"https://github.com/{self.OWN}.git")
        rc, out = self.call(sha)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.fetched, [])

    def test_4b_a_tree_or_tag_object_sha_is_not_a_commit(self):
        self.setcfg()
        (self.tree / ".github" / "workflows" / "x.yml").write_text(CALLEE)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c1")
        tree = self.git("rev-parse", "HEAD^{tree}")
        rc, out = self.call(tree)
        self.assertEqual([f[2] for f in self.fetched], [tree])  # not read locally: GitHub is asked

    def test_7_own_sha_found_neither_locally_nor_on_github_fails(self):
        self.setcfg()
        self.text = None
        rc, out = self.call("d" * 40)
        self.assertEqual(rc, 1, out)
        self.assertIn("BAD_REF", out)

    def test_old_config_without_verifier_still_loads(self):
        self.cfg(self_callee={"repo": self.OWN, "version_file": "V"})
        self.wf("ci.yml", CI_GOOD)
        rc, out = self.run_cli("calls", "--repo", "my-org/r")
        self.assertEqual(rc, 0, out)

    def test_verifier_must_be_a_nonempty_string(self):
        for bad in ("", 3, ["make x"]):
            self.cfg(self_callee={"repo": self.OWN, "version_file": "V", "verifier": bad})
            rc, out = self.run_cli("calls", "--repo", "my-org/r")
            self.assertEqual(rc, 2, f"{bad!r}: {out}")

    def test_8e4_row7b_an_unbalanced_quote_in_the_verifier_is_a_config_error(self):
        self.cfg(self_callee={"repo": self.OWN, "version_file": "V", "verifier": "make 'version-sweep"})
        self.wf("ci.yml", CI_GOOD)
        rc, out = self.run_cli("calls", "--repo", "my-org/r")
        self.assertEqual(rc, 2, out)
        self.assertIn("self_callee.verifier", out)
        self.assertNotIn("Traceback", out)


# ----------------------------------------------------------------------------------------------------------------
# Option R (spec 2026-12-13-preflight-run-verifier, section 5.1): lint and calls RUN `self_callee.verifier`.
# Names these tests require of the implementation (spec 3.2 leaves them to the builder; they are fixed here):
#   run_verifier(root, verifier, env=None) -> facts with attributes started, timed_out, exit_code, seconds, output
#   verifier_verdict(facts, expected_count) -> None when the verifier passes, else the text of the VERIFIER_FAILED finding
#   VERIFIER_TIMEOUT (module constant, seconds; the tests patch it), canonical_count(root, repo) -> int
# ----------------------------------------------------------------------------------------------------------------
RV_DRIVER = r'''"""Child-process driver for the Option R signal rows (spec 5.1, 8e4 rows 5-8). It is a copy of the RV_DRIVER string
in test_workflow_preflight.py, kept here only for reading; the test writes its own copy into the fixture tree."""
import importlib.util, json, os, pathlib, signal, sys, time

tool, root, case, out, verifier = sys.argv[1:6]
sys.path.insert(0, os.path.dirname(tool))
spec = importlib.util.spec_from_file_location("workflow_preflight", tool)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
rec = {"case": case, "killpg_n": 0, "calls": []}
pidfile = os.path.join(root, "pids.txt")


def save():
    with open(out + ".tmp", "w") as f:
        json.dump(rec, f)
    os.replace(out + ".tmp", out)


def M1(*a):
    pass


def M2(*a):
    pass


def own_int(*a):
    pass


def tag(v):
    return "IGN" if v == signal.SIG_IGN else ("DFL" if v == signal.SIG_DFL else "other")


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def snap():
    return {"TERM": tag(signal.getsignal(signal.SIGTERM)), "HUP": tag(signal.getsignal(signal.SIGHUP)),
            "INT": tag(signal.getsignal(signal.SIGINT))}


def wait_pidfile():
    end = time.time() + 10
    while time.time() < end:
        if os.path.exists(pidfile):
            return True
        time.sleep(0.02)
    return False


if "RV_TIMEOUT" in os.environ:
    m.VERIFIER_TIMEOUT = int(os.environ["RV_TIMEOUT"])
signal.signal(signal.SIGTERM, M1)
signal.signal(signal.SIGHUP, M2)
if case.startswith("int_popen"):
    signal.signal(signal.SIGINT, signal.default_int_handler)
if case == "int_own":
    signal.signal(signal.SIGINT, own_int)

real_popen = m.subprocess.Popen
real_killpg = os.killpg
real_signal = signal.signal


def popen(*a, **k):
    if not k.get("start_new_session") or rec.get("popen_done"):
        return real_popen(*a, **k)
    rec["popen_done"] = True
    if case == "popen_raise":
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(0.05)
        raise FileNotFoundError("driver: no such program")
    proc = real_popen(*a, **k)
    rec["proc_pid"] = proc.pid
    if case in ("popen_term", "int_popen"):
        rec["pidfile"] = wait_pidfile()
        rec["sig_t"] = time.time()
        os.kill(os.getpid(), signal.SIGINT if case == "int_popen" else signal.SIGTERM)
        time.sleep(0.05)
        rec["in_wrapper"] = snap()
        save()
    if case == "int_own":
        rec["int_in_wrapper_is_own"] = signal.getsignal(signal.SIGINT) is own_int
    return proc


def killpg(*a):
    rec["killpg_n"] += 1
    if case == "ppid":
        rec["calls"].append(snap())
    if case == "kill_first" and rec["killpg_n"] == 1:
        rec["sig_t"] = time.time()
        os.kill(os.getpid(), signal.SIGTERM)
    return real_killpg(*a)


def sig(n, h):
    if case == "after_reap" and not rec.get("noted") and h in (M1, M2):
        rec["noted"] = True
        rec["n_at_note"] = rec["killpg_n"]
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(0.05)
    return real_signal(n, h)


m.subprocess.Popen = popen
os.killpg = killpg
signal.signal = sig

code = None
try:
    try:
        r = m.run_verifier(pathlib.Path(root), verifier)
        rec["returned"] = True
    except SystemExit as e:
        rec["exc"], rec["exit"], code = "SystemExit", e.code, e.code
    except KeyboardInterrupt:
        rec["exc"] = "KeyboardInterrupt"
    except Exception as e:
        rec["error"] = f"{type(e).__name__}: {e}"
    rec["t_end"] = time.time()
finally:
    signal.signal = real_signal
    rec["after"] = snap()
    rec["markers_back"] = (signal.getsignal(signal.SIGTERM) is M1 and signal.getsignal(signal.SIGHUP) is M2)
    rec["int_after_is_default"] = signal.getsignal(signal.SIGINT) is signal.default_int_handler
    rec["int_after_is_own"] = signal.getsignal(signal.SIGINT) is own_int
    pids = []
    if rec.get("proc_pid"):
        pids.append(rec["proc_pid"])
    try:
        pids += [int(x) for x in open(pidfile).read().split()]
    except OSError:
        pass
    end = time.time() + 2
    left = [p for p in pids if alive(p)]
    while left and time.time() < end:
        time.sleep(0.05)
        left = [p for p in left if alive(p)]
    rec["pids"], rec["alive"] = pids, left
    for p in left:
        try:
            os.kill(p, signal.SIGKILL)
        except OSError:
            pass
    save()
sys.exit(code if isinstance(code, int) else 0)
'''

RV_NINE = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKELEVEL", "MAKEFILES", "MAKEOVERRIDES", "MAKE_TERMOUT",
           "MAKE_TERMERR", "MAKE")
RV_PIN = "1" * 40
RV_HANG = ("sleep 300 &\necho \"$$ $!\" > pids.tmp\nmv pids.tmp pids.txt\nsleep 300\n")


def rv_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def rv_still_alive(pids, secs=2.0):
    end = time.time() + secs
    left = [p for p in pids if rv_alive(p)]
    while left and time.time() < end:
        time.sleep(0.05)
        left = [p for p in left if rv_alive(p)]
    return left


class RunVerifierTests(Base):
    """Option R: lint and calls run the configured verifier once, in the repo root, and defer only the pins of the
    canonical shape it covers. Every fake verifier is a small script in the fixture repo."""

    def setUp(self):
        super().setUp()
        self.remote = {"v1.2.3": "9" * 40}
        self.m.remote_tag_sha = lambda tag: self.remote.get(tag)
        self.fetched = []

        def fetch(gh, repo, path, sha):
            self.fetched.append((repo, path, sha))
            return CALLEE
        self.m.resolve_ref = lambda gh, repo, ref: ref if re.fullmatch(r"[0-9a-f]{40}", ref) else self.remote[ref]
        self.m.fetch_callee_text = fetch
        p = unittest.mock.patch.dict(os.environ)
        p.start()
        self.addCleanup(p.stop)
        for k in ("GITHUB_REPOSITORY", "WORKFLOW_PREFLIGHT_IN_VERIFIER", "GIT_DIR", *RV_NINE):
            os.environ.pop(k, None)
        self.wf("stamp.yml", "on: workflow_dispatch\nenv:\n  WORKFLOW_VERSION: v9.0.0\n"
                             "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
        self.git("init", "-q")
        self.git("remote", "add", "origin", f"https://github.com/{ORG}.git")
        (self.tree / "ran.txt").write_text("")
        self.own_wf()
        self.addCleanup(self.kill_recorded_pids)

    # ---- fixture helpers
    def git(self, *a, cwd=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        return subprocess.run(["git", "-C", str(cwd or self.tree), "-c", "user.name=t", "-c", "user.email=t@t",
                              "-c", "commit.gpgsign=false", *a], capture_output=True, text=True, check=True, env=env).stdout.strip()

    def own_wf(self, extra_steps=(), extra_jobs="", name="own.yml", n_base=2, on="workflow_call"):
        """A `workflow_call` workflow with `n_base` exact-form own SHA pins (the canonical shape) plus the row's lines."""
        steps = "".join(f"      - uses: {ORG}/actions/{'xy'[i % 2]}@{RV_PIN}  # v1.2.3\n" for i in range(n_base))
        if not steps and not extra_steps:
            # a job with no steps is an actionlint error, and lint with no `uses:` line at all is exit 2: use a third-party pin
            steps = f"      - uses: actions/checkout@{SHA}  # v4\n"
        text = (f"on:\n  {on}:\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n" + steps
                + "".join(extra_steps) + extra_jobs)
        (self.tree / ".github" / "workflows" / name).write_text(text, encoding="utf-8")

    def job(self, jid, uses, comment="  # v1.2.3"):
        return f"  {jid}:\n    uses: {uses}{comment}\n    with:\n      env_name: stage\n    secrets:\n      TOKEN: x\n"

    def calls_wf(self, *uses, name="c.yml", on="  workflow_dispatch:\n  workflow_call:\n", tail=""):
        """Job-level calls for `calls`; own.yml is removed so the repo-wide canonical count is the calls' own."""
        own = self.tree / ".github" / "workflows" / "own.yml"
        if own.exists():
            own.unlink()
        text = f"on:\n{on}jobs:\n" + "".join(self.job(f"j{i}", u) for i, u in enumerate(uses)) + tail
        (self.tree / ".github" / "workflows" / name).write_text(text, encoding="utf-8")

    def own_call(self, cased=None):
        return f"{cased or ORG}/.github/workflows/x.yml@{RV_PIN}"

    def setcfg(self, verifier, repo=None, gate=None, **extra):
        sc = {"repo": repo or ORG, "version_file": ".github/workflows/stamp.yml"}
        if verifier:
            sc["verifier"] = verifier
        kw = {"self_callee": sc, "tools": {"actionlint": tool_version("actionlint", "-version"),
                                           "shellcheck": tool_version("shellcheck", "--version", "version")}}
        if gate:
            kw["local_gate"] = gate
        self.cfg(**kw, **extra)

    def script(self, body, name="verify.sh"):
        p = self.tree / name
        p.write_text("#!/bin/sh\n" + body)
        p.chmod(0o755)
        return str(p)

    def passing(self, n=2, pre="", name="verify.sh"):
        return self.script(f"echo run >> ran.txt\n{pre}echo 'own-pins-examined: {n}'\nexit 0\n", name)

    def failing(self, name="verify.sh"):
        return self.script("echo run >> ran.txt\necho 'boom: pin a.yml:7 is wrong'\nexit 1\n", name)

    def runs(self):
        return len((self.tree / "ran.txt").read_text().split())

    def reset_runs(self):
        (self.tree / "ran.txt").write_text("")

    def lint(self, *extra):
        return self.run_cli("lint", *extra)

    def calls(self, *extra):
        return self.run_cli("calls", "--repo", "my-org/r", *extra)

    def at(self, rel, needle, nth=1):
        lines = (self.tree / rel).read_text(encoding="utf-8").splitlines()
        hits = [i for i, ln in enumerate(lines, 1) if needle in ln]
        return f"{rel}:{hits[nth - 1]}"

    def pids(self):
        try:
            return [int(x) for x in (self.tree / "pids.txt").read_text().split()]
        except (OSError, ValueError):
            return []

    def kill_recorded_pids(self):
        for pid in self.pids():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def have_make(self):
        if not shutil.which("make"):
            self.skipTest("make is not on PATH")

    # ---- 8a-8d
    def test_8a_passing_verifier_defers_both_notes_and_runs_once(self):
        self.setcfg(self.passing())
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.runs(), 1, out)
        self.assertIn("2 own SHA pin(s) into", out)
        self.assertIn("exited 0 and examined 2 of 2 canonical own pins", out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)
        self.assertNotIn("VERIFIER_FAILED", out)

    def test_8b_failing_verifier_is_one_finding_with_its_last_lines(self):
        self.setcfg(self.failing())
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertEqual(self.runs(), 1, out)
        self.assertEqual(len(re.findall(r"VERIFIER_FAILED", out)), 1, out)
        self.assertIn("exited 1", out)
        self.assertIn("Its last lines:", out)
        self.assertIn("    | boom: pin a.yml:7 is wrong", out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)  # the stub's v1.2.3 is not the pins' SHA: a fallback would show it

    def test_8c_failing_verifier_offline_is_still_exit_1(self):
        self.setcfg(self.failing())
        rc, out = self.lint("--offline")
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)

    def test_8d_no_deferred_pins_means_the_verifier_is_not_run(self):
        self.own_wf(n_base=0)
        self.setcfg(self.passing())
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.runs(), 0, out)
        self.assertNotIn("VERIFIER_FAILED", out)

    # ---- 8e timeout and process group
    def gone_after(self, label, out=""):
        pids = self.pids()
        self.assertTrue(pids, f"{label}: the verifier never wrote its pid file\n{out}")
        self.assertEqual(rv_still_alive(pids), [], f"{label}: still alive\n{out}")
        return pids

    def test_8e_timeout_kills_the_whole_process_group(self):
        self.setcfg(self.script(RV_HANG))
        self.m.VERIFIER_TIMEOUT = 1
        t0 = time.time()
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)
        self.assertIn("was killed", out)
        self.assertLess(time.time() - t0, 6, out)
        self.assertEqual(len(self.gone_after("direct script and its backgrounded sleep", out)), 2)

    def test_8e_timeout_under_make_kills_the_recipes_sleep(self):
        self.have_make()
        (self.tree / "Makefile").write_text("version-sweep:\n\t@sh -c 'echo $$$$ > pids.tmp; mv pids.tmp pids.txt; exec sleep 300'\n")
        self.setcfg("make version-sweep")
        self.m.VERIFIER_TIMEOUT = 1
        t0 = time.time()
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("was killed", out)
        self.assertLess(time.time() - t0, 6, out)
        self.gone_after("the recipe's sleep", out)

    def test_8e3_a_descendant_of_a_verifier_that_already_exited_is_killed(self):
        for rc_want, tail in ((0, "echo 'own-pins-examined: 2'\nexit 0\n"), (1, "echo failed\nexit 1\n")):
            with self.subTest(exits=rc_want):
                (self.tree / "pids.txt").unlink(missing_ok=True)
                self.setcfg(self.script("sleep 300 &\necho $! > pids.tmp\nmv pids.tmp pids.txt\n" + tail))
                rc, out = self.lint()
                self.assertEqual(rc, rc_want, out)
                if rc_want:
                    self.assertIn("VERIFIER_FAILED", out)
                self.gone_after("the sleep left by an exited verifier", out)

    # ---- 8e2, 8e4: signals, lint as a subprocess
    def spawn_lint(self, ignore=()):
        def pre():
            for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                signal.signal(s, signal.SIG_DFL)
            for s in ignore:
                signal.signal(s, signal.SIG_IGN)
        outf = open(self.tree / "lint.out", "w")
        self.addCleanup(outf.close)
        p = subprocess.Popen([sys.executable, str(HERE / "workflow_preflight.py"), "lint", "--offline", "--root", str(self.tree)],
                             stdout=outf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, preexec_fn=pre, env=dict(os.environ),
                             cwd=str(self.tree))
        self.addCleanup(lambda: p.poll() is None and (p.kill(), p.wait()))
        return p

    def lint_out(self):
        return (self.tree / "lint.out").read_text(errors="replace")

    def wait_pidfile(self, p, secs=10.0):
        end = time.time() + secs
        while time.time() < end:
            if (self.tree / "pids.txt").exists():
                return
            if p.poll() is not None:
                self.fail(f"lint exited {p.returncode} before the verifier wrote its pid file:\n{self.lint_out()}")
            time.sleep(0.02)
        self.fail(f"no pid file within {secs}s:\n{self.lint_out()}")

    def finish(self, p, secs=10.0):
        try:
            return p.wait(timeout=secs)
        except subprocess.TimeoutExpired:
            self.fail(f"lint did not exit within {secs}s after the signal:\n{self.lint_out()}")

    def test_8e2_sigint_ends_lint_and_the_verifier_group(self):
        self.setcfg(self.script(RV_HANG))
        p = self.spawn_lint()
        self.wait_pidfile(p)
        p.send_signal(signal.SIGINT)
        self.finish(p)
        self.gone_after("after SIGINT", self.lint_out())

    def test_8e4_row1_sigterm_exits_143_and_kills_both(self):
        self.setcfg(self.script(RV_HANG))
        p = self.spawn_lint()
        self.wait_pidfile(p)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(self.finish(p), 143, self.lint_out())
        self.gone_after("after SIGTERM", self.lint_out())

    def test_8e4_row2_sighup_exits_129_and_kills_both(self):
        self.setcfg(self.script(RV_HANG))
        p = self.spawn_lint()
        self.wait_pidfile(p)
        p.send_signal(signal.SIGHUP)
        self.assertEqual(self.finish(p), 129, self.lint_out())
        self.gone_after("after SIGHUP", self.lint_out())

    def waiting_verifier(self):
        return self.script("echo run >> ran.txt\necho $$ > pids.tmp\nmv pids.tmp pids.txt\n"
                           "while [ ! -f release ]; do sleep 0.1; done\necho 'own-pins-examined: 2'\nexit 0\n")

    def ignored_signal_is_kept(self, sig):
        self.setcfg(self.waiting_verifier())
        p = self.spawn_lint(ignore=(sig,))
        self.wait_pidfile(p)
        p.send_signal(sig)
        time.sleep(0.3)
        (self.tree / "release").write_text("go")
        self.assertEqual(self.finish(p), 0, self.lint_out())
        out = self.lint_out()
        self.assertIn("2 own SHA pin(s) into", out)
        self.assertNotIn("VERIFIER_FAILED", out)

    def test_8e4_row3_an_inherited_sighup_ignore_is_kept(self):
        self.ignored_signal_is_kept(signal.SIGHUP)

    def test_8e4_row8_case3_an_inherited_sigint_ignore_is_kept(self):
        self.ignored_signal_is_kept(signal.SIGINT)

    def test_8e4_row4_the_old_handlers_are_back_on_every_path(self):
        def marker_a(*a):
            pass

        def marker_b(*a):
            pass
        olds = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
        self.addCleanup(lambda: [signal.signal(s, h) for s, h in olds.items()])
        signal.signal(signal.SIGTERM, marker_a)
        signal.signal(signal.SIGHUP, marker_b)
        runs = (("completes", self.passing(), None), ("cannot be started", "/nonexistent/rv-program", None),
                ("times out", self.script(RV_HANG), 1))
        for label, verifier, timeout in runs:
            with self.subTest(path=label):
                if timeout:
                    self.m.VERIFIER_TIMEOUT = timeout
                self.m.run_verifier(self.tree, verifier)
                self.assertIs(signal.getsignal(signal.SIGTERM), marker_a)
                self.assertIs(signal.getsignal(signal.SIGHUP), marker_b)

    # ---- 8e4 rows 5-8: a driver process, so a mutant cannot kill the test runner
    def drive(self, case, verifier, timeout=None):
        (self.tree / "rv_driver.py").write_text(RV_DRIVER)
        rec_path = self.tree / f"rec-{case}.json"
        env = dict(os.environ)
        if timeout:
            env["RV_TIMEOUT"] = str(timeout)
        with open(self.tree / "drv.out", "w") as o:
            try:
                p = subprocess.run([sys.executable, "-I", str(self.tree / "rv_driver.py"), str(HERE / "workflow_preflight.py"),
                                    str(self.tree), case, str(rec_path), verifier], env=env, stdout=o, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, timeout=30)
            except subprocess.TimeoutExpired:
                self.fail(f"driver {case} still running after 30 s")
        text = (self.tree / "drv.out").read_text(errors="replace")
        self.assertTrue(rec_path.exists(), f"driver {case} left no record (rc={p.returncode}):\n{text}")
        rec = json.loads(rec_path.read_text())
        self.assertNotIn("error", rec, f"{rec}\n{text}")
        return p.returncode, rec

    def test_8e4_row5_the_handler_ignores_repeats_on_the_armed_path(self):
        v = self.script("echo $$ > pids.tmp\nmv pids.tmp pids.txt\nkill -TERM $PPID\nsleep 300\n")
        rc, rec = self.drive("ppid", v, timeout=20)
        self.assertEqual(rc, 143, rec)
        self.assertGreaterEqual(len(rec["calls"]), 1, rec)
        for c in rec["calls"]:
            self.assertEqual((c["TERM"], c["HUP"]), ("IGN", "IGN"), rec)
        self.assertEqual(rec["alive"], [], rec)
        self.assertTrue(rec["pids"], rec)

    def test_8e4_row6_case1_a_signal_inside_popen_still_kills_the_verifier(self):
        rc, rec = self.drive("popen_term", self.script(RV_HANG), timeout=5)
        self.assertTrue(rec.get("pidfile"), rec)
        self.assertEqual(rec.get("exit"), 143, rec)
        self.assertLess(rec["t_end"] - rec["sig_t"], 3, rec)
        self.assertEqual((rec["in_wrapper"]["TERM"], rec["in_wrapper"]["HUP"]), ("IGN", "IGN"), rec)
        self.assertEqual(len(rec["pids"]), 3, rec)
        self.assertEqual(rec["alive"], [], rec)
        self.assertTrue(rec["markers_back"], rec)

    def test_8e4_row6_case2_a_signal_with_a_failed_start_stops_lint(self):
        rc, rec = self.drive("popen_raise", self.script(RV_HANG), timeout=5)
        self.assertEqual(rec.get("exit"), 143, rec)
        self.assertNotIn("returned", rec, rec)
        self.assertTrue(rec["markers_back"], rec)

    def test_8e4_row7_case1_a_first_signal_just_before_the_finally_kill(self):
        rc, rec = self.drive("kill_first", self.script(RV_HANG), timeout=1)
        self.assertEqual(rec.get("exit"), 143, rec)
        self.assertGreaterEqual(len(rec["pids"]), 3, rec)
        self.assertEqual(rec["alive"], [], rec)
        self.assertTrue(rec["markers_back"], rec)

    def test_8e4_row7_case3_a_first_signal_before_the_finally_kill_after_a_normal_exit(self):
        v = self.script("sleep 300 &\necho $! > pids.tmp\nmv pids.tmp pids.txt\necho 'own-pins-examined: 2'\nexit 0\n")
        rc, rec = self.drive("kill_first", v, timeout=20)
        self.assertEqual(rec.get("exit"), 143, rec)
        self.assertGreaterEqual(len(rec["pids"]), 2, rec)
        self.assertEqual(rec["alive"], [], rec)
        self.assertTrue(rec["markers_back"], rec)

    def test_8e4_row7a_the_output_tail_is_the_last_20_lines(self):
        self.setcfg(self.script("i=1\nwhile [ $i -le 30 ]; do echo \"line $i\"; i=$((i+1)); done\nexit 1\n"))
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        for n in range(11, 31):
            self.assertIn(f"    | line {n}\n", out + "\n", n)
        for n in range(1, 11):
            self.assertNotIn(f"    | line {n}\n", out + "\n", n)

    def test_8e4_row7c_a_handler_read_back_as_none_is_not_replaced(self):
        calls = []
        real_get, real_set = signal.getsignal, signal.signal
        with unittest.mock.patch.object(self.m.signal, "getsignal",
                                        lambda s: None if s in (signal.SIGTERM, signal.SIGHUP) else real_get(s)), \
                unittest.mock.patch.object(self.m.signal, "signal", lambda s, h: calls.append((s, h)) or real_set(s, h)):
            self.m.run_verifier(self.tree, self.passing())
        self.assertEqual([c for c in calls if c[0] in (signal.SIGTERM, signal.SIGHUP)], [], calls)
        self.assertNotIn(None, [c[1] for c in calls], calls)

    def test_8e4_row7_case2_a_first_signal_after_the_reap_is_raised_and_not_killed_again(self):
        rc, rec = self.drive("after_reap", self.passing())
        self.assertTrue(rec.get("noted"), rec)
        self.assertEqual(rec.get("exit"), 143, rec)
        self.assertEqual(rec["killpg_n"], rec["n_at_note"], rec)
        self.assertTrue(rec["markers_back"], rec)

    def test_8e4_row8_case1_sigint_inside_popen_raises_keyboardinterrupt(self):
        rc, rec = self.drive("int_popen", self.script(RV_HANG), timeout=5)
        self.assertTrue(rec.get("pidfile"), rec)
        self.assertEqual(rec.get("exc"), "KeyboardInterrupt", rec)
        self.assertLess(rec["t_end"] - rec["sig_t"], 3, rec)
        self.assertEqual(rec["in_wrapper"], {"TERM": "IGN", "HUP": "IGN", "INT": "IGN"}, rec)
        self.assertEqual(rec["alive"], [], rec)
        self.assertEqual(len(rec["pids"]), 3, rec)
        self.assertTrue(rec["int_after_is_default"], rec)

    def test_8e4_row8_case2_a_callers_own_sigint_handler_is_left_alone(self):
        rc, rec = self.drive("int_own", self.passing())
        self.assertTrue(rec.get("returned"), rec)
        self.assertTrue(rec["int_in_wrapper_is_own"], rec)
        self.assertTrue(rec["int_after_is_own"], rec)

    # ---- 8f-8g
    def test_8f_a_missing_program_is_could_not_be_started(self):
        self.setcfg("/nonexistent/rv-program")
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)
        self.assertIn("could not be started", out)

    def test_8g_there_is_no_shell(self):
        ok = self.script("echo run >> ran.txt\n[ $# -eq 0 ] || { echo \"unexpected args: $*\"; exit 1; }\n"
                         "echo 'own-pins-examined: 2'\n")
        for suffix in (" || true", " ; true", " $(true)", " `true`", " > out.txt", " | cat"):
            with self.subTest(suffix=suffix):
                self.setcfg(ok + suffix)
                rc, out = self.lint()
                self.assertEqual(rc, 1, out)
                self.assertIn("VERIFIER_FAILED", out)
                self.assertFalse((self.tree / "out.txt").exists())

    # ---- 8h env scrub, 8i pass-through
    def make_fails(self, makefile):
        self.have_make()
        (self.tree / "Makefile").write_text(makefile)
        self.setcfg("make version-sweep")
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)
        self.assertIn("exited 2", out)  # make's own failure status: the env did not turn the failure into 0

    def test_8h_a_callers_make_run_state_does_not_reach_the_verifier(self):
        ign = self.tree / "ign.mk"
        ign.write_text(".IGNORE:\n")
        for name, val in (("MAKEFLAGS", "i"), ("MAKEFLAGS", "n"), ("GNUMAKEFLAGS", "-i"), ("MAKEFILES", str(ign)),
                          ("MAKELEVEL", "3")):
            with self.subTest(var=f"{name}={val}"):
                os.environ[name] = val
                try:
                    self.make_fails(".PHONY: version-sweep\nversion-sweep:\n\t@echo oops; false\n")
                finally:
                    del os.environ[name]

    def test_8h_make_set_by_a_caller_does_not_turn_inner_make_into_true(self):
        os.environ["MAKE"] = "true"
        self.make_fails(".PHONY: version-sweep inner\nversion-sweep:\n\t@$(MAKE) inner\ninner:\n\t@false\n")

    def test_8h_the_child_sees_none_of_the_nine_and_the_marker(self):
        for n in RV_NINE:
            os.environ[n] = f"rv-{n.lower()}"
        self.setcfg(self.passing(pre="env > envout.txt\n"))
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        names = {ln.split("=", 1)[0] for ln in (self.tree / "envout.txt").read_text().splitlines() if "=" in ln}
        self.assertEqual(sorted(n for n in RV_NINE if n in names), [], names)
        self.assertIn("WORKFLOW_PREFLIGHT_IN_VERIFIER=1", (self.tree / "envout.txt").read_text().splitlines())

    def test_8i_pass_through_and_cwd_is_the_repo_root(self):
        os.environ.update(EXPECT="rv-expect", GH_TOKEN="rv-token")
        self.setcfg(self.passing(pre="pwd > cwd.txt\necho \"$EXPECT $GH_TOKEN\" > pass.txt\necho \"$PATH\" > path.txt\n"))
        other = Path(tempfile.mkdtemp(prefix="workflow-preflight-cwd-"))
        self.addCleanup(shutil.rmtree, other, ignore_errors=True)
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(other)
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        self.assertEqual(os.path.realpath((self.tree / "cwd.txt").read_text().strip()), os.path.realpath(self.tree))
        self.assertEqual((self.tree / "pass.txt").read_text().strip(), "rv-expect rv-token")
        self.assertEqual((self.tree / "path.txt").read_text().strip(), os.environ["PATH"])

    # ---- 8j-8n
    def test_8j_recursion_stops_at_depth_one(self):
        inner = f"{sys.executable} {HERE / 'workflow_preflight.py'} lint --offline --root {self.tree}"
        self.setcfg(self.script(f"echo run >> ran.txt\nexec {inner}\n"))
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)
        self.assertIn("re-entered", out)
        self.assertEqual(self.runs(), 1, out)

    def test_8k_gate_membership_no_longer_matters(self):
        for gate in (None, "make ci", "make other"):
            with self.subTest(gate=gate):
                self.setcfg(self.passing(), gate=gate)
                rc, out = self.lint()
                self.assertEqual(rc, 0, out)
                self.assertIn("2 own SHA pin(s) into", out)

    def test_8l_calls_behaves_as_lint_in_8a_8b_8d(self):
        self.calls_wf(self.own_call(), self.own_call())
        self.setcfg(self.passing())
        rc, out = self.calls()
        self.assertEqual((rc, self.runs()), (0, 1), out)
        self.assertIn("2 own SHA pin(s) into", out)
        self.assertIn("exited 0 and examined 2 of 2 canonical own pins", out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)
        self.reset_runs()
        self.setcfg(self.failing())
        rc, out = self.calls()
        self.assertEqual((rc, self.runs()), (1, 1), out)
        self.assertEqual(len(re.findall("VERIFIER_FAILED", out)), 1, out)
        self.assertIn("    | boom: pin a.yml:7 is wrong", out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)
        self.reset_runs()
        self.calls_wf("other-org/lib/.github/workflows/x.yml@" + RV_PIN)
        rc, out = self.calls()
        self.assertEqual(self.runs(), 0, out)

    def test_8m_the_verifier_runs_once_per_process_with_many_pins(self):
        self.own_wf(n_base=6)
        self.setcfg(self.passing(6))
        rc, out = self.lint()
        self.assertEqual((rc, self.runs()), (0, 1), out)
        self.reset_runs()
        self.calls_wf(*[self.own_call()] * 6)
        rc, out = self.calls()
        self.assertEqual((rc, self.runs()), (0, 1), out)

    def shallow_pair(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c1")
        self.git("commit", "-q", "--allow-empty", "-m", "c2")
        dest = Path(tempfile.mkdtemp(prefix="workflow-preflight-clone-"))
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        for name, extra in (("shallow", ["--depth", "1"]), ("full", [])):
            self.git("clone", "-q", *extra, f"file://{self.tree}", str(dest / name), cwd=dest)
        return dest / "shallow", dest / "full"

    def lint_at(self, root):
        os.environ["GITHUB_REPOSITORY"] = ORG
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = self.m.main(["lint", "--offline", "--root", str(root)])
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue() + err.getvalue()

    HINT = "This clone is SHALLOW"

    def test_8n_the_shallow_hint(self):
        self.setcfg(self.failing())
        shallow, full = self.shallow_pair()
        rc, out = self.lint_at(shallow)
        self.assertEqual(rc, 1, out)
        self.assertIn(self.HINT, out)
        self.assertIn("fetch-depth: 0", out)
        rc, out = self.lint_at(full)
        self.assertEqual(rc, 1, out)
        self.assertNotIn(self.HINT, out)
        self.setcfg(self.passing())
        self.git("commit", "-q", "-am", "pass", "--allow-empty")
        shallow2 = Path(tempfile.mkdtemp(prefix="workflow-preflight-clone-"))
        self.addCleanup(shutil.rmtree, shallow2, ignore_errors=True)
        self.git("clone", "-q", "--depth", "1", f"file://{self.tree}", str(shallow2 / "s"), cwd=shallow2)
        rc, out = self.lint_at(shallow2 / "s")
        self.assertEqual(rc, 0, out)
        self.assertNotIn(self.HINT, out)

    def test_8n2_the_shallow_probe_ignores_a_hooks_git_environment(self):
        self.setcfg(self.failing())
        shallow, full = self.shallow_pair()
        os.environ["GIT_DIR"] = str(full / ".git")  # a FULL repository named by the hook's environment
        rc, out = self.lint_at(shallow)
        self.assertIn(self.HINT, out)
        os.environ["GIT_DIR"] = str(shallow / ".git")  # a SHALLOW one named, the fixture is full
        rc, out = self.lint_at(full)
        self.assertNotIn(self.HINT, out)
        self.assertIn("VERIFIER_FAILED", out)

    # ---- 8o canonical shape, lint
    def not_deferred(self, where, reason, count=2, deferred=2):
        self.reset_runs()
        rc, out = self.lint("--offline")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.runs(), 1, out)
        self.assertIn("NOT verified (offline)", out)
        self.assertIn(f"{where} ({reason})", out)
        self.assertIn(f"{deferred} own SHA pin(s) into", out)
        self.assertIn(f"examined {count} of {count} canonical own pins", out)
        self.reset_runs()
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertEqual(re.findall(r"TAG_SHA_MISMATCH (\S+?): ", out), [where], out)
        self.assertEqual(self.runs(), 1, out)

    def pin(self, repo=ORG, target="actions/x", ref=RV_PIN, comment="  # v1.2.3"):
        return f"      - uses: {repo}/{target}@{ref}{comment}\n"

    def test_8o_p0_control_the_canonical_pin_is_deferred(self):
        self.own_wf(extra_steps=[self.pin()])
        self.setcfg(self.passing(3))
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        self.assertIn("3 own SHA pin(s) into", out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)
        self.assertEqual(self.runs(), 1, out)

    def test_8o_p1_lowercase_owner_and_repo(self):
        self.own_wf(extra_steps=[self.pin(repo=ORG.lower())])
        self.setcfg(self.passing())
        self.not_deferred(self.at(".github/workflows/own.yml", ORG.lower()), "shape")

    def test_8o_p2_nested_action_path(self):
        self.own_wf(extra_steps=[self.pin(target="actions/x/sub")])
        self.setcfg(self.passing())
        self.not_deferred(self.at(".github/workflows/own.yml", "actions/x/sub"), "shape")

    def test_8o_p3_repo_case_differs(self):
        other = ORG.replace("reusable-workflows", "Reusable-Workflows")
        self.own_wf(extra_steps=[self.pin(repo=other)])
        self.setcfg(self.passing())
        self.not_deferred(self.at(".github/workflows/own.yml", "Reusable-Workflows"), "shape")

    def test_8o_p4_root_action(self):
        self.own_wf(extra_steps=[f"      - uses: {ORG}@{RV_PIN}  # v1.2.3\n"])
        self.setcfg(self.passing())
        self.not_deferred(self.at(".github/workflows/own.yml", f"{ORG}@"), "shape")

    def test_8o_p5_a_yaml_workflow_even_with_workflow_call(self):
        self.own_wf()
        self.own_wf(extra_steps=[], n_base=0, name="z.yaml")
        (self.tree / ".github" / "workflows" / "z.yaml").write_text(
            "on:\n  workflow_call:\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n" + self.pin(), encoding="utf-8")
        self.setcfg(self.passing())
        self.not_deferred(self.at(".github/workflows/z.yaml", ORG), "file")

    def test_8o_p6_a_workflow_without_workflow_call(self):
        self.wf("other.yml", "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n" + self.pin())
        self.setcfg(self.passing())
        self.not_deferred(self.at(".github/workflows/other.yml", ORG), "file")

    def test_8o_p7_a_yaml_target(self):
        self.own_wf(extra_jobs=self.job("k", f"{ORG}/.github/workflows/x.yaml@{RV_PIN}"))
        self.setcfg(self.passing())
        self.not_deferred(self.at(".github/workflows/own.yml", "x.yaml"), "shape")

    def test_8o_p8_a_tracked_action_file(self):
        (self.tree / ".github" / "actions" / "a").mkdir(parents=True)
        (self.tree / ".github" / "actions" / "a" / "action.yml").write_text(
            "name: a\nruns:\n  using: composite\n  steps:\n    - uses: " + f"{ORG}/actions/x@{RV_PIN}  # v1.2.3\n")
        self.git("add", "-A")
        self.setcfg(self.passing(), rw_pins={"groups": {"g": grp("file:own.yml")}})
        self.not_deferred(self.at(".github/actions/a/action.yml", ORG), "file")

    def test_8o2_p12_a_u2028_in_an_action_file_does_not_shift_its_line_numbers(self):
        (self.tree / ".github" / "actions" / "a").mkdir(parents=True)
        (self.tree / ".github" / "actions" / "a" / "action.yml").write_text(
            "name: a\n# one # two\nruns:\n  using: composite\n  steps:\n    - uses: "
            + f"{ORG}/actions/x@{RV_PIN}  # v1.2.3\n", encoding="utf-8")
        self.git("add", "-A")
        self.setcfg(self.passing(), rw_pins={"groups": {"g": grp("file:own.yml")}})
        self.not_deferred(self.at(".github/actions/a/action.yml", ORG), "file")

    def test_8o_p9_repo_written_in_another_case_than_the_pins_defers_nothing(self):
        self.setcfg(self.passing(), repo=ORG.lower())
        rc, out = self.lint("--offline")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.runs(), 0, out)
        self.assertIn("NOT verified (offline)", out)
        self.assertNotIn("own SHA pin(s) into", out)

    # ---- 8o2 line splitting
    def test_8o2_p10_a_u2028_in_a_comment_does_not_shift_the_decision(self):
        low = ORG.lower()
        extra = ["      # a\u2028# note\n", self.pin(repo=low, target="actions/y"), self.pin()]  # U+2028 ends a YAML line too
        self.own_wf(extra_steps=extra)
        self.setcfg(self.passing(3))
        where = self.at(".github/workflows/own.yml", low)
        self.not_deferred(where, "shape", count=3, deferred=3)  # two base pins and the exact one; the lowercase one is not
        self.setcfg(self.passing(4))
        rc, out = self.lint("--offline")
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)

    def test_8o2_p11_text_after_a_u2028_is_a_pin_line_of_its_own(self):
        self.own_wf(extra_steps=["      # moved\u2028      - uses: " + f"{ORG}/actions/x@{RV_PIN}  # v1.2.3\n"])
        self.setcfg(self.passing(3))
        rc, out = self.lint("--offline")
        self.assertEqual(rc, 0, out)
        self.assertIn("3 own SHA pin(s) into", out)
        self.setcfg(self.passing(2))
        rc, out = self.lint("--offline")
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)

    def test_8o2_calls_variants_of_p10_and_p11(self):
        low = ORG.lower()
        tail = "  # a\u2028# note\n" +self.job("low", self.own_call(low)) + self.job("exact", self.own_call())
        self.calls_wf(self.own_call(), self.own_call(), tail=tail)
        self.setcfg(self.passing(3))
        rc, out = self.calls()
        self.assertEqual(len(re.findall(r"TAG_SHA_MISMATCH", out)), 1, out)  # only the lowercase pin is tag-checked
        self.assertEqual(rc, 1, out)
        self.assertIn(f"{self.at('.github/workflows/c.yml', f'{low}/.github')} (shape)", out)  # its line number survives the U+2028
        self.setcfg(self.passing(4))
        rc, out = self.calls()
        self.assertIn("VERIFIER_FAILED", out)

    # ---- 8p canonical shape, calls
    def calls_row(self, *uses, files=(), canonical=2):
        self.calls_wf(self.own_call(), self.own_call(), *uses)
        for name, text in files:
            (self.tree / ".github" / "workflows" / name).write_text(text, encoding="utf-8")
        self.setcfg(self.passing(canonical))
        rc, out = self.calls()
        return rc, out

    def test_8p_p0_control_a_canonical_job_level_call_is_deferred(self):
        rc, out = self.calls_row(self.own_call(), canonical=3)  # all three calls are canonical
        self.assertEqual(rc, 0, out)
        self.assertIn("3 own SHA pin(s) into", out)
        self.assertNotIn("TAG_SHA_MISMATCH", out)

    def not_deferred_call(self, rc, out):
        self.assertEqual(rc, 1, out)
        self.assertEqual(len(re.findall("TAG_SHA_MISMATCH", out)), 1, out)
        self.assertIn("2 own SHA pin(s) into", out)
        self.assertEqual(self.runs(), 1, out)

    def test_8p_p1_lowercase(self):
        self.not_deferred_call(*self.calls_row(self.own_call(ORG.lower())))

    def test_8p_p3_repo_case_differs(self):
        self.not_deferred_call(*self.calls_row(self.own_call(ORG.replace("reusable-workflows", "Reusable-Workflows"))))

    def test_8p_p5_a_yaml_workflow(self):
        self.calls_wf(self.own_call(), self.own_call())
        (self.tree / ".github" / "workflows" / "z.yaml").write_text(
            "on:\n  workflow_call:\njobs:\n" + self.job("z", self.own_call()), encoding="utf-8")
        self.setcfg(self.passing())
        self.not_deferred_call(*self.calls())

    def test_8p_p6_a_workflow_without_workflow_call(self):
        self.calls_wf(self.own_call(), self.own_call())
        (self.tree / ".github" / "workflows" / "o.yml").write_text(
            "on: push\njobs:\n" + self.job("o", self.own_call()), encoding="utf-8")
        self.setcfg(self.passing())
        self.not_deferred_call(*self.calls())

    def test_8p_p7_a_yaml_target(self):
        self.not_deferred_call(*self.calls_row(f"{ORG}/.github/workflows/x.yaml@{RV_PIN}"))

    # ---- 8q-8w the count line
    def test_8q_count_equal_names_both_numbers(self):
        self.setcfg(self.passing(2))
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        self.assertIn("examined 2 of 2 canonical own pins", out)

    def test_8r_a_missing_count_line_is_a_finding_with_its_tail(self):
        for label, verifier, tail in (("true", "true", "    | (no output)"),
                                      ("silent script", self.script("echo run >> ran.txt\nexit 0\n", name="silent.sh"),
                                       "    | (no output)"),  # own file names: one shared name made the second overwrite the first
                                      ("chatty script", self.script("echo run >> ran.txt\necho 'all good'\n", name="chatty.sh"),
                                       "    | all good")):
            with self.subTest(verifier=label):
                self.setcfg(verifier)
                rc, out = self.lint()
                self.assertEqual(rc, 1, out)
                self.assertIn("VERIFIER_FAILED", out)
                self.assertIn("exited 0 but printed no `own-pins-examined: N` line", out)
                self.assertIn("Its last lines:", out)
                self.assertIn(tail, out)

    I_ROWS = (("I1", "-{s}\n", ""), ("I2", "{s}\n", ".IGNORE: version-sweep\n"), ("I3", "{s}\n", "MAKEFLAGS += -i\n"),
              ("I4", "{s} || true\n", ""))

    def ignored_failure_make(self, row, script):
        self.have_make()
        recipe, pre = next((r, p) for n, r, p in self.I_ROWS if n == row)
        (self.tree / "Makefile").write_text(pre + ".PHONY: version-sweep\nversion-sweep:\n\t" + recipe.format(s=script))
        self.setcfg("make version-sweep")
        env = {k: v for k, v in os.environ.items() if k not in RV_NINE}
        direct = subprocess.run(["make", "version-sweep"], cwd=self.tree, env=env, capture_output=True, text=True)
        self.assertEqual(direct.returncode, 0, direct.stdout + direct.stderr)  # make hides the script's exit 1

    def test_8r2_a_failure_make_ignores_is_still_a_finding_with_the_failure_in_the_tail(self):
        fail = self.script("echo '::error::inner pins are not true: a.yml:7'\nexit 1\n", name="inner.sh")
        for row, _, _ in self.I_ROWS:
            with self.subTest(row=row):
                self.ignored_failure_make(row, fail)
                for argv in (("--offline",), ()):
                    rc, out = self.lint(*argv)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("VERIFIER_FAILED", out)
                    self.assertIn("exited 0 but printed no `own-pins-examined: N` line", out)
                    self.assertIn("::error::inner pins are not true: a.yml:7", out)
                if row != "I4":
                    self.assertIn("Error 1 (ignored)", out)

    def test_8r2_i5_a_phony_target_without_a_rule_never_runs_the_script(self):
        self.have_make()
        (self.tree / "Makefile").write_text(".PHONY: version-sweep\n")
        self.script("echo '::error::inner pins are not true: a.yml:7'\nexit 1\n", name="inner.sh")
        self.setcfg("make version-sweep")
        env = {k: v for k, v in os.environ.items() if k not in RV_NINE}
        self.assertEqual(subprocess.run(["make", "version-sweep"], cwd=self.tree, env=env, capture_output=True).returncode, 0)
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("exited 0 but printed no `own-pins-examined: N` line", out)
        self.assertIn("Its last lines:", out)
        self.assertNotIn("::error::inner pins", out)

    def test_8r2_control_the_script_passing_under_every_ignore_form_defers(self):
        ok = self.script("echo 'own-pins-examined: 2'\nexit 0\n", name="inner.sh")
        for row, _, _ in self.I_ROWS:
            with self.subTest(row=row):
                self.ignored_failure_make(row, ok)
                rc, out = self.lint()
                self.assertEqual(rc, 0, out)
                self.assertIn("2 own SHA pin(s) into", out)

    def test_residual_8r2_a_count_printed_before_the_verdict_is_deferred_under_i1(self):
        """3.8 leaves this open: a verifier that breaks the contract (prints the line, THEN fails) under a Makefile
        that ignores errors. The row keeps the doc's claim measured; a later fix flips it."""
        self.have_make()
        bad = self.script("echo 'own-pins-examined: 2'\nexit 1\n", name="inner.sh")
        (self.tree / "Makefile").write_text(f".PHONY: version-sweep\nversion-sweep:\n\t-{bad}\n")
        self.setcfg("make version-sweep")
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        self.assertIn("2 own SHA pin(s) into", out)

    def test_8s_a_count_that_differs_is_a_finding_with_both_numbers(self):
        for printed in (1, 3):
            with self.subTest(printed=printed):
                self.setcfg(self.passing(printed, pre="echo 'marker line from the verifier'\n"))
                for argv in (("--offline",), ()):
                    rc, out = self.lint(*argv)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("VERIFIER_FAILED", out)
                    self.assertIn(f"examined {printed} own pins", out)
                    self.assertIn("this repo has 2 of the canonical shape", out)
                    self.assertIn("    | marker line from the verifier", out)

    def test_8t_the_count_line_must_be_exactly_one_whole_line(self):
        cases = (("two lines", "echo 'own-pins-examined: 2'\necho 'own-pins-examined: 2'\n", False),
                 ("trailing text", "echo 'own-pins-examined: 2 refs'\n", False),
                 ("inside a longer line", "echo 'ok own-pins-examined: 2'\n", False),
                 ("crlf", "printf 'own-pins-examined: 2\\r\\n'\n", True),
                 ("trailing blanks", "echo 'own-pins-examined: 2   '\n", True))
        for label, body, accepted in cases:
            with self.subTest(case=label):
                self.setcfg(self.script("echo run >> ran.txt\n" + body))
                rc, out = self.lint()
                if accepted:
                    self.assertEqual(rc, 0, out)
                    self.assertIn("2 own SHA pin(s) into", out)
                else:
                    self.assertEqual(rc, 1, out)
                    self.assertIn("VERIFIER_FAILED", out)
                    if label == "two lines":
                        self.assertEqual(out.count("    | own-pins-examined: 2"), 2, out)

    def test_8u_output_that_is_not_utf8_does_not_raise(self):
        self.setcfg(self.script("printf '\\377\\376 bad bytes\\n'\nexit 1\n"))
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)
        self.assertIn(" bad bytes", out)

    def test_8v_a_tool_version_mismatch_is_exit_2_and_the_verifier_is_not_run(self):
        self.setcfg(self.passing())
        cfg = json.loads((self.tree / ".workflow-preflight.json").read_text())
        cfg["tools"]["actionlint"] = "0.0.1"
        (self.tree / ".workflow-preflight.json").write_text(json.dumps(cfg))
        rc, out = self.lint()
        self.assertEqual(rc, 2, out)
        self.assertEqual(self.runs(), 0, out)

    def test_8v_a_silent_canary_is_exit_2_and_the_verifier_is_not_run(self):
        self.setcfg(self.passing())
        pins = json.loads((self.tree / ".workflow-preflight.json").read_text())["tools"]
        stub = self.stub("shellcheck", f'case "$1" in --version) echo "version: {pins["shellcheck"]}";; *) echo "[]";; esac\n')
        rc, out = self.lint("--shellcheck", stub)
        self.assertEqual(rc, 2, out)
        self.assertIn("canary", out)
        self.assertEqual(self.runs(), 0, out)

    def test_8w_the_canonical_count_includes_tag_form_pins(self):
        self.own_wf(extra_steps=[self.pin(ref="v1.2.3", comment="")])
        self.setcfg(self.passing(3))
        rc, out = self.lint()
        self.assertEqual(rc, 0, out)
        self.assertIn("2 own SHA pin(s) into", out)
        self.assertIn("examined 3 of 3 canonical own pins", out)
        self.setcfg(self.passing(2))
        rc, out = self.lint()
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFIER_FAILED", out)

    def test_8x_the_verifier_timeout_is_120_seconds(self):
        # every timeout row patches the constant down to 1 s, so only this asserts the shipped bound (spec 3.2, M18)
        self.assertEqual(load().VERIFIER_TIMEOUT, 120)


class VerifierCorpusTests(Base):
    """Spec 5.2: every measured mask of the r5/r6/r7 probes (115 Makefiles) against each make found. The corpus pins
    the exit-status half: facts of `run_verifier`, not the final verdict, except that hollow rows also assert the
    verdict (the pass-only count line of 3.2a refuses them)."""

    def makes(self):
        env = os.environ.get("PREFLIGHT_TEST_MAKES")
        cands = env.split(os.pathsep) if env else [shutil.which("make") or "", "/usr/bin/make",
                                                    str(Path.home() / ".local/bin/make"), shutil.which("gmake") or ""]
        seen, out = set(), []
        for c in cands:
            if c and os.path.exists(c) and os.path.realpath(c) not in seen:
                seen.add(os.path.realpath(c))
                v = subprocess.run([c, "--version"], capture_output=True, text=True).stdout
                gen = "3.81" if "GNU Make 3.81" in v else ("4.4.1" if "GNU Make 4" in v else None)
                if gen:
                    out.append((c, gen))
        return out

    def test_every_probe_makefile_under_every_make(self):
        src = HERE / "fixtures" / "verifier_corpus.py"
        if not src.is_file():
            self.skipTest("fixtures/ not vendored")
        spec = importlib.util.spec_from_file_location("verifier_corpus", src)
        corpus = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(corpus)
        makes = self.makes()
        self.assertTrue(makes, "no GNU make found (PREFLIGHT_TEST_MAKES)")
        self.assertEqual(len(corpus.ROWS), 115)
        examined = 0
        for mk, gen in makes:
            bindir = self.tree / f"bin-{gen}"
            bindir.mkdir(exist_ok=True)
            if not (bindir / "make").exists():
                (bindir / "make").symlink_to(mk)
            env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": os.environ["HOME"], "LC_ALL": "C"}
            for name, makefile, files, kind, direct0, gate0 in corpus.ROWS:
                with self.subTest(row=name, make=gen):
                    root = self.tree / "rows" / gen / name.replace("/", "_")
                    root.mkdir(parents=True)
                    (root / "Makefile").write_text(makefile)
                    for rel, text in files.items():
                        if text is None:
                            (root / rel).mkdir(parents=True, exist_ok=True)
                        else:
                            (root / rel).write_text(text)
                    facts = self.m.run_verifier(root, "make version-sweep", env=env)          # 1. the real verifier step
                    self.assertTrue(facts.started, name)
                    self.assertEqual(facts.exit_code == 0, direct0[gen], (name, gen, facts.exit_code, facts.output))
                    direct = subprocess.run(["make", "version-sweep"], cwd=root, env=env, capture_output=True, timeout=30)
                    self.assertEqual(direct.returncode == 0, direct0[gen], (name, gen))      # 2. independently: no rot
                    gate = subprocess.run(["sh", "-c", "make ci"], cwd=root, env=env, capture_output=True, timeout=30)
                    self.assertEqual(gate.returncode == 0, gate0[gen], (name, gen))          # 3. the gate mask is still real
                    if kind == "hollow":                                                     # 4. exit status alone is hollow
                        if direct0[gen]:  # on a make that does not honour the mask (3.81 for N1, N4) the verifier fails by itself
                            self.assertEqual(facts.exit_code, 0, name)
                        verdict = self.m.verifier_verdict(facts, 2)
                        self.assertTrue(verdict and verdict.startswith("VERIFIER_FAILED"), (name, verdict))
                    examined += 1
        print(f"examined {len(corpus.ROWS)} rows x {len(makes)} makes ({examined} row-runs)")
        self.assertGreater(examined, 0)


# A `git` that logs every call, and refuses (exit 128) a network verb that has no file:// argument; anything else runs the
# real git. Used by H1 (a whole-suite run) and by the part-2 reader tests, which count git operations from its log.
GIT_SHIM = r'''#!/bin/sh
printf '%s\n' "$*" >> "$SHIM_GIT_LOG"
if [ -n "$SHIM_ENV_LOG" ]; then
  { echo "== $*"; env | LC_ALL=C sort; } >> "$SHIM_ENV_LOG"
fi
# SHIM_LOCK_PATH: log "yes|no <args>" to SHIM_LOCK_LOG, whether this git was handed a descriptor of that (lock) file
if [ -n "$SHIM_LOCK_PATH" ]; then
  held=no
  ino=$(ls -i "$SHIM_LOCK_PATH" | awk '{print $1}')  # `-ef` does not see through /dev/fd on macOS: compare inodes
  # -L: on Linux /dev/fd/N is a symlink and plain `ls -i` gives the link's own inode (never a match); macOS is unchanged
  for f in /dev/fd/*; do [ "$(ls -iL "$f" 2>/dev/null | awk '{print $1}')" = "$ino" ] && held=yes; done
  printf '%s %s\n' "$held" "$*" >> "$SHIM_LOCK_LOG"
fi
verb=; skip=; dir=.; remote_net=; seen_url=
for a in "$@"; do
  if [ -n "$skip" ]; then [ "$skip" = C ] && dir=$a; skip=; continue; fi
  if [ -z "$verb" ]; then
    case "$a" in -C) skip=C; continue;; -c|--git-dir|--work-tree|--namespace|--exec-path) skip=x; continue;; -*) continue;; esac
    verb=$a; continue
  fi
  case "$a" in -*) continue;; esac
  # a remote is network unless its URL is a local path or file://: an argument with :// is a URL, any other one may be a remote name
  case "$a" in *://*) u=$a;; *) u=$("$SHIM_REAL_GIT" -C "$dir" config --get "remote.$a.url" 2>/dev/null);; esac
  [ -z "$u" ] && continue
  seen_url=1
  case "$u" in file://*|/*|./*|../*) ;; *) remote_net=1;; esac
done
if [ -z "$seen_url" ]; then  # no remote named: git's default remote
  u=$("$SHIM_REAL_GIT" -C "$dir" config --get remote.origin.url 2>/dev/null)
  case "$u" in ""|file://*|/*|./*|../*) ;; *) remote_net=1;; esac
fi
net=
case "$verb" in ls-remote|fetch|clone|pull|push|submodule) net=1;; esac
case " $* " in *" remote update "*) net=1;; esac
if [ -n "$net" ]; then
  printf '%s\n' "$*" >> "$SHIM_NET_LOG"
  if [ -n "$remote_net" ]; then
    echo "git shim: refused a network verb whose remote is not a local path or file://: $*" >&2
    printf '%s\n' "$*" >> "$SHIM_REFUSED_LOG"
    exit 128
  fi
  # SHIM_NET_FAIL (set, even empty): fail every network verb (or only SHIM_NET_FAIL_VERB) with that text on stderr
  if [ -n "${SHIM_NET_FAIL+x}" ] && { [ -z "$SHIM_NET_FAIL_VERB" ] || [ "$verb" = "$SHIM_NET_FAIL_VERB" ]; }; then
    [ -n "$SHIM_NET_FAIL" ] && printf '%s\n' "$SHIM_NET_FAIL" >&2
    exit 128
  fi
  # SHIM_FETCH_NOOP_ONCE=<marker file>: the first fetch does nothing and exits 0 (objects stay missing); later ones run
  if [ -n "$SHIM_FETCH_NOOP_ONCE" ] && [ "$verb" = fetch ] && [ ! -e "$SHIM_FETCH_NOOP_ONCE" ]; then
    : > "$SHIM_FETCH_NOOP_ONCE"
    exit 0
  fi
  # SHIM_SLEEP: a network verb that never answers; it logs its pid, and logs TERM when it is sent
  if [ -n "$SHIM_SLEEP" ]; then
    printf '%s\n' "$$" >> "$SHIM_SLEEP_PIDS"
    trap 'echo TERM >> "$SHIM_SLEEP_LOG"; exit 143' TERM
    sleep 60 &
    wait $!
    exit 128
  fi
fi
exec "$SHIM_REAL_GIT" "$@"
'''
GH_SHIM = '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$SHIM_GH_LOG"\necho "gh shim: no gh in a test" >&2\nexit 1\n'


def install_shims(dirpath):
    """Write the git and gh shims into dirpath; return (env additions, logs dict). The real git is looked up first."""
    d = Path(dirpath)
    d.mkdir(parents=True, exist_ok=True)
    real = os.environ.get("SHIM_REAL_GIT") or shutil.which("git")  # inside H1, the real git, not H1's shim
    for name, body in (("git", GIT_SHIM), ("gh", GH_SHIM)):
        (d / name).write_text(body)
        (d / name).chmod(0o755)
    logs = {k: d / f"{k}.log" for k in ("git", "net", "refused", "gh", "env")}
    for p in logs.values():
        p.write_text("")
    env = {"PATH": f"{d}{os.pathsep}{os.environ.get('PATH', '')}", "SHIM_REAL_GIT": real,
           "SHIM_GIT_LOG": str(logs["git"]), "SHIM_NET_LOG": str(logs["net"]), "SHIM_REFUSED_LOG": str(logs["refused"]),
           "SHIM_GH_LOG": str(logs["gh"]), "WORKFLOW_PREFLIGHT_GH": str(d / "gh")}
    return env, logs


@unittest.skipUnless((HERE / "vendor.sh").is_file(),
                     "SKIPPED: vendor.sh is not beside this test (a vendored copy); "
                     "the whole-suite network check runs only from the canonical skill checkout")
@unittest.skipIf(os.environ.get("WORKFLOW_PREFLIGHT_H1_INNER"), "the inner run of the whole-suite network check")
class HermeticSuiteTests(unittest.TestCase):
    def test_suite_makes_no_network_attempt(self):
        """H1: the suite, run once more in a subprocess behind a git shim and a gh shim, makes no network attempt: the
        shim log holds no refused network verb and the gh log is empty. A failed ls-remote in the tag-comment check is
        only a WARNING, so a leaking test would still pass; the log catches the attempt itself."""
        work = Path(tempfile.mkdtemp(prefix="workflow-preflight-h1-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        env_add, logs = install_shims(work / "shims")
        env = dict(os.environ, **env_add, WORKFLOW_PREFLIGHT_H1_INNER="1", TMPDIR=str(work))
        p = subprocess.run([sys.executable, str(Path(__file__).resolve())], capture_output=True, text=True, env=env)
        refused = [ln for ln in logs["refused"].read_text().splitlines() if ln]
        gh_used = [ln for ln in logs["gh"].read_text().splitlines() if ln]
        self.assertEqual(refused, [], f"the suite tried the network through git ({len(refused)} refused lines)")
        self.assertEqual(gh_used, [], "the suite ran gh")
        # The inner suite must have RUN to its end, and green: a test that fails only behind the shims leaks somewhere.
        self.assertRegex(p.stderr, r"Ran \d+ tests", p.stderr[-3000:])
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])


# ---------------------------------------------------------------- calls by default (plan 2026-12-13, W2 part 2)
# Red tests first: each installs gh-path stubs that RECORD and answer "cannot" (or a contract where it needs one), sets
# CALLEE_BASE_URL by plain assignment, and counts git operations from the PATH shim's log, never by wrapping a function
# that does not exist yet, so on a tool without the reader it fails on its own assertion.

DRIVER = '''import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("workflow_preflight", os.environ["DRIVER_TOOL"])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
for k, v in json.loads(os.environ.get("DRIVER_SET", "{}")).items():
    setattr(m, k, v)
sys.exit(m.main(sys.argv[1:]))
'''
CALLEE_NEWREQ = CALLEE.replace("retries: {type: number, required: false}",
                               "retries: {type: number, required: false}\n      newreq: {type: string, required: true}")
LAPTOP_FIX = "fix: check the network (git must reach https://github.com); for a private callee: gh auth status"


def gitlines(path, verb):
    return [ln for ln in Path(path).read_text().splitlines() if re.search(rf"(^|\s){verb}(\s|$)", ln)]


class PinsMixin:
    def pins(self):
        return {"actionlint": tool_version("actionlint", "-version"),
                "shellcheck": tool_version("shellcheck", "--version", "version")}

    def jobs(self, *refs, repo=ORG, with_=None, secrets=None):
        """One c.yml with one remote call per ref; `with_`/`secrets` apply to every call (defaults pass the CALLEE contract)."""
        w = with_ if with_ is not None else {"env_name": "s"}
        s = secrets if secrets is not None else {"TOKEN": "x"}
        text = "on: workflow_dispatch\njobs:\n"
        for i, ref in enumerate(refs):
            text += f"  j{i}:\n    uses: {repo}/.github/workflows/x.yml@{ref}\n"
            if w:
                text += "    with:\n" + "".join(f"      {k}: {v}\n" for k, v in w.items())
            if s == "inherit":
                text += "    secrets: inherit\n"
            elif s:
                text += "    secrets:\n" + "".join(f"      {k}: {v}\n" for k, v in s.items())
        self.wf("c.yml", text)

    def lint_fixture(self, *refs, **kw):
        self.wf("ci.yml", CI_GOOD)
        self.jobs(*refs, **kw)
        self.cfg(tools=self.pins())

    def install_shims(self):
        self.aux = Path(tempfile.mkdtemp(prefix="workflow-preflight-aux-"))
        self.addCleanup(shutil.rmtree, self.aux, ignore_errors=True)
        env_add, self.logs = install_shims(self.aux / "shims")
        os.environ.update(env_add)  # Base restores os.environ after each test

    def net(self, verb):
        return len(gitlines(self.logs["net"], verb))


class LintCallsStageTests(PinsMixin, CallsTests):
    """`lint` runs the calls stage; the per-context rule of plan 5.2; one read per repo (T1-T8, T10, T18)."""

    def setUp(self):
        super().setUp()
        self.install_shims()
        self.m.CALLEE_BASE_URL = "file://" + str(self.aux / "nowhere")  # a source that is not there: "cannot connect"
        # CallsTests keeps its "gh cannot answer" switch in `self.fail`, which hides TestCase.fail: a failed assertion
        # would then ERROR instead of FAIL. Here the switch is `self.cannot`; a test that still sets `self.fail` works.
        del self.fail
        self.cannot = None

        def resolve(gh, repo, ref):
            self.resolved.append((repo, ref))
            down = self.__dict__.get("fail") or self.cannot
            if down:
                raise self.m.CalleeUnavailable(*down)
            if re.fullmatch(r"[0-9a-f]{40}", ref):
                return ref
            if ref not in self.remote:
                raise self.m.CalleeUnavailable("bad_ref", f"{ref} does not exist in {repo}")
            return self.remote[ref]
        self.m.resolve_ref = resolve

    def unreachable(self):
        self.cannot = ("cannot", "no route to github.com")

    def test_calls_output_is_unchanged(self):
        """G1 (guard, green before and after): `calls` on a clean fixture prints exactly this, byte for byte."""
        self.caller(secrets={"TOKEN": "${{ secrets.T }}"})
        rc, out = self.calls()
        self.assertEqual((rc, out), (0, "examined 1 calls (1 remote checked, 0 local left to actionlint), 1 callee contracts\n"
                                        "ok: 0 finding(s), 0 warning(s)\n"))

    def test_lint_runs_calls_stage(self):
        self.lint_fixture("v1.2.3")
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertEqual(out.count("examined 1 calls (1 remote checked"), 1, out)
        self.assertEqual(rc, 0, out)

    def test_lint_fails_on_remote_unknown_input(self):
        self.lint_fixture("v1.2.3", with_={"env_name": "s", "bogus": "1"})
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertIn("UNKNOWN_INPUT", out)
        self.assertEqual(rc, 1, out)

    def test_lint_zero_calls_no_network(self):
        self.wf("ci.yml", CI_GOOD)
        self.cfg(tools=self.pins())
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertIn("examined 0 calls", out)
        self.assertEqual(rc, 0, out)
        self.assertEqual((self.resolved, self.fetched, self.net("ls-remote"), self.net("fetch")), ([], [], 0, 0))

    def test_cannot_verify_laptop_message(self):
        self.caller(secrets={"TOKEN": "x"})
        self.unreachable()
        rc, out = self.calls()
        self.assertIn("calls: 1 of 1 remote call(s) could not be verified: ", out)
        self.assertIn("  " + LAPTOP_FIX, out)
        self.assertIn("  by hand, to see what can be checked without the network: workflow_preflight.py lint --offline", out)
        self.assertIn("  there is no bypass: this push waits until GitHub can be read", out)
        self.assertEqual(rc, 2, out)
        self.assertNotIn("not a skip", out)

    def test_cannot_verify_ci_message(self):
        self.caller(secrets={"TOKEN": "x"})
        self.unreachable()
        for only in ("GITHUB_ACTIONS", "CI"):
            with self.subTest(only=only), unittest.mock.patch.dict(os.environ, {only: "true"}):
                rc, out = self.calls()
                self.assertIn("calls: 1 of 1 remote call(s) could not be verified in CI (", out)
                self.assertIn("This is a failure, not a skip.", out)
                self.assertEqual(rc, 2, out)

    def test_offline_refused_in_ci(self):
        self.wf("ci.yml", CI_GOOD)  # no remote call: nothing but the refusal can fail these runs
        self.cfg(tools=self.pins())
        with unittest.mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            for argv in (("lint", "--offline"), ("calls", "--offline")):
                with self.subTest(argv=argv):
                    rc, out = self.run_cli(*argv, "--repo", "my-org/r")
                    self.assertEqual(rc, 2, out)
                    self.assertIn("error: --offline is not allowed in CI", out)

    def test_offline_by_hand(self):
        self.lint_fixture("v1.2.3", "v1.2.4")
        rc, out = self.run_cli("lint", "--offline", "--repo", "my-org/r")
        self.assertEqual(out.count("WARNING: call NOT verified (offline) "), 2, out)
        self.assertIn("calls: 2 of 2 remote call(s) NOT verified (offline)", out)
        self.assertEqual(rc, 0, out)
        self.assertEqual((self.resolved, self.fetched, self.net("ls-remote"), self.net("fetch")), ([], [], 0, 0))

    def test_unreachable_repo_asked_once(self):
        self.unreachable()
        self.jobs("v1.2.1", "v1.2.2", "v1.2.3", "v1.2.4", "v1.2.5")
        rc, out = self.calls()
        self.assertEqual(rc, 2, out)
        self.assertEqual(sum(1 for ln in out.splitlines() if ln.startswith("CANNOT-VERIFY c.yml:")), 5, out)
        attempts = len(self.resolved) + self.net("ls-remote")
        self.assertEqual(attempts, 1, f"{attempts} attempt(s) to read one repo, expected 1 (resolve_ref {len(self.resolved)}, ls-remote {self.net('ls-remote')})")

    def test_ci_unreachable_tag_comment_fails(self):
        self.m.remote_tag_sha = self.real_net["remote_tag_sha"]  # the real ls-remote, refused by the shim (no file:// argument)
        self.caller(ref="e" * 40 + "  # v1.2.3", secrets={"TOKEN": "x"})
        rc, out = self.calls()
        self.assertIn("tag/SHA NOT verified (offline)", out)  # laptop: a WARNING, exit unchanged
        self.assertEqual(rc, 0, out)
        shutil.rmtree(self.tree / ".scratch", ignore_errors=True)
        with unittest.mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            rc, out = self.calls()
        self.assertEqual(rc, 2, out)


class BaseGuardTests(Base):
    def test_remote_tag_sha_is_guarded_by_default(self):
        """H1 no longer reaches remote_tag_sha through lint, so the Base default is pinned here."""
        self.assertRaisesRegex(AssertionError, "unexpected network use", self.m.remote_tag_sha, "v1.2.3")
        self.assertEqual(self.net_used, ["remote_tag_sha"])
        self.net_used.clear()  # the guard fired as intended; the cleanup check must not count it


class ReaderBase(PinsMixin, Base):
    """A callee served from a local `file://` bare repo (CALLEE_BASE_URL), git and gh shims on PATH, and gh-path stubs
    that record every use. gh_mode: "cannot" (every gh read fails) or "contract" (the gh stubs know the source)."""

    def setUp(self):
        super().setUp()
        self.install_shims()
        self.real_git = os.environ["SHIM_REAL_GIT"]
        self.src = self.aux / "src"
        self.m.CALLEE_BASE_URL = "file://" + str(self.src)
        if self.real_net["read_callees"] is not None:
            self.m.read_callees = self.real_net["read_callees"]
            self.m.read_org_tags = self.real_net["read_org_tags"]
        self.gh_uses, self.tag_uses, self.gh_mode = [], [], "cannot"
        self.tags, self.blobs, self.n = {}, {}, 0

        def resolve(gh, repo, ref):
            self.gh_uses.append(("resolve_ref", repo, ref))
            if self.gh_mode == "contract":
                if re.fullmatch(r"[0-9a-f]{40}", ref):
                    return ref
                if (repo, ref) in self.tags:
                    return self.tags[(repo, ref)]
                raise self.m.CalleeUnavailable("bad_ref", f"{ref} does not exist in {repo}")
            raise self.m.CalleeUnavailable("cannot", "test: gh cannot answer")

        def fetch(gh, repo, path, sha):
            self.gh_uses.append(("fetch_callee_text", repo, path, sha))
            if self.gh_mode == "contract" and path in self.blobs.get((repo, sha), {}):
                return self.blobs[(repo, sha)][path]
            raise self.m.CalleeUnavailable("cannot", "test: gh cannot answer")

        def tagsha(tag):
            self.tag_uses.append(tag)
            raise self.m.NetworkUnavailable("test: cannot")
        self.m.resolve_ref, self.m.fetch_callee_text, self.m.remote_tag_sha = resolve, fetch, tagsha

    def git(self, *a, cwd=None, check=True):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "SHIM_"))}
        env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        p = subprocess.run([self.real_git, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                            "-c", "tag.gpgsign=false", *a], cwd=cwd, capture_output=True, text=True, env=env)
        if check and p.returncode:
            raise AssertionError(f"git {a}: {p.stderr}")
        return p.stdout.strip()

    def commit(self, files=None, tag=None, repo=ORG):
        """A new commit (always a new sha) in the source repo `repo`, pushed to its bare repo; returns the sha."""
        bare, work = self.src / repo, self.aux / "work" / repo.replace("/", "__")
        if not bare.exists():
            bare.parent.mkdir(parents=True, exist_ok=True)
            self.git("init", "-q", "--bare", str(bare))
            work.mkdir(parents=True)
            self.git("init", "-q", cwd=work)
        files = {".github/workflows/x.yml": CALLEE} if files is None else files
        self.n += 1
        files = dict(files, **{"n.txt": str(self.n)})
        for rel, text in files.items():
            (work / rel).parent.mkdir(parents=True, exist_ok=True)
            (work / rel).write_text(text)
        self.git("add", "-A", cwd=work)
        self.git("commit", "-q", "-m", f"c{self.n}", cwd=work)
        sha = self.git("rev-parse", "HEAD", cwd=work)
        if tag:
            self.git("tag", "-f", "-a", "-m", tag, tag, cwd=work)
            self.tags[(repo, tag)] = sha
        self.git("push", "-q", "-f", str(bare), "HEAD:refs/heads/main", "+refs/tags/*:refs/tags/*", cwd=work)
        self.blobs[(repo, sha)] = dict(files)
        return sha

    def run_calls(self, *extra):
        return self.run_cli("calls", "--repo", "my-org/r", *extra)

    def store(self):
        return self.tree / ".scratch" / "workflow-preflight" / "git"

    def clear_logs(self):
        for k in ("git", "net", "refused", "gh"):
            self.logs[k].write_text("")


class GitReaderTests(ReaderBase):
    """The git reader (plan 5.3): one ls-remote and one fetch per callee repo, no gh, a store that survives (T12-T25)."""

    def test_public_callee_needs_no_gh(self):
        self.commit(tag="v1.2.3")
        self.jobs("v1.2.3")
        rc, out = self.run_calls()
        self.assertEqual(self.gh_uses, [], f"{len(self.gh_uses)} gh use(s), expected 0")
        self.assertEqual(rc, 0, out)
        self.assertIn("examined 1 calls (1 remote checked", out)

    def test_one_ls_remote_and_one_fetch_per_repo(self):
        for t in ("v1.0.0", "v1.1.0", "v1.2.0"):
            self.commit(tag=t)
        s1, s2 = self.commit(), self.commit()
        self.jobs("v1.0.0", "v1.1.0", "v1.2.0", s1, s2)
        self.run_calls()
        self.assertEqual((self.net("ls-remote"), self.net("fetch")), (1, 1), "ls-remote / fetch lines, first run")
        self.clear_logs()
        self.run_calls()
        self.assertEqual((self.net("ls-remote"), self.net("fetch")), (1, 0), "ls-remote / fetch lines, second run")

    def test_missing_tag_and_missing_sha_are_bad_ref(self):
        self.commit(tag="v1.2.3")
        with self.subTest("a tag the repo does not have"):
            self.jobs("v9.9.9")
            rc, out = self.run_calls()
            self.assertIn("BAD_REF", out)
            self.assertNotIn("CANNOT-VERIFY", out)
            self.assertEqual(rc, 1, out)
        with self.subTest("one run: two good new commits among two the source lacks"):
            a, b = self.commit(), self.commit()
            self.jobs(a, "b" * 40, b, "d" * 40)
            self.wf("c.yml", (self.tree / ".github/workflows/c.yml").read_text().replace(
                f"@{a}\n    with:\n      env_name: s", f"@{a}\n    with:\n      env_name: s\n      bogus: 1", 1))
            rc, out = self.run_calls()
            self.assertEqual(out.count("BAD_REF"), 2, out)
            self.assertEqual(out.count("UNKNOWN_INPUT"), 1, out)  # the good commits were checked, a finding in one is reported
            self.assertNotIn("CANNOT-VERIFY", out)
            self.assertEqual(rc, 1, out)

    def test_refused_repo_falls_back_to_gh(self):
        sha = self.commit(tag="v1.2.3")
        self.gh_mode = "contract"
        os.environ["SHIM_NET_FAIL"] = "fatal: Authentication failed for 'https://github.com/x/y/'"
        self.jobs("v1.2.3")
        rc, out = self.run_calls()
        self.assertEqual(self.net("ls-remote"), 1, "the reader asks first: one ls-remote line")
        self.assertTrue(self.gh_uses, "the gh stub was not asked")
        self.assertEqual(rc, 0, out)

    def test_moved_tag_is_seen_next_run(self):
        self.gh_mode = "contract"
        self.commit(tag="v1.2.3")
        self.jobs("v1.2.3")
        rc, out = self.run_calls()
        self.assertEqual(self.gh_uses, [], f"{len(self.gh_uses)} gh use(s) for a public callee, expected 0")
        self.assertEqual(rc, 0, out)
        self.commit(files={".github/workflows/x.yml": CALLEE_NEWREQ}, tag="v1.2.3")
        self.clear_logs()
        rc, out = self.run_calls()
        self.assertEqual(self.net("ls-remote"), 1, "the tag is asked for again on every run")
        self.assertIn("MISSING_INPUT", out)
        self.assertIn("newreq", out)
        self.assertEqual(rc, 1, out)

    def test_hook_variables_do_not_redirect_the_fetch(self):
        self.git("init", "-q", cwd=self.tree)
        (self.tree / "README").write_text("consumer\n")
        self.git("add", "-A", cwd=self.tree)
        self.git("commit", "-q", "-m", "consumer", cwd=self.tree)
        before = self.git("count-objects", "-v", cwd=self.tree)
        sha = self.commit()
        self.jobs(sha)
        with unittest.mock.patch.dict(os.environ, {"GIT_DIR": str(self.tree / ".git"), "GIT_INDEX_FILE": str(self.tree / ".git" / "index"),
                                                    "GIT_OBJECT_DIRECTORY": str(self.tree / ".git" / "objects")}):
            self.run_calls()
        self.assertTrue(self.store().is_dir(), "no store under .scratch/workflow-preflight/git")
        self.assertEqual(self.git("--git-dir", str(self.store()), "cat-file", "-t", sha), "commit")
        self.assertEqual(self.git("count-objects", "-v", cwd=self.tree), before, "the consumer repo's objects changed")

    def test_fetch_that_leaves_the_commit_unreadable_is_repeated_once(self):
        """5.3: a commit the store cannot read after a fetch that exited 0 is fetched again, once: exit 0, two fetches."""
        sha = self.commit()
        self.jobs(sha)
        os.environ["SHIM_FETCH_NOOP_ONCE"] = str(self.aux / "noop-once")
        rc, out = self.run_calls()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("CANNOT-VERIFY", out)
        self.assertEqual(self.net("fetch"), 2, "the first fetch did nothing; the second must bring the commit")
        self.assertEqual(self.git("--git-dir", str(self.store()), "cat-file", "-t", sha), "commit")

    def test_stale_lock_file_is_swept_before_the_fetch(self):
        """5.3: stale *.lock files are deleted under the store lock BEFORE the fetch: one fetch, no failed fetch and rebuild."""
        a = self.commit()
        self.jobs(a)
        self.run_calls()
        b = self.commit()
        self.jobs(b)
        (self.store() / "shallow.lock").write_text("")
        self.clear_logs()
        rc, out = self.run_calls()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.net("fetch"), 1, "a stale shallow.lock cost a failed fetch and a store rebuild")
        self.assertEqual(self.git("--git-dir", str(self.store()), "cat-file", "-t", a), "commit", "the store was rebuilt")

    def test_store_lock_descriptor_reaches_every_git_under_the_lock(self):
        """5.3 rule 2: every reader git run under the store lock (rev-parse, cat-file, fetch) is handed the lock descriptor,
        so the lock outlives a killed reader while any of them lives. Only the first cat-file, run before the lock is
        taken, is without it."""
        a = self.commit()
        self.jobs(a)
        self.run_calls()
        b = self.commit()
        self.jobs(b)
        lock_log = self.aux / "lock.log"
        lock_log.write_text("")
        os.environ.update(SHIM_LOCK_PATH=str(self.tree / ".scratch" / "workflow-preflight" / "git.lock"), SHIM_LOCK_LOG=str(lock_log))
        rc, out = self.run_calls()
        self.assertEqual(rc, 0, out)
        rows = [ln.split(" ", 1) for ln in lock_log.read_text().splitlines() if "--git-dir" in ln]
        checks = [held for held, ln in rows if "cat-file --batch-check" in ln]
        self.assertGreaterEqual(len(checks), 2, rows)
        self.assertEqual(checks[0], "no", "the cat-file before the lock is taken has no lock to hold")
        self.assertEqual(checks[1:], ["yes"] * (len(checks) - 1), rows)
        for verb in ("rev-parse", " fetch "):
            held = [h for h, ln in rows if verb in ln]
            self.assertTrue(held, f"no {verb.strip()} in the log: {rows}")
            self.assertEqual(held, ["yes"] * len(held), f"`git {verb.strip()}` was not given the lock descriptor")

    def test_lock_descriptor_reaches_the_fetch_git(self):
        """5.3 rule 2: SIGKILL the reader while its fetch runs; the store lock stays held while that git lives."""
        sha = self.commit()
        self.jobs(sha)  # a plain SHA pin: no ls-remote, so the first network verb is the fetch, under the store lock
        self.sleeper()
        argv, env = self.driver({"READER_TIMEOUT": 30})
        p = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            self.assertTrue(self.started(), "the reader never started a git")
            p.kill()
            p.wait(timeout=10)
            with open(self.tree / ".scratch" / "workflow-preflight" / "git.lock", "w") as lf:
                with self.assertRaises(OSError, msg="the store lock was free while the reader's git still lived"):
                    fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            if p.poll() is None:
                p.kill()
            p.communicate()
            for q in (self.aux / "pids").read_text().split():
                with contextlib.suppress(OSError):
                    os.killpg(int(q), signal.SIGKILL)
                with contextlib.suppress(OSError):
                    os.kill(int(q), signal.SIGKILL)

    def test_reader_environment(self):
        os.environ.update(GH_TOKEN="t1", GITHUB_TOKEN="t2", SSH_AUTH_SOCK="/nonexistent/agent")
        os.environ["SHIM_ENV_LOG"] = str(self.logs["env"])
        sha = self.commit(tag="v1.2.3")
        self.jobs("v1.2.3", sha)
        self.run_calls()
        blocks = [b for b in self.logs["env"].read_text().split("== ")[1:] if re.match(r"(.* )?(ls-remote|fetch)( |$)", b.split("\n", 1)[0])]
        self.assertTrue(blocks, "no reader git call in the shim log")
        for b in blocks:
            head, env = b.split("\n", 1)
            for want in ("GIT_TERMINAL_PROMPT=0", "LC_ALL=C", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"):
                self.assertIn("\n" + want + "\n", "\n" + env, f"{want} missing for `git {head}`")
            for want in ("GIT_ASKPASS=", "SSH_ASKPASS="):
                self.assertRegex(env, rf"(?m)^{want}.+$")
            for gone in ("GH_TOKEN", "GITHUB_TOKEN", "SSH_AUTH_SOCK"):
                self.assertNotRegex(env, rf"(?m)^{gone}=", f"{gone} reached `git {head}`")
            self.assertIn("gc.auto=0", head)
            self.assertIn("maintenance.auto=false", head)

    def driver(self, sets=None):
        d = self.aux / "driver.py"
        d.write_text(DRIVER)
        # The driver is a fresh interpreter, so this test module's patch of CALLEE_BASE_URL does not reach it: pass it in.
        env = dict(os.environ, DRIVER_TOOL=str(HERE / "workflow_preflight.py"), DRIVER_SET=json.dumps(dict(sets or {}, CALLEE_BASE_URL=self.m.CALLEE_BASE_URL)))
        return [sys.executable, str(d), "calls", "--root", str(self.tree), "--repo", "my-org/r"], env

    def sleeper(self):
        os.environ.update(SHIM_SLEEP="1", SHIM_SLEEP_PIDS=str(self.aux / "pids"), SHIM_SLEEP_LOG=str(self.aux / "sleep.log"))
        (self.aux / "pids").write_text("")
        (self.aux / "sleep.log").write_text("")

    def started(self, secs=8.0):
        end = time.time() + secs
        while time.time() < end:
            if (self.aux / "pids").read_text().split():
                return True
            time.sleep(0.1)
        return False

    def gone(self, pids, secs=3.0):
        end = time.time() + secs
        while time.time() < end:
            if not any(rv_alive(p) for p in pids):
                return True
            time.sleep(0.1)
        return False

    def test_reader_timeout_sends_term_and_is_unreachable(self):
        self.commit(tag="v1.2.3")
        self.jobs("v1.2.3")
        self.sleeper()
        argv, env = self.driver({"READER_TIMEOUT": 1, "STORE_LOCK_WAIT": 5})  # READER_TIMEOUT: the per-operation timeout, seconds
        p = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=40)
        self.assertIn("TERM", (self.aux / "sleep.log").read_text(), "the reader never sent SIGTERM to the hung git")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("CANNOT-VERIFY", p.stdout)

    def test_reader_signals_leave_no_git_and_no_lock(self):
        self.commit(tag="v1.2.3")
        self.jobs("v1.2.3")
        for sig, ok in ((signal.SIGINT, (-2, 130)), (signal.SIGTERM, (143,)), (signal.SIGHUP, (129,))):
            with self.subTest(sig=sig.name):
                self.sleeper()
                argv, env = self.driver({"READER_TIMEOUT": 30})
                # A suite run in the background (heavy, CI) inherits SIGINT as ignored, and the tool keeps an inherited
                # ignored SIGINT on purpose; this test is about a Ctrl-C in a terminal, so the child starts with it live.
                p = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                                     preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
                try:
                    self.assertTrue(self.started(), "the reader never started a git")
                    pids = [int(x) for x in (self.aux / "pids").read_text().split()]
                    p.send_signal(sig)
                    try:
                        rc = p.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        self.fail(f"the reader did not end after {sig.name}")
                    self.assertIn(rc, ok, f"{sig.name}: ended with {rc}")
                    self.assertTrue(self.gone(pids), f"{sig.name}: the git it started is still alive")
                    self.assertEqual(list(self.store().glob("**/*.lock")) if self.store().exists() else [], [], "a git lock file was left")
                finally:
                    if p.poll() is None:
                        p.kill()
                    p.communicate()
                    for q in (self.aux / "pids").read_text().split():
                        with contextlib.suppress(OSError):
                            os.kill(int(q), signal.SIGKILL)

    def test_classify_git_failure(self):
        sha = self.commit()
        rows = (  # (stderr of the failed git, verb it fails on, "gh asked" | "cannot" | "bad_ref")
            ("fatal: Authentication failed for 'https://github.com/x/y/'", "", "gh"),  # guard: green today
            ("fatal: could not read Username for 'https://github.com': terminal prompts disabled", "", "gh"),  # guard
            ("fatal: unable to access 'https://github.com/x/y/': Could not resolve host: github.com", "", "cannot"),
            ("", "", "cannot"),
            ("fatal: Unable to connect to github.com:", "", "cannot"),
            (f"fatal: remote error: upload-pack: not our ref {sha}", "fetch", "bad_ref"))
        for msg, verb, want in rows:
            with self.subTest(msg=msg[:50], want=want):
                self.gh_uses.clear()
                shutil.rmtree(self.tree / ".scratch", ignore_errors=True)
                os.environ["SHIM_NET_FAIL"], os.environ["SHIM_NET_FAIL_VERB"] = msg, verb
                self.jobs(sha)
                rc, out = self.run_calls()
                if want == "gh":
                    self.assertTrue(self.gh_uses, f"a refusal must go to the gh path: {out}")
                elif want == "cannot":
                    self.assertEqual(self.gh_uses, [], f"gh asked {len(self.gh_uses)} time(s) for an unreachable network")
                    self.assertEqual(rc, 2, out)
                    self.assertIn("CANNOT-VERIFY", out)
                else:
                    self.assertIn("BAD_REF", out)
                    self.assertNotIn("CANNOT-VERIFY", out)
                    self.assertEqual(rc, 1, out)

    def test_store_lock_is_waited_for(self):
        import fcntl
        sha = self.commit()
        self.jobs(sha)
        lockdir = self.tree / ".scratch" / "workflow-preflight"
        lockdir.mkdir(parents=True)
        with open(lockdir / "git.lock", "w") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX)
            argv, env = self.driver({"STORE_LOCK_WAIT": 60})
            p = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                time.sleep(1)
                self.assertIsNone(p.poll(), "the run did not wait for the store lock")
                self.assertEqual(self.net("fetch"), 0, "fetched while the lock was held")
                fcntl.flock(lf, fcntl.LOCK_UN)
                out, err = p.communicate(timeout=30)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.communicate()
            self.assertEqual(p.returncode, 0, out + err)
            fcntl.flock(lf, fcntl.LOCK_EX)
            argv, env = self.driver({"STORE_LOCK_WAIT": 1})
            shutil.rmtree(self.store(), ignore_errors=True)
            p = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=30)
        self.assertIn("store lock", p.stdout)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_fetched_commit_survives_gc(self):
        sha = self.commit()
        self.jobs(sha)
        self.run_calls()
        self.assertTrue(self.store().is_dir(), "no store under .scratch/workflow-preflight/git")
        self.git("--git-dir", str(self.store()), "gc", "-q", "--prune=now")
        shutil.rmtree(self.src)
        self.clear_logs()
        rc, out = self.run_calls()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.net("ls-remote") + self.net("fetch"), 0, "network verbs on the second run")

    def test_unreadable_store_is_rebuilt(self):
        sha = self.commit()
        self.jobs(sha)
        rc, out = self.run_calls()
        self.assertTrue(self.store().is_dir(), "no store under .scratch/workflow-preflight/git")
        cases = {
            "store replaced by a plain file": lambda: (shutil.rmtree(self.store()), self.store().write_text("not a repo")),
            "pin ref deleted with its objects": lambda: (self.git("--git-dir", str(self.store()), "update-ref", "-d", f"refs/pins/{sha}"),
                                                         self.git("--git-dir", str(self.store()), "gc", "-q", "--prune=now")),
            "stale shallow.lock and config.lock": lambda: [(self.store() / n).write_text("") for n in ("shallow.lock", "config.lock")],
        }
        for name, damage in cases.items():
            with self.subTest(name):
                damage()
                rc, out = self.run_calls()
                self.assertEqual(rc, 0, out)
                self.assertNotIn("CANNOT-VERIFY", out)
        with self.subTest("a live helper holds the store lock"):
            import fcntl
            (self.store() / "shallow.lock").write_text("")
            helper = subprocess.Popen([sys.executable, "-c", "import fcntl,sys,time\nf=open(sys.argv[1],'w')\nfcntl.flock(f,fcntl.LOCK_EX)\nprint('held',flush=True)\ntime.sleep(60)",
                                       str(self.store().parent / "git.lock")], stdout=subprocess.PIPE, text=True)
            try:
                helper.stdout.readline()
                for child in (self.store() / "objects").iterdir():  # the commit is gone: a fetch is needed
                    shutil.rmtree(child, ignore_errors=True)
                self.m.STORE_LOCK_WAIT = 1
                rc, out = self.run_calls()
                self.assertIn("store lock", out)
                self.assertEqual(rc, 2, out)
                self.assertTrue((self.store() / "shallow.lock").exists(), "a lock file was deleted under a live holder")
                self.assertIsNone(helper.poll(), "the helper was killed")
            finally:
                helper.kill()
                helper.communicate()

    def own_repo_fixture(self, tag_in_tree="v6.6.0"):
        """The consumer is a clone of the org repo itself, stamped at the next version."""
        self.m.repo_slug = lambda root: ORG
        os.environ.pop("GITHUB_REPOSITORY", None)
        self.wf("stamp.yml", f"on: workflow_dispatch\nenv:\n  WORKFLOW_VERSION: {tag_in_tree}\n"
                             "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
        self.wf("x.yml", CALLEE)
        self.cfg(self_callee={"repo": ORG, "version_file": ".github/workflows/stamp.yml"})
        self.git("init", "-q", cwd=self.tree)

    def test_unpushed_own_sha_is_read_from_the_clone(self):
        self.commit()  # the source has other commits, not the clone's
        self.own_repo_fixture()
        self.git("add", "-A", cwd=self.tree)
        self.git("commit", "-q", "-m", "local only", cwd=self.tree)
        sha = self.git("rev-parse", "HEAD", cwd=self.tree)
        self.jobs(sha)
        self.clear_logs()
        rc, out = self.run_calls()
        self.assertIn("1 read from the local clone", out)
        self.assertNotIn("BAD_REF", out)
        self.assertEqual(self.net("ls-remote") + self.net("fetch"), 0, "network verbs for a commit only the clone has")
        self.assertEqual(self.gh_uses, [])
        self.assertEqual(rc, 0, out)

    def test_uncut_next_version_tag_reads_the_working_tree(self):
        self.commit(tag="v6.5.1")  # the source has no v6.6.0
        self.own_repo_fixture()
        self.jobs("v6.6.0")
        with self.subTest("tag not cut"):
            rc, out = self.run_calls()
            self.assertEqual(self.gh_uses, [], f"{len(self.gh_uses)} gh use(s), expected 0")
            self.assertIn("NEXT-VERSION self-callee", out)
            self.assertNotIn("BAD_REF", out)
            self.assertEqual(rc, 0, out)
        with self.subTest("tag cut: the tagged contract decides"):
            self.commit(files={".github/workflows/x.yml": CALLEE_NEWREQ}, tag="v6.6.0")
            self.gh_uses.clear()
            rc, out = self.run_calls()
            self.assertEqual(self.gh_uses, [], f"{len(self.gh_uses)} gh use(s), expected 0")
            self.assertIn("MISSING_INPUT", out)
            self.assertNotIn("NEXT-VERSION", out)
        with self.subTest("source unreachable"):
            shutil.rmtree(self.tree / ".scratch", ignore_errors=True)
            self.m.CALLEE_BASE_URL = "file://" + str(self.aux / "nowhere")
            rc, out = self.run_calls()
            self.assertIn("CANNOT-VERIFY", out)
            self.assertEqual(rc, 2, out)

    def test_offline_keeps_real_findings(self):
        """T8: the commits are in the local store (an online run first), then `lint --offline` keeps every real finding."""
        self.gh_mode = "contract"
        good, keyed = self.commit(tag="v1.0.1"), self.commit(files={".github/workflows/x.yml": COMPOSITE}, tag="v1.0.2")
        good, keyed = good + "  # v1.0.1", keyed + "  # v1.0.2"  # a SHA pin names its tag (else lint adds NO_TAG_COMMENT)
        self.wf("ci.yml", CI_GOOD)
        self.cfg(tools=self.pins())
        self.jobs(good)
        self.run_calls()
        self.jobs(keyed, with_={}, secrets={"APP_KEY": "${{ secrets.RELEASE_APP_KEY }}"})
        self.cfg(tools=self.pins(), app_keys={"RELEASE_APP_KEY": {"environments": ["release"]}})
        self.run_calls()
        self.cfg(tools=self.pins())
        with self.subTest("a stored contract and an undeclared input"):
            self.jobs(good, with_={"env_name": "s", "bogus": "1"})
            rc, out = self.run_cli("lint", "--offline", "--repo", "my-org/r")
            self.assertIn("UNKNOWN_INPUT", out)
            self.assertEqual(rc, 1, out)
        with self.subTest("the raw-versus-parsed self-check (duplicate job ids)"):
            job = f"    uses: {ORG}/.github/workflows/x.yml@{good}\n    with: {{env_name: s}}\n    secrets: {{TOKEN: x}}\n"
            self.wf("c.yml", f"on: workflow_dispatch\njobs:\n  a:\n{job}  a:\n{job}")
            rc, out = self.run_cli("lint", "--offline", "--repo", "my-org/r")
            self.assertIn("2 uses: lines", out)
            self.assertEqual(rc, 2, out)
        with self.subTest("caller org unknown with secrets: inherit"):
            self.m.repo_slug = lambda root: None
            self.jobs(good, with_={"env_name": "s"}, secrets="inherit")
            rc, out = self.run_cli("lint", "--offline")
            self.assertIn("caller org unknown", out)
            self.assertEqual(rc, 2, out)
        with self.subTest("an app-key trace file that cannot be read"):
            self.cfg(tools=self.pins(), app_keys={"RELEASE_APP_KEY": {"environments": ["release"]}})
            self.jobs(keyed, with_={}, secrets={"APP_KEY": "${{ secrets.RELEASE_APP_KEY }}"})
            rc, out = self.run_cli("lint", "--offline", "--repo", "my-org/r")
            self.assertIn("CANNOT-VERIFY", out)
            self.assertEqual(rc, 2, out)


class LintTagCommentReaderTests(ReaderBase):
    """W4 critic item 1: under `lint`, the `# vX.Y.Z` comment check shares the reader's ONE ls-remote per callee repo (plan 5.3)."""

    def setUp(self):
        super().setUp()
        self.m.remote_tag_sha = self.real_net["remote_tag_sha"]  # the tool's own lookup, not the reader stub

    def lint_pins(self, tags):
        shas = [self.commit(tag=t) for t in tags]
        self.wf("ci.yml", CI_GOOD)
        text = "on: workflow_dispatch\njobs:\n"
        for i, (t, s) in enumerate(zip(tags, shas)):
            text += f"  j{i}:\n    uses: {ORG}/.github/workflows/x.yml@{s}  # {t}\n    with:\n      env_name: s\n    secrets:\n      TOKEN: x\n"
        self.wf("c.yml", text)
        self.cfg(tools=self.pins())
        return shas

    def test_lint_asks_one_ls_remote_with_the_reader_environment(self):
        os.environ.update(GH_TOKEN="t1", GITHUB_TOKEN="t2", SSH_AUTH_SOCK="/nonexistent/agent")
        os.environ["SHIM_ENV_LOG"] = str(self.logs["env"])
        self.lint_pins(["v1.0.0", "v1.1.0", "v1.2.0"])
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertEqual(self.net("ls-remote"), 1, f"ls-remote lines under lint, expected 1 for one repo\n{out}")
        blocks = [b for b in self.logs["env"].read_text().split("== ")[1:] if re.match(r"(.* )?ls-remote( |$)", b.split("\n", 1)[0])]
        self.assertTrue(blocks, "no ls-remote in the shim log")
        for b in blocks:
            env = b.split("\n", 1)[1]
            for want in ("GIT_TERMINAL_PROMPT=0", "LC_ALL=C", "GIT_CONFIG_GLOBAL=/dev/null"):
                self.assertIn("\n" + want + "\n", "\n" + env, f"{want} missing for an ls-remote")
            self.assertNotRegex(env, r"(?m)^(GH_TOKEN|GITHUB_TOKEN|SSH_AUTH_SOCK)=")
        self.assertNotIn("TAG_SHA_MISMATCH", out)
        self.assertEqual(rc, 0, out)

    def test_lint_and_its_calls_stage_share_one_ls_remote(self):
        self.lint_pins(["v1.0.0", "v1.1.0"])
        with open(self.tree / ".github/workflows/c.yml", "a") as f:
            f.write(f"  jt:\n    uses: {ORG}/.github/workflows/x.yml@v1.1.0\n    with:\n      env_name: s\n    secrets:\n      TOKEN: x\n")
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertEqual(self.net("ls-remote"), 1, out)
        self.assertEqual(rc, 0, out)

    def test_lint_comment_naming_a_tag_that_points_elsewhere_is_reported(self):
        s1, s2 = self.lint_pins(["v1.0.0", "v1.1.0"])
        self.wf("c.yml", (self.tree / ".github/workflows/c.yml").read_text().replace(f"@{s2}  # v1.1.0", f"@{s2}  # v1.0.0"))
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertEqual(out.count("TAG_SHA_MISMATCH"), 1, out)
        self.assertEqual(rc, 1, out)
        self.assertEqual(self.net("ls-remote"), 1)

    def test_lint_unreachable_comment_check_is_warning_on_laptop_exit_2_in_ci(self):
        os.environ["SHIM_NET_FAIL"] = "fatal: unable to access"
        self.lint_pins(["v1.0.0", "v1.1.0"])
        rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertIn("tag/SHA NOT verified (offline)", out)
        self.assertNotIn("CANNOT-VERIFY tag/SHA", out)
        shutil.rmtree(self.tree / ".scratch", ignore_errors=True)
        with unittest.mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            rc, out = self.run_cli("lint", "--repo", "my-org/r")
        self.assertEqual(rc, 2, out)


class GitEnvLeakFromHookTests(unittest.TestCase):
    """A pre-push hook run from a LINKED WORKTREE exports GIT_DIR=<main>/.git/worktrees/<wt>. A self-test that
    runs `git init <tmp>` with that env re-inits the worktree gitdir and writes core.bare=true into the SHARED
    main .git/config, so the main checkout stops being a work tree (reported 2026-12-14 from a consumer's
    worktree push; reproduced). Run the git-initialising tests the way a hook does and assert the sentinel
    repo is untouched."""

    TESTS = [("test_workflow_preflight.py", "SelfPinVerifierTests.test_5e_a_foreign_git_dir_in_the_environment_is_not_read"),
             ("test_command_calls.py", "Following.test_own_slug_from_origin_remote")]

    def test_hook_env_from_a_linked_worktree_leaves_the_main_repo_non_bare(self):
        root = Path(tempfile.mkdtemp(prefix="workflow-preflight-sentinel-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        clean["GIT_CONFIG_GLOBAL"] = os.devnull
        main, wt = root / "main", root / "wt"
        g = lambda *a, **kw: subprocess.run(["git", *a], check=True, capture_output=True, text=True, env=clean, **kw).stdout.strip()
        g("init", "-q", str(main))
        g("-C", str(main), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x")
        g("-C", str(main), "worktree", "add", "-q", str(wt))
        wt_gitdir = g("-C", str(wt), "rev-parse", "--absolute-git-dir")
        self.assertEqual(g("-C", str(main), "config", "core.bare"), "false")
        hook_env = dict(clean, GIT_DIR=wt_gitdir)  # what git exports to a pre-push hook in a linked worktree
        hook_env.pop("GIT_CONFIG_GLOBAL")
        here = Path(__file__).resolve().parent
        for script, test in self.TESTS:
            with self.subTest(test=test):
                r = subprocess.run([sys.executable, str(here / script), test],
                                   cwd=str(wt), env=hook_env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(g("-C", str(main), "config", "core.bare"), "false",
                                 f"{test} wrote core.bare=true into the main repo through an inherited GIT_DIR")
                self.assertEqual(subprocess.run(["git", "-C", str(main), "remote"], capture_output=True, text=True,
                                                env=clean).stdout.strip(), "",
                                 f"{test} added a remote to the main repo through an inherited GIT_DIR")


if __name__ == "__main__":
    unittest.main()
