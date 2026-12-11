#!/usr/bin/env python3
# VENDORED from claude-config skills/workflow-preflight @ e8a51c6a342e — edit canonical, not this copy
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
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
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
        self.m = load()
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


if __name__ == "__main__":
    unittest.main()
