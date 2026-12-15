#!/usr/bin/env python3
"""ci.yml and the Makefile's check lists must agree, by construction.

Local checks used to be retyped by hand and drifted from CI. The fix is one definition per
check: a make target. Every `run:` step in ci.yml must be `make <target>` (the pinned tool
installers, named `install pinned ...`, are the one named exception), every such target must be
in the Makefile's CHECKS (= PREPUSH_CHECKS + CI_ONLY_CHECKS, derived), and every CHECK must be
called by ci.yml. The pre-push hook runs `make prepush` (PREPUSH_CHECKS then LOCAL_CHECKS) and
nothing it reaches may run a suite; the suites run in GitHub CI.

This file does not assert anything about `tag-gate`: another file owns that, so the tag gate
can be reverted alone. Every assertion here holds with and without it.

Rules for this file: it never imports a script under test (a missing script is one red test,
not an import error); every check names what is missing instead of raising from a fixture; a
refusal is asserted by message as well as status.

Usage:  python3 scripts/test_ci_gate.py     (PyYAML needed)
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
CI_YML = os.path.join(ROOT, ".github", "workflows", "ci.yml")
RELEASE_YML = os.path.join(ROOT, ".github", "workflows", "release.yml")
MAKEFILE = os.path.join(ROOT, "Makefile")
PARITY = os.path.join(ROOT, ".workflow-preflight.json")
PINS = os.path.join(ROOT, "scripts", "secret_scan_pins.json")
NEEDS_GREEN = os.path.join(ROOT, "scripts", "check_needs_green.py")
SCRATCH = os.path.join(ROOT, ".scratch")

PLUMBING_PREFIX = "install pinned "
MAKE_STEP = re.compile(r"make ([\w-]+)")
AGGREGATOR = "all-green"
SHA40 = re.compile(r"^[0-9a-f]{40}$")

PREPUSH_EXPECTED = ["gofmt", "vet", "changelog-order", "workflow-lint", "workflow-parity", "todo-hygiene"]
CI_ONLY_EXPECTED = ["build", "test", "script-tests", "gate-tests", "secrets-selftest", "needs-green"]
# `tag-gate` is deliberately absent: test_tag_gate.py owns it. LOCAL_CHECKS may or may not carry it.
LOCAL_REQUIRED = ["secrets"]
LOCAL_OPTIONAL = ["tag-gate"]

# The retired-target message, exactly as the contract words it.
RETIRED = ("is retired: the hook runs `make prepush`; the suites run in GitHub CI. "
           "By hand: `make prepush PUSH_TAG_COUNT=0`")

SUPERSEDED = [
    ".github/workflows/tests.yml",
    ".github/workflows/changelog-hygiene.yml",
    ".github/workflows/workflow-hygiene.yml",
    "scripts/preflight-parity.sh",
    "scripts/preflight-parity_test.sh",
]

# What counts as a suite. Each alternative has its own self-test below.
SUITE_PATTERNS = {
    "tests dir": re.compile(r"(?<![\w./-])tests/[\w./-]+"),
    "test_ script": re.compile(r"(?<![\w-])scripts/test_[\w./-]+"),
    "_test.sh script": re.compile(r"[\w./-]*_test\.sh\b"),
    "selftest argument": re.compile(r"(?<=\s)selftest(?=\s|$)"),
    "go test": re.compile(r"\bgo\s+test\b"),
}

COMPARED = set()          # distinct make targets this run compared against something
COMPARISONS = [0]


def note(*targets):
    COMPARED.update(targets)
    COMPARISONS[0] += len(targets)


# ---------- readers: every one fails with a message naming what is missing ----------

def need_file(path, what=None):
    if not os.path.exists(path):
        raise AssertionError(f"{what or os.path.relpath(path, ROOT)} does not exist")
    return path


def read_text(path):
    need_file(path)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def load_yaml(path):
    try:
        data = yaml.safe_load(read_text(path))
    except yaml.YAMLError as e:
        raise AssertionError(f"{os.path.relpath(path, ROOT)} is not valid YAML: {e}")
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), dict) or not data["jobs"]:
        raise AssertionError(f"{os.path.relpath(path, ROOT)} has no jobs")
    return data


def ci_jobs():
    return load_yaml(CI_YML)["jobs"]


def load_json(path):
    try:
        return json.loads(read_text(path))
    except ValueError as e:
        raise AssertionError(f"{os.path.relpath(path, ROOT)} is not valid JSON: {e}")


def parity_json():
    return load_json(PARITY)


def parity_jobs():
    jobs = parity_json().get("jobs")
    assert isinstance(jobs, dict), ".workflow-preflight.json has no `jobs` object"
    return jobs


def make_list(name, root=ROOT):
    """The words of a Makefile variable as make itself expands them (no regex on the text).
    Works on make 3.81 (no --eval): the print rule comes in on stdin as a second makefile."""
    need_file(os.path.join(root, "Makefile"), "Makefile")
    cmd = ["make", "-s", "-C", root, "-f", "Makefile", "-f", "/dev/stdin", f"print-{name}"]
    r = subprocess.run(cmd, capture_output=True, text=True, input="print-%: ; @echo $($*)\n")
    assert r.returncode == 0, f"reading {name} through make failed (rc {r.returncode}): {r.stderr.strip()[:200]}"
    words = r.stdout.split()
    assert words, f"Makefile variable {name} is undefined or empty (make said {r.stderr.strip()[:200]!r})"
    return words


def checks():
    return make_list("CHECKS")


def prepush_checks():
    return make_list("PREPUSH_CHECKS")


def ci_only():
    return make_list("CI_ONLY_CHECKS")


def local_checks():
    return make_list("LOCAL_CHECKS")


def job_make_targets(job):
    return [m.group(1) for s in job.get("steps", []) if "run" in s
            for m in [MAKE_STEP.fullmatch(s["run"].strip())] if m]


def targets_called():
    called = []
    for jid, job in ci_jobs().items():
        for step in job.get("steps", []):
            if "run" not in step:
                continue
            name, body = step.get("name", ""), step["run"].strip()
            m = MAKE_STEP.fullmatch(body)
            if m:
                called.append(m.group(1))
            elif not name.startswith(PLUMBING_PREFIX):
                raise AssertionError(
                    f"ci.yml job {jid} step {name or body.splitlines()[0]!r} is not `make <target>`; move the "
                    "check into the Makefile (or name it 'install pinned ...' if it only installs a pinned tool)")
    assert called, "ci.yml has no `make <target>` steps"
    return called


def has_target(text, t):
    return re.search(rf"^{re.escape(t)}\s*:(?!=)", text, re.M) is not None


def makefile_text():
    return read_text(MAKEFILE)


def target_recipe(text, target):
    m = re.search(rf"^{re.escape(target)}\s*:([^\n]*)\n((?:\t[^\n]*\n|[ \t]*\n)*)", text, re.M)
    assert m, f"no Makefile target {target!r}"
    return m.group(1), m.group(2)


def triggers(wf):
    return wf.get("on", wf.get(True)) or {}   # PyYAML reads the bare key `on` as True


# ---------- the hook-reach walk, usable on a fixture directory ----------

def suite_refs(text):
    """(pattern name, matched text) for every suite reference in recipe text."""
    found = []
    for name, pat in SUITE_PATTERNS.items():
        for m in pat.finditer(text):
            found.append((name, m.group(0)))
    return found


def make_db_prereqs(root):
    r = subprocess.run(["make", "-s", "-C", root, "-pqRr"], capture_output=True, text=True)
    graph = {}
    for line in r.stdout.splitlines():
        m = re.match(r"^([\w][\w.-]*)\s*:(?!=)\s*(.*)$", line)
        if m:
            graph.setdefault(m.group(1), set()).update(m.group(2).split("|")[0].split())
    assert graph, f"`make -pqRr` listed no rules (rc {r.returncode}): {r.stderr[:200]}"
    return graph


def walk_hook(root, roots):
    """Targets reachable from the roots, and the suite references their recipes contain.
    Reachability: make's rule database plus `$(MAKE) x` calls inside recipes. Recipe text: the
    dry run `make -n -B <root>` (make expands the variables and lists prerequisites' recipes)."""
    text = read_text(os.path.join(root, "Makefile"))
    graph = make_db_prereqs(root)
    for r_ in roots:
        assert r_ in graph or has_target(text, r_), f"no Makefile target {r_!r}"
    seen, stack = set(), list(roots)
    while stack:
        t = stack.pop()
        if t in seen:
            continue
        seen.add(t)
        stack.extend(graph.get(t, ()))
        if has_target(text, t):
            body = target_recipe(text, t)[1]
            stack.extend(re.findall(r"\$\(MAKE\)(?:\s+-\S+)*\s+([a-z][\w-]*)", body))
    refs = []
    for r_ in roots:
        dry = subprocess.run(["make", "-n", "-B", "-C", root, r_, "VERSION=0.0.0"],
                             capture_output=True, text=True)
        assert dry.returncode == 0, f"`make -n -B {r_}` failed: {dry.stderr.strip()[:200]}"
        refs.extend((r_, n, s) for n, s in suite_refs(dry.stdout))
    return seen, refs


# ======================= Makefile lists =======================

class Lists(unittest.TestCase):
    def test_lists_come_from_make_and_an_undefined_list_is_loud(self):
        """The helper expands through make (continuation, derived list) and refuses an empty or
        undefined variable instead of returning []."""
        os.makedirs(SCRATCH, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
            with open(os.path.join(d, "Makefile"), "w", encoding="utf-8") as fh:
                fh.write("A := a b \\\n  c\nB := x\nC := $(A) $(B)\nE :=\nfoo:\n\t@true\n")
            self.assertEqual(make_list("A", d), ["a", "b", "c"])
            self.assertEqual(make_list("C", d), ["a", "b", "c", "x"])
            for name in ("E", "NOPE"):
                with self.assertRaises(AssertionError, msg=f"{name} was accepted"):
                    make_list(name, d)

    def test_the_lists_are_defined(self):
        for name in ("PREPUSH_CHECKS", "LOCAL_CHECKS", "CI_ONLY_CHECKS", "CHECKS"):
            self.assertTrue(make_list(name), name)

    def test_the_three_lists_are_disjoint_and_checks_is_prepush_plus_ci_only(self):
        pre, ci, loc, chk = prepush_checks(), ci_only(), local_checks(), checks()
        note(*pre, *ci, *loc)
        print(f"  lists: PREPUSH_CHECKS={len(pre)} CI_ONLY_CHECKS={len(ci)} LOCAL_CHECKS={len(loc)} "
              f"CHECKS={len(chk)}")
        for a, b, an, bn in ((pre, ci, "PREPUSH_CHECKS", "CI_ONLY_CHECKS"),
                             (pre, loc, "PREPUSH_CHECKS", "LOCAL_CHECKS"),
                             (ci, loc, "CI_ONLY_CHECKS", "LOCAL_CHECKS")):
            self.assertFalse(set(a) & set(b), f"{an} and {bn} share {sorted(set(a) & set(b))}")
        for name, lst in (("PREPUSH_CHECKS", pre), ("CI_ONLY_CHECKS", ci), ("LOCAL_CHECKS", loc)):
            self.assertEqual(len(lst), len(set(lst)), f"{name} repeats a target")
        self.assertEqual(len(chk), len(pre) + len(ci), (len(chk), len(pre), len(ci)))
        self.assertEqual(set(chk), set(pre) | set(ci), "CHECKS is not PREPUSH_CHECKS + CI_ONLY_CHECKS")
        self.assertFalse(set(loc) & set(chk), "LOCAL_CHECKS is laptop-only and must stay out of CHECKS")

    def test_the_members_match_the_contract(self):
        pre, ci, loc = prepush_checks(), ci_only(), local_checks()
        self.assertEqual(sorted(pre), sorted(PREPUSH_EXPECTED), "PREPUSH_CHECKS members")
        self.assertEqual(sorted(ci), sorted(CI_ONLY_EXPECTED), "CI_ONLY_CHECKS members")
        for t in LOCAL_REQUIRED:
            self.assertIn(t, loc, f"LOCAL_CHECKS lacks {t}")
        self.assertFalse(set(loc) - set(LOCAL_REQUIRED) - set(LOCAL_OPTIONAL),
                         f"LOCAL_CHECKS has unexpected members {sorted(set(loc) - set(LOCAL_REQUIRED) - set(LOCAL_OPTIONAL))}")
        text = makefile_text()
        for t in pre + ci + loc:
            self.assertTrue(has_target(text, t), f"no Makefile target {t!r}")

    def test_every_target_is_phony(self):
        makefile_text()
        # make's own database lists .PHONY already expanded, so `.PHONY: $(CHECKS)` counts.
        db = subprocess.run(["make", "-s", "-C", ROOT, "-pqRr"], capture_output=True, text=True).stdout
        phony = set(" ".join(re.findall(r"^\.PHONY\s*:(.*)$", db, re.M)).split())
        want = set(prepush_checks() + ci_only() + local_checks()) | {"prepush", "check", "ci", "tools-gitleaks"}
        note(*want)
        self.assertFalse(want - phony, f"not .PHONY: {sorted(want - phony)}")


# ======================= ci.yml =======================

class CiYml(unittest.TestCase):
    def test_ci_yml_calls_every_check_and_only_checks(self):
        listed, called = checks(), targets_called()
        text = makefile_text()
        note(*called)
        self.assertFalse(set(called) - set(listed),
                         f"ci.yml calls {sorted(set(called) - set(listed))}, not in CHECKS={listed}")
        self.assertFalse(set(listed) - set(called),
                         f"CHECKS lists {sorted(set(listed) - set(called))}, which ci.yml never calls")
        for t in called:
            self.assertTrue(has_target(text, t), f"no Makefile target {t!r}")

    def test_triggers_have_no_paths_ignore_no_tag_and_stay_callable(self):
        wf = load_yaml(CI_YML)
        on = triggers(wf)
        self.assertIsInstance(on, dict, "ci.yml has no `on:` triggers")
        for t in ("push", "pull_request", "workflow_call", "workflow_dispatch"):
            self.assertIn(t, on, f"ci.yml `on:` lacks {t}")
        self.assertIn("main", (on["push"] or {}).get("branches") or [], "push does not run on main")
        for t, cfg in on.items():
            cfg = cfg or {}
            self.assertNotIn("paths-ignore", cfg, f"{t} has paths-ignore: a docs-only commit would get no run")
            self.assertNotIn("tags", cfg, f"{t} has a tag trigger: ci.yml must not run on tag pushes")
            self.assertNotIn("tags-ignore", cfg, f"{t} has tags-ignore")
        self.assertNotIn("paths-ignore", read_text(CI_YML), "paths-ignore appears in ci.yml")

    def test_concurrency_never_cancels_a_run_on_main(self):
        conc = load_yaml(CI_YML).get("concurrency")
        self.assertIsInstance(conc, dict, "ci.yml has no top-level `concurrency:`")
        norm = lambda s: re.sub(r"\s+", "", str(s))
        want_group = ("ci-${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || "
                      "format('{0}-{1}', github.ref, github.sha) }}")
        self.assertEqual(norm(conc.get("group")), norm(want_group), f"concurrency.group is {conc.get('group')!r}")
        self.assertEqual(norm(conc.get("cancel-in-progress")), norm("${{ github.event_name == 'pull_request' }}"),
                         f"cancel-in-progress is {conc.get('cancel-in-progress')!r}: runs on main must never be cancelled")

    def test_permissions_shell_runner_timeouts_and_checkouts(self):
        wf = load_yaml(CI_YML)
        self.assertEqual(wf.get("permissions"), {"contents": "read"}, "top-level permissions")
        self.assertEqual((wf.get("defaults") or {}).get("run", {}).get("shell"), "bash",
                         "ci.yml needs a top-level `defaults: run: shell: bash` (the implicit shell has no pipefail)")
        self.assertEqual(wf.get("name"), "CI")
        for jid, job in wf["jobs"].items():
            self.assertEqual(job.get("runs-on"), "ubuntu-24.04", f"job {jid} runs-on")
            self.assertTrue(job.get("timeout-minutes"), f"job {jid} has no timeout-minutes")
            for s in job.get("steps", []):
                uses = str(s.get("uses", ""))
                if uses:
                    self.assertTrue(SHA40.match(uses.split("@")[1]) if "@" in uses else False,
                                    f"job {jid}: {uses} is not pinned to a full SHA")
                if uses.startswith("actions/checkout@"):
                    self.assertIs((s.get("with") or {}).get("persist-credentials"), False,
                                  f"job {jid}: checkout must set persist-credentials: false")
        st = wf["jobs"].get("script-tests")
        self.assertIsNotNone(st, "ci.yml has no job `script-tests`")
        self.assertEqual(st.get("timeout-minutes"), 20, "script-tests timeout")
        self.assertNotIn("GH_TOKEN", json.dumps(st), "script-tests must not carry GH_TOKEN")

    def test_job_make_targets_match_the_contract_table(self):
        jobs = ci_jobs()
        want = {
            "lint": PREPUSH_EXPECTED,
            "test": ["build", "test"],
            "test-min": ["build", "test"],
            "script-tests": ["script-tests", "gate-tests"],
            "secrets-selftest": ["secrets-selftest"],
            "all-green": ["needs-green"],
        }
        self.assertEqual(sorted(jobs), sorted(want), "ci.yml job ids")
        for jid, targets in want.items():
            self.assertEqual(sorted(job_make_targets(jobs[jid])), sorted(targets), f"job {jid} make steps")
            note(*targets)

    def test_pinned_installers_come_before_every_make_step(self):
        examined = 0
        for jname, job in ci_jobs().items():
            seen_make = None
            for step in job.get("steps", []):
                if "run" not in step:
                    continue
                examined += 1
                if MAKE_STEP.fullmatch(step["run"].strip()):
                    seen_make = seen_make or step["run"].strip()
                elif step.get("name", "").startswith(PLUMBING_PREFIX) and seen_make:
                    self.fail(f"job {jname}: {step['name']!r} comes after `{seen_make}`; install first")
        self.assertTrue(examined, "no run: steps examined")

    def test_aggregator_needs_every_job_is_always_and_runs_make_needs_green(self):
        jobs = ci_jobs()
        agg = jobs.get(AGGREGATOR)
        self.assertIsNotNone(agg, f"ci.yml has no job `{AGGREGATOR}`")
        self.assertEqual(agg.get("name"), "all green", "the aggregator's check name")
        others = {j for j in jobs if j != AGGREGATOR}
        needs = agg.get("needs")
        needs = [needs] if isinstance(needs, str) else (needs or [])
        self.assertEqual(sorted(needs), sorted(others),
                         f"{AGGREGATOR}.needs differs: missing {sorted(others - set(needs))}, extra {sorted(set(needs) - others)}")
        self.assertEqual(str(agg.get("if", "")).strip().strip("${} "), "always()",
                         f"{AGGREGATOR} needs `if: always()` (a skipped aggregator reads green): {agg.get('if')!r}")
        steps = agg["steps"]
        self.assertEqual(len(steps), 2, f"{AGGREGATOR} must have exactly two steps (checkout, make needs-green)")
        self.assertTrue(str(steps[0].get("uses", "")).startswith("actions/checkout@"), steps[0])
        run = steps[1]
        self.assertEqual(str(run.get("run", "")).strip(), "make needs-green")
        self.assertEqual((run.get("env") or {}).get("NEEDS_JSON"), "${{ toJSON(needs) }}",
                         f"{AGGREGATOR} must pass NEEDS_JSON through env: {run.get('env')}")

    def test_no_job_or_step_can_fail_open_or_be_skipped(self):
        """A step that may fail (`continue-on-error`) or may not run (`if`) turns a green run into
        a lie. The one allowed `if` is the aggregator's `always()`."""
        examined = 0
        for jid, job in ci_jobs().items():
            examined += 1
            self.assertNotIn("continue-on-error", job, f"job {jid} has continue-on-error")
            if jid == AGGREGATOR:
                self.assertEqual(str(job.get("if", "")).strip().strip("${} "), "always()")
            else:
                self.assertNotIn("if", job, f"job {jid} has an `if`: {job.get('if')!r}")
            for i, step in enumerate(job.get("steps", [])):
                examined += 1
                what = step.get("name") or step.get("run") or step.get("uses") or i
                self.assertNotIn("continue-on-error", step, f"job {jid} step {what!r} has continue-on-error")
                self.assertNotIn("if", step, f"job {jid} step {what!r} has an `if`: {step.get('if')!r}")
        self.assertGreater(examined, 20, "too few jobs and steps examined")

    def test_the_gate_recipes_run_what_their_names_say(self):
        text = makefile_text()
        want = {
            "vet": ["go vet ./..."],
            "build": ["go build ./..."],
            "test": ["go test -race ./..."],
            "changelog-order": ["./scripts/changelog-hygiene.sh order"],
        }
        for target, lines in want.items():
            _, recipe = target_recipe(text, target)
            self.assertEqual([l.strip() for l in recipe.splitlines() if l.strip()], lines, f"recipe of `{target}`")
            note(target)

    def test_gofmt_fails_on_drift_and_passes_when_formatted(self):
        _, recipe = target_recipe(makefile_text(), "gofmt")
        self.assertIn("gofmt -l cmd", recipe)
        os.makedirs(SCRATCH, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
            os.makedirs(os.path.join(d, "cmd"))
            src = os.path.join(d, "cmd", "x.go")
            with open(src, "w") as fh:
                fh.write("package x\n\nfunc F() int { return 1 }\n")
            run = lambda: subprocess.run(["make", "-s", "-C", d, "-f", MAKEFILE, "gofmt"], capture_output=True, text=True)
            r = run()
            self.assertEqual(r.returncode, 0, f"a formatted file failed gofmt: {r.stdout + r.stderr}"[:300])
            with open(src, "w") as fh:
                fh.write("package x\nfunc F()   int {return 1}\n")
            r = run()
            self.assertNotEqual(r.returncode, 0, "gofmt passed on an unformatted file")
            self.assertIn("x.go", r.stdout + r.stderr, "gofmt failed without naming the file")
            # gofmt prints a syntax error on stderr and nothing on stdout: that is a failure, not "clean".
            with open(src, "w") as fh:
                fh.write("package x\n\nfunc F( {\n")
            r = run()
            self.assertNotEqual(r.returncode, 0, "gofmt passed on a file with a syntax error")
        note("gofmt")

    def test_gitleaks_pin_in_ci_equals_the_vendored_pins_file(self):
        pins = load_json(PINS)
        job = ci_jobs().get("secrets-selftest")
        self.assertIsNotNone(job, "ci.yml has no job `secrets-selftest`")
        step = [s for s in job["steps"] if s.get("name") == "install pinned gitleaks"]
        self.assertEqual(len(step), 1, "secrets-selftest needs exactly one step named `install pinned gitleaks`")
        env = step[0].get("env") or {}
        self.assertEqual(env.get("GITLEAKS_VERSION"), pins.get("version"), "GITLEAKS_VERSION vs the pins file")
        self.assertEqual(env.get("GITLEAKS_SHA256"), (pins.get("sha256") or {}).get("linux_x64"),
                         "GITLEAKS_SHA256 vs the pins file linux_x64")

    def test_other_tool_pins_match_workflow_preflight_tools(self):
        tools = parity_json().get("tools")
        self.assertIsInstance(tools, dict, ".workflow-preflight.json has no `tools` object")
        jobs = ci_jobs()
        for tool in ("shellcheck", "actionlint"):
            self.assertIn(tool, tools, f".workflow-preflight.json tools lacks {tool}")
            ver = tools[tool]
            pat = re.compile(rf"(?<![\d.]){re.escape('v')}?{re.escape(ver)}(?![\d.])")
            steps = [s for j in jobs.values() for s in j.get("steps", [])
                     if s.get("name") == f"install pinned {tool}"]
            self.assertTrue(steps, f"ci.yml has no step named `install pinned {tool}`")
            for s in steps:
                blob = json.dumps({"env": s.get("env"), "run": s.get("run"), "with": s.get("with")})
                self.assertRegex(blob, pat, f"`install pinned {tool}` does not carry version {ver}")


# ======================= parity config =======================

class Parity(unittest.TestCase):
    def test_local_gate_is_make_prepush(self):
        self.assertEqual(parity_json().get("local_gate"), "make prepush")

    def test_hook_set_is_exactly_the_jobs_the_parity_config_marks_local(self):
        pre = set(prepush_checks())
        jobs, parity = ci_jobs(), parity_jobs()
        local_targets, n_local, n_waived = set(), 0, 0
        for jid, job in jobs.items():
            e = parity.get(f"ci.yml:{jid}")
            self.assertTrue(e, f".workflow-preflight.json has no entry for ci.yml:{jid}")
            targets = set(job_make_targets(job))
            if "local" in e:
                n_local += 1
                self.assertTrue(targets <= pre, f"local job {jid} runs {sorted(targets - pre)}, not in PREPUSH_CHECKS")
                local_targets |= targets
            else:
                n_waived += 1
                self.assertEqual(e.get("waiver"), "ci-only", f"ci.yml:{jid} is neither local nor waived ci-only: {e}")
                reason = e.get("reason", "")
                self.assertGreaterEqual(len(reason), 20, f"ci.yml:{jid} waiver reason is shorter than 20 chars")
                self.assertFalse(targets & pre, f"waived job {jid} runs a hook check: {sorted(targets & pre)}")
                for t in targets:
                    self.assertIn(f"make {t}", reason, f"the waiver for ci.yml:{jid} must name `make {t}`")
        print(f"  parity: {len(jobs)} jobs, {n_local} local, {n_waived} waived ci-only")
        self.assertEqual(local_targets, pre, f"PREPUSH_CHECKS differs from the local jobs' targets: "
                         f"only in list {sorted(pre - local_targets)}, only in jobs {sorted(local_targets - pre)}")
        note(*local_targets)

    def test_ci_only_targets_are_called_waived_and_kept_off_the_hook(self):
        text = makefile_text()
        only, hook = ci_only(), prepush_checks() + local_checks()
        jobs, parity = ci_jobs(), parity_jobs()
        for t in only:
            note(t)
            self.assertNotIn(t, hook, f"CI-only target {t!r} is also run by the hook")
            self.assertIn(t, targets_called(), f"CI_ONLY_CHECKS lists {t!r}, which ci.yml never calls")
            self.assertTrue(has_target(text, t), f"no Makefile target {t!r}")
            ids = [jid for jid, job in jobs.items() if t in job_make_targets(job)]
            self.assertTrue(ids, f"no ci.yml job runs `make {t}`")
            for jid in ids:
                e = parity.get(f"ci.yml:{jid}")
                self.assertTrue(e and e.get("waiver") == "ci-only",
                                f"ci.yml:{jid} (runs `make {t}`) needs a `waiver: ci-only`")
                self.assertIn(f"make {t}", e.get("reason", ""), f"the waiver for ci.yml:{jid} must name `make {t}`")

    def test_test_min_keeps_its_go_override(self):
        ov = parity_json().get("toolchain_overrides") or {}
        e = ov.get("ci.yml:test-min")
        self.assertTrue(e, "toolchain_overrides lacks ci.yml:test-min")
        self.assertEqual(str(e.get("go")), "1.23")

    def test_old_workflow_keys_and_wording_are_gone(self):
        pj = parity_json()
        stale = [k for k in pj.get("jobs", {}) if k.split(":")[0] in
                 ("tests.yml", "changelog-hygiene.yml", "workflow-hygiene.yml")]
        self.assertFalse(stale, f".workflow-preflight.json still has entries for deleted workflows: {stale}")
        for k, v in pj.get("jobs", {}).items():
            if k.startswith("release.yml:"):
                for bad in ("make check", "make self-test", "tests.yml"):
                    self.assertNotIn(bad, v.get("reason", ""), f"{k}: reason still says {bad!r}")


# ======================= superseded files, release.yml =======================

class Retired(unittest.TestCase):
    def test_superseded_files_are_gone(self):
        present = [p for p in SUPERSEDED if os.path.exists(os.path.join(ROOT, p))]
        print(f"  superseded files examined: {len(SUPERSEDED)}")
        self.assertFalse(present, f"superseded files still exist: {present}")

    def test_release_yml_calls_ci_yml_and_no_longer_names_tests_yml(self):
        wf = load_yaml(RELEASE_YML)
        uses = [str(j.get("uses", "")) for j in wf["jobs"].values()]
        self.assertIn("./.github/workflows/ci.yml", uses, f"no release.yml job `uses: ./.github/workflows/ci.yml` ({uses})")
        self.assertNotIn("tests.yml", read_text(RELEASE_YML), "release.yml still names tests.yml")

    def test_release_goreleaser_needs_the_changelog_and_the_tagged_tree_s_tests(self):
        gr = load_yaml(RELEASE_YML)["jobs"].get("goreleaser")
        self.assertIsNotNone(gr, "release.yml has no job `goreleaser`")
        needs = gr.get("needs")
        needs = [needs] if isinstance(needs, str) else (needs or [])
        self.assertEqual(sorted(needs), ["changelog", "test"], f"goreleaser.needs is {needs}")


# ======================= make check / make ci stubs =======================

class Stubs(unittest.TestCase):
    def _stub(self, target):
        # Dry run first: it prints the recipe without running it. Today `make check` is the real
        # gate, and a test must never start that. Only a recipe that already holds the stub text runs.
        dry = subprocess.run(["make", "-n", "-C", ROOT, target], capture_output=True, text=True)
        self.assertIn(RETIRED, dry.stdout, f"`make {target}` is not the retired stub yet (dry run: "
                      f"{(dry.stdout + dry.stderr)[:160]!r}); not running it")
        r = subprocess.run(["make", "-C", ROOT, target], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, f"`make {target}` must fail")
        self.assertIn(f"make {target} {RETIRED}", r.stdout + r.stderr, f"`make {target}` message")

    def test_make_check_is_the_retired_stub(self):
        self._stub("check")

    def test_make_ci_is_the_retired_stub(self):
        self._stub("ci")


# ======================= the hook runs no suite =======================

class HookReach(unittest.TestCase):
    def test_nothing_the_hook_can_reach_runs_a_suite(self):
        """Roots: PREPUSH_CHECKS, LOCAL_CHECKS, and release-check (tag-gate reaches it through
        Python, where make's dry run cannot see it). The hook's own `make prepush` loop is covered
        by its roots."""
        roots = prepush_checks() + local_checks() + ["release-check"]
        seen, refs = walk_hook(ROOT, roots)
        note(*roots)
        print(f"  walked {len(seen)} targets reachable from {len(roots)} roots")
        self.assertFalse(refs, "the hook reaches a suite: " + "; ".join(
            f"`make {r}` runs {s!r} ({n})" for r, n, s in refs[:5]))
        extra = seen & set(ci_only())
        self.assertFalse(extra, f"the hook reaches CI-only targets {sorted(extra)}")

    def test_walk_catches_each_suite_pattern_in_a_fixture(self):
        # One self-test per pattern, each through the real walk on a throwaway Makefile.
        cases = {
            "tests dir": "tests/run_x.py",
            "test_ script": "python3 scripts/test_x.py",
            "_test.sh script": "./scripts/x_test.sh",
            "selftest argument": "./scripts/x.sh selftest",
            "go test": "go test -race ./...",
        }
        self.assertEqual(sorted(cases), sorted(SUITE_PATTERNS), "a pattern has no self-test")
        os.makedirs(SCRATCH, exist_ok=True)
        for name, line in cases.items():
            with self.subTest(pattern=name):
                with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
                    with open(os.path.join(d, "Makefile"), "w", encoding="utf-8") as fh:
                        fh.write(f"root: dep\n\t@true\ndep:\n\t{line}\n")
                    seen, refs = walk_hook(d, ["root"])
                    self.assertIn("dep", seen)
                    self.assertTrue([r for r in refs if r[1] == name],
                                    f"pattern {name!r} did not catch {line!r}: {refs}")

    def test_walk_follows_a_make_call_in_a_recipe(self):
        os.makedirs(SCRATCH, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
            with open(os.path.join(d, "Makefile"), "w", encoding="utf-8") as fh:
                fh.write("root:\n\t@$(MAKE) --no-print-directory inner\ninner:\n\t@echo go test ./...\n")
            seen, refs = walk_hook(d, ["root"])
            self.assertIn("inner", seen)
            self.assertTrue(refs, "a suite run by a `$(MAKE) inner` call was not found")

    def test_patterns_do_not_flag_the_hook_s_own_commands(self):
        clean = ["go vet ./...", "go build ./...", "python3 scripts/check_secrets.py --root .",
                 "python3 scripts/tag_gate.py --root . --repo x/y", "python3 scripts/workflow_preflight.py parity",
                 "./scripts/changelog-hygiene.sh order", "make secrets-selftest", "gofmt -l cmd",
                 "./scripts/pin-freshness.sh check", "python3 scripts/todo_hygiene.py"]
        for line in clean:
            self.assertEqual(suite_refs(line), [], f"{line!r} is wrongly flagged as a suite")
        for name, sample in (("tests dir", "tests/a.py"), ("test_ script", "scripts/test_a.py"),
                             ("_test.sh script", "scripts/a_test.sh"), ("selftest argument", "x.sh selftest"),
                             ("go test", "go test ./...")):
            self.assertIn(name, [n for n, _ in suite_refs(sample)], f"{sample!r} not caught as {name}")


# ======================= secrets and needs-green =======================

class Scanners(unittest.TestCase):
    def test_secrets_is_laptop_only_and_runs_the_scanner_not_a_suite(self):
        self.assertIn("secrets", local_checks(), "secrets is not in LOCAL_CHECKS")
        self.assertNotIn("secrets", prepush_checks() + ci_only(), "secrets is also in another list")
        text = makefile_text()
        prereqs, recipe = target_recipe(text, "secrets")
        self.assertIn("tools-gitleaks", prereqs.split(), "`secrets` needs the prerequisite tools-gitleaks")
        self.assertIn("python3 scripts/check_secrets.py --root .", recipe)
        self.assertFalse(suite_refs(recipe.replace("scripts/check_secrets.py", "")), "the secrets recipe runs a suite")
        _, tools = target_recipe(text, "tools-gitleaks")
        self.assertIn("python3 scripts/check_secrets.py --install", tools)
        note("secrets", "tools-gitleaks")

    def test_secrets_selftest_runs_the_scanner_tests_and_is_ci_only(self):
        self.assertIn("secrets-selftest", ci_only())
        _, recipe = target_recipe(makefile_text(), "secrets-selftest")
        self.assertIn("python3 scripts/test_check_secrets.py", recipe)
        note("secrets-selftest")

    def test_needs_green_is_ci_only_and_never_reached_by_the_hook(self):
        self.assertIn("needs-green", ci_only(), "needs-green is not in CI_ONLY_CHECKS")
        self.assertNotIn("needs-green", prepush_checks() + local_checks())
        _, recipe = target_recipe(makefile_text(), "needs-green")
        self.assertIn("python3 scripts/check_needs_green.py", recipe)
        note("needs-green")

    def test_gate_tests_and_script_tests_recipes(self):
        text = makefile_text()
        _, gate = target_recipe(text, "gate-tests")
        files = ["test_ci_gate.py", "test_pre_push_hook.py"]
        # The tag gate is one commit that can be reverted alone, so its tests are required exactly when it is wired.
        if "tag-gate" in make_list("LOCAL_CHECKS"):
            files += ["test_tag_gate.py", "test_require_green.py"]
        for f in files:
            self.assertIn(f"python3 scripts/{f}", gate, f"gate-tests does not run {f}")
        _, scr = target_recipe(text, "script-tests")
        self.assertEqual(len([l for l in scr.splitlines() if l.strip()]), 9, "script-tests runs 9 commands")
        self.assertNotIn("preflight-parity", scr)
        self.assertNotRegex(text, r"(?m)^self-test\s*:", "`self-test` was renamed with no alias")
        note("gate-tests", "script-tests")

    def _needs_green(self, needs_json):
        need_file(NEEDS_GREEN, "scripts/check_needs_green.py")
        env = {k: v for k, v in os.environ.items() if k != "NEEDS_JSON"}
        if needs_json is not None:
            env["NEEDS_JSON"] = needs_json
        r = subprocess.run([sys.executable, NEEDS_GREEN], capture_output=True, text=True, env=env)
        return r.returncode, r.stdout + r.stderr

    def test_needs_green_checker_fails_closed_and_names_the_job(self):
        rc, out = self._needs_green(None)
        self.assertEqual(rc, 1, f"no NEEDS_JSON must exit 1: {out[:200]}")
        rc, out = self._needs_green("not json")
        self.assertEqual(rc, 1, f"unparseable NEEDS_JSON must exit 1: {out[:200]}")
        rc, out = self._needs_green("{}")
        self.assertEqual(rc, 1, out[:200])
        self.assertIn("examined 0 jobs", out)
        for bad in ("failure", "cancelled", "skipped"):
            rc, out = self._needs_green(json.dumps({"a": {"result": "success"}, "b-job": {"result": bad}}))
            self.assertEqual(rc, 1, f"result {bad!r} must exit 1")
            self.assertTrue("b-job" in out and bad in out, f"output must name the job and {bad!r}: {out[:200]}")
            self.assertNotRegex(out, r"\ba\b.*(failure|cancelled|skipped)", f"the green job was blamed: {out[:200]}")
        rc, out = self._needs_green(json.dumps({k: {"result": "success"} for k in "abc"}))
        self.assertEqual(rc, 0, out[:200])
        self.assertIn("all green: 3 of 3 jobs succeeded", out)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    print(f"ci gate: compared {len(COMPARED)} distinct make targets ({COMPARISONS[0]} comparisons), "
          f"{result.testsRun - len(result.failures) - len(result.errors)} of {result.testsRun} tests passed")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
