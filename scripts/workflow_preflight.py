#!/usr/bin/env python3
# VENDORED from claude-config skills/workflow-preflight @ 54cb895d089b — edit canonical, not this copy
"""workflow-preflight: stop GitHub Actions failures before push (`lint`, `parity`, `refs`, `calls`, `dispatch-check`, `triggers`).

Canonical copy lives in claude-config `skills/workflow-preflight/scripts/`; repos carry a stamped
vendored copy (vendor.sh). Never edit a vendored copy. See SKILL.md for the codes and config.

  workflow_preflight.py lint   [--root R] [--config F] [--actionlint P] [--shellcheck P]
  workflow_preflight.py parity [--root R] [--config F] [--gate-log FILE]
  workflow_preflight.py refs   [--root R] [--config F] [--repo O/R] [--static] [--names-file F] [--gh P]
  workflow_preflight.py dispatch-check -R O/R <workflow.yml> --ref REF [-f k=v ...]   (reads the workflow AT REF)
  workflow_preflight.py triggers [--root R] [--config F]   (CI trigger policy D8; warns unless enforced)
  workflow_preflight.py runners [--root R] [--config F]   (ubuntu-latest / Playwright / image-ID guard; warns unless enforced)
  workflow_preflight.py caches [--root R] [--config F]    (build cache restored in a publish/deploy job; warns unless enforced)
  workflow_preflight.py calls  [--root R] [--repo O/R] [--gh P]   (reusable-workflow contract: ref, inputs, secrets)

Exit 0 clean (WARN lines allowed), 1 findings, 2 usage / config / parse error or a check that
could not be verified (wrong tool version, canary silent, 0 items examined). Every subcommand
prints an `examined:` line.

Known limits (by design, W1): the tool-version scan is a regex over step text (`run`, `env`,
`with`), so a version mentioned next to a tool name in prose is read as a pin; parity cannot see
what the local gate really runs, which is why a non-`make` entry needs a runtime marker; needs
PyYAML (stdlib has no YAML parser) and exits 2 without it.
"""
import argparse
import datetime
import fnmatch
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

_here = str(Path(__file__).resolve().parent)
if _here not in sys.path:
    sys.path.insert(0, _here)
try:
    from command_calls import (Fatal, yaml, parse_workflow_text, SLUG_RE, repo_slug, GCLOUD_DEPLOY_RE)  # noqa: F401
    import command_calls as cc
except ModuleNotFoundError as _e:
    if _e.name != "command_calls":
        raise
    sys.stderr.write("error: command_calls.py is missing beside workflow_preflight.py; "
                     "re-run vendor.sh, or copy command_calls.py beside it\n")
    sys.exit(2)

CONFIG_NAME = ".workflow-preflight.json"
TOP_KEYS = {"tools", "toolchain", "toolchain_overrides", "local_gate", "parity_mode", "jobs", "refs", "network", "adopted",
            "triggers", "runners", "caches", "trigger_waivers", "test_jobs", "contract_jobs", "self_callee", "app_keys",
            "rw_pins", "secret_reads"}
ENTRY_KEYS_LOCAL = {"local", "marker", "paths"}
ENTRY_KEYS_WAIVER = {"waiver", "reason"}
WAIVER_KINDS = {"ci-only", "opt-in-slow", "release-only"}
MIN_REASON = 20
PARITY_TRIGGERS = {"push", "pull_request", "pull_request_target", "merge_group"}
INSTALL_AND_RUN = ("raven-actions/actionlint",)
SETUP_ACTIONS = {"actions/setup-go": ("go", "go-version"),
                 "actions/setup-node": ("node", "node-version"),
                 "actions/setup-python": ("python", "python-version")}
TOOLCHAIN_LANGS = ("go", "node", "python")
GRACE_DAYS = 14
ORG_REPO = "just-git-dev/reusable-workflows"  # compared lowercase; GitHub names are case-insensitive
ORG_URL = "https://github.com/Just-Git-Dev/reusable-workflows"
TAG_RE = re.compile(r"v\d+\.\d+\.\d+")
TAG_COMMENT_RE = re.compile(r"#\s*(v\d+\.\d+\.\d+)(?![\w.])")
CANARY = "on: push\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo $FOO\n"
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^\s'\"#]+)")
KNOWN_TOOLS = {"actionlint", "shellcheck", "golangci-lint"}  # tools whose names can sit beside another's version
VERSION_RE =re.compile(r"v?(\d+\.\d+\.\d+)")
MARKER_PREFIX = "::preflight-step::"


class NetworkUnavailable(Exception):
    """The tag lookup could not reach the remote: lint warns loudly, never fails or passes silently."""


def remote_tag_sha(tag):
    """Commit SHA that `tag` of the org repo peels to, or None when the tag does not exist.
    Raises NetworkUnavailable when ls-remote cannot answer. Tests replace this function. Under `lint` the answer is the one
    reader ls-remote of the run (READER["tagq"], filled by read_org_tags); the lookup below serves a lone call."""
    q = READER["tagq"]
    if q is not None and tag in q["refs"]:
        if q["status"] != "ok":
            raise NetworkUnavailable(q["why"])
        return q["tags"].get(tag)
    try:
        p = subprocess.run(["git", "ls-remote", ORG_URL, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise NetworkUnavailable(str(e))
    if p.returncode != 0:
        raise NetworkUnavailable((p.stderr.strip().splitlines() or [f"rc={p.returncode}"])[0])
    shas = {}
    for ln in p.stdout.splitlines():
        sha, _, ref = ln.partition("\t")
        shas[ref.strip()] = sha.strip()
    return shas.get(f"refs/tags/{tag}^{{}}") or shas.get(f"refs/tags/{tag}")


def today():
    return datetime.date.today()


def local_go_version():
    """`go env GOVERSION` without the `go` prefix, or None when it cannot be read."""
    try:
        p = subprocess.run(["go", "env", "GOVERSION"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    v = p.stdout.strip()
    return v[2:] if p.returncode == 0 and v.startswith("go") else None


def norm(v):
    v = str(v).strip().strip("'\"")
    return v[1:] if v[:1] == "v" else v


# ---------------------------------------------------------------- config

def load_config(path):
    if not path.is_file():
        raise Fatal(f"{path} is absent; {CONFIG_NAME} is required (see SKILL.md)")
    try:
        cfg = json.loads(path.read_text())
    except ValueError as e:
        raise Fatal(f"{path}: invalid JSON: {e}")
    if not isinstance(cfg, dict):
        raise Fatal(f"{path}: top level must be an object")
    unknown = sorted(set(cfg) - TOP_KEYS)
    if unknown:
        raise Fatal(f"{path}: unknown key(s) {unknown}; allowed {sorted(TOP_KEYS)}")
    for k in ("tools", "toolchain", "toolchain_overrides", "jobs"):
        if k in cfg and not isinstance(cfg[k], dict):
            raise Fatal(f"{path}: '{k}' must be an object")
    if cfg.get("parity_mode", "by-construction") not in ("by-construction", "markers"):
        raise Fatal(f"{path}: parity_mode must be 'by-construction' or 'markers'")
    if "adopted" in cfg:
        try:
            datetime.date.fromisoformat(str(cfg["adopted"]))
        except ValueError:
            raise Fatal(f"{path}: adopted must be YYYY-MM-DD")
    sc = cfg.get("self_callee")
    if sc is not None:
        if (not isinstance(sc, dict) or set(sc) - {"repo", "version_file", "version_key", "verifier"}
                or not all(isinstance(sc.get(k), str) and sc[k] for k in ("repo", "version_file"))
                or not isinstance(sc.get("version_key", "WORKFLOW_VERSION"), str)
                or not (isinstance(sc.get("verifier", "x"), str) and sc.get("verifier", "x").strip())
                or not verifier_splits(sc.get("verifier", "x"))):
            raise Fatal(f"{path}: self_callee must be {{\"repo\": \"O/R\", \"version_file\": \"path\"[, \"version_key\": \"NAME\"]"
                        f"[, \"verifier\": \"make target\"]}} (self_callee.verifier must also have balanced quotes)")
    ak = cfg.get("app_keys")
    if ak is not None:
        if (not isinstance(ak, dict) or not ak
                or not all(isinstance(k, str) and k and isinstance(v, dict) and set(v) == {"environments"}
                           and isinstance(v["environments"], list) and v["environments"]
                           and all(isinstance(e, str) and e for e in v["environments"]) for k, v in ak.items())):
            raise Fatal(f"{path}: app_keys must be {{\"SECRET_NAME\": {{\"environments\": [\"env\", ...]}}, ...}} "
                        f"with a non-empty environments list per secret")
    return cfg


def validate_jobs(jobs):
    """Return (errors, no_reason). no_reason lines are NO_REASON findings (exit 2)."""
    errors, no_reason = [], []
    for key, e in jobs.items():
        if not isinstance(e, dict):
            errors.append(f"jobs['{key}'] must be an object")
            continue
        has_l, has_w = "local" in e, "waiver" in e
        if has_l == has_w:
            errors.append(f"jobs['{key}'] needs exactly one of 'local' or 'waiver'")
            continue
        allowed = ENTRY_KEYS_LOCAL if has_l else ENTRY_KEYS_WAIVER
        bad = sorted(set(e) - allowed)
        if bad:
            errors.append(f"jobs['{key}'] unknown key(s) {bad}; allowed {sorted(allowed)}")
            continue
        if has_l:
            if not isinstance(e["local"], str) or not e["local"].strip():
                errors.append(f"jobs['{key}'].local must be a non-empty string")
            if "marker" in e and (not isinstance(e["marker"], str) or not e["marker"]):
                errors.append(f"jobs['{key}'].marker must be a non-empty string")
            if "paths" in e and not (isinstance(e["paths"], list) and e["paths"]
                                     and all(isinstance(p, str) for p in e["paths"])):
                errors.append(f"jobs['{key}'].paths must be a non-empty list of globs")
        else:
            if e["waiver"] not in WAIVER_KINDS:
                errors.append(f"jobs['{key}'].waiver must be one of {sorted(WAIVER_KINDS)}")
            elif len(str(e.get("reason", "")).strip()) < MIN_REASON:
                no_reason.append(f"NO_REASON {key}: a waiver needs a reason of at least {MIN_REASON} characters")
    return errors, no_reason


def validate_overrides(ov):
    """Return (errors, no_reason) for toolchain_overrides: {"<wf>:<job>": {"go"|"node"|"python": v, "reason": r}}."""
    errors, no_reason = [], []
    for key, e in ov.items():
        if not re.fullmatch(r"[^:\s]+:[^:\s]+", key):
            errors.append(f"toolchain_overrides['{key}'] must be keyed '<workflow file>:<job id>'")
            continue
        if not isinstance(e, dict):
            errors.append(f"toolchain_overrides['{key}'] must be an object")
            continue
        langs = sorted(set(e) & set(TOOLCHAIN_LANGS))
        bad = sorted(set(e) - set(TOOLCHAIN_LANGS) - {"reason"})
        if bad or len(langs) != 1:
            errors.append(f"toolchain_overrides['{key}'] needs exactly one of {list(TOOLCHAIN_LANGS)} plus 'reason'"
                          + (f"; unknown key(s) {bad}" if bad else ""))
            continue
        if not str(e[langs[0]]).strip():
            errors.append(f"toolchain_overrides['{key}'].{langs[0]} must be a non-empty version")
        elif len(str(e.get("reason", "")).strip()) < MIN_REASON:
            no_reason.append(f"NO_REASON {key}: a toolchain override needs a reason of at least {MIN_REASON} characters")
    return errors, no_reason


RW_PINS_KEYS = {"groups", "holds", "ungrouped", "hardcoded"}
RW_GROUP_KEYS = {"members", "reason", "min"}
RW_HOLD_KEYS = {"member", "ref", "reason"}
RW_GROUP_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def rw_member_normal(m):
    """Normal form of a pin member (used to detect duplicates and to match refs), or None when it is malformed.
    `file:` + the repo-relative path (a bare name is a workflow file); `rw:` + the lower-cased RW path."""
    if not isinstance(m, str):
        return None
    if m.startswith("file:") and len(m) > 5:
        v = m[5:]
        return "file:" + (v if "/" in v else f".github/workflows/{v}")
    if m.startswith("rw:") and len(m) > 3:
        return "rw:" + m[3:].lower()
    return None


def validate_rw_pins(rw):
    """Return (errors, no_reason) for the `rw_pins` config (shape rules: SKILL.md `lint` with `rw_pins`)."""
    errors, no_reason = [], []
    if not isinstance(rw, dict):
        return ["rw_pins must be an object"], no_reason
    bad = sorted(set(rw) - RW_PINS_KEYS)
    if bad:
        errors.append(f"rw_pins: unknown key(s) {bad}; allowed {sorted(RW_PINS_KEYS)}")
    seen = {}  # normal form -> entry that first used it, across groups and (separately) holds

    def check_member(entry, m, scope):
        n = rw_member_normal(m)
        if n is None:
            errors.append(f"{entry}: member {m!r} must start with 'file:' or 'rw:' and have a value after it")
            return
        if (scope, n) in seen:
            errors.append(f"{entry}: member {m!r} is already used by {seen[(scope, n)]} "
                          f"(one member may appear once across all {scope})")
        else:
            seen[(scope, n)] = entry

    def check_reason(entry, e, what):
        if len(str(e.get("reason", "")).strip()) < MIN_REASON:
            no_reason.append(f"NO_REASON {entry}: {what} needs a reason of at least {MIN_REASON} characters")

    groups = rw.get("groups", {})
    if not isinstance(groups, dict):
        errors.append("rw_pins.groups must be an object keyed by group name")
        groups = {}
    for name, g in groups.items():
        entry = f"rw_pins.groups['{name}']"
        if not RW_GROUP_NAME_RE.fullmatch(name):
            errors.append(f"{entry}: group name must match [A-Za-z0-9][A-Za-z0-9_.-]*")
            continue
        if name == "ungrouped":
            errors.append(f"{entry}: 'ungrouped' is a reserved name")
            continue
        if not isinstance(g, dict):
            errors.append(f"{entry}: must be an object")
            continue
        badk = sorted(set(g) - RW_GROUP_KEYS)
        if badk:
            errors.append(f"{entry}: unknown key(s) {badk}; allowed {sorted(RW_GROUP_KEYS)}")
        members = g.get("members")
        if not isinstance(members, list) or not members:
            errors.append(f"{entry}: members must be a non-empty list")
        else:
            for m in members:
                check_member(entry, m, "groups")
        if "min" in g and not (isinstance(g["min"], str) and TAG_RE.fullmatch(g["min"])):
            errors.append(f"{entry}: min {g['min']!r} must be an exact release tag vX.Y.Z")
        check_reason(entry, g, "a pin group")
    holds = rw.get("holds", [])
    if not isinstance(holds, list):
        errors.append("rw_pins.holds must be a list")
        holds = []
    for i, h in enumerate(holds):
        entry = f"rw_pins.holds[{i}]"
        if not isinstance(h, dict):
            errors.append(f"{entry}: must be an object")
            continue
        if isinstance(h.get("member"), str):
            entry += f" ({h['member']})"
        badk = sorted(set(h) - RW_HOLD_KEYS)
        if badk:
            errors.append(f"{entry}: unknown key(s) {badk}; allowed {sorted(RW_HOLD_KEYS)}")
        if "member" not in h or "ref" not in h:
            errors.append(f"{entry}: needs member, ref and reason")
        if "member" in h:
            check_member(entry, h["member"], "holds")
        if "ref" in h and not (isinstance(h["ref"], str) and TAG_RE.fullmatch(h["ref"])):
            errors.append(f"{entry}: ref {h['ref']!r} must be an exact release tag vX.Y.Z")
        check_reason(entry, h, "a hold")
    if "ungrouped" in rw and rw["ungrouped"] not in ("free", "one"):
        errors.append(f"rw_pins.ungrouped must be 'free' or 'one', not {rw['ungrouped']!r}")
    hc = rw.get("hardcoded", {"enforce": False})
    if not (isinstance(hc, dict) and set(hc) == {"enforce"} and isinstance(hc["enforce"], bool)):
        errors.append("rw_pins.hardcoded must be {\"enforce\": true} or {\"enforce\": false}")
    return errors, no_reason


# ---------------------------------------------------------------- workflows

def workflow_files(root):
    d = root / ".github" / "workflows"
    return sorted(list(d.glob("*.yml")) + list(d.glob("*.yaml"))) if d.is_dir() else []


def load_workflows(root):
    if yaml is None:
        raise Fatal("PyYAML is required (pip install pyyaml); refusing to guess without a YAML parser")
    return [parse_workflow_text(f.name, f.read_text(), f) for f in workflow_files(root)]


def steps_of(job):
    s = job.get("steps") if isinstance(job, dict) else None
    return [x for x in s if isinstance(x, dict)] if isinstance(s, list) else []


def run_lines(job):
    lines = []
    for st in steps_of(job):
        if isinstance(st.get("run"), str):
            lines += [ln.strip() for ln in st["run"].splitlines() if ln.strip()]
    return lines


def step_strings(step):
    """Every string a step could carry a tool version in: run text, env values, with values."""
    vals = []
    if isinstance(step.get("run"), str):
        vals.append(step["run"])
    for k in ("env", "with"):
        if isinstance(step.get(k), dict):
            vals += [str(v) for v in step[k].values()]
    return vals


# ---------------------------------------------------------------- lint

def tool_path(explicit, name):
    p = explicit or shutil.which(name)
    if not p:
        raise Fatal(f"{name} not found on PATH (pin it in tools and install it, or pass --{name} PATH)")
    return p


def first_version(cmd, flag, prefix):
    try:
        p = subprocess.run([cmd, flag], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise Fatal(f"cannot run {cmd} {flag}: {e}")
    for line in (p.stdout + p.stderr).splitlines():
        if prefix is None:
            return line.strip()
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip()
    return ""


# ---- rw_pins: pin groups, holds and the hardcoded-pin guard (SKILL.md, `lint` with `rw_pins`)

STAMP_PREFIX = "# VENDORED from claude-config skills/workflow-preflight @"  # vendor.sh writes it on line 2
RW_TEST_NAME_RE = re.compile(r"test_.*\.py|.*_test\.py|.*_test\.go|.*\.test\.[cm]?[jt]sx?|.*\.spec\.[cm]?[jt]sx?"
                             r"|.*\.bats|test_.*\.sh")
HEX40_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")


def rw_git_env():
    """Scrub GIT_DIR & co so a run from inside a git hook cannot act on the hooked repo (copy of hookaudit.git_env:
    this checker imports only the standard library, and is vendored as one file)."""
    env = dict(os.environ)
    names = subprocess.run(["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True).stdout.split()
    for n in names:
        env.pop(n, None)
    return env


def rw_tracked_files(root):
    """Tracked paths (repo-relative, as git prints them). Exit 2 unless root IS a git checkout's top level:
    inside a parent repo `ls-files` exits 0 with an empty list, which would read as nothing to check."""
    env = rw_git_env()
    try:
        p = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"], capture_output=True, text=True, env=env)
        top = p.stdout.strip()
        same = p.returncode == 0 and bool(top) and os.path.samefile(top, root)
    except (OSError, subprocess.SubprocessError):
        same = False
    if not same:
        raise Fatal(f"CANNOT-VERIFY: rw_pins needs the repo root ({root}) to be the top level of a git checkout; "
                    f"the pin pass and the hardcoded-pin guard list files with `git ls-files`")
    try:
        p = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        raise Fatal(f"CANNOT-VERIFY: git ls-files failed in {root}: {e}")
    if p.returncode != 0:
        raise Fatal(f"CANNOT-VERIFY: git ls-files failed in {root} (rc={p.returncode})")
    return [os.fsdecode(x) for x in p.stdout.split(b"\0") if x]


def rw_member_matches(norm, ref):
    return ref["file"] == norm[5:] if norm.startswith("file:") else ref["rw"].lower() == norm[3:]


def rw_tag_tuple(tag):
    return tuple(int(x) for x in tag[1:].split("."))


def rw_split(label, refs):
    """A PIN_SPLIT line when `refs` do not share one release (or one SHA per release), else None."""
    pins = {}
    for r in refs:
        pins.setdefault((r["tag"], r["sha"]), []).append(r["where"])
    shas = {}
    for tag, sha in pins:
        if sha:
            shas.setdefault(tag, set()).add(sha)
    if len({t for t, _ in pins}) <= 1 and not any(len(v) > 1 for v in shas.values()):
        return None
    parts = [f"{t}{'@' + s[:12] if s else ''} at {', '.join(w)}" for (t, s), w in sorted(pins.items(), key=lambda kv: (rw_tag_tuple(kv[0][0]), kv[0][1] or ""))]
    return f"PIN_SPLIT {label}: {len(refs)} refs carry {len(pins)} different pins: " + "; ".join(parts)


def rw_pin_pass(rw, refs):
    """Group/hold/ungrouped checks over the RW refs that have a usable release tag.
    Returns (findings, notes, stats). Raises Fatal when one ref is matched by two groups or two holds."""
    groups = {n: [rw_member_normal(m) for m in g["members"]] for n, g in rw.get("groups", {}).items()}
    holds = rw.get("holds", [])
    hnorm = [rw_member_normal(h["member"]) for h in holds]
    one = rw.get("ungrouped", "free") == "one"
    gof, hof, overlaps = {}, {}, []
    for i, r in enumerate(refs):
        gs = [n for n, ms in groups.items() if any(rw_member_matches(m, r) for m in ms)]
        hs = [j for j, m in enumerate(hnorm) if rw_member_matches(m, r)]
        if len(gs) > 1:
            overlaps.append(f"{r['where']} ({r['rw']}) is matched by more than one group: {', '.join(map(repr, gs))}")
        if len(hs) > 1:
            overlaps.append(f"{r['where']} ({r['rw']}) is matched by more than one hold: {', '.join(holds[j]['member'] for j in hs)}")
        gof[i] = gs[0] if gs else None
        hof[i] = hs[0] if hs else None
    if overlaps:
        raise Fatal("rw_pins overlap: " + "; ".join(overlaps))
    findings, notes = [], []
    post = {n: [] for n in groups}
    pre = {n: [] for n in groups}
    ungrouped, held = [], {j: [] for j in range(len(holds))}
    for i, r in enumerate(refs):
        if gof[i] is not None:
            pre[gof[i]].append(r)
        if hof[i] is not None:
            held[hof[i]].append(i)
        elif gof[i] is not None:
            post[gof[i]].append(r)
        else:
            ungrouped.append(r)
    for n, g in rw.get("groups", {}).items():
        for m, norm in zip(g["members"], groups[n]):
            if not any(rw_member_matches(norm, r) for r in refs):
                findings.append(f"STALE_PIN_MEMBER {n}: {m}: matches no RW ref")
        if pre[n] and not post[n]:
            findings.append(f"STALE_PIN_MEMBER {n}: all {len(pre[n])} refs are held")
        f = rw_split(n, post[n])
        if f:
            findings.append(f)
        if "min" in g:
            findings += [f"PIN_FLOOR {n}: {r['where']} is at {r['tag']}, below min {g['min']}" for r in post[n]
                         if rw_tag_tuple(r["tag"]) < rw_tag_tuple(g["min"])]
        elif len(post[n]) == 1:
            notes.append(f"group '{n}' has 1 ref and no min, so it checks nothing")
    sets = dict(post)
    if one:
        sets["ungrouped"] = ungrouped
        f = rw_split("ungrouped", ungrouped)
        if f:
            findings.append(f)
    for j, h in enumerate(holds):
        if not any(rw_member_matches(hnorm[j], r) for r in refs):
            findings.append(f"STALE_HOLD {h['member']}: matches no RW ref")
            continue
        moved = [refs[i] for i in held[j] if refs[i]["tag"] != h["ref"]]
        if moved:
            findings.append(f"HOLD_MOVED {h['member']}: " + ", ".join(f"{r['where']} is at {r['tag']}" for r in moved)
                            + f", the hold says {h['ref']}")
            continue

        def redundant(i):
            s = gof[i] if gof[i] is not None else ("ungrouped" if one else None)
            rest = {r["tag"] for r in sets.get(s, [])} if s else set()
            return len(rest) == 1 and refs[i]["tag"] in rest
        if all(redundant(i) for i in held[j]):
            findings.append(f"REDUNDANT_HOLD {h['member']}: the rest of its set is already at {refs[held[j][0]]['tag']}; "
                            f"delete the hold")
    sha_sets = sum(1 for rs in sets.values() if any(r["sha"] for r in rs))
    stats = {"groups": len(groups), "holds": len(holds), "held": sum(len(v) for v in held.values()),
             "ungrouped": len(ungrouped), "sha_sets": sha_sets}
    return findings, notes, stats


def rw_guard(root, tracked, refs):
    """HARDCODED_PIN hits over the tracked test-named files. Returns (hits, read, vendored, missing)."""
    live_shas = {r["sha"].lower() for r in refs if r["sha"]}
    tag_res = {t: re.compile(r"(?<![\w.])" + r"\\?\.".join(map(re.escape, t.split("."))) + r"(?![\w.])")
               for t in {r["tag"] for r in refs}}
    hits, read, vendored, missing = [], 0, 0, 0
    for rel in tracked:
        if not RW_TEST_NAME_RE.fullmatch(Path(rel).name):
            continue
        p = root / rel
        try:
            text = p.read_bytes().decode("utf-8", "replace") if p.is_file() else None
        except OSError:
            text = None
        if text is None:
            missing += 1
            continue
        lines = text.splitlines()
        if len(lines) > 1 and lines[1].startswith(STAMP_PREFIX):
            vendored += 1
            continue
        read += 1
        names_rw = "reusable-workflows" in text.lower()
        for n, line in enumerate(lines, 1):
            what = next((f"SHA {s[:12]}" for s in map(str.lower, HEX40_RE.findall(line)) if s in live_shas), None)
            if what is None and names_rw:
                what = next((f"tag {t}" for t, rx in sorted(tag_res.items()) if rx.search(line)), None)
            if what:
                hits.append(f"HARDCODED_PIN {rel}:{n}: a live RW pin ({what}) is written into the file; "
                            f"read it from the workflows instead")
    return hits, read, vendored, missing


def own_repo(root, strict=True):
    """The repo THIS clone is: its origin URL first; GITHUB_REPOSITORY only when there is no origin. Both present
    and different is a Fatal when `strict` (a verifier is configured: a caller's clone run with another repo's env
    var must not borrow its identity), else the clone is "not own" (None). None when neither says."""
    origin, env = repo_slug(root), os.environ.get("GITHUB_REPOSITORY")
    if origin and env and origin.lower() != env.lower():
        if not strict:
            return None
        raise Fatal(f"the clone's origin ({origin}) and GITHUB_REPOSITORY ({env}) disagree about which repo this is")
    return origin or env or None


VERIFIER_TIMEOUT = 120  # seconds; a constant (a config key only when an adopter needs one)
VERIFIER_MARKER = "WORKFLOW_PREFLIGHT_IN_VERIFIER"
# make's run-state (an outer -i/-n/-t/-q would make the inner make exit 0 unchecked) plus MAKE (`MAKE=true` turns every
# `$(MAKE) x` recipe line into `true x`); removing all nine can only make the run stricter
VERIFIER_ENV_SCRUB = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKELEVEL", "MAKEFILES", "MAKEOVERRIDES",
                      "MAKE_TERMOUT", "MAKE_TERMERR", "MAKE")
COUNT_LINE_RE = re.compile(r"own-pins-examined: ([0-9]+)")
CANON_TARGET = r"(?:\.github/workflows/[A-Za-z0-9._-]+\.yml|actions/[A-Za-z0-9._-]+)"


def canon_pin_re(repo):
    """The own-pin shape a verifier reads (stamp_version.py INNER_RE), with the repo exactly as the config writes it."""
    return re.compile(r"^[ \t]*(?:-[ \t]+)?uses:[ \t]*['\"]?" + re.escape(repo) + "/" + CANON_TARGET + r"@[^\s'\"#]+")


def verifier_reads(root, p, text):
    """True when `p` is a file the verifier reads: a `.yml` directly in <root>/.github/workflows with `workflow_call:`."""
    return p.parent == root / ".github" / "workflows" and p.suffix == ".yml" and "workflow_call:" in text


def is_canonical(root, p, text, line, repo):
    return verifier_reads(root, p, text) and bool(canon_pin_re(repo).match(line))


def canonical_count(root, repo):
    """How many lines of the canonical shape the repo has (any ref form): the number the verifier must report."""
    d, rx, n = root / ".github" / "workflows", canon_pin_re(repo), 0
    for p in sorted(d.glob("*.yml")) if d.is_dir() else []:
        try:
            text = p.read_text()
        except (OSError, UnicodeDecodeError):
            continue
        if verifier_reads(root, p, text):
            n += sum(1 for ln in text.splitlines() if rx.match(ln))
    return n


class VerifierFacts:
    """What happened when the verifier ran; `verifier_verdict` turns it into a finding or None."""

    def __init__(self, verifier):
        self.verifier, self.started, self.timed_out = verifier, False, False
        self.exit_code, self.seconds, self.output, self.error = None, 0.0, "", ""
        self.repo, self.deferred, self.shallow = None, None, False


def verifier_splits(verifier):
    """True when `self_callee.verifier` splits into words (an unbalanced quote does not)."""
    try:
        shlex.split(verifier)
    except ValueError:
        return False
    return True


def kill_group(proc, grace=0):
    """End the process group `proc` leads. grace 0: SIGKILL at once (the verifier). grace > 0: SIGTERM, wait up to
    `grace` s for the leader (git removes its lock files on SIGTERM, never on SIGKILL), then SIGKILL for any straggler."""
    def send(n):
        try:
            os.killpg(proc.pid, n)
        except (ProcessLookupError, PermissionError):
            pass  # nothing left to kill: an empty group, or only the exited, not yet reaped child (macOS)
    if grace:
        send(signal.SIGTERM)
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass
    send(signal.SIGKILL)


def run_group(argv, cwd, env, stdin, stdout, stderr, timeout, grace, pass_fds=()):
    """Run `argv` in its own session so a timeout, Ctrl-C, SIGTERM or SIGHUP ends the whole process group (spec 3.2),
    and reap it before returning. Returns (started, exit_code, timed_out, error); never raises for a command that
    fails. The shared start / arm / kill / reap part of the verifier and the git reader; `grace` is kill_group's."""
    state = {"armed": False, "sig": None, "proc": None}
    installed = {}
    started, exit_code, timed_out, error = False, None, False, ""

    def stop(n):
        if n == signal.SIGINT:
            raise KeyboardInterrupt
        raise SystemExit(128 + n)

    def handler(signum, frame):
        for s in installed:  # a repeat must not interrupt the clean-up; only our own handler is replaced
            if signal.getsignal(s) is handler:
                signal.signal(s, signal.SIG_IGN)
        if state["sig"] is None:
            state["sig"] = signum
        if state["armed"]:
            kill_group(state["proc"], grace)
            stop(state["sig"])

    if threading.current_thread() is threading.main_thread():
        for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            cur = signal.getsignal(s)
            mine = cur is signal.default_int_handler if s == signal.SIGINT else (
                cur is not None and cur != signal.SIG_IGN)  # None: installed from C, cannot be put back
            if mine:  # SIGINT only when it is Python's own; an ignored or caller-set handler stays
                installed[s] = cur
        for s in installed:
            signal.signal(s, handler)
    try:
        try:
            proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=stdin, stdout=stdout, stderr=stderr,
                                    start_new_session=True, pass_fds=pass_fds)
        except (OSError, ValueError) as e:
            error = str(e)
        else:
            state["proc"] = proc
            started = True
            try:
                state["armed"] = True
                if state["sig"] is not None:
                    stop(state["sig"])
                try:
                    exit_code = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
            finally:
                kill_group(proc, grace)
                proc.wait()
                state["armed"] = False
    finally:
        try:
            proc = state["proc"]
            if proc is not None and proc.returncode is None:  # a raise skipped the inner clean-up: nothing may linger
                kill_group(proc, grace)
                proc.wait()
                state["armed"] = False
        finally:
            for s, old in installed.items():
                signal.signal(s, old)
    if state["sig"] is not None:
        stop(state["sig"])
    return started, exit_code, timed_out, error


def run_verifier(root, verifier, env=None):
    """Run the configured verifier once: no shell, cwd = the repo root, stdin /dev/null, output into a temp file, in its
    own session so a timeout, Ctrl-C, SIGTERM or SIGHUP kills the whole process group (spec 3.2). Never raises for a
    verifier that fails: the outcome is in the returned facts."""
    argv = shlex.split(verifier)
    if not argv:
        raise Fatal("self_callee.verifier is empty")
    child_env = {k: v for k, v in (os.environ if env is None else env).items() if k not in VERIFIER_ENV_SCRUB}
    child_env[VERIFIER_MARKER] = "1"
    facts = VerifierFacts(verifier)
    with tempfile.TemporaryFile() as out:
        t0 = time.monotonic()
        facts.started, facts.exit_code, facts.timed_out, facts.error = run_group(
            argv, root, child_env, subprocess.DEVNULL, out, subprocess.STDOUT, VERIFIER_TIMEOUT, 0)
        facts.seconds = time.monotonic() - t0
        out.seek(0)
        facts.output = out.read().decode("utf-8", errors="replace")
    return facts


def verifier_tail(output):
    lines = [ln for ln in output.splitlines()]
    if not any(ln.strip() for ln in lines):
        return "    | (no output)"
    return "\n".join("    | " + ln for ln in lines[-20:])


def verifier_verdict(facts, expected_count):
    """None when the verifier passed and counted `expected_count` pins; else the VERIFIER_FAILED finding text."""
    n = facts.deferred if facts.deferred is not None else expected_count
    where = f" into {facts.repo}" if facts.repo else ""
    head = f"VERIFIER_FAILED `{facts.verifier}`"
    nopass = f"{n} own SHA pin(s){where} have no passing check."
    if not facts.started:
        return f"{head} could not be started ({facts.error}); {nopass}"
    if facts.timed_out:
        return (f"{head} did not finish within {VERIFIER_TIMEOUT}s and was killed with its child processes; {nopass} "
                f"Its last lines:\n{verifier_tail(facts.output)}")
    if facts.exit_code != 0:
        msg = (f"{head} exited {facts.exit_code} after {facts.seconds:.1f}s; {nopass} Its last lines:\n"
               f"{verifier_tail(facts.output)}")
        if facts.shallow:
            msg += ("\n    This clone is SHALLOW. If the verifier reads history or tags, that is the cause. In CI give "
                    "this job a full\n    clone: `fetch-depth: 0` under `with:` of its actions/checkout step. Locally: "
                    "`git fetch --unshallow --tags`.")
        return msg
    counts = []
    for ln in facts.output.splitlines():
        m = COUNT_LINE_RE.fullmatch(ln.rstrip())
        if m:
            counts.append(int(m.group(1)))
    if len(counts) != 1:
        return (f"{head} exited 0 but printed no `own-pins-examined: N` line (or more than one); {nopass} A verifier "
                f"prints that line only when every own pin it examined passed. So it did not run, or it failed and the "
                f"failure was ignored (a `-` recipe prefix, `.IGNORE`, `-i`, `|| true`), or it does not print the line. "
                f"Its last lines:\n{verifier_tail(facts.output)}")
    if counts[0] != expected_count:
        return (f"{head} exited 0 and examined {counts[0]} own pins, but this repo has {expected_count} of the canonical "
                f"shape (`O/R/.github/workflows/X.yml@...` or `O/R/actions/X@...` in a `workflow_call` workflow); the "
                f"verifier and workflow-preflight disagree on what an own pin is. Its last lines:\n"
                f"{verifier_tail(facts.output)}")
    return None


def shallow_clone(root):
    try:
        p = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-shallow-repository"], capture_output=True,
                           text=True, timeout=30, env=rw_git_env())
    except (OSError, subprocess.SubprocessError):
        return False
    return p.returncode == 0 and p.stdout.strip() == "true"


def self_pin_check(root, scope, n_deferred, shape_pins, memo=None):
    """Run the verifier once for `n_deferred` own pins. Returns (findings, notes). Fatal when lint/calls were
    re-entered by the verifier itself. `memo` (one dict per `lint` process): the first call stores what it ran; a later
    call in the same process reuses it (Option R: the verifier runs once per lint, not once per stage) and still
    compares the count with its own rule, reporting a failure only once."""
    repo, verifier = scope
    if os.environ.get(VERIFIER_MARKER):
        raise Fatal(f"self_callee.verifier `{verifier}` runs workflow-preflight itself (lint/calls were re-entered "
                    f"while it ran); name a command that does not call lint or calls")
    expected = canonical_count(root, repo)
    if memo is not None and memo.get("facts") is not None:
        facts = memo["facts"]
        facts.deferred = n_deferred
        verdict = verifier_verdict(facts, expected)
        findings, notes = ([verdict] if verdict and not memo["failed"] else []), []
        if not verdict:
            notes.append(f"{n_deferred} own SHA pin(s) into {repo} not tag-checked here: `{verifier}` exited 0 and examined "
                         f"{expected} of {expected} canonical own pins (the run above, not re-run)")
        return findings, notes
    facts = run_verifier(root, verifier)
    facts.repo, facts.deferred = repo, n_deferred
    if facts.started and not facts.timed_out and facts.exit_code != 0:
        facts.shallow = shallow_clone(root)
    verdict = verifier_verdict(facts, expected)
    if memo is not None:
        memo["facts"], memo["failed"] = facts, verdict is not None
    findings, notes = ([verdict], []) if verdict else ([], [
        f"{n_deferred} own SHA pin(s) into {repo} not tag-checked here: `{verifier}` exited 0 and examined "
        f"{expected} of {expected} canonical own pins ({facts.seconds:.1f}s)"])
    if shape_pins:
        notes.append(self_pin_check_shape_note(repo, shape_pins))
    return findings, notes


def self_pin_check_shape_note(repo, shape_pins):
    shown = ", ".join(f"{w} ({why})" for w, why in shape_pins[:5])
    more = f", +{len(shape_pins) - 5} more" if len(shape_pins) > 5 else ""
    return (f"{len(shape_pins)} own pin(s) into {repo} are outside the shape `self_callee.verifier` covers and "
            f"were tag-checked like any other pin: {shown}{more}")


def self_pin_scope(root, cfg):
    """(repo, verifier) when the config names a verifier for pins into the repo's OWN repository, else None.
    Raises Fatal when the repo is not the clone's own (a caller cannot copy the setting to switch the tag
    check off for its pins of another repo)."""
    sc = cfg.get("self_callee")
    if not sc or not sc.get("verifier"):
        return None
    me = own_repo(root)
    if not me or me.lower() != sc["repo"].lower():
        raise Fatal(f"self_callee.verifier is accepted only from the repo it names: self_callee.repo is {sc['repo']} "
                    f"but this clone's own repo is {me or 'unknown (no origin URL, no GITHUB_REPOSITORY)'}")
    return sc["repo"], sc["verifier"]


def local_commit_text(root, sha, rel):
    """Text of `rel` at commit `sha` read from the clone, or None when the clone does not have both."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        # `SHA^{commit}` peels a tag object to its commit, so the sha must resolve to ITSELF: only a commit does
        v = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}"],
                           capture_output=True, text=True, timeout=30, env=env)
        if v.returncode != 0 or v.stdout.strip() != sha:
            return None
        p = subprocess.run(["git", "-C", str(root), "show", f"{sha}:{rel}"], capture_output=True, text=True,
                           timeout=30, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def cmd_lint(root, cfg, args):
    scope = self_pin_scope(root, cfg)
    n_deferred = 0
    rw = cfg.get("rw_pins")
    if "rw_pins" in cfg:
        errors, no_reason = validate_rw_pins(rw)
        if no_reason:
            print("\n".join(no_reason))
            raise Fatal(f"{len(no_reason)} rw_pins entr(ies) without a reason")
        if errors:
            raise Fatal("; ".join(errors))
        tracked = rw_tracked_files(root)
    tools = cfg.get("tools", {})
    for t in ("actionlint", "shellcheck"):
        if not tools.get(t):
            raise Fatal(f"lint needs tools.{t} in {CONFIG_NAME} (the pinned version)")
    al = tool_path(args.actionlint, "actionlint")
    sc = str(Path(tool_path(args.shellcheck, "shellcheck")).resolve())
    for name, path, flag, prefix in (("actionlint", al, "-version", None), ("shellcheck", sc, "--version", "version")):
        have = first_version(path, flag, prefix)
        if norm(have) != norm(tools[name]):
            raise Fatal(f"version mismatch: {name} ({path}) reports {have or 'nothing'}, config pins {tools[name]}")

    # Canary: a wrong shellcheck path prints `Rule "shellcheck" was disabled` and exits 0.
    with tempfile.TemporaryDirectory(prefix="workflow-preflight-canary-") as d:
        cf = Path(d) / "canary.yml"
        cf.write_text(CANARY)
        p = subprocess.run([al, "-no-color", f"-shellcheck={sc}", str(cf)], capture_output=True, text=True)
    if "SC2086" not in p.stdout + p.stderr:
        raise Fatal("canary failed: actionlint did not report SC2086 for `echo $FOO`; shellcheck did not really run")

    files = workflow_files(root)
    findings = []
    if files:
        p = subprocess.run([al, "-no-color", f"-shellcheck={sc}"] + [str(f.relative_to(root)) for f in files],
                           capture_output=True, text=True, cwd=root)
        if p.returncode not in (0, 1):
            raise Fatal(f"actionlint failed to run (rc={p.returncode}): {(p.stderr or p.stdout).strip()[:300]}")
        findings += [f"ACTIONLINT {ln}" for ln in p.stdout.splitlines() if re.match(r"^\S+:\d+:\d+: ", ln)]

    uses = checked = 0
    to_verify, rw_refs, shape_pins = [], [], []

    def org_ref(src, rel, n, line, target, path, ref, kind="file"):
        # kind: "canon" = an own pin of the shape the verifier reads; else why it is not ("shape" or "file")
        """One ref into the org repo: the form rule (exact tag, or SHA + `# vX.Y.Z`), and a record for the pin pass."""
        nonlocal n_deferred
        where = f"{rel}:{n}"
        rec = {"src": src, "file": rel, "line": n, "where": where, "rw": path[len(ORG_REPO) + 1:], "tag": None, "sha": None}
        rw_refs.append(rec)
        if TAG_RE.fullmatch(ref):
            rec["tag"] = ref
            return
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            findings.append(f"UNPINNED {where}: {target} must be an exact tag vX.Y.Z or a 40-hex SHA with a # vX.Y.Z comment")
            return
        c = TAG_COMMENT_RE.search(line)
        if not c:
            findings.append(f"NO_TAG_COMMENT {where}: {target} is a SHA pin without a `# vX.Y.Z` comment naming its tag")
        else:
            rec["tag"], rec["sha"] = c.group(1), ref
            if scope and kind == "canon":
                n_deferred += 1  # an own pin of the canonical shape: the repo's verifier checks it, not the comment tag
            else:
                if scope and (path.lower() + "/").startswith(scope[0].lower() + "/"):
                    shape_pins.append((where, kind))
                to_verify.append((where, target, ref, c.group(1)))

    for f in files:
        text = f.read_text()
        reads = bool(scope) and verifier_reads(root, f, text)
        for n, line in enumerate(text.splitlines(), 1):
            m = USES_RE.match(line)
            if not m or line.lstrip().startswith("#"):
                continue
            uses += 1
            target = m.group(1)
            path, _, ref = target.partition("@")
            where = f"{f.relative_to(root)}:{n}"
            if (path.lower() + "/").startswith(ORG_REPO + "/"):
                checked += 1
                kind = "file" if not reads else ("canon" if canon_pin_re(scope[0]).match(line) else "shape")
                org_ref("wf", str(f.relative_to(root)), n, line, target, path, ref, kind)
                continue
            if path.startswith(("./", "docker://")) or "/.github/workflows/" in path:
                continue
            checked += 1
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                findings.append(f"UNPINNED {f.relative_to(root)}:{n}: {target} is not pinned to a full commit SHA")
    missing_actions = 0
    if "rw_pins" in cfg:
        # RW-only pass over the repo's own tracked composite actions: no other `uses:` line is read or counted.
        for rel in tracked:
            if Path(rel).name not in ("action.yml", "action.yaml"):
                continue
            p = root / rel
            try:
                text = p.read_bytes().decode("utf-8", "replace") if p.is_file() else None
            except OSError:
                text = None
            if text is None:
                missing_actions += 1
                continue
            for n, line in enumerate(text.splitlines(), 1):
                m = USES_RE.match(line)
                if not m or line.lstrip().startswith("#"):
                    continue
                path, _, ref = m.group(1).partition("@")
                if (path.lower() + "/").startswith(ORG_REPO + "/"):
                    org_ref("act", rel, n, line, m.group(1), path, ref)
    notes, resolved, offline_why = [], {}, None
    memo = {}  # what the verifier did, for the calls stage below (Option R: it runs once per lint)
    if to_verify and not args.offline:  # one reader ls-remote answers every comment tag (plan 5.3); the calls stage reuses it
        reader_begin(root)
        READER["tagq"] = read_org_tags([t for _, _, _, t in to_verify])
        if READER["tagq"]["status"] == "ok":
            memo["prior"] = {ORG_REPO: {"refs": READER["tagq"]["refs"], "tags": READER["tagq"]["tags"]}}
    for where, target, sha, tag in to_verify:
        if tag not in resolved and offline_why is None and not args.offline:
            try:
                resolved[tag] = remote_tag_sha(tag)
            except NetworkUnavailable as e:
                offline_why = str(e)
        if args.offline or offline_why is not None:
            continue
        if resolved[tag] != sha:
            findings.append(f"TAG_SHA_MISMATCH {where}: {tag} "
                            + (f"points at {resolved[tag]}" if resolved[tag] else "does not exist")
                            + f", but the pin is {sha}")
    if to_verify and (args.offline or offline_why is not None):
        print(f"WARNING: tag/SHA NOT verified (offline): {len(to_verify)} SHA pin(s) into {ORG_REPO} "
              f"were not checked against their # vX.Y.Z tag"
              + ("" if args.offline else f" ({offline_why})"))
        if in_ci() and offline_why is not None:  # Q4 (owner 2026-12-13): in CI an unreachable tag-comment check is a failure
            findings.append(f"CANNOT-VERIFY tag/SHA: {len(to_verify)} SHA pin(s) into {ORG_REPO} could not be checked against "
                            f"their # vX.Y.Z tag ({offline_why}); in CI this is a failure, not a skip")
    elif to_verify:
        notes.append(f"{len(to_verify)} tag/SHA pin(s) into {ORG_REPO} verified against the remote")
    if n_deferred:
        v_findings, v_notes = self_pin_check(root, scope, n_deferred, shape_pins, memo)
        findings += v_findings
        notes += v_notes
    elif shape_pins:
        notes.append(self_pin_check_shape_note(scope[0], shape_pins))
    summary = f"examined: {len(files)} workflows, {uses} uses: lines ({checked} third-party checked)"
    warns, examined, what = [], len(files) and uses, "uses: lines"
    if "rw_pins" in cfg:
        usable = [r for r in rw_refs if r["tag"]]
        pin_findings, pin_notes, st = rw_pin_pass(rw, usable)
        findings += pin_findings
        notes += pin_notes
        if st["sha_sets"] and (args.offline or offline_why is not None):
            print(f"WARNING: {st['sha_sets']} pin-group comparison(s) rest on an unverified # vX.Y.Z comment "
                  f"(CANNOT-VERIFY offline)")
        hits, read, vendored, missing = rw_guard(root, tracked, usable)
        enforce = rw.get("hardcoded", {}).get("enforce", False)
        if enforce:
            findings += hits
            if read == 0 and examined:
                examined, what = 0, "test files (hardcoded.enforce is on)"
        else:
            warns = ["WARN " + h for h in hits]
            notes.append("the hardcoded-pin guard is not enforced for this repo "
                         "(set \"rw_pins\": {\"hardcoded\": {\"enforce\": true}} to fail on hits)")
        n_act = sum(1 for r in rw_refs if r["src"] == "act")
        summary += (f"; rw_pins: {len(rw_refs)} RW refs ({len(rw_refs) - n_act} in workflows, {n_act} in action files, "
                    f"{len(rw_refs) - len(usable)} unresolved), {st['groups']} groups, {st['holds']} holds covering "
                    f"{st['held']} refs, {st['ungrouped']} ungrouped, {read} test files read "
                    f"({vendored} vendored skipped, {missing + missing_actions} missing)")
    # The calls stage (owner 2026-12-13, Q1 A): after lint's own checks, whatever their result, in this process.
    emit(findings, warns, summary, notes)
    stage = calls_stage(root, args, cfg, memo)
    emit(stage["findings"], stage["warns"], stage["summary"], stage["notes"], stage["tail"])
    every = findings + stage["findings"]
    rc = verdict_line(every, warns + stage["warns"], examined if not examined else stage["examined"],
                      what if not examined else "calls")
    return 2 if any(f.startswith("CANNOT-VERIFY") for f in every) else rc


# ---------------------------------------------------------------- parity

MATRIX_REF_RE = re.compile(r"^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$")


def with_values(job, v):
    """[(value, label)] a `with:` input takes. A literal is itself. A pure `${{ matrix.KEY }}` is
    every literal value of KEY in strategy.matrix, `include:` entries too, labelled `(matrix.KEY)`.
    Any other expression cannot be resolved here and yields nothing."""
    if v is None:
        return []
    if "${{" not in str(v):
        return [(v, "")]
    m = MATRIX_REF_RE.match(str(v).strip())
    mx = (job.get("strategy") or {}).get("matrix") if m else None
    if not isinstance(mx, dict):
        return []
    k = m.group(1)
    vals = mx.get(k)
    vals = list(vals) if isinstance(vals, list) else [] if vals is None else [vals]
    vals += [inc[k] for inc in (mx.get("include") or []) if isinstance(inc, dict) and k in inc]
    return [(x, f" (matrix.{k})") for x in vals if "${{" not in str(x)]


def pin_findings(wfs, cfg):
    """(key, message) for every tool / toolchain version in a workflow that differs from config."""
    out, seen = [], set()
    tools, chain = cfg.get("tools", {}), cfg.get("toolchain", {})
    overrides = cfg.get("toolchain_overrides", {})

    def drift(wf, what, have, want):
        if norm(have) != norm(want) and (wf, what, have) not in seen:
            seen.add((wf, what, have))
            out.append(f"{wf}: {what} is {have}, config pins {want}")

    for w in wfs:
        for jid, job in w["jobs"].items():
            ov = overrides.get(f"{w['name']}:{jid}") or {}  # per-job override: this job only
            for st in steps_of(job):
                use = str(st.get("uses", "")).split("@")[0]
                if use in SETUP_ACTIONS:
                    key, field = SETUP_ACTIONS[use]
                    want = ov.get(key, chain.get(key))
                    for v, lbl in with_values(job, (st.get("with") or {}).get(field)) if want is not None else []:
                        drift(f"{w['name']}:{jid}" if key in ov else w["name"], f"{field}{lbl}", v, want)
                if use == "golangci/golangci-lint-action" and "golangci-lint" in tools:
                    for v, lbl in with_values(job, (st.get("with") or {}).get("version")):
                        drift(w["name"], f"golangci-lint version{lbl}", v, tools["golangci-lint"])
                # an action named for the tool (raven-actions/actionlint): its own `version` input
                tool_action = use.rsplit("/", 1)[-1]
                if tool_action in tools and tool_action != "golangci-lint-action":
                    for v, lbl in with_values(job, (st.get("with") or {}).get("version")):
                        if VERSION_RE.search(str(v)):
                            drift(w["name"], f"{tool_action} version{lbl}", VERSION_RE.search(str(v)).group(1),
                                  tools[tool_action])
                for text in step_strings(st):
                    for tool, want in tools.items():
                        # boundaries are alphanumeric only: `shellcheck-v0.11.0` and `-shellcheck=` ARE names
                        pat = rf"(?<![A-Za-z0-9]){re.escape(tool)}(?![A-Za-z0-9])[^\n]{{0,60}}?{VERSION_RE.pattern}"
                        for m in re.finditer(pat, text):
                            # the version belongs to the nearest tool: another tool's name between
                            # this one and the version means it is that tool's (shellcheck vX near actionlint)
                            between = text[m.start():m.start(1)][len(tool):]
                            if any(re.search(rf"(?<![A-Za-z0-9]){re.escape(o)}(?![A-Za-z0-9])", between)
                                   for o in (set(tools) | KNOWN_TOOLS) - {tool}):
                                continue
                            drift(w["name"], f"{tool} version", m.group(1), want)
    return out


SCRATCH_CHECK = "GIT_CONFIG_GLOBAL=/dev/null git check-ignore -q .scratch/probe"


def scratch_ignore(root):
    """F-036: `.scratch/` must be ignored by the repo's own .gitignore. A push run with
    GIT_CONFIG_GLOBAL=/dev/null drops the global excludes, and laptop_status.sh then refuses the
    push as "tree dirty". Git itself answers, so every pattern form counts. Returns (finding, note)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}  # a hook's GIT_DIR names another repo
    env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")

    def git(*a):
        return subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True, env=env)

    top = git("rev-parse", "--show-toplevel")
    if top.returncode != 0 or Path(top.stdout.strip()).resolve() != Path(root).resolve():
        return None, f"scratch-ignore: skipped, {root} is not a git repo's top level"
    fix = f"add the line `.scratch/` to this repo's .gitignore (check: {SCRATCH_CHECK})"
    if git("check-ignore", "-q", ".scratch/probe").returncode != 0:
        return f"SCRATCH_NOT_IGNORED .scratch/ is not ignored without the global git config; {fix}", None
    src = git("check-ignore", "-v", ".scratch/probe").stdout.split(":", 1)[0]
    if Path(src).name != ".gitignore":
        return f"SCRATCH_NOT_IGNORED .scratch/ is ignored only by {src} (this clone only); {fix}", None
    return None, f"scratch-ignore: .scratch/ ignored by {src}"


def cmd_parity(root, cfg, args):
    jobs_cfg = cfg.get("jobs", {})
    errors, no_reason = validate_jobs(jobs_cfg)
    overrides = cfg.get("toolchain_overrides", {})
    e2, n2 = validate_overrides(overrides)
    errors, no_reason = errors + e2, no_reason + n2
    if no_reason:
        print("\n".join(no_reason))
        raise Fatal(f"{len(no_reason)} waiver(s) without a reason")
    if errors:
        raise Fatal("; ".join(errors))
    wfs = load_workflows(root)
    scoped = [(w, jid, job) for w in wfs if w["triggers"] & PARITY_TRIGGERS for jid, job in w["jobs"].items()]
    keys = {f"{w['name']}:{jid}" for w, jid, _ in scoped}
    mapped = sum(1 for k in keys if "local" in jobs_cfg.get(k, {}))
    waived = sum(1 for k in keys if "waiver" in jobs_cfg.get(k, {}))
    summary = (f"examined: {len(wfs)} workflows, {len(scoped)} in-scope jobs, "
               f"{mapped} mapped, {waived} waived")
    if not wfs or not scoped:
        print(summary)
        trig = [w["name"] for w in wfs if w["triggers"] & PARITY_TRIGGERS]
        raise Fatal("0 in-scope jobs" + (f" although {trig} has a push/pull_request trigger" if trig else
                                         " (no workflow with a push/pull_request/merge_group trigger)"))

    findings, warns = [], []
    mode = cfg.get("parity_mode", "by-construction")
    log = None
    if args.gate_log:
        gl = Path(args.gate_log)
        if not gl.is_file():
            raise Fatal(f"--gate-log {gl} does not exist")
        log = gl.read_text()
    unverified, not_local = [], []

    for w, jid, job in scoped:
        key = f"{w['name']}:{jid}"
        e = jobs_cfg.get(key)
        if e is None:
            findings.append(f"UNMAPPED {key}: no entry in {CONFIG_NAME} jobs (map it to a local step or waive it)")
            continue
        if "waiver" in e:
            if e["waiver"] == "opt-in-slow":
                not_local.append(key)
            continue
        cmd, marker = e["local"].strip(), e.get("marker")
        for st in steps_of(job):
            for use in INSTALL_AND_RUN:
                if str(st.get("uses", "")).split("@")[0] == use:
                    findings.append(f"DIVERGED {key}: step uses {use}, which installs and runs the tool in one "
                                    "step; the laptop cannot run the same thing (waive the job or call the local command)")
        if mode == "by-construction" and cmd.startswith("make "):
            if cmd not in run_lines(job):
                findings.append(f"DIVERGED {key}: no run step is exactly `{cmd}`")
        elif not marker:
            findings.append(f"NO_PROOF {key}: `{cmd}` is not a CI `make` step; add a marker the local gate prints "
                            f"({MARKER_PREFIX}<name>), a map entry alone proves nothing")
        if marker:
            if log is None:
                unverified.append(f"{key}={marker}")
            elif MARKER_PREFIX + marker not in log:
                findings.append(f"NO_MARKER {key}: gate log has no `{MARKER_PREFIX}{marker}` line, the step did not run")

    for k in sorted(set(jobs_cfg) - keys):
        findings.append(f"STALE {k}: no such in-scope job (deleted, renamed, or its workflow is not push/PR-triggered)")

    all_jobs = {f"{w['name']}:{jid}" for w in wfs for jid in w["jobs"]}
    for k, e in sorted(overrides.items()):
        if k not in all_jobs:
            findings.append(f"STALE {k}: toolchain_overrides names a job that does not exist")
            continue
        for lang in TOOLCHAIN_LANGS:
            if lang in e and lang in cfg.get("toolchain", {}) and norm(e[lang]) == norm(cfg["toolchain"][lang]):
                findings.append(f"REDUNDANT_OVERRIDE {k}: {lang} {e[lang]} equals toolchain.{lang}; delete the override")

    want_go = cfg.get("toolchain", {}).get("go")
    if want_go:
        have = local_go_version()
        if have is None:
            raise Fatal("toolchain.go is set but `go env GOVERSION` could not be read (CANNOT-VERIFY)")
        if norm(have) != norm(want_go):
            findings.append(f"TOOLCHAIN_DRIFT local go is {have}, config pins {want_go}")

    pins = pin_findings(wfs, cfg)
    adopted = cfg.get("adopted")
    in_grace = adopted and (today() - datetime.date.fromisoformat(str(adopted))).days < GRACE_DAYS
    for p in pins:
        (warns if in_grace else findings).append(("WARN " if in_grace else "") + f"PIN_DRIFT {p}")

    notes = []
    if not_local:
        notes.append(f"{len(not_local)} CI job(s) not run locally: {', '.join(not_local)}")
    if unverified:
        notes.append(f"markers unverified (no --gate-log): {', '.join(unverified)}")
    finding, note = scratch_ignore(root)
    findings += [finding] if finding else []
    notes += [note] if note else []
    return finish(findings, warns, summary, notes=notes)


# ---------------------------------------------------------------- refs / dispatch-check

# One scan over an expression: a quoted literal is skipped whole (so 'secrets.X' in a string is not a
# reference); otherwise `secrets.X`, `secrets['X']`, `vars.X`, `secrets[<expr>]` or a bare context.
EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
TOKEN_RE = re.compile(r"""'(?:[^']|'')*'|(?<![\w.])(secrets|vars)(?:\.([A-Za-z_]\w*)|\[\s*'([^']*)'\s*\]|(\[)|(?![\w.\[]))""")
GUARD_RE = re.compile(r"""(?<![\w.])(secrets|vars)\.([A-Za-z_]\w*)\s*[!=]=\s*''""")
REF_CONFIG_KEYS = {"optional", "dynamic", "dynamic_env"}
GH_TIMEOUT = 15


def expression_tokens(text, is_if):
    """Yield (kind, NAME-or-None) for every secrets/vars reference in the expressions of a string."""
    exprs = [m.group(1) for m in EXPR_RE.finditer(text)]
    if is_if and not exprs:
        exprs = [text]
    for expr in exprs:
        for m in TOKEN_RE.finditer(expr):
            if not m.group(1):
                continue
            kind = "secrets" if m.group(1) == "secrets" else "variables"
            name = m.group(2) or m.group(3)
            yield kind, (name.upper() if name else None)


def walk_strings(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from walk_strings(v, path + (str(k),))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk_strings(v, path + (i,))
    elif isinstance(node, str):
        yield path, node


def guard_names(cond):
    return {(("secrets" if m.group(1) == "secrets" else "variables"), m.group(2).upper())
            for m in GUARD_RE.finditer(cond)} if isinstance(cond, str) else set()


def validate_refs_config(cfg):
    r = cfg.get("refs", {})
    if not isinstance(r, dict):
        raise Fatal("config 'refs' must be an object")
    bad = sorted(set(r) - REF_CONFIG_KEYS)
    if bad:
        raise Fatal(f"config refs: unknown key(s) {bad}; allowed {sorted(REF_CONFIG_KEYS)}")
    for sect in REF_CONFIG_KEYS:
        if not isinstance(r.get(sect, {}), dict):
            raise Fatal(f"config refs.{sect} must be an object")
    short = []
    for sect in ("optional", "dynamic"):
        for k, reason in r.get(sect, {}).items():
            if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON:
                short.append(f"NO_REASON refs.{sect}['{k}']: needs a reason of at least {MIN_REASON} characters")
    for k, e in r.get("dynamic_env", {}).items():
        ok = isinstance(e, dict) and set(e) == {"values", "reason"} and isinstance(e["values"], list) and e["values"] \
            and all(isinstance(v, str) for v in e["values"])
        if not ok:
            raise Fatal(f"config refs.dynamic_env['{k}'] must be {{\"values\": [env names], \"reason\": ...}}")
        if len(str(e["reason"]).strip()) < MIN_REASON:
            short.append(f"NO_REASON refs.dynamic_env['{k}']: needs a reason of at least {MIN_REASON} characters")
    if short:
        print("\n".join(short))
        raise Fatal(f"{len(short)} refs waiver(s) without a reason")
    return r


def in_grace(cfg):
    adopted = cfg.get("adopted")
    return bool(adopted and (today() - datetime.date.fromisoformat(str(adopted))).days < GRACE_DAYS)


def scan_refs(wfs, rcfg):
    """Static half: every reference with its scope facts. No network."""
    jobs_n, refs, inherit, notes = 0, [], [], []
    for w in wfs:
        callee_only = w["triggers"] == {"workflow_call"}
        on = w["doc"].get("on", w["doc"].get(True))
        wc = on.get("workflow_call") if isinstance(on, dict) else None
        declared = {str(k).upper() for k in (wc.get("secrets") or {})} if isinstance(wc, dict) and isinstance(wc.get("secrets"), dict) else set()
        units = [(None, {k: v for k, v in w["doc"].items() if k != "jobs"})]
        units += [(jid, job) for jid, job in w["jobs"].items() if isinstance(job, dict)]
        for jid, job in units:
            jobs_n += jid is not None
            calling = jid is not None and isinstance(job.get("uses"), str)
            env, env_expr = None, False
            if jid is not None and not calling:
                env = job.get("environment")
                env = env.get("name") if isinstance(env, dict) else env
                env_expr = isinstance(env, str) and "${{" in env
                env = None if env_expr or env is None else str(env)
            if calling and job.get("secrets") == "inherit":
                inherit.append((w["name"], jid, job["uses"]))
            jg = guard_names(job.get("if")) if jid is not None else set()
            for path, text in walk_strings(job):
                step = path[1] if path[:1] == ("steps",) and len(path) > 1 and isinstance(path[1], int) else None
                g = set(jg)
                if step is not None and isinstance(job["steps"][step], dict):
                    g |= guard_names(job["steps"][step].get("if"))
                for kind, name in expression_tokens(text, path[-1] == "if"):
                    refs.append({"wf": w["name"], "job": jid, "kind": kind, "name": name, "env": env,
                                 "env_expr": env_expr, "calling": calling, "callee_only": callee_only,
                                 "slot": path[0] if path else None, "optional": (kind, name) in g,
                                 "declared": kind == "secrets" and name in declared,
                                 "pr": bool(w["triggers"] & {"pull_request", "pull_request_target"})})
    named_slots = sum(1 for r in refs if r["kind"] == "secrets" and r["name"] != "GITHUB_TOKEN") + len(inherit)
    return {"refs": refs, "jobs": jobs_n, "inherit": inherit, "named_slots": named_slots, "notes": notes}


class Names:
    """Secret/variable NAMES by scope. Upper-cased: GitHub treats names case-insensitively."""

    def __init__(self, repo, org, envs, dependabot=None):
        self.repo, self.org, self.envs, self.dependabot = repo, org, envs, dependabot

    def base(self, kind):
        return self.repo[kind] | self.org[kind]

    def env(self, e, kind):
        return self.envs.get(e, {}).get(kind, set())

    def describe(self):
        envs = ", ".join(f"{e} {len(v['secrets'])}/{len(v['variables'])}" for e, v in sorted(self.envs.items()))
        return (f"repo {len(self.repo['secrets'])}/{len(self.repo['variables'])}, "
                f"org-visible {len(self.org['secrets'])}/{len(self.org['variables'])}, "
                f"envs {len(self.envs)}[{envs}]")


def _pair(names_by_kind):
    return {k: {str(n).upper() for n in names_by_kind.get(k, [])} for k in ("secrets", "variables")}


def names_from_fixture(path, need_dependabot):
    try:
        d = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise Fatal(f"--names-file {path}: {e}")
    errors = d.get("errors", {})

    def get(key, items):
        if key in errors:
            raise Fatal(f"CANNOT-VERIFY: names for {key}: HTTP {errors[key]}")
        return [i["name"] if isinstance(i, dict) else i for i in items]  # project the name: never a value

    repo = _pair({k: get(f"repo.{k}", d.get("repo", {}).get(k, [])) for k in ("secrets", "variables")})
    org = _pair({k: get(f"org.{k}", d.get("org", {}).get(k, [])) for k in ("secrets", "variables")})
    get("environments", [])
    envs = {e: _pair({k: get(f"env:{e}.{k}", v.get(k, [])) for k in ("secrets", "variables")})
            for e, v in d.get("environments", {}).items()}
    dep = None
    if need_dependabot and "dependabot" in d:
        dep = {str(n).upper() for n in get("dependabot", d["dependabot"])}
    return Names(repo, org, envs, dep)


def names_from_gh(gh, repo, need_dependabot):
    from concurrent.futures import ThreadPoolExecutor
    from urllib.parse import quote

    def call(path, jq, upper=True):
        try:
            p = subprocess.run([gh, "api", "--paginate", path, "--jq", jq], capture_output=True, text=True,
                               timeout=GH_TIMEOUT)
        except OSError as e:
            raise Fatal(f"CANNOT-VERIFY: cannot run gh ({gh}): {e}")
        except subprocess.TimeoutExpired:
            raise Fatal(f"CANNOT-VERIFY: GET {path}: no answer within {GH_TIMEOUT}s")
        if p.returncode != 0:
            err = (p.stderr.strip().splitlines() or ["failed"])[0]
            raise Fatal(f"CANNOT-VERIFY: GET {path}: {err}")
        return [(ln.strip().upper() if upper else ln.strip()) for ln in p.stdout.splitlines() if ln.strip()]

    base = f"repos/{repo}"
    with ThreadPoolExecutor(max_workers=8) as ex:
        fixed = {"rs": f"{base}/actions/secrets?per_page=100", "rv": f"{base}/actions/variables?per_page=100",
                 "os": f"{base}/actions/organization-secrets?per_page=100",
                 "ov": f"{base}/actions/organization-variables?per_page=100"}
        jq = {"rs": ".secrets[].name", "rv": ".variables[].name", "os": ".secrets[].name", "ov": ".variables[].name"}
        futs = {k: ex.submit(call, p, jq[k]) for k, p in fixed.items()}
        fenv = ex.submit(call, f"{base}/environments?per_page=100", ".environments[].name", False)
        fdep = ex.submit(call, f"{base}/dependabot/secrets?per_page=100", ".secrets[].name") if need_dependabot else None
        got = {k: f.result() for k, f in futs.items()}
        env_names = fenv.result()  # environment names are not upper-cased: they are URL parts
        efuts = {(e, k): ex.submit(call, f"{base}/environments/{quote(e, safe='')}/{k}?per_page=100", f".{k}[].name")
                 for e in env_names for k in ("secrets", "variables")}
        envs = {e: {"secrets": set(efuts[(e, "secrets")].result()), "variables": set(efuts[(e, "variables")].result())}
                for e in env_names}
        dep = None
        if fdep:
            try:
                dep = set(fdep.result())
            except Fatal:
                dep = None
    return Names({"secrets": set(got["rs"]), "variables": set(got["rv"])},
                 {"secrets": set(got["os"]), "variables": set(got["ov"])}, envs, dep)


def classify(ref, names, envname):
    """None when the reference resolves, else the finding code."""
    n, kind = ref["name"], ref["kind"]
    if n in names.base(kind) or (envname and n in names.env(envname, kind)):
        return None
    elsewhere = [e for e in names.envs if e != envname and n in names.env(e, kind)]
    if not elsewhere:
        return "MISSING"
    if ref["calling"]:
        return "UNPROVEN" if kind == "secrets" and ref["slot"] == "secrets" else "ENV_ONLY_AT_CALLER"
    return "ENV_MISMATCH"


def evaluate_refs(scan, rcfg, cfg, names, repo, static):
    grace = in_grace(cfg)
    findings, warns, notes = {}, {}, []
    cnt = dict(S=0, V=0, D=0, O=0, T=0, K=0)

    def add(code, where, msg, graded=False):
        line = f"{code} {where}: {msg}"
        # UNPROVEN always warns (owner ruling 2026-10-21): no deadline escalation
        bucket = warns if code == "UNPROVEN" or (graded and grace) else findings
        bucket[("WARN " if bucket is warns else "") + line] = 1

    seen_env = set()
    for r in scan["refs"]:
        where = f"{r['wf']}:{r['job']}" if r["job"] else f"{r['wf']} (workflow level)"
        label = f"{'secrets' if r['kind'] == 'secrets' else 'vars'}.{r['name']}" if r["name"] else \
            f"{'secrets' if r['kind'] == 'secrets' else 'vars'}[<expr>]"
        if r["kind"] == "secrets" and r["name"] == "GITHUB_TOKEN":
            cnt["T"] += 1
            continue
        if r["callee_only"]:
            cnt["K"] += 1
            continue
        if r["env_expr"] and (where not in seen_env):
            seen_env.add(where)
            spec = rcfg.get("dynamic_env", {}).get(where)
            cnt["D"] += 1
            if not spec:
                add("DYNAMIC_ENV", where, "environment is an expression; list its possible values in refs.dynamic_env", True)
        if r["name"] is None:
            cnt["D"] += 1
            if where not in rcfg.get("dynamic", {}):
                add("DYNAMIC", where, f"{label} cannot be resolved statically; waive it in refs.dynamic with a reason", True)
            continue
        if r["optional"] or r["name"] in {k.upper() for k in rcfg.get("optional", {})}:
            cnt["O"] += 1
            continue
        cnt["S" if r["kind"] == "secrets" else "V"] += 1
        if r["declared"] or static or names is None:
            continue
        if r["env_expr"]:
            spec = rcfg.get("dynamic_env", {}).get(where)
            envs = spec["values"] if spec else [None]
        else:
            envs = [r["env"]]
        for e in envs:
            code = classify(r, names, e)
            if code == "ENV_MISMATCH" and r["env_expr"] and e is None:
                continue  # an unwaived expression environment is already reported as DYNAMIC_ENV
            if not code:
                continue
            at = f"environment {e}" if e else "no environment"
            if r["env"] is None and not e and r["calling"]:
                at = "the calling job (no environment)"
            if e and e not in names.envs:
                at += f" (no such environment among {sorted(names.envs)})"
            in_envs = sorted(x for x in names.envs if r["name"] in names.env(x, r["kind"]))
            msg = {"MISSING": f"{label} is in no scope this job can read (repo, org-visible, {at})",
                   "ENV_MISMATCH": f"{label} exists only in environment(s) {in_envs}; this job runs in {at}",
                   "ENV_ONLY_AT_CALLER": f"{label} exists only in environment(s) {in_envs}; a calling job has no environment, so it is empty here",
                   "UNPROVEN": f"{label} is an environment secret passed by name into a reusable workflow (in {in_envs}); GitHub documents it, no fleet run has proven it"}[code]
            add(code, where, msg, graded=(code == "UNPROVEN"))
        if r["pr"] and r["kind"] == "secrets" and names.dependabot is not None and r["name"] not in names.dependabot:
            warns[f"WARN DEPENDABOT_GAP {r['wf']}: {label} is not in Dependabot's secret store; a Dependabot PR gets it empty"] = 1
    for wfname, jid, uses in scan["inherit"]:
        if uses.startswith("./") or not repo:
            if not repo and not uses.startswith("./"):
                notes.append(f"caller org unknown (pass --repo O/R): INHERIT_CROSS_ORG not evaluated for {wfname}:{jid}")
            continue
        if uses.split("/")[0].lower() != repo.split("/")[0].lower():
            add("INHERIT_CROSS_ORG", f"{wfname}:{jid}",
                f"`secrets: inherit` into {uses.split('@')[0]} crosses orgs; inherit passes nothing there, pass each secret by name")
    return list(findings), list(warns), notes, cnt


def refs_summary(wfs, scan, cnt, names):
    R = sum(cnt[k] for k in "SVDOTK")
    s = (f"examined: {len(wfs)} workflows, {scan['jobs']} jobs, {R} references ({cnt['S']} secrets, {cnt['V']} vars, "
         f"{cnt['D']} dynamic, {cnt['O']} optional, {cnt['T']} GITHUB_TOKEN)")
    if cnt["K"]:
        s += f"; {cnt['K']} in callee-only workflows (not resolved here)"
    s += f"; live names: {names.describe()}" if names else "; static: no names fetched"
    return s, R


def run_refs(wfs, cfg, repo, loader, static, announce=False):
    """Shared by `refs` and `dispatch-check`. Returns (findings, warns, notes, summary)."""
    rcfg = validate_refs_config(cfg)
    scan = scan_refs(wfs, rcfg)
    if announce:
        print(f"named-slots: {scan['named_slots']}")
    if not wfs or not scan["jobs"]:
        print(f"examined: {len(wfs)} workflows, {scan['jobs']} jobs")
        raise Fatal("0 workflows/jobs examined; a check that looked at nothing proves nothing")
    names = None if static else loader(any(r["pr"] for r in scan["refs"]))
    findings, warns, notes, cnt = evaluate_refs(scan, rcfg, cfg, names, repo, static)
    summary, R = refs_summary(wfs, scan, cnt, names)
    if R == 0 and any(re.search(r"\b(?:secrets|vars)\.", w["text"]) for w in wfs):
        print(summary)
        raise Fatal("parser self-check: 0 references found although a workflow's text holds `secrets.` or `vars.` "
                    "(a reference outside ${{ }} or if:, or a parser gap); refusing to call this clean")
    return findings, warns, notes, summary


def find_gh(args):
    gh = args.gh or os.environ.get("WORKFLOW_PREFLIGHT_GH") or shutil.which("gh")
    if not gh:
        raise Fatal("CANNOT-VERIFY: gh is not installed")
    return gh


def names_loader(args, repo):
    if args.names_file:
        return lambda dep: names_from_fixture(args.names_file, dep)
    if not repo:
        raise Fatal("cannot tell which repo to read names from: pass --repo O/R (or --names-file / --static)")
    gh = find_gh(args)
    return lambda dep: names_from_gh(gh, repo, dep)


def cmd_refs(root, args):
    cfg_path = Path(args.config) if args.config else root / CONFIG_NAME
    cfg = load_config(cfg_path) if cfg_path.is_file() else {}
    repo = args.repo or repo_slug(root)
    wfs = load_workflows(root)
    loader = None if args.static else names_loader(args, repo)
    findings, warns, notes, summary = run_refs(wfs, cfg, repo, loader, args.static)
    return finish(findings, warns, summary, notes=notes + ([] if cfg else [f"no {CONFIG_NAME}: no refs waivers or grace in effect"]),
                  examined=len(wfs), what="workflows")


def fetch_remote_workflow(gh, repo, wf, ref):
    from urllib.parse import quote
    path = f"repos/{repo}/contents/.github/workflows/{wf}" + (f"?ref={quote(ref, safe='')}" if ref else "")
    try:
        p = subprocess.run([gh, "api", "-H", "Accept: application/vnd.github.raw+json", path],
                           capture_output=True, text=True, timeout=GH_TIMEOUT)
    except OSError as e:
        raise Fatal(f"CANNOT-VERIFY: cannot run gh ({gh}): {e}")
    except subprocess.TimeoutExpired:
        raise Fatal(f"CANNOT-VERIFY: GET {path}: no answer within {GH_TIMEOUT}s")
    if p.returncode != 0:
        raise Fatal(f"CANNOT-VERIFY: cannot read {wf} at ref {ref or '(default branch)'} of {repo}: "
                    f"{(p.stderr.strip().splitlines() or ['failed'])[0]}")
    return p.stdout


def dispatch_input_findings(w, pairs):
    on = w["doc"].get("on", w["doc"].get(True))
    if not (isinstance(on, dict) and "workflow_dispatch" in on) and "workflow_dispatch" not in w["triggers"]:
        return [f"NOT_DISPATCHABLE {w['name']}: no workflow_dispatch trigger at this ref; GitHub will answer 422"]
    spec = on.get("workflow_dispatch") if isinstance(on, dict) else None
    inputs = (spec or {}).get("inputs") or {} if isinstance(spec, dict) or spec is None else {}
    out = []
    for k in sorted(set(pairs) - set(inputs)):
        out.append(f"UNKNOWN_DISPATCH_INPUT {w['name']}: -f {k}=... is not declared under workflow_dispatch.inputs {sorted(inputs)}")
    for k, d in inputs.items():
        d = d if isinstance(d, dict) else {}
        if k not in pairs and d.get("required") and "default" not in d:
            out.append(f"MISSING_DISPATCH_INPUT {w['name']}: required input '{k}' is not passed with -f")
        if k in pairs and d.get("type") == "choice" and pairs[k] not in [str(o) for o in d.get("options", [])]:
            out.append(f"BAD_CHOICE {w['name']}: input '{k}'={pairs[k]!r} is not one of {d.get('options')}")
    return out


def cmd_dispatch_check(root, args):
    if not (args.repo and args.workflow):
        raise Fatal("usage: dispatch-check -R O/R <workflow.yml> --ref REF [-f k=v ...]")
    wf = args.workflow.rsplit("/", 1)[-1]
    if not wf.endswith((".yml", ".yaml")):
        raise Fatal(f"CANNOT-VERIFY: give the workflow FILE name (x.yml), not {args.workflow!r}")
    pairs = {}
    for kv in args.field or []:
        if "=" not in kv:
            raise Fatal(f"-f needs k=v, got {kv!r}")
        pairs[kv.split("=", 1)[0]] = kv.split("=", 1)[1]
    gh = find_gh(args)
    text = fetch_remote_workflow(gh, args.repo, wf, args.ref)
    w = parse_workflow_text(wf, text)
    cfg = {}
    cfg_path = Path(args.config) if args.config else root / CONFIG_NAME
    if cfg_path.is_file() and (args.config or (repo_slug(root) or "").lower() == args.repo.lower()):
        cfg = load_config(cfg_path)
    loader = names_loader(args, args.repo)
    findings, warns, notes, summary = run_refs([w], cfg, args.repo, loader, args.static, announce=True)
    findings = dispatch_input_findings(w, pairs) + findings
    notes.append("calls: not built yet (W3); callee contracts are not checked")
    return finish(findings, warns, summary, notes=notes, examined=1, what="workflows")


# ---------------------------------------------------------------- calls

class CalleeUnavailable(Exception):
    """kind 'bad_ref': the repo answers but the ref does not exist (a finding).
    kind 'cannot': offline, no gh, private cross-org 404 (CANNOT-VERIFY, exit 2). Tests replace the fetchers."""

    def __init__(self, kind, msg):
        super().__init__(msg)
        self.kind = kind


def _gh_api(gh, path, jq=None, raw=False):
    if not gh:
        raise CalleeUnavailable("cannot", "gh is not installed")
    cmd = [gh, "api"] + (["-H", "Accept: application/vnd.github.raw+json"] if raw else []) + [path] + (["--jq", jq] if jq else [])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=GH_TIMEOUT)
    except OSError as e:
        raise CalleeUnavailable("cannot", f"cannot run gh ({gh}): {e}")
    except subprocess.TimeoutExpired:
        raise CalleeUnavailable("cannot", f"GET {path}: no answer within {GH_TIMEOUT}s")
    return p


SHA_RE = re.compile(r"[0-9a-f]{40}")
TAG_OBJ_JQ = '.object.type + " " + .object.sha'


def _unreadable(gh, repo, ref, why):
    """`ref` did not resolve: a finding when the repo itself answers, else CANNOT-VERIFY."""
    if _gh_api(gh, f"repos/{repo}", jq=".full_name").returncode == 0:
        return CalleeUnavailable("bad_ref", f"{ref} does not resolve in {repo} ({why})")
    return CalleeUnavailable("cannot", f"cannot read {repo} ({why}); private or offline")


def resolve_ref(gh, repo, ref):
    """Commit SHA of `ref` in `repo`. A 40-hex ref is its own SHA (the fetch proves it exists). A
    tag-shaped ref goes through `git/ref/tags/REF` (spec 3.4), so a branch named like a tag is not taken
    for the tag; annotated tags are dereferenced to their commit. Tests replace this function."""
    from urllib.parse import quote
    if SHA_RE.fullmatch(ref):
        return ref
    if re.fullmatch(r"v\d[\w.\-]*", ref):
        p = _gh_api(gh, f"repos/{repo}/git/ref/tags/{quote(ref, safe='')}", jq=TAG_OBJ_JQ)
        for _ in range(5):  # tag object -> ... -> commit
            kind, _, sha = p.stdout.strip().partition(" ")
            if p.returncode != 0 or not SHA_RE.fullmatch(sha):
                break
            if kind == "commit":
                return sha
            if kind != "tag":
                break
            p = _gh_api(gh, f"repos/{repo}/git/tags/{sha}", jq=TAG_OBJ_JQ)
    else:
        p = _gh_api(gh, f"repos/{repo}/commits/{quote(ref, safe='')}", jq=".sha")
        if p.returncode == 0 and SHA_RE.fullmatch(p.stdout.strip()):
            return p.stdout.strip()
    raise _unreadable(gh, repo, ref, (p.stderr.strip().splitlines() or ["failed"])[0])


def write_public_cache(path, page):
    """Atomically store `page`, the text of a PUBLIC workflow file as returned by fetch_callee_text.
    Nothing credential-bearing flows here: the gh call that fetched it authenticates on its own."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    tmp.write_text(page)
    os.replace(tmp, path)


def fetch_callee_text(gh, repo, path, sha):
    """Raw text of `path` in `repo` at commit `sha`. A failure where `sha` is not a commit of a readable
    repo is a BAD_REF (a typo'd pin), anything else CANNOT-VERIFY. Tests replace this function."""
    p = _gh_api(gh, f"repos/{repo}/contents/{path}?ref={sha}", raw=True)
    if p.returncode != 0:
        why = (p.stderr.strip().splitlines() or ["failed"])[0]
        if _gh_api(gh, f"repos/{repo}/commits/{sha}", jq=".sha").returncode != 0:
            raise _unreadable(gh, repo, sha, why)
        raise CalleeUnavailable("cannot", f"cannot read {path} at {sha[:12]} of {repo}: {why}")
    return p.stdout


# --- The git reader (plan 2026-12-13, 5.3): public callees are read with `git`, no login -------------------------
CALLEE_BASE_URL = "https://github.com"  # a callee repo's URL is CALLEE_BASE_URL + "/" + repo; tests point it at file://
STORE_LOCK_WAIT = 60  # seconds to wait for the store lock; tests shorten it
READER_TIMEOUT = 30  # seconds per git operation (the value the tag lookup has always used)
READER_GRACE = 5  # a timed-out or interrupted git gets SIGTERM, then this many seconds, then SIGKILL
READER = {"root": None, "env": None, "tagq": None}  # set by reader_begin: the repo root and the reader's git environment, per run
LOCK_FAILURE_RE = re.compile(r"Unable to create '[^']*\.lock'|Another git process seems to be running|cannot lock ref")
NOT_OUR_REF_RE = re.compile(r"not our ref ([0-9a-f]{40})")
TAG_SHAPE_RE = re.compile(r"v\d[\w.\-]*")  # what resolve_ref treats as a tag; any other non-SHA ref may be a branch


def in_ci():
    """CI = GITHUB_ACTIONS=true or CI=true (plan 5.2): the one place that decides it."""
    return any(os.environ.get(v, "").lower() == "true" for v in ("GITHUB_ACTIONS", "CI"))


def classify_git_failure(stderr):
    """What a failed reader git call means: "refused" (a private callee, or one that does not exist: GitHub does not say
    which; git asks for a login nothing answers), "not_our_ref" (the repo answers but does not have that commit), "lock" (a
    git lock file in the store is in the way), else "unreachable" (no network, a timeout, anything unknown)."""
    if re.search(r"Authentication failed|could not read Username|Repository not found|repository '[^']*' not found", stderr, re.I):
        return "refused"
    if "not our ref" in stderr:
        return "not_our_ref"
    if LOCK_FAILURE_RE.search(stderr):
        return "lock"
    return "unreachable"


def reader_begin(root):
    """Start of a `calls` run: remember the root; the reader's environment is built again for every run."""
    READER["root"], READER["env"], READER["tagq"] = Path(root), None, None


def reader_dir():
    root = READER["root"]
    if root is None:
        raise Fatal("the git reader was used before reader_begin(root)")
    return root / ".scratch" / "workflow-preflight"


def reader_store():
    return reader_dir() / "git"


def reader_env():
    """The environment of every reader git call: the hook scrub of rw_git_env, no token, no agent, no global or system
    config, no prompt, git's messages in English (they are read)."""
    if READER["env"] is None:
        env = rw_git_env()
        for n in [k for k in env if k in ("GH_TOKEN", "GITHUB_TOKEN", "SSH_AUTH_SOCK", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS")
                  or k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))]:
            del env[n]
        no_prompt = shutil.which("true") or "true"
        env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null", GIT_TERMINAL_PROMPT="0",
                   GCM_INTERACTIVE="never", LC_ALL="C", GIT_ASKPASS=no_prompt, SSH_ASKPASS=no_prompt,
                   GIT_CEILING_DIRECTORIES=str(READER["root"]))  # a run in .scratch must not find the consumer's own repo
        READER["env"] = env
    return READER["env"]


def reader_git(args, git_dir=False, stdin_text=None, lock_fd=None):
    """One reader git call. Returns (rc, stdout, stderr, why): `why` is "" unless git did not run to its end (a timeout, which
    ended it with SIGTERM first, or a program that would not start). No automatic gc or maintenance: it could hold a git
    lock after the reader is done, which the store lock must be able to rule out."""
    cwd = reader_dir()
    cwd.mkdir(parents=True, exist_ok=True)
    argv = ["git", "-c", "credential.helper=", "-c", "gc.auto=0", "-c", "maintenance.auto=false"]
    argv += [f"--git-dir={reader_store()}"] if git_dir else []
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, tempfile.TemporaryFile() as inp:
        if stdin_text is not None:
            inp.write(stdin_text.encode())
            inp.seek(0)
        stdin = inp if stdin_text is not None else subprocess.DEVNULL
        started, rc, timed_out, error = run_group(argv + list(args), cwd, reader_env(), stdin, out, err, READER_TIMEOUT,
                                                  READER_GRACE, pass_fds=(lock_fd,) if lock_fd is not None else ())
        out.seek(0)
        err.seek(0)
        stdout, stderr = out.read().decode("utf-8", "replace"), err.read().decode("utf-8", "replace")
    if not started:
        return None, "", "", f"cannot run git: {error}"
    if timed_out:
        return None, stdout, stderr, f"git {args[0]} did not answer within {READER_TIMEOUT}s"
    return rc, stdout, stderr, ""


def reader_first_line(stderr, rc):
    return (stderr.strip().splitlines() or [f"git exited {rc}"])[0]


def store_readable(shas, lock_fd=None):
    """The subset of `shas` whose commit AND tree the store can read now (no network). `lock_fd`: the store lock, when the
    caller holds it, goes to the git like every other git run under it."""
    if not shas or not reader_store().is_dir():
        return set()
    rc, out, _, why = reader_git(["cat-file", "--batch-check"], git_dir=True, stdin_text="".join(f"{s}^{{tree}}\n" for s in shas),
                                lock_fd=lock_fd)
    if why or rc != 0:
        return set()
    return {s for s, ln in zip(shas, out.splitlines()) if not ln.endswith("missing")}


def take_store_lock(path):
    """Exclusive flock on `path`, polled for STORE_LOCK_WAIT seconds. Returns the open descriptor, or None. The descriptor is
    passed to every git started under the lock and is released only by closing it (never LOCK_UN, which would free the lock
    for a still-living git too), so the lock outlives a reader that is killed for as long as its git lives."""
    import fcntl
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
    deadline = time.monotonic() + STORE_LOCK_WAIT
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError:
            if time.monotonic() >= deadline:
                os.close(fd)
                return None
            time.sleep(0.1)


def reader_fresh_store(fd):
    """Under the store lock: make sure the store is a usable bare repo, removing what is in the way. "" or the reason."""
    store = reader_store()
    if store.is_dir():
        rc, out, _, why = reader_git(["rev-parse", "--is-bare-repository"], git_dir=True, lock_fd=fd)
        if not why and rc == 0 and out.strip() == "true":
            return ""
    if store.is_symlink() or store.is_file():
        store.unlink()
    elif store.exists():
        shutil.rmtree(store, ignore_errors=True)
    rc, out, err, why = reader_git(["init", "-q", "--bare", str(store)], lock_fd=fd)
    return why or ("" if rc == 0 else f"cannot create the store: {reader_first_line(err, rc)}")


def reader_fetch(url, shas, fd):
    """Fetch `shas` (one `--depth 1` fetch, a ref refs/pins/<sha> for each so no gc can drop them). `not our ref` names the one
    commit git stopped at: it is recorded as missing, dropped, and the rest fetched again, at most one round per commit.
    Returns (missing, kind, why): kind "" when the fetch worked, else "refused", "lock" or "unreachable"."""
    missing, want = [], list(shas)
    for _ in range(len(want) + 1):
        if not want:
            return missing, "", ""
        rc, _, err, why = reader_git(["fetch", "--quiet", "--depth", "1", "--no-tags", url] + [f"{s}:refs/pins/{s}" for s in want],
                                     git_dir=True, lock_fd=fd)
        if why:
            return missing, "unreachable", why
        if rc == 0:
            return missing, "", ""
        kind = classify_git_failure(err)
        if kind == "not_our_ref":
            m = NOT_OUR_REF_RE.search(err)
            if not m or m.group(1) not in want:
                return missing, "unreachable", reader_first_line(err, rc)
            missing.append(m.group(1))
            want.remove(m.group(1))
            continue
        return missing, kind, reader_first_line(err, rc)
    return missing, "unreachable", "the missing-commit loop did not end"


def reader_tag_map(url, refs):
    """One reader `git ls-remote` for `refs` of `url`. Returns (kind, why, tags): kind "" | "refused" | "unreachable";
    tags maps each ref that exists to its commit sha (a tag peels to its commit)."""
    pats = []
    for r in refs:
        pats += [f"refs/tags/{r}", f"refs/tags/{r}^{{}}"] + ([] if TAG_SHAPE_RE.fullmatch(r) else [f"refs/heads/{r}"])
    rc, out, err, why = reader_git(["ls-remote", url] + pats)
    if why or rc != 0:
        kind = "unreachable" if why else classify_git_failure(err)
        return ("refused" if kind == "refused" else "unreachable"), why or reader_first_line(err, rc), {}
    found, tags = {}, {}
    for ln in out.splitlines():
        sha, _, ref = ln.partition("\t")
        found[ref.strip()] = sha.strip()
    for r in refs:
        sha = found.get(f"refs/tags/{r}^{{}}") or found.get(f"refs/tags/{r}") or (
            None if TAG_SHAPE_RE.fullmatch(r) else found.get(f"refs/heads/{r}"))
        if sha:
            tags[r] = sha
    return "", "", tags


def read_org_tags(tags):
    """What lint's `# vX.Y.Z` comment check asks: where the tags `tags` of the org repo point, in ONE reader ls-remote (the
    reader's environment, its timeout). Returns {"status": "ok" | "refused" | "unreachable", "why", "tags", "refs"}; the calls
    stage that follows reuses it (`prior` of read_callees), so the org repo is asked once per lint."""
    refs = sorted(set(tags))
    kind, why, found = reader_tag_map(f"{CALLEE_BASE_URL}/{ORG_URL.rpartition('github.com/')[2]}", refs)
    return {"status": kind or "ok", "why": why, "tags": found, "refs": set(refs)}


def read_callees(repo, tags, shas, prior=None):
    """Read what the calls into one callee repo need, once per run (plan 5.3). `tags`: ref names the calls use (tags; a ref
    that is no tag shape may be a branch); `shas`: commits they pin. One `git ls-remote` for the refs, one `git fetch` for every
    commit the local store cannot read, into a bare repo under <root>/.scratch/workflow-preflight/git. Returns a dict:
    status "ok" | "refused" (private, or not existing: go through gh) | "unreachable", with `why`; `tags` (ref -> commit sha; a
    ref not in the map does not exist); `missing` (commits the repo answered `not our ref` for)."""
    res = {"status": "ok", "why": "", "tags": {}, "missing": []}
    url = f"{CALLEE_BASE_URL}/{repo}"

    def fail(kind, why):
        res.update(status=kind, why=why, tags={}, missing=[])
        return res
    refs = sorted(set(tags))
    known = (prior or {}).get("refs", set())  # refs an earlier ls-remote of this run (lint's tag-comment check) already answered
    res["tags"].update((prior or {}).get("tags", {}))
    ask = [r for r in refs if r not in known]
    if ask:
        kind, why, found = reader_tag_map(url, ask)
        if kind:
            return fail(kind, why)
        res["tags"].update(found)
    wanted = sorted(set(shas) | set(res["tags"].values()))
    need = [s for s in wanted if s not in store_readable(wanted)]
    if not need:
        return res
    fd = take_store_lock(reader_dir() / "git.lock")
    if fd is None:
        return fail("unreachable", f"the store lock {reader_dir() / 'git.lock'} was not free within {STORE_LOCK_WAIT}s "
                                   f"(another run is fetching, or a git it started is still alive)")
    try:
        for stale in reader_store().glob("**/*.lock") if reader_store().is_dir() else []:
            try:  # safe only here: holding the store lock means no git of any reader is alive in the store
                stale.unlink()
            except OSError:
                pass
        why = reader_fresh_store(fd)
        if why:
            return fail("unreachable", why)
        need = [s for s in need if s not in store_readable(need, fd)]  # another run may have fetched them while we waited
        for attempt in (1, 2):
            missing, kind, why = reader_fetch(url, need, fd)
            if kind == "lock" and attempt == 1:  # a lock file the sweep could not see: rebuild the store, try once more
                shutil.rmtree(reader_store(), ignore_errors=True)
                why = reader_fresh_store(fd)
                if why:
                    return fail("unreachable", why)
                continue
            if kind:
                return fail("refused" if kind == "refused" else "unreachable", why)
            res["missing"] += missing
            fetched = [s for s in need if s not in missing]
            have = store_readable(fetched, fd)
            bad = [s for s in fetched if s not in have]
            if bad and attempt == 1:  # believed held but unreadable: fetch it again, once
                for s in bad:
                    reader_git(["update-ref", "-d", f"refs/pins/{s}"], git_dir=True, lock_fd=fd)
                need = bad
                continue
            if bad:
                return fail("unreachable", f"the store cannot read {bad[0]} after fetching it twice")
            break
    finally:
        os.close(fd)  # the only release: a git that outlives us keeps the lock through its own copy of the descriptor
    return res


def callee_file(repo, sha, path):
    """Text of `path` at commit `sha` from the local store, or None when that commit has no such path. No network operation."""
    if not reader_store().is_dir():
        return None
    rc, out, _, why = reader_git(["cat-file", "blob", f"{sha}:{path}"], git_dir=True)
    return out if not why and rc == 0 else None


def job_uses_lines(text, numbered=False):
    """[(job id, raw line, uses value)] for each job-level `uses:` of a reusable workflow, read from the raw
    text (indentation-scoped, so `uses:` inside a `run: |` block or a step is not one). A flow-style job
    (`a: {uses: ...}`) is not seen, which the calls self-check reports as a count mismatch."""
    out, in_jobs, jind, jid, cind = [], False, None, None, None
    for lineno, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip())
        if ind == 0:
            in_jobs, jind, jid = s.startswith("jobs:"), None, None
            continue
        if not in_jobs:
            continue
        if jind is None:
            jind = ind
        if ind == jind:
            m = re.match(r"['\"]?([^'\":\s]+)['\"]?\s*:", s)
            jid, cind = (m.group(1) if m else None), None
            continue
        if jid is None:
            continue
        if cind is None:
            cind = ind
        m = USES_RE.match(ln) if ind == cind and not s.startswith("-") else None
        if m and ".github/workflows/" in m.group(1):
            out.append((jid, ln, m.group(1), lineno) if numbered else (jid, ln, m.group(1)))
    return out


YAML11_BOOL_WORDS = {"yes", "no", "on", "off"}


def raw_with_strings(text):
    """{job id: {input name: raw text}} for `with:` values PyYAML (YAML 1.1) read as bool from yes/no/on/off.
    GitHub reads those as strings, so the literal check must see the string, not the bool."""
    try:
        root = yaml.compose(text)
    except yaml.YAMLError:
        return {}
    out = {}
    jobs = next((v for k, v in root.value if getattr(k, "value", None) == "jobs"), None) if isinstance(root, yaml.MappingNode) else None
    if not isinstance(jobs, yaml.MappingNode):
        return out
    for jk, jv in jobs.value:
        w = next((v for k, v in jv.value if getattr(k, "value", None) == "with"), None) if isinstance(jv, yaml.MappingNode) else None
        if isinstance(w, yaml.MappingNode):
            out[jk.value] = {k.value: v.value for k, v in w.value
                             if isinstance(v, yaml.ScalarNode) and v.tag == "tag:yaml.org,2002:bool"
                             and v.value.lower() in YAML11_BOOL_WORDS}
    return out


def reusable_calls(wfs):
    """Every job-level `uses:` that names a reusable workflow, with the tag comment on ITS OWN line."""
    out = []
    for w in wfs:
        lines = job_uses_lines(w["text"], numbered=True)
        raw = raw_with_strings(w["text"])
        for jid, job in w["jobs"].items():
            u = job.get("uses") if isinstance(job, dict) else None
            if not isinstance(u, str) or ".github/workflows/" not in u:
                continue
            comment = raw_line = lineno = None
            for j, ln, v, num in lines:
                if j == str(jid) and v == u:
                    c = TAG_COMMENT_RE.search(ln)
                    comment = c.group(1) if c else None
                    raw_line, lineno = ln, num
                    break
            wth = dict(job.get("with")) if isinstance(job.get("with"), dict) else {}
            for k, s in raw.get(str(jid), {}).items():
                if k in wth:
                    wth[k] = s
            out.append({"wf": w["name"], "job": jid, "uses": u, "comment": comment,
                        "with": wth, "passed": job.get("secrets"),
                        "path": w.get("path"), "text": w["text"], "raw": raw_line, "lineno": lineno})
    return out


def literal_type_ok(declared, v):
    if isinstance(v, str) and "${{" in v:
        return True
    if declared == "boolean":
        return isinstance(v, bool) or (isinstance(v, str) and v in ("true", "false"))
    if declared == "number":
        if isinstance(v, bool):
            return False
        if isinstance(v, (int, float)):
            return True
        try:
            float(v)
            return True
        except (TypeError, ValueError):
            return False
    return isinstance(v, str)  # string (the default when `type` is absent)


def contract_of(text, label):
    w = parse_workflow_text(label, text)
    on = w["doc"].get("on", w["doc"].get(True))
    wc = on.get("workflow_call") if isinstance(on, dict) else None
    if "workflow_call" not in w["triggers"]:
        return None
    wc = wc if isinstance(wc, dict) else {}
    ins = wc.get("inputs") if isinstance(wc.get("inputs"), dict) else {}
    declared_in = wc.get("secrets") if isinstance(wc.get("secrets"), dict) else {}
    return {"inputs": {str(k): (v if isinstance(v, dict) else {}) for k, v in ins.items()},
            "declared": {str(k): (v if isinstance(v, dict) else {}) for k, v in declared_in.items()}}


def self_callee_text(root, sc, gh, repo, fpath, ref, resolver=None):
    """Working-tree text of a callee that is in the repo's own repository, pinned at the repo's NEXT version
    (its stamp), whose tag is not cut yet; else None (the real check runs). Owner ruling 2026-12-05.
    Raises CalleeUnavailable('cannot') when the version file or the tag lookup cannot be read."""
    text = next_version_text(root, sc, repo, fpath, ref)
    if text is None:
        return None
    try:
        (resolver or resolve_ref)(gh, repo, ref)
    except CalleeUnavailable as e:
        if e.kind == "bad_ref":
            return text  # the tag does not exist yet
        raise
    return None  # the tag exists: check the real one


def next_version_text(root, sc, repo, fpath, ref):
    """The working-tree text of a callee in the repo's own repository pinned at the repo's NEXT version (its stamp), or None
    when the call is not that (the first three conditions of `self_callee_text`; no network). Raises
    CalleeUnavailable('cannot') when the version file cannot be read."""
    if sc is None or repo.lower() != sc["repo"].lower():
        return None
    vf = root / sc["version_file"]
    try:
        vtext = vf.read_text()
    except OSError as e:
        raise CalleeUnavailable("cannot", f"self_callee.version_file {sc['version_file']} unreadable: {e}")
    m = re.search(rf"^[ \t]+{re.escape(sc.get('version_key', 'WORKFLOW_VERSION'))}:[ \t]*(v\d+\.\d+\.\d+)[ \t]*$", vtext, re.M)
    if not m:
        raise CalleeUnavailable("cannot", f"self_callee.version_file {sc['version_file']} has no "
                                          f"{sc.get('version_key', 'WORKFLOW_VERSION')}: vX.Y.Z stamp")
    if ref != m.group(1):
        return None
    f = (root / fpath).resolve()
    if root.resolve() not in f.parents or not f.is_file():
        return None
    return f.read_text()


# --- App-key recipients (config `app_keys`) -------------------------------------------------------
# TWIN: trace_app_key_secrets / environment_rule (and their helpers) are a behaviourally identical copy
# of the ones in reusable-workflows scripts/gen_catalog.py, which builds catalog.json `key_recipients`
# from the same trace. Change one, change the other. Pure: workflow text + `load(relpath) -> text | None`.
TRACE_DEPTH = 2
_MINT = "actions/create-github-app-token@"
_SELF = "Just-Git-Dev/reusable-workflows/"
_WF_REF = re.compile(r"^(?:\./|" + re.escape(_SELF) + r")\.github/workflows/([A-Za-z0-9._-]+\.yml)(?:@.*)?$")
_ACT_REF = re.compile(r"^(?:\./|" + re.escape(_SELF) + r")actions/([A-Za-z0-9._-]+)(?:@.*)?$")


def _uses_expr(expr, ctx, name):
    """True when the `${{ }}` text reads `<ctx>.<name>` (ctx is `secrets` or `inputs`)."""
    return re.search(r"\b" + ctx + r"\.(?:" + re.escape(name) + r")(?![A-Za-z0-9_-])", str(expr or "")) is not None


def _flows_to_mint(doc, ctx, name, load, depth, unresolved):
    """How `<ctx>.<name>` of this workflow (`secrets`) or composite action (`inputs`) reaches a mint:
    "direct", "action:<n>", "workflow:<file>", or None. Unloadable callees are appended to unresolved."""
    jobs = (doc.get("jobs") or {}).values() if ctx == "secrets" else [{"steps": (doc.get("runs") or {}).get("steps")}]
    for job in jobs:
        uses = str(job.get("uses") or "")
        m = _WF_REF.match(uses)
        if m and depth > 0:
            for k, v in (job.get("secrets") or {}).items() if isinstance(job.get("secrets"), dict) else []:
                if not _uses_expr(v, ctx, name):
                    continue
                text = load(f".github/workflows/{m.group(1)}")
                if text is None:
                    unresolved.append(f"workflow:{m.group(1)}")
                elif _flows_to_mint(yaml.safe_load(text), "secrets", k, load, depth - 1, unresolved):
                    return f"workflow:{m.group(1)}"
        for step in job.get("steps") or []:
            suses, with_ = str(step.get("uses") or ""), step.get("with") or {}
            if suses.startswith(_MINT):
                if _uses_expr(with_.get("private-key"), ctx, name):
                    return "direct"
                continue
            a = _ACT_REF.match(suses)
            if a and depth > 0:
                for k, v in with_.items():
                    if not _uses_expr(v, ctx, name):
                        continue
                    text = load(f"actions/{a.group(1)}/action.yml")
                    if text is None:
                        unresolved.append(f"action:{a.group(1)}")
                    elif _flows_to_mint(yaml.safe_load(text), "inputs", k, load, depth - 1, unresolved):
                        return f"action:{a.group(1)}"
    return None


def trace_app_key_secrets(text, load, depth=TRACE_DEPTH):
    """(found, unresolved) for one `workflow_call` workflow: found maps each declared secret that
    reaches an App-token mint to how ("direct" | "action:<n>" | "workflow:<file>"); unresolved lists
    callees `load` could not supply (the caller must report these, never treat them as a pass)."""
    doc = yaml.safe_load(text)
    triggers = doc.get("on", doc.get(True)) or {}
    declared = ((triggers.get("workflow_call") or {}).get("secrets") or {})
    found, unresolved = {}, []
    for secret in declared:
        via = _flows_to_mint(doc, "secrets", secret, load, depth, unresolved)
        if via:
            found[secret] = via
    return found, sorted(set(unresolved))


def environment_rule(text, load):
    """The environment rule of a workflow: the `environment` input's default, and whether it refuses
    any other name. "Refuses" = a shell test `"$VAR" = "<default>"` (or `"${VAR:-...}" = ...`) in a
    `run:` body or a script it calls (`actions/<dir>/<file>.sh`), where VAR is bound from
    `inputs.environment` in a step `env:`."""
    doc = yaml.safe_load(text)
    triggers = doc.get("on", doc.get(True)) or {}
    spec = ((triggers.get("workflow_call") or {}).get("inputs") or {}).get("environment") or {}
    default = str(spec.get("default", ""))
    bodies, vars_ = [], set()
    for job in (doc.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            run = str(step.get("run") or "")
            bodies.append(run)
            for k, v in (step.get("env") or {}).items():
                if _uses_expr(v, "inputs", "environment"):
                    vars_.add(k)
            for sm in re.finditer(r"actions/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.sh", run):
                body = load(sm.group(0))
                if body is not None:
                    bodies.append(body)
    refuses = False
    if default:
        for var in vars_:
            pat = r'"\$\{?' + re.escape(var) + r'(?::-[^}"]*)?\}?"\s*=\s*"' + re.escape(default) + '"'
            refuses = refuses or any(re.search(pat, b) for b in bodies)
    return {"default": default, "refuses_other_names": refuses}


def app_key_findings(where, uses, callee_text, call, app_keys, load, same_org):
    """(findings, cannot_verify) for one remote call whose callee text is `callee_text`. Inert unless the
    call passes a configured key by name, or is a same-org `secrets: inherit`."""
    # `same_org`: True / False / None (caller org unknown). Secret and input names are case-insensitive.
    passed, name = call["passed"], uses.split("@")[0]
    passing = ([(n, k) for n, v in passed.items() for k in app_keys
                if re.search(r"\bsecrets\.(?:" + re.escape(k) + r")(?![A-Za-z0-9_-])", str(v or ""), re.I)]
               if isinstance(passed, dict) else [])
    inherit = passed == "inherit" and same_org is not False  # cross-org inherit passes nothing: no key moves
    if not passing and not inherit:
        return [], []
    try:
        found, unresolved = trace_app_key_secrets(callee_text, load)
        doc = yaml.safe_load(callee_text)
        triggers = doc.get("on", doc.get(True)) or {}
        declared = list(((triggers.get("workflow_call") or {}).get("secrets") or {}))
    except (yaml.YAMLError, AttributeError, TypeError) as e:
        return [], [f"CANNOT-VERIFY {where}: {uses}: the App-key trace could not parse the callee: {e}"]
    out = []
    if inherit:
        if unresolved and not found:
            return [], [f"CANNOT-VERIFY {where}: {uses}: App-key trace could not read {unresolved}"]
        if found and same_org is None:
            return [], [f"CANNOT-VERIFY {where}: caller org unknown, so `secrets: inherit` into {name} (which mints with "
                        f"{sorted(found)}) cannot be judged; pass --repo O/R"]
        if found:
            out.append(f"APP_KEY_INHERIT {where}: `secrets: inherit` into {name}, which mints with its secret "
                       f"{sorted(found)}: inherit would hand it every secret, so pass the secrets by name")
        return out, []
    found_lc = {f.lower() for f in found}
    for n, k in passing:
        decl = next((d for d in declared if d.lower() == n.lower()), None)
        if decl is not None and decl not in found:
            own = []
            if _flows_to_mint(doc, "secrets", decl, load, TRACE_DEPTH, own) is None and own:
                return [], [f"CANNOT-VERIFY {where}: {uses}: App-key trace of secrets.{decl} could not read {sorted(set(own))}"]
        if unresolved and not found:
            return [], [f"CANNOT-VERIFY {where}: {uses}: App-key trace could not read {unresolved}"]
        if not found:
            out.append(f"APP_KEY_NO_RECIPIENT {where}: {k} is passed as secrets.{n} to {name}, which has no secret "
                       f"input reaching create-github-app-token's private-key")
            continue
        if n.lower() not in found_lc:
            out.append(f"APP_KEY_WRONG_SECRET {where}: {k} is passed as secrets.{n} to {name}; its App-key secret is {sorted(found)}")
            continue
        env = next((v for w, v in call["with"].items() if str(w).lower() == "environment"), None)
        if env is None:
            env = environment_rule(callee_text, load)["default"]
        env = str(env)
        allowed = app_keys[k]["environments"]
        if not env:
            out.append(f"APP_KEY_ENV {where}: {k} reaches {name} with an EMPTY environment (pass with.environment, one of {allowed})")
        elif "${{" in env:
            out.append(f"APP_KEY_ENV {where}: {k} reaches {name} with environment {env!r}, an expression that cannot be proven to be one of {allowed}")
        elif env not in allowed:
            out.append(f"APP_KEY_ENV {where}: {k} reaches {name} with environment {env!r}, not one of {allowed}")
    return out, []


LAPTOP_FIX_LINES = ("  fix: check the network (git must reach https://github.com); for a private callee: gh auth status",
                    "  by hand, to see what can be checked without the network: workflow_preflight.py lint --offline",
                    "  there is no bypass: this push waits until GitHub can be read")
CI_TOKEN_FIX = "  fix: this callee is not public; give the step a read-only token:  env: GH_TOKEN: ${{ github.token }}"


def calls_stage(root, args, cfg_loaded, memo=None):
    """The `calls` check (reusable-workflow contracts: ref, inputs, secrets) as data: a dict of findings, warns, notes, tail
    (lines that follow the findings), summary and examined. `lint` runs it as its last stage and passes `memo` (its verifier
    record): lint has then already tag-checked every `# vX.Y.Z` comment and run the verifier. Read order for a remote call
    (plan 5.3): the clone, the working-tree next version, then the git reader, one read per callee repo."""
    in_lint = memo is not None
    sc = cfg_loaded.get("self_callee")
    scope = self_pin_scope(root, cfg_loaded)
    me = own_repo(root, strict=bool(scope)) if sc else None
    own_sc = bool(sc and me and me.lower() == sc["repo"].lower())  # pins into the clone's own repo
    app_keys = cfg_loaded.get("app_keys") or {}
    offline, ci = bool(args.offline), in_ci()
    n_next = n_deferred = n_clone = n_off = 0
    shape_pins = []
    wfs = load_workflows(root)
    caller_org = ((args.repo or repo_slug(root) or "").split("/")[0]).lower()
    gh = args.gh or os.environ.get("WORKFLOW_PREFLIGHT_GH") or shutil.which("gh")
    calls = reusable_calls(wfs)
    findings, warns, notes, tail = [], [], [], []
    contracts, cache_dir = {}, root / ".scratch" / "workflow-preflight"
    n_local = n_remote = 0
    tag_cache, resolved, down, unread = {}, {}, {}, []
    reader_begin(root)
    items, groups = [], {}
    for c in calls:  # pass 1: the form rules, the clone, the next-version candidate; what each callee repo must be asked
        where = f"{c['wf']}:{c['job']}"
        uses = c["uses"]
        path, _, ref = uses.partition("@")
        if path.startswith("./"):
            n_local += 1  # local callees are actionlint's job (`lint`), not this command's
            continue
        n_remote += 1
        parts = path.split("/")
        repo = "/".join(parts[:2])
        is_org = (path.lower() + "/").startswith(ORG_REPO + "/")
        is_sha = bool(re.fullmatch(r"[0-9a-f]{40}", ref))
        pre = []
        if is_org and ref == "v1":
            pre.append(f"LEGACY_ALIAS {where}: {uses} pins the frozen v1 alias; pin an exact vX.Y.Z")
        elif is_org and not (TAG_RE.fullmatch(ref) or is_sha):
            pre.append(f"UNPINNED {where}: {uses} must be an exact tag vX.Y.Z or a 40-hex SHA with a # vX.Y.Z comment")
        elif not is_org and not (is_sha or re.fullmatch(r"v\d+(\.\d+){0,2}", ref)):
            pre.append(f"UNPINNED {where}: {uses} is not a tag or a full commit SHA")
        canon = bool(scope and c["raw"] is not None and c["path"] is not None
                     and is_canonical(root, c["path"], c["text"], c["raw"], scope[0]))
        cmt = None
        if is_org and is_sha and c["comment"] and canon:
            n_deferred += 1  # an own pin of the canonical shape: the repo's verifier checks it, not the comment tag
        elif is_org and is_sha and c["comment"]:
            if scope and repo.lower() == scope[0].lower():
                reads = c["path"] is not None and verifier_reads(root, c["path"], c["text"])
                shape_pins.append((f"{c['path'].relative_to(root)}:{c['lineno']}" if c["path"] is not None else where,
                                   "shape" if reads else "file"))
            cmt = None if in_lint else c["comment"]  # lint has checked this comment already
        it = {"c": c, "where": where, "uses": uses, "path": path, "ref": ref, "repo": repo, "fpath": "/".join(parts[2:]),
              "callee_org": parts[0].lower(), "is_sha": is_sha, "pre": pre, "cmt": cmt, "err": None, "nv": None, "clone": None}
        try:
            it["nv"] = next_version_text(root, sc, repo, it["fpath"], ref)
        except CalleeUnavailable as e:
            it["err"] = e
        if it["err"] is None and it["nv"] is None and is_sha and own_sc and repo.lower() == sc["repo"].lower():
            it["clone"] = local_commit_text(root, ref, it["fpath"])  # an own commit that only the clone has
        if not offline and it["err"] is None and it["clone"] is None:
            g = groups.setdefault(repo.lower(), {"repo": repo, "refs": set(), "shas": set()})
            g["shas" if is_sha else "refs"].add(ref)
        if not offline and cmt:
            groups.setdefault(repo.lower(), {"repo": repo, "refs": set(), "shas": set()})["refs"].add(cmt)
        items.append(it)
    prior = (memo or {}).get("prior") or {}  # lint's one ls-remote of the org repo: asked there, not again here
    rd = {key: read_callees(g["repo"], sorted(g["refs"]), sorted(g["shas"]), **({"prior": prior[key]} if key in prior else {}))
          for key, g in groups.items()}

    def gh_resolve(repo, ref):
        """resolve_ref, asked once per repo and ref; a repo gh cannot reach is not asked again in this run."""
        k = (repo.lower(), ref)
        if k not in resolved:
            if repo.lower() in down:
                raise down[repo.lower()]
            try:
                resolved[k] = resolve_ref(gh, repo, ref)
            except CalleeUnavailable as e:
                resolved[k] = e
                if e.kind == "cannot":
                    down[repo.lower()] = e
        if isinstance(resolved[k], CalleeUnavailable):
            raise resolved[k]
        return resolved[k]

    def gh_read(it):
        """The callee through `gh`: a repo git was refused on (private), or no reader answer. Returns (text, sha, kind)."""
        repo, ref, fpath = it["repo"], it["ref"], it["fpath"]
        text = self_callee_text(root, sc, gh, repo, fpath, ref, lambda _gh, r, x: gh_resolve(r, x))
        if text is not None:
            return text, "worktree", "worktree"
        sha = gh_resolve(repo, ref)
        cf = cache_dir / ("__".join([repo.replace("/", "__"), sha, fpath.replace("/", "__")]))
        text = None
        if cf.is_file():
            text = cf.read_text()
            try:
                parse_workflow_text(cf.name, text)
            except Fatal:
                text = None  # a torn or corrupt cache file is ignored and refetched
        if text is None:
            text = fetch_callee_text(gh, repo, fpath, sha)
            write_public_cache(cf, text)
        return text, sha, "gh"

    def read_one(it):
        """(text, sha, kind) of the callee a call names; kind is clone | worktree | git | gh. Raises CalleeUnavailable:
        kind bad_ref (a finding), cannot (CANNOT-VERIFY), offline (not verified, by hand)."""
        repo, ref, fpath = it["repo"], it["ref"], it["fpath"]
        if it["err"] is not None:
            raise it["err"]
        if it["clone"] is not None:
            return it["clone"], ref, "clone"
        if offline:
            text = callee_file(repo, ref, fpath) if it["is_sha"] else None  # only a commit already in the store
            if text is None:
                raise CalleeUnavailable("offline", "not verified (offline)")
            return text, ref, "git"
        r = rd.get(repo.lower())
        if r is None or r["status"] == "refused":
            return gh_read(it)
        if r["status"] == "unreachable":
            raise CalleeUnavailable("cannot", f"cannot read {repo} with git: {r['why']}")
        if it["is_sha"]:
            if ref in r["missing"]:
                raise CalleeUnavailable("bad_ref", f"{ref} is not a commit of {repo} (the repo answered `not our ref`)")
            sha = ref
        else:
            sha = r["tags"].get(ref)
            if sha is None:
                if it["nv"] is not None:
                    return it["nv"], "worktree", "worktree"  # the next version's tag is not cut yet
                raise CalleeUnavailable("bad_ref", f"{ref} does not exist in {repo}")
        text = callee_file(repo, sha, fpath)
        if text is None:
            raise CalleeUnavailable("bad_ref", f"{fpath} does not exist at {ref} of {repo}")
        return text, sha, "git"

    def check_comment(it):
        """The `# vX.Y.Z` comment of a SHA pin into the org repo must name a tag that peels to the pin."""
        tag, where = it["cmt"], it["where"]
        if offline:
            warns.append(f"WARNING: tag/SHA NOT verified (offline) {where}: --offline")
            return
        r, tag_sha, why = rd.get(it["repo"].lower()), None, None
        if r is not None and r["status"] == "ok":
            tag_sha = r["tags"].get(tag)  # the same ls-remote answer as the callee read
        elif r is not None and r["status"] == "unreachable":
            why = r["why"]
        else:
            try:
                if tag not in tag_cache:
                    tag_cache[tag] = remote_tag_sha(tag)
                tag_sha = tag_cache[tag]
            except NetworkUnavailable as e:
                why = str(e)
        if why is not None:
            if ci:  # Q4 (owner 2026-12-13): in CI an unreachable tag-comment check is a failure
                findings.append(f"CANNOT-VERIFY {where}: tag/SHA NOT verified ({why}); in CI this is a failure, not a skip")
            else:
                warns.append(f"WARNING: tag/SHA NOT verified (offline) {where}: {why}")
        elif tag_sha != it["ref"]:
            findings.append(f"TAG_SHA_MISMATCH {where}: {tag} " + (f"points at {tag_sha}" if tag_sha else "does not exist")
                            + f", but the pin is {it['ref']}")

    for it in items:  # pass 2: every call, in file order
        c, where, uses, path, ref, repo = it["c"], it["where"], it["uses"], it["path"], it["ref"], it["repo"]
        callee_org = it["callee_org"]
        findings.extend(it["pre"])
        if it["cmt"]:
            check_comment(it)
        try:
            text, sha, kind = read_one(it)
        except CalleeUnavailable as e:
            if e.kind == "bad_ref":
                findings.append(f"BAD_REF {where}: {e}")
            elif e.kind == "offline":
                n_off += 1
                warns.append(f"WARNING: call NOT verified (offline) {where}: {uses}")
            else:
                findings.append(f"CANNOT-VERIFY {where}: {uses}: {e}")
                unread.append((str(e), (rd.get(repo.lower()) or {}).get("status") == "refused"))
            continue
        if kind == "worktree":
            n_next += 1
            notes.append(f"NEXT-VERSION self-callee {where}: {uses} resolved from the working tree (tag not cut yet)")
        elif kind == "clone":
            n_clone += 1
        key = (repo, sha, it["fpath"])
        if key not in contracts:
            contracts[key] = contract_of(text, str(path))
        k = contracts[key]
        if k is None:
            findings.append(f"NOT_CALLABLE {where}: {uses} has no on.workflow_call trigger")
            continue
        ins = {n.lower(): (n, d) for n, d in k["inputs"].items()}
        passed = {str(n).lower(): (n, v) for n, v in c["with"].items()}
        for low, (n, v) in passed.items():
            if low not in ins:
                findings.append(f"UNKNOWN_INPUT {where}: with.{n} is not declared by {uses.split('@')[0]} (declares {sorted(k['inputs'])})")
            elif not literal_type_ok(ins[low][1].get("type", "string"), v):
                findings.append(f"INPUT_TYPE {where}: with.{n}={v!r} is a {type(v).__name__} literal, the callee declares {ins[low][1].get('type', 'string')}")
        for low, (n, d) in ins.items():
            if d.get("required") and "default" not in d and low not in passed:
                findings.append(f"MISSING_INPUT {where}: required input '{n}' is not passed to {uses.split('@')[0]}")
        if app_keys:
            def load(rel, _repo=repo, _sha=sha, _kind=kind):
                if _kind == "clone":
                    return local_commit_text(root, _sha, rel)
                if _kind == "worktree":
                    p = (root / rel).resolve()
                    return p.read_text() if root.resolve() in p.parents and p.is_file() else None
                if _kind == "git":
                    return callee_file(_repo, _sha, rel)
                try:
                    return fetch_callee_text(gh, _repo, rel, _sha)
                except CalleeUnavailable:
                    return None
            ak_f, ak_cannot = app_key_findings(where, uses, text, c, app_keys, load,
                                               (callee_org == caller_org) if caller_org else None)
            findings.extend(ak_f + ak_cannot)
        passed = c["passed"]
        required = [n for n, d in k["declared"].items() if d.get("required")]
        if passed == "inherit":
            if required and callee_org != caller_org:
                if caller_org:
                    findings.append(f"INHERIT_CROSS_ORG {where}: `secrets: inherit` into {uses.split('@')[0]} crosses orgs and passes nothing; "
                                    f"pass the required secret(s) {sorted(required)} by name")
                else:
                    findings.append(f"CANNOT-VERIFY {where}: caller org unknown, so `secrets: inherit` into "
                                    f"{uses.split('@')[0]} (requires {sorted(required)}) cannot be judged; pass --repo O/R")
            continue
        given = {str(n).upper(): n for n in passed} if isinstance(passed, dict) else {}
        decl = {n.upper() for n in k["declared"]}
        for up, n in given.items():
            if up not in decl:
                findings.append(f"UNKNOWN_SECRET {where}: secrets.{n} is not declared by {uses.split('@')[0]} (declares {sorted(k['declared'])})")
        for n in required:
            if n.upper() not in given:
                findings.append(f"MISSING_SECRET {where}: required secret '{n}' is not passed to {uses.split('@')[0]} (and not inherited within one org)")
    if unread:  # the rule per context (plan 5.2)
        if ci:
            tail.append(f"calls: {len(unread)} of {n_remote} remote call(s) could not be verified in CI ({unread[0][0]}). "
                        f"This is a failure, not a skip.")
            if any(refused for _, refused in unread):
                tail.append(CI_TOKEN_FIX)
        else:
            tail.append(f"calls: {len(unread)} of {n_remote} remote call(s) could not be verified: {unread[0][0]}.")
            tail.extend(LAPTOP_FIX_LINES)
    if n_off:
        tail.append(f"calls: {n_off} of {n_remote} remote call(s) NOT verified (offline)")
    summary = (f"examined {len(calls)} calls ({n_remote} remote checked, {n_local} local left to actionlint), "
               f"{len(contracts)} callee contracts" + (f", {n_next} resolved from the working tree" if n_next else "")
               + (f", {n_clone} read from the local clone" if n_clone else ""))
    if n_deferred:
        v_findings, v_notes = self_pin_check(root, scope, n_deferred, shape_pins, memo)
        findings += v_findings
        notes += v_notes
    elif shape_pins and not in_lint:
        notes.append(self_pin_check_shape_note(scope[0], shape_pins))
    raw_lines = sum(len(job_uses_lines(w["text"])) for w in wfs)
    if raw_lines != len(calls):
        findings.append(f"CANNOT-VERIFY self-check: {raw_lines} uses: lines of reusable workflows in the raw text but "
                        f"{len(calls)} calls parsed (duplicate job ids, or a flow-style job); the check cannot be trusted")
    return {"findings": findings, "warns": warns, "notes": notes, "tail": tail, "summary": summary,
            "examined": len(wfs) and (len(calls) or not raw_lines)}


def cmd_calls(root, args):
    cfg_path = Path(args.config) if args.config else root / CONFIG_NAME
    cfg_loaded = load_config(cfg_path) if cfg_path.is_file() else {}
    st = calls_stage(root, args, cfg_loaded)
    rc = finish(st["findings"], st["warns"], st["summary"], notes=st["notes"], examined=st["examined"], what="calls", tail=st["tail"])
    return 2 if any(f.startswith("CANNOT-VERIFY") for f in st["findings"]) else rc


# ---------------------------------------------------------------- triggers (ci-trigger-policy D8)

TRIGGER_WAIVER_CLASSES = {"outward", "no-laptop", "cache", "release"}
MAIN_BRANCHES = {"main", "master", "*", "**"}
DEPLOY_FILE_RE = re.compile(r"^(deploy|publish|release)[^/]*\.ya?ml$")
BUILD_RE = re.compile(r"\bdocker(?:\s+buildx)?\s+build\b|\bbuildx\s+build\b|\bbuild_only\b")
BUILD_ACTIONS = ("docker/build-push-action", "docker/bake-action")
DEPLOY_RUN_RE = re.compile(
    r"\bgcloud\s+run\s+(?:deploy|services\s+update)\b|\bgcloud\s+(?:app|functions)\s+deploy\b"
    r"|\bnpm\s+publish\b|\btwine\s+upload\b|\bdocker\s+push\b|\bgh\s+release\s+create\b"
    r"|\bkubectl\s+(?:apply|set\s+image|rollout)\b|\bhelm\s+(?:upgrade|install)\b"
    r"|\bterraform\s+apply\b|\bwrangler\s+(?:deploy|publish|pages\s+deploy)\b|\bfirebase\s+deploy\b"
    r"|\bcdk\s+deploy\b|\bcargo\s+publish\b|\bmvn\b.*\bdeploy\b")
DEPLOY_ACTIONS = ("pypi-publish", "google-github-actions/deploy-cloudrun", "cloudflare/wrangler-action",
                  "cloudflare/pages-action", "softprops/action-gh-release")
AWAIT_RE = re.compile(r"\bawait\b|wait-on-check|wait-for-check", re.I)
RULE = {"PUSH_MAIN": "rules 3/5/9", "NO_PATHS": "rule 9", "SCHEDULE": "rule 8", "PR_AND_PUSH": "rule 1",
        "DEPLOY_NO_TEST": "rule 10", "SCHEDULE_INPUTS": "github-actions §3f", "CONTRACT_PATHS": "rule 7", "WAIVER_INVALID": "rule 9"}


def validate_triggers_config(cfg):
    errors = []
    t = cfg.get("triggers", {})
    if not isinstance(t, dict) or set(t) - {"enforce"} or not isinstance(t.get("enforce", False), bool):
        errors.append("triggers must be an object whose only key is 'enforce' (boolean)")
    if not isinstance(cfg.get("trigger_waivers", {}), dict):
        errors.append("trigger_waivers must be an object")
    for k in ("test_jobs", "contract_jobs"):
        v = cfg.get(k, [])
        if not (isinstance(v, list) and all(isinstance(x, str) and ":" in x for x in v)):
            errors.append(f"{k} must be a list of '<workflow file>:<job id>' strings")
    return errors


def on_events(w):
    """The workflow's `on:` as {event: config-dict}; list/str forms and `event:` with no body give {}."""
    on = w["doc"].get("on", w["doc"].get(True))
    if isinstance(on, str):
        return {on: {}}
    if isinstance(on, list):
        return {str(e): {} for e in on}
    if isinstance(on, dict):
        return {str(e): (v if isinstance(v, dict) else {}) for e, v in on.items()}
    return {}


def pushes_main(events):
    if "push" not in events:
        return False
    p = events["push"]
    br = p.get("branches")
    if br is None:
        return "tags" not in p and "tags-ignore" not in p  # bare `push:` fires on every branch, main included
    br = [br] if isinstance(br, str) else br
    return any(str(b) in MAIN_BRANCHES for b in br)


def has_paths(cfgd):
    return bool(cfgd.get("paths") or cfgd.get("paths-ignore"))


def job_strings(job):
    out = []
    for st in steps_of(job):
        out += step_strings(st)
    if isinstance(job.get("with"), dict):
        out += [str(v) for k, v in job["with"].items()] + [str(k) for k in job["with"]]
    return out


def is_build_job(job):
    uses = [str(st.get("uses", "")) for st in steps_of(job)] + [str(job.get("uses", ""))]
    return any(u.startswith(BUILD_ACTIONS) for u in uses) or any(BUILD_RE.search(s) for s in job_strings(job))


def is_deploy_job(job):
    uses = [str(st.get("uses", "")) for st in steps_of(job)]
    return any(DEPLOY_RUN_RE.search(ln) for ln in run_lines(job)) or any(
        d in u for u in uses for d in DEPLOY_ACTIONS)


def has_await(job):
    for st in steps_of(job):
        if AWAIT_RE.search(" ".join([str(st.get("name", "")), str(st.get("uses", ""))] + step_strings(st))):
            return True
    return False


def needs_of(job):
    n = job.get("needs") if isinstance(job, dict) else None
    return [n] if isinstance(n, str) else [str(x) for x in n] if isinstance(n, list) else []


def reaches(jobs, jid, targets, seen=None):
    seen = seen if seen is not None else set()
    for n in needs_of(jobs[jid]):
        if n in seen or n not in jobs:
            continue
        seen.add(n)
        if n in targets or reaches(jobs, n, targets, seen):
            return True
    return False


def check_waiver(wf, wv):
    if not isinstance(wv, dict):
        return f"{wf}: waiver must be an object"
    if set(wv) - {"class", "paths", "reason"}:
        return f"{wf}: unknown waiver key(s) {sorted(set(wv) - {'class', 'paths', 'reason'})}"
    if wv.get("class") not in TRIGGER_WAIVER_CLASSES:
        return f"{wf}: class must be one of {sorted(TRIGGER_WAIVER_CLASSES)}"
    if not (isinstance(wv.get("paths"), list) and wv["paths"] and all(isinstance(p, str) for p in wv["paths"])):
        return f"{wf}: paths must be a non-empty list of globs"
    if len(str(wv.get("reason", "")).strip()) < MIN_REASON:
        return f"{wf}: reason needs at least {MIN_REASON} characters"
    return None


INPUT_REF_RE = re.compile(r"\binputs(?:\.([A-Za-z_][\w-]*)|\[\s*['\"]([^'\"]+)['\"]\s*\])")


def schedule_input_hits(w, ev):
    """(job, step-suffix, input, default) for each `if:` reading a defaulted dispatch input on a workflow that
    also runs on schedule/push, where inputs are '' (github-actions §3f)."""
    disp = ev.get("workflow_dispatch")
    ins = disp.get("inputs") if isinstance(disp, dict) else None
    if not isinstance(ins, dict) or not ({"schedule", "push"} & set(ev)):
        return []
    # A default that is already falsy (false, '', 0) behaves the same as the '' a schedule/push run gets.
    # The STRING 'false' is truthy in an expression, so it stays flagged.
    defaults = {str(k): v["default"] for k, v in ins.items()
                if isinstance(v, dict) and "default" in v and v["default"] not in (False, "", 0, None)}
    out = []

    def scan(cond, suffix, jid):
        if cond is None or "github.event_name" in str(cond):
            return
        for m in INPUT_REF_RE.finditer(str(cond)):
            nm = m.group(1) or m.group(2)
            if nm in defaults:
                out.append((jid, suffix, nm, defaults[nm]))
                return

    for jid, job in w["jobs"].items():
        if not isinstance(job, dict):
            continue
        scan(job.get("if"), "", jid)
        for i, st in enumerate(steps_of(job), 1):
            scan(st.get("if"), f":step {st.get('name') or i}", jid)
    return out


def trigger_findings(wfs, cfg):
    jobs_cfg = cfg.get("jobs", {}) if isinstance(cfg.get("jobs"), dict) else {}
    waivers = cfg.get("trigger_waivers", {})
    test_keys, contract_keys = set(cfg.get("test_jobs", [])), set(cfg.get("contract_jobs", []))
    out = []

    def add(code, where, msg, rule=None):
        out.append(f"{code} {where}: {msg} ({rule or RULE[code]})")

    for w in wfs:
        name, jobs, ev = w["name"], w["jobs"], on_events(w)
        keyed = {jid: f"{name}:{jid}" for jid in jobs}
        local = [jid for jid in jobs if isinstance(jobs_cfg.get(keyed[jid]), dict) and "local" in jobs_cfg[keyed[jid]]]
        classed = [jid for jid, job in jobs.items() if jid in local or (isinstance(job, dict) and is_build_job(job))]
        push_main = pushes_main(ev)
        waiver_ok = False
        if name in waivers:
            bad = check_waiver(name, waivers[name])
            if bad:
                add("WAIVER_INVALID", name, bad)
            else:
                waiver_ok = True
        if push_main:
            if waiver_ok:
                if not has_paths(ev["push"]):
                    add("NO_PATHS", name, "waived push to main has no paths:/paths-ignore: filter on the push trigger")
            else:
                for jid in classed:
                    kind = "build" if jid not in local else "test/hygiene"
                    add("PUSH_MAIN", keyed[jid], f"{kind} job runs on push to main with no covering trigger_waivers entry",
                        "rule 3" if jid in local else "rule 5")
            if "pull_request" in ev and not waiver_ok:
                add("PR_AND_PUSH", name, "pull_request and push to main on one workflow; run once, on the PR")
        for jid, suffix, nm, dflt in schedule_input_hits(w, ev):
            shown = str(dflt).lower() if isinstance(dflt, bool) else dflt
            add("SCHEDULE_INPUTS", keyed[jid] + suffix, f"if reads inputs.{nm} (default {shown}) but the workflow "
                "also runs on schedule/push, where inputs are empty; name the event")
        if "schedule" in ev:
            for jid in local:
                add("SCHEDULE", keyed[jid], "scheduled run of a job with a local parity command")
        if DEPLOY_FILE_RE.match(name.lower()):
            for jid, job in jobs.items():
                if not isinstance(job, dict) or not is_deploy_job(job):
                    continue
                tests = {t.split(":", 1)[1] for t in test_keys if t.split(":", 1)[0] == name}
                if not (has_await(job) or reaches(jobs, jid, tests)):
                    add("DEPLOY_NO_TEST", keyed[jid], "deploys/publishes with no needs: path to a test_jobs entry "
                        "and no await step")
        if any(k.split(":", 1)[0] == name for k in contract_keys):
            filt = [e for e, c in ev.items() if has_paths(c)]
            for k in sorted(contract_keys):
                if k.split(":", 1)[0] == name and filt:
                    add("CONTRACT_PATHS", k, f"contract check on a paths-filtered trigger ({', '.join(sorted(filt))})")
    return out


def cmd_triggers(root, cfg, args):
    errors = validate_triggers_config(cfg)
    if errors:
        raise Fatal("; ".join(errors))
    wfs = load_workflows(root)
    found = trigger_findings(wfs, cfg)
    enforce = cfg.get("triggers", {}).get("enforce", False)
    summary = f"triggers: examined {len(wfs)} workflows, {len(found)} findings"
    if enforce:
        return finish(found, [], summary, examined=len(wfs), what="workflows")
    warns = ["WARN " + f for f in found]
    notes = ["triggers is not enforced for this repo (set \"triggers\": {\"enforce\": true} to fail on findings)"]
    return finish([], warns, summary, notes, examined=1)


# ---------------------------------------------------------------- runners

RUNNERS_CODES = {"LATEST_PLAYWRIGHT", "LATEST_IMAGE_IO", "RUNNER_SPLIT", "ID_COMPARE", "UNRESOLVED"}
PLAYWRIGHT_RE = re.compile(r"playwright", re.I)
DOCKER_SAVE_RE = re.compile(r"\bdocker\s+(?:image\s+)?save\b")
DOCKER_LOAD_RE = re.compile(r"\bdocker\s+(?:image\s+)?load\b")
DOCKER_INSPECT_RE = re.compile(r"\bdocker\s+image\s+inspect\b")
ID_RE = re.compile(r"\{\{\s*\.Id\s*\}\}")
LATEST_LABEL = "ubuntu-latest"


def validate_runners_config(cfg):
    r = cfg.get("runners", {})
    if not isinstance(r, dict) or set(r) - {"enforce", "waivers"} or not isinstance(r.get("enforce", False), bool):
        return ["runners must be an object with keys 'enforce' (boolean) and 'waivers' (list)"]
    if not isinstance(r.get("waivers", []), list):
        return ["runners.waivers must be a list"]
    return []


def runs_on_labels(job):
    """(sorted label tuple, unresolved). Unset runs-on reads as ubuntu-latest; an expression is unresolved."""
    if "runs-on" not in job:
        return (LATEST_LABEL,), False
    ro = job["runs-on"]
    if isinstance(ro, dict):
        ro = ro.get("labels")
    items = [ro] if isinstance(ro, str) else ro if isinstance(ro, list) else None
    if not items or not all(isinstance(x, str) for x in items) or any("${{" in x for x in items):
        return (), True
    return tuple(sorted(items)), False


def job_runner_facts(job):
    """What a job does that the runner label can change: playwright, docker save/load/inspect, .Id after a load."""
    runs = "\n".join(st["run"] for st in steps_of(job) if isinstance(st.get("run"), str))
    uses = [str(st.get("uses", "")) for st in steps_of(job)]
    load = DOCKER_LOAD_RE.search(runs)
    return {"playwright": any(PLAYWRIGHT_RE.search(s) for s in job_strings(job) + uses),
            "save": bool(DOCKER_SAVE_RE.search(runs)), "load": bool(load),
            "inspect": bool(DOCKER_INSPECT_RE.search(runs)),
            "id_compare": bool(load and ID_RE.search(runs, load.end()))}


def check_runners_waiver(i, wv, codes=None, section="runners"):
    codes = RUNNERS_CODES if codes is None else codes
    where = wv.get("job") if isinstance(wv, dict) and isinstance(wv.get("job"), str) else f"{section}.waivers[{i}]"
    if not isinstance(wv, dict):
        return where, "waiver must be an object"
    if set(wv) - {"job", "code", "reason"}:
        return where, f"unknown waiver key(s) {sorted(set(wv) - {'job', 'code', 'reason'})}"
    if not (isinstance(wv.get("job"), str) and re.fullmatch(r"[^:\s]+:[^:\s]+", wv["job"])):
        return where, "job must be '<workflow file>:<job id>'"
    if wv.get("code") not in codes:
        return where, f"code must be one of {sorted(codes)}"
    if len(str(wv.get("reason", "")).strip()) < MIN_REASON:
        return where, f"reason needs at least {MIN_REASON} characters"
    return None


def runners_findings(wfs, cfg):
    """(findings, jobs examined). Each finding is (code, 'file:job', message)."""
    out, examined, waived = [], 0, set()
    for i, wv in enumerate(cfg.get("runners", {}).get("waivers", [])):
        bad = check_runners_waiver(i, wv)
        if bad:
            out.append(("WAIVER_INVALID", bad[0], bad[1]))
        else:
            waived.add((wv["job"], wv["code"]))
    for w in wfs:
        jobs = {jid: j for jid, j in w["jobs"].items() if isinstance(j, dict)}
        examined += len(w["jobs"])
        info = {}
        for jid, job in jobs.items():
            if "uses" in job:  # reusable-workflow call: no runs-on by design, nothing of its own to run
                continue
            info[jid] = (job_runner_facts(job), *runs_on_labels(job))

        def add(code, jid, msg):
            out.append((code, f"{w['name']}:{jid}", msg))

        for jid, (f, labels, unresolved) in info.items():
            io = f["save"] or f["load"] or f["inspect"]
            if unresolved:
                if f["playwright"] or io:
                    add("UNRESOLVED", jid, "runs-on is an expression; the runner label cannot be checked statically")
            else:
                if f["playwright"] and LATEST_LABEL in labels:
                    add("LATEST_PLAYWRIGHT", jid, "playwright on ubuntu-latest (26.04 is unsupported); pin e.g. ubuntu-24.04")
                if io and LATEST_LABEL in labels:
                    add("LATEST_IMAGE_IO", jid, "docker save/load/inspect on ubuntu-latest; image IDs differ by image store; pin e.g. ubuntu-24.04")
            if f["id_compare"]:
                add("ID_COMPARE", jid, "reads {{.Id}} after docker load; compare the tarball hash or manifest.json config digest instead")
        savers = [j for j, v in info.items() if v[0]["save"]]
        for jid, (f, labels, unresolved) in info.items():
            if not f["load"] or unresolved:
                continue
            for s in savers:
                if s != jid and not info[s][2] and info[s][1] != labels and reaches(jobs, jid, {s}):
                    add("RUNNER_SPLIT", jid, f"loads an image saved by {s} (needs:) but runs-on {list(labels)} "
                        f"differs from {list(info[s][1])}; pin both to one explicit label")
                    break
    return [x for x in out if (x[1], x[0]) not in waived], examined


def cmd_runners(root, cfg, args):
    errors = validate_runners_config(cfg)
    if errors:
        raise Fatal("; ".join(errors))
    wfs = load_workflows(root)
    found, examined = runners_findings(wfs, cfg)
    lines = [f"{code} {where}: {msg}" for code, where, msg in found]
    enforce = cfg.get("runners", {}).get("enforce", False)
    summary = f"runners: examined {examined} jobs in {len(wfs)} workflows, {len(found)} findings"
    if enforce:
        return finish(lines, [], summary, examined=examined, what="jobs")
    notes = ["runners is not enforced for this repo (set \"runners\": {\"enforce\": true} to fail on findings)"]
    return finish([], ["WARN " + ln for ln in lines], summary, notes, examined=examined, what="jobs")


# ---------------------------------------------------------------- caches (F-054)

CACHES_CODES = {"PUBLISH_CACHE", "UNRESOLVED"}
TAG_RELEASE_RE = re.compile(r"\bgit\s+tag\b|\bgit\s+push\b[^\n]*--tags|\bgit\s+push\b[^\n]*refs/tags/|\bgh\s+release\s+create\b")
TAG_RELEASE_ACTIONS = ("softprops/action-gh-release", "ncipollo/release-action", "actions/create-release",
                       "marvinpinto/action-automatic-releases")
DOCKER_PUSH_RE = re.compile(r"\bdocker\s+push\b|\bdocker\s+(?:buildx\s+)?build\b[^\n]*--push\b")
CACHE_ACTIONS = ("actions/cache@", "actions/cache/restore@")
GHA_CACHE_RE = re.compile(r"--cache-from[ =]\S*type=gha")


def validate_caches_config(cfg):
    r = cfg.get("caches", {})
    if not isinstance(r, dict) or set(r) - {"enforce", "waivers"} or not isinstance(r.get("enforce", False), bool):
        return ["caches must be an object with keys 'enforce' (boolean) and 'waivers' (list)"]
    if not isinstance(r.get("waivers", []), list):
        return ["caches.waivers must be a list"]
    return []


def job_write_scopes(job, doc):
    """Set of permission scopes the job holds at `write`. Job-level permissions win; absent, the workflow's."""
    perms = job["permissions"] if "permissions" in job else doc.get("permissions")
    if perms == "write-all":
        return {"*"}
    if isinstance(perms, dict):
        return {str(k) for k, v in perms.items() if str(v) == "write"}
    return set()


def is_publish_job(job, doc):
    """Owner's definition (2026-12-10): id-token or packages write; contents write plus a tag/release step;
    or a step that pushes a docker image or runs a gcloud deploy."""
    w = job_write_scopes(job, doc)
    allw = "*" in w
    if allw or w & {"id-token", "packages"}:
        return True
    uses = [str(st.get("uses", "")) for st in steps_of(job)]
    runs = "\n".join(st["run"] for st in steps_of(job) if isinstance(st.get("run"), str))
    if (allw or "contents" in w) and (TAG_RELEASE_RE.search(runs) or any(u.startswith(TAG_RELEASE_ACTIONS) for u in uses)):
        return True
    if DOCKER_PUSH_RE.search(runs) or GCLOUD_DEPLOY_RE.search(runs):
        return True
    for st in steps_of(job):
        if str(st.get("uses", "")).startswith("docker/build-push-action@") and isinstance(st.get("with"), dict):
            if str(st["with"].get("push", "")).lower() != "false" and st["with"].get("push") is not None:
                return True
    return False


def _action_major(use):
    m = re.search(r"@v(\d+)", use)
    return int(m.group(1)) if m else None  # None: a SHA pin, version unknown


def _cache_val(v):
    """'off' | 'on' | 'unresolved' for a `cache:`-style input value (None = absent)."""
    if v is None:
        return "absent"
    s = str(v).strip().lower()
    if "${{" in s:
        return "unresolved"
    return "off" if s in ("", "false") else "on"


def job_cache_facts(job):
    """(restoring: [description], unresolved: [description]) for one job's steps."""
    on, unres = [], []
    for st in steps_of(job):
        use = str(st.get("uses", ""))
        w = st.get("with") if isinstance(st.get("with"), dict) else {}
        if use.startswith(CACHE_ACTIONS):
            on.append(use.split("@")[0])
            continue
        # bake-action has no cache-from input (its cache comes from `set:` or the bake file): not detected
        if use.startswith("docker/build-push-action@"):
            cf = w.get("cache-from")
            # Expression first: `${{ inputs.x && 'type=gha' || '' }}` is decided at run time.
            if cf is not None and "${{" in str(cf):
                unres.append(f"{use.split('@')[0]} cache-from is an expression")
            elif cf is not None and "type=gha" in str(cf):
                on.append(f"{use.split('@')[0]} cache-from type=gha")
        if isinstance(st.get("run"), str) and GHA_CACHE_RE.search(st["run"]):
            on.append("docker build --cache-from type=gha")
        name = use.split("@")[0]
        if name == "actions/setup-go":
            state = _cache_val(w.get("cache"))
            state = "on" if state == "absent" else state  # setup-go caches by default since v4
            if _action_major(use) is not None and _action_major(use) < 4:
                state = "off" if _cache_val(w.get("cache")) == "absent" else state
        elif name in ("actions/setup-python", "actions/setup-node"):
            state = _cache_val(w.get("cache"))
            if name == "actions/setup-node" and state in ("absent", "off"):
                pmc = _cache_val(w.get("package-manager-cache"))
                major = _action_major(use)
                if pmc == "unresolved":
                    state = "unresolved"
                elif pmc != "off" and (major is None or major >= 5):
                    state = "on"  # v5+: package-manager-cache defaults to true (auto-caches when package.json names npm)
        else:
            continue
        if state == "on":
            on.append(f"{name} cache")
        elif state == "unresolved":
            unres.append(f"{name} cache is an expression")
    return on, unres


def check_caches_waiver(i, wv):
    return check_runners_waiver(i, wv, CACHES_CODES, "caches")


def caches_findings(wfs, cfg):
    """(findings, jobs examined). Each finding is (code, 'file:job', message)."""
    out, examined, waived = [], 0, set()
    for i, wv in enumerate(cfg.get("caches", {}).get("waivers", [])):
        bad = check_caches_waiver(i, wv)
        if bad:
            out.append(("WAIVER_INVALID", bad[0], bad[1]))
        else:
            waived.add((wv["job"], wv["code"]))
    for w in wfs:
        examined += len(w["jobs"])
        for jid, job in w["jobs"].items():
            if not isinstance(job, dict) or "uses" in job:  # reusable-workflow call: the callee is checked
                continue
            if not is_publish_job(job, w["doc"]):
                continue
            on, unres = job_cache_facts(job)
            where = f"{w['name']}:{jid}"
            if on:
                out.append(("PUBLISH_CACHE", where, f"publish/deploy job restores a build cache ({', '.join(on)}); "
                            "a poisoned entry would feed the release; disable the cache here or waive with a reason"))
            if unres:
                out.append(("UNRESOLVED", where, f"{'; '.join(unres)}; the checker cannot resolve it statically"))
    return [x for x in out if (x[1], x[0]) not in waived], examined


def cmd_caches(root, cfg, args):
    errors = validate_caches_config(cfg)
    if errors:
        raise Fatal("; ".join(errors))
    wfs = load_workflows(root)
    found, examined = caches_findings(wfs, cfg)
    lines = [f"{code} {where}: {msg}" for code, where, msg in found]
    summary = f"caches: examined {examined} jobs in {len(wfs)} workflows, {len(found)} findings"
    if cfg.get("caches", {}).get("enforce", False):
        return finish(lines, [], summary, examined=examined, what="jobs")
    notes = ["caches is not enforced for this repo (set \"caches\": {\"enforce\": true} to fail on findings)"]
    return finish([], ["WARN " + ln for ln in lines], summary, notes, examined=examined, what="jobs")


# ---------------------------------------------------------------- output / CLI

def emit(findings, warns, summary, notes=(), tail=()):
    """One block of output: the findings, the warnings, `tail` (lines that follow them), the notes, the examined line."""
    for line in findings:
        print(line)
    for line in warns:
        print(line)
    for line in tail:
        print(line)
    for line in notes:
        print("note: " + line)
    print(summary)


def verdict_line(findings, warns, examined, what):
    if not examined:
        print(f"FAIL: examined 0 {what}; a guard that looked at nothing proves nothing")
        return 2
    print(f"{'FAIL' if findings else 'ok'}: {len(findings)} finding(s), {len(warns)} warning(s)")
    return 1 if findings else 0


def finish(findings, warns, summary, notes=(), examined=1, what="uses: lines", tail=()):
    emit(findings, warns, summary, notes, tail)
    return verdict_line(findings, warns, examined, what)


# ---------------------------------------------------------------- secret-reads (rules 7-8)
# Reads no step text of its own: every read, deploy and unclassified call is a command_calls.Call (X9, S10).

SECRET_READS_CODES = {"BLIND_READ", "DEPLOY_READ", "UNRESOLVED"}
SECRET_READS_ERR = ("secret_reads must be an object with keys 'enforce' (boolean), 'blind_identities' "
                    "(list of strings) and 'waivers' (list)")
IDENTITY_KEY_RE = re.compile(r"service_account|_sa$")
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+")
WF_USES_RE = re.compile(r"([^/\s@]+/[^/\s@]+)/(\.github/workflows/[^@\s]+\.ya?ml)")
CALLEE_DEPTH = 3


def validate_secret_reads_config(cfg):
    r = cfg.get("secret_reads", {})
    ok = (isinstance(r, dict) and not set(r) - {"enforce", "blind_identities", "waivers"}
          and isinstance(r.get("enforce", False), bool) and isinstance(r.get("blind_identities", []), list)
          and all(isinstance(x, str) for x in r.get("blind_identities", [])) and isinstance(r.get("waivers", []), list))
    return [] if ok else [SECRET_READS_ERR]


def sr_scalar(v):
    return cc.norm_expr(v) if isinstance(v, (str, int, float, bool)) and not isinstance(v, bool) else None


def sr_uses_target(uses, root, slug):
    """('local', repo-relative path) for a reusable workflow of this repo that exists in the working tree,
    ('other', '<repo>/<path>') for another repo's, else None."""
    base = str(uses).strip().split("@", 1)[0]
    if base.startswith("./"):
        rel = posixpath.normpath(base)
        return ("local", rel) if (root / rel).is_file() else None
    m = WF_USES_RE.fullmatch(base)
    if not m:
        return None
    if slug and m.group(1).lower() == slug.lower():
        return ("local", m.group(2)) if (root / m.group(2)).is_file() else None
    return "other", base


def sr_blind(identity, blind):
    return identity is not None and any(fnmatch.fnmatchcase(identity, pat) for pat in blind)


class SecretReads:
    """One run: counts, findings and the three --identities groups for a repo."""

    def __init__(self, root, cfg, cfgpath, wfs):
        sr = cfg.get("secret_reads", {})
        self.root, self.cfgpath, self.wfs = root, cfgpath, wfs
        self.blind = list(sr.get("blind_identities", []))
        self.slug = cc.own_slug(root, cfgpath)
        self.n = self.a = self.s = self.u = self.i = self.p = 0
        self.unclassified = []
        self.findings, self._seen = [], set()
        self.logins, self.imps, self.hands = {}, {}, []
        self.with_values = set()
        self._calls = {}

    def calls_of(self, rel):
        if rel not in self._calls:
            by_job = {}
            for c in cc.calls(self.root, self.root / rel, config=self.cfgpath):
                by_job.setdefault(c.job, []).append(c)
            self._calls[rel] = by_job
        return self._calls[rel]

    def add(self, code, where, msg, tag=""):
        key = (code, where, tag or msg)
        if key not in self._seen:
            self._seen.add(key)
            self.findings.append((code, where, msg))

    @staticmethod
    def at(c):
        return f"{c.file}:{c.line}"

    def own_job(self, where, cs):
        """Every code, for the Calls of one job of a workflow of this repo."""
        scope = [c for c in cs if cc.in_scope(c)]
        reads = [c for c in scope if cc.is_secret_read(c)]
        deploys = [c for c in scope if cc.is_deploy(c)]
        unc = [c for c in scope if not c.classified]
        self.unclassified += unc
        self.i += sum(1 for c in reads if c.identity is None)
        first = self.identity_codes(where, reads, unc, lambda c: c.identity, "")
        if deploys and reads:
            self.add("DEPLOY_READ", where, f"runs a deploy command at {self.at(deploys[0])} and reads a secret value at {self.at(reads[0])}")
        # one UNRESOLVED per unclassified call, under the first clause that applies: (i), then (ii), then (iii)
        rest = [c for c in unc if c not in first]
        if rest and deploys:
            self.add("UNRESOLVED", where, f"unclassified call in a job that deploys at {self.at(rest[0])}", "ii")
        elif rest and reads:
            self.add("UNRESOLVED", where, f"unclassified call in a job that reads a secret at {self.at(rest[0])}", "iii")

    def identity_codes(self, where, reads, unc, ident, suffix):
        """BLIND_READ, UNRESOLVED (a) and (b)(i): the codes that depend on who is logged in.
        Returns the unclassified Calls that (i) took."""
        flagged = []
        if not self.blind:
            return flagged
        for c in reads:
            who = ident(c)
            if who is None:
                self.add("UNRESOLVED", where, f"identity unknown at a secret read at {self.at(c)}{suffix}", "a" + suffix)
            elif sr_blind(who, self.blind):
                self.add("BLIND_READ", where, f"logged in as {who}, declared secret-blind, reaches a secret read at {self.at(c)}{suffix}", "r" + suffix)
        for c in unc:
            who = ident(c)
            if who is None or sr_blind(who, self.blind):
                flagged.append(c)
                self.add("UNRESOLVED", where, f"unclassified call under a blind or unknown identity at {self.at(c)}{suffix}", "i" + suffix)
        return flagged

    def callee_binding(self, rel, w, outer):
        doc = cc.parse_workflow_text(posixpath.basename(rel), (self.root / rel).read_text(), self.root / rel)["doc"]
        on = doc.get("on", doc.get(True))
        wc = on.get("workflow_call") if isinstance(on, dict) else None
        inputs = wc.get("inputs") if isinstance(wc, dict) and isinstance(wc.get("inputs"), dict) else {}
        b = {}
        for k, spec in inputs.items():
            if k in w:
                b[k] = cc.bind_text(w[k], outer) or None
            elif isinstance(spec, dict) and spec.get("default") is not None:
                b[k] = cc.norm_expr(spec["default"]) or None
            else:
                b[k] = None
        for k, v in w.items():
            if k not in b:
                b[k] = cc.bind_text(v, outer) or None
        return b

    def travel(self, where, rel, binding, depth, chain):
        """The identity-dependent codes of a same-repo reusable workflow, bound to the caller's `with` values."""
        wf = posixpath.basename(rel)
        w = cc.parse_workflow_text(wf, (self.root / rel).read_text(), self.root / rel)
        for jid, job in w["jobs"].items():
            if not isinstance(job, dict):
                continue
            if "uses" in job:
                tgt = sr_uses_target(job["uses"], self.root, self.slug)
                if tgt and tgt[0] == "local" and depth < CALLEE_DEPTH and tgt[1] not in chain:
                    wv = {k: v for k, v in (job.get("with") or {}).items()} if isinstance(job.get("with"), dict) else {}
                    self.travel(where, tgt[1], self.callee_binding(tgt[1], wv, binding), depth + 1, chain + (tgt[1],))
                continue
            scope = [c for c in self.calls_of(rel).get(str(jid), []) if cc.in_scope(c) and c.identity and "inputs." in c.identity]
            reads = [c for c in scope if cc.is_secret_read(c)]
            unc = [c for c in scope if not c.classified]
            bound = {id(c): cc.bind_text(c.identity, binding) for c in scope}
            self.i += sum(1 for c in reads if bound[id(c)] is None)
            self.identity_codes(where, reads, unc, lambda c: bound[id(c)], f" (in {wf}:{jid})")

    def run(self):
        for w in self.wfs:
            self.n += len(w["jobs"])
            rel = Path(w["path"]).resolve().relative_to(self.root).as_posix() if w["path"] else None
            r = cc.reach(self.root, w["path"], config=self.cfgpath)
            self.a += sum(1 for k, _ in r.followed if k == "action")
            self.s += sum(1 for k, _ in r.followed if k == "script")
            self.u += len(r.not_followed)
            for lg in r.logins:
                if lg.identity:
                    self.logins.setdefault(lg.identity, set()).add((lg.workflow, lg.job))
            for wf, job, _step, ident in r.impersonated:
                if ident:
                    self.imps.setdefault(ident, set()).add((wf, job))
            for jid, job in w["jobs"].items():
                if not isinstance(job, dict):
                    continue
                where = f"{w['name']}:{jid}"
                if "uses" not in job:
                    self.own_job(where, self.calls_of(rel).get(str(jid), []))
                    continue
                wv = job.get("with") if isinstance(job.get("with"), dict) else {}
                vals = {k: sr_scalar(v) for k, v in wv.items() if sr_scalar(v)}
                self.with_values.update(vals.values())
                tgt = sr_uses_target(job["uses"], self.root, self.slug)
                if tgt and tgt[0] == "local":
                    self.travel(where, tgt[1], self.callee_binding(tgt[1], wv, None), 1, (rel, tgt[1]))
                elif tgt:
                    if any(sr_blind(v, self.blind) for v in vals.values()):
                        self.p += 1
                    self.hands += [(where, k, v, tgt[1]) for k, v in vals.items()]
        for pat in self.blind:
            seen = set(self.logins) | set(self.imps) | self.with_values
            if not any(fnmatch.fnmatchcase(v, pat) for v in seen):
                self.add("BLIND_STALE", pat, "matches no login, impersonation or with: value")

    def identities(self):
        out = ["logins:"] + sorted((f"{len(j)} {i}" for i, j in self.logins.items()), key=lambda t: t.split(" ", 1)[1])
        out += ["impersonated:"] + sorted((f"{len(j)} {i}" for i, j in self.imps.items()), key=lambda t: t.split(" ", 1)[1])
        grp = {}
        for _where, k, v, tgt in self.hands:
            if IDENTITY_KEY_RE.search(k) or EMAIL_RE.fullmatch(v) or v in self.logins:
                grp.setdefault(f"{k}={v} -> {tgt}", set()).add(_where)
        return out + ["passed to other repos:"] + sorted((f"{len(j)} {t}" for t, j in grp.items()), key=lambda t: t.split(" ", 1)[1])


def secret_reads_findings(sr, cfg):
    """(findings after waivers, WAIVER_INVALID lines included). Each finding is (code, key, message)."""
    out, waived = list(sr.findings), set()
    for i, wv in enumerate(cfg.get("secret_reads", {}).get("waivers", [])):
        bad = check_runners_waiver(i, wv, SECRET_READS_CODES, "secret_reads")
        if bad:
            out.append(("WAIVER_INVALID", bad[0], bad[1]))
        else:
            waived.add((wv["job"], wv["code"]))
    return [x for x in out if (x[1], x[0]) not in waived]


def cmd_secret_reads(root, cfg, args):
    errors = validate_secret_reads_config(cfg)
    if errors:
        raise Fatal("; ".join(errors))
    if args.identities and args.unclassified:
        raise Fatal("argument --unclassified: not allowed with argument --identities")
    wfs = load_workflows(root)
    cfgpath = Path(args.config) if args.config else root / CONFIG_NAME
    sr = SecretReads(root, cfg, cfgpath, wfs)
    sr.run()
    found = secret_reads_findings(sr, cfg)
    if not sr.n:
        return finish([], [], f"secret-reads: examined 0 jobs in {len(wfs)} workflows", examined=0, what="jobs")
    summary = (f"secret-reads: examined {sr.n} jobs in {len(wfs)} workflows ({sr.a} local actions, {sr.s} scripts followed, "
               f"{sr.u} references not followed, {sr.i} reads with unknown identity, {len(sr.unclassified)} unclassified calls "
               f"in scope, {sr.p} blind identities passed to other-repo callees not followed), {len(found)} findings"
               + ("" if sr.blind else "; blind list empty"))
    if args.identities or args.unclassified:
        print(summary)
        if args.identities:
            print("\n".join(sr.identities()))
        else:
            for c in sorted(sr.unclassified, key=lambda c: (c.workflow, c.job, c.file, c.line)):
                print(f"{c.workflow}:{c.job} {c.file}:{c.line}")
        return 0
    lines = [f"{code} {where}: {msg}" for code, where, msg in found]
    if cfg.get("secret_reads", {}).get("enforce", False):
        return finish(lines, [], summary, examined=sr.n, what="jobs")
    notes = ["secret-reads is not enforced for this repo (set \"secret_reads\": {\"enforce\": true} to fail on findings)"]
    return finish([], ["WARN " + ln for ln in lines], summary, notes, examined=sr.n, what="jobs")


def default_root():
    p = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return Path(p.stdout.strip()) if p.returncode == 0 and p.stdout.strip() else Path.cwd()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="workflow-preflight", description=__doc__.split("\n")[0])
    ap.add_argument("subcommand", choices=["lint", "parity", "refs", "calls", "dispatch-check", "triggers", "runners", "caches", "secret-reads"])
    ap.add_argument("workflow", nargs="?", help="dispatch-check: the workflow file name")
    ap.add_argument("--identities", action="store_true", help="secret-reads: list the logins, impersonations and hand-offs")
    ap.add_argument("--unclassified", action="store_true", help="secret-reads: list the unclassified calls in scope")
    ap.add_argument("--root")
    ap.add_argument("--config")
    ap.add_argument("--actionlint")
    ap.add_argument("--shellcheck")
    ap.add_argument("--gate-log")
    ap.add_argument("-R", "--repo", help="refs/dispatch-check: O/R whose names and workflow are read")
    ap.add_argument("--ref", help="dispatch-check: the git ref the workflow is read at")
    ap.add_argument("-f", "--field", action="append", help="dispatch-check: a k=v dispatch input (repeatable)")
    ap.add_argument("--static", action="store_true", help="refs/dispatch-check: no network, syntax and dynamic refs only")
    ap.add_argument("--names-file", help="refs/dispatch-check: JSON names fixture instead of gh (tests)")
    ap.add_argument("--gh", help="refs/dispatch-check: path of the gh binary (default $WORKFLOW_PREFLIGHT_GH or PATH)")
    ap.add_argument("--offline", action="store_true", help="lint/calls, by hand only (refused in CI): no network operation; a call whose commit "
                    "is in the local store is still checked, every other remote call prints a warning")
    # Intermixed: before Python 3.13, plain parse_known_args fills the optional `workflow`
    # positional with nothing when a flag sits between it and `subcommand`
    # (`dispatch-check -R O/R x.yml`), leaving x.yml as an "unexpected argument".
    args, extra = ap.parse_known_intermixed_args(argv)
    if extra:
        print(f"unexpected arguments: {extra}", file=sys.stderr)
        return 2
    root = Path(args.root).resolve() if args.root else default_root()
    if args.offline and args.subcommand in ("lint", "calls") and in_ci():
        print("error: --offline is not allowed in CI", file=sys.stderr)  # a run in CI that skips the network proves nothing
        return 2
    try:
        if args.subcommand == "refs":
            return cmd_refs(root, args)
        if args.subcommand == "dispatch-check":
            return cmd_dispatch_check(root, args)
        if args.subcommand == "calls":
            return cmd_calls(root, args)
        cfg = load_config(Path(args.config) if args.config else root / CONFIG_NAME)
        return {"lint": cmd_lint, "parity": cmd_parity, "triggers": cmd_triggers,
                "runners": cmd_runners, "caches": cmd_caches,
                "secret-reads": cmd_secret_reads}[args.subcommand](root, cfg, args)
    except Fatal as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
