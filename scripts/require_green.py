#!/usr/bin/env python3
"""Refuse unless the commit has a green CI run on GitHub.

Usage: require_green.py --sha <40 hex> --repo OWNER/NAME [--workflow ci.yml]     (stdlib only)

Makes exactly two kinds of read-only call through `gh`:
  gh api repos/<repo>/actions/runs?head_sha=<sha>&per_page=100
  gh api repos/<repo>/actions/runs/<id>/jobs?per_page=100     (once per counted run that finished green)

It does not use actions/workflows/<file>/runs: that answers 404 until the file is on main.

A run counts when its path is .github/workflows/<workflow>, its head_sha is --sha, and it ran on
main: a push to main, or a manual start from main. So a commit that was never on main cannot pass
(owner ruling 2026-12-16). A tag push carries the tag name in head_branch, so a tag's own run
never counts. A counted run is green when it completed with success AND its jobs hold exactly
one job named `all green` that succeeded. The commit passes when at least one run counts and every
counted run is green. No waiting and no retry: a run still going is a refusal.

Exit 0 green, 1 refused, 2 cannot verify (the answer could not be read or is not complete).
"""
import argparse
import json
import re
import shutil
import subprocess
import sys

AGGREGATOR = "all green"


class CannotVerify(Exception):
    pass


def gh(path):
    if not shutil.which("gh"):
        raise CannotVerify("gh is not installed")
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if r.returncode == 4:
        raise CannotVerify("gh is logged out; run `gh auth login`")
    if r.returncode != 0:
        raise CannotVerify((r.stderr or r.stdout).strip() or f"gh exited {r.returncode}")
    try:
        answer = json.loads(r.stdout)
    except ValueError:
        raise CannotVerify("gh did not answer JSON")
    if not isinstance(answer, dict):
        raise CannotVerify("gh did not answer a JSON object")
    return answer


def counted(run, sha, workflow):
    if run.get("path") != f".github/workflows/{workflow}" or run.get("head_sha") != sha:
        return False
    return run.get("head_branch") == "main" and run.get("event") in ("push", "workflow_dispatch")


def why_not_green(repo, run):
    """The reason this counted run is not green, or None."""
    if run.get("status") != "completed":
        return f"run {run['id']} is still {run.get('status')}"
    if run.get("conclusion") != "success":
        return f"run {run['id']} is {run.get('conclusion')}; re-run that run on GitHub, or push a fix"
    jobs = gh(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100").get("jobs", [])
    named = [j for j in jobs if j.get("name") == AGGREGATOR]
    if len(named) > 1:
        return f"run {run['id']}: {len(named)} jobs named '{AGGREGATOR}'"
    if not named or named[0].get("conclusion") != "success":
        state = named[0].get("conclusion") if named else "absent"
        return f"run {run['id']}: job '{AGGREGATOR}' is {state}"
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sha", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--workflow", default="ci.yml")
    args = ap.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.sha):
        print("require-green: --sha must be the full 40-character commit id")
        return 2
    s12 = args.sha[:12]
    try:
        answer = gh(f"repos/{args.repo}/actions/runs?head_sha={args.sha}&per_page=100")
        runs = answer.get("workflow_runs", [])
        total = answer.get("total_count", len(runs))
        if total > len(runs):
            raise CannotVerify(f"GitHub reports {total} runs but returned {len(runs)}")
        mine = [r for r in runs if counted(r, args.sha, args.workflow)]
        if not mine:
            print(f"require-green: REFUSED {s12}: no {args.workflow} run")
            print(f"  start one, only if this commit is the tip of main: "
                  f"gh workflow run {args.workflow} -R {args.repo} --ref main")
            return 1
        reasons = [(r, why_not_green(args.repo, r)) for r in mine]
    except CannotVerify as e:
        print(f"require-green: CANNOT VERIFY: {e}")
        return 2
    bad = [why for _, why in reasons if why]
    if bad:
        print(f"require-green: REFUSED {s12}: {bad[0]}")
        for why in bad[1:]:
            print(f"  {why}")
        return 1
    print(f"require-green: OK {s12}: {len(mine)} of {len(mine)} runs green")
    for r in mine:
        print(f"  run {r['id']} {r['event']} attempt {r.get('run_attempt', 1)}: success")
    return 0


if __name__ == "__main__":
    sys.exit(main())
