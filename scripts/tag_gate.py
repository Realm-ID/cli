#!/usr/bin/env python3
"""Tag gate: refuse to push a release tag unless the tagged commit passes the release checks.

Usage: tag_gate.py --root DIR --repo OWNER/NAME     (stdlib only)

Reads three variables from the environment (an empty value is the same as unset):
  PUSH_TAG_COUNT   how many tags the push carries (the pre-push hook sets it; by hand: 0)
  PUSH_TAGS_FILE   one line per tag: <tag> TAB <commit, or - if it peels to none> TAB <type>
  TAG              check ONE existing tag by name (cannot be combined with the two above)

Per tag, in this order, stopping at that tag's first refusal but still judging the others:
  1. the tag's form (TAG_FORMS below),  2. that the tag peels to a commit,  3. that it is annotated,
  4. `make release-check` run in a throwaway clone checked out at the tagged commit,
  5. require_green.py on the tagged commit (the pusher's copy, never the tagged commit's).

Exit 0 all passed, 1 any tag refused, 2 the inputs were unusable.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Tag form -> `make release-check` arguments. {1} is the first group of the pattern.
TAG_FORMS = [
    (re.compile(r"^v(\d+\.\d+\.\d+)$"), ["VERSION={1}"]),
]

MAKE_VARS = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL", "TAG", "VERSION")


def say(msg):
    print(msg)


def scrubbed_env():
    """The environment minus everything that would change what git or make act on."""
    return {k: v for k, v in os.environ.items()
            if not (k.startswith("GIT_") or k.startswith("PUSH_") or k in MAKE_VARS)}


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def git(root, *args):
    return run(["git", "-C", root, *args], env=scrubbed_env())


def release_check(root, tag, make_args, commit):
    """Run `make release-check` on the tagged commit's own files. Returns None, or the failure text."""
    scratch = os.path.join(root, ".scratch")
    os.makedirs(scratch, exist_ok=True)
    work = tempfile.mkdtemp(prefix="tag-gate.", dir=scratch)
    try:
        clone = os.path.join(work, "repo")
        env = scrubbed_env()
        origin = git(root, "remote", "get-url", "origin")
        for step in (["git", "clone", "-q", "--no-checkout", root, clone],
                     ["git", "-C", clone, "checkout", "-q", "--detach", commit]):
            r = run(step, env=env)
            if r.returncode != 0:
                return "release-check failed\ncould not prepare the clone: " + (r.stderr or r.stdout).strip()
        if origin.returncode == 0 and origin.stdout.strip():
            run(["git", "-C", clone, "remote", "set-url", "origin", origin.stdout.strip()], env=env)
        env["RELEASE_CHECK_PUSHING_TAG"] = tag
        r = run(["make", "release-check", *make_args], cwd=clone, env=env)
        if r.returncode != 0:
            return "release-check failed\n" + r.stdout + r.stderr
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def judge(root, repo, tag, commit, kind):
    """The reason this tag is refused, or None."""
    for pattern, args in TAG_FORMS:
        m = pattern.match(tag)
        if m:
            make_args = [a.replace("{1}", m.group(1)) for a in args]
            break
    else:
        return "unknown tag form"
    if commit == "-":
        return "not a commit"
    if kind != "tag":
        return "lightweight tag"
    failed = release_check(root, tag, make_args, commit)
    if failed:
        return failed
    green = os.path.join(os.path.dirname(os.path.abspath(__file__)), "require_green.py")
    r = run([sys.executable, green, "--sha", commit, "--repo", repo])
    if r.returncode != 0:
        return "CI is not green\n" + r.stdout + r.stderr
    return None


def rows_from_environment(root):
    """(rows, None) or (None, exit code) after printing why the input is unusable."""
    env = {k: v for k, v in os.environ.items() if v != ""}
    tag, count, tags_file = env.get("TAG"), env.get("PUSH_TAG_COUNT"), env.get("PUSH_TAGS_FILE")
    if tag:
        if count or tags_file:
            say("tag-gate: TAG cannot be combined with PUSH_TAG_COUNT or PUSH_TAGS_FILE")
            return None, 2
        ref = git(root, "rev-parse", "--verify", "--quiet", "refs/tags/" + tag)
        if ref.returncode != 0:
            say(f"tag-gate: tag '{tag}' does not exist")
            return None, 2
        peeled = git(root, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}")
        kind = git(root, "cat-file", "-t", "refs/tags/" + tag).stdout.strip()
        return [(tag, peeled.stdout.strip() if peeled.returncode == 0 else "-", kind)], None
    if count is None:
        say("tag-gate: PUSH_TAG_COUNT is not set (by hand, with no tag to check: PUSH_TAG_COUNT=0)")
        return None, 2
    if not re.fullmatch(r"[0-9]+", count):
        say("tag-gate: PUSH_TAG_COUNT is not a number")
        return None, 2
    n = int(count)
    if tags_file is None and n == 0:
        say("tag-gate: examined 0 of 0 tags")
        return None, 0
    if tags_file is None or not os.path.isfile(tags_file):
        say("tag-gate: PUSH_TAGS_FILE is missing")
        return None, 2
    with open(tags_file, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    if len(lines) != n:
        say(f"tag-gate: PUSH_TAG_COUNT is {n} but the tags file has {len(lines)}")
        return None, 2
    rows = []
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 3:
            say("tag-gate: cannot read tags line")
            return None, 2
        rows.append(tuple(fields))
    return rows, None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--repo", required=True)
    args = ap.parse_args()
    rows, code = rows_from_environment(args.root)
    if rows is None:
        return code
    refused = 0
    for tag, commit, kind in rows:
        why = judge(args.root, args.repo, tag, commit, kind)
        if why:
            refused += 1
            say(f"tag-gate: REFUSED {tag}: {why}")
            say(f"  fix it, then delete the local tag: git tag -d {tag}")
    say(f"tag-gate: examined {len(rows)} of {len(rows)} tags" + (f", {refused} refused" if refused else ""))
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
