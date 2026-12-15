#!/usr/bin/env bash
# Regression: `pin-freshness.sh selftest` builds a throwaway git repo. Run from a git hook (pre-push)
# it inherits GIT_DIR / GIT_INDEX_FILE, and its `git init` / `commit` / `tag` then land in the repo
# being pushed. Point GIT_DIR at a scratch repo and assert the selftest leaves it untouched, and that
# it removes its own temp dir.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$repo_root/.scratch"
work="$(mktemp -d "$repo_root/.scratch/pf-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
fail=0
ok() { echo "ok - $1"; }
bad() { echo "not ok - $1"; fail=1; }

victim="$work/victim"
git init -q "$victim"
git -C "$victim" -c user.email=a@b -c user.name=t commit -q --allow-empty -m seed
before_log="$(git -C "$victim" log --oneline --all | wc -l | tr -d ' ')"

before_dirs="$(ls "$repo_root/.scratch" | /usr/bin/grep -c '^pin-freshness\.' || true)"
# No global git identity either, as on a CI runner: the selftest must bring its own.
printf '[user]\n\tuseConfigOnly = true\n' >"$work/gitconfig"
selftest_rc=0
GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_SYSTEM=/dev/null \
  GIT_DIR="$victim/.git" GIT_WORK_TREE="$victim" GIT_INDEX_FILE="$victim/.git/index" \
  "$repo_root/scripts/pin-freshness.sh" selftest >"$work/out" 2>&1 || selftest_rc=$?

after_log="$(git -C "$victim" log --oneline --all | wc -l | tr -d ' ')"
[ "$before_log" = "$after_log" ] && ok "inherited GIT_DIR gains no commit" || bad "victim repo gained commits ($before_log -> $after_log)"
tags="$(git -C "$victim" tag --list | wc -l | tr -d ' ')"
[ "$tags" = 0 ] && ok "inherited GIT_DIR gains no tag" || bad "victim repo gained $tags tag(s)"
after_dirs="$(ls "$repo_root/.scratch" | /usr/bin/grep -c '^pin-freshness\.' || true)"
[ "$before_dirs" = "$after_dirs" ] && ok "selftest leaves no temp dir" || bad "selftest leaked a temp dir"
# The exit status decides: a selftest that crashes halfway prints no `not ok` line.
if [ "$selftest_rc" -ne 0 ] || /usr/bin/grep -q '^not ok' "$work/out"; then
  bad "selftest itself failed (exit $selftest_rc) with an inherited GIT_DIR and no git identity"; tail -3 "$work/out"
else ok "selftest passes with an inherited GIT_DIR and no git identity"; fi
exit "$fail"
