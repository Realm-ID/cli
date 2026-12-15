#!/usr/bin/env bash
# Warns when the vendored issuer spec pin (cmd/realm-id/ISSUER_CONTRACT) is behind the issuer's
# newest release tag.
#
# WARN, never FAIL: a lagging pin is a decision (a re-vendor changes the command tree and must
# match the BFF's pin, see scripts/revendor-spec.sh); a SILENT lag is the defect. The umbrella's
# issuer-pin-parity.py proves the pin is real and consistent but has no notion of "newest".
#
# Exit 0 always, except 2 on a usage/environment error (no contract file). Output lines:
#   ok:   <pin> is the newest issuer tag
#   WARN: <pin> is behind <newest>
#   skip: could not learn the newest tag (not evidence the pin is current)
#
#   ok?:  <pin> matches the newest LOCAL tag (local, may be stale); no remote answered
#
# Newest tag, first source that answers: $PIN_NEWEST_TAG (tests), `gh api repos/$ISSUER_REPO/tags`
# (the developer's own credential), `git ls-remote --tags origin` in a sibling issuer checkout
# ($ISSUER_DIR), and last the checkout's LOCAL tags, which are as old as its last fetch: that answer
# is labelled "local, may be stale" and never reads as a plain ok. These are git TAGS, not published
# releases: a burned or draft tag still counts, so a WARN is advice to look, not an order.
#
# Usage: pin-freshness.sh [check|selftest]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTRACT="${CONTRACT:-$repo_root/cmd/realm-id/ISSUER_CONTRACT}"
ISSUER_DIR="${ISSUER_DIR:-$repo_root/../issuer}"
ISSUER_REPO="${ISSUER_REPO:-Realm-ID/issuer}"

# git against ANOTHER repo (a sibling checkout, a throwaway test repo). A pre-push hook exports
# GIT_DIR / GIT_INDEX_FILE / GIT_WORK_TREE and friends, which beat `-C`: left in place, a read would
# answer from the repo being pushed and `init`/`commit`/`tag` would WRITE into it. Scrub every
# local-env name per call. selftest below is a subshell with an EXIT trap, because a RETURN trap does
# not fire when `set -e` aborts and leaked the temp dir.
clean_git() {
  local v vars=()
  for v in $(git rev-parse --local-env-vars); do vars+=(-u "$v"); done
  env "${vars[@]}" git "$@"
}

# Prints "<tag> <source>" (empty when nothing answers). Remote answers come first: a local clone's
# tags are only as fresh as its last fetch, so they are the LAST resort and say so.
newest_tag() {
  if [ -n "${PIN_NEWEST_TAG:-}" ]; then
    echo "$PIN_NEWEST_TAG env"
    return 0
  fi
  local t=""
  if command -v gh >/dev/null 2>&1; then
    t="$(gh api "repos/$ISSUER_REPO/tags" --paginate --jq '.[].name' 2>/dev/null \
      | /usr/bin/grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1 || true)"
    if [ -n "$t" ]; then echo "$t gh"; return 0; fi
  fi
  if [ -d "$ISSUER_DIR/.git" ] || [ -f "$ISSUER_DIR/.git" ]; then
    t="$(clean_git -C "$ISSUER_DIR" ls-remote --tags origin 2>/dev/null \
      | sed -n 's|.*refs/tags/||p' | /usr/bin/grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1 || true)"
    if [ -n "$t" ]; then echo "$t ls-remote"; return 0; fi
    t="$(clean_git -C "$ISSUER_DIR" tag --list 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null | sort -V | tail -1 || true)"
    if [ -n "$t" ]; then echo "$t local"; return 0; fi
  fi
  echo ""
}

check() {
  [ -f "$CONTRACT" ] || { echo "error: no contract file at $CONTRACT" >&2; return 2; }
  local pin newest top src ans
  pin="$(sed -n 's/^issuer_tag=//p' "$CONTRACT")"
  [ -n "$pin" ] || { echo "error: no issuer_tag in $CONTRACT" >&2; return 2; }
  ans="$(newest_tag)"
  newest="${ans%% *}"
  src="${ans#* }"
  if [ -z "$newest" ]; then
    echo "skip: could not learn the newest issuer tag (no checkout at $ISSUER_DIR, gh unavailable); the pin $pin is UNVERIFIED as current"
    return 0
  fi
  top="$(printf '%s\n%s\n' "$pin" "$newest" | sort -V | tail -1)"
  if [ "$top" = "$pin" ]; then
    if [ "$src" = local ]; then
      echo "ok?: $pin matches the newest LOCAL tag $newest in $ISSUER_DIR, which is as old as its last fetch (local, may be stale); no remote answered"
    else
      echo "ok: $pin is the newest issuer tag (examined newest=$newest via $src)"
    fi
  else
    echo "WARN: vendored issuer spec $pin is behind the newest issuer tag $newest (via $src); re-vendoring is a decision (scripts/revendor-spec.sh <tag>, and the BFF pin must match)"
  fi
}

selftest() (
  local d fail=0 out rc
  mkdir -p "$repo_root/.scratch"
  d="$(mktemp -d "$repo_root/.scratch/pin-freshness.XXXXXX" 2>/dev/null || mktemp -d)"
  trap 'rm -rf "$d"' EXIT
  printf 'issuer_tag=v0.154.0\n' > "$d/c"
  out="$(CONTRACT="$d/c" PIN_NEWEST_TAG=v0.158.3 check)"
  case "$out" in WARN:*v0.158.3*) echo "ok - behind pin warns" ;; *) echo "not ok - behind pin: $out"; fail=1 ;; esac
  out="$(CONTRACT="$d/c" PIN_NEWEST_TAG=v0.154.0 check)"
  case "$out" in ok:*) echo "ok - current pin is ok" ;; *) echo "not ok - current pin: $out"; fail=1 ;; esac
  # Numeric, not lexical: v0.9.0 is behind v0.10.0.
  printf 'issuer_tag=v0.9.0\n' > "$d/c"
  out="$(CONTRACT="$d/c" PIN_NEWEST_TAG=v0.10.0 check)"
  case "$out" in WARN:*) echo "ok - version order is numeric" ;; *) echo "not ok - numeric order: $out"; fail=1 ;; esac
  # No source answers: a skip, never a false "ok".
  out="$(CONTRACT="$d/c" ISSUER_DIR="$d/none" PATH="/usr/bin:/bin" check)"
  case "$out" in skip:*) echo "ok - no source is a skip, not ok" ;; *) echo "not ok - no source: $out"; fail=1 ;; esac
  # A stale local clone must not read as a plain ok: a local-only answer is labelled.
  clean_git init -q "$d/iss" && clean_git -C "$d/iss" -c user.email=a@b -c user.name=t commit -q --allow-empty -m x && clean_git -C "$d/iss" -c user.email=a@b -c user.name=t tag -a -m x v0.154.0
  printf 'issuer_tag=v0.154.0\n' > "$d/c"
  out="$(CONTRACT="$d/c" ISSUER_DIR="$d/iss" PATH="/usr/bin:/bin" check)"
  case "$out" in ok\?:*"local, may be stale"*) echo "ok - local-only tags are labelled stale" ;; *) echo "not ok - local-only: $out"; fail=1 ;; esac
  rc=0; CONTRACT="$d/missing" check >/dev/null 2>&1 || rc=$?
  [ "$rc" = 2 ] && echo "ok - missing contract is exit 2" || { echo "not ok - missing contract rc=$rc"; fail=1; }
  return "$fail"
)

case "${1:-check}" in
  check) check ;;
  selftest) selftest ;;
  *) echo "usage: pin-freshness.sh [check|selftest]" >&2; exit 2 ;;
esac
