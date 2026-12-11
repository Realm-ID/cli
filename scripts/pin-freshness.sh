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
# Newest tag, first source that answers: $PIN_NEWEST_TAG (tests), a sibling issuer checkout's
# tags ($ISSUER_DIR), `gh api repos/$ISSUER_REPO/tags` (needs the developer's own credential).
#
# Usage: pin-freshness.sh [check|selftest]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTRACT="${CONTRACT:-$repo_root/cmd/realm-id/ISSUER_CONTRACT}"
ISSUER_DIR="${ISSUER_DIR:-$repo_root/../issuer}"
ISSUER_REPO="${ISSUER_REPO:-Realm-ID/issuer}"

newest_tag() {
  if [ -n "${PIN_NEWEST_TAG:-}" ]; then
    echo "$PIN_NEWEST_TAG"
    return 0
  fi
  local t=""
  if [ -d "$ISSUER_DIR/.git" ] || [ -f "$ISSUER_DIR/.git" ]; then
    t="$(git -C "$ISSUER_DIR" tag --list 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null | sort -V | tail -1 || true)"
  fi
  if [ -z "$t" ] && command -v gh >/dev/null 2>&1; then
    t="$(gh api "repos/$ISSUER_REPO/tags" --paginate --jq '.[].name' 2>/dev/null \
      | /usr/bin/grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1 || true)"
  fi
  echo "$t"
}

check() {
  [ -f "$CONTRACT" ] || { echo "error: no contract file at $CONTRACT" >&2; return 2; }
  local pin newest top
  pin="$(sed -n 's/^issuer_tag=//p' "$CONTRACT")"
  [ -n "$pin" ] || { echo "error: no issuer_tag in $CONTRACT" >&2; return 2; }
  newest="$(newest_tag)"
  if [ -z "$newest" ]; then
    echo "skip: could not learn the newest issuer tag (no checkout at $ISSUER_DIR, gh unavailable); the pin $pin is UNVERIFIED as current"
    return 0
  fi
  top="$(printf '%s\n%s\n' "$pin" "$newest" | sort -V | tail -1)"
  if [ "$top" = "$pin" ]; then
    echo "ok: $pin is the newest issuer tag (examined newest=$newest)"
  else
    echo "WARN: vendored issuer spec $pin is behind the newest issuer tag $newest; re-vendoring is a decision (scripts/revendor-spec.sh <tag>, and the BFF pin must match)"
  fi
}

selftest() {
  local d fail=0 out
  d="$(mktemp -d "$repo_root/.scratch/pin-freshness.XXXXXX" 2>/dev/null || mktemp -d)"
  trap 'rm -rf "$d"' RETURN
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
  rc=0; CONTRACT="$d/missing" check >/dev/null 2>&1 || rc=$?
  [ "$rc" = 2 ] && echo "ok - missing contract is exit 2" || { echo "not ok - missing contract rc=$rc"; fail=1; }
  return "$fail"
}

case "${1:-check}" in
  check) check ;;
  selftest) selftest ;;
  *) echo "usage: pin-freshness.sh [check|selftest]" >&2; exit 2 ;;
esac
