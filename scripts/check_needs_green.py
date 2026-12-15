#!/usr/bin/env python3
"""Aggregator check for ci.yml's `all-green` job: fail unless every needed job succeeded.

Reads env NEEDS_JSON (GitHub's `toJSON(needs)`): {"<job>": {"result": "success", ...}, ...}.
No data, unparseable data or zero jobs fail, so "nothing failed" cannot mean "looked at nothing".
"""
import json
import os
import sys


def main() -> int:
    raw = os.environ.get("NEEDS_JSON")
    if not raw:
        print("needs-green: NEEDS_JSON is not set (feed it toJSON(needs))", file=sys.stderr)
        return 1
    try:
        needs = json.loads(raw)
    except ValueError as e:
        print(f"needs-green: NEEDS_JSON is not valid JSON: {e}", file=sys.stderr)
        return 1
    if not isinstance(needs, dict) or not needs:
        print("needs-green: examined 0 jobs; the aggregator needs at least one job", file=sys.stderr)
        return 1
    bad = []
    for job, info in sorted(needs.items()):
        result = info.get("result") if isinstance(info, dict) else None
        if result != "success":
            bad.append((job, result))
    if bad:
        for job, result in bad:
            print(f"needs-green: job {job!r} result {result!r}, not 'success'", file=sys.stderr)
        print(f"needs-green: {len(bad)} of {len(needs)} jobs did not succeed", file=sys.stderr)
        return 1
    print(f"all green: {len(needs)} of {len(needs)} jobs succeeded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
