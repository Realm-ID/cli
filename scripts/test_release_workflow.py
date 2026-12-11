#!/usr/bin/env python3
"""Guard tests for the release ordering: a release is never PUBLIC before its pin is on main.

goreleaser must create the release as a DRAFT, the `pin` job pushes the pin commit to main, and only a
final job (the workflow, never a hand) publishes the draft, and only when the pin job succeeded.
Stdlib + PyYAML (present on the runners and the dev laptop).
"""
import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WF = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
GR = yaml.safe_load((ROOT / ".goreleaser.yaml").read_text())
JOBS = WF["jobs"]


def run_text(job):
    return "\n".join(s.get("run", "") for s in JOBS[job]["steps"])


def needs(job):
    n = JOBS[job].get("needs", [])
    return [n] if isinstance(n, str) else n


class ReleaseOrder(unittest.TestCase):
    def test_goreleaser_publishes_as_draft(self):
        self.assertIs(GR["release"]["draft"], True)

    def test_pin_push_precedes_publish(self):
        self.assertIn("publish", JOBS, "no job publishes the draft")
        self.assertIn("git push origin HEAD:main", run_text("pin"))
        self.assertIn("pin", needs("publish"))
        self.assertIn("draft=false", run_text("publish"))
        # nothing before the publish job may publish
        for name in ("goreleaser", "pin"):
            self.assertNotIn("draft=false", run_text(name), name)

    def test_publish_conditional_on_pin_success(self):
        self.assertIn("pin", needs("publish"))
        cond = str(JOBS["publish"].get("if", "success()"))
        self.assertNotIn("always()", cond)
        self.assertNotIn("failure()", cond)

    def test_pin_push_retries_bounded_on_non_fast_forward(self):
        t = run_text("pin")
        self.assertIn("git fetch", t)
        self.assertIn("rebase", t)
        self.assertIn("-ge 3", t)

    def test_publish_job_can_write_releases(self):
        self.assertEqual(JOBS["publish"]["permissions"]["contents"], "write")


if __name__ == "__main__":
    unittest.main(verbosity=2)
