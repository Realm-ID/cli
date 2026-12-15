#!/usr/bin/env python3
# VENDORED from claude-config skills/workflow-preflight @ 2b173a21f0b5 — edit canonical, not this copy
"""Tests for command_calls.py, the shared command classifier of workflow-preflight (cross-plan X1-X10).

Run: python3 test_command_calls.py   (from the folder that holds command_calls.py)
Fixtures use neutral names only: this file is vendored into a public repo.
"""
import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_here = str(Path(__file__).resolve().parent)
if _here not in sys.path:
    sys.path.insert(0, _here)
import command_calls as cc  # noqa: E402


def site(trigger=("word", "gcloud"), words=(), url=None, uses=None, with_=None, text=""):
    return cc.Site(trigger, tuple(words), url, uses, with_ or {}, text)


def call(kind="gcloud", words=(), target="", classified=True):
    return cc.Call("x.yml", "j", 0, ".github/workflows/x.yml", 1, kind, tuple(words), None, classified, "", target)


class InterfacePin(unittest.TestCase):
    def test_call_fields_in_order(self):
        self.assertEqual(cc.Call._fields, ("workflow", "job", "step", "file", "line", "kind", "words", "identity",
                                           "classified", "why", "target"))

    def test_other_named_tuples(self):
        self.assertEqual(cc.Site._fields, ("trigger", "words", "url", "uses", "with_", "text"))
        self.assertEqual(cc.Login._fields, ("workflow", "job", "step", "file", "line", "identity"))
        self.assertEqual(cc.Reach._fields, ("followed", "not_followed", "logins", "impersonated"))

    def test_names_exist(self):
        for n in ("register", "TRIGGERS", "DETECTORS", "REST_ROWS", "ACTION_ROWS", "SECRET_READ_SCOPE", "RegistryError",
                  "Fatal", "parse_workflow_text", "SLUG_RE", "repo_slug", "GCLOUD_DEPLOY_RE", "is_deploy",
                  "is_secret_read", "own_slug", "calls", "reach", "in_scope"):
            self.assertTrue(hasattr(cc, n), n)

    def test_signatures(self):
        for fn in (cc.calls, cc.reach):
            ps = list(inspect.signature(fn).parameters.values())
            self.assertEqual([p.name for p in ps], ["root", "workflow_path", "config"])
            self.assertEqual(ps[2].kind, inspect.Parameter.KEYWORD_ONLY)
            self.assertIsNone(ps[2].default)

    def test_triggers_shape_one_kind_per_key(self):
        types = {"word", "host", "uses", "text"}
        for key, kind in cc.TRIGGERS.items():
            self.assertIsInstance(key, tuple)
            self.assertEqual(len(key), 2)
            self.assertIn(key[0], types)
            self.assertIsInstance(kind, str)

    def test_built_triggers_present(self):
        self.assertEqual(cc.TRIGGERS[("word", "gcloud")], "gcloud")
        self.assertEqual(cc.TRIGGERS[("host", "secretmanager.googleapis.com")], "rest")
        self.assertEqual(cc.TRIGGERS[("uses", "google-github-actions/get-secretmanager-secrets")], "action")
        self.assertEqual(cc.TRIGGERS[("uses", "google-github-actions/deploy-cloudrun")], "action")
        self.assertEqual(cc.TRIGGERS[("text", r"access_?secret_?version")], "client-library")

    def test_class_hierarchy(self):
        self.assertTrue(issubclass(cc.RegistryError, ValueError))
        self.assertTrue(issubclass(cc.Fatal, Exception))


class Registry(unittest.TestCase):
    def test_second_register_raises(self):
        with mock.patch.dict(cc.DETECTORS):
            cc.register("dummy-kind", lambda s: None)
            with self.assertRaises(cc.RegistryError):
                cc.register("dummy-kind", lambda s: None)

    def test_register_of_a_built_kind_raises(self):
        for kind in ("gcloud", "rest", "action", "client-library"):
            self.assertIn(kind, cc.DETECTORS)
            with self.assertRaises(cc.RegistryError):
                cc.register(kind, lambda s: None)

    def test_patch_dict_leaves_no_state(self):
        before = dict(cc.DETECTORS)
        with mock.patch.dict(cc.DETECTORS):
            cc.register("dummy-kind", lambda s: None)
        self.assertEqual(cc.DETECTORS, before)


class RestRows(unittest.TestCase):
    def url(self, u):
        return site(("host", "secretmanager.googleapis.com"), url=u)

    def test_built_row_words_exact(self):
        self.assertEqual([(r.host, r.words) for r in cc.REST_ROWS],
                         [("secretmanager.googleapis.com", ("secretmanager", "versions", "access"))])

    def test_access_url_is_classified_with_row_words(self):
        u = "https://secretmanager.googleapis.com/v1/projects/p/secrets/s/versions/latest:access"
        self.assertEqual(cc.DETECTORS["rest"](self.url(u)), (("secretmanager", "versions", "access"), True, ""))

    def test_host_hit_matching_no_path_is_unclassified(self):
        r = cc.DETECTORS["rest"](self.url("https://secretmanager.googleapis.com/v1/projects/p/secrets"))
        self.assertIs(r[1], False)
        self.assertIn("secretmanager.googleapis.com", r[2])

    def test_row_added_by_the_test_alone_classifies(self):
        row = cc.RestRow("monitoring.googleapis.com", cc.re.compile(r"/alertPolicies$"), ("monitoring", "alerts", "list"))
        with mock.patch.object(cc, "REST_ROWS", list(cc.REST_ROWS) + [row]):
            r = cc.DETECTORS["rest"](site(("host", "monitoring.googleapis.com"),
                                          url="https://monitoring.googleapis.com/v3/projects/p/alertPolicies"))
        self.assertEqual(r, (("monitoring", "alerts", "list"), True, ""))

    def test_host_is_matched_lower_case_without_port(self):
        u = "https://SecretManager.GoogleAPIs.com:443/v1/projects/p/secrets/s/versions/1:access"
        self.assertEqual(cc.DETECTORS["rest"](self.url(u))[1], True)


class ActionRows(unittest.TestCase):
    def test_built_rows_words_exact(self):
        self.assertEqual({r.uses: r.words for r in cc.ACTION_ROWS},
                         {"google-github-actions/get-secretmanager-secrets": ("secretmanager", "versions", "access"),
                          "google-github-actions/deploy-cloudrun": ("run", "deploy")})

    def test_listed_action_matches_its_row(self):
        for r in cc.ACTION_ROWS:
            self.assertEqual(cc.DETECTORS["action"](site(("uses", r.uses), uses=r.uses)), (r.words, True, ""))

    def test_row_added_by_the_test_alone(self):
        row = cc.ActionRow("some-org/some-action", ("x", "y"))
        with mock.patch.object(cc, "ACTION_ROWS", list(cc.ACTION_ROWS) + [row]):
            self.assertEqual(cc.DETECTORS["action"](site(("uses", "some-org/some-action"), uses="some-org/some-action")),
                             (("x", "y"), True, ""))

    def test_action_with_no_row_is_unclassified_and_named(self):
        r = cc.DETECTORS["action"](site(("uses", "other-org/other"), uses="other-org/other"))
        self.assertIs(r[1], False)
        self.assertIn("other-org/other", r[2])


class GcloudDetector(unittest.TestCase):
    def d(self, *words):
        return cc.DETECTORS["gcloud"](site(words=words))

    def test_flag_stripping_and_prefix_words(self):
        self.assertEqual(self.d("gcloud", "--project", "$P", "run", "deploy", "$SVC", "--image", "x"),
                         (("gcloud", "run", "deploy"), True, ""))
        self.assertEqual(self.d("gcloud", "--project=p", "run", "deploy")[0], ("gcloud", "run", "deploy"))

    def test_value_taking_flags_take_their_next_token(self):
        for f in ("--project", "--account", "--impersonate-service-account", "--configuration", "--billing-project",
                  "--verbosity", "--format"):
            self.assertEqual(self.d("gcloud", f, "v", "secrets", "versions", "access", "$S")[0],
                             ("gcloud", "secrets", "versions", "access"), f)

    def test_deploy_with_variable_argument_is_classified(self):
        self.assertIs(self.d("gcloud", "run", "deploy", "$SVC")[1], True)

    def test_proper_prefix_then_variable_is_unclassified(self):
        for w in (("gcloud", "run", "$VERB"), ("gcloud", "$X"), ("gcloud", "secrets", "versions", "$V"),
                  ("gcloud", "run", "services", "$V")):
            r = self.d(*w)
            self.assertIs(r[1], False, w)
            self.assertTrue(r[2], w)

    def test_unrelated_group_is_classified(self):
        self.assertEqual(self.d("gcloud", "iam", "roles", "create", "x")[1], True)
        self.assertEqual(self.d("gcloud", "iam", "$X")[1], True)

    def test_not_a_read(self):
        self.assertEqual(self.d("gcloud", "secrets", "versions", "list", "$S")[0], ("gcloud", "secrets", "versions", "list"))
        self.assertFalse(cc.is_secret_read(call("gcloud", self.d("gcloud", "secrets", "versions", "list", "$S")[0])))

    def test_glob_and_backtick_are_non_literal(self):
        self.assertIs(self.d("gcloud", "run", "d*")[1], False)
        self.assertIs(self.d("gcloud", "run", "`x`")[1], False)


class ClientLibraryDetector(unittest.TestCase):
    def test_words(self):
        self.assertEqual(cc.DETECTORS["client-library"](site(("text", r"access_?secret_?version"), text="x")),
                         (("secretmanager", "versions", "access"), True, ""))


class WhatACallIs(unittest.TestCase):
    def test_is_deploy(self):
        for w in (("gcloud", "run", "deploy"), ("gcloud", "run", "services", "update"), ("gcloud", "deploy"),
                  ("gcloud", "app", "deploy"), ("gcloud", "functions", "deploy")):
            self.assertTrue(cc.is_deploy(call("gcloud", w)), w)
        self.assertTrue(cc.is_deploy(call("action", ("run", "deploy"))))

    def test_is_not_deploy(self):
        self.assertFalse(cc.is_deploy(call("gcloud", ("gcloud", "run", "services", "list"))))
        self.assertFalse(cc.is_deploy(call("action", ("secretmanager", "versions", "access"))))
        self.assertFalse(cc.is_deploy(call("rest", ("run", "deploy"))))
        self.assertFalse(cc.is_deploy(call("k8s", ("helm", "upgrade"))))

    def test_is_secret_read(self):
        self.assertTrue(cc.is_secret_read(call("gcloud", ("gcloud", "secrets", "versions", "access"))))
        for k in ("rest", "action", "client-library"):
            self.assertTrue(cc.is_secret_read(call(k, ("secretmanager", "versions", "access"))), k)

    def test_is_not_secret_read(self):
        self.assertFalse(cc.is_secret_read(call("gcloud", ("gcloud", "secrets", "versions", "add"))))
        self.assertFalse(cc.is_secret_read(call("gcloud", ("secretmanager", "versions", "access"))))
        self.assertFalse(cc.is_secret_read(call("k8s", ("secretmanager", "versions", "access"))))


class Scope(unittest.TestCase):
    def test_in_scope(self):
        self.assertTrue(cc.in_scope(call("gcloud")))
        self.assertTrue(cc.in_scope(call("client-library", target="secretmanager")))
        self.assertTrue(cc.in_scope(call("unknown")))
        self.assertTrue(cc.in_scope(call("rest", target="secretmanager.googleapis.com")))
        self.assertTrue(cc.in_scope(call("action", target="google-github-actions/get-secretmanager-secrets")))
        self.assertTrue(cc.in_scope(call("action", target="google-github-actions/deploy-cloudrun")))

    def test_out_of_scope(self):
        self.assertFalse(cc.in_scope(call("rest", target="monitoring.googleapis.com")))
        self.assertFalse(cc.in_scope(call("action", target="other-org/other")))
        for k in ("k8s", "image-push", "gcp-cli", "cloudflare-cli", "pkg-runner", "anything-later"):
            self.assertFalse(cc.in_scope(call(k)), k)

    def test_scope_is_literal_not_computed_from_rows(self):
        row = cc.RestRow("monitoring.googleapis.com", cc.re.compile(r"x"), ("m",))
        arow = cc.ActionRow("other-org/other", ("o",))
        with mock.patch.object(cc, "REST_ROWS", list(cc.REST_ROWS) + [row]), \
                mock.patch.object(cc, "ACTION_ROWS", list(cc.ACTION_ROWS) + [arow]):
            self.assertFalse(cc.in_scope(call("rest", target="monitoring.googleapis.com")))
            self.assertFalse(cc.in_scope(call("action", target="other-org/other")))

    def test_scope_constant_names_literals(self):
        self.assertIn("google-github-actions/deploy-cloudrun", cc.SECRET_READ_SCOPE["action"])
        self.assertIn("google-github-actions/get-secretmanager-secrets", cc.SECRET_READ_SCOPE["action"])
        self.assertEqual(cc.SECRET_READ_SCOPE["rest"], frozenset({"secretmanager.googleapis.com"}))
        self.assertEqual(cc.SECRET_READ_SCOPE["kinds"], frozenset({"gcloud", "client-library", "unknown"}))


class OwnSlug(unittest.TestCase):
    def test_config_value_wins(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".workflow-preflight.json").write_text(json.dumps({"self_callee": {"repo": "o/r", "version_file": "v"}}))
            with mock.patch.object(cc, "repo_slug", return_value="a/b"):
                self.assertEqual(cc.own_slug(Path(d)), "o/r")

    def test_explicit_config_path(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "other.json"
            p.write_text(json.dumps({"self_callee": {"repo": "o/r2"}}))
            self.assertEqual(cc.own_slug(Path(d), config=p), "o/r2")

    def test_falls_back_to_repo_slug(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(cc, "repo_slug", return_value="a/b"):
                self.assertEqual(cc.own_slug(Path(d)), "a/b")

    def test_none_when_neither(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(cc, "repo_slug", return_value=None):
                self.assertIsNone(cc.own_slug(Path(d)))

    def test_does_not_validate(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".workflow-preflight.json").write_text("{not json")
            with mock.patch.object(cc, "repo_slug", return_value="a/b"):
                self.assertEqual(cc.own_slug(Path(d)), "a/b")


class MovedNames(unittest.TestCase):
    def test_slug_re(self):
        self.assertEqual(cc.SLUG_RE.search("git@github.com:o/r.git").groups(), ("o", "r"))

    def test_deploy_re_unchanged(self):
        self.assertTrue(cc.GCLOUD_DEPLOY_RE.search("gcloud run services update s"))
        self.assertFalse(cc.GCLOUD_DEPLOY_RE.search("gcloud run services list"))

    def test_parse_workflow_text_raises_fatal(self):
        with self.assertRaises(cc.Fatal):
            cc.parse_workflow_text("x.yml", "- a\n- b\n")


# ---------------------------------------------------------------------------------------------
# calls() and reach(): rules 1-6 (plan step 3). Neutral names only (vendored into a public repo).
# ---------------------------------------------------------------------------------------------
L0 = 7  # in a one-step workflow built by Repo.sh, line k of the run body is workflow line L0 + k
READ = ("gcloud", "secrets", "versions", "access")


def tw(c):
    """A Call's words cut after a read or deploy path: readers match by prefix, literal arguments may follow."""
    w = c.words
    if c.kind == "gcloud" and w[:1] == ("gcloud",):
        for p in cc.GCLOUD_PATHS:
            if w[1:1 + len(p)] == p:
                return w[:1 + len(p)]
    return w


def ind(text, n):
    return "".join((" " * n + ln if ln.strip() else ln) + "\n" for ln in text.strip("\n").split("\n"))


class Repo(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        # A pre-push hook in a linked worktree exports GIT_DIR; `git -C <root> init` / `remote add` would then
        # write to that gitdir (core.bare=true and an origin on the main repo). Strip GIT_* for the test.
        p = mock.patch.dict(os.environ)
        p.start()
        self.addCleanup(p.stop)
        for k in [k for k in os.environ if k.startswith("GIT_")]:
            del os.environ[k]

    def put(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def wf(self, steps, top="", job_extra="", name="w.yml"):
        text = ("name: t\non: push\n" + top + "jobs:\n  j:\n    runs-on: ubuntu-latest\n"
                + (ind(job_extra, 4) if job_extra else "") + "    steps:\n" + ind(steps, 6))
        return self.put(".github/workflows/" + name, text)

    def cs(self, steps, **kw):
        return cc.calls(self.root, self.wf(steps, **kw))

    def sh(self, body, **kw):
        return self.cs("- run: |\n" + ind(body, 4), **kw)

    def rs(self, steps, **kw):
        return cc.reach(self.root, self.wf(steps, **kw))

    def rsh(self, body, **kw):
        return self.rs("- run: |\n" + ind(body, 4), **kw)

    def words(self, cs):
        return [tw(c) for c in cs]


class Cleaning(Repo):
    """Rule 1 and X4."""

    def test_continuation_joins_and_reports_first_physical_line(self):
        cs = self.sh("echo hi\ngcloud secrets \\\n  versions access x\n")
        self.assertEqual([(c.kind, tw(c), c.line) for c in cs], [("gcloud", READ, L0 + 2)])

    def test_full_line_comment_is_dropped(self):
        cs = self.sh("# gcloud secrets versions access x\ngcloud run deploy s\n")
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])

    def test_trailing_comment_is_dropped(self):
        cs = self.sh("gcloud run deploy s # gcloud secrets versions access x\n")
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])

    def test_hash_inside_quotes_is_not_a_comment(self):
        cs = self.sh('gcloud run deploy "s # x"\ngcloud secrets versions access l\n')
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy"), READ])

    def test_hash_inside_expansion_is_not_a_comment(self):
        cs = self.sh('n=${#arr[@]}; gcloud run deploy s\n')
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])

    def test_echo_argument_is_dropped(self):
        self.assertEqual(self.sh('echo "gcloud secrets versions access x"\n'), [])
        self.assertEqual(self.sh("echo gcloud run deploy x\nprintf '%s' 'gcloud run deploy x'\n"), [])
        self.assertEqual(len(self.sh('echo "gcloud run deploy s"\ngcloud run deploy s\n')), 1)

    def test_echo_keeps_command_substitution(self):
        cs = self.sh('echo "$(gcloud secrets versions access x)"\n')
        self.assertEqual([(c.kind, tw(c)) for c in cs], [("gcloud", READ)])

    def test_echo_argument_naming_a_text_trigger_is_dropped(self):
        cs = self.sh('echo "AccessSecretVersion"\nprintf access_secret_version\ngcloud run deploy --image x\n')
        self.assertEqual([c.kind for c in cs], ["gcloud"])

    def test_echo_keeps_backtick_command(self):
        cs = self.sh('echo `gcloud secrets versions access x`\n')
        self.assertEqual(self.words(cs), [READ])

    def test_printf_keeps_command_substitution(self):
        cs = self.sh("printf '%s' \"$(gcloud secrets versions access x)\"\n")
        self.assertEqual(self.words(cs), [READ])

    def test_python_heredoc_body_is_not_shell(self):
        cs = self.sh("python3 - <<'PY'\nprint('gcloud run deploy failed')\nPY\ngcloud secrets versions access x\n")
        self.assertEqual([(tw(c), c.line) for c in cs], [(READ, L0 + 4)])

    def test_other_heredoc_body_does_not_swallow_the_next_command(self):
        cs = self.sh("cat <<EOF\nIt's text\nEOF\ngcloud secrets versions access --secret=x\n")
        self.assertEqual([(tw(c), c.line) for c in cs], [(READ, L0 + 4)])

    def test_python_dash_c_string_is_not_shell(self):
        self.assertEqual(self.sh("python3 -c 'print(\"gcloud run deploy\")'\n"), [])

    def test_line_after_removed_text_is_not_shifted(self):
        cs = self.sh("# one\necho \"x\" \\\n   y\n# two\ngcloud run deploy s\n")
        self.assertEqual([c.line for c in cs], [L0 + 5])

    def test_global_flag_forms_are_removed(self):
        for cmd in ("gcloud --project=p run deploy s", "gcloud --project p run deploy s", 'gcloud --project "$P" run deploy "$S" --image x',
                    "gcloud --quiet --account a run deploy s", "gcloud --verbosity=debug --format json run deploy s",
                    "gcloud --billing-project b --configuration c run deploy s",
                    "gcloud --impersonate-service-account=x run deploy s"):
            with self.subTest(cmd=cmd):
                cs = self.sh(cmd + "\n")
                self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])

    def test_flag_array_in_command_position_is_removed(self):
        for assign in ("GAUTH=(--account=x)", "GAUTH=()", "GAUTH=(--quiet --format=json)", "GAUTH=(--account x)"):
            with self.subTest(assign=assign):
                cs = self.sh(assign + '\ngcloud ${GAUTH[@]+"${GAUTH[@]}"} secrets versions access s\n')
                self.assertEqual([(tw(c), c.classified) for c in cs], [(READ, True)])

    def test_variable_left_in_command_position_is_unclassified(self):
        cs = self.sh('gcloud ${GAUTH[@]+"${GAUTH[@]}"} secrets versions access s\n')
        self.assertEqual([(tw(c), c.classified) for c in cs], [(("gcloud",), False)])
        self.assertTrue(cs[0].why)

    def test_name_description_and_with_are_never_shell(self):
        steps = ("- name: gcloud secrets versions access x\n  run: echo hi\n"
                 "- uses: some-org/some-action@v1\n  with:\n    script: gcloud run deploy s\n")
        self.assertEqual(self.cs(steps), [])

    def test_workflow_path_may_be_relative_to_root(self):
        self.wf("- run: gcloud run deploy s\n")
        self.assertEqual(len(cc.calls(self.root, ".github/workflows/w.yml")), 1)


class ReadForms(Repo):
    """Rule 2."""

    def test_gcloud_read(self):
        cs = self.sh("gcloud secrets versions access latest --secret=db-url\n")
        self.assertEqual([(c.kind, tw(c), c.classified, c.target, c.step, c.file, c.line, c.workflow, c.job) for c in cs],
                         [("gcloud", READ, True, "gcloud", 0, ".github/workflows/w.yml", L0 + 1, "w.yml", "j")])
        self.assertEqual([cc.is_secret_read(c) for c in cs], [True])

    def test_gcloud_read_with_global_flag(self):
        cs = self.sh("gcloud --project=p secrets versions access latest --secret=db-url\n")
        self.assertEqual([cc.is_secret_read(c) for c in cs], [True])

    def test_not_a_read(self):
        for cmd in ("gcloud run deploy s --set-secrets=A=db-url:latest", "gcloud run services update s --update-secrets=A=db-url:1",
                    "gcloud secrets versions list db-url", "gcloud secrets versions describe 1 --secret=db-url",
                    "gcloud secrets versions add db-url --data-file=f", "gcloud secrets versions enable 1 --secret=db-url",
                    "gcloud secrets versions disable 1 --secret=db-url", "gcloud secrets versions destroy 1 --secret=db-url",
                    "gcloud secrets describe db-url", "gcloud secrets create db-url"):
            with self.subTest(cmd=cmd):
                cs = self.sh(cmd + "\n")
                self.assertEqual(len(cs), 1)
                self.assertFalse(cc.is_secret_read(cs[0]))

    def test_client_library_names(self):
        for name in ("access_secret_version", "AccessSecretVersion", "accessSecretVersion", "ACCESS_SECRET_VERSION"):
            with self.subTest(name=name):
                cs = self.sh("node -e '%s()'\n" % name)
                self.assertEqual([(c.kind, tw(c), c.target, c.classified) for c in cs],
                                 [("client-library", ("secretmanager", "versions", "access"), "secretmanager", True)])
                self.assertEqual([cc.is_secret_read(c) for c in cs], [True])

    def test_client_library_in_python_text(self):
        cs = self.sh("python3 - <<'PY'\nfrom x import y\nv = client.access_secret_version(name=n)\nPY\n")
        self.assertEqual([(c.kind, c.line) for c in cs], [("client-library", L0 + 3)])

    def test_rest_read(self):
        u = "https://SecretManager.googleapis.com:443/v1/projects/p/secrets/s/versions/latest:access"
        cs = self.sh("curl -s %s\n" % u)
        self.assertEqual([(c.kind, tw(c), c.target, c.classified) for c in cs],
                         [("rest", ("secretmanager", "versions", "access"), "secretmanager.googleapis.com", True)])
        self.assertEqual([cc.is_secret_read(c) for c in cs], [True])

    def test_rest_host_without_a_row_is_one_unclassified_call_naming_the_host(self):
        cs = self.sh("curl -s https://secretmanager.googleapis.com/v1/projects/p/secrets\n")
        self.assertEqual([(c.kind, c.classified, c.target) for c in cs], [("rest", False, "secretmanager.googleapis.com")])
        self.assertIn("secretmanager.googleapis.com", cs[0].why)

    def test_url_on_an_unlisted_host_is_no_call(self):
        self.assertEqual(len(self.sh("curl -s https://example.org/v1/versions/1:access\ngcloud run deploy s\n")), 1)

    def test_action_read(self):
        cs = self.cs("- run: echo hi\n- uses: Google-GitHub-Actions/get-secretmanager-secrets@v2\n  with:\n    secrets: a:p/s\n")
        self.assertEqual([(c.kind, tw(c), c.target, c.classified, c.step, c.line) for c in cs],
                         [("action", ("secretmanager", "versions", "access"), "google-github-actions/get-secretmanager-secrets",
                           True, 1, L0 + 1)])
        self.assertEqual([cc.is_secret_read(c) for c in cs], [True])

    def test_deploy_action_is_a_deploy_call(self):
        cs = self.cs("- uses: google-github-actions/deploy-cloudrun@v2\n  with:\n    service: s\n")
        self.assertEqual([(c.kind, tw(c), c.target, c.classified) for c in cs],
                         [("action", ("run", "deploy"), "google-github-actions/deploy-cloudrun", True)])
        self.assertTrue(cc.is_deploy(cs[0]))

    def test_action_line_is_the_uses_key(self):
        cs = self.cs("- run: echo a\n- run: echo b\n- uses: google-github-actions/deploy-cloudrun@v2\n")
        self.assertEqual([(c.step, c.line) for c in cs], [(2, 9)])

    def test_other_actions_are_no_call(self):
        self.assertEqual(self.cs("- uses: actions/checkout@v4\n- uses: google-github-actions/auth@v2\n"), [])


class CallSites(Repo):
    """X5 (1)-(3), X6 and the table-driven detectors, seen through calls()."""

    def test_url_argument_of_a_gcloud_command_is_that_commands_one_call(self):
        cs = self.sh("gcloud scheduler jobs create http j --uri=https://secretmanager.googleapis.com/v1/projects/p/secrets/s/versions/1:access\n")
        self.assertEqual([(c.kind, tw(c)) for c in cs], [("gcloud", ("gcloud", "scheduler", "jobs", "create", "http", "j"))])

    def test_inner_gcloud_and_outer_host_hit_are_two_calls(self):
        cs = self.sh('curl -H "Authorization: Bearer $(gcloud auth print-access-token)" '
                     "https://secretmanager.googleapis.com/v1/projects/p/secrets/s/versions/1:access\n")
        self.assertEqual(sorted(c.kind for c in cs), ["gcloud", "rest"])

    def test_text_match_inside_a_url_token_that_made_a_call_adds_nothing(self):
        cs = self.sh("curl https://secretmanager.googleapis.com/v1/projects/p/secrets/accessSecretVersion\n")
        self.assertEqual([c.kind for c in cs], ["rest"])

    def test_two_listed_urls_in_one_command_are_two_hits(self):
        u = "https://secretmanager.googleapis.com/v1/projects/p/secrets/%s/versions/1:access"
        cs = self.sh("curl %s %s\n" % (u % "a", u % "b"))
        self.assertEqual([c.kind for c in cs], ["rest", "rest"])

    def test_word_trigger_added_by_a_test_reaches_its_detector(self):
        seen = []
        with mock.patch.dict(cc.TRIGGERS, {("word", "helm"): "k8s"}), mock.patch.dict(cc.DETECTORS):
            cc.register("k8s", lambda s: (seen.append(s) or (tuple(s.words[:2]), True, "")))
            cs = self.sh('set -- helm upgrade r c\n"$@"\n')
        self.assertEqual([(c.kind, tw(c), c.target, c.line) for c in cs], [("k8s", ("helm", "upgrade"), "helm", L0 + 2)])
        self.assertEqual([tuple(s.words) for s in seen], [("helm", "upgrade", "r", "c")])
        self.assertEqual(seen[0].trigger, ("word", "helm"))

    def test_without_the_trigger_the_same_text_is_no_call(self):
        self.assertEqual(self.sh('set -- helm upgrade r c\n"$@"\n'), [])

    def test_site_carries_the_url_and_the_uses(self):
        seen = []
        with mock.patch.dict(cc.TRIGGERS, {("host", "monitoring.googleapis.com"): "m", ("uses", "o/r"): "m"}), \
                mock.patch.dict(cc.DETECTORS):
            cc.register("m", lambda s: (seen.append(s) or (("m",), True, "")))
            self.sh("curl https://Monitoring.googleapis.com:8443/v3/x\n")
            self.cs("- uses: O/R@v1\n  with:\n    k: v\n")
        self.assertEqual([(s.trigger, s.url, s.uses, s.with_) for s in seen],
                         [(("host", "monitoring.googleapis.com"), "https://Monitoring.googleapis.com:8443/v3/x", None, {}),
                          (("uses", "o/r"), None, "o/r", {"k": "v"})])
        self.assertEqual(seen[0].words[0], "curl")
        self.assertEqual(seen[1].words, ())

    def test_host_matching_two_kinds_a_literal_key_wins(self):
        with mock.patch.dict(cc.TRIGGERS, {("host", "*.example.org"): "a", ("host", "svc.example.org"): "b"}), \
                mock.patch.dict(cc.DETECTORS):
            cc.register("a", lambda s: (("a",), True, ""))
            cc.register("b", lambda s: (("b",), True, ""))
            cs = self.sh("curl https://svc.example.org/x\n")
        self.assertEqual([c.kind for c in cs], ["b"])

    def test_host_matching_two_kinds_without_a_winner_is_one_unknown_call(self):
        with mock.patch.dict(cc.TRIGGERS, {("host", "*.example.org"): "a", ("host", "svc.*"): "b"}):
            cs = self.sh("curl https://svc.example.org/x\n")
        self.assertEqual([(c.kind, c.classified) for c in cs], [("unknown", False)])
        self.assertIn("*.example.org", cs[0].why)

    def test_hit_of_a_kind_with_no_detector_is_one_unclassified_call(self):
        with mock.patch.dict(cc.TRIGGERS, {("word", "zed"): "nokind"}):
            cs = self.sh("zed go\n")
        self.assertEqual([(c.kind, c.classified) for c in cs], [("nokind", False)])
        self.assertTrue(cs[0].why)

    def test_detector_returning_none_is_one_unclassified_call(self):
        with mock.patch.dict(cc.TRIGGERS, {("word", "zed"): "nk"}), mock.patch.dict(cc.DETECTORS):
            cc.register("nk", lambda s: None)
            cs = self.sh("zed go\n")
        self.assertEqual([(c.kind, c.classified) for c in cs], [("nk", False)])

    def test_repo_content_never_raises_registry_error(self):
        with mock.patch.dict(cc.TRIGGERS, {("word", "zed"): "gcloud"}):
            cs = self.sh("zed go\ngcloud run deploy s\n")
        self.assertEqual(len(cs), 2)

    def test_row_added_by_a_test_makes_a_classified_rest_call(self):
        row = cc.RestRow("monitoring.googleapis.com", cc.re.compile(r"/alertPolicies$"), ("monitoring", "alerts", "list"))
        with mock.patch.object(cc, "REST_ROWS", list(cc.REST_ROWS) + [row]), \
                mock.patch.dict(cc.TRIGGERS, {("host", "monitoring.googleapis.com"): "rest"}):
            cs = self.sh("curl https://monitoring.googleapis.com/v3/projects/p/alertPolicies\n")
        self.assertEqual([(c.kind, tw(c), c.classified, c.target) for c in cs],
                         [("rest", ("monitoring", "alerts", "list"), True, "monitoring.googleapis.com")])

    def test_row_added_by_a_test_makes_a_classified_action_call(self):
        row = cc.ActionRow("some-org/some-action", ("x", "y"))
        with mock.patch.object(cc, "ACTION_ROWS", list(cc.ACTION_ROWS) + [row]), \
                mock.patch.dict(cc.TRIGGERS, {("uses", "some-org/some-action"): "action"}):
            cs = self.cs("- uses: some-org/some-action@v1\n")
        self.assertEqual([(c.kind, tw(c), c.classified, c.target) for c in cs],
                         [("action", ("x", "y"), True, "some-org/some-action")])

    def test_trigger_hit_matching_no_row_is_one_unclassified_call(self):
        with mock.patch.dict(cc.TRIGGERS, {("uses", "some-org/other"): "action"}):
            cs = self.cs("- uses: some-org/other@v1\n")
        self.assertEqual([(c.kind, c.classified) for c in cs], [("action", False)])
        self.assertIn("some-org/other", cs[0].why)

    def test_unlisted_host_added_without_a_row_is_out_of_scope(self):
        with mock.patch.dict(cc.TRIGGERS, {("host", "monitoring.googleapis.com"): "rest"}):
            cs = self.sh("curl https://monitoring.googleapis.com/v3/x\n")
        self.assertEqual([(c.kind, c.classified, c.target, cc.in_scope(c)) for c in cs],
                         [("rest", False, "monitoring.googleapis.com", False)])


class Resolver(Repo):
    """Rule 3."""

    def test_set_dashdash_then_dollar_at(self):
        cs = self.sh('set -- gcloud run deploy s\n"$@"\n')
        self.assertEqual([(c.kind, tw(c), c.classified, c.line) for c in cs], [("gcloud", ("gcloud", "run", "deploy"), True, L0 + 2)])

    def test_array_forms(self):
        for cmd in ('gcloud "${NAME[@]}"', "gcloud ${NAME[@]}", '"${NAME[@]}"', "${NAME[@]}"):
            with self.subTest(cmd=cmd):
                src = ('NAME=(run services update s)\n' if cmd.startswith("gcloud") else 'NAME=(gcloud run services update s)\n') + cmd + "\n"
                cs = self.sh(src)
                self.assertEqual(self.words(cs), [("gcloud", "run", "services", "update")])

    def test_scalar_variable_form(self):
        cs = self.sh("VAR='run deploy'\ngcloud $VAR s\n")
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])

    def test_union_over_branch_assignments(self):
        cs = self.sh('if [ -n "$A" ]; then\n  set -- gcloud run deploy s\nelse\n  set -- gcloud secrets versions access v\nfi\n"$@"\n')
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy"), READ])
        self.assertEqual({c.line for c in cs}, {L0 + 6})

    def test_append_keeps_the_leading_words(self):
        cs = self.sh('set -- gcloud run services update s\nset -- "$@" --update-labels k=v\n"$@"\n')
        self.assertEqual(self.words(cs), [("gcloud", "run", "services", "update")])
        self.assertTrue(cc.is_deploy(cs[0]))

    def test_append_behind_a_test_and(self):
        cs = self.sh('set -- gcloud run services update s\n[ -n "$C" ] && set -- "$@" --flag x\n"$@"\n')
        self.assertEqual(len(cs), 1)
        self.assertTrue(cc.is_deploy(cs[0]))

    def test_array_append(self):
        cs = self.sh('args=(gcloud run deploy s)\nargs+=("$f")\n"${args[@]}"\n')
        self.assertEqual([(tw(c), c.classified) for c in cs], [(("gcloud", "run", "deploy"), True)])

    def test_copy_through_an_array(self):
        cs = self.sh('args=(gcloud run deploy s)\nargs+=("$f")\nset -- "${args[@]}"\n"$@"\n')
        self.assertEqual(len(cs), 1)
        self.assertTrue(cc.is_deploy(cs[0]))

    def test_other_tool_through_dollar_at_is_no_call(self):
        self.assertEqual(self.sh('set -- helm upgrade r c\n"$@" $EXTRA\n'), [])

    def test_unresolvable_leading_word_is_one_unknown_call(self):
        cs = self.sh('set -- "$TOOL" run deploy\n"$@"\n')
        self.assertEqual([(c.kind, c.classified, c.target, c.line) for c in cs], [("unknown", False, "", L0 + 2)])
        self.assertTrue(cs[0].why)
        self.assertTrue(cc.in_scope(cs[0]))

    def test_variable_command_word_with_no_assignment_is_unknown(self):
        cs = self.sh('"$CMD" run deploy\n')
        self.assertEqual([(c.kind, c.classified) for c in cs], [("unknown", False)])

    def test_bare_dollar_at_with_no_set_is_not_a_call(self):
        self.assertEqual(self.sh('"$@"\n'), [])
        self.assertEqual(self.sh('f(){ "$@"; }\n'), [])

    def test_gcloud_with_array_that_has_no_literal_assignment_is_unclassified(self):
        cs = self.sh('gcloud "${a[@]}"\n')
        self.assertEqual([(c.kind, tw(c), c.classified) for c in cs], [("gcloud", ("gcloud",), False)])

    def test_literal_words_then_variable_in_a_prefix_position_is_unclassified(self):
        cs = self.sh('gcloud run "$VERB" s\n')
        self.assertEqual([c.classified for c in cs], [False])

    def test_deploy_with_variable_argument_is_classified(self):
        cs = self.sh('gcloud run deploy "$SVC" --image x\n')
        self.assertEqual([(tw(c), c.classified) for c in cs], [(("gcloud", "run", "deploy"), True)])

    def test_copy_into_local_array_is_unclassified(self):
        cs = self.sh('f() {\n  local -a cmd=("$@")\n  gcloud "${cmd[@]}" describe\n}\nf run services list\n')
        self.assertEqual([(c.kind, c.classified, c.line) for c in cs], [("gcloud", False, L0 + 3)])

    def test_runner_function_passes_arguments_through(self):
        cs = self.sh('g(){ gcloud "$@"; }\ndo_or_dry(){ if [ "$D" = 1 ]; then echo "+ $*"; else "$@"; fi; }\n'
                     'do_or_dry g secrets versions access s\n')
        self.assertEqual([(tw(c), c.classified, c.line) for c in cs], [(READ, True, L0 + 3)])

    def test_runner_caller_with_non_literal_words_is_unclassified_there(self):
        cs = self.sh('do_or_dry(){ "$@"; }\ndo_or_dry "$cmd" x\n')
        self.assertEqual([(c.kind, c.classified, c.line) for c in cs], [("unknown", False, L0 + 2)])

    def test_wrapper_function(self):
        cs = self.sh('g(){ gcloud "$@"; }\ng secrets versions access x\n')
        self.assertEqual([(tw(c), c.classified, c.line) for c in cs], [(READ, True, L0 + 2)])

    def test_wrapper_with_dollar_star(self):
        cs = self.sh('g(){ gcloud $*; }\ng run deploy x\n')
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])

    def test_wrapper_with_fixed_words(self):
        cs = self.sh('g(){ gcloud --quiet secrets "$@"; }\ng versions access x\n')
        self.assertEqual(self.words(cs), [READ])

    def test_wrapper_flag_array_shape(self):
        cs = self.sh('GAUTH=(--account=x)\ng(){ gcloud ${GAUTH[@]+"${GAUTH[@]}"} "$@"; }\ng secrets versions access s\n')
        self.assertEqual([(tw(c), c.classified) for c in cs], [(READ, True)])

    def test_wrapper_definition_with_function_keyword_and_multiline_body(self):
        cs = self.sh('function g {\n  gcloud "$@"\n}\ng secrets versions access s\n')
        self.assertEqual([(tw(c), c.line) for c in cs], [(READ, L0 + 4)])

    def test_wrapper_called_with_non_literal_group_is_unclassified(self):
        cs = self.sh('g(){ gcloud "$@"; }\ng "$verb" x\n')
        self.assertEqual([(c.kind, c.classified) for c in cs], [("gcloud", False)])

    def test_wrapper_defined_in_a_sourced_file(self):
        self.put("lib/w.sh", 'g(){ gcloud ${GAUTH[@]+"${GAUTH[@]}"} "$@"; }\n')
        cs = self.sh('GAUTH=(--account=x)\nsource lib/w.sh\ng secrets versions access s\n')
        self.assertEqual([(tw(c), c.classified, c.file) for c in cs], [(READ, True, ".github/workflows/w.yml")])

    def test_runner_inside_a_wrapper_call_is_counted_once(self):
        cs = self.sh('g(){ gcloud "$@"; }\ndo_or_dry(){ "$@"; }\ndo_or_dry g iam roles create x\n')
        self.assertEqual(self.words(cs), [("gcloud", "iam", "roles", "create", "x")])

    def test_package_runner_with_variable_package_is_no_call(self):
        self.assertEqual(self.sh('npx --yes "$X" deploy\n'), [])

    def test_assignment_inside_a_function_is_scoped_to_it(self):
        cs = self.sh('f(){ set -- gcloud run deploy s; "$@"; }\n"$@"\n')
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])


class PythonRule(Repo):
    """Rule 3, Python: the standard-library ast, never line matching."""

    def py(self, body, **kw):
        return self.sh("python3 - <<'PY'\n" + body + "PY\n", **kw)

    def test_list_with_gcloud_first(self):
        cs = self.py('import subprocess\nsubprocess.run(["gcloud","secrets","versions","access","s"])\n')
        self.assertEqual([(c.kind, tw(c), c.classified, c.line) for c in cs], [("gcloud", READ, True, L0 + 3)])

    def test_call_with_gcloud_as_first_argument(self):
        cs = self.py('sh("gcloud","secrets","versions","access","s")\n')
        self.assertEqual(self.words(cs), [READ])

    def test_call_split_over_lines_and_nested(self):
        cs = self.py('import subprocess\ndef gcloud(*args):\n    return subprocess.check_output(["gcloud", *args])\n'
                     'x = iam(gcloud(\n    "secrets", "versions", "access", "s"))\n')
        self.assertEqual([(tw(c), c.classified) for c in cs], [(READ, True)])

    def test_wrapper_with_star_args(self):
        cs = self.py('import subprocess\ndef gcloud(*args):\n    return subprocess.check_output(\n        ["gcloud", *args])\n'
                     'gcloud("secrets","versions","access","s")\n')
        self.assertEqual([(tw(c), c.classified, c.line) for c in cs], [(READ, True, L0 + 6)])

    def test_wrapper_definition_alone_adds_nothing(self):
        self.assertEqual(self.py('def gcloud(*args):\n    return run(["gcloud", *args])\n'), [])

    def test_wrapper_called_with_non_literal_first_argument_is_unclassified(self):
        cs = self.py('def gcloud(*args):\n    return run(["gcloud", *args])\ngcloud(verb, "x")\n')
        self.assertEqual([(c.kind, c.classified) for c in cs], [("gcloud", False)])

    def test_gcloud_followed_by_a_non_literal_is_unclassified(self):
        cs = self.py('run(["gcloud", verb, "x"])\n')
        self.assertEqual([(c.kind, c.classified) for c in cs], [("gcloud", False)])

    def test_string_literal_passed_to_a_process_call_is_shell_text(self):
        cs = self.py('import subprocess\nsubprocess.run("gcloud secrets versions access s", shell=True)\n')
        self.assertEqual([(tw(c), c.classified, c.line) for c in cs], [(READ, True, L0 + 3)])

    def test_string_literal_not_passed_to_a_process_call_is_not_a_command(self):
        self.assertEqual(self.py('print("gcloud run deploy failed")\nraise SystemExit("gcloud %s failed" % x)\n'), [])

    def test_deploy_word_in_an_error_message_is_not_a_deploy(self):
        self.assertEqual(self.py('die("gcloud run deploy failed")\n'), [])

    def test_dash_c_string(self):
        cs = self.sh("python3 -c 'import subprocess; subprocess.run([\"gcloud\",\"secrets\",\"versions\",\"access\",\"s\"])'\n")
        self.assertEqual(self.words(cs), [READ])

    def test_unparseable_heredoc_naming_gcloud_is_one_unclassified_call_and_one_not_followed(self):
        body = "python3 - <<PY\nx = $VAR\nprint('gcloud')\nPY\n"
        cs = self.sh(body)
        self.assertEqual([(c.kind, c.classified) for c in cs], [("gcloud", False)])
        self.assertEqual(len(self.rsh(body).not_followed), 1)

    def test_unparseable_heredoc_without_gcloud_is_only_not_followed(self):
        body = "python3 - <<PY\nx = $VAR\nPY\n"
        self.assertEqual(self.sh(body), [])
        self.assertEqual(len(self.rsh(body).not_followed), 1)

    def test_python_file_is_parsed_with_ast_too(self):
        self.put("t.py", 'import subprocess\nsubprocess.run(["gcloud", "secrets", "versions", "access", "s"])\n')
        cs = self.sh("python3 t.py\n")
        self.assertEqual([(tw(c), c.file, c.line) for c in cs], [(READ, "t.py", 2)])

    def test_shell_python_step(self):
        cs = self.cs("- shell: python\n  run: |\n    import subprocess\n    subprocess.run(['gcloud','run','deploy','s'])\n")
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])


class TextSearch(Repo):
    """X10: rule 4's text search, with no double count."""

    def test_deploy_behind_a_prefix_word_is_one_text_match_call(self):
        cs = self.sh("xargs gcloud run deploy s\n")
        self.assertEqual([(c.kind, tw(c), c.classified, c.why, c.target, c.line) for c in cs],
                         [("gcloud", ("gcloud", "run", "deploy"), True, "text match (rule 4)", "gcloud", L0 + 1)])

    def test_assignment_no_call_runs_is_a_text_match_call(self):
        cs = self.sh("args=(gcloud run deploy s)\n")
        self.assertEqual([(tw(c), c.why) for c in cs], [(("gcloud", "run", "deploy"), "text match (rule 4)")])

    def test_literal_bash_c_string(self):
        cs = self.sh("bash -c 'gcloud run deploy s'\n")
        self.assertEqual([c.why for c in cs], ["text match (rule 4)"])

    def test_set_and_call_is_one_call(self):
        cs = self.sh('set -- gcloud run deploy s\n"$@"\n')
        self.assertEqual([(c.why, c.line) for c in cs], [("", L0 + 2)])

    def test_array_and_call_is_one_call(self):
        self.assertEqual(len(self.sh('args=(gcloud run deploy s)\n"${args[@]}"\n')), 1)

    def test_plain_command_is_one_call(self):
        self.assertEqual(len(self.sh("gcloud run deploy s\n")), 1)

    def test_text_match_sees_flags_removed(self):
        cs = self.sh("xargs gcloud --project p run deploy s\n")
        self.assertEqual(self.words(cs), [("gcloud", "run", "deploy")])

    def test_echo_and_comment_mentions_are_not_matches(self):
        self.assertEqual(self.sh("echo gcloud run deploy s\n# gcloud run deploy s\nfoo # gcloud run deploy s\n"), [])

    def test_wrapper_body_is_not_counted_with_its_call(self):
        cs = self.sh('g(){ gcloud run deploy "$@"; }\ng s\n')
        self.assertEqual(len(cs), 1)

    def test_deploy_in_a_python_string_is_not_a_text_match(self):
        self.assertEqual(self.sh("python3 - <<'PY'\nx = 'gcloud run deploy s'\nPY\n"), [])


class WhatIsDeploy(Repo):
    """Rule 4, through is_deploy on calls()."""

    def test_deploy_commands(self):
        for cmd in ("gcloud run deploy s", "gcloud run services update s", "gcloud deploy releases create r", "gcloud app deploy",
                    "gcloud functions deploy f", "gcloud --project=p run deploy s", 'gcloud --project "$P" run deploy s'):
            with self.subTest(cmd=cmd):
                self.assertEqual([cc.is_deploy(c) for c in self.sh(cmd + "\n")], [True])

    def test_not_deploys(self):
        for cmd in ("gcloud run services list", "gcloud run jobs list", "gcloud run services describe s"):
            with self.subTest(cmd=cmd):
                self.assertEqual([cc.is_deploy(c) for c in self.sh(cmd + "\n")], [False])


class Following(Repo):
    """Rule 5, and X8's followed / not_followed."""

    def comp(self, steps, d="x", inputs=""):
        return self.put(".github/actions/%s/action.yml" % d,
                        "name: x\n" + inputs + "runs:\n  using: composite\n  steps:\n" + ind(steps, 4))

    def test_local_composite_is_followed_in_order(self):
        self.comp("- shell: bash\n  run: |\n    gcloud secrets versions access l\n")
        cs = self.cs("- run: echo a\n- uses: ./.github/actions/x\n")
        self.assertEqual([(tw(c), c.file, c.line, c.step) for c in cs], [(READ, ".github/actions/x/action.yml", 7, 1)])
        r = self.rs("- run: echo a\n- uses: ./.github/actions/x\n")
        self.assertEqual(r.followed, [("action", ".github/actions/x/action.yml")])
        self.assertEqual(r.not_followed, [])

    def test_composite_steps_keep_their_order_with_the_job_steps(self):
        self.comp("- shell: bash\n  run: gcloud run deploy s\n")
        cs = self.cs("- uses: ./.github/actions/x\n- run: gcloud secrets versions access l\n")
        self.assertEqual([(tw(c)[:2], c.step) for c in cs], [(("gcloud", "run"), 0), (("gcloud", "secrets"), 1)])

    def test_nested_local_uses_inside_a_composite(self):
        self.comp("- shell: bash\n  run: gcloud secrets versions access l\n", d="y")
        self.comp("- uses: ./.github/actions/y\n")
        self.assertEqual(self.words(self.cs("- uses: ./.github/actions/x\n")), [READ])
        self.assertEqual(self.rs("- uses: ./.github/actions/x\n").followed,
                         [("action", ".github/actions/x/action.yml"), ("action", ".github/actions/y/action.yml")])

    def test_composite_script_through_github_action_path(self):
        self.comp("- shell: bash\n  run: bash $GITHUB_ACTION_PATH/r.sh\n- shell: bash\n  run: bash ${{ github.action_path }}/r.sh\n")
        self.put(".github/actions/x/r.sh", "gcloud secrets versions access l\n")
        cs = self.cs("- uses: ./.github/actions/x\n")
        self.assertEqual([(tw(c), c.file) for c in cs], [(READ, ".github/actions/x/r.sh")] * 2)

    def test_local_action_with_no_action_file_is_not_followed(self):
        r = self.rs("- uses: ./.github/actions/gone\n")
        self.assertEqual((r.followed, [n[3] for n in r.not_followed]), ([], ["./.github/actions/gone"]))

    def test_node_action_main_is_followed_as_a_script(self):
        self.put(".github/actions/n/action.yml", "name: n\nruns:\n  using: node20\n  main: dist/index.js\n")
        self.put(".github/actions/n/dist/index.js", "client.accessSecretVersion({});\n")
        cs = self.cs("- uses: ./.github/actions/n\n")
        self.assertEqual([(c.kind, c.file, c.line) for c in cs], [("client-library", ".github/actions/n/dist/index.js", 1)])

    def test_own_slug_from_config(self):
        self.put(".workflow-preflight.json", json.dumps({"self_callee": {"repo": "acme/lib"}}))
        self.put("actions/y/action.yml", "name: y\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: gcloud secrets versions access l\n")
        cs = self.cs("- uses: acme/lib/actions/y@v9\n")
        self.assertEqual([(tw(c), c.file) for c in cs], [(READ, "actions/y/action.yml")])

    def test_own_slug_from_origin_remote(self):
        subprocess.run(["git", "-C", str(self.root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.root), "remote", "add", "origin", "https://github.com/acme/lib.git"], check=True)
        self.put("actions/y/action.yml", "name: y\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: gcloud secrets versions access l\n")
        self.assertEqual(self.words(self.cs("- uses: Acme/Lib/actions/y@v9\n")), [READ])

    def test_own_slug_with_neither_config_nor_remote_is_not_followed(self):
        self.put("actions/y/action.yml", "name: y\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: gcloud secrets versions access l\n")
        w = self.wf("- uses: acme/lib/actions/y@v9\n")
        self.assertEqual(cc.calls(self.root, w), [])
        self.assertEqual([n[3] for n in cc.reach(self.root, w).not_followed], ["acme/lib/actions/y@v9"])

    def test_explicit_config_path_wins(self):
        cfg = self.put("elsewhere.json", json.dumps({"self_callee": {"repo": "acme/lib"}}))
        self.put("actions/y/action.yml", "name: y\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: gcloud secrets versions access l\n")
        w = self.wf("- uses: acme/lib/actions/y@v9\n")
        self.assertEqual(len(cc.calls(self.root, w, config=cfg)), 1)

    def test_another_repos_action_is_not_followed(self):
        r = self.rs("- run: echo a\n- uses: other-org/act@v1\n")
        self.assertEqual([n[:4] for n in r.not_followed], [("w.yml", "j", 1, "other-org/act@v1")])
        self.assertEqual([bool(n[4]) for n in r.not_followed], [True])

    def test_docker_reference_is_not_followed(self):
        r = self.rs("- uses: docker://img:1\n")
        self.assertEqual([n[3] for n in r.not_followed], ["docker://img:1"])

    def test_script_forms(self):
        self.put("x.sh", "gcloud secrets versions access l\n")
        self.put("dir/x.sh", "#!/bin/bash\ngcloud secrets versions access l\n")
        for cmd, f in (("bash x.sh", "x.sh"), ("sh x.sh", "x.sh"), ("zsh x.sh", "x.sh"), ("./x.sh", "x.sh"), ("source x.sh", "x.sh"),
                       (". x.sh", "x.sh"), ("$GITHUB_WORKSPACE/x.sh", "x.sh"), ('"${GITHUB_WORKSPACE}/x.sh"', "x.sh"),
                       ("bash -eo pipefail x.sh", "x.sh"), ("VAR=x bash -eo pipefail x.sh", "x.sh"), ("./dir/x.sh", "dir/x.sh"),
                       ("dir/x.sh", "dir/x.sh"), ("bash ./x.sh arg1 arg2", "x.sh")):
            with self.subTest(cmd=cmd):
                cs = self.sh(cmd + "\n")
                self.assertEqual([(tw(c), c.file, c.line, c.step) for c in cs], [(READ, f, 1 if f == "x.sh" else 2, 0)])
                self.assertEqual(self.rsh(cmd + "\n").followed, [("script", f)])

    def test_python_and_node_forms(self):
        self.put("x.py", 'import subprocess\nsubprocess.run(["gcloud","secrets","versions","access","s"])\n')
        self.put("x.js", "client.accessSecretVersion({});\n")
        self.put("x.mjs", "client.accessSecretVersion({});\n")
        for cmd, f in (("python x.py", "x.py"), ("python3 x.py", "x.py"), ("python3 -u x.py", "x.py"),
                       ("PYTHONPATH=a python3 x.py", "x.py"), ("node x.js", "x.js"), ("node x.mjs", "x.mjs")):
            with self.subTest(cmd=cmd):
                cs = self.sh(cmd + "\n")
                self.assertEqual([c.file for c in cs], [f])
                self.assertEqual(self.rsh(cmd + "\n").followed, [("script", f)])

    def test_dirname_source_forms(self):
        self.put("lib/w.sh", 'g(){ gcloud ${GAUTH[@]+"${GAUTH[@]}"} "$@"; }\n')
        for src in ('. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/w.sh"', 'source "$(dirname "${BASH_SOURCE[0]}")/lib/w.sh"',
                    '. "$(dirname "$0")/lib/w.sh"'):
            with self.subTest(src=src):
                self.put("s.sh", "GAUTH=(--account=x)\n" + src + "\ng secrets versions access s\n")
                cs = self.sh("bash s.sh\n")
                self.assertEqual([(tw(c), c.classified, c.file, c.line) for c in cs], [(READ, True, "s.sh", 3)])
                self.assertEqual(self.rsh("bash s.sh\n").followed, [("script", "s.sh"), ("script", "lib/w.sh")])

    def test_unresolvable_source_path_counts_and_reads_nothing(self):
        self.put("s.sh", '. "$LIBDIR/w.sh"\ngcloud run deploy s\n')
        r = self.rsh("bash s.sh\n")
        self.assertEqual(len(r.not_followed), 1)
        self.assertEqual(self.words(self.sh("bash s.sh\n")), [("gcloud", "run", "deploy")])

    def test_dirname_form_in_a_workflow_run_step_cannot_be_resolved(self):
        r = self.rsh('. "$(dirname "$0")/lib/w.sh"\n')
        self.assertEqual(len(r.not_followed), 1)

    def test_script_naming_no_file_is_counted(self):
        r = self.rsh("bash gone.sh\n./gone/x.sh\n")
        self.assertEqual((r.followed, len(r.not_followed)), ([], 2))

    def test_forms_counted_as_not_followed(self):
        for cmd in ("npm run x", "pnpm run x", "yarn run x", 'bash -c "$V"', "python3 -m mod", "go run ./cmd", "just x", "task x",
                    "docker run img", "docker exec c x", 'eval "$X"', "curl -s http://example.org/x | bash", '"$SCRIPT_DIR/x.sh"',
                    "bash $RUNTIME_DIR/x.sh"):
            with self.subTest(cmd=cmd):
                r = self.rsh(cmd + "\n")
                self.assertEqual((r.followed, len(r.not_followed)), ([], 1))

    def test_forms_not_counted(self):
        r = self.rsh("echo hi\nls -la\nnpx --yes pkg\nbash -c 'echo hi'\n")
        self.assertEqual((r.followed, r.not_followed), ([], []))

    def test_bare_path_of_another_kind_is_counted(self):
        self.put("bin/tool", "\x00\x01binary")
        r = self.rsh("./bin/tool\n")
        self.assertEqual((r.followed, len(r.not_followed)), ([], 1))

    def test_make_target_recipe(self):
        self.put("Makefile", "t:\n\t@gcloud secrets versions access l\n")
        cs = self.sh("make t\n")
        self.assertEqual([(tw(c), c.file, c.line) for c in cs], [(READ, "Makefile", 2)])
        self.assertEqual(self.rsh("make t\n").followed, [("script", "Makefile")])

    def test_make_prerequisite_recipe(self):
        self.put("Makefile", "t: dep\n\techo hi\ndep:\n\tgcloud secrets versions access l\n")
        self.assertEqual([(c.file, c.line) for c in self.sh("make t\n")], [("Makefile", 4)])

    def test_make_directory_and_make_variable_forms(self):
        self.put("sub/Makefile", "t:\n\tgcloud secrets versions access l\n")
        self.put("Makefile", "u:\n\t$(MAKE) -C sub t\n")
        for cmd in ("make -C sub t", "make --directory=sub t", "make u", "$(MAKE) u"):
            with self.subTest(cmd=cmd):
                self.assertEqual([c.file for c in self.sh(cmd + "\n")], ["sub/Makefile"])

    def test_make_default_target_is_the_first(self):
        self.put("Makefile", "first:\n\tgcloud secrets versions access l\nsecond:\n\tgcloud run deploy s\n")
        self.assertEqual(self.words(self.sh("make\n")), [READ])

    def test_make_pattern_rule_include_and_variable_script_are_counted(self):
        self.put("Makefile", "%.o: %.c\n\tcc $<\ninclude more.mk\nv:\n\t$(SCRIPT) x\n")
        for cmd in ("make foo.o", "make v"):
            with self.subTest(cmd=cmd):
                self.assertGreaterEqual(len(self.rsh(cmd + "\n").not_followed), 1)

    def test_depth_is_three(self):
        self.put("a.sh", "bash b.sh\ngcloud run deploy a\n")
        self.put("b.sh", "bash c.sh\ngcloud run deploy b\n")
        self.put("c.sh", "bash d.sh\ngcloud run deploy c\n")
        self.put("d.sh", "gcloud run deploy d\n")
        cs = self.sh("bash a.sh\n")
        self.assertEqual(sorted(c.file for c in cs), ["a.sh", "b.sh", "c.sh"])
        r = self.rsh("bash a.sh\n")
        self.assertEqual(r.followed, [("script", "a.sh"), ("script", "b.sh"), ("script", "c.sh")])
        self.assertEqual(len(r.not_followed), 1)

    def test_a_script_that_runs_itself_terminates(self):
        self.put("a.sh", "bash a.sh\ngcloud run deploy a\n")
        self.assertEqual(len(self.sh("bash a.sh\n")), 1)
        self.assertEqual(self.rsh("bash a.sh\n").followed, [("script", "a.sh")])

    def test_a_script_reached_twice_is_listed_once_and_calls_twice(self):
        self.put("a.sh", "gcloud run deploy a\n")
        self.assertEqual(len(self.sh("bash a.sh\nbash a.sh\n")), 2)
        self.assertEqual(self.rsh("bash a.sh\nbash a.sh\n").followed, [("script", "a.sh")])

    def test_path_outside_the_tree_is_not_followed(self):
        r = self.rsh("bash ../x.sh\nbash /etc/x.sh\n")
        self.assertEqual((r.followed, len(r.not_followed)), ([], 2))

    def test_job_level_uses_gives_the_caller_no_calls(self):
        self.put(".github/workflows/callee.yml",
                 "name: c\non:\n  workflow_call:\n    inputs:\n      sa:\n        type: string\njobs:\n  k:\n    runs-on: x\n    steps:\n"
                 "      - uses: google-github-actions/auth@v2\n        with:\n          service_account: ${{ inputs.sa }}\n"
                 "      - run: gcloud secrets versions access l\n")
        caller = self.put(".github/workflows/caller.yml",
                          "name: c\non: push\njobs:\n  a:\n    uses: ./.github/workflows/callee.yml\n    with:\n      sa: ${{ vars.X }}\n"
                          "  b:\n    uses: other-org/other/.github/workflows/y.yml@v1\n")
        self.assertEqual(cc.calls(self.root, caller), [])
        self.assertEqual(cc.reach(self.root, caller), cc.Reach([], [], [], []))
        cs = cc.calls(self.root, self.root / ".github/workflows/callee.yml")
        self.assertEqual([(c.workflow, c.job, c.identity) for c in cs], [("callee.yml", "k", "inputs.sa")])


class Identity(Repo):
    """Rule 6."""

    AUTH = "- uses: google-github-actions/auth@v2\n  with:\n    workload_identity_provider: wip\n    service_account: %s\n"
    RD = "- run: gcloud secrets versions access latest --secret=db-url\n"

    def reads(self, steps, **kw):
        return [c for c in self.cs(steps, **kw) if cc.is_secret_read(c)]

    def ident(self, steps, **kw):
        return [c.identity for c in self.reads(steps, **kw)]

    def comp(self, steps, inputs=""):
        return self.put(".github/actions/x/action.yml", "name: x\n" + inputs + "runs:\n  using: composite\n  steps:\n" + ind(steps, 4))

    def test_expression_is_normalised(self):
        self.assertEqual(self.ident(self.AUTH % "${{ vars.RELEASER_SA }}" + self.RD), ["vars.RELEASER_SA"])
        self.assertEqual(self.ident(self.AUTH % "${{vars.RELEASER_SA}}" + self.RD), ["vars.RELEASER_SA"])
        self.assertEqual(self.ident(self.AUTH % "${{ needs.cfg.outputs.releaser_sa }}" + self.RD), ["needs.cfg.outputs.releaser_sa"])

    def test_literal_email(self):
        self.assertEqual(self.ident(self.AUTH % "svc@x.example" + self.RD), ["svc@x.example"])

    def test_auth_with_no_service_account_is_unknown(self):
        steps = "- uses: google-github-actions/auth@v2\n  with:\n    workload_identity_provider: wip\n" + self.RD
        self.assertEqual(self.ident(steps), [None])

    def test_credentials_json_is_unknown(self):
        steps = "- uses: google-github-actions/auth@v2\n  with:\n    credentials_json: ${{ secrets.K }}\n" + self.RD
        self.assertEqual(self.ident(steps), [None])

    def test_no_login_at_all_is_unknown(self):
        self.assertEqual(self.ident(self.RD), [None])

    def test_auth_after_the_read_does_not_count(self):
        self.assertEqual(self.ident(self.RD + self.AUTH % "vars.X"), [None])

    def test_second_login_replaces_the_first(self):
        self.assertEqual(self.ident(self.AUTH % "vars.A" + self.RD + self.AUTH % "vars.B" + self.RD), ["vars.A", "vars.B"])

    def test_identity_comes_from_the_step_before_in_the_same_job_only(self):
        steps = self.AUTH % "vars.A" + self.RD
        w = self.wf(steps)
        self.assertEqual([c.identity for c in cc.calls(self.root, w)], ["vars.A"])

    def test_things_that_make_the_identity_unknown(self):
        for cmd in ("gcloud auth activate-service-account --key-file=k", "gcloud auth login --cred-file=k",
                    "gcloud config set auth/impersonate_service_account x@e.example"):
            with self.subTest(cmd=cmd):
                steps = self.AUTH % "vars.A" + "- run: |\n    %s\n    gcloud secrets versions access l\n" % cmd
                self.assertEqual(self.ident(steps), [None])

    def test_unknown_stays_unknown_in_later_steps(self):
        steps = self.AUTH % "vars.A" + "- run: gcloud auth activate-service-account --key-file=k\n" + self.RD
        self.assertEqual(self.ident(steps), [None])

    def test_composite_input_bound_from_with(self):
        self.comp(self.AUTH % "${{ inputs.sa }}" + self.RD, inputs="inputs:\n  sa:\n    description: d\n")
        cs = [c for c in self.cs("- uses: ./.github/actions/x\n  with:\n    sa: ${{ vars.RELEASER_SA }}\n") if cc.is_secret_read(c)]
        self.assertEqual([c.identity for c in cs], ["vars.RELEASER_SA"])

    def test_composite_input_default(self):
        self.comp(self.AUTH % "${{ inputs.sa }}" + self.RD, inputs="inputs:\n  sa:\n    default: dflt@e.example\n")
        self.assertEqual(self.ident("- uses: ./.github/actions/x\n"), ["dflt@e.example"])

    def test_composite_input_with_wins_over_default(self):
        self.comp(self.AUTH % "${{ inputs.sa }}" + self.RD, inputs="inputs:\n  sa:\n    default: dflt@e.example\n")
        self.assertEqual(self.ident("- uses: ./.github/actions/x\n  with:\n    sa: other@e.example\n"), ["other@e.example"])

    def test_composite_input_that_cannot_be_bound_is_unknown(self):
        self.comp(self.AUTH % "${{ inputs.sa }}" + self.RD, inputs="inputs:\n  sa:\n    description: d\n")
        self.assertEqual(self.ident("- uses: ./.github/actions/x\n"), [None])

    def test_composite_input_bound_through_a_nested_composite(self):
        self.put(".github/actions/y/action.yml", "name: y\ninputs:\n  q:\n    description: d\nruns:\n  using: composite\n  steps:\n"
                 + ind(self.AUTH % "${{ inputs.q }}" + self.RD, 4))
        self.comp("- uses: ./.github/actions/y\n  with:\n    q: ${{ inputs.sa }}\n", inputs="inputs:\n  sa:\n    description: d\n")
        self.assertEqual(self.ident("- uses: ./.github/actions/x\n  with:\n    sa: vars.Z\n"), ["vars.Z"])

    def test_login_inside_a_composite_carries_into_the_job(self):
        self.comp(self.AUTH % "vars.A")
        self.assertEqual(self.ident("- uses: ./.github/actions/x\n" + self.RD), ["vars.A"])

    def test_impersonate_flag_on_the_reading_command(self):
        for cmd, want in (("gcloud --impersonate-service-account=vars.I secrets versions access l", "vars.I"),
                          ("gcloud --impersonate-service-account vars.I secrets versions access l", "vars.I"),
                          ("gcloud --impersonate-service-account=${{ vars.I }} secrets versions access l", "vars.I"),
                          ("gcloud --impersonate-service-account=$SA secrets versions access l", None),
                          ('gcloud --impersonate-service-account="$SA" secrets versions access l', None),
                          ("gcloud secrets versions access l --impersonate-service-account=vars.I", "vars.I")):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.ident(self.AUTH % "vars.A" + "- run: %s\n" % cmd), [want])

    def test_impersonation_applies_to_that_read_only(self):
        steps = self.AUTH % "vars.A" + "- run: |\n    gcloud --impersonate-service-account=vars.I secrets versions access l\n    gcloud secrets versions access l\n"
        self.assertEqual(self.ident(steps), ["vars.I", "vars.A"])

    def test_env_variable_at_job_workflow_and_step_level(self):
        k = "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"
        self.assertEqual(self.ident(self.AUTH % "vars.A" + self.RD, job_extra="env:\n  %s: ${{ vars.J }}\n" % k), ["vars.J"])
        self.assertEqual(self.ident(self.AUTH % "vars.A" + self.RD, top="env:\n  %s: w@e.example\n" % k), ["w@e.example"])
        step = "- run: gcloud secrets versions access l\n  env:\n    %s: ${{ vars.S }}\n" % k
        self.assertEqual(self.ident(self.AUTH % "vars.A" + step, job_extra="env:\n  %s: ${{ vars.J }}\n" % k), ["vars.S"])

    def test_env_variable_holding_a_shell_variable_is_unknown(self):
        k = "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"
        self.assertEqual(self.ident(self.AUTH % "vars.A" + self.RD, job_extra="env:\n  %s: $SA\n" % k), [None])

    def test_login_list(self):
        r = self.rs("- run: echo a\n" + self.AUTH % "${{ vars.A }}" + "- uses: google-github-actions/auth@v2\n")
        self.assertEqual(r.logins, [cc.Login("w.yml", "j", 1, ".github/workflows/w.yml", 8, "vars.A"),
                                    cc.Login("w.yml", "j", 2, ".github/workflows/w.yml", 12, None)])

    def test_login_inside_a_followed_composite_is_listed_with_the_job_step(self):
        self.comp("- run: echo a\n" + self.AUTH % "${{ inputs.sa }}", inputs="inputs:\n  sa:\n    description: d\n")
        r = self.rs("- run: echo b\n- uses: ./.github/actions/x\n  with:\n    sa: vars.Z\n")
        self.assertEqual(r.logins, [cc.Login("w.yml", "j", 1, ".github/actions/x/action.yml", 9, "vars.Z")])

    def test_impersonated_list(self):
        k = "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"
        r = self.rs("- run: gcloud --impersonate-service-account=vars.I secrets versions access l\n"
                    "- run: echo b\n  env:\n    %s: vars.S\n" % k, job_extra="env:\n  %s: vars.J\n" % k, top="env:\n  %s: vars.W\n" % k)
        got = {t[3] for t in r.impersonated}
        self.assertEqual(got, {"vars.I", "vars.S", "vars.J", "vars.W"})
        self.assertTrue(all(t[:2] == ("w.yml", "j") for t in r.impersonated))
        self.assertEqual([t for t in r.impersonated if t[3] == "vars.I"], [("w.yml", "j", 0, "vars.I")])
        self.assertEqual([t for t in r.impersonated if t[3] == "vars.S"], [("w.yml", "j", 1, "vars.S")])


if __name__ == "__main__":
    unittest.main()
