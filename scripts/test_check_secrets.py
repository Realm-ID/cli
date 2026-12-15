#!/usr/bin/env python3
"""Tests for check_secrets.py: `python3 test_check_secrets.py [--tool-dir D]`, stdlib only.

Every test builds a throwaway git repo. Every fake secret is assembled at run time from
fragments, so no committed file contains a literal key or PEM block: this file is vendored into
PUBLIC repos and must not trip the scanner it tests. check_secrets.py is a sibling of this
file, so the same file works in the skill and vendored under <repo>/scripts/. D defaults to
<git toplevel of cwd>/.tools/bin and is filled (the gitleaks binary and its pinned default
config) by `check_secrets.py --install` on first use.
"""
import base64
import hashlib
import json
import os
import re
import secrets as _secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check_secrets.py")
CONFIG_NAME = "gitleaks-default.toml"  # the pinned default config, stored beside the binary
TOOL_DIR = None  # set by main() from --tool-dir, else resolved lazily


def clean_env():
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("GIT_") and k != "PUSH_RANGES_FILE"}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    return env


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=clean_env(), check=True,
                          capture_output=True, text=True).stdout.strip()


def default_tool_dir():
    r = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                       env=clean_env())
    top = r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else os.path.dirname(HERE)
    return os.path.join(top, ".tools", "bin")


def tool_dir():
    """The pinned gitleaks directory; installs it through the script on first use."""
    global TOOL_DIR
    if TOOL_DIR is None:
        TOOL_DIR = default_tool_dir()
    if not (os.path.exists(os.path.join(TOOL_DIR, "gitleaks"))
            and os.path.exists(os.path.join(TOOL_DIR, CONFIG_NAME))):
        r = subprocess.run([sys.executable, SCRIPT, "--install", "--tool-dir", TOOL_DIR],
                           capture_output=True, text=True, env=clean_env())
        if r.returncode != 0:
            raise AssertionError("--install failed rc=%s: %s" % (r.returncode, r.stdout + r.stderr))
    return TOOL_DIR


def akid():
    """An AWS-shaped access key id, built at run time (the docs example key is allowlisted)."""
    while True:
        k = "AK" + "IA" + "".join(_secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
                                  for _ in range(16))
        if len(set(k)) >= 12:
            return k


def fake_pem():
    """A PEM private-key block (random body); returns (text, one body line)."""
    body = base64.b64encode(os.urandom(300)).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    head = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    tail = "-----END " + "RSA PRIVATE" + " KEY-----"
    return "\n".join([head, *lines, tail]) + "\n", lines[1]


class Base(unittest.TestCase):
    def setUp(self):
        self.assertTrue(os.path.exists(SCRIPT), "check_secrets.py is missing: " + SCRIPT)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(self.repo)
        git(self.repo, "init", "-q", "-b", "main")
        self.write("README.md", "hello\n")
        self.base = self.commit("base")

    def write(self, rel, text):
        p = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def commit(self, msg):
        git(self.repo, "add", "-A", "-f")
        git(self.repo, "commit", "-q", "-m", msg)
        return git(self.repo, "rev-parse", "HEAD")

    def head(self):
        return git(self.repo, "rev-parse", "HEAD")

    def scan(self, *ranges, tool=None, extra=()):
        rf = os.path.join(self.tmp.name, "ranges.txt")
        with open(rf, "w") as f:
            f.write("".join(r + "\n" for r in ranges))
        return subprocess.run(
            [sys.executable, SCRIPT, "--root", self.repo, "--ranges-file", rf,
             "--tool-dir", tool or tool_dir(), *extra],
            capture_output=True, text=True, env=clean_env(), timeout=120)

    def out(self, r):
        return r.stdout + r.stderr

    def span(self, base=None):
        return "%s..%s" % (base or self.base, self.head())

    def fingerprints(self, r):
        return re.findall(r"fingerprint (\S+)", self.out(r))

    def waive(self, fp, reason="a long enough reason text"):
        with open(os.path.join(self.repo, ".secret-scan-waivers.json"), "w") as f:
            json.dump([{"fingerprint": fp, "reason": reason, "added": "2026-12-14"}], f)


class RedTests(Base):
    def test_01_pem_private_key_caught(self):
        pem, body_line = fake_pem()
        self.write("config/key.pem", pem)
        self.commit("add key")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 1, self.out(r))
        o = self.out(r)
        self.assertRegex(o, r"config/key\.pem:\d+")
        self.assertIn("private-key", o)
        self.assertNotIn(body_line, o)

    def test_02_aws_access_key_id_caught(self):
        k = akid()
        self.write("deploy.sh", 'export AWS_ACCESS_KEY_ID="%s"\n' % k)
        self.commit("add deploy")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 1, self.out(r))
        self.assertIn("aws-access-token", self.out(r))
        self.assertRegex(self.out(r), r"deploy\.sh:\d+")
        self.assertNotIn(k, self.out(r))

    def test_03_clean_range_passes_with_commit_count(self):
        self.write("a.txt", "one\n")
        self.commit("c1")
        self.write("b.txt", "two\n")
        self.commit("c2")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 0, self.out(r))
        m = re.search(r"examined (\d+) commits", self.out(r))
        self.assertTrue(m and int(m.group(1)) > 0, self.out(r))

    def test_04_waiver_needs_a_reason(self):
        self.write("deploy.sh", 'k="%s"\n' % akid())
        self.commit("add")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 1, self.out(r))
        fps = self.fingerprints(r)
        self.assertTrue(fps, self.out(r))
        self.waive(fps[0])
        ok = self.scan(self.span())
        self.assertEqual(ok.returncode, 0, self.out(ok))
        for bad in ("short", ""):
            self.waive(fps[0], reason=bad)
            r2 = self.scan(self.span())
            self.assertNotEqual(r2.returncode, 0, "reason=%r passed" % bad)
            self.assertEqual(r2.returncode, 2, self.out(r2))
            self.assertIn(fps[0], self.out(r2))

    def test_05_tool_missing_or_wrong_version_fails_closed(self):
        self.write("a.txt", "x\n")
        self.commit("c1")
        empty = os.path.join(self.tmp.name, "nobin")
        os.makedirs(empty)
        r = self.scan(self.span(), tool=empty)
        self.assertEqual(r.returncode, 2, self.out(r))
        self.assertIn("make tools-gitleaks", self.out(r))
        fake = os.path.join(self.tmp.name, "fakebin")
        os.makedirs(fake)
        g = os.path.join(fake, "gitleaks")
        with open(g, "w") as f:
            f.write("#!/bin/sh\necho 7.0.0\nexit 0\n")
        os.chmod(g, os.stat(g).st_mode | stat.S_IXUSR)
        r = self.scan(self.span(), tool=fake)
        self.assertEqual(r.returncode, 2, self.out(r))
        self.assertIn("make tools-gitleaks", self.out(r))

    def test_06_added_then_deleted_still_caught(self):
        self.write("deploy.sh", 'k="%s"\n' % akid())
        self.commit("add")
        os.remove(os.path.join(self.repo, "deploy.sh"))
        self.commit("delete")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 1, self.out(r))
        self.assertIn("aws-access-token", self.out(r))

    def test_07_secret_before_the_range_passes(self):
        self.write("deploy.sh", 'k="%s"\n' % akid())
        self.commit("add")
        os.remove(os.path.join(self.repo, "deploy.sh"))
        past = self.commit("delete")
        self.write("a.txt", "clean\n")
        self.commit("later")
        r = self.scan(self.span(past))
        self.assertEqual(r.returncode, 0, self.out(r))
        self.assertRegex(self.out(r), r"examined 1 commits")

    def test_08_empty_range_passes(self):
        r = self.scan("HEAD..HEAD")
        self.assertEqual(r.returncode, 0, self.out(r))
        self.assertIn("examined 0 commits", self.out(r))
        r = self.scan()  # a ranges file with no lines
        self.assertEqual(r.returncode, 0, self.out(r))
        self.assertIn("examined 0 commits", self.out(r))

    def test_09_waiver_follows_content_not_commit(self):
        k = akid()
        text = 'k="%s"\n' % k
        self.write("deploy.sh", text)
        self.commit("commit A")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 1, self.out(r))
        fp = self.fingerprints(r)[0]
        # squash-like rewrite: same content in a new commit B
        git(self.repo, "reset", "-q", "--hard", self.base)
        self.write("deploy.sh", text)
        self.commit("commit B, squashed")
        self.waive(fp)
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 0, self.out(r))
        # the same content under another path is a different finding
        git(self.repo, "reset", "-q", "--hard", self.base)
        self.write("other/deploy.sh", text)
        self.commit("commit C, other path")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 1, self.out(r))
        self.assertIn("other/deploy.sh", self.out(r))

    def test_10_merge_only_and_side_branch_secrets(self):
        git(self.repo, "switch", "-q", "-c", "side")
        self.write("side.txt", 'k="%s"\n' % akid())
        self.commit("side commit")
        git(self.repo, "switch", "-q", "main")
        self.write("m.txt", "main work\n")
        self.commit("main work")
        git(self.repo, "merge", "-q", "--no-ff", "--no-commit", "side")
        self.write("mergeonly.txt", 'k="%s"\n' % akid())
        self.commit("merge")
        r = self.scan(self.span())
        o = self.out(r)
        self.assertEqual(r.returncode, 1, o)
        self.assertRegex(o, r"mergeonly\.txt:\d+")
        # Match the location column only ("side.txt:1   rule ..."): the fingerprint
        # "rule:side.txt:<hex>" also reads as side.txt:<digits> when the hash starts with a digit.
        self.assertEqual(len(re.findall(r"side\.txt:\d+\s+rule ", o)), 1, o)
        self.assertEqual(len(re.findall(r"mergeonly\.txt:\d+\s+rule ", o)), 1, o)

    def test_11_gitleaksignore_is_refused(self):
        self.write("deploy.sh", 'k="%s"\n' % akid())
        self.commit("add")
        r = self.scan(self.span())
        fp = self.fingerprints(r)[0]
        self.write(".gitleaksignore", fp + "\n")
        self.commit("add ignore file")
        r = self.scan(self.span())
        self.assertEqual(r.returncode, 2, self.out(r))
        self.assertIn(".gitleaksignore", self.out(r))
        self.assertNotIn("secrets: OK", self.out(r))

    def test_12_secret_in_commit_message_blocked(self):
        k = akid()
        self.write("a.txt", "clean\n")
        self.commit("add a, token %s" % k)
        r = self.scan(self.span())
        o = self.out(r)
        self.assertEqual(r.returncode, 1, o)
        self.assertIn(":commit-message", o)
        self.assertIn("aws-access-token", o)
        self.assertNotIn(k, o)

    def test_13_key_in_package_lock_caught(self):
        self.write("package-lock.json", json.dumps({"k": akid()}) + "\n")
        self.write("node_modules/x/y.js", 'var k="%s";\n' % akid())
        self.commit("lock")
        r = self.scan(self.span())
        o = self.out(r)
        self.assertEqual(r.returncode, 1, o)
        self.assertIn("package-lock.json", o)
        self.assertIn("node_modules/x/y.js", o)


class InstallTests(unittest.TestCase):
    def test_14_install_refuses_a_checksum_mismatch(self):
        self.assertTrue(os.path.exists(SCRIPT), "check_secrets.py is missing: " + SCRIPT)
        with tempfile.TemporaryDirectory() as t:
            scripts = os.path.join(t, "scripts")
            shutil.copytree(HERE, scripts, ignore=shutil.ignore_patterns(
                "__pycache__", "test_*", ".tools"))
            pins_path = os.path.join(scripts, "secret_scan_pins.json")
            with open(pins_path) as f:
                pins = json.load(f)
            dl = os.path.join(t, "dl")
            os.makedirs(dl)
            for asset in pins["sha256"]:  # a local tarball under every asset name
                member = os.path.join(t, "gitleaks")
                with open(member, "w") as f:
                    f.write("#!/bin/sh\necho %s\n" % pins["version"])
                os.chmod(member, 0o755)
                name = "gitleaks_%s_%s.tar.gz" % (pins["version"], asset)
                with tarfile.open(os.path.join(dl, name), "w:gz") as tf:
                    tf.add(member, arcname="gitleaks")
                pins["sha256"][asset] = "0" * 64  # wrong on purpose
            pins["url"] = "file://" + dl + "/gitleaks_{version}_{asset}.tar.gz"
            cfg = os.path.join(dl, "config.toml")
            with open(cfg, "w") as f:
                f.write("title = 'x'\n")
            pins["config_url"] = "file://" + cfg
            pins["config_sha256"] = hashlib.sha256(b"title = 'x'\n").hexdigest()
            with open(pins_path, "w") as f:
                json.dump(pins, f)
            dest = os.path.join(t, "bin")
            r = subprocess.run([sys.executable, os.path.join(scripts, "check_secrets.py"),
                                "--install", "--tool-dir", dest],
                               capture_output=True, text=True, env=clean_env(), timeout=120)
            o = r.stdout + r.stderr
            self.assertEqual(r.returncode, 2, o)
            self.assertRegex(o.lower(), r"sha256|checksum")
            self.assertFalse(os.path.exists(os.path.join(dest, "gitleaks")), o)


class ConfigTests(Base):
    def private_tool(self, config=True):
        """A tool dir with the real binary (symlinked) and, optionally, a copy of the real config."""
        real = tool_dir()
        d = os.path.join(self.tmp.name, "tool-%s" % config)
        os.makedirs(d)
        os.symlink(os.path.join(real, "gitleaks"), os.path.join(d, "gitleaks"))
        if config:
            shutil.copy(os.path.join(real, CONFIG_NAME), os.path.join(d, CONFIG_NAME))
        return d

    def test_18_missing_config_fails_closed(self):
        self.write("a.txt", "x\n")
        self.commit("c1")
        r = self.scan(self.span(), tool=self.private_tool(config=False))
        self.assertEqual(r.returncode, 2, self.out(r))
        self.assertIn("make tools-gitleaks", self.out(r))
        self.assertNotIn("secrets: OK", self.out(r))

    def test_19_tampered_config_fails_closed(self):
        self.write("a.txt", "x\n")
        self.commit("c1")
        d = self.private_tool()
        with open(os.path.join(d, CONFIG_NAME), "a") as f:
            f.write("\n# tampered\n")
        r = self.scan(self.span(), tool=d)
        self.assertEqual(r.returncode, 2, self.out(r))
        self.assertRegex(self.out(r).lower(), r"sha256|checksum")

    def test_20_global_path_allowlist_is_removed_in_memory(self):
        sys.path.insert(0, HERE)
        import check_secrets as cs
        text = ("title = 'x'\n[allowlist]\ndescription = 'g'\npaths = [\n    'gp1',\n]\n"
                "regexes = ['rx']\n[[rules]]\nid = 'r1'\n[[rules.allowlists]]\npaths = [\n    'keep',\n]\n")
        out = cs.strip_global_paths(text)
        self.assertNotIn("gp1", out)
        self.assertIn("regexes = ['rx']", out)
        self.assertIn("'keep'", out)  # a rule's own allowlist paths stay
        with self.assertRaises(cs.CannotRun):
            cs.strip_global_paths("title = 'x'\n[[rules]]\nid = 'r1'\n")  # no block to remove

    def test_21_real_config_loses_its_global_paths(self):
        sys.path.insert(0, HERE)
        import check_secrets as cs
        with open(os.path.join(tool_dir(), CONFIG_NAME)) as f:
            text = f.read()
        out = cs.strip_global_paths(text)
        self.assertIn("go\\.(?:mod|sum", text)
        self.assertNotIn("go\\.(?:mod|sum", out)
        self.assertEqual(out.count("[[rules]]"), text.count("[[rules]]"))

    def test_22_no_gitleaks_toml_ships_with_the_scripts(self):
        found = [os.path.join(d, n) for d, _, ns in os.walk(HERE) for n in ns if n == "gitleaks.toml"]
        self.assertEqual(found, [])

    def test_23_install_refuses_a_config_mismatch_and_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            scripts = os.path.join(t, "scripts")
            shutil.copytree(HERE, scripts, ignore=shutil.ignore_patterns(
                "__pycache__", "test_*", ".tools"))
            pins_path = os.path.join(scripts, "secret_scan_pins.json")
            with open(pins_path) as f:
                pins = json.load(f)
            dl = os.path.join(t, "dl")
            os.makedirs(dl)
            member = os.path.join(t, "gitleaks")
            with open(member, "w") as f:
                f.write("#!/bin/sh\necho %s\n" % pins["version"])
            os.chmod(member, 0o755)
            for asset in pins["sha256"]:  # the tarball sha is RIGHT; only the config is wrong
                name = "gitleaks_%s_%s.tar.gz" % (pins["version"], asset)
                with tarfile.open(os.path.join(dl, name), "w:gz") as tf:
                    tf.add(member, arcname="gitleaks")
                with open(os.path.join(dl, name), "rb") as f:
                    pins["sha256"][asset] = hashlib.sha256(f.read()).hexdigest()
            pins["url"] = "file://" + dl + "/gitleaks_{version}_{asset}.tar.gz"
            cfg = os.path.join(dl, "config.toml")
            with open(cfg, "w") as f:
                f.write("title = 'x'\n")
            pins["config_url"] = "file://" + cfg
            pins["config_sha256"] = "0" * 64
            with open(pins_path, "w") as f:
                json.dump(pins, f)
            dest = os.path.join(t, "bin")
            r = subprocess.run([sys.executable, os.path.join(scripts, "check_secrets.py"),
                                "--install", "--tool-dir", dest],
                               capture_output=True, text=True, env=clean_env(), timeout=120)
            o = r.stdout + r.stderr
            self.assertEqual(r.returncode, 2, o)
            self.assertRegex(o.lower(), r"sha256|checksum")
            self.assertEqual(os.listdir(dest) if os.path.isdir(dest) else [], [], o)


class CaChoiceTests(unittest.TestCase):
    """choose_ca(env, default_paths, candidates) -> ("cafile"|"capath", path); raises CannotRun."""

    def setUp(self):
        sys.path.insert(0, HERE)
        import check_secrets
        self.cs = check_secrets

    def test_15_ca_falls_back_when_default_paths_are_missing(self):
        with tempfile.TemporaryDirectory() as t:
            ca = os.path.join(t, "cert.pem")
            open(ca, "w").close()
            missing = (os.path.join(t, "nope.pem"), os.path.join(t, "nodir"))
            got = self.cs.choose_ca({}, missing, [os.path.join(t, "absent.pem"), ca])
            self.assertEqual(got, ("cafile", ca))

    def test_16_ca_env_and_default_paths_win_in_order(self):
        with tempfile.TemporaryDirectory() as t:
            envca = os.path.join(t, "env.pem")
            defca = os.path.join(t, "def.pem")
            fb = os.path.join(t, "fb.pem")
            for p in (envca, defca, fb):
                open(p, "w").close()
            self.assertEqual(self.cs.choose_ca({"SSL_CERT_FILE": envca}, (defca, None), [fb]),
                             ("cafile", envca))
            self.assertEqual(self.cs.choose_ca({}, (defca, None), [fb]), ("cafile", defca))

    def test_17_ca_none_found_is_an_error_never_unverified(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(self.cs.CannotRun) as cm:
                self.cs.choose_ca({}, (os.path.join(t, "a"), os.path.join(t, "b")),
                                  [os.path.join(t, "c")])
            self.assertIn("CA", str(cm.exception))


class CountingResult(unittest.TextTestResult):
    pass


def main():
    global TOOL_DIR
    argv = sys.argv[1:]
    if "--tool-dir" in argv:
        i = argv.index("--tool-dir")
        TOOL_DIR = os.path.abspath(argv[i + 1])
        del argv[i:i + 2]
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    res = unittest.TextTestRunner(verbosity=2, resultclass=CountingResult).run(suite)
    passed = res.testsRun - len(res.failures) - len(res.errors)
    print("%d of %d passed" % (passed, res.testsRun))
    return 0 if passed == res.testsRun else 1


if __name__ == "__main__":
    sys.exit(main())
