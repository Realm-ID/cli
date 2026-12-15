#!/usr/bin/env python3
"""Pre-push secret scan over the commits a push adds (a thin wrapper around a pinned gitleaks).

  check_secrets.py --root REPO [--ranges-file F] [--tool-dir D]   scan (exit 0 pass, 1 blocked, 2 cannot run)
  check_secrets.py --install [--tool-dir D]                       fetch the pinned gitleaks, verify sha256
  check_secrets.py --root REPO --audit-waivers                    list waivers matching nothing (warnings)

Stdlib only. Config: the pinned release's default config (sha256-checked, kept beside the binary),
with only its global path allowlist removed in memory; no config file is vendored. The secret value is never
printed: the JSON report is unredacted (a waiver fingerprint hashes the Secret), lives in a private
temporary file and is deleted. Fails closed: any doubt is exit 2 naming the fix.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_NAME = "gitleaks-default.toml"
PINS = os.path.join(HERE, "secret_scan_pins.json")
TIMEOUT = 60
MIN_REASON = 20
DEFAULT_RANGE = "HEAD --not --remotes"
FIX = "fix: run `make tools-gitleaks`"


class CannotRun(Exception):
    pass


def load_pins():
    try:
        with open(PINS) as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise CannotRun("cannot read %s: %s" % (PINS, e))


def git_env():
    """The environment minus the repo-local GIT_* variables a git hook exports."""
    env = dict(os.environ)
    r = subprocess.run(["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True)
    for name in r.stdout.split():
        env.pop(name, None)
    return env


def run(cmd, cwd=None, inp=None, deadline=None):
    left = None if deadline is None else deadline - time.monotonic()
    if left is not None and left <= 0:
        raise CannotRun("timed out after %ds" % TIMEOUT)
    try:
        return subprocess.run(cmd, cwd=cwd, input=inp, capture_output=True, text=True,
                              env=git_env(), timeout=left)
    except subprocess.TimeoutExpired:
        raise CannotRun("timed out after %ds" % TIMEOUT)
    except OSError as e:
        raise CannotRun("cannot run %s: %s" % (cmd[0], e))


# ---------------------------------------------------------------- tool

def tool_version_ok(binary, version):
    if not os.access(binary, os.X_OK):
        return False
    try:
        r = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and re.search(r"(?<![\d.])%s(?![\d.])" % re.escape(version), r.stdout) is not None


def asset_name():
    sysname, mach = platform.system().lower(), platform.machine().lower()
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(mach)
    if sysname not in ("darwin", "linux") or arch is None:
        raise CannotRun("no pinned gitleaks for %s/%s" % (sysname, mach))
    return "%s_%s" % (sysname, arch)


CA_CANDIDATES = ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt",
                 "/etc/pki/tls/certs/ca-bundle.crt"]


def choose_ca(env=None, default_paths=None, candidates=None):
    """Pick the CA source for HTTPS: ("cafile"|"capath", path), else CannotRun.

    python.org's macOS python has default verify paths that do not exist, so verification
    would fail; it is never disabled, a system bundle is found instead."""
    env = os.environ if env is None else env
    if default_paths is None:
        d = ssl.get_default_verify_paths()
        default_paths = (d.cafile, d.capath)
    candidates = CA_CANDIDATES if candidates is None else candidates
    if env.get("SSL_CERT_FILE"):
        return ("cafile", env["SSL_CERT_FILE"])
    if env.get("SSL_CERT_DIR"):
        return ("capath", env["SSL_CERT_DIR"])
    cafile, capath = default_paths
    if cafile and os.path.isfile(cafile):
        return ("cafile", cafile)
    if capath and os.path.isdir(capath):
        return ("capath", capath)
    for c in candidates:
        if os.path.isfile(c):
            return ("cafile", c)
    raise CannotRun("no CA certificate bundle found (looked at SSL_CERT_FILE/SSL_CERT_DIR, "
                    "python's default verify paths, %s); set SSL_CERT_FILE to one. "
                    "TLS verification is never disabled" % ", ".join(candidates))


def ssl_context():
    kind, path = choose_ca()
    try:
        return ssl.create_default_context(**{kind: path})
    except (OSError, ssl.SSLError) as e:
        raise CannotRun("cannot load CA certificates from %s: %s" % (path, e))


def fetch_verified(url, want):
    """Download url and return its bytes only if their sha256 equals want."""
    if not want:
        raise CannotRun("no sha256 pinned for %s" % url)
    ctx = ssl_context() if url.lower().startswith("https:") else None
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT, context=ctx) as resp:
            data = resp.read()
    except (OSError, ValueError) as e:
        raise CannotRun("download of %s failed: %s" % (url, e))
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise CannotRun("sha256 checksum mismatch for %s: expected %s, got %s; nothing installed"
                        % (url, want, got))
    return data


def config_ok(tool_dir, want):
    try:
        with open(os.path.join(tool_dir, CONFIG_NAME), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest() == want
    except OSError:
        return False


def install(tool_dir):
    pins = load_pins()
    version = pins["version"]
    binary = os.path.join(tool_dir, "gitleaks")
    have_bin = tool_version_ok(binary, version)
    have_cfg = config_ok(tool_dir, pins.get("config_sha256"))
    if have_bin and have_cfg:
        print("gitleaks %s and its config already installed in %s" % (version, tool_dir))
        return
    # Download and verify everything first, so a failed check leaves nothing behind.
    data = cfg = None
    if not have_bin:
        asset = asset_name()
        data = fetch_verified(pins["url"].format(version=version, asset=asset), pins["sha256"].get(asset))
    if not have_cfg:
        cfg = fetch_verified(pins["config_url"].format(version=version), pins.get("config_sha256"))
    os.makedirs(tool_dir, exist_ok=True)
    if cfg is not None:
        with tempfile.NamedTemporaryFile(dir=tool_dir, delete=False) as f:
            f.write(cfg)
        os.replace(f.name, os.path.join(tool_dir, CONFIG_NAME))
    if data is None:
        print("installed gitleaks config into %s" % tool_dir)
        return
    url = pins["url"].format(version=version, asset=asset)
    with tempfile.TemporaryDirectory(dir=tool_dir) as t:
        tgz = os.path.join(t, "pkg.tar.gz")
        with open(tgz, "wb") as f:
            f.write(data)
        try:
            with tarfile.open(tgz) as tf:
                member = next((m for m in tf.getmembers() if m.isfile() and m.name in ("gitleaks", "./gitleaks")), None)
                if member is None:
                    raise CannotRun("no gitleaks binary in %s" % url)
                src = tf.extractfile(member)
                staged = os.path.join(t, "gitleaks")
                with open(staged, "wb") as out:
                    shutil.copyfileobj(src, out)
        except tarfile.TarError as e:
            raise CannotRun("bad tarball from %s: %s" % (url, e))
        os.chmod(staged, 0o755)
        os.replace(staged, binary)
    if not tool_version_ok(binary, version):
        raise CannotRun("installed %s does not report version %s" % (binary, version))
    print("installed gitleaks %s into %s" % (version, tool_dir))


def require_tool(tool_dir):
    version = load_pins()["version"]
    binary = os.path.join(tool_dir, "gitleaks")
    if not tool_version_ok(binary, version):
        raise CannotRun("gitleaks %s not found or wrong version at %s" % (version, binary))
    return binary


def strip_global_paths(text):
    """Drop ONLY the global [allowlist] `paths = [...]` array (it hides lockfiles and vendored
    code, and the config's own file name). Exactly one such block, else CannotRun."""
    out, section, skipping, removed = [], "", False, 0
    for line in text.split("\n"):
        if not skipping and line.startswith("["):
            section = line.strip()
        if not skipping and section == "[allowlist]" and line.startswith("paths = ["):
            removed += 1
            skipping = line.strip() != "paths = []" and not line.rstrip().endswith("]")
            continue
        if skipping:
            skipping = line.strip() != "]"
            continue
        out.append(line)
    if removed != 1:
        raise CannotRun("expected exactly one global [allowlist] paths array in the gitleaks config, "
                        "found %d" % removed)
    return "\n".join(out)


def load_config(tool_dir):
    """Read the pinned default config from the tool dir, verify its sha256, return the stripped text."""
    path = os.path.join(tool_dir, CONFIG_NAME)
    want = load_pins().get("config_sha256")
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise CannotRun("gitleaks config not found at %s: %s" % (path, e))
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise CannotRun("sha256 checksum mismatch for %s: expected %s, got %s" % (path, want, got))
    return strip_global_paths(data.decode("utf-8"))


def make_config(tool_dir):
    """Write the verified, stripped config to a private temp file (0600) and return its path."""
    text = load_config(tool_dir)
    fd, path = tempfile.mkstemp(prefix="secret-scan-", suffix=".toml")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    return path


def discard(*paths):
    for p in paths:
        try:
            os.unlink(p)
        except OSError:
            pass


# ---------------------------------------------------------------- waivers

def load_waivers(root):
    path = os.path.join(root, ".secret-scan-waivers.json")
    if not os.path.exists(path):
        return {}
    try:
        with open(path) as f:
            items = json.load(f)
    except (OSError, ValueError) as e:
        raise CannotRun("unreadable %s: %s" % (path, e))
    if not isinstance(items, list):
        raise CannotRun("%s must be a JSON list" % path)
    out = {}
    for it in items:
        fp = it.get("fingerprint") if isinstance(it, dict) else None
        if not isinstance(fp, str) or not fp:
            raise CannotRun("waiver without a fingerprint in %s" % path)
        reason = it.get("reason")
        if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON:
            raise CannotRun("waiver %s needs a reason of at least %d characters" % (fp, MIN_REASON))
        out[fp] = it
    return out


# ---------------------------------------------------------------- scanning

def fingerprint(f, path):
    h = hashlib.sha256((f.get("Secret") or "").encode()).hexdigest()[:12]
    return "%s:%s:%s" % (f.get("RuleID", "unknown"), path, h)


def gitleaks(binary, config, args, report, cwd, inp=None, deadline=None):
    """Run gitleaks; return the parsed JSON report. rc=1 means findings OR failure, so the report decides."""
    base = [binary] + args + ["-c", config, "--ignore-gitleaks-allow", "--no-banner", "-f", "json", "-r", report]
    open(report, "w").close()
    r = run(base, cwd=cwd, inp=inp, deadline=deadline)
    if r.returncode not in (0, 1):
        raise CannotRun("gitleaks exited %d" % r.returncode)
    try:
        with open(report) as f:
            data = json.load(f)
    except (OSError, ValueError):
        raise CannotRun("gitleaks (exit %d) wrote no readable report" % r.returncode)
    if not isinstance(data, list):
        raise CannotRun("gitleaks report is not a list")
    if r.returncode == 1 and not data:
        raise CannotRun("gitleaks exited 1 with an empty report")
    return data


def read_ranges(path_arg):
    path = path_arg or os.environ.get("PUSH_RANGES_FILE")
    if not path:
        return [DEFAULT_RANGE]
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise CannotRun("cannot read ranges file %s: %s" % (path, e))
    return [ln.strip() for ln in lines if ln.strip()]


def commits_of(root, rng, deadline):
    r = run(["git", "rev-list"] + rng.split(), cwd=root, deadline=deadline)
    if r.returncode != 0:
        raise CannotRun("git rev-list %s failed: %s" % (rng, r.stderr.strip()))
    return r.stdout.split()


def scan_one_message(binary, config, root, c, deadline):
    msg = run(["git", "log", "-1", "--format=%B", c], cwd=root, deadline=deadline).stdout
    if not msg.strip():
        return c, []
    fd, rep = tempfile.mkstemp(prefix="secret-scan-", suffix=".json")
    os.close(fd)
    try:
        return c, gitleaks(binary, config, ["stdin"], rep, root, inp=msg, deadline=deadline)
    finally:
        try:
            os.unlink(rep)
        except OSError:
            pass


def scan_messages(binary, config, root, commits, deadline):
    """One gitleaks run per commit message (so findings are attributed), a few at a time."""
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
        return list(ex.map(lambda c: scan_one_message(binary, config, root, c, deadline), commits))


def scan(root, ranges_file, tool_dir):
    start = time.monotonic()
    deadline = start + TIMEOUT
    if os.path.exists(os.path.join(root, ".gitleaksignore")):
        raise CannotRun(".gitleaksignore exists in %s: it would silence findings without a reason; "
                        "delete it and use .secret-scan-waivers.json" % root)
    waivers = load_waivers(root)
    binary = require_tool(tool_dir)
    config = make_config(tool_dir)
    try:
        ranges = read_ranges(ranges_file)
    except CannotRun:
        discard(config)
        raise

    commits = {}
    found = {}  # fingerprint -> finding dict (first seen)
    fd, report = tempfile.mkstemp(prefix="secret-scan-", suffix=".json")
    os.close(fd)
    try:
        for rng in ranges:
            cs = commits_of(root, rng, deadline)
            for c in cs:
                commits.setdefault(c, rng)
            if not cs:
                continue
            for f in gitleaks(binary, config, ["git", root, "--log-opts=--diff-merges=first-parent " + rng],
                              report, root, deadline=deadline):
                path = f.get("File") or ""
                found.setdefault(fingerprint(f, path), dict(f, _path=path, _msg=False))
        for c, hits in scan_messages(binary, config, root, list(commits), deadline):
            for f in hits:
                found.setdefault(fingerprint(f, ":commit-message"),
                                 dict(f, _path=":commit-message", _msg=True, Commit=c, StartLine=0))
    finally:
        discard(report, config)

    live = {fp: f for fp, f in found.items() if fp not in waivers}
    n, secs = len(commits), time.monotonic() - start
    if not live:
        waived = len(found) - len(live)
        print("secrets: OK, examined %d commits in %d range(s), %.1fs" % (n, len(ranges), secs))
        if n == 0:
            print("secrets: nothing new to scan")
        if waived:
            print("secrets: %d finding(s) waived in .secret-scan-waivers.json" % waived)
        return 0
    span = ", ".join(ranges)
    print("secrets: BLOCKED. %d finding(s) in %d commit(s) examined (%s)" % (len(live), n, span))
    for fp, f in live.items():
        where = f["_path"] if f["_msg"] else "%s:%s" % (f["_path"], f.get("StartLine"))
        print("  %s   rule %s   commit %s   fingerprint %s"
              % (where, f.get("RuleID"), (f.get("Commit") or "")[:7], fp))
    print("Nothing has left this machine. Remove it from the commits themselves (amend or rebase: a later\n"
          "\"delete\" commit still publishes the earlier one), then push again. If it was ever real, rotate it.\n"
          "False positive: add the fingerprint with a reason to .secret-scan-waivers.json.")
    return 1


def audit_waivers(root, tool_dir):
    waivers = load_waivers(root)
    if not waivers:
        print("secrets: audit: no waivers")
        return 0
    binary = require_tool(tool_dir)
    config = make_config(tool_dir)
    fd, report = tempfile.mkstemp(prefix="secret-scan-", suffix=".json")
    os.close(fd)
    try:
        data = gitleaks(binary, config, ["dir", root], report, root, deadline=time.monotonic() + TIMEOUT)
    finally:
        discard(report, config)
    live = {fingerprint(f, os.path.relpath(f.get("File") or "", root) if os.path.isabs(f.get("File") or "") else f.get("File") or "")
            for f in data}
    stale = [fp for fp in waivers if fp not in live]
    for fp in stale:
        print("warning: waiver matches nothing in the working tree: %s" % fp)
    print("secrets: audit: examined %d waiver(s), %d match nothing" % (len(waivers), len(stale)))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root")
    ap.add_argument("--ranges-file")
    ap.add_argument("--tool-dir")
    ap.add_argument("--install", action="store_true")
    ap.add_argument("--audit-waivers", action="store_true")
    a = ap.parse_args()
    root = os.path.abspath(a.root) if a.root else None
    tool_dir = os.path.abspath(a.tool_dir or os.path.join(root or os.getcwd(), ".tools", "bin"))
    try:
        if a.install:
            install(tool_dir)
            return 0
        if not root:
            ap.error("--root is required")
        if a.audit_waivers:
            return audit_waivers(root, tool_dir)
        return scan(root, a.ranges_file, tool_dir)
    except CannotRun as e:
        print("secrets: CANNOT RUN: %s\n%s" % (e, FIX), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
