#!/usr/bin/env python3
# VENDORED from claude-config skills/workflow-preflight @ baace2fa8238 — edit canonical, not this copy
"""command_calls: the shared command classifier of workflow-preflight (cross-plan interface X1-X10).

Canonical copy lives in claude-config `skills/workflow-preflight/scripts/`; vendored beside
`workflow_preflight.py` (vendor.sh). Never edit a vendored copy. Imports go one way: this module
imports the standard library and PyYAML only, never `workflow_preflight` (X1).

Holds the interface, the tables, the four built detectors, `is_deploy` / `is_secret_read`, `in_scope`,
`own_slug`, and `calls()` / `reach()`: the shell lexer (rule 1), the resolver (rule 3), the Python `ast`
rule, the text search (X10), following (rule 5) and identity (rule 6). One analysis builds both results.
"""
import ast
import fnmatch
import json
import os
import posixpath
import re
import subprocess
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

try:
    import yaml
except ImportError:  # pragma: no cover - exercised only where PyYAML is absent
    yaml = None

class Fatal(Exception):
    """Usage / config / parse / cannot-verify: exit 2."""


SLUG_RE = re.compile(r"""github\.com[:/](?:\d+/)?([^/\s]+)/([^/\s]+?)(?:\.git)?/?$""")


GCLOUD_DEPLOY_RE = re.compile(r"\bgcloud\s+(?:run\s+deploy|run\s+services\s+update|deploy|app\s+deploy|functions\s+deploy)\b")


def parse_workflow_text(name, text, path=None):
    if yaml is None:
        raise Fatal("PyYAML is required (pip install pyyaml); refusing to guess without a YAML parser")
    label = path or name
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise Fatal(f"{label}: cannot parse: {str(e).splitlines()[0]}")
    if not isinstance(doc, dict):
        raise Fatal(f"{label}: not a workflow mapping")
    on = doc.get("on", doc.get(True))  # PyYAML reads the bare key `on` as True
    if isinstance(on, str):
        triggers = {on}
    elif isinstance(on, list):
        triggers = {str(t) for t in on}
    elif isinstance(on, dict):
        triggers = {str(t) for t in on}
    else:
        triggers = set()
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        raise Fatal(f"{label}: 'jobs' is not a mapping")
    return {"name": name, "path": path, "doc": doc, "triggers": triggers, "jobs": jobs, "text": text}


def repo_slug(root):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}  # a hook's GIT_DIR names another repo
    p = subprocess.run(["git", "-C", str(root), "config", "--get", "remote.origin.url"], capture_output=True, text=True, env=env)
    m = SLUG_RE.search(p.stdout.strip()) if p.returncode == 0 else None
    return ("%s/%s" % m.groups()) if m else None


class RegistryError(ValueError):
    """`register()` was given a kind that already has a detector."""


class Call(NamedTuple):
    workflow: str
    job: str
    step: int
    file: str
    line: int
    kind: str
    words: tuple
    identity: object
    classified: bool
    why: str
    target: str


class Site(NamedTuple):
    trigger: tuple
    words: tuple
    url: object
    uses: object
    with_: dict
    text: str


class Login(NamedTuple):
    workflow: str
    job: str
    step: int
    file: str
    line: int
    identity: object


class Reach(NamedTuple):
    followed: list
    not_followed: list
    logins: list
    impersonated: list


class RestRow(NamedTuple):
    host: str       # fnmatch glob against the URL host (lower-cased, port removed)
    path: object    # compiled regular expression searched in the URL path
    words: tuple


class ActionRow(NamedTuple):
    uses: str       # owner/repo[/path], ref ignored, lower-case
    words: tuple


TRIGGERS = {
    ("word", "gcloud"): "gcloud",
    ("host", "secretmanager.googleapis.com"): "rest",
    ("uses", "google-github-actions/get-secretmanager-secrets"): "action",
    ("uses", "google-github-actions/deploy-cloudrun"): "action",
    ("text", r"access_?secret_?version"): "client-library",
}
READ_WORDS = ("secretmanager", "versions", "access")
REST_ROWS = [RestRow("secretmanager.googleapis.com", re.compile(r"/versions/[^/:]+:access$"), READ_WORDS)]
ACTION_ROWS = [ActionRow("google-github-actions/get-secretmanager-secrets", READ_WORDS),
               ActionRow("google-github-actions/deploy-cloudrun", ("run", "deploy"))]
# A literal set, never computed from the row tables: a row another build adds cannot widen it.
SECRET_READ_SCOPE = {
    "kinds": frozenset({"gcloud", "client-library", "unknown"}),
    "rest": frozenset({"secretmanager.googleapis.com"}),
    "action": frozenset({"google-github-actions/get-secretmanager-secrets", "google-github-actions/deploy-cloudrun"}),
}
DETECTORS = {}

GCLOUD_VALUE_FLAGS = ("--project", "--account", "--impersonate-service-account", "--configuration", "--billing-project",
                      "--verbosity", "--format")
GCLOUD_PATHS = (("secrets", "versions", "access"), ("run", "deploy"), ("run", "services", "update"), ("deploy",),
                ("app", "deploy"), ("functions", "deploy"))
NON_LITERAL_RE = re.compile(r"[$`*?\[\]{}]")


def register(kind, detector):
    """The only writer of DETECTORS outside tests: one detector per kind, a second is an error."""
    if kind in DETECTORS:
        raise RegistryError("a detector for kind %r is already registered" % kind)
    DETECTORS[kind] = detector


def strip_gcloud_global_flags(words):
    """Remove `--flag`, `--flag=value` and a value-taking flag with its next token, up to the command group."""
    out, i = [words[0]], 1
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in GCLOUD_VALUE_FLAGS else 1
    out.extend(words[i:])
    return out


def gcloud_detector(site):
    ws = strip_gcloud_global_flags(list(site.words)) if site.words else ["gcloud"]
    lit, stopped_non_literal = [ws[0]], False
    for w in ws[1:]:
        if w.startswith("-"):
            break
        if NON_LITERAL_RE.search(w):
            stopped_non_literal = True
            break
        lit.append(w)
    rest = tuple(lit[1:])
    if stopped_non_literal and any(len(p) > len(rest) and p[:len(rest)] == rest for p in GCLOUD_PATHS):
        return tuple(lit), False, "gcloud words stop at a non-literal word after %r, which could complete a read or deploy path" % (" ".join(lit),)
    return tuple(lit), True, ""


def rest_detector(site):
    u = urlsplit(site.url or "")
    host = (u.hostname or "").lower()
    for row in REST_ROWS:
        if fnmatch.fnmatchcase(host, row.host) and row.path.search(u.path or ""):
            return row.words, True, ""
    return (), False, "no REST row matches host %s and path %s" % (host, u.path)


def action_detector(site):
    name = (site.uses or "").lower()
    for row in ACTION_ROWS:
        if row.uses == name:
            return row.words, True, ""
    return (), False, "no ACTION_ROWS row for action %s" % name


def client_library_detector(site):
    return READ_WORDS, True, ""


register("gcloud", gcloud_detector)
register("rest", rest_detector)
register("action", action_detector)
register("client-library", client_library_detector)


def is_deploy(call):
    """Rule 4 for secret-reads: a gcloud deploy command, or Google's deploy action (its ACTION_ROWS row)."""
    if call.kind == "gcloud":
        return bool(GCLOUD_DEPLOY_RE.search(" ".join(call.words)))
    return call.kind == "action" and tuple(call.words) == ("run", "deploy")


def is_secret_read(call):
    if call.kind == "gcloud":
        return tuple(call.words[:4]) == ("gcloud", "secrets", "versions", "access")
    return call.kind in ("rest", "action", "client-library") and tuple(call.words) == READ_WORDS


def in_scope(call):
    """Whether a Call counts for secret-reads (`G` and every code): SECRET_READ_SCOPE, read as literals."""
    if call.kind in SECRET_READ_SCOPE["kinds"]:
        return True
    if call.kind == "rest":
        return call.target in SECRET_READ_SCOPE["rest"]
    if call.kind == "action":
        return call.target in SECRET_READ_SCOPE["action"]
    return False


def own_slug(root, config=None):
    """`self_callee.repo` from the repo's config when it has one, else the origin remote's slug, else None.
    It validates nothing: `load_config` in the checker is the validator."""
    path = Path(config) if config else Path(root) / ".workflow-preflight.json"
    try:
        repo = json.loads(path.read_text()).get("self_callee", {}).get("repo")
        if isinstance(repo, str) and repo:
            return repo
    except (OSError, ValueError, AttributeError):
        pass
    return repo_slug(root)


# ---------------------------------------------------------------------------------------------
# Shell lexer (rule 1). One pass over the whole text: continuations, comments, quotes, `$( )`,
# heredocs. A heredoc body fed to an interpreter leaves the shell text (it is read by the Python
# rule, or searched as text); every token keeps the physical line it starts on (X4).
# ---------------------------------------------------------------------------------------------
MAX_DEPTH = 3
NOIMP = object()
SKIP_WORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "time", "{", "}"})
DECL_WORDS = ("local", "declare", "typeset", "export", "readonly")
ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?=)")
REDIR_RE = re.compile(r"^(?:\d*|&)(?:>>|>\||>&|>|<&|<)")
PY_RE = re.compile(r"^(?:.*/)?python[0-9.]*$")
SHELLS = ("bash", "sh", "zsh", "dash", "ksh")
URL_RE = re.compile(r"https?://[^\s'\"`)<>]+", re.I)
IMP_ENV = "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"
PROC_NAMES = frozenset({"run", "call", "check_call", "check_output", "Popen", "system", "popen", "getoutput",
                        "getstatusoutput"})
ACTION_PATH_RE = re.compile(r"^(?:\$\{?GITHUB_ACTION_PATH\}?|\$\{\{\s*github\.action_path\s*\}\})/(.*)$")
_DN = r'dirname\s+"?\$\{?(?:BASH_SOURCE\[0\]|0)\}?"?'
DIRNAME_RE = re.compile(r'^\$\(\s*(?:' + _DN + r'|cd\s+"\$\(\s*' + _DN + r'\s*\)"\s*&&\s*pwd)\s*\)/(.*)$')
AT_VALS = ("$@", "$*", "${@}", "${*}")
ARR_RE = re.compile(r"^\$\{(\w+)\[[@*]\]")
VAR_RE = re.compile(r"^\$(\w+)$|^\$\{(\w+)\}$")
X10_WHY = "text match (rule 4)"


class Tok:
    __slots__ = ("raw", "val", "line", "subs", "items")

    def __init__(self, raw, val, line, subs=(), items=None):
        self.raw, self.val, self.line, self.subs, self.items = raw.replace("\\\n", ""), val, line, list(subs), items

    @property
    def lit(self):
        return not NON_LITERAL_RE.search(self.val)


class PyItem:
    def __init__(self, line, src, lang):
        self.line, self.src, self.lang = line, src, lang


def expansion_kind(t):
    """("at",), ("arr", name), ("var", name) for a word that is a positional / array / variable expansion."""
    v = t.val
    if v in AT_VALS:
        return ("at",)
    m = ARR_RE.match(v)
    if m and v.endswith("}"):
        return ("arr", m.group(1))
    m = VAR_RE.match(v)
    if m:
        return ("var", m.group(1) or m.group(2))
    return None


def _is_at(t):
    ek = expansion_kind(t)
    return bool(ek) and ek[0] == "at"


class _Lexer:
    def __init__(self, s, line=1):
        self.s, self.n, self.i, self.line = s, len(s), 0, line
        self.items, self.pending, self.words = [], [], []

    def adv(self, j):
        self.line += self.s.count("\n", self.i, j)
        self.i = j

    def run(self):
        s = self.s
        while self.i < self.n:
            c = s[self.i]
            if c == "\n":
                self.i += 1
                self.line += 1
                self.items.append("\n")
                self.words = []
                if self.pending:
                    self.heredocs()
            elif c in " \t":
                self.i += 1
            elif c == "\\" and s.startswith("\n", self.i + 1):
                self.i += 2
                self.line += 1
            elif c == "#" and (self.i == 0 or s[self.i - 1] in " \t\n;&|()"):
                j = s.find("\n", self.i)
                self.i = self.n if j < 0 else j
            elif c in ";&" and not s.startswith("&>", self.i):
                self.i += 1
                if s.startswith(c, self.i):
                    self.i += 1
                self.items.append(";")
                self.words = []
            elif c == "|":
                self.i += 1
                op = "|"
                if s.startswith("|", self.i):
                    self.i += 1
                    op = ";"
                elif s.startswith("&", self.i):
                    self.i += 1
                self.items.append(op)
                self.words = []
            elif c in "()":
                self.i += 1
                self.items.append(c)
            elif s.startswith("<<", self.i) and not s.startswith("<<<", self.i):
                self.heredoc_start()
            else:
                t = self.word()
                if t.raw:
                    self.items.append(t)
                    self.words.append(t.val)
                else:
                    self.i += 1
        return self

    def word(self):
        s, start, line = self.s, self.i, self.line
        val, subs = [], []
        while self.i < self.n:
            c = s[self.i]
            if c in " \t\n;|)":
                break
            if c == "&":
                if not (self.i > start and s[self.i - 1] in "<>") and not (self.i == start and s.startswith("&>", self.i)):
                    break
                val.append(c)
                self.i += 1
            elif c == "(":
                if self.i > start and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\+?=", s[start:self.i]):
                    name = s[start:self.i]
                    items = self.array()
                    return Tok(s[start:self.i], name, line, subs, items)
                break
            elif c == "'":
                j = s.find("'", self.i + 1)
                j = self.n if j < 0 else j
                val.append(s[self.i + 1:j])
                self.adv(min(j + 1, self.n))
            elif c == '"':
                self.dq(val, subs)
            elif c == "\\":
                nxt = s[self.i + 1:self.i + 2]
                if nxt == "\n":
                    self.line += 1
                else:
                    val.append(nxt)
                self.i += 2
            elif c == "$":
                self.dollar(val, subs)
            elif c == "`":
                self.backtick(val, subs)
            else:
                val.append(c)
                self.i += 1
        return Tok(s[start:self.i], "".join(val), line, subs)

    def dollar(self, val, subs):
        s, i = self.s, self.i
        if s.startswith("$((", i):
            j = s.find("))", i + 3)
            j = self.n if j < 0 else j + 2
            val.append(s[i:j])
            self.adv(j)
        elif s.startswith("$(", i):
            inner, j = self.paren(i + 2)
            subs.append((inner, self.line))
            val.append(s[i:j])
            self.adv(j)
        elif s.startswith("${{", i):
            j = s.find("}}", i + 3)
            j = self.n if j < 0 else j + 2
            val.append(s[i:j])
            self.adv(j)
        elif s.startswith("${", i):
            j = self.brace(i + 2)
            val.append(s[i:j])
            self.adv(j)
        else:
            val.append("$")
            self.i += 1

    def paren(self, k):
        s, n, start, depth = self.s, self.n, k, 1
        while k < n:
            c = s[k]
            if c == "\\":
                k += 2
                continue
            if c == "'":
                j = s.find("'", k + 1)
                k = n if j < 0 else j + 1
                continue
            if c == '"':
                k = self.skip_dq(k + 1)
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return s[start:k], k + 1
            k += 1
        return s[start:n], n

    def skip_dq(self, k):
        s, n = self.s, self.n
        while k < n:
            c = s[k]
            if c == "\\":
                k += 2
            elif c == '"':
                return k + 1
            elif s.startswith("$(", k):
                k = self.paren(k + 2)[1]
            else:
                k += 1
        return n

    def brace(self, k):
        depth = 1
        while k < self.n:
            c = self.s[k]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return k + 1
            k += 1
        return self.n

    def dq(self, val, subs):
        s = self.s
        self.i += 1
        while self.i < self.n:
            c = s[self.i]
            if c == '"':
                self.i += 1
                return
            if c == "\\":
                nxt = s[self.i + 1:self.i + 2]
                if nxt == "\n":
                    self.line += 1
                elif nxt in ('"', "\\", "$", "`"):
                    val.append(nxt)
                else:
                    val.append(c + nxt)
                self.i += 2
            elif c == "$":
                self.dollar(val, subs)
            elif c == "`":
                self.backtick(val, subs)
            else:
                val.append(c)
                if c == "\n":
                    self.line += 1
                self.i += 1

    def backtick(self, val, subs):
        s, i = self.s, self.i
        j = i + 1
        while j < self.n and s[j] != "`":
            j += 2 if s[j] == "\\" else 1
        j = min(j, self.n)
        subs.append((s[i + 1:j], self.line))
        val.append(s[i:j + 1])
        self.adv(min(j + 1, self.n))

    def array(self):
        s = self.s
        self.i += 1
        items = []
        while self.i < self.n:
            c = s[self.i]
            if c == ")":
                self.i += 1
                break
            if c == "\n":
                self.i += 1
                self.line += 1
            elif c in " \t":
                self.i += 1
            elif c == "\\" and s.startswith("\n", self.i + 1):
                self.i += 2
                self.line += 1
            elif c == "#" and s[self.i - 1] in " \t\n(":
                j = s.find("\n", self.i)
                self.i = self.n if j < 0 else j
            else:
                t = self.word()
                if t.raw:
                    items.append(t)
                else:
                    self.i += 1
        return items

    def heredoc_start(self):
        s = self.s
        j, strip = self.i + 2, False
        if s[j:j + 1] == "-":
            strip, j = True, j + 1
        while s[j:j + 1] in (" ", "\t"):
            j += 1
        if s[j:j + 1] in ("'", '"'):
            q = s[j]
            k = s.find(q, j + 1)
            k = self.n if k < 0 else k
            tag, j = s[j + 1:k], k + 1
        else:
            m = re.match(r"[^\s;|&()<>]+", s[j:])
            tag = m.group(0) if m else ""
            j += len(tag)
        interp = None
        for w in self.words:
            if PY_RE.match(w):
                interp = "py"
            elif posixpath.basename(w) in ("node", "nodejs"):
                interp = "js"
        self.pending.append((tag, strip, interp))
        self.i = j

    def heredocs(self):
        s = self.s
        for tag, strip, interp in self.pending:
            body, first = [], self.line
            while self.i < self.n:
                j = s.find("\n", self.i)
                end = self.n if j < 0 else j
                ln = s[self.i:end]
                self.i = min(end + 1, self.n)
                self.line += 1
                if (ln.lstrip("\t") if strip else ln).rstrip("\r") == tag:
                    break
                body.append(ln)
            text = "\n".join(body) + ("\n" if body else "")
            if interp:
                self.items.append(PyItem(first, text, interp))
            else:
                self.items.extend(_Lexer(text, first).run().items)
                self.items.append("\n")
        self.pending = []


class Cmd:
    def __init__(self, kind, line, file, func):
        self.kind, self.line, self.file, self.func = kind, line, file, func
        self.words, self.assigns, self.value, self.text = [], [], [], ""
        self.pipe = self.def_ = self.pyc = False
        self.src = self.lang = None


def all_subs(tok):
    out = list(tok.subs)
    for it in tok.items or ():
        out.extend(all_subs(it))
    return out


def strip_redirs(toks):
    out, skip = [], False
    for t in toks:
        if skip:
            skip = False
            continue
        m = REDIR_RE.match(t.raw)
        if m and t.raw[0] not in "'\"":
            skip = m.end() == len(t.raw) and not t.raw.endswith("&")
            continue
        out.append(t)
    return out


def _raw_with_items(t):
    if t.items is not None:
        return t.raw.split("(", 1)[0] + "(" + " ".join(i.raw for i in t.items) + ")"
    return t.raw


def strip_flag_raws(toks):
    """The raw text of a command's words with gcloud's global flags removed (rule 1, for the text search)."""
    out, i = [], 0
    while i < len(toks):
        out.append(toks[i].raw)
        if toks[i].val == "gcloud":
            j = i + 1
            while j < len(toks) and toks[j].val.startswith("-"):
                j += 2 if toks[j].val in GCLOUD_VALUE_FLAGS else 1
            i = j
            continue
        i += 1
    return out


def _parse_assign(t):
    m = ASSIGN_RE.match(t.raw)
    name, op = m.groups()
    if t.items is not None:
        return name, op, list(t.items)
    v = t.val[len(name) + len(op):]
    if not v.strip():
        return name, op, []
    if NON_LITERAL_RE.search(v) or not any(ch.isspace() for ch in v):
        return name, op, [Tok(t.raw[m.end():], v, t.line, t.subs)]
    return name, op, [Tok(w, w, t.line) for w in v.split()]


def assemble(items, file, func0=None):
    """Lexer items to a flat, ordered list of Cmd. Commands inside `$( )` come before the command that holds them."""
    cmds, st, fstack = [], {"pipe": False, "pending": None}, []
    cur = []

    def func():
        for f in reversed(fstack):
            if f:
                return f
        return func0

    def skip(toks):
        while toks and toks[0].raw == toks[0].val and toks[0].val in SKIP_WORDS:
            t = toks.pop(0)
            if t.val == "{":
                fstack.append(st["pending"])
                st["pending"] = None
            elif t.val == "}" and fstack:
                fstack.pop()
        return toks

    def flush():
        nonlocal cur
        toks, cur = skip(cur), []
        if toks and toks[0].val == "function" and len(toks) >= 2:
            st["pending"] = toks[1].val
            toks = skip(toks[2:])
        if not toks:
            return
        subs = [x for t in toks for x in all_subs(t)]
        pre = []
        while toks and ASSIGN_RE.match(toks[0].raw):
            pre.append(toks.pop(0))
        line = (toks[0] if toks else pre[0]).line
        if not toks:
            kind = "assign"
        elif toks[0].val in DECL_WORDS:
            pre += [t for t in toks[1:] if ASSIGN_RE.match(t.raw)]
            kind, toks = "assign", []
        elif toks[0].val == "set" and len(toks) > 1 and toks[1].val == "--":
            kind = "set"
        else:
            kind = "cmd"
        c = Cmd(kind, line, file, func())
        c.pipe, st["pipe"] = st["pipe"], False
        if kind == "assign":
            c.assigns = [_parse_assign(t) for t in pre]
            c.text = " ".join(_raw_with_items(t) for t in pre)
        elif kind == "set":
            c.value = strip_redirs(toks[2:])
            c.text = " ".join(["set --"] + [t.raw for t in c.value])
        else:
            c.words = strip_redirs(toks)
            if c.words and c.words[0].val not in ("echo", "printf"):
                c.text = " ".join(strip_flag_raws(c.words))
            vals = [t.val for t in c.words]
            c.pyc = bool(vals) and bool(PY_RE.match(vals[0])) and "-c" in vals
        for text, ln in subs:
            cmds.extend(assemble(_Lexer(text, ln).run().items, file, func()))
        cmds.append(c)

    k, n = 0, len(items)
    while k < n:
        it = items[k]
        if isinstance(it, Tok):
            cur.append(it)
        elif isinstance(it, PyItem):
            flush()
            c = Cmd("py", it.line, file, func())
            c.src, c.lang = it.src, it.lang
            cmds.append(c)
        elif it == "(" and len(cur) == 1 and k + 1 < n and items[k + 1] == ")":
            st["pending"] = cur[0].val
            cur = []
            k += 1
        elif it in ("(", ")"):
            flush()
        else:
            flush()
            st["pipe"] = it == "|"
        k += 1
    flush()
    return cmds


# ---------------------------------------------------------------------------------------------
# Resolver (rule 3): set --, arrays, runner and wrapper functions. Kind-neutral: it returns
# resolved word lists; the module hands each to the detector that owns its leading word.
# ---------------------------------------------------------------------------------------------
class _Scope:
    def __init__(self, cmds):
        self.cmds = cmds
        self.assigns, self.runners, self.wrappers = {}, set(), {}
        self.used, self.consumed = set(), set()
        for idx, c in enumerate(cmds):
            if c.kind == "assign":
                for name, op, toks in c.assigns:
                    self.assigns.setdefault(name, []).append((idx, c.func, op, toks))
            elif c.kind == "set":
                self.assigns.setdefault("@", []).append((idx, c.func, "=", c.value))
        for idx, c in enumerate(cmds):
            if c.kind != "cmd" or not c.func or not c.words:
                continue
            h = c.words[0]
            if _is_at(h):
                if not self.visible("@", idx, c.func):
                    self.runners.add(c.func)
                    c.def_ = True
            elif h.lit and ("word", h.val) in TRIGGERS and any(_is_at(t) for t in c.words[1:]):
                self.wrappers.setdefault(c.func, []).append(c)
                c.def_ = True

    def visible(self, name, pos, func):
        return [a for a in self.assigns.get(name, [])
                if a[0] < pos and (a[1] == func if name == "@" else a[1] in (None, func))]

    def flags_only(self, name, pos, func):
        acts = self.visible(name, pos, func)
        if not acts:
            return False
        for _idx, _f, _op, toks in acts:
            vals = [t.val for t in toks]
            for i, v in enumerate(vals):
                if v and not v.startswith("-") and not (i and vals[i - 1] in GCLOUD_VALUE_FLAGS):
                    return False
        self.used.update(a[0] for a in acts)
        return True

    def values(self, ek, pos, func, depth, seen):
        """Candidate token lists for an expansion, or None when no assignment is visible."""
        name = "@" if ek[0] == "at" else ek[1]
        acts = self.visible(name, pos, func)
        if not acts:
            return None
        cands = []
        for idx, f, op, toks in acts:
            if (name, idx) in seen:
                continue
            self.used.add(idx)
            base = [r if r is not None else list(toks)
                    for r in self.resolve(list(toks), idx, f, depth + 1, seen + ((name, idx),))]
            if op == "+=" and cands:
                cands = [c + list(toks) for c in cands]
            else:
                cands.extend(base)
        out, keys = [], set()
        for c in cands:
            k = tuple(t.val for t in c)
            if k not in keys:
                keys.add(k)
                out.append(c)
        return out or None

    def resolve(self, toks, pos, func, depth=0, seen=()):
        """Resolved word lists of a command. A None entry is a bare `"$@"` that only forwards its caller's words."""
        if not toks:
            return [[]]
        if depth > 8:
            return [toks]
        h = toks[0]
        ek = expansion_kind(h)
        if ek:
            cands = self.values(ek, pos, func, depth, seen)
            if cands is None:
                return [None] if ek[0] == "at" else [toks]
            out = []
            for c in cands:
                out.extend(self.resolve(list(c) + toks[1:], pos, func, depth + 1, seen))
            return out
        if h.lit and not h.subs:
            if h.val in self.runners:
                return self.resolve(toks[1:], pos, func, depth + 1, seen)
            if h.val in self.wrappers:
                out = []
                for w in self.wrappers[h.val]:
                    j = next(k for k, t in enumerate(w.words) if _is_at(t))
                    new = list(w.words[:j]) + toks[1:] + list(w.words[j + 1:])
                    out.extend(self.resolve(new, pos, func, depth + 1, seen))
                return out
        return [toks]

    def gcloud_variants(self, rw, pos, func, depth=0):
        """Remove global flags and flag arrays after `gcloud`; splice an array or variable at the group position."""
        out, i = [rw[0]], 1
        while i < len(rw):
            t = rw[i]
            if t.val.startswith("-"):
                out.append(t)
                if t.val in GCLOUD_VALUE_FLAGS and i + 1 < len(rw):
                    out.append(rw[i + 1])
                    i += 1
                i += 1
                continue
            ek = expansion_kind(t)
            if ek and depth < 4:
                if ek[0] != "at" and self.flags_only(ek[1], pos, func):
                    i += 1
                    continue
                cands = self.values(ek, pos, func, 0, ())
                if cands:
                    return [v for c in cands
                            for v in self.gcloud_variants(out + list(c) + rw[i + 1:], pos, func, depth + 1)]
            out.extend(rw[i:])
            break
        return [out]


# ---------------------------------------------------------------------------------------------
# Identity helpers (rule 6)
# ---------------------------------------------------------------------------------------------
def norm_expr(s):
    return "".join(re.sub(r"\$\{\{\s*(.*?)\s*\}\}", r"\1", str(s)).split())


def bind_text(s, binding):
    """Normalise an expression; with a binding, replace `inputs.<name>`. None when an input cannot be bound."""
    t = norm_expr(s)
    if binding is None:
        return t
    missing = []

    def rep(m):
        v = binding.get(m.group(1))
        if v is None:
            missing.append(m.group(1))
            return ""
        return v

    t = re.sub(r"\binputs\.([\w-]+)", rep, t)
    return None if missing or not t else t


def env_imp(envm, binding):
    if not isinstance(envm, dict) or IMP_ENV not in envm:
        return NOIMP
    raw = str(envm[IMP_ENV])
    if "$" in re.sub(r"\$\{\{.*?\}\}", "", raw):
        return None
    return bind_text(raw, binding) or None


def imp_flag(vals):
    for i, v in enumerate(vals):
        if v.startswith("--impersonate-service-account="):
            return v.split("=", 1)[1]
        if v == "--impersonate-service-account" and i + 1 < len(vals):
            return vals[i + 1]
    return None


# ---------------------------------------------------------------------------------------------
# YAML marks (X4)
# ---------------------------------------------------------------------------------------------
def _pairs(node):
    if yaml is not None and isinstance(node, yaml.MappingNode):
        return [(k.value, k, v) for k, v in node.value if isinstance(k, yaml.ScalarNode)]
    return []


def _step_list(node):
    if yaml is None or not isinstance(node, yaml.SequenceNode):
        return []
    return [{k: (kn, vn) for k, kn, vn in _pairs(s)} for s in node.value]


def workflow_marks(text):
    try:
        root = yaml.compose(text)
    except yaml.YAMLError:
        return {}
    out = {}
    for k, _kn, jobs in _pairs(root):
        if k == "jobs":
            for jk, _jkn, jn in _pairs(jobs):
                for sk, _skn, sn in _pairs(jn):
                    if sk == "steps":
                        out[str(jk)] = _step_list(sn)
    return out


def action_marks(text):
    try:
        root = yaml.compose(text)
    except yaml.YAMLError:
        return []
    for k, _kn, runs in _pairs(root):
        if k == "runs":
            for sk, _skn, sn in _pairs(runs):
                if sk == "steps":
                    return _step_list(sn)
    return []


def mark_line(marks, key):
    m = marks.get(key)
    return m[0].start_mark.line + 1 if m else 0


def run_base(marks):
    """1-based line of a `run:` value's first body line (X4); the `run:` key's line for folded and multi-line scalars."""
    m = marks.get("run")
    if not m:
        return 1
    kn, vn = m
    if vn.style == "|":
        return vn.start_mark.line + 2
    if vn.style == ">" or vn.end_mark.line != vn.start_mark.line:
        return kn.start_mark.line + 1
    return vn.start_mark.line + 1


# ---------------------------------------------------------------------------------------------
# Python (rule 3): the standard-library ast, never line matching
# ---------------------------------------------------------------------------------------------
def _argv(node):
    if isinstance(node, (ast.List, ast.Tuple)):
        return node.elts
    if isinstance(node, ast.Call):
        return node.args
    return None


def _is_gcloud(e):
    return isinstance(e, ast.Constant) and e.value == "gcloud"


def _pystr(e):
    return e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else "${py}"


def _pyshell(e):
    if isinstance(e, ast.Constant) and isinstance(e.value, str):
        return e.value
    if isinstance(e, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "${py}" for v in e.values)
    return None


def _callee(node):
    f = node.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


class _X10:
    __slots__ = ("call", "idx")

    def __init__(self, call, idx):
        self.call, self.idx = call, idx


class _Analysis:
    def __init__(self, root, workflow_path, config):
        self.root = Path(root)
        wp = Path(workflow_path)
        if not wp.is_absolute():
            wp = self.root / wp
        self.wfpath = wp
        self.rel = Path(os.path.relpath(wp, self.root)).as_posix()
        self.wfname = wp.name
        self.slug = own_slug(self.root, config)
        self.calls, self.followed, self.not_followed, self.logins, self.impersonated = [], [], [], [], []
        self.job, self.step, self.ident, self.imp, self.action_dir = None, 0, None, NOIMP, None
        self._make = {}

    # --- small helpers
    def nf(self, ref, why):
        self.not_followed.append((self.wfname, self.job, self.step, ref, why))

    def add_followed(self, item):
        if item not in self.followed:
            self.followed.append(item)

    def read(self, rel):
        return (self.root / rel).read_text(errors="replace")

    def raw_call(self, kind, file, line, words, classified, why, target, imp=NOIMP):
        imp = self.imp if imp is NOIMP else imp
        return Call(self.wfname, self.job, self.step, file, line, kind, tuple(words), self.ident if imp is NOIMP else imp,
                    bool(classified), why, target)

    def mk(self, kind, site, line, file, target, imp=NOIMP):
        det = DETECTORS.get(kind)
        if det is None:
            return self.raw_call(kind, file, line, (), False, "no detector is registered for kind %r" % kind, target, imp)
        r = det(site)
        if r is None:
            return self.raw_call(kind, file, line, (), False, "the %r detector returned nothing for this call" % kind, target, imp)
        words, ok, why = r
        return self.raw_call(kind, file, line, words, ok, why, target, imp)

    def text_call(self, kind, trig, words, text, line, file):
        c = self.mk(kind, Site(trig, tuple(words), None, None, {}, text), line, file, "")
        return c._replace(target=c.words[0] if c.words else "")

    def text_calls(self, text, file, base, local):
        keys = [(pat, kind) for (typ, pat), kind in TRIGGERS.items() if typ == "text"]
        for ln, line in enumerate(text.split("\n")):
            for pat, kind in keys:
                if re.search(pat, line, re.I):
                    local.append(self.text_call(kind, ("text", pat), (), line, base + ln, file))

    def effects(self, vals):
        """Commands that make the identity unknown from that point (rule 6)."""
        v = strip_gcloud_global_flags(list(vals)) if vals and vals[0] == "gcloud" else list(vals)
        if v[:3] == ["gcloud", "auth", "activate-service-account"] \
                or (v[:3] == ["gcloud", "auth", "login"] and any(w.startswith("--cred-file") for w in v)) \
                or (v[:3] == ["gcloud", "config", "set"] and v[3:4] == ["auth/impersonate_service_account"]):
            self.ident = None

    # --- workflow, jobs, steps
    def run(self):
        text = self.wfpath.read_text(errors="replace")
        wf = parse_workflow_text(self.wfname, text, str(self.wfpath))
        marks = workflow_marks(text)
        wf_env = wf["doc"].get("env")
        for job, jd in wf["jobs"].items():
            if not isinstance(jd, dict) or not isinstance(jd.get("steps"), list):
                continue
            self.job, self.ident, self.step = str(job), None, 0
            up = NOIMP
            for envm in (wf_env, jd.get("env")):
                v = env_imp(envm, None)
                if v is not NOIMP:
                    up = v
                    self.impersonated.append((self.wfname, self.job, 0, v if v is not None else norm_expr(envm[IMP_ENV])))
            jm = marks.get(self.job, [])
            for i, sd in enumerate(jd["steps"]):
                self.step = i
                self.run_step(sd, jm[i] if i < len(jm) else {}, self.rel, 0, None, up, ())

    def run_step(self, sd, marks, file, depth, binding, imp_up, chain):
        if not isinstance(sd, dict):
            return
        imp = env_imp(sd.get("env"), binding)
        if imp is NOIMP:
            imp = imp_up
        else:
            self.impersonated.append((self.wfname, self.job, self.step, imp if imp is not None else norm_expr(sd["env"][IMP_ENV])))
        saved, self.imp = self.imp, imp
        try:
            if "uses" in sd:
                self.uses_step(sd, marks, file, depth, binding, imp, chain)
            elif isinstance(sd.get("run"), str):
                base = run_base(marks)
                local = []
                if str(sd.get("shell") or "").startswith("python"):
                    self.py_calls(sd["run"], base, file, depth, chain, local)
                else:
                    local = self.run_shell(sd["run"], file, base, depth, chain)
                self.calls.extend(local)
        finally:
            self.imp = saved

    def uses_step(self, sd, marks, file, depth, binding, imp, chain):
        ref = str(sd["uses"]).strip()
        name = ref.split("@", 1)[0]
        low = name.lower()
        line = mark_line(marks, "uses")
        w = sd.get("with") if isinstance(sd.get("with"), dict) else {}
        if low == "google-github-actions/auth":
            ident = None
            if "credentials_json" not in w and w.get("service_account") not in (None, ""):
                ident = bind_text(w["service_account"], binding) or None
            self.ident = ident
            self.logins.append(Login(self.wfname, self.job, self.step, file, line, ident))
            return
        for (typ, pat), kind in list(TRIGGERS.items()):
            if typ == "uses" and pat.lower() == low:
                self.calls.append(self.mk(kind, Site((typ, pat), (), None, low, dict(w), ref), line, file, low))
                return
        rel = None
        slug = (self.slug or "").lower()
        if name == "." or name.startswith("./") or name.startswith("../"):
            rel = posixpath.normpath(name)
        elif slug and low == slug:
            rel = "."
        elif slug and low.startswith(slug + "/"):
            rel = posixpath.normpath(name[len(slug) + 1:])
        if rel is None:
            self.nf(ref, "a docker image, not followed" if ref.startswith("docker://") else "another repo's action, not followed")
            return
        self.follow_action(ref, rel, w, depth, binding, imp, chain)

    def follow_action(self, ref, rel, w, depth, binding, imp, chain):
        af = None
        for n in ("action.yml", "action.yaml"):
            p = posixpath.normpath(posixpath.join(rel, n))
            if not p.startswith("..") and (self.root / p).is_file():
                af = p
                break
        if af is None:
            self.nf(ref, "no action.yml in the working tree")
            return
        if depth + 1 > MAX_DEPTH:
            self.nf(ref, "depth limit (%d) reached" % MAX_DEPTH)
            return
        if af in chain:
            return
        text = self.read(af)
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            self.nf(ref, "the action file cannot be parsed")
            return
        self.add_followed(("action", af))
        if not isinstance(doc, dict):
            return
        runs = doc.get("runs") if isinstance(doc.get("runs"), dict) else {}
        using = str(runs.get("using", ""))
        b = {}
        for k, spec in (doc.get("inputs") if isinstance(doc.get("inputs"), dict) else {}).items():
            if k in w:
                b[k] = bind_text(w[k], binding) or None
            else:
                dflt = spec.get("default") if isinstance(spec, dict) else None
                b[k] = (norm_expr(dflt) or None) if dflt is not None else None
        saved, self.action_dir = self.action_dir, posixpath.dirname(af) or "."
        try:
            if using == "composite":
                marks = action_marks(text)
                steps = runs.get("steps") if isinstance(runs.get("steps"), list) else []
                for i, sd in enumerate(steps):
                    self.run_step(sd, marks[i] if i < len(marks) else {}, af, depth + 1, b, imp, chain + (af,))
            elif using.startswith("node") and runs.get("main"):
                main = posixpath.normpath(posixpath.join(self.action_dir, str(runs["main"])))
                if (self.root / main).is_file():
                    self.follow_script(main, "js", depth, chain + (af,), self.calls)
                else:
                    self.nf(ref, "the action's main file is missing")
            else:
                self.nf(ref, "an action that is not a composite action")
        finally:
            self.action_dir = saved

    # --- shell text
    def run_shell(self, text, file, base, depth, chain):
        cmds = self.build_stream(text, file, base, depth, chain)
        scope = _Scope(cmds)
        local = []
        for idx, cmd in enumerate(cmds):
            self.process(scope, idx, cmd, local, depth, chain)
        return [e if isinstance(e, Call) else e.call for e in local
                if isinstance(e, Call) or (e.idx not in scope.used and e.idx not in scope.consumed)]

    def build_stream(self, text, file, base, depth, chain):
        cmds = assemble(_Lexer(text, base).run().items, file)
        out = []
        for c in cmds:
            out.append(c)
            if c.kind == "cmd" and len(c.words) > 1 and c.words[0].val in ("source", "."):
                out.extend(self.source_cmds(c, depth, chain))
        return out

    def source_cmds(self, c, depth, chain):
        p = c.words[1].val
        rel, why = self.resolve_path(p, c.file)
        if rel is None:
            self.nf(p, why)
            return []
        if depth + 1 > MAX_DEPTH:
            self.nf(p, "depth limit (%d) reached" % MAX_DEPTH)
            return []
        if rel in chain:
            return []
        self.add_followed(("script", rel))
        return self.build_stream(self.read(rel), rel, 1, depth + 1, chain + (rel,))

    def process(self, scope, idx, cmd, local, depth, chain):
        if cmd.kind == "py":
            self.py_calls(cmd.src, cmd.line, cmd.file, depth, chain, local, cmd.lang)
            return
        if cmd.kind == "cmd":
            if cmd.def_:
                scope.consumed.add(idx)
                return
            if not cmd.words or cmd.words[0].val in ("echo", "printf"):
                return
            if cmd.pyc:
                scope.consumed.add(idx)
            else:
                self.calls_of(scope, idx, cmd, local)
            self.follow(cmd, local, depth, chain)
        else:
            self.site_hits(cmd, (), set(), local)
        if cmd.text:
            ident = self.ident
            for m in GCLOUD_DEPLOY_RE.finditer(cmd.text):
                local.append(_X10(self.raw_call("gcloud", cmd.file, cmd.line, m.group(0).split(), True, X10_WHY, "gcloud"), idx))
            self.ident = ident

    def calls_of(self, scope, idx, cmd, local):
        variants = []
        for rw in scope.resolve(list(cmd.words), idx, cmd.func):
            if rw is None or not rw:
                continue
            if rw[0].lit and rw[0].val == "gcloud":
                variants.extend(scope.gcloud_variants(rw, idx, cmd.func))
            else:
                variants.append(rw)
        word_hit, seen, after = False, set(), []
        for v in variants:
            h = v[0]
            vals = [t.val for t in v]
            if h.lit and ("word", h.val) in TRIGGERS:
                word_hit = True
                imp = imp_flag(vals)
                if imp is not None:
                    self.impersonated.append((self.wfname, self.job, self.step, norm_expr(imp)))
                    imp = None if "$" in re.sub(r"\$\{\{.*?\}\}", "", imp) else bind_text(imp, None)
                c = self.mk(TRIGGERS[("word", h.val)], Site(("word", h.val), tuple(vals), None, None, {}, cmd.text),
                            cmd.line, cmd.file, h.val, NOIMP if imp_flag(vals) is None else imp)
                after.append(vals)
            elif expansion_kind(h):
                c = self.raw_call("unknown", cmd.file, cmd.line, (), False,
                                  "the command word %s cannot be resolved to a literal; it could be gcloud" % h.val, "")
            else:
                continue
            key = (c.kind, c.words, c.classified, c.why, c.target, c.identity)
            if key not in seen:
                seen.add(key)
                local.append(c)
        for vals in after:
            self.effects(vals)
        if word_hit:
            scope.consumed.add(idx)
        else:
            self.site_hits(cmd, tuple(t.val for t in cmd.words), set(), local)

    def host_kind(self, host):
        keys = [p for (typ, p) in TRIGGERS if typ == "host" and fnmatch.fnmatchcase(host, p)]
        if not keys:
            return None
        kinds = {TRIGGERS[("host", p)] for p in keys}
        if len(kinds) == 1:
            lits = [p for p in keys if not re.search(r"[*?\[]", p)]
            return next(iter(kinds)), (lits or keys)[0], ""
        lk = {TRIGGERS[("host", p)] for p in keys if not re.search(r"[*?\[]", p)}
        if len(lk) == 1:
            kind = next(iter(lk))
            return kind, next(p for p in keys if TRIGGERS[("host", p)] == kind and not re.search(r"[*?\[]", p)), ""
        return None, None, "host %s matches the keys %s, which name different kinds" % (host, ", ".join(sorted(keys)))

    def site_hits(self, cmd, vals, _unused, local):
        """URL (`host`) and `text` hits of a command whose command word is no `word` trigger (X5 rules 2-3)."""
        made = set()
        if cmd.kind == "cmd":
            for ti, t in enumerate(cmd.words):
                m = URL_RE.search(t.val)
                if not m:
                    continue
                try:
                    host = (urlsplit(m.group(0)).hostname or "").lower()
                except ValueError:
                    continue
                if not host or "$" in host:
                    continue
                hit = self.host_kind(host)
                if hit is None:
                    continue
                made.add(ti)
                kind, pat, why = hit
                if kind is None:
                    local.append(self.raw_call("unknown", cmd.file, cmd.line, (), False, why, host))
                else:
                    local.append(self.mk(kind, Site(("host", pat), vals, m.group(0), None, {}, cmd.text), cmd.line, cmd.file, host))
        keys = [(pat, kind) for (typ, pat), kind in TRIGGERS.items() if typ == "text"]
        if keys:
            text = " ".join(t.raw for ti, t in enumerate(cmd.words) if ti not in made) if cmd.kind == "cmd" else cmd.text
            for pat, kind in keys:
                if re.search(pat, text, re.I):
                    local.append(self.text_call(kind, ("text", pat), vals, cmd.text, cmd.line, cmd.file))

    # --- following (rule 5)
    def resolve_path(self, p, cmd_file):
        for pre in ("$GITHUB_WORKSPACE/", "${GITHUB_WORKSPACE}/", "${{ github.workspace }}/", "${{github.workspace}}/"):
            if p.startswith(pre):
                p = p[len(pre):]
                break
        base = ""
        m = ACTION_PATH_RE.match(p)
        if m:
            if not self.action_dir:
                return None, "GITHUB_ACTION_PATH outside a followed action"
            base, p = self.action_dir, m.group(1)
        else:
            m = DIRNAME_RE.match(p)
            if m:
                if cmd_file.endswith((".yml", ".yaml")):
                    return None, "the script directory of a workflow step cannot be resolved"
                base, p = posixpath.dirname(cmd_file), m.group(1)
        if re.search(r"[$`*?\[\]{}]", p):
            return None, "a path built at run time"
        if p.startswith("/"):
            return None, "a path outside the working tree"
        rel = posixpath.normpath(posixpath.join(base, p))
        if rel.startswith("..") or rel == ".":
            return None, "a path outside the working tree"
        if not (self.root / rel).is_file():
            return None, "no such file in the working tree (checked out at run time?)"
        return rel, ""

    def sniff(self, rel):
        ext = posixpath.splitext(rel)[1].lower()
        if ext == ".py":
            return "py"
        if ext in (".js", ".mjs", ".cjs"):
            return "js"
        if ext in (".sh", ".bash", ".zsh"):
            return "sh"
        try:
            first = self.read(rel).split("\n", 1)[0]
        except OSError:
            return None
        if first.startswith("#!"):
            if "python" in first:
                return "py"
            if "node" in first:
                return "js"
            if re.search(r"\b(?:ba|z|da|k)?sh\b", first):
                return "sh"
        return None

    def follow_script(self, rel, lang, depth, chain, local):
        if depth + 1 > MAX_DEPTH:
            self.nf(rel, "depth limit (%d) reached" % MAX_DEPTH)
            return
        if rel in chain:
            return
        self.add_followed(("script", rel))
        text = self.read(rel)
        if lang == "py":
            self.py_calls(text, 1, rel, depth + 1, chain + (rel,), local)
        elif lang == "js":
            self.text_calls(text, rel, 1, local)
        else:
            local.extend(self.run_shell(text, rel, 1, depth + 1, chain + (rel,)))

    def follow_path(self, p, lang, cmd, depth, chain, local):
        rel, why = self.resolve_path(p, cmd.file)
        if rel is None:
            self.nf(p, why)
            return
        lang = lang or self.sniff(rel)
        if lang is None:
            self.nf(p, "a repo file of another kind, not followed")
            return
        self.follow_script(rel, lang, depth, chain, local)

    def follow(self, cmd, local, depth, chain):
        vals = [t.val for t in cmd.words]
        h = vals[0]
        b = posixpath.basename(h)
        n = len(vals)
        if h in ("source", "."):
            return
        if h == "eval" or h in ("just", "task") or (h in ("npm", "pnpm", "yarn") and vals[1:2] in (["run"], ["run-script"])) \
                or (h == "go" and vals[1:2] == ["run"]) or (h == "docker" and vals[1:2] in (["run"], ["exec"])):
            self.nf(" ".join(vals[:3]), "%s is not followed" % h)
            return
        if b in ("make", "gmake") or h in ("$(MAKE)", "${MAKE}"):
            self.follow_make(vals, cmd, depth, chain, local)
            return
        if b in SHELLS:
            i, script = 1, None
            while i < n:
                v = vals[i]
                if v == "-c" or (v.startswith("-") and not v.startswith("--") and "c" in v[1:]):
                    if i + 1 < n and "$" in vals[i + 1]:
                        self.nf(" ".join(vals[:3]), "a shell command string built at run time")
                    return
                if v.startswith("-"):
                    i += 2 if re.fullmatch(r"-[A-Za-z]*o", v) else 1
                    continue
                script = v
                break
            if script is None:
                if cmd.pipe or "-s" in vals:
                    self.nf(h, "a script piped into a shell")
                return
            self.follow_path(script, "sh", cmd, depth, chain, local)
            return
        if PY_RE.match(h):
            i, script = 1, None
            while i < n:
                v = vals[i]
                if v == "-c" and i + 1 < n:
                    self.py_calls(vals[i + 1], cmd.words[i + 1].line, cmd.file, depth, chain, local)
                    return
                if v == "-m":
                    self.nf(" ".join(vals[:3]), "python -m: the module path depends on PYTHONPATH")
                    return
                if v == "-":
                    return
                if v in ("-W", "-X", "-Q"):
                    i += 2
                    continue
                if v.startswith("-"):
                    i += 1
                    continue
                script = v
                break
            if script:
                self.follow_path(script, "py", cmd, depth, chain, local)
            return
        if b in ("node", "nodejs"):
            i, script = 1, None
            while i < n:
                v = vals[i]
                if v in ("-e", "-p", "--eval", "--print"):
                    return
                if v in ("-r", "--require"):
                    i += 2
                    continue
                if v.startswith("-"):
                    i += 1
                    continue
                script = v
                break
            if script:
                self.follow_path(script, "js", cmd, depth, chain, local)
            return
        if "/" in h and not h.startswith("-"):
            self.follow_path(h, None, cmd, depth, chain, local)

    # --- make
    def parse_make(self, mrel):
        if mrel in self._make:
            return self._make[mrel]
        rules, patterns, first, include, cur = {}, [], None, False, []
        for ln, line in enumerate(self.read(mrel).split("\n"), 1):
            if line.startswith("\t"):
                for t in cur:
                    rules[t]["lines"][ln] = line[1:]
                continue
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"-?(?:s?include)\b", s):
                include = True
                cur = []
                continue
            m = re.match(r"^([^\s:=#][^:=]*?)\s*:(?!=)\s*([^#]*)$", line)
            if not m:
                cur = []
                continue
            head, rest = m.group(1).split(), m.group(2)
            recipe = None
            if ";" in rest:
                rest, recipe = rest.split(";", 1)
            prereqs = [p for p in rest.replace("|", " ").split() if p]
            cur = []
            for t in head:
                if "%" in t:
                    patterns.append(t)
                    continue
                r = rules.setdefault(t, {"prereqs": [], "lines": {}})
                r["prereqs"].extend(prereqs)
                if first is None and not t.startswith("."):
                    first = t
                cur.append(t)
                if recipe is not None:
                    r["lines"][ln] = recipe
        self._make[mrel] = (rules, patterns, first, include)
        return self._make[mrel]

    def follow_make(self, vals, cmd, depth, chain, local):
        d, mfile, targets, i = ".", None, [], 1
        while i < len(vals):
            v = vals[i]
            if v in ("-C", "--directory") and i + 1 < len(vals):
                d = vals[i + 1]
                i += 1
            elif v.startswith("--directory="):
                d = v.split("=", 1)[1]
            elif v in ("-f", "--file") and i + 1 < len(vals):
                mfile = vals[i + 1]
                i += 1
            elif v.startswith("--file="):
                mfile = v.split("=", 1)[1]
            elif v == "-j" and i + 1 < len(vals) and vals[i + 1].isdigit():
                i += 1
            elif v.startswith("-") or "=" in v:
                pass
            else:
                targets.append(v)
            i += 1
        ref = " ".join(vals[:4])
        if re.search(r"[$`*?\[\]{}]", d + (mfile or "")):
            self.nf(ref, "a make directory or file built at run time")
            return
        cands = [mfile] if mfile else ["Makefile", "makefile", "GNUmakefile"]
        mrel = next((posixpath.normpath(posixpath.join(d, c)) for c in cands
                     if not posixpath.normpath(posixpath.join(d, c)).startswith("..")
                     and (self.root / posixpath.normpath(posixpath.join(d, c))).is_file()), None)
        if mrel is None:
            self.nf(ref, "no Makefile in the working tree")
            return
        if depth + 1 > MAX_DEPTH:
            self.nf(ref, "depth limit (%d) reached" % MAX_DEPTH)
            return
        if mrel in chain:
            return
        rules, patterns, first, include = self.parse_make(mrel)
        self.add_followed(("script", mrel))
        if include:
            self.nf(mrel, "a Makefile that includes other files")
        order, seen = [], set()

        def visit(t, top):
            if t in seen:
                return
            seen.add(t)
            r = rules.get(t)
            if r is None:
                if any(fnmatch.fnmatchcase(t, p.replace("%", "*")) for p in patterns):
                    self.nf("%s %s" % (mrel, t), "a pattern rule")
                elif top:
                    self.nf("%s %s" % (mrel, t), "no rule for the target")
                return
            for p in r["prereqs"]:
                visit(p, False)
            order.append(t)

        for t in targets or ([first] if first else []):
            visit(t, True)
        for t in order:
            lines = rules[t]["lines"]
            if not lines:
                continue
            texts = []
            for k in range(1, max(lines) + 1):
                s = re.sub(r"^[@+\-\s]+", "", lines.get(k, "")).replace("$$", "$") if k in lines else ""
                if s and re.match(r"\$[({](?!MAKE[)}])\w+[)}]", s):
                    self.nf("%s %s" % (mrel, t), "a recipe that runs a script through a make variable")
                    s = ""
                texts.append(s)
            local.extend(self.run_shell("\n".join(texts), mrel, 1, depth + 1, chain + (mrel,)))

    # --- Python
    def py_calls(self, src, base, file, depth, chain, local, lang="py"):
        found, seq = [], [0]

        def add(line, call):
            seq[0] += 1
            found.append((line, seq[0], call))

        def gcall(words, lineno):
            kind = TRIGGERS.get(("word", words[0]))
            if kind is None:
                return
            line = base + lineno - 1
            add(line, self.mk(kind, Site(("word", words[0]), tuple(words), None, None, {}, " ".join(words)), line, file, words[0]))
            self.effects(words)

        for ln, line in enumerate(src.split("\n")):
            for (typ, pat), kind in TRIGGERS.items():
                if typ == "text" and re.search(pat, line, re.I):
                    add(base + ln, self.text_call(kind, ("text", pat), (), line, base + ln, file))
        tree = None
        if lang == "py":
            try:
                tree = ast.parse(src)
            except (SyntaxError, ValueError):
                self.nf("%s:%d" % (file, base), "python source that cannot be parsed")
                if "gcloud" in src:
                    c = self.mk(TRIGGERS.get(("word", "gcloud"), "gcloud"),
                                Site(("word", "gcloud"), ("gcloud",), None, None, {}, "gcloud"), base, file, "gcloud")
                    add(base, c._replace(classified=False, why="python text that cannot be parsed names gcloud"))
        if tree is not None:
            wrappers, defs = {}, set()
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.args.vararg is not None:
                    va = fn.args.vararg.arg
                    for sub in ast.walk(fn):
                        el = _argv(sub)
                        if el and _is_gcloud(el[0]):
                            for j, e in enumerate(el):
                                if isinstance(e, ast.Starred) and isinstance(e.value, ast.Name) and e.value.id == va:
                                    wrappers[fn.name] = tuple(_pystr(x) for x in el[:j])
                                    defs.add(id(sub))
                                    break
            for node in ast.walk(tree):
                if id(node) in defs:
                    continue
                el = _argv(node)
                direct = bool(el) and _is_gcloud(el[0])
                if direct:
                    gcall([_pystr(x) for x in el], node.lineno)
                if isinstance(node, ast.Call):
                    nm = _callee(node)
                    if nm in wrappers and not direct:
                        gcall(list(wrappers[nm]) + [_pystr(a) for a in node.args], node.lineno)
                    if nm in PROC_NAMES:
                        for a in node.args[:1]:
                            s = _pyshell(a)
                            if s and s.startswith("gcloud "):
                                for c in self.run_shell(s, file, base + a.lineno - 1, depth, chain):
                                    add(c.line, c)
        found.sort(key=lambda t: (t[0], t[1]))
        local.extend(c for _l, _s, c in found)


def _analyse(root, workflow_path, config):
    a = _Analysis(root, workflow_path, config)
    a.run()
    return a


def calls(root, workflow_path, *, config=None):
    return _analyse(root, workflow_path, config).calls


def reach(root, workflow_path, *, config=None):
    a = _analyse(root, workflow_path, config)
    return Reach(a.followed, a.not_followed, a.logins, a.impersonated)
