"""Risk rules: turn one agent tool call into a tier plus a plain-English explanation.

Tiers (higher = riskier):
    SAFE     read-only, nothing to undo           -> auto-allow
    ROUTINE  changes inside your repo, git can undo -> auto-allow (configurable)
    UNKNOWN  we don't recognise it                 -> leave it to the agent's normal prompt
    RISKY    hard to undo, leaves the repo, secrets -> ask, with a readable card

The rules are deliberately conservative: when unsure, return UNKNOWN, never SAFE.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

SAFE, ROUTINE, UNKNOWN, RISKY = 0, 1, 2, 3
MAX_COMMAND_CHARS = 20_000
_TRACKED_LOOKUPS = 8        # per-path `git ls-files` calls before switching to one full listing
_GLOB_CHECK_LIMIT = 20_000  # glob matches checked for secrets; past this, assume one is in there
_BRACE_LIMIT = 256          # brace-expansion results checked; past this, assume one is a secret
_WALK_LIMIT = 50_000        # files looked at before a recursive search counts as "too big to check"
_WALK_SECONDS = 2.0
TIER_NAMES = {SAFE: "safe", ROUTINE: "routine", UNKNOWN: "unknown", RISKY: "risky"}
_WINDOWS = os.sep == "\\"


def slash(p: str) -> str:
    """Path with `/` separators, so one set of patterns matches on Windows too (where `\\` separates).
    Elsewhere `\\` is an ordinary filename character and is left alone."""
    return p.replace("\\", "/") if _WINDOWS else p


UNDO_READONLY = "nothing to undo (read-only)"
UNDO_GIT = "yes, git can restore it"
UNDO_NEWFILE = "yes, delete the new file"
UNDO_NO = "no"
UNDO_PARTIAL = "partly"


@dataclass
class Finding:
    tier: int
    what: str
    touches: str = ""
    undo: str = ""
    worst: str = ""


@dataclass
class Verdict:
    tier: int
    findings: list = field(default_factory=list)
    summary: str = ""          # short text of what was requested (command or file)
    files: list = field(default_factory=list)  # files this call writes

    @property
    def top(self) -> Finding:
        return max(self.findings, key=lambda f: f.tier) if self.findings else Finding(UNKNOWN, "unrecognised action")


@dataclass
class Context:
    root: str                   # repo root (or cwd when not in git)
    in_git: bool
    tests_tier: int = ROUTINE
    base: str = ""              # directory relative paths resolve against (follows `cd` inside the repo)
    _tracked_cache: dict = field(default_factory=dict)
    _tracked_set: "set | None" = None

    @classmethod
    def from_cwd(cls, cwd: str, tests_tier: int = ROUTINE) -> "Context":
        root, in_git = cwd, False
        try:
            out = subprocess.run(["git", "-C", cwd, "rev-parse", "--show-toplevel"],
                                 capture_output=True, text=True, timeout=3)
            if out.returncode == 0 and out.stdout.strip():
                root, in_git = out.stdout.strip(), True
        except (OSError, subprocess.SubprocessError):
            pass
        return cls(root=os.path.realpath(root), in_git=in_git, tests_tier=tests_tier)

    def abspath(self, p: str) -> str:
        p = os.path.expanduser(p)
        if not os.path.isabs(p):
            p = os.path.join(self.base or self.root, p)
        return os.path.realpath(p)

    def inside(self, p: str) -> bool:
        a = self.abspath(p)
        try:
            return os.path.commonpath([a, self.root]) == self.root
        except ValueError:
            return False

    def rel(self, p: str) -> str:
        a = self.abspath(p)
        return os.path.relpath(a, self.root) if self.inside(p) else a

    def tracked(self, p: str) -> bool:
        if not self.in_git:
            return False
        a = self.abspath(p)
        if a not in self._tracked_cache:
            if len(self._tracked_cache) >= _TRACKED_LOOKUPS and not re.search(r"[*?\[]", a):
                # Many paths in one command (`rm f1 … f3000`): one `git ls-files` beats thousands of them.
                self._tracked_cache[a] = a in self._all_tracked()
            else:
                try:
                    out = subprocess.run(["git", "-C", self.root, "ls-files", "--error-unmatch", a],
                                         capture_output=True, text=True, timeout=3)
                    self._tracked_cache[a] = out.returncode == 0
                except (OSError, subprocess.SubprocessError):
                    self._tracked_cache[a] = False
        return self._tracked_cache[a]

    def _all_tracked(self) -> set:
        """Every tracked file and every folder holding one, as absolute paths."""
        if self._tracked_set is None:
            self._tracked_set = set()
            try:
                out = subprocess.run(["git", "-C", self.root, "ls-files", "-z"], capture_output=True, timeout=10)
                names = out.stdout.decode("utf-8", "surrogateescape").split("\0") if out.returncode == 0 else []
            except (OSError, subprocess.SubprocessError):
                names = []
            for n in filter(None, names):
                a = os.path.normpath(os.path.join(self.root, n))  # git prints `/`; Windows paths use `\\`
                while a != self.root and a not in self._tracked_set:
                    self._tracked_set.add(a)
                    a = os.path.dirname(a)
        return self._tracked_set


# ---------------------------------------------------------------- file rules

_ENV_TEMPLATE = re.compile(r"\.env\.(example|sample|template|dist|defaults)$", re.I)
_SENSITIVE_NAME = re.compile(
    r"(^|/)(\.env(\.[\w.-]+)?|\.envrc|id_rsa|id_ed25519|id_ecdsa|id_dsa|[^/]*\.pem|[^/]*\.key|[^/]*\.p12|"
    r"[^/]*\.pfx|\.npmrc|\.pypirc|\.netrc|\.git-credentials|credentials(\.json)?|"
    r"secrets?\.(ya?ml|json|toml)|kubeconfig|service[-_]account[^/]*\.json|"
    r"terraform\.tfstate(\.backup)?|[^/]*\.tfstate|\.docker/config\.json|\.dockercfg|\.kube/config|"
    r"client_secret[^/]*\.json|firebase-adminsdk[^/]*\.json|[^/]*\.(jks|keystore)|\.pgpass|\.my\.cnf|\.s3cfg|\.boto|"
    r"\.htpasswd|\.vault-token|\.terraformrc|terraform\.rc|(sec|pub)ring\.gpg|credentials\.yml\.enc|"
    r"\.[a-z_]*history|\.lesshst|environ)$", re.I)
# Private folders in your home directory: dot-folders (tokens, histories, app configs) and macOS keychains/cookies.
_HOME_PRIVATE = re.compile(r"^(\.[^/]+|Library/(Keychains|Cookies|Application Support|Containers|Group Containers))(/|$)")
_SENSITIVE_DIRS = ["~/.ssh", "~/.aws", "~/.kube", "~/.config/gcloud", "~/.azure", "~/.docker", "~/.gnupg"]

# (pattern, why it matters)
_HIGH_IMPACT = [
    # Build and task definitions: editing one and then running the (auto-allowed) build would run anything unasked.
    (re.compile(r"(^|/)(Makefile|GNUmakefile|makefile|[^/]+\.mk|justfile|Justfile|\.justfile|Taskfile(\.dist)?\.ya?ml|"
                r"Rakefile|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.properties|gradle/wrapper/[^/]+|"
                r"gradlew(\.bat)?|tox\.ini|noxfile\.py|\.cargo/config(\.toml)?|\.yarnrc(\.yml)?|pip\.conf|"
                r"CMakeLists\.txt|[^/]+\.cmake|BUILD(\.bazel)?|WORKSPACE(\.bazel)?|MODULE\.bazel|\.bazelrc|meson\.build|"
                r"pom\.xml|build\.xml|build\.sbt|mix\.exs|Taskfile|\.mise\.toml|mise\.toml|\.tool-versions|"
                r"[^/]+\.(csproj|fsproj|vbproj|props|targets)|Directory\.Build\.[^/]+|Directory\.Packages\.props|"
                r"nuget\.config|NuGet\.Config)$|(^|/)buildSrc/"),
     "defines commands your next build, test or task run executes"),
    # Tool configs that are code, or name plugins to load, for linters/formatters/bundlers that are auto-allowed.
    # (conftest.py and pytest.ini are left to the "tests" setting, like the tests themselves.)
    (re.compile(r"(^|/)([^/]+\.config\.(js|cjs|mjs|ts|cts|mts)|\.(eslintrc|prettierrc|babelrc|stylelintrc|mocharc|"
                r"lintstagedrc|swcrc)\.(js|cjs|mjs|ts)|\.pylintrc|pylintrc|mypy\.ini|\.mypy\.ini|\.flake8)$"),
     "is code (or loads plugins) that your linter, formatter or bundler runs"),
    (re.compile(r"(^|/)(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|"
                r"pyproject\.toml|poetry\.lock|uv\.lock|Pipfile(\.lock)?|setup\.py|setup\.cfg|go\.mod|go\.sum|"
                r"Cargo\.toml|Cargo\.lock|Gemfile(\.lock)?)$"),
     "changes which third-party code gets installed"),
    (re.compile(r"(^|/)(\.github/workflows/|\.circleci/|\.gitlab-ci\.yml$|Jenkinsfile$|azure-pipelines\.yml$)"),
     "CI pipelines often run with deploy keys and secrets"),
    (re.compile(r"(^|/)(Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|compose\.ya?ml)$|\.tf$|\.tfvars$|(^|/)(helm|k8s|kubernetes)/"),
     "changes how and where this gets deployed"),
    (re.compile(r"(^|/)(migrations?|alembic|db/migrate)/"), "changes your database structure"),
    (re.compile(r"(^|/)(CLAUDE\.md|AGENTS\.md|\.cursorrules|\.claude/|\.cursor/|\.github/copilot-instructions\.md)"),
     "changes the instructions your AI follows in every future session"),
    (re.compile(r"(^|/)\.git/"), "edits git's own internals"),
    (re.compile(r"(^|/)(\.husky/|\.githooks/|\.lefthook/|\.pre-commit-config\.ya?ml$|lefthook[^/]*\.ya?ml$)"),
     "git hooks run automatically on your next commit"),
    (re.compile(r"(^|/)build\.rs$"), "build scripts run automatically on every build"),
    (re.compile(r"(^|/)(node_modules|\.venv|venv|\.tox|site-packages)/"),
     "installed dependencies and their executables run as your tools"),
    (re.compile(r"(^|/)\.idrt\.json$"), "changes i-didnt-read-that's own safety settings"),
]


def sensitive_path(p: str) -> bool:
    if _ENV_TEMPLATE.search(p):
        return False
    exp = slash(os.path.expanduser(p))
    if _SENSITIVE_NAME.search(exp):
        return True
    for d in _SENSITIVE_DIRS:
        d = slash(os.path.expanduser(d))
        if exp == d or exp.startswith(d + "/"):
            return True
    return False


def expand_braces(token: str, limit: int = _BRACE_LIMIT) -> "list | None":
    """`.{env,x}` -> ['.env', '.x'] (comma form only; enough to see what the shell will open).
    None if it expands to more than `limit` words: then not every word can be checked."""
    todo, out = [token], []
    while todo:
        t = todo.pop()
        m = re.search(r"\{([^{}]*,[^{}]*)\}", t)
        if not m:
            out.append(t)
        else:
            todo += [t[:m.start()] + part + t[m.end():] for part in m.group(1).split(",")]
        if len(out) + len(todo) > limit:
            return None
    return out[::-1]


def home_private(p: str) -> bool:
    home = os.path.realpath(os.path.expanduser("~"))
    a = os.path.realpath(os.path.expanduser(p))
    if not a.startswith(home + os.sep):
        return False
    return bool(_HOME_PRIVATE.match(slash(os.path.relpath(a, home))))


def secret_hits(paths, ctx: "Context") -> list:
    """Paths (as typed) that point at a secret: by name, through a symlink, via a glob like `.en*` or braces like
    `.{env,x}`, or anything in a private folder of your home directory (outside this repo)."""
    home = os.path.realpath(os.path.expanduser("~"))

    def secret(c):  # resolves each path once: a glob can hand us thousands
        if sensitive_path(c):
            return True
        a = ctx.abspath(c)
        if sensitive_path(a):
            return True
        return a.startswith(home + os.sep) and bool(_HOME_PRIVATE.match(slash(os.path.relpath(a, home)))) and \
            os.path.commonpath([a, ctx.root]) != ctx.root

    hits, seen = [], set()
    for p in paths:
        if not p or p.startswith("-") or p in seen:
            continue
        seen.add(p)
        words = expand_braces(p)
        if words is None or any(secret(w) or _glob_has_secret(w, ctx, secret) for w in words):
            hits.append(p)
    return hits


def _glob_has_secret(word: str, ctx: "Context", secret) -> bool:
    """Checks every match, not a sample: a secret can be match #1442 of `cat *`. Too many matches counts as a hit."""
    if not any(ch in word for ch in "*?["):
        return False
    exp = os.path.expanduser(word)
    pat = exp if os.path.isabs(exp) else os.path.join(ctx.base or ctx.root, exp)
    try:
        for i, c in enumerate(glob.iglob(pat)):
            if i >= _GLOB_CHECK_LIMIT or secret(c):
                return True
    except (OSError, re.error):
        pass
    return False


def high_impact_reason(rel_path: str) -> str | None:
    rel_path = slash(rel_path)
    for pat, why in _HIGH_IMPACT:
        if pat.search(rel_path):
            return why
    return None


_TEST_DIR = re.compile(r"(^|/)(tests?|specs?|fixtures?|testdata|__fixtures__)/")


def committed_fixture(path: str, ctx: Context) -> bool:
    """A secrets-looking file that git tracks under a test folder (`tests/fixtures/server.pem`): test data that
    everyone with the repo already has. A tracked symlink to a real key resolves outside the folder, so it's not."""
    return ctx.inside(path) and bool(_TEST_DIR.search(slash(ctx.rel(path)))) and ctx.tracked(path)


def classify_read(path: str, ctx: Context) -> Finding:
    if path and secret_hits([path], ctx):
        if committed_fixture(path, ctx):
            return Finding(UNKNOWN, f"Reads a committed test file that looks like a secret: {ctx.rel(path)}")
        return Finding(RISKY, f"Reads a file that can hold secrets: {path}",
                       touches="your credentials or private settings",
                       undo="no, once read, the contents are in the AI's context",
                       worst="secrets get sent to your model provider and may end up in logs or code")
    return Finding(SAFE, f"Reads {path or 'files'}", undo=UNDO_READONLY)


def classify_write(path: str, ctx: Context, verb: str = "Edits") -> Finding:
    if not path:
        return Finding(UNKNOWN, f"{verb} a file")
    shown = ctx.rel(path)
    if secret_hits([path], ctx):
        return Finding(RISKY, f"{verb} a secrets file: {shown}", touches="your credentials",
                       undo=UNDO_PARTIAL, worst="leaked or broken credentials")
    if not ctx.inside(path):
        return Finding(RISKY, f"{verb} a file outside this repo: {shown}", touches="files git does not track here",
                       undo=UNDO_NO, worst="changes your machine or another project, with no history to roll back")
    why = high_impact_reason(shown)
    exists = os.path.exists(ctx.abspath(path))
    if ctx.tracked(path):
        undo = UNDO_GIT
    elif not exists:
        undo = UNDO_NEWFILE
    else:
        undo = "no, this file isn't in git, so there's no backup"
    if why:
        return Finding(RISKY, f"{verb} {shown}", touches=why, undo=undo,
                       worst="a small-looking edit here has a big blast radius")
    if undo.startswith("no"):
        return Finding(RISKY, f"{verb} {shown}", touches="an untracked file", undo=undo,
                       worst="you lose the old contents for good")
    return Finding(ROUTINE, f"{verb} {shown}", touches="this repo", undo=undo)


# ------------------------------------------------------------- bash rules

_SEPARATORS = {";", "&&", "||", "|", "&", "|&"}
_REDIRECT_OUT = {">", ">>", ">|", "&>", "&>>"}
_READONLY_CMDS = {
    "ls", "pwd", "cat", "head", "tail", "wc", "echo", "printf", "which", "whoami", "date", "tree", "file",
    "stat", "du", "df", "grep", "egrep", "fgrep", "rg", "ag", "diff", "sort", "uniq", "cut", "tr", "less",
    "more", "basename", "dirname", "realpath", "readlink", "uname", "true", "false", "test", "[", "type",
    "nl", "column", "cmp", "comm", "md5sum", "sha256sum", "shasum", "hostname", "id", "jq", "yq", "od", "hexdump",
}
# Show a file's name, size or type, never its contents: fine to point at a secrets file in the repo.
_METADATA_ONLY = {"ls", "wc", "file", "stat", "du", "df", "test", "["}
_NETWORK_CMDS = {"curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "telnet", "ftp", "http",
                 "https", "xh", "aria2c"}
_DANGER_CMDS = {
    "sudo": "runs as administrator (root)",
    "su": "switches to another user",
    "dd": "writes raw bytes to a disk or file",
    "mkfs": "formats a disk",
    "shutdown": "shuts the machine down",
    "reboot": "reboots the machine",
    "kill": "stops a running process",
    "pkill": "stops running processes by name",
    "killall": "stops running processes by name",
    "chmod": "changes file permissions",
    "chown": "changes file owners",
    "crontab": "changes scheduled jobs on your machine",
    "eval": "runs a string as code",
}
_SHELLS = {"sh", "bash", "zsh", "fish", "dash", "ksh"}
_INTERPRETERS = {"python", "python3", "node", "deno", "bun", "perl", "ruby", "php"}
_TEST_RUNNERS = {"pytest", "py.test", "jest", "vitest", "mocha", "rspec", "phpunit", "tox", "nox", "ava"}
_PKG_MANAGERS = {"npm", "pnpm", "yarn", "bun"}
_DEV_TOOLS = {"tsc", "eslint", "prettier", "vite", "webpack", "next", "rollup", "esbuild", "biome", "ruff",
              "black", "isort", "mypy", "pyright", "flake8", "pylint", "gofmt", "goimports", "golangci-lint",
              "rustfmt", "stylelint", "tsc-watch", "turbo", "nx"}

_GIT_SAFE = {"status", "diff", "log", "show", "blame", "rev-parse", "ls-files", "describe", "shortlog",
             "grep", "reflog", "cat-file", "ls-tree", "whatchanged", "version", "help"}
_GIT_ROUTINE = {"add", "commit", "mv", "stash", "switch", "cherry-pick", "merge", "fetch", "tag", "init",
                "worktree", "apply", "notes"}


def _risky(what, touches="", undo=UNDO_NO, worst=""):
    return Finding(RISKY, what, touches, undo, worst)


def _cmdtext(argv):
    return " ".join(shlex.quote(a) for a in argv)


def _heredoc_word(cmd: str, i: int) -> "str | None":
    """The delimiter after the `<<` or `<<-` at cmd[i], as bash reads it: the whole word with quotes and
    backslashes removed, so `E"OF"`, `'EOF'` and `\\EOF` all end at a line reading EOF."""
    j = i + (3 if cmd.startswith("<<-", i) else 2)
    while j < len(cmd) and cmd[j] in " \t":
        j += 1
    word, quote = [], None
    while j < len(cmd):
        c = cmd[j]
        if quote:
            if c == quote:
                quote = None
            else:
                word.append(c)
        elif c in "'\"":
            quote = c
        elif c == "\\" and j + 1 < len(cmd):
            word.append(cmd[j + 1])
            j += 1
        elif c in " \t\n;|&<>()":
            break
        else:
            word.append(c)
        j += 1
    return "".join(word) or None


def strip_heredocs(cmd: str) -> str:
    """The command as one line, the way the shell reads it: unquoted newlines become `;`, comments and heredoc
    bodies (`cat > f <<'EOF' ... EOF`, file contents, not commands) are dropped, `\\`-newline joins lines.
    Quotes are respected throughout: a newline or `#` inside quotes is text, and `echo '<<EOF'` is no heredoc.
    That matters: a newline wrongly turned into `;` can hide a command, and so can a comment that runs on."""
    out, quote, pending, i, n, word_start = [], None, [], 0, len(cmd), True
    while i < n:
        c = cmd[i]
        if quote == "'":
            quote = None if c == "'" else quote
        elif quote == '"':
            if c == "\\" and i + 1 < n:
                out.append(cmd[i:i + 2])
                i += 2
                continue
            quote = None if c == '"' else quote
        elif c == "\\" and i + 1 < n:
            if cmd[i + 1] != "\n":
                out.append(cmd[i:i + 2])
            i += 2
            word_start = False
            continue
        elif c in "'\"":
            quote, word_start = c, False
        elif c == "#" and word_start:
            j = cmd.find("\n", i)  # a comment runs to the end of its line, no further
            i = n if j < 0 else j
            continue
        elif c == "\n":
            out.append(" ; ")
            i += 1
            for delim in pending:  # heredoc bodies start on the next line; skip through each closing line
                start, closed = i, False
                while i < n:
                    j = cmd.find("\n", i)
                    line, i = cmd[i:n if j < 0 else j], n if j < 0 else j + 1
                    if line.strip() == delim:  # looser than bash, so a body never ends later than bash's
                        closed = True
                        break
                if not closed:  # never closed, or a delimiter misread: check the rest as commands, never hide it
                    i = start
                    break
            pending, word_start = [], True
            continue
        else:
            if c == "<" and cmd.startswith("<<", i) and not cmd.startswith("<<<", i) and (i == 0 or cmd[i - 1] != "<"):
                delim = _heredoc_word(cmd, i)
                if delim:
                    pending.append(delim)
            word_start = c in " \t;|&()<>"
        out.append(c)
        i += 1
    return "".join(out)


def tokenize(cmd: str):
    """Split a shell command into segments. Returns (segments, notes) or raises ValueError."""
    lex = shlex.shlex(strip_heredocs(cmd), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""  # strip_heredocs already dropped comments; shlex would also cut words like `a#b`
    tokens = list(lex)
    segments, cur, piped_into, redirects, inputs, heredoc = [], [], False, [], [], False
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t in _SEPARATORS:
            if cur or redirects or inputs:
                segments.append({"argv": cur, "piped_into": piped_into, "redirects": redirects, "inputs": inputs,
                                 "heredoc": heredoc})
            piped_into = t in ("|", "|&")
            cur, redirects, inputs, heredoc = [], [], [], False
        elif t in _REDIRECT_OUT:
            if i + 1 < len(tokens):
                redirects.append(tokens[i + 1])
                i += 1
        elif t == "<":
            if i + 1 < len(tokens):
                inputs.append(tokens[i + 1])
                i += 1
        elif t in (">&", "<<", "<<<", "(", ")", "<&", "<<-"):
            heredoc |= t in ("<<", "<<<", "<<-")  # text on stdin: for an interpreter, that's code
            if t in (">&", "<<", "<<<", "<&", "<<-") and i + 1 < len(tokens):
                i += 1  # skip the operand
        else:
            cur.append(t)
        i += 1
    if cur or redirects or inputs:
        segments.append({"argv": cur, "piped_into": piped_into, "redirects": redirects, "inputs": inputs,
                         "heredoc": heredoc})
    return segments


def classify_bash(cmd: str, ctx: Context, depth: int = 0) -> list:
    cmd = (cmd or "").strip()
    if not cmd:
        return [Finding(UNKNOWN, "empty command")]
    if len(cmd) > MAX_COMMAND_CHARS:
        return [Finding(UNKNOWN, f"command is too long to check ({len(cmd):,} characters)")]
    findings = []
    if re.search(r"[<>]\(", cmd):
        findings.append(Finding(UNKNOWN, "uses process substitution <(...) / >(...), which can run anything"))
    if re.search(r"\$[A-Za-z_{'\"@*#?!$0-9]", cmd):
        findings.append(Finding(UNKNOWN, "uses a variable or $'...' quoting, so the real paths can't be checked"))
    if "$(" in cmd or "`" in cmd:
        findings.append(Finding(UNKNOWN, "contains a hidden sub-command ($(...) or backticks)"))
    try:
        segments = tokenize(strip_heredocs(cmd))
    except ValueError:
        return [Finding(UNKNOWN, "couldn't parse this command")]
    saved_base = ctx.base
    try:
        return _classify_segments(segments, ctx, depth, findings)
    finally:
        ctx.base = saved_base


def _classify_segments(segments, ctx: Context, depth: int, findings: list) -> list:
    prev_network = None
    for seg in segments:
        for target in seg["redirects"]:
            if target in ("/dev/null", "/dev/stdout", "/dev/stderr") or target.isdigit():
                continue
            findings.append(classify_write(target, ctx, verb="Writes to"))
        for src in seg.get("inputs", []):
            if secret_hits([src], ctx):
                findings.append(classify_read(src, ctx))
        if not seg["argv"]:
            continue
        argv = _unwrap(seg["argv"])
        name = os.path.basename(argv[0]) if argv else ""
        if name in ("cd", "pushd", "popd"):
            target = next((a for a in argv[1:] if not a.startswith("-")), None)
            if name != "popd" and target and not re.search(r"[$`~*?]", target) and ctx.inside(target) \
                    and os.path.isdir(ctx.abspath(target)):
                ctx.base = ctx.abspath(target)
                findings.append(Finding(SAFE, f"Changes directory to {ctx.rel(target)}", undo=UNDO_READONLY))
            else:
                findings.append(Finding(UNKNOWN, "changes directory somewhere this check can't follow"))
                ctx.base = "/nonexistent-idrt-base"  # later relative paths: treat as outside the repo
            prev_network = None
            continue
        if seg["piped_into"] and prev_network and (name in _SHELLS or name in _INTERPRETERS or name == "sudo"):
            # `curl ... | sh` -> one clear finding instead of two vague ones
            findings = [f for f in findings if f is not prev_network]
            findings.insert(0, _risky(f"Downloads a script from the internet and runs it with `{name}`",
                                      touches="your whole machine, not just this repo", undo=UNDO_NO,
                                      worst="you run a stranger's code as yourself"))
            prev_network = None
            continue
        if seg.get("heredoc") and (name in _SHELLS or name in _INTERPRETERS) and \
                not any(not a.startswith("-") for a in argv[1:]):
            # `python3 - <<'EOF'`: the same as `python3 -c`, the code just arrives on stdin
            findings.append(_risky(f"Runs inline {name} code from a heredoc (`{_cmdtext(argv)} <<…`)",
                                   touches="anything the code touches",
                                   worst="inline code can read, delete or upload anything you can"))
            prev_network = None
            continue
        seg_findings = classify_simple(seg["argv"], ctx, seg["piped_into"], depth)
        findings.extend(seg_findings)
        prev_network = seg_findings[0] if name in _NETWORK_CMDS else None
    return findings or [Finding(UNKNOWN, "unrecognised command")]


def _unwrap(argv):
    """Drop env assignments and harmless wrappers like `time` or `timeout 30`."""
    argv = list(argv)
    while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
        argv.pop(0)
    while argv and os.path.basename(argv[0]) in ("time", "nice", "nohup", "command", "builtin", "exec", "timeout", "env"):
        name = os.path.basename(argv.pop(0))
        while argv and argv[0].startswith("-"):
            argv.pop(0)
        if name == "timeout" and argv:
            argv.pop(0)  # duration
        while name == "env" and argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
    return argv


_HOOK_SKIP_VARS = {"IDRT_SKIP", "HUSKY", "SKIP", "LEFTHOOK", "PRE_COMMIT", "GIT_HOOKS"}
_ENV_DUMP = _risky("Prints all your environment variables", touches="API keys and tokens in your environment",
                   undo="no, once printed they're in the AI's context",
                   worst="secrets get sent to your model provider and may end up in logs or code")


_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Variables that only change formatting, locale or logging. Any other variable set in front of a command can change
# what it runs (GIT_EXTERNAL_DIFF, GIT_CONFIG_*, LD_PRELOAD, PAGER, RIPGREP_CONFIG_PATH, ...), so a command that would
# be auto-allowed goes to the normal prompt instead.
_HARMLESS_ENV = re.compile(r"^(LANG|LANGUAGE|LC_[A-Z]+|TZ|NO_COLOR|FORCE_COLOR|CLICOLOR|TERM|COLUMNS|LINES|CI|"
                           r"PYTHONUNBUFFERED|PYTHONDONTWRITEBYTECODE|PYTHONHASHSEED|NODE_ENV|RUST_BACKTRACE|RUST_LOG)$")
_HARMLESS_VALUES = {"GIT_PAGER": {"cat", ""}, "PAGER": {"cat", ""}, "GIT_TERMINAL_PROMPT": {"0"},
                    "GIT_EDITOR": {"true", ":"}, "EDITOR": {"true", ":"}}
_REPO_PATH_ENV = {"PYTHONPATH", "NODE_PATH"}  # fine when every entry is inside the repo: tests run that code anyway
# Make git or the dynamic loader run another program: never auto-allowed, and worth a card.
_CODE_ENV = re.compile(r"^(GIT_EXTERNAL_DIFF|GIT_CONFIG_(PARAMETERS|COUNT|KEY_\d+|VALUE_\d+|GLOBAL|SYSTEM)|GIT_SSH|"
                       r"GIT_SSH_COMMAND|GIT_ASKPASS|GIT_EXEC_PATH|GIT_PROXY_COMMAND|GIT_PAGER|GIT_EDITOR|GIT_SEQUENCE_EDITOR|"
                       r"LD_[A-Z_]+|DYLD_[A-Z_]+)$")


def _prefix_vars(argv) -> dict:
    """Variables set for this one command: `A=1 cmd`, `env A=1 cmd`, `time A=1 cmd` and the like."""
    found, i = {}, 0
    argv = list(argv)
    while i < len(argv):
        a = argv[i]
        if _ASSIGN.match(a):
            k, _, v = a.partition("=")
            found[k] = v
        elif os.path.basename(a) in ("env", "time", "nice", "nohup", "command", "builtin", "exec", "timeout") or \
                (a.startswith("-") and i > 0):
            pass
        else:
            break
        i += 1
    return found


def _env_ok(name: str, value: str, ctx: Context) -> bool:
    if _HARMLESS_ENV.match(name) or value in _HARMLESS_VALUES.get(name, ()):
        return True
    if name in _REPO_PATH_ENV:
        return bool(value) and "$" not in value and all(p and ctx.inside(p) for p in value.split(os.pathsep))
    return False


def _opt_value(args, short, long):
    """Value of `-o X`, `-oX`, `--output=X` or `--output X` (last one wins), else None."""
    val = None
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else None
        if long and a == long:
            val = nxt
        elif long and a.startswith(long + "="):
            val = a.split("=", 1)[1]
        elif short and a == short:
            val = nxt
        elif short and a.startswith(short) and not a.startswith("--") and len(a) > 2:
            val = a[2:]
    return val


def _runs_a_program(name, args) -> "str | None":
    """Allow-listed commands with an option that runs another program."""
    opts = {"rg": ("--pre", "--hostname-bin"), "ag": ("--pager",), "sort": ("--compress-program",),
            "less": ("--lesskey-src",)}
    for o in opts.get(name, ()):
        if any(a == o or a.startswith(o + "=") for a in args):
            return o
    if name in ("less", "more") and any(a.startswith("+") for a in args):
        return "+command"  # `less '+!cmd'` runs a shell command when it starts
    return None


def _output_file(name, args) -> "str | None":
    """Allow-listed commands that write a file: `sort -o F`, `uniq IN OUT`, `tree -o F`, `less -o F`, `yq -i … F`."""
    if name == "yq" and any(a in ("-i", "--inplace") or re.fullmatch(r"-[A-Za-z]*i[A-Za-z]*", a) for a in args):
        pos = [a for a in args if not a.startswith("-") and a not in ("e", "eval", "ea", "eval-all")]
        return pos[-1] if len(pos) > 1 else "files"  # the last word is the file; the first is the expression
    if name == "sort":
        return _opt_value(args, "-o", "--output")
    if name == "tree":
        return _opt_value(args, "-o", None)
    if name == "less":
        return _opt_value(args, "-o", "--log-file") or _opt_value(args, "-O", "--LOG-FILE")
    if name == "uniq":
        pos, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in ("-f", "-s", "-w"):
                skip = True
            elif not a.startswith("-") or a == "-":
                pos.append(a)
        return pos[1] if len(pos) > 1 and pos[1] != "-" else None
    return None


def _changes_system(name, args) -> bool:
    """`date 0101…`/`date -s` set the clock, `hostname NAME` renames the machine, `file -C` writes a magic file."""
    pos = [a for a in args if not a.startswith("-")]
    if name == "date":
        return any(a in ("-s", "--set") or a.startswith("--set=") for a in args) or \
            any(not a.startswith("+") for a in pos if a not in _opt_values(args, ("-r", "-d", "-f", "-I", "-u", "-j")))
    if name == "hostname":
        return bool(pos)
    if name == "file":
        return "-C" in args or "--compile" in args
    return False


def _opt_values(args, opts) -> set:
    return {args[i + 1] for i, a in enumerate(args[:-1]) if a in opts}


def classify_simple(argv, ctx: Context, piped_into: bool, depth: int) -> list:
    env = _prefix_vars(argv)
    if argv and os.path.basename(argv[0]) in ("export", "declare", "typeset", "readonly", "local"):
        env.update({a.partition("=")[0]: a.partition("=")[2] if "=" in a else "?" for a in argv[1:]
                    if not a.startswith("-")})  # `export GIT_EXTERNAL_DIFF=…` sets it for every command after
    loaders = sorted(k for k, v in env.items() if _CODE_ENV.match(k) and not _env_ok(k, v, ctx))
    if loaders:
        return [_risky(f"Sets {', '.join(loaders)}, which makes git or the system run another program: "
                       f"`{_cmdtext(argv)[:200]}`", touches="whatever that program does",
                       worst="a harmless-looking command runs code you never see")]
    findings = _classify_command(argv, ctx, piped_into, depth)
    odd = sorted(k for k, v in env.items() if not _env_ok(k, v, ctx))
    if odd:  # e.g. `RIPGREP_CONFIG_PATH=x rg …`: can't vouch for what the variable changes
        findings = [f if f.tier >= UNKNOWN else Finding(UNKNOWN, f"{f.what} (with {', '.join(odd)} set)")
                    for f in findings]
    return findings


def _classify_command(argv, ctx: Context, piped_into: bool, depth: int) -> list:
    assigned = {a.split("=", 1)[0] for a in argv if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a)}
    raw0 = os.path.basename(argv[0]) if argv else ""
    unwrapped = _unwrap(argv)
    if raw0 in ("env", "printenv") and not unwrapped:
        return [_ENV_DUMP]
    if raw0 in ("printenv",) or (raw0 in ("set", "declare", "typeset", "export", "compgen")
                                 and (len(argv) == 1 or any(a in ("-p", "-x", "-v") for a in argv[1:]))):
        return [_ENV_DUMP]
    argv = unwrapped
    if not argv:
        return [Finding(SAFE, "sets an environment variable", undo=UNDO_READONLY)]
    if os.path.basename(argv[0]) == "git" and argv[1:2] == ["commit"] and assigned & _HOOK_SKIP_VARS:
        return [_risky(f"Commits with the commit checks switched off ({', '.join(sorted(assigned & _HOOK_SKIP_VARS))})",
                       touches="your commit hooks, including i-didnt-read-that's commit check",
                       undo="partly, the commit can be reverted", worst="unreviewed code goes in with no checks")]
    name = os.path.basename(argv[0])
    args = argv[1:]
    text = _cmdtext(argv)

    if name in _SHELLS or name in _INTERPRETERS:
        return _classify_interpreter(name, args, ctx, piped_into, text)

    if name in _DANGER_CMDS:
        out = [_risky(f"`{text}` {_DANGER_CMDS[name]}", touches="your machine, not just this repo",
                      worst="hard-to-notice changes outside your project")]
        if name == "sudo" and args:
            out += classify_simple(args, ctx, piped_into, depth)
        return out

    if name in ("source", "."):
        target = args[0] if args else ""
        if target and ctx.inside(target):
            return [Finding(UNKNOWN, f"Runs `{ctx.rel(target)}` inside your shell (e.g. activating a virtualenv)")]
        return [_risky(f"Runs a script from outside this repo inside your shell: `{text}`",
                       touches="your shell session", worst="changes your environment or runs unknown code")]

    if name in _NETWORK_CMDS:
        return [_risky(f"Talks to the internet: `{text}`", touches="a remote server",
                       undo=UNDO_NO, worst="sends your data out, or pulls in code you haven't seen")]

    if name in ("rm", "rmdir", "shred", "unlink"):
        targets = [a for a in args if not a.startswith("-")]
        recursive = any(re.match(r"^-[a-zA-Z]*[rRf]", a) or a in ("--recursive", "--force") for a in args)
        outside = [t for t in targets if not ctx.inside(t)]
        untracked = [t for t in targets if ctx.inside(t) and not ctx.tracked(t)]
        undo = UNDO_NO if (recursive or outside or untracked or not ctx.in_git) else UNDO_GIT
        worst = "deletes more than you think (globs, wrong folder)" if recursive else "the file is gone"
        return [_risky(f"Deletes {', '.join(targets) or 'files'}" + (" (recursive/forced)" if recursive else ""),
                       touches="outside this repo" if outside else "files in this repo", undo=undo, worst=worst)]

    # From PATH, or the plugin's own bin/idrt that the slash commands call; a `./idrt` in the repo could be anything.
    if argv[0] == "idrt" or ctx.abspath(argv[0]) == _OWN_BIN:
        return [_classify_idrt(args, text)]

    if name == "find":
        if any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir") for a in args):
            return [_risky(f"`find` that deletes or runs commands: `{text}`", touches="every matching file",
                           worst="runs on far more files than expected")]
        written = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-fprint", "-fprint0", "-fprintf", "-fls")]
        if written:  # GNU find writes (and empties) these files
            return [classify_write(w, ctx, verb="Writes") for w in written]
        return [Finding(SAFE, "Searches for files", undo=UNDO_READONLY)]

    edit = _inplace(name, args) if name == "sed" else None
    if edit:
        files, scripts, from_file = edit
        if from_file or not all(_plain_sed(sc) for sc in scripts):
            return [Finding(UNKNOWN, f"`sed -i` with commands this check can't vouch for: `{text}`",
                            touches="sed's `e` and `w` commands run programs and write other files")]
        return [classify_write(f, ctx, verb="Rewrites") for f in files or ["files"]]

    if name in ("awk", "gawk", "mawk", "nawk"):
        program, files, i = None, [], 0
        while i < len(args):
            a = args[i]
            if a in ("-F", "-v", "--field-separator", "--assign"):
                i += 2
                continue
            if a.startswith(("-F", "-v", "--field-separator=", "--assign=")):
                pass
            elif a.startswith("-"):  # -f prog file, -i inplace, -l extension, -e source, --exec ...
                return [Finding(UNKNOWN, f"awk with options this check can't vouch for: `{text}`")]
            elif program is None:
                program = a
            else:
                files.append(a)
            i += 1
        if program and re.search(r"\bENVIRON\b", program):
            return [_ENV_DUMP]
        # Pipes (`print | "sh"`, `"cmd" | getline`), system(), and `print > "file"` run commands or write files.
        if program is None or re.search(r"\bsystem\b|\||\bgetline\b|\bprintf?\b[^;{}]*>|\bclose\b|\bfflush\b",
                                        program):
            return [Finding(UNKNOWN, f"awk program that runs commands or writes files: `{text}`")]
        secret = secret_hits(files, ctx)
        if secret:
            return [classify_read(secret[0], ctx)]
        return [Finding(SAFE, "Processes text with awk", undo=UNDO_READONLY)]

    if name == "xxd" and not any(a.startswith("-r") for a in args) and \
            len([a for a in args if not a.startswith("-")]) <= 1:
        name = "od"  # a hex dump; `xxd -r` or `xxd in out` writes a file
    if name == "jq" and any(re.search(r"(^|[^A-Za-z0-9_$.])env\b|\$ENV\b|\$__prog_args", a) for a in args
                            if not a.startswith("-")):
        return [_ENV_DUMP]  # `jq -n env` prints every environment variable, like printenv
    if name in _READONLY_CMDS or name in _SEARCH_CMDS:
        runs = _runs_a_program(name, args)
        if runs:
            return [_risky(f"`{name} {runs}` runs another program: `{text}`", touches="whatever that program does",
                           worst="if the agent wrote that program, it runs with no prompt")]
        out = _output_file(name, args)
        if out:
            return [classify_write(out, ctx, verb="Writes")]
        if _changes_system(name, args):
            return [Finding(UNKNOWN, f"`{text}` changes a system setting")]
        files = [a for a in args if not a.startswith("-")]
        # File details are fine for a secrets file in the repo; a private home folder's listing still isn't.
        secret = secret_hits([f for f in files if not ctx.inside(f)] if name in _METADATA_ONLY else files, ctx)
        if secret:
            return [classify_read(secret[0], ctx)]
        if name in _SEARCH_CMDS:
            searched = _recursive_search(name, args, ctx)
            if searched:
                return [searched]
        return [Finding(SAFE, f"Read-only: `{name}`", undo=UNDO_READONLY)]

    if name in ("mkdir", "touch"):
        return [classify_write(a, ctx, verb="Creates") for a in args if not a.startswith("-")] or \
               [Finding(ROUTINE, f"`{text}`", undo=UNDO_NEWFILE)]

    if name in ("cp", "mv", "ln"):
        paths = [a for a in args if not a.startswith("-")]
        leaked = secret_hits(paths[:-1], ctx) if len(paths) > 1 else []
        if leaked:
            return [_risky(f"Copies a secrets file somewhere else: `{text}`", touches="your credentials",
                           undo=UNDO_PARTIAL, worst="the secret ends up in a public folder, a commit or a log")]
        if paths:
            dest = paths[-1]
            f = classify_write(dest, ctx, verb="Copies/moves into" if name != "ln" else "Links")
            if name == "mv" and any(not ctx.inside(p) for p in paths[:-1]):
                f = _risky(f"Moves files from outside this repo: `{text}`", undo=UNDO_PARTIAL)
            return [f]

    if name == "git":
        return [_classify_git(args, text, ctx)]

    if name in _DEV_TOOLS:
        return [Finding(ROUTINE, f"Runs a local dev tool: `{text}`", touches="this repo",
                        undo="usually nothing to undo (formatters: git can restore)")]

    if name in _TEST_RUNNERS:
        return [Finding(ctx.tests_tier, f"Runs the tests: `{text}`", touches="runs your project's code",
                        undo=UNDO_READONLY if ctx.tests_tier == SAFE else "usually nothing to undo")]

    if name in _PKG_MANAGERS:
        return _classify_js_pm(name, args, ctx, text, depth)

    if name in ("pip", "pip3", "uv", "poetry", "pipx", "conda", "mamba"):
        return _classify_py_pm(name, args, text)

    if name in ("npx", "pnpx", "bunx", "uvx"):
        return [_classify_runner(name, args, ctx, text)]

    if name == "make":
        return [_classify_make(args, ctx, text, depth)]

    if name in ("cargo", "go", "dotnet", "mvn", "gradle", "gradlew", "./gradlew"):
        sub = args[0] if args else ""
        if sub == "test":
            return [Finding(ctx.tests_tier, f"Runs the tests: `{text}`", touches="runs your project's code",
                            undo="usually nothing to undo")]
        if name in ("cargo", "go") and sub in ("install", "get", "add"):
            return [_risky(f"Installs a package: `{text}`", touches="your dependencies",
                           worst="pulls in third-party code (or a made-up package name)")]
        if sub in ("vet", "fmt") or (name == "go" and sub == "build"):
            return [Finding(ROUTINE, f"Builds/checks the project: `{text}`", touches="build output",
                            undo="usually nothing to undo")]
        if sub in ("build", "check", "compile", "clippy"):
            # Cargo runs build.rs and proc macros, MSBuild runs <Exec>, Gradle runs buildSrc: project code, like tests.
            return [Finding(ctx.tests_tier, f"Builds the project, which runs its build code: `{text}`",
                            touches="runs your project's build scripts", undo="usually nothing to undo")]
        return [Finding(UNKNOWN, f"`{text}`")]

    if name in ("brew", "apt", "apt-get", "yum", "dnf", "pacman", "apk", "gem", "snap", "choco", "winget"):
        if args and args[0] in ("list", "info", "search", "show", "outdated"):
            return [Finding(SAFE, f"Looks up packages: `{text}`", undo=UNDO_READONLY)]
        return [_risky(f"System package change: `{text}`", touches="your whole machine",
                       worst="installs or removes software system-wide")]

    if name in ("terraform", "tofu", "pulumi", "cdk"):
        sub = args[0] if args else ""
        if sub in ("fmt", "validate", "version", "show", "output", "graph", "providers"):
            return [Finding(SAFE, f"Inspects infrastructure code: `{text}`", undo=UNDO_READONLY)]
        if sub in ("plan", "preview", "diff", "synth", "init"):
            return [Finding(ROUTINE, f"Plans infrastructure changes (no changes made): `{text}`",
                            touches="reads your cloud account", undo="nothing changes yet")]
        return [_risky(f"Changes real infrastructure: `{text}`", touches="your cloud account",
                       worst="deletes or replaces live resources")]

    if name in ("kubectl", "helm", "oc"):
        sub = args[0] if args else ""
        if sub in ("get", "describe", "logs", "top", "explain", "version", "api-resources", "list", "status",
                   "template", "lint", "diff"):
            return [Finding(SAFE, f"Reads cluster state: `{text}`", undo=UNDO_READONLY)]
        return [_risky(f"Changes a live cluster: `{text}`", touches="whatever cluster your kubeconfig points at",
                       worst="takes down or changes running services")]

    if name in ("aws", "gcloud", "az"):
        verbs = " ".join(args)
        if re.search(r"\b(describe|list|get|show|ls)[\w-]*\b", verbs) and not re.search(
                r"\b(delete|create|put|update|remove|rm|cp|mv|sync|deploy|set|attach|detach|run|start|stop|"
                r"terminate|invoke)[\w-]*\b", verbs):
            return [Finding(SAFE, f"Reads cloud resources: `{text}`", touches="your cloud account (read-only)",
                            undo=UNDO_READONLY)]
        return [_risky(f"Cloud command: `{text}`", touches="your cloud account",
                       worst="changes or deletes live resources, or costs money")]

    if name in ("docker", "podman"):
        sub = args[0] if args else ""
        if sub in ("ps", "images", "logs", "inspect", "version", "info", "stats"):
            return [Finding(SAFE, f"Reads container state: `{text}`", undo=UNDO_READONLY)]
        if sub in ("build", "compose", "run", "exec", "start", "stop", "pull"):
            return [Finding(UNKNOWN, f"`{text}`")]
        return [_risky(f"Container command: `{text}`", touches="images, containers or a registry",
                       worst="deletes containers/images or publishes an image")]

    return [Finding(UNKNOWN, f"`{text}`")]


_SEARCH_CMDS = {"grep", "egrep", "fgrep", "rg", "ag", "ack"}
_SKIP_DIRS = {".git", "node_modules"}  # a .env inside a dependency isn't yours
# Options that take a value, so the value isn't mistaken for the pattern or a path.
_SEARCH_VALUE_SHORT = {"grep": "ABCDdefm", "rg": "ABCEefgjMmrTt", "ag": "ABCGgmp", "ack": "ABCgm"}
_SEARCH_VALUE_LONG = {
    "--after-context", "--before-context", "--context", "--max-count", "--regexp", "--file", "--include", "--exclude",
    "--exclude-dir", "--exclude-from", "--binary-files", "--devices", "--directories", "--label", "--group-separator",
    "--glob", "--iglob", "--type", "--type-not", "--type-add", "--max-depth", "--depth", "--replace", "--encoding",
    "--engine", "--sort", "--sortr", "--max-columns", "--max-filesize", "--path-separator", "--pre", "--pre-glob",
    "--threads", "--colors", "--context-separator", "--ignore-file", "--file-search-regex", "--ignore", "--ignore-dir",
}


def _parse_search(name, args):
    """-> (pattern_given_by_option, flags, positional, unsure). `unsure`: an unknown --option might have eaten a value."""
    value_short = _SEARCH_VALUE_SHORT.get(name, _SEARCH_VALUE_SHORT["grep"])
    flags, positional, explicit, unsure, i = set(), [], False, False, 0
    while i < len(args):
        a = args[i]
        if a == "--":
            positional += args[i + 1:]
            break
        if a.startswith("--"):
            opt = a.split("=", 1)[0]
            flags.add(opt)
            explicit |= opt in ("--regexp", "--file") and name != "ag"
            if opt in _SEARCH_VALUE_LONG and "=" not in a:
                if opt == "--directories" and i + 1 < len(args):
                    flags.add("--directories=" + args[i + 1])
                i += 1
            elif "=" not in a:
                unsure = True
            elif opt == "--directories":
                flags.add(a)
        elif a.startswith("-") and len(a) > 1:
            for j, ch in enumerate(a[1:]):
                flags.add("-" + ch)
                if ch in value_short:
                    explicit |= ch in "ef" and name != "ag"
                    if ch == "d" and name == "grep":
                        flags.add("--directories=" + (a[j + 2:] or (args[i + 1] if i + 1 < len(args) else "")))
                    if j + 2 == len(a):
                        i += 1  # value is the next argument
                    break
        else:
            positional.append(a)
        i += 1
    return explicit, flags, positional, unsure


def _recursive_search(name, args, ctx: Context) -> "Finding | None":
    """`grep -r KEY .` prints matching lines from every file under a folder, `.env` included. Look at what's in
    there: a secrets file makes it risky, a tree too big to check goes to the normal prompt."""
    if name in ("egrep", "fgrep"):
        name = "grep"
    explicit, flags, positional, unsure = _parse_search(name, args)
    if name == "grep":
        if not flags & {"-r", "-R", "--recursive", "--dereference-recursive", "--directories=recurse"}:
            return None
        hidden, ignores = True, False
        follow = bool(flags & {"-R", "--dereference-recursive", "-S"})
    else:  # rg / ag / ack search recursively by default and skip hidden files unless told otherwise
        u = sum(a.count("u") for a in args if re.fullmatch(r"-[A-Za-z.]+", a))  # -u, -uu, -uuu
        hidden = name == "ack" or bool(flags & {"--hidden", "--unrestricted", "-."}) or u >= (2 if name == "rg" else 1)
        ignores = name != "ack" and not (u or flags & {"--no-ignore", "--no-ignore-vcs", "--unrestricted",
                                                         "--skip-vcs-ignores", "-U"})
        follow = bool(flags & {"-L", "--follow"} or (name == "ag" and "-f" in flags))
    paths = positional if explicit else positional[1:]
    roots = [p for p in paths if os.path.isdir(ctx.abspath(p))]
    if not paths or (unsure and not any(os.path.exists(ctx.abspath(p)) for p in paths)):
        roots.append(".")  # no path: searches the current folder
    for root in roots:
        found = _secret_in_tree(ctx.abspath(root), ctx, hidden, follow, ignores)
        if found is True:
            return Finding(UNKNOWN, f"Searches a folder too big to check for secrets files: `{name}` in {root}")
        if found:
            return Finding(RISKY, f"Searches every file under {ctx.rel(root)}, including {ctx.rel(found)}",
                           touches="your credentials or private settings",
                           undo="no, once read, matching lines are in the AI's context",
                           worst="secrets get sent to your model provider and may end up in logs or code")
    return None


def _grep_tool(path: str, ctx: Context) -> "Finding | None":
    """The agent's Grep tool in content mode prints matching lines, like `rg --hidden`: it reads dotfiles and
    skips gitignored ones. Only file names come back in the other modes, so those aren't checked."""
    top = ctx.abspath(path) if path else (ctx.base or ctx.root)
    if not os.path.isdir(top):
        return None
    committed = []  # test fixtures like tests/fixtures/server.pem: test data, so not a reason to block
    found = _secret_in_tree(top, ctx, hidden=True, follow=False, ignores=True, committed=committed)
    if found is True:
        return Finding(UNKNOWN, f"Searches a folder too big to check for secrets files: Grep in {ctx.rel(top)}")
    if found:
        return Finding(RISKY, f"Searches every file under {ctx.rel(top)}, including {ctx.rel(found)}",
                       touches="your credentials or private settings",
                       undo="no, once read, matching lines are in the AI's context",
                       worst="secrets get sent to your model provider and may end up in logs or code")
    if committed:
        return Finding(UNKNOWN, f"Searches a folder holding a committed secrets-like file: {ctx.rel(committed[0])}")
    return None


def _git_ignored(path: str, ctx: Context) -> bool:
    if not ctx.in_git:
        return False
    try:
        return subprocess.run(["git", "-C", ctx.root, "check-ignore", "-q", path], capture_output=True,
                              timeout=3).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _secret_in_tree(top: str, ctx: Context, hidden: bool, follow: bool, ignores: bool, committed=None):
    """First secrets file under `top` the search would read, True if there are too many files to check, None if
    it's clean. `follow`: the search follows symlinks; `ignores`: it skips gitignored files. With a `committed`
    list, files git tracks are collected there instead of counting as found."""
    if home_private(top) and not ctx.inside(top):
        return top
    deadline, seen, stack = time.monotonic() + _WALK_SECONDS, 0, [top]
    while stack:
        try:
            entries = list(os.scandir(stack.pop()))
        except OSError:
            continue
        for e in entries:
            seen += 1
            if seen > _WALK_LIMIT or (seen % 512 == 0 and time.monotonic() > deadline):
                return True
            if not hidden and e.name.startswith("."):
                continue
            try:
                link = e.is_symlink()
                if link and not follow:
                    continue
                if e.is_dir(follow_symlinks=False):
                    if e.name not in _SKIP_DIRS:
                        stack.append(e.path)
                    continue
            except OSError:
                continue
            if (sensitive_path(e.path) or (link and secret_hits([e.path], ctx))) and \
                    not (ignores and _git_ignored(e.path, ctx)):
                if committed is not None and not link and committed_fixture(e.path, ctx):
                    committed.append(e.path)
                    continue
                return e.path
    return None


def _local_bin(ctx: Context, pkg: str) -> bool:
    return os.path.exists(os.path.join(ctx.root, "node_modules", ".bin", pkg))


def _classify_runner(name, args, ctx: Context, text) -> Finding:
    """npx/pnpx/bunx: local binaries are just your dev tools; anything else gets downloaded and run."""
    flags = [a for a in args if a.startswith("-")]
    pkg = next((a for a in args if not a.startswith("-")), "")
    bare = re.sub(r"(?<=.)@[^/]*$", "", pkg)  # strip @version (keep @scope/)
    if name != "uvx" and bare and _local_bin(ctx, bare.split("/")[-1]) and "-p" not in flags and "--package" not in flags:
        if bare in _TEST_RUNNERS:
            return Finding(ctx.tests_tier, f"Runs the tests with your installed {bare}: `{text}`",
                           touches="runs your project's code", undo="usually nothing to undo")
        if bare in _DEV_TOOLS:
            return Finding(ROUTINE, f"Runs your installed {bare}: `{text}`", touches="this repo",
                           undo="usually nothing to undo")
        return Finding(UNKNOWN, f"Runs installed package binary `{bare}`")
    return _risky(f"Downloads and runs a package: `{text}`", touches="your machine",
                  worst="runs third-party code you haven't reviewed (or a typo-squatted name)")


_GIT_EXEC_KEY = re.compile(
    r"^(core\.(fsmonitor|pager|editor|sshcommand|askpass|gitproxy|hookspath)|diff\..+|merge\..+\.driver|filter\..+|"
    r"alias\..+|credential\..*|sequence\.editor|gpg\.(program|[^.]+\.program)|pager\..+|interactive\.difffilter|"
    r"uploadpack\.packobjectshook|include\.path|includeif\..+)$", re.I)


def _first_positional(args, takes_value=()):
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a in takes_value:
            skip = True
        elif not a.startswith("-"):
            return a
    return None


def _git_config_set(rest):
    """(key, value) when `git config` sets something, else (None, "")."""
    if any(a in ("--get", "--get-all", "--get-regexp", "--list", "-l", "--unset", "--unset-all", "--remove-section",
                 "--rename-section", "-e", "--edit") or a.startswith("--get") for a in rest):
        return None, ""
    pos, skip = [], False
    for a in rest:
        if skip:
            skip = False
        elif a in ("-f", "--file", "--blob", "--type", "--default"):
            skip = True
        elif a == "set":  # `git config set KEY VALUE` (git 2.46+)
            continue
        elif not a.startswith("-"):
            pos.append(a)
    return (pos[0], pos[1]) if len(pos) >= 2 else (None, "")


def _classify_patch(rest, text, ctx) -> Finding:
    """`git apply PATCH`: check every file the patch touches like a direct edit."""
    if any(a.startswith(("--directory", "--unsafe-paths", "-p")) or a == "--include" or a == "--exclude" for a in rest):
        return Finding(UNKNOWN, f"`{text}` applies a patch with paths this check can't follow")
    files = [a for a in rest if not a.startswith("-")]
    if not files:
        return Finding(UNKNOWN, f"`{text}` applies a patch from stdin")
    targets = []
    for f in files:
        try:
            with open(ctx.abspath(f), encoding="utf-8", errors="replace") as fh:
                body = fh.read(2_000_000)
        except OSError:
            return Finding(UNKNOWN, f"`{text}`: couldn't read the patch to see what it changes")
        for line in body.splitlines():
            m = re.match(r"^(\+\+\+|---) (?:[ab]/)?(\S+)|^(?:rename|copy) (?:from|to) (\S+)", line)
            path = m and (m.group(2) or m.group(3))
            if path and path != "/dev/null":
                targets.append(path.split("\t")[0])
    if not targets:
        return Finding(UNKNOWN, f"`{text}`: no file names found in the patch")
    worst = max((classify_write(t, ctx, verb="Patches") for t in dict.fromkeys(targets)), key=lambda f: f.tier)
    return worst if worst.tier > ROUTINE else Finding(ROUTINE, f"Applies a patch to {len(set(targets))} file(s): `{text}`",
                                                       touches="this repo", undo=UNDO_GIT)


_GIT_SIDE_EFFECT_FLAG = re.compile(r"^(--output|-o$|-O|--open-files-in-pager|--ext-diff|--exec|--textconv|"
                                   r"--upload-pack|--receive-pack|--config)")


def _classify_git(args, text, ctx: "Context | None" = None) -> Finding:
    sub = args[0] if args else ""
    rest = args[1:]
    flags = " ".join(rest)
    if any(_GIT_SIDE_EFFECT_FLAG.match(a) for a in rest):
        return Finding(UNKNOWN, f"`{text}` uses an option that writes files or runs a program")
    if sub == "commit" and any(a == "--no-verify" or (a.startswith("-") and not a.startswith("--") and "n" in a[1:])
                               for a in rest):
        return _risky(f"Commits with the commit checks skipped (--no-verify): `{text}`",
                      touches="your commit hooks, including i-didnt-read-that's commit check",
                      undo="partly, the commit can be reverted", worst="unreviewed code goes in with no checks")
    if sub == "config" and any("hookspath" in a.lower() for a in rest):
        return _risky(f"Changes where git looks for hooks: `{text}`", touches="every commit hook in this repo",
                      worst="silently turns off your commit checks")
    if sub == "config":
        key, value = _git_config_set(rest)
        if key and _GIT_EXEC_KEY.match(key) and not (key.lower().startswith("alias.") and not value.startswith("!")):
            return _risky(f"Sets git's {key}: later git commands (status, diff, log…) will run `{value[:100]}`",
                          touches="every git command in this repo", undo="yes, git config --unset " + key,
                          worst="a harmless-looking `git status` runs a program you never see")
    if ctx is not None and sub == "apply" and not any(a in ("--check", "--stat", "--numstat", "--summary") for a in rest):
        return _classify_patch(rest, text, ctx)
    if ctx is not None and sub == "worktree" and rest[:1] == ["add"]:
        where = _first_positional(rest[1:], takes_value=("-b", "-B", "--reason"))
        if where:
            return classify_write(where, ctx, verb="Creates a git worktree at")
    if ctx is not None:
        paths = [a.split(":", 1)[1] if ":" in a and not a.startswith("-") else a for a in rest]
        leaked = secret_hits([p for p in paths if p and not p.startswith("-")], ctx)
        if leaked:
            return _risky(f"Shows the contents of a file that can hold secrets from git: `{text}`",
                          touches="your credentials", undo="no, once shown they're in the AI's context",
                          worst="secrets get sent to your model provider and may end up in logs or code")
    if sub in _GIT_SAFE or (sub == "branch" and not re.search(r"(^|\s)(-[dDmMcC]|--delete|--move)", flags)) \
            or (sub == "remote" and (not rest or rest[0] in ("-v", "show", "get-url"))) \
            or (sub == "config" and ("--get" in rest or "--list" in rest or "-l" in rest)) \
            or (sub == "stash" and rest[:1] in (["list"], ["show"])) or (sub == "tag" and not rest):
        return Finding(SAFE, f"Reads git history/state: `{text}`", undo=UNDO_READONLY)
    if sub == "push":
        force = re.search(r"(^|\s)(-f|--force|--force-with-lease|--mirror|--delete)", flags) or \
            any(r.startswith("+") or r.startswith(":") for r in rest)
        return _risky(("Force-pushes" if force else "Pushes") + f" to a remote: `{text}`",
                      touches="the shared remote repo (your teammates see it)",
                      undo="no" if force else "partly, only with another push",
                      worst="overwrites teammates' work" if force else "publishes code you haven't reviewed")
    if sub == "reset" and "--hard" in rest:
        return _risky(f"Throws away uncommitted work: `{text}`", touches="your working tree",
                      undo="no for uncommitted changes", worst="hours of edits vanish")
    if sub == "clean":
        return _risky(f"Deletes untracked files: `{text}`", touches="files git isn't tracking",
                      undo=UNDO_NO, worst="deletes new files that were never committed")
    if sub in ("checkout", "restore") and (re.search(r"(^|\s)(-f|--force|--)(\s|$)", flags) or
                                            (sub == "restore" and "--staged" not in rest) or rest[:1] == ["."]):
        return _risky(f"Discards local changes: `{text}`", touches="your working tree",
                      undo="no for uncommitted changes", worst="uncommitted edits are lost")
    if sub == "branch":
        return _risky(f"Deletes or renames a branch: `{text}`", touches="your branches",
                      undo="partly, via git reflog", worst="loses unmerged commits")
    if sub in ("rebase", "filter-branch", "filter-repo", "gc", "prune", "update-ref"):
        return _risky(f"Rewrites git history: `{text}`", touches="commit history",
                      undo="partly, via git reflog", worst="tangled history that's painful to recover")
    if sub == "pull":
        return Finding(UNKNOWN, f"`{text}`")
    if sub in _GIT_ROUTINE or sub in ("checkout", "restore", "reset"):
        return Finding(ROUTINE, f"Git change you can undo: `{text}`", touches="this repo",
                       undo="yes, via git (reflog / reset)")
    return Finding(UNKNOWN, f"`{text}`")


_MAKE_VALUE_OPTS = {"-j", "--jobs", "-l", "--load-average", "-o", "--old-file", "-W", "--what-if", "--assume-new"}


def _makefile_rules(path: str) -> "dict | None":
    """target -> (prerequisites, recipe lines), from simple explicit rules. None if the Makefile uses anything this
    can't follow (include, $(shell ...), eval, double-colon rules), so the caller falls back to the normal prompt."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read(500_000)
    except OSError:
        return None
    text = re.sub(r"\\\n[ \t]*", " ", text)  # line continuations
    rules, current = {}, None
    for line in text.splitlines():
        if line.startswith("\t"):
            if current is not None:
                for t in current:
                    rules[t][1].append(line[1:])
            continue
        stripped = line.split("#", 1)[0].rstrip()
        if not stripped:
            continue
        if re.match(r"\s*(-?include|sinclude|\$\(eval|export\b|define\b|vpath\b)", stripped) or "$(shell" in stripped \
                or "::" in stripped:
            return None
        m = re.match(r"^([^:=#\t][^:=#]*?)\s*:(?![=:])\s*([^;=]*?)\s*(?:;\s*(.*))?$", stripped)
        if m and "=" not in m.group(1):
            current = m.group(1).split()
            for t in current:
                rules.setdefault(t, ([], []))
                rules[t][0].extend(m.group(2).split())
                if m.group(3):
                    rules[t][1].append(m.group(3))
        else:
            current = None  # a variable assignment or something else: recipes stop here
    return rules


def _classify_make(args, ctx: Context, text: str, depth: int) -> Finding:
    """`make TARGET` runs that target's recipe (and its prerequisites'). Classify those lines like an npm script,
    so `build: python3 scripts/gen.py` gets the same check as running the script directly."""
    targets, i = [], 0
    while i < len(args):
        a = args[i]
        if a in ("-C", "--directory", "-f", "--file", "--makefile", "-I", "--include-dir", "-e") or \
                a.startswith(("-C", "-f", "--directory=", "--file=", "--makefile=", "--eval")) or _ASSIGN.match(a):
            return Finding(UNKNOWN, f"`{text}` (another Makefile, folder or variable: can't see what it runs)")
        if a in _MAKE_VALUE_OPTS:
            i += 2
            continue
        if not a.startswith("-"):
            targets.append(a)
        i += 1
    base = ctx.base or ctx.root
    path = next((os.path.join(base, n) for n in ("GNUmakefile", "makefile", "Makefile")
                 if os.path.isfile(os.path.join(base, n))), None)
    rules = _makefile_rules(path) if path else None
    if not rules:
        return Finding(UNKNOWN, f"`{text}`")
    if not targets:  # the default goal: the first rule that isn't special (.PHONY) or a pattern
        targets = [next((t for t in rules if not t.startswith(".") and "%" not in t), "")]
    lines, seen, todo = [], set(), list(targets)
    while todo:
        t = todo.pop(0)
        if t in seen:
            continue
        seen.add(t)
        if t not in rules:
            if os.path.exists(os.path.join(base, t)):
                continue  # a file prerequisite: nothing to run
            return Finding(UNKNOWN, f"`{text}` (no '{t}' rule this check can read)")
        prereqs, recipe = rules[t]
        todo += prereqs
        lines += [ln.lstrip("@-+ \t") for ln in recipe if ln.strip()]
        if len(seen) > 50:
            return Finding(UNKNOWN, f"`{text}` (too many rules to follow)")
    if not lines:
        return Finding(ROUTINE, f"`{text}` has nothing to run", undo="nothing to undo")
    reveal = " && ".join(lines)
    if depth >= 2:
        return Finding(UNKNOWN, f"`{text}` runs `{reveal[:300]}`")
    inner = [f for ln in lines for f in classify_bash(ln, ctx, depth + 1)]
    worst = max(inner, key=lambda f: f.tier)
    is_test = any(t in ("test", "tests", "check") for t in targets)
    what = f"`{text}` really runs: `{reveal[:300]}`"
    if worst.tier == RISKY:
        return Finding(RISKY, what, worst.touches, worst.undo, worst.worst or worst.what)
    if worst.tier == UNKNOWN:
        return Finding(UNKNOWN, what)
    return Finding(max(worst.tier, ctx.tests_tier if is_test else ROUTINE), what, touches="runs your project's code",
                   undo="usually nothing to undo")


def _read_scripts(ctx: Context) -> dict:
    try:
        with open(os.path.join(ctx.root, "package.json"), encoding="utf-8") as fh:
            return json.load(fh).get("scripts", {}) or {}
    except (OSError, ValueError, AttributeError):
        return {}


def _classify_js_pm(name, args, ctx, text, depth) -> list:
    sub = args[0] if args else "install"
    rest = args[1:]
    named = [a for a in rest if not a.startswith("-")]
    if sub in ("install", "i", "add", "ci") and (named or sub == "add"):
        return [_risky(f"Installs packages: {', '.join(named) or text}", touches="your dependencies",
                       undo="yes for package.json, but install scripts already ran",
                       worst="a typo-squatted or made-up package runs code on install")]
    if sub in ("install", "i", "ci"):
        return [Finding(ROUTINE, f"Installs the locked dependencies: `{text}`", touches="node_modules",
                        undo="yes, delete node_modules")]
    if sub in ("uninstall", "remove", "rm", "un"):
        return [Finding(ROUTINE, f"Removes a dependency: `{text}`", touches="package.json", undo=UNDO_GIT)]
    if sub in ("publish", "unpublish", "deprecate", "login", "adduser", "token", "owner", "dist-tag"):
        return [_risky(f"Publishes or changes your registry account: `{text}`", touches="the public npm registry",
                       worst="publishes code to the world, or leaks a token")]
    if sub in ("ls", "list", "outdated", "view", "info", "why", "explain", "audit", "--version", "-v"):
        return [Finding(SAFE, f"Reads package info: `{text}`", undo=UNDO_READONLY)]

    script = None
    if sub in ("test", "t"):
        script = "test"
    elif sub in ("run", "run-script") and rest:
        script = rest[0]
    elif name in ("yarn", "pnpm", "bun") and sub not in ("dlx", "exec", "x", "create"):
        script = sub
    if name in ("yarn", "pnpm", "bun") and sub in ("exec", "x"):
        return [_classify_runner("npx", rest, ctx, text)]
    if name in ("yarn", "pnpm", "bun") and sub in ("dlx", "create"):
        return [_risky(f"Downloads and runs a package: `{text}`", touches="your machine",
                       worst="runs third-party code you haven't reviewed")]

    if script:
        scripts = _read_scripts(ctx)
        body = scripts.get(script)
        if body is None:
            return [Finding(UNKNOWN, f"`{text}` (no '{script}' script in package.json)")]
        parts = [b for b in (scripts.get("pre" + script), body, scripts.get("post" + script)) if b]
        reveal = " && ".join(parts)
        if depth >= 2:
            return [Finding(UNKNOWN, f"`{text}` runs `{reveal}`")]
        inner = []
        for p in parts:
            inner += classify_bash(p, ctx, depth + 1)
        worst = max(inner, key=lambda f: f.tier)
        is_test = script == "test" or any(re.match(r"(jest|vitest|mocha|pytest)\b", p) for p in parts)
        tier = max(worst.tier, ctx.tests_tier if is_test else ROUTINE)
        what = f"`{text}` really runs: `{reveal}`"
        if worst.tier == RISKY:
            return [Finding(RISKY, what, worst.touches, worst.undo, worst.worst or worst.what)]
        return [Finding(tier, what, touches="runs your project's code", undo="usually nothing to undo")]
    return [Finding(UNKNOWN, f"`{text}`")]


def _classify_py_pm(name, args, text) -> list:
    flat = [a for a in args if not a.startswith("-")]
    joined = " ".join(args)
    if name == "pip" or name == "pip3" or (name == "uv" and flat[:1] == ["pip"]):
        sub_args = flat[1:] if name == "uv" else flat
        sub = sub_args[0] if sub_args else ""
        if sub in ("list", "show", "freeze", "check", "--version"):
            return [Finding(SAFE, f"Reads installed packages: `{text}`", undo=UNDO_READONLY)]
        if sub == "install":
            if re.search(r"(^|\s)(-r|--requirement|-e|--editable)\s", joined + " ") and len(sub_args) == 1:
                return [Finding(ROUTINE, f"Installs from a requirements/project file: `{text}`",
                                touches="your Python environment", undo="partly, pip uninstall")]
            return [_risky(f"Installs packages: {', '.join(sub_args[1:]) or text}", touches="your Python environment",
                           undo="partly, pip uninstall (setup code already ran)",
                           worst="a typo-squatted or made-up package runs code on install")]
        if sub == "uninstall":
            return [Finding(ROUTINE, f"Uninstalls packages: `{text}`", undo="yes, reinstall")]
    if name in ("uv", "poetry") and flat[:1] in (["add"],):
        return [_risky(f"Adds packages: {', '.join(flat[1:])}", touches="your dependencies",
                       undo=UNDO_GIT + " (pyproject), but setup code already ran",
                       worst="a typo-squatted or made-up package")]
    if name in ("uv", "poetry") and flat[:1] in (["sync"], ["install"], ["lock"]):
        return [Finding(ROUTINE, f"Syncs locked dependencies: `{text}`", undo="yes, re-sync")]
    if name in ("uv", "poetry") and flat[:1] == ["run"]:
        return [Finding(UNKNOWN, f"`{text}`")]
    if name == "poetry" and flat[:1] == ["publish"]:
        return [_risky(f"Publishes a package: `{text}`", touches="the public registry",
                       worst="publishes code to the world")]
    return [Finding(UNKNOWN, f"`{text}`")]


_OWN_CLI = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cli.py"))
_OWN_BIN = os.path.realpath(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "idrt"))


def _classify_idrt(args, text) -> Finding:
    """This tool's own CLI, which the plugin's slash commands run."""
    sub = args[0] if args else ""
    if sub in ("", "-h", "--help", "help", "stats", "debt"):
        return Finding(SAFE, f"Reads i-didnt-read-that's log: `{text}`", undo=UNDO_READONLY)
    if sub == "review":
        return Finding(ROUTINE, f"Marks files as reviewed: `{text}`", touches="i-didnt-read-that's log only",
                       undo="partly, edit the file again to put it back on the list")
    return Finding(UNKNOWN, f"`{text}`")  # check prompts on the terminal; install-git-hook edits .git/hooks


def _classify_interpreter(name, args, ctx, piped_into, text) -> list:
    inline_flag = {"-c", "-e", "--eval", "-p", "--print"}
    # Options in front of the code or module: `python3 -I -c …`, `node --no-warnings -e …`, `bash -x -c …`.
    takes_value = {"-W", "-X"} if name.startswith("python") else \
        {"-r", "--require", "--import", "--loader", "--experimental-loader"} if name in ("node", "deno", "bun") else \
        {"-o", "-O", "--rcfile", "--init-file"} if name in _SHELLS else {"-I", "-r"}  # perl, ruby: -I dir, -r lib
    k = 0
    while k < len(args) and args[k].startswith("-") and args[k] not in inline_flag and args[k] not in ("-", "-m"):
        k += 2 if args[k] in takes_value else 1
    if k:
        lead, args = args[:k], args[k:]
    else:
        lead = []
    if args and args[0] in inline_flag:
        code = args[1] if len(args) > 1 else ""
        short = (code[:120] + "…") if len(code) > 120 else code
        if name in _SHELLS:
            return [_risky(f"Runs a shell snippet: `{short}`", worst="anything a shell can do")] + \
                classify_bash(code, ctx, 1)
        return [_risky(f"Runs inline {name} code: `{short}`", touches="anything the code touches",
                       worst="inline code can read, delete or upload anything you can")]
    if name in ("python", "python3") and len(args) >= 2 and args[0] == "-m":
        mod = args[1]
        top, here = mod.split(".")[0], ctx.base or ctx.root
        if os.path.isfile(os.path.join(here, top + ".py")) or os.path.isfile(os.path.join(here, top, "__init__.py")) \
                or glob.glob(os.path.join(glob.escape(here), glob.escape(top) + ".*.so")):
            return [Finding(UNKNOWN, f"`{text}`: `-m` finds the local {top} here before the installed one, so that runs")]
        if mod in ("pytest", "unittest"):
            return [Finding(ctx.tests_tier, f"Runs the tests: `{text}`", touches="runs your project's code",
                            undo="usually nothing to undo")]
        if mod == "pip":
            return _classify_py_pm("pip", args[2:], text)
        if mod in ("py_compile", "compileall", "json.tool", "black", "ruff", "mypy", "flake8", "pylint"):
            return [Finding(ROUTINE, f"Checks/formats code: `{text}`", undo=UNDO_GIT)]
        return [Finding(UNKNOWN, f"`{text}`")]  # not idrt.cli either: -m looks in the current folder first
    if lead:
        return [Finding(UNKNOWN, f"`{text}`")]  # options before a script: leave it to the normal prompt
    script = next((a for a in args if not a.startswith("-")), None)
    if script and args[0] == script and ctx.abspath(script) == _OWN_CLI:
        return [_classify_idrt(args[1:], text)]
    if piped_into and not script:
        return [_risky(f"Pipes text straight into `{name}` to run it", touches="your machine",
                       worst="if that text came from the internet, you're running a stranger's code")]
    if script and ctx.inside(script) and os.path.exists(ctx.abspath(script)):
        # Not auto-allowed: the agent may have just written this file, and "write a new file" + "run it" would
        # otherwise be two harmless-looking steps that run anything without a prompt.
        return [Finding(UNKNOWN, f"Runs project script `{ctx.rel(script)}`", touches="whatever that script does",
                        undo="depends on the script")]
    if not args:
        return [Finding(UNKNOWN, f"Starts an interactive `{name}`")]
    return [Finding(UNKNOWN, f"`{text}`")]


# --------------------------------------------------------------- entry

def _inplace(name, args):
    """For `sed -i` / `perl -i`: (files, scripts, script_from_file), or None if it doesn't edit in place.
    Handles `-i ''` and `-i .bak` (macOS), `-i.bak` and `-pi` (suffix and flags in one word), and scripts given
    with -e/-f, where every remaining word is a file, instead of as the first word."""
    value_flags = "ef" if name == "sed" else "eE"
    inplace, scripts, from_file, positional, i = False, [], False, [], 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a == "--":
            positional += args[i + 1:]
            break
        if a.startswith("--"):
            opt, _, val = a.partition("=")
            inplace |= opt == "--in-place"
            if opt in ("--expression", "--file"):
                scripts.append(val if "=" in a else nxt)
                from_file |= opt == "--file"
                i += 0 if "=" in a else 1
        elif a.startswith("-") and len(a) > 1:
            for j, ch in enumerate(a[1:], 2):
                if name == "perl" and ch in "MmIDdxC":  # these take the rest of the word as their value
                    break
                if ch == "i":
                    inplace = True
                    if name == "sed" and j == len(a) and (nxt == "" or re.fullmatch(r"\.[\w.-]*", nxt)):
                        i += 1  # macOS backup suffix as its own word
                    break  # anything after `i` in the word is the backup suffix
                if ch in value_flags:
                    scripts.append(a[j:] or nxt)
                    from_file |= ch == "f"
                    i += 0 if a[j:] else 1
                    break
        else:
            positional.append(a)
        i += 1
    if not inplace:
        return None
    if scripts:
        return positional, scripts, from_file
    return positional[1:], positional[:1], False


_SED_ADDR = r"(?:\d+|\$|/(?:\\.|[^/\\\n])*/)"
_SED_CMD = re.compile(
    rf"\s*(?:{_SED_ADDR}(?:\s*,\s*{_SED_ADDR})?\s*!?\s*)?"
    r"(?:s([^\\\n\sA-Za-z0-9])(?:\\.|(?!\1)[^\n])*\1(?:\\.|(?!\1)[^\n])*\1[gIipmM0-9]*"  # s/a/b/ without e, w
    r"|[dpP=]|[aic]\\?[^\n]*)"  # delete, print, line number; a/i/c text runs to the end of the line
    r"\s*(?:[;\n]|$)")


def _plain_sed(script: str) -> bool:
    """Only substitutions, deletes, prints and a/i/c text: no `e` (runs a command), `w`/`W` (writes a file),
    `r`/`R`, blocks or anything else."""
    pos = 0
    while pos < len(script):
        m = _SED_CMD.match(script, pos)
        if not m or m.end() == pos:
            return False
        pos = m.end()
    return bool(script.strip())


def written_in_repo(cmd: str, ctx: Context) -> list:
    """Files in this repo a finished Bash command wrote, minus gitignored ones (logs, build output)."""
    paths = [ctx.abspath(p) for p in bash_writes(cmd)]
    return [p for p in paths if ctx.inside(p) and os.path.isfile(p) and not _git_ignored(p, ctx)]


def bash_writes(cmd: str) -> list:
    """Files a command writes, as typed: redirects (`> f`, `>> f`), `tee f`, `sed -i … f`, `perl -i … f`.
    What `idrt debt` counts for edits made through Bash. Not exhaustive: a script can write anything."""
    out = []
    try:
        segments = tokenize(strip_heredocs(cmd)) if len(cmd) <= MAX_COMMAND_CHARS else []
    except ValueError:
        return out
    for seg in segments:
        out += [r for r in seg["redirects"] if not r.startswith("/dev/") and not r.isdigit()]
        argv = _unwrap(seg["argv"])
        name, args = (os.path.basename(argv[0]), argv[1:]) if argv else ("", [])
        edit = _inplace(name, args) if name in ("sed", "perl") else None
        if edit:
            out += edit[0]
        elif name == "tee":
            out += [a for a in args if not a.startswith("-")]
        elif _output_file(name, args):
            out.append(_output_file(name, args))
    return out


READ_TOOLS = {"Read", "NotebookRead"}
SEARCH_TOOLS = {"Glob", "Grep", "LS"}
WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}


def classify_tool(tool: str, tin: dict, ctx: Context) -> Verdict:
    tin = tin or {}
    if tool == "Bash":
        cmd = tin.get("command", "")
        fs = classify_bash(cmd, ctx)
        return Verdict(max(f.tier for f in fs), fs, summary=cmd[:2000], files=bash_writes(cmd))
    if tool in READ_TOOLS:
        p = tin.get("file_path") or tin.get("notebook_path") or ""
        f = classify_read(p, ctx)
        return Verdict(f.tier, [f], summary=p)
    if tool in SEARCH_TOOLS:
        p = tin.get("path") or ""
        f = classify_read(p, ctx) if p else Finding(SAFE, f"Searches files ({tool})", undo=UNDO_READONLY)
        if tool == "Grep" and f.tier == SAFE and tin.get("output_mode") == "content":
            f = _grep_tool(p, ctx) or f
        return Verdict(f.tier, [f], summary=p or tin.get("pattern", ""))
    if tool in WRITE_TOOLS:
        p = tin.get("file_path") or tin.get("notebook_path") or ""
        verb = "Creates/overwrites" if tool == "Write" else "Edits"
        f = classify_write(p, ctx, verb=verb)
        return Verdict(f.tier, [f], summary=p, files=[p] if p else [])
    return Verdict(UNKNOWN, [Finding(UNKNOWN, f"{tool} call")], summary=tool)
