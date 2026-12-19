"""Risk rules: turn one agent tool call into a tier plus a plain-English explanation.

Tiers (higher = riskier):
    SAFE     read-only, nothing to undo           -> auto-allow
    ROUTINE  changes inside your repo, git can undo -> auto-allow (configurable)
    UNKNOWN  we don't recognise it                 -> leave it to the agent's normal prompt
    RISKY    hard to undo, leaves the repo, secrets -> ask, with a readable card

The rules are deliberately conservative: when unsure, return UNKNOWN, never SAFE.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

SAFE, ROUTINE, UNKNOWN, RISKY = 0, 1, 2, 3
TIER_NAMES = {SAFE: "safe", ROUTINE: "routine", UNKNOWN: "unknown", RISKY: "risky"}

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
            try:
                out = subprocess.run(["git", "-C", self.root, "ls-files", "--error-unmatch", a],
                                     capture_output=True, text=True, timeout=3)
                self._tracked_cache[a] = out.returncode == 0
            except (OSError, subprocess.SubprocessError):
                self._tracked_cache[a] = False
        return self._tracked_cache[a]


# ---------------------------------------------------------------- file rules

_ENV_TEMPLATE = re.compile(r"\.env\.(example|sample|template|dist|defaults)$", re.I)
_SENSITIVE_NAME = re.compile(
    r"(^|/)(\.env(\.[\w.-]+)?|\.envrc|id_rsa|id_ed25519|id_ecdsa|id_dsa|[^/]*\.pem|[^/]*\.key|[^/]*\.p12|"
    r"[^/]*\.pfx|\.npmrc|\.pypirc|\.netrc|\.git-credentials|credentials(\.json)?|"
    r"secrets?\.(ya?ml|json|toml)|kubeconfig|service[-_]account[^/]*\.json)$", re.I)
_SENSITIVE_DIRS = ["~/.ssh", "~/.aws", "~/.kube", "~/.config/gcloud", "~/.azure", "~/.docker", "~/.gnupg"]

# (pattern, why it matters)
_HIGH_IMPACT = [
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
]


def sensitive_path(p: str) -> bool:
    if _ENV_TEMPLATE.search(p):
        return False
    exp = os.path.expanduser(p)
    if _SENSITIVE_NAME.search(exp):
        return True
    for d in _SENSITIVE_DIRS:
        d = os.path.expanduser(d)
        if exp == d or exp.startswith(d + os.sep):
            return True
    return False


def high_impact_reason(rel_path: str) -> str | None:
    for pat, why in _HIGH_IMPACT:
        if pat.search(rel_path):
            return why
    return None


def classify_read(path: str, ctx: Context) -> Finding:
    if path and sensitive_path(path):
        return Finding(RISKY, f"Reads a secrets file: {path}",
                       touches="your credentials",
                       undo="no, once read, the contents are in the AI's context",
                       worst="secrets get sent to your model provider and may end up in logs or code")
    return Finding(SAFE, f"Reads {path or 'files'}", undo=UNDO_READONLY)


def classify_write(path: str, ctx: Context, verb: str = "Edits") -> Finding:
    if not path:
        return Finding(UNKNOWN, f"{verb} a file")
    shown = ctx.rel(path)
    if sensitive_path(path):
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
    "nl", "column", "cmp", "comm", "md5sum", "sha256sum", "shasum", "hostname", "id", "jq", "yq",
}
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


_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def strip_heredocs(cmd: str) -> str:
    """Drop heredoc bodies (`cat > f <<'EOF' ... EOF`): they're file contents, not commands."""
    lines, out, i = cmd.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        delims = [m.group(2) for m in _HEREDOC.finditer(line)]
        i += 1
        for d in delims:
            while i < len(lines) and lines[i].strip() != d:
                i += 1
            i += 1  # skip the closing delimiter
    return "\n".join(out)


def tokenize(cmd: str):
    """Split a shell command into segments. Returns (segments, notes) or raises ValueError."""
    lex = shlex.shlex(cmd.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    tokens = list(lex)
    segments, cur, piped_into, redirects = [], [], False, []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t in _SEPARATORS:
            if cur or redirects:
                segments.append({"argv": cur, "piped_into": piped_into, "redirects": redirects})
            piped_into = t in ("|", "|&")
            cur, redirects = [], []
        elif t in _REDIRECT_OUT:
            if i + 1 < len(tokens):
                redirects.append(tokens[i + 1])
                i += 1
        elif t in (">&", "<", "<<", "<<<", "(", ")", "<&"):
            if t in (">&", "<", "<<<", "<&") and i + 1 < len(tokens):
                i += 1  # skip the operand
        else:
            cur.append(t)
        i += 1
    if cur or redirects:
        segments.append({"argv": cur, "piped_into": piped_into, "redirects": redirects})
    return segments


def classify_bash(cmd: str, ctx: Context, depth: int = 0) -> list:
    cmd = (cmd or "").strip()
    if not cmd:
        return [Finding(UNKNOWN, "empty command")]
    findings = []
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


def classify_simple(argv, ctx: Context, piped_into: bool, depth: int) -> list:
    argv = _unwrap(argv)
    if not argv:
        return [Finding(SAFE, "sets an environment variable", undo=UNDO_READONLY)]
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

    if name == "find":
        if any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir") for a in args):
            return [_risky(f"`find` that deletes or runs commands: `{text}`", touches="every matching file",
                           worst="runs on far more files than expected")]
        return [Finding(SAFE, "Searches for files", undo=UNDO_READONLY)]

    if name in ("sed", "perl") and any(a.startswith("-i") for a in args):
        files = [a for a in args[1:] if not a.startswith("-")][1:] or ["files"]
        return [classify_write(f, ctx, verb="Rewrites") for f in files]

    if name == "awk":
        if "system(" in " ".join(args):
            return [Finding(UNKNOWN, "awk script that runs shell commands")]
        return [Finding(SAFE, "Processes text with awk", undo=UNDO_READONLY)]

    if name in _READONLY_CMDS:
        files = [a for a in args if not a.startswith("-")]
        secret = [f for f in files if sensitive_path(f)]
        if secret:
            return [classify_read(secret[0], ctx)]
        return [Finding(SAFE, f"Read-only: `{name}`", undo=UNDO_READONLY)]

    if name in ("mkdir", "touch"):
        return [classify_write(a, ctx, verb="Creates") for a in args if not a.startswith("-")] or \
               [Finding(ROUTINE, f"`{text}`", undo=UNDO_NEWFILE)]

    if name in ("cp", "mv", "ln"):
        paths = [a for a in args if not a.startswith("-")]
        if paths:
            dest = paths[-1]
            f = classify_write(dest, ctx, verb="Copies/moves into" if name != "ln" else "Links")
            if name == "mv" and any(not ctx.inside(p) for p in paths[:-1]):
                f = _risky(f"Moves files from outside this repo: `{text}`", undo=UNDO_PARTIAL)
            return [f]

    if name == "git":
        return [_classify_git(args, text)]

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

    if name in ("cargo", "go", "dotnet", "mvn", "gradle", "gradlew", "./gradlew", "make"):
        sub = args[0] if args else ""
        if sub == "test":
            return [Finding(ctx.tests_tier, f"Runs the tests: `{text}`", touches="runs your project's code",
                            undo="usually nothing to undo")]
        if name in ("cargo", "go") and sub in ("install", "get", "add"):
            return [_risky(f"Installs a package: `{text}`", touches="your dependencies",
                           worst="pulls in third-party code (or a made-up package name)")]
        if sub in ("build", "check", "vet", "fmt", "compile", "clippy"):
            return [Finding(ROUTINE, f"Builds/checks the project: `{text}`", touches="build output",
                            undo="usually nothing to undo")]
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


def _classify_git(args, text) -> Finding:
    sub = args[0] if args else ""
    rest = args[1:]
    flags = " ".join(rest)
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


def _classify_interpreter(name, args, ctx, piped_into, text) -> list:
    inline_flag = {"-c", "-e", "--eval", "-p", "--print"}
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
        if mod in ("pytest", "unittest"):
            return [Finding(ctx.tests_tier, f"Runs the tests: `{text}`", touches="runs your project's code",
                            undo="usually nothing to undo")]
        if mod == "pip":
            return _classify_py_pm("pip", args[2:], text)
        if mod in ("py_compile", "compileall", "json.tool", "black", "ruff", "mypy", "flake8", "pylint"):
            return [Finding(ROUTINE, f"Checks/formats code: `{text}`", undo=UNDO_GIT)]
        return [Finding(UNKNOWN, f"`{text}`")]
    script = next((a for a in args if not a.startswith("-")), None)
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

READ_TOOLS = {"Read", "NotebookRead"}
SEARCH_TOOLS = {"Glob", "Grep", "LS"}
WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}


def classify_tool(tool: str, tin: dict, ctx: Context) -> Verdict:
    tin = tin or {}
    if tool == "Bash":
        cmd = tin.get("command", "")
        fs = classify_bash(cmd, ctx)
        files = []
        try:
            for seg in tokenize(cmd):
                files += [r for r in seg["redirects"] if not r.startswith("/dev/")]
        except ValueError:
            pass
        return Verdict(max(f.tier for f in fs), fs, summary=cmd, files=files)
    if tool in READ_TOOLS:
        p = tin.get("file_path") or tin.get("notebook_path") or ""
        f = classify_read(p, ctx)
        return Verdict(f.tier, [f], summary=p)
    if tool in SEARCH_TOOLS:
        p = tin.get("path") or ""
        f = classify_read(p, ctx) if p else Finding(SAFE, f"Searches files ({tool})", undo=UNDO_READONLY)
        return Verdict(f.tier, [f], summary=p or tin.get("pattern", ""))
    if tool in WRITE_TOOLS:
        p = tin.get("file_path") or tin.get("notebook_path") or ""
        verb = "Creates/overwrites" if tool == "Write" else "Edits"
        f = classify_write(p, ctx, verb=verb)
        return Verdict(f.tier, [f], summary=p, files=[p] if p else [])
    return Verdict(UNKNOWN, [Finding(UNKNOWN, f"{tool} call")], summary=tool)
