"""Commit-time check. Works with any agent (Copilot, Cursor, Codex, Claude Code), because it only reads git.

Shows a card for the staged diff: what changed, what's risky, which tests got weaker.
For big or risky commits, asks you for one sentence in your own words (and optionally one
prediction question) before the commit goes through. Answers are stored locally and count
as "reviewed" for `idrt debt`.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

from . import __version__, config, ledger
from .rules import high_impact_reason, sensitive_path

TEST_FILE = re.compile(r"(^|/)(tests?/|__tests__/|spec/)|(_test\.(py|go|rb)|\.test\.[jt]sx?|\.spec\.[jt]sx?|"
                       r"(^|/)test_[^/]*\.py)$")
SKIP_MARK = re.compile(r"(@pytest\.mark\.(skip|xfail)|pytest\.skip\(|\b(it|describe|test)\.skip\(|\bx(it|describe)\(|"
                       r"@unittest\.skip|t\.Skip\(|@Disabled|\.only\()")
ASSERTION = re.compile(r"(\bassert\b|\bexpect\(|\bassert[A-Z_]\w*\(|\bself\.assert\w+\(|\brequire\.\w+\(|"
                       r"\bt\.(Error|Fatal)f?\(|\bshould\b)")
FUNC_NAME = re.compile(r"(?:def|func|function|class|fn)\s+(?:\([^)]*\)\s*)?([A-Za-z_][\w.]*)|"
                       r"([A-Za-z_][\w]*)\s*(?:=\s*(?:async\s*)?\(|\()")


@dataclass
class FileChange:
    path: str
    added: int = 0
    removed: int = 0
    added_lines: list = field(default_factory=list)
    removed_lines: list = field(default_factory=list)
    hunks: dict = field(default_factory=dict)  # function context -> changed line count


@dataclass
class Report:
    files: list
    flags: list            # (severity, text) severity: "risky" | "note"
    total: int

    @property
    def risky(self):
        return [t for s, t in self.flags if s == "risky"]


def _git(*args, cwd=None) -> str:
    try:
        out = subprocess.run(["git", "-c", "core.quotePath=false", *args], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", cwd=cwd)
    except OSError:
        return ""
    return out.stdout if out.returncode == 0 else ""


def _in_progress_operation(root: str) -> str | None:
    """Merge/cherry-pick/revert commits replay existing work; don't quiz people about them."""
    for name, label in (("MERGE_HEAD", "merge"), ("CHERRY_PICK_HEAD", "cherry-pick"), ("REVERT_HEAD", "revert")):
        p = _git("rev-parse", "--git-path", name, cwd=root).strip()
        if p and os.path.exists(p if os.path.isabs(p) else os.path.join(root, p)):
            return label
    return None


def parse_diff(diff: str) -> list:
    files, cur, ctx = [], None, ""
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            m = re.match(r"diff --git a/(.*) b/(.*)", line)
            cur = FileChange(path=m.group(2) if m else line[11:])
            files.append(cur)
            ctx = ""
        elif cur is None or line.startswith(("+++", "---", "index ", "new file", "deleted file", "similarity",
                                              "rename ", "old mode", "new mode", "Binary")):
            continue
        elif line.startswith("@@"):
            m = re.match(r"@@[^@]*@@\s?(.*)", line)
            ctx = (m.group(1) if m else "").strip()
        elif line.startswith("+"):
            cur.added += 1
            cur.added_lines.append(line[1:])
            cur.hunks[ctx] = cur.hunks.get(ctx, 0) + 1
        elif line.startswith("-"):
            cur.removed += 1
            cur.removed_lines.append(line[1:])
            cur.hunks[ctx] = cur.hunks.get(ctx, 0) + 1
    return files


def analyze(files: list, cfg: dict) -> Report:
    flags, total = [], sum(f.added + f.removed for f in files)
    for f in files:
        if sensitive_path(f.path):
            flags.append(("risky", f"commits a secrets file: {f.path}"))
        why = high_impact_reason(f.path)
        if why:
            detail = ""
            if "third-party" in why:
                adds = [l.strip() for l in f.added_lines if l.strip() and not l.strip().startswith(("#", "//"))]
                if adds:
                    detail = " (+ " + ", ".join(a[:40] for a in adds[:3]) + (" …" if len(adds) > 3 else "") + ")"
            flags.append(("risky", f"{f.path}: {why}{detail}"))
        if TEST_FILE.search(f.path):
            skips = [l for l in f.added_lines if SKIP_MARK.search(l)]
            if skips:
                flags.append(("risky", f"{f.path}: adds {len(skips)} skipped/focused test(s), so tests can pass by not running"))
            lost = sum(bool(ASSERTION.search(l)) for l in f.removed_lines) - \
                sum(bool(ASSERTION.search(l)) for l in f.added_lines)
            if lost > 0:
                flags.append(("risky", f"{f.path}: removes {lost} assertion(s). Did the tests get weaker?"))
    if total > cfg["big_diff_lines"]:
        flags.append(("note", f"big change: {total} lines. Nobody reviews {total} lines carefully; consider splitting"))
    if len(files) > cfg["big_diff_files"]:
        flags.append(("note", f"touches {len(files)} files"))
    return Report(files=files, flags=flags, total=total)


def top_functions(files: list, n: int = 3) -> list:
    """Return [(file, function, lines_changed)] for the most-changed functions."""
    out = []
    for f in files:
        if TEST_FILE.search(f.path):
            continue
        for ctx, count in f.hunks.items():
            m = FUNC_NAME.search(ctx or "")
            name = (m.group(1) or m.group(2)) if m else None
            if name and name not in ("if", "for", "while", "switch", "return"):
                out.append((f.path, name, count))
    out.sort(key=lambda x: -x[2])
    return out[:n]


def render(rep: Report) -> str:
    lines = [f"── i-didnt-read-that {__version__} · commit check ── {len(rep.files)} file(s), {rep.total} changed line(s)"]
    biggest = sorted(rep.files, key=lambda f: -(f.added + f.removed))[:5]
    for f in biggest:
        lines.append(f"   {f.path:<48} +{f.added} -{f.removed}")
    if len(rep.files) > 5:
        lines.append(f"   … and {len(rep.files) - 5} more")
    funcs = top_functions(rep.files)
    if funcs:
        lines.append("   Most-changed code: " + ", ".join(f"{fn}() in {p}" for p, fn, _ in funcs))
    for sev, text in rep.flags:
        lines.append(f"   {'🔴' if sev == 'risky' else '🟡'} {text}")
    if not rep.flags:
        lines.append("   🟢 nothing risky spotted")
    return "\n".join(lines)


def _tty():
    try:
        return open("/dev/tty", "r+", encoding="utf-8")
    except OSError:
        return None


def _ask(tty, prompt: str) -> str:
    tty.write(prompt)
    tty.flush()
    return tty.readline().strip()


def run(cwd: str | None = None, out=sys.stderr) -> int:
    """The commit check is advisory: an internal error must never block a commit."""
    try:
        return _run(cwd, out)
    except KeyboardInterrupt:
        print("\n   Commit cancelled.", file=out)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"i-didnt-read-that: commit check skipped (internal error: {exc.__class__.__name__}). "
              "Please report it at https://github.com/AdityaAudi/i-didnt-read-that/issues", file=out)
        return 0


def _run(cwd: str | None = None, out=sys.stderr) -> int:
    if os.environ.get("IDRT_SKIP"):
        return 0
    root = _git("rev-parse", "--show-toplevel", cwd=cwd).strip()
    if not root:
        print("idrt: not a git repo", file=out)
        return 0
    op = _in_progress_operation(root)
    if op:
        print(f"i-didnt-read-that: {op} commit, skipping the check.", file=out)
        return 0
    cfg = config.load(root)
    files = parse_diff(_git("diff", "--cached", "-U0", "--no-color", "--no-ext-diff", cwd=root))
    if not files:
        return 0
    rep = analyze(files, cfg)
    print(render(rep), file=out)

    gate = bool(rep.risky) or rep.total > cfg["big_diff_lines"]
    if not gate:
        return 0
    if not cfg["require_explanation"]:
        return 0
    tty = _tty()
    if tty is None:
        print("   (non-interactive commit: not asking questions. Run `idrt debt` later.)", file=out)
        return 0
    with tty:
        tty.write("\n   Before this goes in: in one sentence, what does this commit change, and why?\n")
        answer = _ask(tty, "   > ")
        if len(answer.split()) < 4:
            tty.write("   Commit stopped: write at least a short sentence in your own words.\n"
                      "   (Emergency? IDRT_SKIP=1 git commit ...)\n")
            return 1
        note = answer
        funcs = top_functions(rep.files, 1)
        if cfg["quiz"] and funcs:
            path, fn, _ = funcs[0]
            q = _ask(tty, f"   Quick one (Enter to skip): where could {fn}() now break? "
                          f"(one input or situation, in {path})\n   > ")
            if q:
                note += f" | edge case for {fn}(): {q}"
        ledger.record_review(root, [f.path for f in rep.files], how="commit-explained", note=note)
        tty.write("   ✓ Thanks. Logged locally as reviewed.\n")
    return 0
