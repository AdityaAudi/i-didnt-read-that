"""idrt: i-didnt-read-that command line.

  idrt stats [--all | --session ID]  what the hook did: how many calls were auto-allowed vs asked
  idrt debt                   files your agent changed that you never reviewed ("comprehension debt")
  idrt review FILE...         mark files as reviewed (after you actually read them)
  idrt check                  commit check for the staged diff (what the git hook runs)
  idrt install-git-hook       add the commit check to this repo's .git/hooks/pre-commit
  idrt --version              which version this is (an old pipx install keeps running old checks)
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from idrt import __version__, check, ledger  # noqa: E402

PROMPTING_TOOLS = {"Bash", "Edit", "Write", "MultiEdit", "NotebookEdit"}


def _root() -> str:
    out = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 and out.stdout.strip() else os.path.realpath(os.getcwd())


def _own_call(c) -> bool:
    """This tool's own commands (`/stats` running `idrt stats`): not prompts it saved you."""
    return c.get("tool") == "Bash" and bool(_OWN_CMD.match(c.get("summary", "")))


_PATH = r"""(?:"[^"]*|[^"\s]*)"""  # quoted (may hold spaces) or bare
_OWN_CMD = re.compile(rf"""^(?:idrt|{_PATH}[/\\]bin[/\\]idrt"?|python3?\s+{_PATH}[/\\]idrt[/\\]cli\.py"?)\s+(?:stats|debt|review)\b""")


def cmd_stats(argv) -> int:
    calls = [c for c in ledger.calls(_root()) if c.get("decision") != "done" and not _own_call(c)]
    if not calls:
        print("No agent activity recorded for this repo yet.")
        return 0
    want = argv[argv.index("--session") + 1] if "--session" in argv[:-1] else None
    if "--all" in argv:
        scope = "all sessions"
    elif want:
        calls = [c for c in calls if c.get("session") == want]
        scope = "this session"
        if not calls:
            print("Nothing recorded in this session yet. Run /i-didnt-read-that:stats again later.")
            return 0
    else:  # several sessions can share a repo, so this is whichever one wrote last
        last = calls[-1].get("session")
        calls = [c for c in calls if c.get("session") == last]
        scope = "most recent session in this repo"
    d = Counter(c.get("decision") for c in calls)
    would_prompt = sum(1 for c in calls if c.get("tool") in PROMPTING_TOOLS and c.get("decision") == "allow")
    print(f"i-didnt-read-that · {scope}")
    print(f"  tool calls seen:            {len(calls)}")
    print(f"  auto-allowed (safe/routine): {d.get('allow', 0)}")
    print(f"    of which Bash/edits:       {would_prompt}  ← these usually prompt unless you allow-listed them")
    print(f"  asked you, with a card:      {d.get('ask', 0)}")
    print(f"  paused, agent had to explain: {d.get('deny', 0)}  (risky reads/edits)")
    print(f"  left to the normal prompt:   {d.get('passthrough', 0)}  (unrecognised)")
    risky = [c for c in calls if c.get("decision") in ("ask", "deny")][-5:]
    if risky:
        print("  recent risky asks:")
        for c in risky:
            s = c.get("summary", "")
            if len(s) > 90:  # a command reads best from the start, a path from the end
                s = s[:89] + "…" if c.get("tool") == "Bash" else "…" + s[-89:]
            print(f"    · {s}")
    return 0


def debt_rows(root: str):
    edits = {}
    for c in ledger.calls(root):
        if c.get("decision") == "done":  # recorded after the edit actually happened
            for f in c.get("files") or []:
                e = edits.setdefault(f, {"n": 0, "last": 0})
                e["n"] += 1
                e["last"] = max(e["last"], c["ts"])
    reviewed = {}
    for r in ledger.reviews(root):
        for f in r.get("files") or []:
            reviewed[f] = max(reviewed.get(f, 0), r["ts"])
    rows = []
    for f, e in edits.items():
        if reviewed.get(f, 0) >= e["last"]:
            continue
        path = os.path.join(root, f)
        if os.path.exists(path):
            status = ""
        elif subprocess.run(["git", "-C", root, "cat-file", "-e", f"HEAD:{f}"], capture_output=True).returncode == 0:
            status = " (deleted)"
        else:
            continue  # never created, or already cleaned up
        num = subprocess.run(["git", "-C", root, "diff", "--numstat", "HEAD", "--", f], capture_output=True, text=True,
                             encoding="utf-8", errors="replace")
        lines = 0
        for ln in num.stdout.splitlines():
            a, b, *_ = ln.split("\t")
            lines += (int(a) if a.isdigit() else 0) + (int(b) if b.isdigit() else 0)
        rows.append((f + status, e["n"], lines))
    rows.sort(key=lambda r: (-r[1], -r[2]))
    return rows


def cmd_debt(argv) -> int:
    root = _root()
    rows = debt_rows(root)
    if not rows:
        print("🟢 No comprehension debt: every file your agent changed has been reviewed.")
        return 0
    print(f"🧾 Comprehension debt: {len(rows)} file(s) your agent changed that you haven't reviewed\n")
    print(f"   {'file':<50} {'agent edits':>11} {'uncommitted lines':>18}")
    for f, n, lines in rows[:25]:
        print(f"   {f:<50} {n:>11} {lines:>18}")
    print("\n   Pay it down: read the file, then `idrt review <file>` (or `/i-didnt-read-that:quiz` in Claude Code),\n"
          "   or explain it at commit time.")
    return 0


def cmd_review(argv) -> int:
    files = [a for a in argv if not a.startswith("-")]
    if not files:
        print("usage: idrt review FILE...")
        return 2
    root = _root()
    rel = [ledger.rel_path(root, f) for f in files]
    ledger.record_review(root, rel, how="manual")
    print(f"✓ marked {len(rel)} file(s) as reviewed")
    return 0


# Runs cli.py by path: no PYTHONPATH to get wrong, and a repo's own idrt/ folder can't stand in for it. If Python
# or the package moved (an upgrade, a reinstall), the check is skipped with a note instead of blocking every commit.
HOOK_SNIPPET = """# >>> i-didnt-read-that >>>
if [ -f "{python}" ] && [ -f "{cli}" ]; then
  "{python}" "{cli}" check || exit $?
else
  echo "i-didnt-read-that: commit check skipped, it moved. Run: idrt install-git-hook" >&2
fi
# <<< i-didnt-read-that <<<
"""
HOOK_START, HOOK_END = "# >>> i-didnt-read-that >>>\n", "# <<< i-didnt-read-that <<<"
_SHELLS = ("sh", "bash", "zsh", "dash", "ksh")


def _is_shell_script(text: str) -> bool:
    first = text.splitlines()[0] if text.strip() else ""
    if not first.startswith("#!"):
        return not text.strip()
    parts = first[2:].strip().split()
    prog = os.path.basename(parts[0]) if parts else ""
    if prog == "env" and len(parts) > 1:
        prog = os.path.basename(parts[1])
    return prog in _SHELLS


def cmd_install_git_hook(argv) -> int:
    if os.environ.get("IDRT_VIA_PLUGIN"):
        # The plugin lives in a folder named after its version, which goes away on the next plugin update.
        print("Not installed: this `idrt` comes with the Claude Code plugin, and its folder is replaced on every\n"
              "plugin update, which would quietly turn the commit check off. Install the CLI for the git hook:\n\n"
              "    pipx install git+https://github.com/AdityaAudi/i-didnt-read-that\n"
              "    idrt install-git-hook")
        return 1
    root = _root()
    git_dir = subprocess.run(["git", "-C", root, "rev-parse", "--git-path", "hooks"], capture_output=True, text=True)
    if git_dir.returncode != 0:
        print("Not a git repo.")
        return 1
    hooks = git_dir.stdout.strip()
    hooks = hooks if os.path.isabs(hooks) else os.path.join(root, hooks)
    cli = os.path.abspath(__file__)
    fwd = (lambda p: p.replace("\\", "/")) if os.sep == "\\" else (lambda p: p)  # Git for Windows runs hooks in sh
    if os.path.basename(os.path.normpath(hooks)) == "_" and \
            os.path.basename(os.path.dirname(os.path.normpath(hooks))) == ".husky":
        print("Not changed: husky regenerates .husky/_ on every install, so the check would vanish.\n"
              "Add this line to .husky/pre-commit instead:\n\n"
              f'    "{fwd(sys.executable)}" "{fwd(cli)}" check')
        return 1
    os.makedirs(hooks, exist_ok=True)
    path = os.path.join(hooks, "pre-commit")
    snippet = HOOK_SNIPPET.format(python=fwd(sys.executable), cli=fwd(cli))
    existing = ""
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            existing = fh.read()
    if "i-didnt-read-that" in existing:
        if snippet not in existing and HOOK_START in existing and HOOK_END in existing:
            # Installed from an older Python or plugin version: point it at this one.
            head, rest = existing.split(HOOK_START, 1)
            new = head + snippet + rest.split(HOOK_END, 1)[1].lstrip("\n")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(new)
            print("✓ commit check updated in", path)
            return 0
        print("Already installed in", path)
        return 0
    if existing and not _is_shell_script(existing):
        print(f"Not changed: {path} isn't a shell script, so adding to it would break it.\n"
              "Run this from your hook instead, or use the pre-commit framework (see README):\n\n"
              f'    "{sys.executable}" "{cli}" check')
        return 1
    if existing:
        # Insert right after the shebang, so an `exit 0` later in the hook can't skip the check.
        lines = existing.splitlines(keepends=True)
        if lines and lines[0].startswith("#!"):
            new = lines[0] + (("" if lines[0].endswith("\n") else "\n")) + snippet + "".join(lines[1:])
        else:
            new = snippet + existing
    else:
        new = "#!/bin/sh\n" + snippet
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(new)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print("✓ commit check added to", path)
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if argv[0] in ("-V", "--version", "version"):
        print(f"idrt {__version__}")
        return 0
    cmd, rest = argv[0], argv[1:]
    table = {"stats": cmd_stats, "debt": cmd_debt, "review": cmd_review,
             "check": lambda a: check.run(), "install-git-hook": cmd_install_git_hook}
    if cmd not in table:
        print(f"unknown command: {cmd}\n{__doc__}")
        return 2
    return table[cmd](rest)


def _entry() -> int:
    try:
        return main()
    except BrokenPipeError:  # e.g. `idrt stats | head`
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(_entry())
