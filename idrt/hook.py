#!/usr/bin/env python3
"""Claude Code PreToolUse hook.

Reads the tool call on stdin and answers with one of:
  allow        -> safe or routine: no prompt
  ask + card   -> risky Bash: you get a prompt with a plain-English card
  deny + card  -> risky Read/Edit (those dialogs hide hook text): the agent must explain in chat first;
                  an edit retried within 15 min gets the normal diff dialog
  (no output)  -> unknown: Claude Code's normal permission flow decides

It fails open to the *normal prompt*, never to "allow": any error means no output.
"""
import sys

if sys.version_info < (3, 8):  # too old: fail, so hooks.json tries the next Python (`python`, then `py -3`)
    sys.exit(1)

import json  # noqa: E402
import os  # noqa: E402
import time


def _nothing_written(raw: str) -> bool:
    """Most Bash calls write no file, so their PostToolUse needs no answer. Deciding that before loading the
    rules saves about half of each call's run time."""
    try:
        data = json.loads(raw or "{}")
        cmd = str((data.get("tool_input") or {}).get("command", ""))
    except (ValueError, AttributeError):
        return False
    return data.get("hook_event_name") == "PostToolUse" and data.get("tool_name") == "Bash" and \
        not any(hint in cmd for hint in (">", "tee", "sed", "perl"))


_STDIN = None
if __name__ == "__main__":
    _STDIN = sys.stdin.read()
    if _nothing_written(_STDIN):
        sys.exit(0)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from idrt import card, config, ledger  # noqa: E402
from idrt.rules import RISKY, ROUTINE, SAFE, TIER_NAMES, Context, classify_tool, written_in_repo  # noqa: E402

READ_LIKE = {"Read", "NotebookRead", "Grep", "Glob", "LS"}
WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
RETRY_WINDOW = 15 * 60  # seconds
# Added to every session, so the recap doesn't depend on the model choosing to load the skill (it often doesn't for
# small edits). The three recap lines come from SKILL.md, so the skill and this note can't drift apart.
RECAP_FALLBACK = ("What changed: <behaviour, not lines; up to 3 short items separated by semicolons>\n"
                  "Check this: <the single line or function most likely to be wrong, and why>\n"
                  "Undo: <the exact command in backticks, e.g. `git restore src/foo.py`>")


def recap_lines() -> str:
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills", "i-didnt-read-that",
                        "SKILL.md")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.startswith(("What changed:", "Check this:", "Undo:"))]
    except OSError:
        return RECAP_FALLBACK
    return "\n".join(lines) if len(lines) == 3 else RECAP_FALLBACK


def session_note() -> str:
    return ("i-didnt-read-that is active. After you change files, end your reply with exactly these three plain lines, "
            "not in a code block:\n" + recap_lines() + "\nIf it pauses an edit, explain in one or two sentences what "
            "you're changing and why it matters, and retry once if the user says yes.")


def _recently_explained(root, session, files) -> bool:
    """True if this session's agent was already paused on the same file(s) recently (so this is the retry)."""
    if not files:
        return False
    want = {ledger.rel_path(root, f) for f in files}
    now = time.time()
    for c in reversed(ledger.calls(root, tail_bytes=256 * 1024)):
        if now - c.get("ts", 0) > RETRY_WINDOW:
            break
        if c.get("session") == session and c.get("decision") == "deny" and want & set(c.get("files") or []):
            return True
    return False


def decide(tier: int, cfg: dict) -> str:
    if tier == SAFE:
        return "allow"
    if tier == ROUTINE:
        return cfg["routine"]
    if tier == RISKY:
        return "ask"
    return "passthrough"


def main() -> int:
    try:
        return _main()
    except Exception:  # never break the agent; fall back to the normal prompt
        return 0


def _main() -> int:
    try:
        data = json.loads((sys.stdin.read() if _STDIN is None else _STDIN) or "{}")
        tool = data.get("tool_name", "")
        tin = data.get("tool_input") or {}
        cwd = data.get("cwd") or os.getcwd()
        if data.get("hook_event_name") == "SessionStart":
            sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart",
                                                                "additionalContext": session_note()}}))
            return 0
        ctx = Context.from_cwd(cwd)
        if ctx.inside(cwd):  # relative paths in a command resolve against where the agent's shell is
            ctx.base = os.path.realpath(cwd)
        if data.get("hook_event_name") == "PostToolUse":
            # The edit really happened (you approved it, or it was auto-allowed): this is what `idrt debt` counts.
            if tool == "Bash":
                cmd = tin.get("command") or ""
                paths = written_in_repo(cmd, ctx)  # not gitignored logs or build output
                if paths:
                    ledger.record_call(ctx.root, data.get("session_id", ""), tool, "-", "done", cmd, paths)
                return 0
            path = tin.get("file_path") or tin.get("notebook_path")
            if path:
                shown = ledger.rel_path(ctx.root, path) if ctx.inside(path) else path
                ledger.record_call(ctx.root, data.get("session_id", ""), tool, "-", "done", shown, [path])
            return 0
        cfg = config.load(ctx.root)
        ctx.tests_tier = config.tests_tier(cfg)
        verdict = classify_tool(tool, tin, ctx)
        decision = decide(verdict.tier, cfg)
    except Exception:  # never break the agent; fall back to the normal prompt
        return 0

    session = data.get("session_id", "")
    reason = card.render(verdict) if decision == "ask" else card.one_liner(verdict)
    if decision == "ask" and tool == "Grep" and not os.path.isfile(ctx.abspath(tin.get("path") or ".")):
        reason += ("\n\nBlocked by i-didnt-read-that. This search would print lines from a secrets file. Search a "
                   "narrower path, or use output_mode \"files_with_matches\". If you need the matching lines, tell "
                   "the user in one plain sentence why, and use `grep -r` in Bash so they approve it with a card.")
        decision = "deny"
    elif decision == "ask" and tool in READ_LIKE:
        # Claude Code's Read dialog doesn't display a hook's reason, so an "ask" there is a bare prompt.
        # Block instead and make the agent explain in chat; a deliberate `cat` goes through the Bash
        # dialog, which does show the card.
        reason += ("\n\nBlocked by i-didnt-read-that. Tell the user in one or two plain sentences what this file "
                   "is and why reading it is risky. Do not read it another way unless the user explicitly says yes; "
                   "if they do, use `cat` in Bash so they approve it with a card.")
        decision = "deny"
    elif decision == "ask" and tool in WRITE_TOOLS and not _recently_explained(ctx.root, session, verdict.files):
        # Same problem in the Edit/Write dialog: it shows the diff but not the card. First attempt is blocked so
        # the agent explains in chat; a retry of the same file within RETRY_WINDOW gets the normal diff dialog.
        reason += ("\n\nPaused by i-didnt-read-that. Before editing, tell the user in one or two plain sentences "
                   "what you're changing in this file and why it matters (the 'Touches' line above), then ask "
                   "if they want it. If they say yes, retry the exact same edit; they'll confirm it in the dialog.")
        decision = "deny"

    try:
        summary = verdict.summary
        if tool != "Bash" and summary and os.path.isabs(summary) and ctx.inside(summary):
            summary = ledger.rel_path(ctx.root, summary)  # `/stats` shows 90 chars: keep the part that matters
        ledger.record_call(ctx.root, session, tool, TIER_NAMES[verdict.tier], decision, summary, verdict.files)
    except Exception:
        pass

    if decision == "passthrough":
        return 0
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                  "permissionDecisionReason": reason}}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
