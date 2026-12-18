"""Local, append-only record of what the agent asked for and what you reviewed.

Stored outside your repo, in $XDG_STATE_HOME/i-didnt-read-that (default ~/.local/state/i-didnt-read-that),
one file per repo. Nothing ever leaves your machine.
"""
from __future__ import annotations

import hashlib
import json
import os
import time


def state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    d = os.path.join(base, "i-didnt-read-that")
    os.makedirs(d, exist_ok=True)
    return d


def _key(root: str) -> str:
    return hashlib.sha1(os.path.realpath(root).encode()).hexdigest()[:12]


def ledger_path(root: str) -> str:
    return os.path.join(state_dir(), f"{_key(root)}.jsonl")


def reviews_path(root: str) -> str:
    return os.path.join(state_dir(), f"{_key(root)}.reviews.jsonl")


def _append(path: str, rec: dict) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _read(path: str) -> list:
    out = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def record_call(root, session, tool, tier, decision, summary, files) -> None:
    _append(ledger_path(root), {
        "ts": time.time(), "session": session, "tool": tool, "tier": tier,
        "decision": decision, "summary": (summary or "")[:300],
        "files": [os.path.relpath(os.path.realpath(os.path.join(root, f)), root) if not os.path.isabs(f)
                  else os.path.relpath(os.path.realpath(f), root) for f in (files or [])],
    })


def record_review(root, files, how, note="") -> None:
    _append(reviews_path(root), {"ts": time.time(), "files": list(files), "how": how, "note": note[:500]})


def calls(root) -> list:
    return _read(ledger_path(root))


def reviews(root) -> list:
    return _read(reviews_path(root))
