"""Local, append-only record of what the agent asked for and what you reviewed.

Stored outside your repo, in $XDG_STATE_HOME/i-didnt-read-that (default ~/.local/state/i-didnt-read-that),
one file per repo. Nothing ever leaves your machine.

Commands are redacted before they're written (tokens, passwords, keys, credentials in URLs), and each file
is trimmed to its most recent MAX_LINES entries so it can't grow forever.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

MAX_LINES = 5000
_TRIM_AT_BYTES = 2 * 1024 * 1024
REDACTED = "[REDACTED]"

_SECRET_PATTERNS = [
    # Authorization headers and bearer/basic tokens
    (re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic|token|digest)?\s*)[^\s'\"]+"), r"\1" + REDACTED),
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1" + REDACTED),
    # NAME=value / NAME: value where the name looks secret
    (re.compile(r"(?i)\b([A-Z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
                r"credential|auth)[A-Z0-9_.-]*\s*[=:]\s*)(['\"]?)[^\s'\"]+\2"), r"\1" + REDACTED),
    # --password=x / --password x / --token x / -p'x' style flags
    (re.compile(r"(?i)(--(?:password|passwd|token|secret|api-key|apikey|auth)(?:=|\s+))(['\"]?)[^\s'\"]+\2"),
     r"\1" + REDACTED),
    # user:password@host in URLs
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+(@)"), r"\1" + REDACTED + r"\2"),
    # well-known token formats
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
                r"sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|"
                r"npm_[A-Za-z0-9]{36}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"), REDACTED),
]


def redact(text: str) -> str:
    for pat, repl in _SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return text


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


def _trim(path: str) -> None:
    try:
        if os.path.getsize(path) < _TRIM_AT_BYTES:
            return
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()[-MAX_LINES:]
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
        os.replace(tmp, path)
    except OSError:
        pass


def _append(path: str, rec: dict) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    _trim(path)


def _read(path: str, tail_bytes: int | None = None) -> list:
    out = []
    try:
        with open(path, "rb") as fh:
            if tail_bytes:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - tail_bytes))
                if size > tail_bytes:
                    fh.readline()  # drop the partial first line
            for raw in fh:
                try:
                    out.append(json.loads(raw.decode("utf-8")))
                except (ValueError, UnicodeDecodeError):
                    continue
    except OSError:
        pass
    return out


def _rel(root: str, f: str) -> str:
    p = f if os.path.isabs(f) else os.path.join(root, f)
    return os.path.relpath(os.path.realpath(p), root)


def record_call(root, session, tool, tier, decision, summary, files) -> None:
    _append(ledger_path(root), {
        "ts": time.time(), "session": session, "tool": tool, "tier": tier,
        "decision": decision, "summary": redact((summary or "")[:2000])[:300],
        "files": [_rel(root, f) for f in (files or [])],
    })


def record_review(root, files, how, note="") -> None:
    _append(reviews_path(root), {"ts": time.time(), "files": list(files), "how": how, "note": redact(note[:2000])[:500]})


def calls(root, tail_bytes: int | None = None) -> list:
    return _read(ledger_path(root), tail_bytes)


def reviews(root) -> list:
    return _read(reviews_path(root))
