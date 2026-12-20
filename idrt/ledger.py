"""Local, append-only record of what the agent asked for and what you reviewed.

Stored outside your repo, in $XDG_STATE_HOME/i-didnt-read-that (default ~/.local/state/i-didnt-read-that),
one file per repo. Nothing ever leaves your machine.

Commands are redacted before they're written (tokens, passwords, keys, credentials in URLs), and each file
is trimmed to its most recent MAX_LINES entries so it can't grow forever.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import time

try:
    import fcntl
    msvcrt = None
except ImportError:  # Windows
    fcntl = None
    try:
        import msvcrt
    except ImportError:
        msvcrt = None

MAX_LINES = 5000
_TRIM_AT_BYTES = 2 * 1024 * 1024
REDACTED = "[REDACTED]"

# Every pattern here must run in linear time: no two adjacent unbounded repeats that can match the same text.
_SECRET_NAME = re.compile(r"(?i)pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth")
# `NAME=` / `NAME:`. Starts only at the beginning of a name, so a long run like `a.a.a.a…` can't backtrack from every
# position. Whether the name looks secret is checked afterwards, and only then is the value after it redacted.
_NAME_SEP = re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+[ \t]*[=:][ \t]*")
_VALUE = re.compile(r"(['\"]?)[^\s'\"]+\1")


def _redact_assignments(text: str) -> str:
    out, pos = [], 0
    for m in _NAME_SEP.finditer(text):
        if m.start() < pos or not _SECRET_NAME.search(m.group(0)):
            continue
        v = _VALUE.match(text, m.end())
        if v:
            out += [text[pos:m.end()], REDACTED]
            pos = v.end()
    return "".join(out) + text[pos:]


_SECRET_PATTERNS = [
    # Authorization headers and bearer/basic tokens
    (re.compile(r"(?i)(authorization[ \t]*:[ \t]*(?:(?:bearer|basic|token|digest)[ \t]+)?)[^\s'\"]+"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1" + REDACTED),
    # NAME=value / NAME: value where the name looks secret
    (None, _redact_assignments),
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
        text = repl(text) if pat is None else pat.sub(repl, text)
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


@contextlib.contextmanager
def _locked(path: str, exclusive: bool):
    """Appends share the lock; trimming takes it alone, so no append lands in a file that's about to be replaced.
    Several hooks run at once when the agent makes parallel tool calls. Windows has no shared lock, so there
    every append takes it alone too (each holds it for one short write)."""
    if fcntl is not None:
        with open(path + ".lock", "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(lk, fcntl.LOCK_UN)
    elif msvcrt is not None:
        with open(path + ".lock", "a+") as lk:
            lk.seek(0)
            msvcrt.locking(lk.fileno(), msvcrt.LK_LOCK, 1)  # retries for ~10s, then OSError (callers handle it)
            try:
                yield
            finally:
                lk.seek(0)
                msvcrt.locking(lk.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        yield


def _trim(path: str) -> None:
    try:
        if os.path.getsize(path) < _TRIM_AT_BYTES:
            return
        with _locked(path, exclusive=True):
            if os.path.getsize(path) < _TRIM_AT_BYTES:  # another process trimmed it while we waited
                return
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()[-MAX_LINES:]
            tmp = f"{path}.{os.getpid()}.tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as fh:
                    fh.writelines(lines)
                os.replace(tmp, path)
            finally:
                if os.path.exists(tmp):
                    os.remove(tmp)
    except OSError:
        pass


def _append(path: str, rec: dict) -> None:
    with _locked(path, exclusive=False):
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    _trim(path)


def _valid(rec) -> bool:
    """Skip lines that aren't records we wrote (hand edits, truncated writes), so readers can trust the fields."""
    if not isinstance(rec, dict) or isinstance(rec.get("ts"), bool) or not isinstance(rec.get("ts"), (int, float)):
        return False
    files = rec.get("files", [])
    if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        return False
    return all(isinstance(rec.get(k, ""), str) for k in ("session", "tool", "tier", "decision", "summary", "how", "note"))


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
                    rec = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if _valid(rec):
                    out.append(rec)
    except OSError:
        pass
    return out


def _rel(root: str, f: str) -> str:
    p = f if os.path.isabs(f) else os.path.join(root, f)
    return rel_path(root, p)


def rel_path(root: str, p: str) -> str:
    """How files are stored: relative to the repo, `/`-separated on every OS (so Windows matches git's paths)."""
    rel = os.path.relpath(os.path.realpath(p), root)
    return rel.replace(os.sep, "/") if os.sep != "/" else rel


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
