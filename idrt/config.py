"""Settings. Looked up in ~/.config/i-didnt-read-that/config.json, then <repo>/.idrt.json.
The repo file wins, except that it can't make "routine" or "tests" less strict than your own file.

{
  "routine": "allow",          // allow | passthrough | ask    (edits inside the repo git can undo, local git ops)
  "tests": "routine",          // safe | routine | passthrough | risky  (tests run project code, including code
                               //   the agent just wrote; "passthrough" leaves them to the agent's normal prompt)
  "big_diff_lines": 300,       // commit check: above this, ask for an explanation
  "big_diff_files": 15,
  "require_explanation": true, // commit check: block until you write one sentence (interactive terminals only)
  "quiz": true                 // commit check: offer one prediction question
}
"""
from __future__ import annotations

import json
import os

from .rules import RISKY, ROUTINE, SAFE, UNKNOWN

DEFAULTS = {
    "routine": "allow",
    "tests": "routine",
    "big_diff_lines": 300,
    "big_diff_files": 15,
    "require_explanation": True,
    "quiz": True,
}

_TIERS = {"safe": SAFE, "routine": ROUTINE, "passthrough": UNKNOWN, "risky": RISKY}
# Settings that decide what runs without a prompt, least strict first. A repo's .idrt.json can make these
# stricter than your own config but never looser: a repo you just cloned shouldn't switch your prompts off.
_STRICTNESS = {"routine": ["allow", "passthrough", "ask"], "tests": ["safe", "routine", "passthrough", "risky"]}


def _read(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if k in DEFAULTS} if isinstance(data, dict) else {}


def load(root: str | None = None) -> dict:
    user = _read(os.path.expanduser("~/.config/i-didnt-read-that/config.json"))
    repo = _read(os.path.join(root, ".idrt.json")) if root else {}
    cfg = _validate({**DEFAULTS, **user, **repo})  # repo wins for the commit-check settings
    floor = _validate({**DEFAULTS, **user})
    for k, order in _STRICTNESS.items():
        cfg[k] = max(cfg[k], floor[k], key=order.index)
    return cfg


def _validate(cfg: dict) -> dict:
    """Fall back to the default for any value with the wrong type or an unknown choice."""
    if not isinstance(cfg.get("routine"), str) or cfg["routine"] not in ("allow", "passthrough", "ask"):
        cfg["routine"] = DEFAULTS["routine"]
    if not isinstance(cfg.get("tests"), str) or cfg["tests"] not in _TIERS:
        cfg["tests"] = DEFAULTS["tests"]
    for k in ("big_diff_lines", "big_diff_files"):
        v = cfg.get(k)
        if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
            cfg[k] = DEFAULTS[k]
    for k in ("require_explanation", "quiz"):
        if not isinstance(cfg.get(k), bool):
            cfg[k] = DEFAULTS[k]
    return cfg


def tests_tier(cfg: dict) -> int:
    return _TIERS.get(str(cfg.get("tests", "routine")), ROUTINE)
