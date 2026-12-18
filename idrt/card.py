"""Render a verdict as a short card a tired human will actually read."""
from __future__ import annotations

from .rules import RISKY, Verdict

ICON = {0: "🟢", 1: "🟢", 2: "🟡", 3: "🔴"}


def render(v: Verdict, max_cmd: int = 160) -> str:
    top = v.top
    risky = [f for f in v.findings if f.tier == RISKY]
    lines = [f"{ICON[top.tier]} i-didnt-read-that · {'RISKY' if top.tier == RISKY else 'check this'}"]
    lines.append(f"What:       {top.what}")
    if top.touches:
        lines.append(f"Touches:    {top.touches}")
    if top.undo:
        lines.append(f"Undo?       {top.undo}")
    if top.worst:
        lines.append(f"Worst case: {top.worst}")
    if len(risky) > 1:
        lines.append(f"Also risky: " + "; ".join(f.what for f in risky if f is not top)[:200])
    if v.summary and v.summary not in top.what:
        s = v.summary if len(v.summary) <= max_cmd else v.summary[:max_cmd] + "…"
        lines.append(f"Request:    {s}")
    return "\n".join(lines)


def one_liner(v: Verdict) -> str:
    return f"idrt auto-allowed: {v.top.what}"[:200]
