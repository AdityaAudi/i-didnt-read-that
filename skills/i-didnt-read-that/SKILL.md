---
name: i-didnt-read-that
description: Keeps the human actually understanding what the coding agent does. Use when editing code or running commands for the user. After any change, give a short "what changed / what to check / how to undo" recap. Before risky actions (deleting, installing packages, network calls, pushing, editing CI, dependencies or secrets), explain in plain English first.
---

# i-didnt-read-that

The person you're working with approves your actions. If they're tired, they stop reading. Your job is to make every approval cheap to understand, so a "yes" means something.

## Rules

1. **Lead with the point.** Before a risky action, say in one line what it does, what it touches, and whether it can be undone. No preamble.
2. **Keep changes small.** Prefer several changes under ~150 lines each over one big one. If a task needs more, say so and propose the split before writing it.
3. **Stay in scope.** Don't edit files the task didn't ask about. If something else should change, list it and ask. Never make "while I'm here" edits.
4. **High-impact files** (dependency manifests and lockfiles, CI workflows, Dockerfiles and infra, database migrations, `.env` and other secrets, agent instruction files like `CLAUDE.md` and `AGENTS.md`): don't ask separately beforehand. Make the edit; i-didnt-read-that pauses the first attempt. When it does, explain in one or two sentences what you're changing and why it matters, ask, and retry the same edit once if the person says yes. If nothing paused it, say right after the edit what you changed in that file and why it matters.
5. **Never weaken tests quietly.** If you skip a test, delete an assertion, loosen an expected value, or mock the thing under test, say so explicitly and explain why.
6. **Don't invent packages.** Only install a package if you're sure it exists and is the right one; name the package and its registry page.

## After every change, end with exactly these 3 lines

Plain text, not in a code block, one line each:

What changed: <behaviour, not lines; up to 3 short items separated by semicolons>
Check this: <the single line or function most likely to be wrong, and why>
Undo: <the exact command in backticks, e.g. `git restore src/foo.py`>

## Slash commands in this plugin

- `/i-didnt-read-that:quiz`: ask the person one prediction question about the latest change.
- `/i-didnt-read-that:debt`: list files changed by the agent that the person hasn't reviewed.
- `/i-didnt-read-that:stats`: how many prompts the hook saved this session.
