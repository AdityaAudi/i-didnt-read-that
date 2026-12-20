---
description: One prediction question about the latest change, so you know you understand it
allowed-tools: Bash(git status:*), Bash(git diff:*), Bash(${CLAUDE_PLUGIN_ROOT}/bin/idrt review:*)
---

Find the latest change: run `git status --porcelain` and `git diff HEAD` (in a repo with no commits yet, `git diff --cached`). Also read any new untracked code files (`??` in the status), but not secrets files like `.env`. If nothing has changed, say so in one line and stop.

1. Pick the single changed function most likely to hide a bug (edge cases, error handling, boundaries).
2. Ask me ONE concrete prediction question about it, with a specific input. Format: one line naming the function and its file, then the question in bold, e.g. **What does `parse_price("")` return now?** Do not show the answer, and nothing else.
3. Wait for my answer.
4. Then reveal the real behaviour, by reading the code or running a quick check. Say plainly whether I was right.
5. If I was right, run `"${CLAUDE_PLUGIN_ROOT}/bin/idrt" review <that file>`. If I was wrong, explain the gap in two sentences and offer to add a test that pins the behaviour.

Keep the whole exchange short. No lecture.
