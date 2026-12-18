---
description: One prediction question about the latest change, so you know you understand it
---

Look at the latest change: run `git diff HEAD` (or `git diff --cached` if something is staged).

1. Pick the single changed function most likely to hide a bug (edge cases, error handling, boundaries).
2. Ask me ONE concrete prediction question about it, with a specific input. Example: "What does `parse_price("")` return now?" Do not show the answer.
3. Wait for my answer.
4. Then reveal the real behaviour, by reading the code or running a quick check. Say plainly whether I was right.
5. If I was right, run `idrt review <that file>` (skip if `idrt` isn't installed). If I was wrong, explain the gap in two sentences and offer to add a test that pins the behaviour.

Keep the whole exchange short. No lecture.
