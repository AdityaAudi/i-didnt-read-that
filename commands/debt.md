---
description: Show files the agent changed that you never reviewed (comprehension debt)
allowed-tools: Bash(${CLAUDE_PLUGIN_ROOT}/bin/idrt debt), Bash(git diff:*)
---

Run `"${CLAUDE_PLUGIN_ROOT}/bin/idrt" debt` and show its output once, unchanged, in a single code block.

If it lists no files, stop there.

Otherwise, for the top 3 files only, read the change (`git diff HEAD -- <file>`) and write exactly two plain-English lines each, under 25 words apiece: "What changed:" and "Check:" (the one thing I should check). Then offer `/i-didnt-read-that:quiz` on the riskiest of them, in one line. No other commentary.
