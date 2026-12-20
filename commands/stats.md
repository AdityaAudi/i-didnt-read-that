---
description: How many approval prompts i-didnt-read-that saved you this session
allowed-tools: Bash(${CLAUDE_PLUGIN_ROOT}/bin/idrt stats:*)
---

Run exactly this one command, and no others: `"${CLAUDE_PLUGIN_ROOT}/bin/idrt" stats --session ${CLAUDE_SESSION_ID}`

Show its output once, unchanged, in a single code block. Then write exactly one sentence: which risky request in the list most deserved my attention, and why. If the list has no risky requests, say that in the sentence instead. Nothing else.
