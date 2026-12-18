---
description: Show files the agent changed that you never reviewed (comprehension debt)
---

Run `idrt debt`. If `idrt` isn't installed, run `python3 -m idrt.cli debt` from the plugin folder, or tell me how to install it (`pipx install` from the repo).

Then, for the top 3 files only, give me a 2-line plain-English summary each: what the agent changed and the one thing I should check. Offer `/i-didnt-read-that:quiz` on the riskiest one.
