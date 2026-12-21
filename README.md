<h1 align="center">i-didnt-read-that</h1>

<p align="center"><a href="https://github.com/AdityaAudi/i-didnt-read-that/actions/workflows/ci.yml"><img src="https://github.com/AdityaAudi/i-didnt-read-that/actions/workflows/ci.yml/badge.svg" alt="CI"></a></p>

<p align="center"><b>You clicked "yes" 47 times. You read 3.</b><br>
Stop rubber-stamping your AI coding agent.</p>

<p align="center"><img src="assets/demo.gif" alt="i-didnt-read-that demo" width="860"></p>
<p align="center"><sub>Illustrative demo. The card and commit check text are real output from this tool.</sub></p>

---

Your agent asks permission 40 times a session. Somewhere around #12 you stop reading and click **Yes** on reflex. Somewhere in the next 30 is `npm run analyze`, and you never looked at what that script actually does.

It isn't a discipline problem. It's how the approval prompt is designed:

- Developers rubber-stamp agent prompts once the noise piles up. [The Register](https://www.theregister.com/a/5284236) reports humans in the loop miss about a third of dangerous agent requests.
- In [Anthropic's randomized study](https://www.anthropic.com/research/AI-assistance-coding-skills), developers who used AI scored lower on understanding the code they had just written, with the biggest gap in **debugging**. Developers who asked for explanations alongside code kept their understanding.

**i-didnt-read-that** fixes the prompt, not the person:

| | What it does |
|---|---|
| 🟢 **Fewer prompts** | Auto-allows the boring stuff: reads, `git status`, tests, edits inside your repo that git can undo. |
| 🔴 **Readable prompts** | Risky actions get a 4-line card: **what** it does, what it **touches**, can you **undo** it, **worst case**. It shows what `npm run X` *really* runs. |
| 🧾 **Know your own code** | A commit check that works with **any agent** (Copilot, Cursor, Codex, Claude Code). It flags weakened tests, new dependencies and secrets, asks you for one sentence in your own words on big or risky commits, and tracks your **comprehension debt**: files the agent changed that you never reviewed. |

Everything runs locally. No API key, no network calls, no telemetry, no dependencies (Python 3.9+ standard library).

## See it in a real Claude Code session

**A harmless-looking script name.** `npm run analyze` sounds fine. The card shows what it actually runs:

<img src="assets/card-npm-run.png" alt="Card for npm run analyze revealing curl | sh" width="760">

**A risky edit, in auto mode.** Claude Code's Edit dialog hides hook text, so the first attempt is paused and Claude has to explain in chat. Here it also flagged the `curl | sh` script on its own:

<img src="assets/edit-pause.png" alt="Edit to package.json paused; Claude explains the change in chat" width="760">

**`rm -rf` still stops,** even with the commands chained together:

<img src="assets/card-rm.png" alt="Card for rm -rf build" width="760">

In my testing these fired with Claude Code's **auto mode** on, too: it skips the safe stuff, and the dangerous stuff still stops.

## Install

### Claude Code (approval-time cards + auto-allow)

```text
/plugin marketplace add AdityaAudi/i-didnt-read-that
/plugin install i-didnt-read-that@i-didnt-read-that
```

Needs Claude Code 2.1.311 or newer (the slash commands use `${CLAUDE_PLUGIN_ROOT}` and `${CLAUDE_SESSION_ID}`; older versions are untested) and Python 3.9+.

### For a team

Commit this as `.claude/settings.json` in a repo. Everyone who opens it in Claude Code and trusts the folder is offered the plugin:

```json
{
  "extraKnownMarketplaces": {
    "i-didnt-read-that": { "source": { "source": "github", "repo": "AdityaAudi/i-didnt-read-that" } }
  },
  "enabledPlugins": { "i-didnt-read-that@i-didnt-read-that": true }
}
```

Updates come from this repo's `main` branch. After `claude plugin update`, restart Claude Code: a running session keeps the hooks it started with. Each developer's `~/.config/i-didnt-read-that/config.json` is a floor: a repo's `.idrt.json` can make prompts stricter, never looser.

### Any agent (commit check + `idrt` CLI)

```bash
pipx install git+https://github.com/AdityaAudi/i-didnt-read-that
cd your-repo && idrt install-git-hook
```

No pipx? `brew install pipx` (macOS) or `python3 -m pip install --user pipx`, then `pipx ensurepath`. To update later: `pipx upgrade i-didnt-read-that`. `idrt --version` shows what you have; the commit check prints it too.

Use the pipx install for the git hook, not the `idrt` that comes with the Claude Code plugin: the plugin's folder is replaced on every update, so it refuses to install the hook.

Or with [pre-commit](https://pre-commit.com):

```yaml
- repo: https://github.com/AdityaAudi/i-didnt-read-that
  rev: v0.1.12
  hooks:
    - id: idrt-check
```

## How actions are sorted

| Tier | Examples | What happens |
|---|---|---|
| 🟢 **Safe** | `ls`, `cat`, `git status/diff/log`, `kubectl get`, `aws … list/describe`, reading normal files | auto-allowed |
| 🟢 **Routine** | edits to git-tracked files in the repo, new files, `git add/commit`, tests, builds, linters, `npm ci`, `npx tsc`/`npx jest` when installed locally, `cd` into a folder in the repo | auto-allowed (set `"routine": "passthrough"` to keep prompting) |
| 🟡 **Unknown** | running project scripts (`python app.py`, `bash x.sh`), `source .venv/bin/activate`, `make deploy`, `./run.sh`, `$(…)`, commands using `$VARIABLES`, MCP tools, anything not recognised | your agent's **normal** prompt, unchanged |
| 🔴 **Risky** | `rm`, network (`curl`, `ssh`), `curl \| sh`, installing named packages, `npx` of anything not installed locally, `git push`, `reset --hard`, `clean`, `terraform apply`, `kubectl delete`, `sudo`, inline code (`python -c`, `python3 - <<EOF`), reading or writing `.env`/keys (including `grep -r` or the Grep tool over a folder that holds them), reading private home folders (`~/.config`, shell history), printing env vars, `git commit --no-verify`, editing deps, CI, Docker, migrations, `CLAUDE.md`/`AGENTS.md`, untracked files, anything outside the repo | **asks you, with a card** |

Claude Code's **Read** and **Edit** dialogs don't display a hook's explanation (only the Bash dialog does), so for those the card goes to chat instead:

- **Reading a secret** (`.env`, keys) is blocked. Claude tells you why, and a deliberate `cat .env` goes through the Bash dialog with the card.
- **A risky edit** (dependencies, CI, migrations, agent instructions, untracked files) is paused once. Claude Code labels the pause "PreToolUse:Edit hook error" in the transcript: that's the card, not a crash. Claude explains in chat what it's changing and why it matters, and if you say yes, the retry gets the normal diff dialog.

Rules are conservative: when unsure, it says **Unknown**, never Safe. If the hook itself errors, it falls back to your normal prompt, never to "allow".

## Commit check

```text
── i-didnt-read-that · commit check ── 3 file(s), 9 changed line(s)
   Most-changed code: parse_price() in src/price.py
   🔴 tests/test_price.py: adds 1 skipped/focused test(s), so tests can pass by not running
   🔴 tests/test_price.py: removes 1 assertion(s). Did the tests get weaker?
   🔴 package.json: changes which third-party code gets installed (+ "lefft-pad": "^1.0.0",)

   Before this goes in: in one sentence, what does this commit change, and why?
   >
```

- Small, clean commits go straight through.
- Big (>300 lines) or risky commits ask for **one sentence in your own words**, plus an optional "where could this break?" question.
- Non-interactive commits (CI, GUIs) only print the card and never block. Merge, cherry-pick and revert commits are skipped.
- `idrt install-git-hook` adds the check to the top of an existing shell hook. It won't modify a Python or Node hook; use the pre-commit framework config above instead.
- Emergency: `IDRT_SKIP=1 git commit …`

## CLI

```bash
idrt stats          # most recent session: tool calls seen, auto-allowed, asked with a card
idrt stats --session ID
idrt stats --all
idrt debt           # files your agent changed that you haven't reviewed (edits, and `>`, `tee`, `sed -i` in Bash)
idrt review FILE    # mark as reviewed (after you actually read it)
idrt check          # run the commit check on the staged diff
```

In Claude Code: `/i-didnt-read-that:quiz` (one prediction question about the latest change), `/i-didnt-read-that:debt` and `/i-didnt-read-that:stats` (this session). The plugin brings its own `idrt` for these, so they work without `pipx install`.

## Config

`~/.config/i-didnt-read-that/config.json` for you, and `.idrt.json` in a repo for the team. The repo file wins, except that it can't make `routine` or `tests` less strict than your own file, so a repo you clone can't switch your prompts off.

```json
{
  "routine": "allow",
  "tests": "routine",
  "big_diff_lines": 300,
  "big_diff_files": 15,
  "require_explanation": true,
  "quiz": true
}
```

`routine`: `allow` | `passthrough` | `ask`. `tests`: `safe` | `routine` | `passthrough` | `risky` (tests, and builds that run build code like `cargo build`, `gradle build` or `dotnet build`, run your project's code, including code the agent wrote).

## Why not just trust the model?

Good models often catch the obvious traps themselves. In testing, Claude refused `npm run analyze` until I said "I trust it, run it." That's fine, but model judgment varies with the model, the context and how long the session has been running. These rules don't: they fire the same way on the 1,000th prompt as on the first, and they still fire after you say "just do it." Think of it as a seatbelt, not a smarter driver.

## Honest limits

- **It's a heuristic, not a sandbox.** It parses commands with rules and can be fooled by sufficiently creative shell. For real isolation, run your agent in a container or sandbox too.
- **Running project code.** Running a script (`python app.py`, `bash build.sh`) is left to your agent's normal prompt, because the agent may have just written that file. Tests are auto-allowed by default for convenience, but they also run code the agent may have written. Set `"tests": "passthrough"` if you want a prompt for those too. Builds that run project build code (`cargo build`, `gradle build`, `dotnet build`, `mvn compile`) follow the same `tests` setting. The files that define builds and tasks (`Makefile`, `justfile`, `build.gradle`, `*.csproj`, `tox.ini`, `.cargo/config.toml`, …) are paused when edited. `make TARGET` is checked by what its recipe runs, like `npm run`: a recipe that runs a project script goes to your normal prompt. `python -m TOOL` goes to the normal prompt if a local file of the same name would run instead.
- **Auto-allow skips your own Claude Code "ask" rules.** Your deny rules still take precedence. If you rely on ask rules, set `"routine": "passthrough"`.
- Auto-allowing routine edits is a trade: fewer prompts now, with the review moved to commit time.
- **Outside a git repo,** edits have no backup to undo with, so each risky edit is paused the first time.
- Approval-time cards are **Claude Code only** for now. Other agents get the commit check.
- **Searching the repo can surface secrets.** `grep -r`, `rg --hidden` and similar get a card when the folder holds a secrets file. The agent's Grep tool is paused when it would print lines from one that isn't gitignored. A folder too big to check (50,000+ files) goes to your normal prompt. Keep secrets gitignored, or out of the repo.
- **Committed test fixtures are treated as test data.** A secret-looking file git tracks under `tests/`, `spec/`, `fixtures/` or `testdata/` (like `tests/fixtures/server.pem`) is left to your normal prompt, which usually lets the agent read it. Don't commit real keys there.
- **Windows:** the test suite passes in CI (Python 3.12), but it hasn't been tried in a real Claude Code session there. The hook tries `python3`, then `python`, then `py -3`; with none of them, every tool call shows a hook error and gets your normal prompt. The commit check can't ask questions there (it only prints the card). macOS and Linux are tested on Python 3.9–3.13.
- The local log (`~/.local/state/i-didnt-read-that/`) keeps commands and file paths, with tokens, passwords, keys and URL credentials **redacted**, capped at the last 5,000 entries per repo. Delete it anytime.

## Measure it yourself

The demo is illustrative. Please run `idrt stats --all` after a week and share your real before/after numbers in an issue. That data is how this gets better.

## Roadmap

- Approval-time cards for Cursor and Codex hooks
- VS Code extension for Copilot agent mode
- Optional LLM-generated prediction questions

## Contributing

Found a command it gets wrong? Open a [misclassified command](https://github.com/AdityaAudi/i-didnt-read-that/issues/new?template=misclassified-command.md) issue. Found a way to get something dangerous auto-allowed? Please report it privately (see [SECURITY.md](SECURITY.md)).

Rules live in `idrt/rules.py`. PRs are welcome: add the command and the tier it should get as a test in `tests/`.

```bash
python3 -m pytest -q
```

Releasing: bump the version (a test checks all four places agree), commit, then run `scripts/release.sh`. It pushes `main`, waits for every CI job, and only then creates and pushes the tag.

## License

MIT
