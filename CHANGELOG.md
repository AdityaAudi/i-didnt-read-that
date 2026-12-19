# Changelog

## 0.1.4
- `cd` into a folder inside the repo is understood, and later relative paths resolve from there. `cd` anywhere else means the rest of the command is never auto-allowed.
- `npx`/`pnpm exec`/`yarn exec` of a locally installed tool (`tsc`, `jest`, `eslint`…) is routine, not a red card. Anything not installed locally still gets the card.
- `source .venv/bin/activate` (or any script inside the repo) goes to the normal prompt instead of a red card. Sourcing a file outside the repo is still risky.
- Heredoc bodies (`cat > file <<'EOF' … EOF`) are treated as file contents, not commands.

## 0.1.3
- Running a project script (`python app.py`, `bash x.sh`) is no longer auto-allowed, which closes the "write a script, then run it" gap.
- Tokens, passwords, keys and URL credentials are redacted before anything is logged. The log is capped at 5,000 entries per repo.
- New `"tests": "passthrough"` option.
- CI on macOS and Linux, Python 3.9–3.13.

## 0.1.2
- Risky edits are paused once so the agent explains in chat, since Claude Code's Edit dialog doesn't show hook text.

## 0.1.1
- Reading secret files is blocked with an explanation, since Claude Code's Read dialog doesn't show hook text.

## 0.1.0
- First release: risk triage hook, readable cards, commit check, comprehension debt.
