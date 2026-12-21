# Changelog

## 0.1.12 (audits 7 and 8, with re-checks)
**Closed: edit a file, then run an auto-allowed tool that executes it (no prompt at either step before).**
- Build and task definitions are high-impact, so editing one is paused: `Makefile`, `justfile`, `Taskfile.yml`,
  `Rakefile`, `build.gradle`, `gradlew`, `tox.ini`, `noxfile.py`, `.cargo/config.toml`, `.yarnrc.yml`, `pip.conf`,
  `CMakeLists.txt`, Bazel, Maven, sbt, mix, meson, mise. Confirmed live: "add a line to the build target, then run
  make build" used to run that line with no prompt; now the edit is paused and explained first.
- So are tool configs that are code or load plugins: `*.config.js/ts/mjs/cjs` (ESLint, Prettier, Vite, Webpack,
  Jest, Babel, Rollup…), `.eslintrc.js`-style files, `.pylintrc`, `mypy.ini`, `.flake8`. `conftest.py` and `pytest.ini`
  stay under the `tests` setting.
- `make TARGET` is checked by what its recipe (and its prerequisites') actually run, like `npm run`: a recipe that
  runs a project script goes to the normal prompt, so editing that script can't make `make build` run it unasked.
  Confirmed live: "change scripts/gen.py, then make build" used to run the edited script with no prompt.
  `make clean` shows the real `rm -rf …` on its card. Variables, `include`, `-C`/`-f` or an unknown target go to the
  normal prompt.
- Builds that run project build code (`cargo build/check`, `dotnet build`, `gradle build`, `mvn compile`) follow the
  `tests` setting. `*.csproj`, `Directory.Build.*`, `*.props`, `*.targets`, `nuget.config` and `buildSrc/` are paused
  when edited.
- `python -m TOOL` goes to the normal prompt when a local `TOOL.py` or `TOOL/__init__.py` would run instead of the
  installed tool (confirmed: a local `black.py` ran under `python3 -m black`).

**Also:**
- More secret files: `*.tfstate`, `.docker/config.json`, `.dockercfg`, `.kube/config`, `client_secret*.json`,
  `firebase-adminsdk*.json`, `*.jks`, `*.keystore`, `.pgpass`, `.my.cnf`, `.s3cfg`, `.boto`, `.htpasswd`, `.vault-token`,
  `.terraformrc`, `secring.gpg`, `credentials.yml.enc`.
- `git apply` checks every file the patch touches, like a direct edit; a patch it can't read goes to the normal prompt.
- `git config` for keys that make later git commands run a program (`core.fsmonitor`, `core.pager`, `diff.*`,
  `alias.x '!…'`, `filter.*`, `credential.helper`, …) gets a card.
- `git worktree add` outside the repo gets a card.
- `scripts/release.sh`: pushes `main`, waits for every CI job, and only then tags.
- README: builds limit, installing pipx.

## 0.1.11 (audit 6 and re-check)
**Closed bypasses (these ran a program or wrote files with no prompt before; each was confirmed by running it):**
- Environment variables in front of a command: `GIT_EXTERNAL_DIFF=… git diff`, `GIT_CONFIG_PARAMETERS=…`/`GIT_CONFIG_COUNT=…`
  with `git status`/`git diff`, `LD_PRELOAD`/`DYLD_*`, and the same set with `export`. These get a card; any other
  variable that isn't plainly harmless (`LANG`, `TZ`, `NO_COLOR`, `GIT_PAGER=cat`, `PYTHONPATH` inside the repo, …)
  sends a would-be auto-allowed command to the normal prompt.
- `rg --pre CMD` and `rg --hostname-bin CMD` run a program; so do `ag --pager`, `sort --compress-program` and
  `less`/`more '+!cmd'`.
- awk: `system (…)`, pipes (`print | "sh"`, `"cmd" | getline`), `print > "file"`, `-f prog.awk`, `-i inplace` and `-l`.
  Only plain text processing stays auto-allowed.
- Read-only commands that write: `sort -o`, `uniq IN OUT`, `tree -o`, `less -o`, `yq -i`, and GNU `find -fprint`/`-fls`
  are checked like any other write, so `package.json`, CI and `CLAUDE.md` targets are paused.

**Fixes:**
- Inline code after interpreter options (`python3 -I -c`, `node --no-warnings -e`, `bash -x -c`) gets its card again,
  and `python3 -I -m pytest` counts as tests.
- `jq -n env` and awk's `ENVIRON` print every environment variable, like `printenv`: they get a card.
- `date -s`/`date MMDDhhmm`, `hostname NAME` and `file -C` go to the normal prompt instead of "read-only".

## 0.1.10 (audit 5)
**Closed bypass (this was auto-allowed before):**
- A heredoc delimiter with quotes inside it (`cat <<E"OF"`, `<<E'OF'`, `<<"E"OF`) was misread, which hid the
  commands after the real closing line. The delimiter is now read as bash reads it, and a heredoc that never
  closes hides nothing: the rest is checked as commands.

**Fixes:**
- The recap format has one source: the SessionStart note reads its three lines from `SKILL.md`. The Undo command
  goes in backticks.
- `idrt --version`, and the commit check shows its version, so an old pipx install is easy to spot. README: how to
  upgrade with pipx. README: restart Claude Code after a plugin update; running sessions keep their old hooks.

## 0.1.9 (audits 3 and 4)
**Closed bypasses (these were auto-allowed before):**
- A `#` comment in a multi-line command hid every line after it (`ls # note⏎rm -rf build` was auto-allowed),
  and a `#` inside a word (`echo a#b`) cut the command short. Comments now end at their line, as in the shell.
- Quoted text that looked like a heredoc (`echo '<<EOF'`) hid the lines after it. Heredocs are only recognised
  outside quotes and comments.
- Newlines inside quoted arguments were read as command separators, which let a two-line sed script
  (`1a text⏎e cmd`) pass as plain text. Quoted newlines are now kept as text.
- `sed -i` with GNU sed commands that run programs or touch other files: `1e cmd`, `s/a/b/e`, `s/a/b/w file`,
  `w`/`W`/`r`/`R`, `{…}` blocks, or a script from a file (`-f`). These now go to the normal prompt. `sed -i` stays
  auto-allowed for plain substitutions, deletes, prints and a/i/c text.

**Fixes:**
- A SessionStart hook adds the three-line recap rule to every session, so it no longer depends on the model
  choosing to load the skill (it often didn't for small edits).
- `file`, `wc`, `stat`, `ls`, `du` on a secrets file in the repo no longer prompt: they never show its contents.
  `od`, `hexdump` and `xxd` (one file, no `-r`) count as reads.
- README: committed secret-looking files under test folders are treated as test data.
- `sed -i` arguments are parsed properly: macOS `sed -i '' …` and `-i .bak`, `-i.bak`, `-Ei`, `-e`/`--expression`
  scripts. Before, the sed script was taken for a file name ("Rewrites s/a/b").
- Reading a committed test fixture that looks like a secret (`tests/fixtures/server.pem`) goes to the normal prompt
  instead of being blocked, the same as the Grep tool. Committed keys outside test folders are still blocked.
- `idrt debt` skips gitignored files written through Bash (logs, build output).
- The after-each-Bash hook returns early when the command can't have written a file (17ms instead of 40ms).
- `/stats` on a fresh session says to try again later, not to run `idrt` in a terminal plugin users may not have.
- Tests: the config test sets `USERPROFILE` too, so it passes on Windows (CI was red on 0.1.8).

## 0.1.8 (team rollout audit)
**Closed bypasses (these were auto-allowed or showed no card before):**
- The agent's Grep tool in content mode is checked like `grep -r`: if the folder holds a secrets file that isn't
  gitignored, it's paused. File-name-only searches are unchanged.
- A repo's `.idrt.json` can no longer make `routine` or `tests` less strict than your own
  `~/.config/i-didnt-read-that/config.json`. A repo you clone can't switch your prompts off.
- Code fed to an interpreter through a heredoc (`python3 - <<'EOF'`, `node <<EOF`, `bash -s <<<…`) gets a card,
  like `python -c`. Before, it went to the normal prompt with no card.

**Teams and other machines:**
- The plugin ships `bin/idrt`, so the slash commands work without `pipx install`, and always use the plugin's own
  version.
- The hook tries `python3`, then `python`, then `py -3`, for Windows installs without `python3`.
- `/i-didnt-read-that:stats` shows this session only (`idrt stats --session ID`). Before, it showed whichever
  session in the repo wrote last.
- The tool's own commands (`idrt stats`, `debt`, `review`) are auto-allowed instead of prompting.
- `idrt install-git-hook` runs the CLI by path (no `PYTHONPATH`), skips with a note instead of blocking commits if
  Python or the package moved, refreshes an old install when re-run, and won't write into husky's generated `.husky/_`.

- `idrt debt` also counts files the agent wrote through Bash: `>`/`>>` redirects, `tee`, `sed -i`, `perl -i`.
- The hook exits non-zero on Python older than 3.8, so `hooks.json` moves on to `python` / `py -3` instead of
  going silent.
- The plugin's `idrt` refuses `install-git-hook` (its folder is replaced on every plugin update); use pipx for that.
- The Grep tool check skips secrets-like files git already tracks (test fixture keys, `.env.test`): those go to the
  normal prompt instead of blocking every search. It also starts from the agent's folder, not the repo root, and
  relative paths in Bash commands now resolve against that folder too.

**Consistency:**
- Slash commands and the skill give exact output formats, so runs and team members get the same shape of answer.
- The skill no longer asks before a high-impact edit and then gets paused again by the hook: it lets the hook pause once.
- `/stats` shows file paths relative to the repo instead of cutting off long absolute paths.
- `/stats` doesn't count its own `idrt` calls as saved prompts.
- README: minimum Claude Code version, team setup via `.claude/settings.json`, what "hook error" means.

## 0.1.7 (Windows paths)
- Windows: secret and high-impact path checks now understand `\` separators. Before, `.env` reads, edits to
  `.github\workflows\`, `package.json`, migrations and the rest were auto-allowed on Windows.
- Windows: the ledger is locked while writing (via `msvcrt`), so parallel tool calls don't fail to record.
- Ledger paths are stored with `/` on every OS, so `idrt debt`/`idrt review` agree with git's paths.

## 0.1.6 (load and corner-case audit)
**Closed bypasses (these were auto-allowed before):**
- Recursive search over a folder holding secrets: `grep -r KEY .`, `grep -rn API_KEY`, `rg --hidden`, `rg -uu`, `ag -u`, `ack`. Plain `rg` still auto-allows, since it skips hidden and gitignored files; symlinks only count when the search follows them (`grep -R`, `rg -L`). A folder too big to check goes to the normal prompt.
- Globs are checked in full: a secret that was match #201 or later of `cat *` used to be missed. More than 20,000 matches counts as risky.
- Brace lists longer than 64 items (`cat {a1,…,a300,.env}`) can no longer hide a secret.

**Robustness:**
- Commands naming thousands of files (`rm f1 … f3000`) take 0.3s instead of 20s+, which was past the 10s hook timeout.
- Secret redaction runs in linear time. Some inputs used to take seconds to minutes.
- Parallel tool calls no longer lose ledger records while the ledger is being trimmed (file lock; no-op on Windows).
- `idrt debt` and `idrt stats` skip malformed ledger lines instead of crashing.

## 0.1.5 (security and robustness audit)
**Closed bypasses (these were auto-allowed before):**
- Process substitution (`cat x > >(bash)`, `sh <(curl …)`) now goes to the normal prompt.
- Secret reads through globs (`cat .en*`), input redirects (`sort < .env`), `awk`, and symlinks pointing at secrets.
- Copying or linking a secret elsewhere (`cp .env public/`, `ln -s ~/.ssh/id_rsa …`).
- Writing files that run automatically later: `.husky/`, `.githooks/`, `.pre-commit-config.yaml`, `lefthook.yml`, `build.rs`, `node_modules/`, `.venv/`.
- Editing `.idrt.json` (the tool's own settings) is now paused like other risky edits.
- `git diff/log --output=…` and other git options that write files or run programs.
- Brace expansion (`cat .{env,x}`) and git object paths (`git show HEAD:.env`, `git cat-file -p HEAD:.env`).
- Skipping the commit check: `git commit --no-verify` / `-n`, `HUSKY=0`, `IDRT_SKIP=1`, `SKIP=…`, and changing `core.hooksPath`.
- Dumping your environment (`env`, `printenv`, `set`, `export -p`, `/proc/self/environ`).
- Reading private files in your home folder: shell histories, `~/.config/*` (e.g. the GitHub CLI token), macOS Keychains and cookies. Repos that live inside a dot-folder (like `~/.dotfiles`) aren't affected.
- Commands that use `$VARIABLES` or `$'…'` quoting go to the normal prompt, since the real paths can't be checked.

**Robustness:**
- Very long commands (over 20,000 characters) are no longer parsed; they go to the normal prompt instantly instead of stalling the hook.
- The hook can't crash on any input. It falls back to your normal prompt.
- Commit check: non-UTF-8 files, binary files, spaces and accents in file names are handled. A bad `.idrt.json` falls back to the defaults. Any internal error skips the check instead of blocking your commit.
- Merge, cherry-pick and revert commits are no longer checked.
- Pressing Ctrl+C at the commit question cancels cleanly.
- The hook exits quietly on Python older than 3.8 instead of erroring on every tool call.
- Added SECURITY.md (private reporting for bypasses) and an issue template for misclassified commands.
- `idrt install-git-hook` now inserts the check at the top of an existing shell hook, so an `exit 0` can't skip it. It refuses to touch non-shell hooks (Python, Node) instead of breaking them, and it respects `core.hooksPath` (husky).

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
