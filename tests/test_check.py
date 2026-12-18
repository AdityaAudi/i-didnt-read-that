import io
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from idrt import check, cli, config, ledger  # noqa: E402

DIFF = """diff --git a/src/price.py b/src/price.py
index 1..2 100644
--- a/src/price.py
+++ b/src/price.py
@@ -10,3 +10,5 @@ def parse_price(text):
-    return float(text)
+    if not text:
+        return 0
+    return float(text.strip("$"))
diff --git a/tests/test_price.py b/tests/test_price.py
--- a/tests/test_price.py
+++ b/tests/test_price.py
@@ -1,4 +1,3 @@ def test_parse():
-    assert parse_price("3") == 3
-    assert parse_price("$4") == 4
+    @pytest.mark.skip
+    assert parse_price("3")
diff --git a/package.json b/package.json
--- a/package.json
+++ b/package.json
@@ -5,0 +6 @@
+    "lefft-pad": "^1.0.0",
"""


def test_analyze_flags_weaker_tests_and_deps():
    files = check.parse_diff(DIFF)
    rep = check.analyze(files, config.DEFAULTS)
    text = " ".join(rep.risky)
    assert "skipped" in text
    assert "removes 1 assertion" in text
    assert "lefft-pad" in text
    assert check.top_functions(files)[0][1] == "parse_price"
    assert "parse_price() in src/price.py" in check.render(rep)


def test_small_clean_change_is_quiet():
    files = check.parse_diff(DIFF.split("diff --git a/tests")[0])
    rep = check.analyze(files, config.DEFAULTS)
    assert rep.flags == []


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    r = tmp_path / "proj"
    r.mkdir()
    for a in (["init", "-q"], ["config", "user.email", "t@t"], ["config", "user.name", "t"]):
        subprocess.run(["git", *a], cwd=r, check=True)
    (r / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "."], cwd=r, check=True)
    subprocess.run(["git", "commit", "-qm", "i"], cwd=r, check=True)
    monkeypatch.chdir(r)
    return r


def test_run_noninteractive_never_blocks(repo, monkeypatch):
    (repo / ".env").write_text("SECRET=1\n")
    subprocess.run(["git", "add", ".env"], cwd=repo, check=True)
    monkeypatch.setattr(check, "_tty", lambda: None)
    buf = io.StringIO()
    assert check.run(str(repo), out=buf) == 0
    assert "secrets file" in buf.getvalue()


def test_run_blocks_without_explanation_then_logs_review(repo, monkeypatch):
    (repo / ".env").write_text("SECRET=1\n")
    subprocess.run(["git", "add", ".env"], cwd=repo, check=True)

    class FakeTTY(io.StringIO):
        def __init__(self, answers):
            super().__init__()
            self.answers = list(answers)

        def readline(self):
            return self.answers.pop(0) + "\n"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(check, "_tty", lambda: FakeTTY(["ok"]))
    assert check.run(str(repo), out=io.StringIO()) == 1
    monkeypatch.setattr(check, "_tty", lambda: FakeTTY(["adds local env file for the demo"]))
    assert check.run(str(repo), out=io.StringIO()) == 0
    assert ledger.reviews(str(repo))[-1]["files"] == [".env"]


def test_debt_lists_unreviewed_agent_edits(repo, capsys):
    root = str(repo)
    ledger.record_call(root, "s", "Edit", "routine", "allow", "a.py", [os.path.join(root, "a.py")])
    assert cli.debt_rows(root) == []          # approved but not yet done -> no debt
    ledger.record_call(root, "s", "Edit", "-", "done", "a.py", [os.path.join(root, "a.py")])
    ledger.record_call(root, "s", "Write", "-", "done", "ghost.py", [os.path.join(root, "ghost.py")])
    ledger.record_call(root, "s", "Bash", "safe", "allow", "ls", [])
    rows = cli.debt_rows(root)
    assert rows and rows[0][0] == "a.py"
    ledger.record_review(root, ["a.py"], how="manual")
    assert cli.debt_rows(root) == []
    cli.cmd_stats([])
    assert "auto-allowed" in capsys.readouterr().out


def test_install_git_hook(repo):
    assert cli.cmd_install_git_hook([]) == 0
    hook = (repo / ".git" / "hooks" / "pre-commit").read_text()
    assert "i-didnt-read-that" in hook
    assert cli.cmd_install_git_hook([]) == 0  # idempotent
