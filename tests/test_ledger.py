import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from idrt import ledger  # noqa: E402
from idrt.ledger import REDACTED, redact  # noqa: E402

import pytest  # noqa: E402


@pytest.mark.parametrize("cmd,secret", [
    ("curl -H 'Authorization: Bearer abc.def.ghi' https://api.x", "abc.def.ghi"),
    ('curl -H "Authorization: token ghp_aaaaaaaaaaaaaaaaaaaaaaaa" x', "ghp_aaaaaaaaaaaaaaaaaaaaaaaa"),
    ("export API_KEY=supersecret123 && run", "supersecret123"),
    ("DB_PASSWORD='hunter2' ./start", "hunter2"),
    ("mysql --password=hunter2 -u root", "hunter2"),
    ("tool --token abcdef123456", "abcdef123456"),
    ("git clone https://bob:pa55word@github.com/x/y", "pa55word"),
    ("echo sk-ABCDEFGHIJKLMNOPQRSTUVWX", "sk-ABCDEFGHIJKLMNOPQRSTUVWX"),
    ("aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
])
def test_redacts_secrets(cmd, secret):
    out = redact(cmd)
    assert secret not in out and REDACTED in out


@pytest.mark.parametrize("cmd", ["git status", "npm run build", "ls -la src", "pytest -q tests/test_auth.py"])
def test_leaves_normal_commands_alone(cmd):
    assert redact(cmd) == cmd


def test_ledger_redacts_and_trims(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(ledger, "_TRIM_AT_BYTES", 2000)
    monkeypatch.setattr(ledger, "MAX_LINES", 10)
    root = str(tmp_path)
    ledger.record_call(root, "s", "Bash", "risky", "ask", "curl -H 'Authorization: Bearer TOPSECRET' x", [])
    raw = open(ledger.ledger_path(root)).read()
    assert "TOPSECRET" not in raw
    for i in range(200):
        ledger.record_call(root, "s", "Bash", "safe", "allow", f"echo {i}", [])
    rows = ledger.calls(root)
    assert len(rows) <= 30 and rows[-1]["summary"] == "echo 199"
    tail = ledger.calls(root, tail_bytes=300)
    assert tail and tail[-1]["summary"] == "echo 199"


@pytest.mark.parametrize("cmd,secret", [
    ("FOO=bar:TOKEN=zz9secret", "zz9secret"),
    ("x=1 password=hunter2", "hunter2"),
    ("curl https://u:pw9@h/ && API_KEY=k1secret", "k1secret"),
])
def test_redacts_secrets_after_other_assignments(cmd, secret):
    assert secret not in redact(cmd)


@pytest.mark.parametrize("text", [
    "authorization:" + " " * 50_000, "Authorization: " + "\t " * 25_000, "pass." * 20_000, "x-" * 50_000,
    "a." * 50_000 + "password", "://" + "a:" * 50_000 + "@", "a=b" * 30_000,
], ids=lambda t: repr(t[:12]))
def test_redact_runs_in_linear_time(text):
    import time
    t = time.monotonic()
    redact(text)
    assert time.monotonic() - t < 0.5


def test_malformed_ledger_lines_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    root = str(tmp_path)
    ledger.record_call(root, "s", "Edit", "routine", "done", "a.py", ["a.py"])
    with open(ledger.ledger_path(root), "ab") as fh:
        fh.write(b'\xff\xfe junk\n[]\n"str"\n{"ts": "x", "files": []}\n{"ts": 1, "files": 5}\n{"ts": 1, "files": [3]}\n'
                 b'{"ts": true}\n{"ts": 2, "decision": 7}\n')
    rows = ledger.calls(root)
    assert len(rows) == 1 and rows[0]["files"] == ["a.py"]


def test_trimming_under_concurrent_writers_loses_nothing(tmp_path):
    """Parallel tool calls run several hooks at once; the one that trims must not drop the others' records."""
    import subprocess
    import sys
    repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    worker = (
        "import sys; sys.path.insert(0, %r)\n"
        "from idrt import ledger\n"
        "ledger._TRIM_AT_BYTES = 20_000\n"
        "ledger.MAX_LINES = 1000\n"
        "for i in range(40): ledger.record_call(%r, 'w' + sys.argv[1], 'Bash', 'safe', 'allow', 'x' * 60, [])\n"
    ) % (repo_dir, str(tmp_path))
    env = dict(os.environ, XDG_STATE_HOME=str(tmp_path))
    procs = [subprocess.Popen([sys.executable, "-c", worker, str(n)], env=env) for n in range(8)]
    assert all(p.wait(timeout=60) == 0 for p in procs)
    os.environ["XDG_STATE_HOME"] = str(tmp_path)
    try:
        with open(ledger.ledger_path(str(tmp_path)), "rb") as fh:
            lines = fh.read().splitlines()
    finally:
        del os.environ["XDG_STATE_HOME"]
    import json
    rows = [json.loads(line) for line in lines]  # nothing corrupt
    # 320 records never exceed MAX_LINES, so every trim keeps all of them: anything missing was lost in a race
    assert len(rows) == 320
    assert not [f for f in os.listdir(os.path.join(str(tmp_path), "i-didnt-read-that")) if f.endswith(".tmp")]
