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
