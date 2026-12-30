"""Remote command lines on record (1.150, review S4; owner 30 Dec: "Alerting and Logging commands, but ensuring that if
passwords or sensitive data is entered, that it is not stored in Rollcall"). Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_remote_audit.py
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import remote as R  # noqa: E402

SECRET = "Hunter2-made-up"


@pytest.mark.parametrize("line", [
    f'net user jsmith {SECRET} /add',
    f'$cred = ConvertTo-SecureString "{SECRET}" -AsPlainText -Force',
    f'Set-ADAccountPassword jsmith -NewPassword "{SECRET}" -Reset',
    f'New-LocalUser -Name svc_backup -Password {SECRET}',
    f'Invoke-WebRequest https://admin:{SECRET}@server.example.local/',
    f'curl -u admin:{SECRET} https://server.example.local',
    f'mysql -u root -p{SECRET} db',
    f'$p = "{SECRET}"',
    f'$pw="{SECRET}"',
    f'sqlcmd -S SRV01 -U sa -P {SECRET}',
    f'sc.exe config svc obj= CONTOSO\\svc_backup password= {SECRET}',
    f'Server=SRV01;User Id=sa;Password={SECRET};',
    f'echo "jsmith:{SECRET}" | chpasswd',
    f'Invoke-RestMethod -Headers @{{Authorization="Bearer {SECRET}"}} https://x.example.local',
    'Connect-Thing -Token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ab',
])
def test_secrets_never_kept(line):
    out = R.redact(line)
    assert SECRET not in out and "ghp_ABCDEF" not in out, out


def test_ordinary_commands_kept_as_typed():
    for line in ("Get-Service spooler", "ipconfig /all", "Restart-Service w32time", "Get-WinEvent -LogName System -MaxEvents 5",
                 "net user jsmith /add", "dir C:\\ProgramData\\Rollcall"):
        assert R.redact(line) == line


def test_password_prompts():
    s = R.new_session("k1", "a1", "shell", "admin", "u1", "ws")
    s["buf"] = "PS C:\\> "
    assert R.record_input(s, "ipconfig\n") == ["ipconfig"]
    s["buf"] += "\n[sudo] password for admin: "
    assert R.record_input(s, SECRET + "\n") == ["(typed at a password prompt: not recorded)"]
    s["buf"] += "\nPS C:\\> "
    assert R.record_input(s, "$s = Read-Host -AsSecureString\n" + SECRET + "\nGet-Date\n") == [
        "$s = Read-Host -AsSecureString", "(typed at a password prompt: not recorded)", "Get-Date"]
    assert all(SECRET not in c["cmd"] for c in s["cmds"]) and R.log_entry(s)["cmds"][0]["cmd"] == "ipconfig"
    assert R.record_input({"kind": "desktop"}, "anything\n") == []          # a screen session's keys are never recorded
    assert R.record_input(s, "Get-Pro") == [] and R.record_input(s, "cess\n") == ["Get-Process"]   # a line across two sends


def test_alert_and_log_wired_in():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    assert 'await self.notify(f"🖥 Remote {what}: {h.name}"' in src
    assert 'for c in rclib.record_input(s, fwd["text"]):' in src
