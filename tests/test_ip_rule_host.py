"""An "IP range is in" tab rule matches a device with no resolved IP by the address it was added with (1.149, owner
30 Dec: devices checked only through Home Assistant, as they don't answer ping, weren't going into an IoT tab).

Run from the repository root:  python3 -m pytest tests/test_ip_rule_host.py
"""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import main  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_named_ranges_use_the_added_address():
    assert main._ipv4_or_none(" 192.168.1.8 ") == "192.168.1.8"
    assert main._ipv4_or_none("echo.example.local") is None and main._ipv4_or_none("") is None
    assert "name_of(h.ip or _ipv4_or_none(h.host))" in (ROOT / "rollcall" / "app" / "main.py").read_text()


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_page_rule():
    i = PAGE.index("const ipNum = ")
    js = PAGE[i:PAGE.index("\n", PAGE.index("const ipOf = "))] + """
console.log(JSON.stringify([ipOf({ip: "", host: "192.168.1.8"}), ipOf({ip: "10.0.1.5", host: "srv01"}), ipOf({ip: null, host: "echo.example.local"})]));
"""
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == '["192.168.1.8","10.0.1.5",""]'
    assert "const ip = ipOf(h), n = ip ? ipNum(ip) : null;" in PAGE and '${esc(ipOf(h) || "—")}' in PAGE
