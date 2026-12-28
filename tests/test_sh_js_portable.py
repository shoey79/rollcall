"""The shell agents' JSON string helper must work with BSD sed (macOS, FreeBSD) as well as GNU sed.

BSD sed reads "\\r" in a pattern as the letter r, so 's/\\r//g' removed every "r" from what the Mac and
FreeBSD agents sent (log lines, service names, errors). Carriage returns are now dropped by tr.
"""
import json
import re
import subprocess
from pathlib import Path

import pytest

AGENTS = Path(__file__).resolve().parent.parent / "rollcall" / "app" / "agent"
SCRIPTS = ["rollcall-agent-macos.sh", "rollcall-agent-freebsd.sh", "rollcall-agent.sh"]


def _funcs(name):
    """The script's js() (and js_in(), if it has one), as shell source."""
    s = (AGENTS / name).read_text(encoding="utf-8")
    out = []
    for fn in ("js_in", "js"):
        m = re.search(r"^%s\(\) \{.*?^\}\n|^%s\(\) \{[^\n]*\}\n" % (fn, fn), s, re.M | re.S)
        if m:
            out.append(m.group(0))
    assert out, name
    return "".join(out)


@pytest.mark.parametrize("name", SCRIPTS)
def test_no_gnu_only_escapes_in_sed(name):
    # \r and \t in a sed pattern only mean control characters to GNU sed; BSD sed reads them as r and t
    for line in (AGENTS / name).read_text(encoding="utf-8").splitlines():
        for part in line.split("|"):
            if not re.match(r"\s*(\$\()?sed\b", part):
                continue
            for expr in re.findall(r"'([^']*)'", part):
                assert not re.search(r"(?<!\\)\\[rt]", expr), (name, line)


@pytest.mark.parametrize("name", SCRIPTS)
def test_js_keeps_r_and_drops_cr(name):
    src = _funcs(name) + 'js "$1"\n'
    text = 'Report sent to https://server.example.local:8101\r\nRollcall "error" \\ here'
    r = subprocess.run(["sh", "-c", src, "sh", text], capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == 'Report sent to https://server.example.local:8101\nRollcall "error" \\ here'
