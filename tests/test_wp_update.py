"""Updating WordPress plugins, themes and WordPress itself from Rollcall (owner, 26 Dec), and the other changes in
1.144.0-test.1: Overview email/attack rows opening the firewall's log, and Get more from Rollcall brought up to date.
Names and addresses are made up.

Run from the repository root:  python3 -m pytest tests/test_wp_update.py
"""
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import types
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402
import checklist  # noqa: E402
import wpupdate as W  # noqa: E402

AGENT = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
SRC = (APP / "main.py").read_text(encoding="utf-8")


def mkzip(files: dict) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, body in files.items():
            z.writestr(n, body)
    return b.getvalue()


def test_urls_and_names():
    assert W.zip_url("plugin", "akismet", "5.3") == "https://downloads.wordpress.org/plugin/akismet.5.3.zip"
    assert W.zip_url("theme", "vw-spa-lite", "2.7.8") == "https://downloads.wordpress.org/theme/vw-spa-lite.2.7.8.zip"
    assert W.zip_url("core", "", "6.7.1") == "https://downloads.wordpress.org/release/wordpress-6.7.1-no-content.zip"
    assert W.sums_url("theme", "x", "1") is None
    for bad in (("plugin", "../x", "1"), ("plugin", "Akismet", "1"), ("plugin", "a", "1;rm"), ("widget", "a", "1")):
        with pytest.raises(ValueError):
            W.check_names(*bad)


def test_plugin_checked_against_wordpress_orgs_checksums():
    files = {"akismet/akismet.php": b"<?php // 5.3", "akismet/readme.txt": b"readme"}
    data = mkzip(files)
    sums = {"files": {"akismet.php": {"sha256": hashlib.sha256(b"<?php // 5.3").hexdigest()},
                      "readme.txt": {"sha256": ["0" * 64, hashlib.sha256(b"readme").hexdigest()]}}}   # a list, as wordpress.org sends some
    assert W.verify("plugin", "akismet", data, json.dumps(sums)) == 2
    bad = mkzip({**files, "akismet/akismet.php": b"<?php evil();"})
    with pytest.raises(ValueError, match="doesn't match"):
        W.verify("plugin", "akismet", bad, json.dumps(sums))
    extra = mkzip({**files, "akismet/backdoor.php": b"x"})
    with pytest.raises(ValueError, match="isn't in wordpress.org's checksums"):
        W.verify("plugin", "akismet", extra, json.dumps(sums))
    outside = mkzip({**files, "other/x.php": b"x"})
    with pytest.raises(ValueError, match="outside akismet/"):
        W.verify("plugin", "akismet", outside, json.dumps(sums))
    slip = mkzip({"akismet/../../wp-config.php": b"x"})
    with pytest.raises(ValueError, match="outside"):
        W.verify("plugin", "akismet", slip, json.dumps(sums))


def test_core_and_theme():
    core = {"wordpress/wp-includes/version.php": b"<?php $wp_version = '6.7.1';", "wordpress/wp-admin/index.php": b"a",
            "wordpress/index.php": b"i", "wordpress/wp-content/index.php": b"silence"}
    sums = {"checksums": {k[len("wordpress/"):]: hashlib.md5(v).hexdigest() for k, v in core.items() if "wp-content" not in k}}
    assert W.verify("core", "", mkzip(core), json.dumps(sums)) == 3
    old = {"checksums": {"6.7.1": sums["checksums"]}}   # the older shape of wordpress.org's answer
    assert W.verify("core", "", mkzip(core), json.dumps(old)) == 3
    with pytest.raises(ValueError, match="doesn't match"):
        W.verify("core", "", mkzip({**core, "wordpress/index.php": b"evil"}), json.dumps(sums))
    assert W.verify("theme", "vw-spa-lite", mkzip({"vw-spa-lite/style.css": b"/* Theme Name: VW */"}), None) == 0
    with pytest.raises(ValueError, match="no style.css"):
        W.verify("theme", "vw-spa-lite", mkzip({"vw-spa-lite/x.php": b""}), None)


def test_target_from_the_agents_own_list():
    sites = [{"dir": "C:\\inetpub\\blog", "version": "6.6.2", "plugins": [{"slug": "akismet", "name": "Akismet", "version": "5.2"},
                                                                        {"slug": "mu-thing", "name": "MU", "version": "1", "mu": True},
                                                                        {"slug": "premium", "name": "Premium", "version": "1"}],
              "themes": [{"slug": "vw-spa-lite", "name": "VW Spa Lite", "version": "2.7.6"}]}]
    upd = {"sites": [{"core": "6.7.1", "items": {"plugin:akismet": {"latest": "5.3"}, "plugin:premium": {"missing": True},
                                                 "theme:vw-spa-lite": {"latest": "2.7.8"}}}]}
    assert W.target(sites, upd, "c:\\inetpub\\BLOG", "plugin", "akismet") == {"dir": "C:\\inetpub\\blog", "kind": "plugin", "slug": "akismet",
                                                                           "name": "Akismet", "from": "5.2", "to": "5.3"}
    assert W.target(sites, upd, "C:\\inetpub\\blog", "core", "")["to"] == "6.7.1"
    assert W.target(sites, upd, "C:\\inetpub\\blog", "theme", "vw-spa-lite")["from"] == "2.7.6"
    for kind, slug, why in (("plugin", "mu-thing", "Must-use"), ("plugin", "premium", "isn't on wordpress.org"), ("plugin", "gone", "isn't on that site")):
        with pytest.raises(ValueError, match=why):
            W.target(sites, upd, "C:\\inetpub\\blog", kind, slug)
    with pytest.raises(ValueError, match="isn't in the agent's list"):
        W.target(sites, upd, "D:\\other", "core", "")


def test_signed_action(tmp_path):
    assert A.ACTIONS["wp_update"] == ("Update WordPress", ("now",)) and A.ACTION_MIN["wp_update"] == "2.1.13"
    assert "wp_update" in A.SOFTWARE_ONLY and "wp_update" in A.OS_ACTIONS["windows"]
    acts = A.Actions(tmp_path / "a.json")
    spec = {"dir": "C:\\inetpub\\blog", "kind": "plugin", "slug": "akismet", "name": "Akismet", "from": "5.2", "to": "5.3",
            "url": "https://downloads.wordpress.org/plugin/akismet.5.3.zip", "sha256": "A" * 64}
    a = acts.add("srv01", "wp_update", "now", 0, 24, "admin", app=spec)
    t = A.signed_text(a, "0123456789abcdef").decode()
    assert t.endswith("dir=C:\\inetpub\\blog\nkind=plugin\nslug=akismet\nname=Akismet\nfrom=5.2\nto=5.3\nurl=https://downloads.wordpress.org/plugin/akismet.5.3.zip\nsha256=" + "A" * 64 + "\n")
    with pytest.raises(ValueError, match="already on its way"):
        acts.add("srv01", "wp_update", "now", 0, 24, "admin", app=spec)
    acts.add("srv01", "wp_update", "now", 0, 24, "admin", app={**spec, "kind": "theme", "slug": "vw-spa-lite"})   # another item: fine
    assert "foreach ($f in 'dir', 'kind', 'slug', 'name', 'from', 'to', 'url', 'sha256') { $t += \"$f=$([string]$A.$f)`n\" }" in AGENT
    assert "'wp_update' { Invoke-ActWpUpdate $next }" in AGENT and re.search(r"\$AgentVersion = '2\.1\.\d+'", AGENT)
    assert "t = wpupdate.target(wp, wplib.updates(wp, monitor.wpdata)" in SRC and "await wpupdate.resolve(session" in SRC


def test_agent_update_steps():
    fn = AGENT[AGENT.index("function Invoke-ActWpUpdate"):AGENT.index("# Turning on a fix that needs a setting")]
    assert "'^https://(downloads\\.)?wordpress\\.org/[^\\s\"]+\\.zip$'" in fn
    assert "didn't match the SHA-256 Rollcall checked" in fn and "Refresh and try again" in fn
    assert "That folder isn't one of the WordPress sites this agent found" in fn
    assert "if ($f.Name -eq 'wp-config.php') { continue }" in fn            # never wp-config.php
    assert "$after -and $after -ne 'unknown' -and -not $before" in fn       # back only if it loaded before
    assert "Join-Path $DataPath \"wp-backup\\" in fn and "Remove-TreeSafe $oldSide" in fn   # old files out of the web's reach
    assert "Join-Path $DataPath 'wp-rescan'" in AGENT


PS = shutil.which("pwsh")


@pytest.mark.skipif(not PS, reason="needs pwsh")
def test_agent_reads_versions_and_the_health_check(tmp_path):
    site = tmp_path / "blog"
    (site / "wp-includes").mkdir(parents=True)
    (site / "wp-includes" / "version.php").write_text("<?php\n$wp_version = '6.6.2';\n")
    (site / "wp-content" / "plugins" / "akismet").mkdir(parents=True)
    (site / "wp-content" / "plugins" / "akismet" / "akismet.php").write_text("<?php\n/*\nPlugin Name: Akismet\nVersion: 5.2\n*/\n")
    (site / "wp-content" / "themes" / "vw-spa-lite").mkdir(parents=True)
    (site / "wp-content" / "themes" / "vw-spa-lite" / "style.css").write_text("/*\nTheme Name: VW Spa Lite\nVersion: 2.7.6\n*/\n")
    i = AGENT.index("function Read-FileHead"); j = AGENT.index("function Get-WordPressInstall")
    k = AGENT.index("function Get-WpItemVersion"); l = AGENT.index("function Get-WpKnownSites")
    m = AGENT.index("function Test-WpSite"); n = AGENT.index("function Invoke-ActWpUpdate")
    script = "function Limit-Text($t, $n) { [string]$t }\n" + AGENT[i:j] + AGENT[k:l] + AGENT[m:n] + f"""
$d = '{site}'
(Get-WpItemVersion $d 'core' ''), (Get-WpItemVersion $d 'plugin' 'akismet'), (Get-WpItemVersion $d 'theme' 'vw-spa-lite') -join '|'
'unknown=' + (Test-WpSite $null)
"""
    p = subprocess.run([PS, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    lines = p.stdout.splitlines()
    assert lines[0] == "6.6.2|5.2|2.7.6" and lines[1] == "unknown=unknown"


def test_page():
    assert "data-wpupd=" in PAGE and "data-wpall=" in PAGE and "function wpUpdateAsk(items, label)" in PAGE
    assert "sendMany: items.map(x => ({key, action: \"wp_update\"" in PAGE and "const reqs = sendMany || [send(dlg)]" in PAGE


def test_overview_rows_open_the_firewalls_log():
    assert '"logs": "mail", "q": x["what"] or ""' in SRC and '"logs": "attack", "q": x["what"] if x["what"] != "?" else ""' in SRC
    assert 'data-ovlogs="${esc(x.logs)}" data-ovq="${esc(x.q || "")}"' in PAGE
    assert "logView = b.dataset.ovlogs; logQ = b.dataset.ovq || \"\";" in PAGE


def test_get_more_from_rollcall_up_to_date():
    H = lambda key, aid, ws=False: types.SimpleNamespace(key=key, removed=False, agent_id=aid, agent_report={"workstation": ws}, relay="",  # noqa: E731
                                                         status="green", maint_until=0, last_change=0)
    agents = {"w1": {"os_family": "windows"}, "w2": {"os_family": "windows"}, "l1": {"os_family": "linux"},
              "m1": {"agent_kind": "sh", "os_family": "linux", "os": "macOS 10.15.8", "platform": "macos", "sigcheck": True}}
    m = types.SimpleNamespace(opts={"agent_actions": True, "compromise_check": True, "multiboot_offer": True},
                              agents=types.SimpleNamespace(agents=agents),
                              hosts={"srv01": H("srv01", "w1"), "pc01": H("pc01", "w2", True), "lin01": H("lin01", "l1"), "mac01": H("mac01", "m1", True)},
                              service_config=lambda a: {"on": a.get("os_family") == "windows" and a.get("agent_kind") != "sh"},
                              agent_settings={"auto_update": {"windows": True, "linux": True}}, ss=types.SimpleNamespace(cfg={"on": False}),
                              boot=types.SimpleNamespace(links={}), same_pc=lambda: [{"a": "pc01", "b": "lin01"}], tls_builtin=lambda: True,
                              wordpress=lambda a: {})
    d = {r["id"]: r for r in checklist.view(m, [], "1.144.0")["items"]}
    assert d["autoupdate"]["why"] == "Off for macOS"                       # a Mac is macOS now, not pfSense / FreeBSD
    assert d["service"]["why"] == "On for 2 · 2 could have it too (1 Linux, 1 macOS)"
    assert d["selfservice"]["done"] is False and d["appupdates"]["new"] and d["samepc"]["group"] == "Devices" and d["compromise"]["done"]
    assert 'for (const g of ["Alerts", "Agents", "Devices", "Connections"])' in PAGE


def test_failed_installs_and_uninstalls_alert_amber(tmp_path):
    """(owner, 26 Dec: an uninstall blocked by AppLocker showed only on the Software list) amber on the dashboard,
    acknowledgeable; another failure alerts again; a later success for the same app clears it."""
    import main
    acts = A.Actions(tmp_path / "a.json")
    m = types.SimpleNamespace(actions=acts, SOFT_FAIL_DAYS=main.Monitor.SOFT_FAIL_DAYS)
    h = types.SimpleNamespace(key="pc01")
    assert main.Monitor.software_change_check(m, h) is None
    a = acts.add("pc01", "app_uninstall", "now", 0, 24, "admin", app={"app": "VLC media player", "version": "3.0.18", "code": "VLC media player", "arch": "x86"})
    a.update(state="failed", detail="This program is blocked by group policy.", updated=__import__("time").time())
    c = main.Monitor.software_change_check(m, h)
    assert c["key"] == "softchanges" and c["level"] == main.agentlib.WARN and c["ids"] == [a["id"]]
    assert c["detail"] == "Uninstall of VLC media player (32-bit) failed: This program is blocked by group policy."
    b = acts.add("pc01", "app_uninstall", "now", 0, 24, "admin", app={"app": "VLC media player", "version": "3.0.18", "code": "VLC media player", "arch": "x86"})
    b.update(state="done", updated=__import__("time").time())
    assert main.Monitor.software_change_check(m, h) is None              # tried again and it worked: cleared
    assert 'elif check == "softchanges":' in SRC and "scc = self.software_change_check(h)" in SRC
    assert 'softchanges: ["software"]' in PAGE


def test_resolve_reads_the_whole_download_in_chunks():
    """(owner, 26 Dec: "wordpress.org sent something that isn't a zip") the zip comes in pieces; all of them are read."""
    import asyncio
    files = {"akismet/akismet.php": b"<?php // 5.3" + b"x" * 300000}
    data = mkzip(files)
    sums = json.dumps({"files": {"akismet.php": {"sha256": hashlib.sha256(files["akismet/akismet.php"]).hexdigest()}}})

    class Content:
        def __init__(self, body):
            self.body = body

        async def iter_chunked(self, n):
            for i in range(0, len(self.body), 1000):   # far smaller pieces than the file
                yield self.body[i:i + 1000]

    class Resp:
        def __init__(self, body, text=None):
            self.status, self.headers, self.content, self._t = 200, {}, Content(body), text

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def text(self):
            return self._t

    class Session:
        def get(self, url, timeout=None):
            return Resp(b"", sums) if "checksums" in url else Resp(data)
    W._cache.clear()
    out = asyncio.run(W.resolve(Session(), "plugin", "akismet", "5.3"))
    assert out["sha256"] == hashlib.sha256(data).hexdigest().upper() and out["checked"] == 1

    class Html(Session):
        def get(self, url, timeout=None):
            return Resp(b"", sums) if "checksums" in url else Resp(b"<html>Not found</html>")
    W._cache.clear()
    with pytest.raises(ValueError, match="isn't a zip .22 bytes"):
        asyncio.run(W.resolve(Html(), "plugin", "akismet", "5.3"))
