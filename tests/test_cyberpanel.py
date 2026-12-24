"""CyberPanel (GitHub issue #28): the Linux agent finds CyberPanel, its version and OpenLiteSpeed's, and the sites it
serves (so their WordPress is checked); Rollcall says when a newer CyberPanel is out. Amber, never red, and Ignore
turns it off. Made-up versions, sites and folders only."""
import importlib.util
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agents  # noqa: E402
import cyberpanel as cp  # noqa: E402
from test_wordpress_agent import make_wp  # noqa: E402

spec = importlib.util.spec_from_file_location("rollcall_agent_cp", ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py")
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
NOW = time.time()


def lsws(tmp_path):
    """A CyberPanel server: two sites, one with its own web folder, one using public_html by default."""
    home, conf = tmp_path / "home", tmp_path / "lsws" / "conf"
    (conf / "vhosts" / "example.com").mkdir(parents=True)
    (conf / "vhosts" / "shop.example.com").mkdir(parents=True)
    (conf / "httpd_config.conf").write_text(f"""serverName SRV01
# virtualhost commented.example.com {{
virtualhost example.com {{
  vhRoot                  {home}/$VH_NAME
  configFile              {conf}/vhosts/$VH_NAME/vhost.conf
  allowSymbolLink         1
}}
virtualhost shop.example.com {{
  vhRoot                  {home}/shop.example.com
  configFile              {conf}/vhosts/$VH_NAME/vhost.conf
}}
listener Default {{
  address                 *:8088
}}
""")
    (conf / "vhosts" / "example.com" / "vhost.conf").write_text("vhDomain $VH_NAME\nrewrite  {\n  enable 1\n}\n")
    (conf / "vhosts" / "shop.example.com" / "vhost.conf").write_text("docRoot                   $VH_ROOT/store\n")
    (tmp_path / "version.txt").write_text('{"version":"2.4","build":4}\n')
    (tmp_path / "VERSION").write_text("1.8.3\n")
    return home, conf / "httpd_config.conf"


def test_the_agent_reads_versions_and_sites(tmp_path):
    home, config = lsws(tmp_path)
    assert AG.ols_sites(str(config)) == [("example.com", f"{home}/example.com", f"{home}/example.com/public_html"),
                                         ("shop.example.com", f"{home}/shop.example.com", f"{home}/shop.example.com/store")]
    got = AG.cyberpanel(str(tmp_path / "version.txt"), str(tmp_path / "VERSION"), str(config))
    assert got == {"version": "2.4.4", "ols": "1.8.3", "sites": 2}
    assert AG.cyberpanel(str(tmp_path / "missing.txt"), str(tmp_path / "VERSION"), str(config)) is None


@pytest.mark.parametrize("text,want", [('{"version":"3.0","build":21}', "3.0.21"), ('{"version": "2.3", "build": "9"}', "2.3.9"),
                                       ("2.3 9", "2.3.9"), ("2.3", "2.3"), ('{"version":"x"}', None), ("junk", None), ("", None)])
def test_the_agent_reads_version_txt(text, want):
    assert AG.cp_version(text) == want


def test_wordpress_on_cyberpanel_is_found(tmp_path, monkeypatch):
    home, config = lsws(tmp_path)
    make_wp(home / "example.com" / "public_html", "6.6.2", {"wordfence": ("Wordfence Security", "8.0.1")},
            {"twentytwentyfour": ("Twenty Twenty-Four", "1.2", None)})
    sites = AG.wordpress_sites({}, roots=AG.ols_roots(str(config)))
    assert [(s["site"], s["path"], s["dir"]) for s in sites] == [("example.com", "/", str(home / "example.com" / "public_html"))]
    src = (ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py").read_text()
    assert "web_roots() + ols_roots() + docker_roots()" in src
    assert 'roles.append("CyberPanel")' in src and 'r["checks"]["cyberpanel"] = cp' in src


def test_versions_and_the_feed():
    assert cp.vkey("2.3.9") == (2, 3, 9, 0) and cp.vkey("2.3.10") > cp.vkey("2.3.9") and cp.vkey("x") == ()
    assert cp.from_feed('{"version":"3.0","build":21}') == "3.0.21" and cp.from_feed({"version": "3.0"}) == "3.0"
    assert cp.from_feed("<html>") is None and cp.from_feed({"version": "beta"}) is None and cp.from_feed([]) is None
    assert cp.clean({"version": "2.4.4", "ols": "1.8.3", "sites": 2, "secret": "x"}) == {"version": "2.4.4", "ols": "1.8.3", "sites": 2}
    assert cp.clean({"version": "<b>"}) is None and cp.clean("x") is None


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(server, latest, settings=None):
    r = agents.normalize_report({"hostname": "SRV01", "os_family": "linux", "uptime_s": 86400, "collected": iso(NOW),
                                 "checks": {"cyberpanel": server}})
    r["checks"]["cyberpanel"]["latest"] = latest
    return next(x for x in agents.evaluate(r, {}, NOW, settings or {})["checks"] if x["key"] == "cyberpanel")


def test_amber_when_behind_and_ignore():
    c = check({"version": "2.4.4", "ols": "1.8.3", "sites": 2}, {"version": "3.0.21"})
    assert c["level"] == agents.WARN and c["label"] == "CyberPanel"
    assert c["detail"] == "CyberPanel 3.0.21 is out (this server has 2.4.4); 2 site(s); OpenLiteSpeed 1.8.3"
    assert check({"version": "2.4.4"}, {"version": "3.0.21"}, {"ignore": ["update:CyberPanel"]})["level"] == agents.OK
    ok = check({"version": "3.0.21"}, {"version": "3.0.21"})
    assert ok["level"] == agents.OK and ok["detail"] == "CyberPanel 3.0.21, the newest"
    assert check({"version": "3.0.21"}, None)["detail"] == "CyberPanel 3.0.21"


def test_rollcall_reads_the_latest_only_when_needed_and_never_goes_backwards(tmp_path, monkeypatch):
    import main
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main, "CP_FEED_PATH", tmp_path / "cp.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.20", "checks": []}])
    assert m._cp_servers() == [] and m.cp_latest() is None
    m.hosts["srv01"].agent_report = {"checks": {"cyberpanel": {"version": "2.4.4"}}}
    assert m.cp_latest() == {"version": "2.4.4", "from": "your servers"}
    m.cp_feed = {"version": "2.4.2"}
    assert m.cp_latest()["version"] == "2.4.4"                 # CyberPanel's own is behind what's installed
    m.cp_feed = {"version": "3.0.21"}
    assert m.cp_latest() == {"version": "3.0.21", "from": "CyberPanel"}


def test_the_page_has_its_section():
    assert 'sect("CyberPanel"' in PAGE and 'cyberpanel: ["software", "CyberPanel"]' in PAGE
    assert 'ignBtn("update", "CyberPanel"' in PAGE


def test_website_files_never_hold_up_the_agent_or_lead_through_links(tmp_path):
    """Review S4 (23 Dec): the agent (root) read website files that the site's own user can change. A named pipe as a
    theme's style.css held it up for good, and a link could point it at a file only root can read."""
    import os
    import threading
    site = tmp_path / "home" / "example.com" / "public_html"
    make_wp(site, "6.6.2", {"wordfence": ("Wordfence Security", "8.0.1")}, {"twentytwentyfour": ("Twenty Twenty-Four", "1.2", None)})
    secret = tmp_path / "root-only.txt"
    secret.write_text("Version: 9.9.9-secret\nTheme Name: leaked\n")
    theme = site / "wp-content" / "themes" / "evil"
    theme.mkdir()
    os.mkfifo(theme / "style.css")                                    # a named pipe
    linked = site / "wp-content" / "themes" / "linked"
    linked.mkdir()
    (linked / "style.css").symlink_to(secret)                        # a link to a file only root can read
    got = {}
    t = threading.Thread(target=lambda: got.setdefault("sites", AG.wordpress_sites({}, roots=[("example.com", "/", str(site))])), daemon=True)
    t.start()
    t.join(20)
    assert not t.is_alive(), "held up by a named pipe"
    s = got["sites"][0]
    assert "leaked" not in json.dumps(s) and "9.9.9-secret" not in json.dumps(s)
    assert AG.read_head(str(theme / "style.css")) == "" and AG.read_head(str(linked / "style.css"), follow=False) == ""
    assert "Version: 9.9.9" in AG.read_head(str(linked / "style.css"))   # server configs may still be links
