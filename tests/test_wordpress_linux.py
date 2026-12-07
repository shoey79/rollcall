"""WordPress on Linux, as the Linux agent finds it (owner's request, 27 Nov): installs in the folders Apache and
nginx serve, and under /var/www and the like, with the same shape the Windows agent sends for IIS. Files only:
wp-config.php is never read. The configs, sites and folders are made up."""
import importlib.util
import json
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_wordpress_agent import make_wp  # noqa: E402

spec = importlib.util.spec_from_file_location("rollcall_agent_linux", ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py")
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)


def setup(tmp_path):
    www = tmp_path / "var" / "www"
    shop, blog, plain = tmp_path / "srv" / "shop" / "public", tmp_path / "srv" / "corp", www / "html"
    make_wp(shop, "6.6.2", {"woocommerce": ("WooCommerce", "9.3.3"), "hello.php": ("Hello Dolly", "1.7.2")},
            {"twentytwentyfour": ("Twenty Twenty-Four", "1.2", None), "shop-child": ("Shop Child", "1.0", "twentytwentyfour")},
            mu={"site-tweaks": ("Site tweaks", "")})
    make_wp(blog / "news", "6.7.1", {"wordfence": ("Wordfence Security", "8.0.1")}, {"twentytwentyfive": ("Twenty Twenty-Five", "1.0", None)})
    plain.mkdir(parents=True)
    (plain / "index.html").write_text("hi")
    make_wp(www / "club", "6.5.5", {}, {})                                  # only under /var/www, no config names it
    make_wp(tmp_path / "docs", "6.4.0", {}, {})                              # an Apache Alias
    conf = tmp_path / "etc"
    (conf / "apache2" / "sites-enabled").mkdir(parents=True)
    (conf / "apache2" / "sites-enabled" / "shop.conf").write_text(f"""
# DocumentRoot /should/not/count
<VirtualHost *:443>
    ServerName shop.example.local:443
    DocumentRoot "{shop}"
</VirtualHost>
<VirtualHost *:80>
    ServerName intranet.example.local
    DocumentRoot {plain}
    Alias /docs/ {tmp_path / 'docs'}/
</VirtualHost>
""")
    (conf / "nginx" / "sites-enabled").mkdir(parents=True)
    (conf / "nginx" / "sites-enabled" / "corp").write_text(f"""
server {{
    listen 80;
    server_name _ corp.example.local www.corp.example.local;
    root {blog};
    location / {{ try_files $uri $uri/ /index.php?$args; }}
}}
server {{
    listen 80 default_server;
    root {shop};
}}
""")
    configs = (str(conf / "apache2" / "sites-enabled" / "*"), str(conf / "nginx" / "sites-enabled" / "*"), str(conf / "httpd" / "conf.d" / "*.conf"))
    return AG.web_roots(configs, (str(www), str(tmp_path / "missing"))), shop


def test_linux_agent_finds_sites_plugins_and_themes(tmp_path):
    roots, shop = setup(tmp_path)
    state = {}
    found = AG.wordpress_sites(state, roots=roots)
    sites = {(s["site"], s["path"]): s for s in found}
    # Named by the configs; the nginx default server serves the shop again but it's listed once, under the name it
    # was first found by; the /var/www folder no config names is named after its folder
    assert set(sites) == {("shop.example.local", "/"), ("corp.example.local", "/news"), ("intranet.example.local", "/docs"),
                          ("club", "/")}, set(sites)
    s = sites[("shop.example.local", "/")]
    assert s["version"] == "6.6.2" and s["dir"] == str(shop) and "never-read" not in json.dumps(found)
    plugins = {x["slug"]: x for x in s["plugins"]}
    assert plugins["woocommerce"] == {"slug": "woocommerce", "name": "WooCommerce", "version": "9.3.3"}
    assert plugins["hello"]["name"] == "Hello Dolly" and plugins["site-tweaks"]["mu"] is True
    themes = {x["slug"]: x for x in s["themes"]}
    assert themes["twentytwentyfour"]["version"] == "1.2" and themes["shop-child"]["parent"] == "twentytwentyfour"
    assert sites[("corp.example.local", "/news")]["plugins"] == [{"slug": "wordfence", "name": "Wordfence Security", "version": "8.0.1"}]
    assert sites[("intranet.example.local", "/docs")]["version"] == "6.4.0"
    # The server's own clean-up keeps all of it
    import importlib
    sys.path.insert(0, str(ROOT / "rollcall" / "app"))
    wp = importlib.import_module("wordpress")
    assert len(wp.clean(found)) == 4


def test_unnamed_site_and_hourly_cache(tmp_path, monkeypatch):
    d = tmp_path / "web"
    make_wp(d, "6.6.2", {}, {})
    (tmp_path / "httpd.conf").write_text(f'DocumentRoot "{d}"\n')
    roots = AG.web_roots((str(tmp_path / "httpd.conf"),), ())
    assert roots == [("", "/", str(d))]
    found = AG.wordpress_sites({}, roots=roots)
    assert found[0]["site"] == socket.gethostname() and found[0]["path"] == "/"
    # Hourly: the saved list is reused, without looking
    monkeypatch.setattr(AG, "web_roots", lambda *a, **k: roots)
    state = {}
    a = AG.wordpress_sites(state, now=1000)
    monkeypatch.setattr(AG, "web_roots", lambda *a, **k: [])
    assert AG.wordpress_sites(state, now=2000) == a
    assert AG.wordpress_sites(state, now=1000 + 3601) == []
    assert AG.wp_hash(a) == AG.wp_hash(json.loads(json.dumps(a))) and len(AG.wp_hash(a)) == 32


def test_sent_only_when_changed(monkeypatch):
    sites = [{"dir": "/var/www/club", "version": "6.5.5", "plugins": [], "themes": [], "site": "club", "path": "/"}]
    monkeypatch.setattr(AG, "wordpress_sites", lambda state: list(sites))
    state = {}
    r = AG.build_report(state, {})
    assert r["wordpress"] == sites and r["wp_hash"] == AG.wp_hash(sites)
    state["wp_sent"] = r["wp_hash"]                                   # what agent_run does once it's been taken
    r = AG.build_report(state, {})
    assert "wordpress" not in r and r["wp_hash"]                      # unchanged: only the hash, so Rollcall can ask
    sites.clear()
    r = AG.build_report(state, {})
    assert r["wordpress"] == []                                       # all gone: says so once
    state["wp_sent"] = r["wp_hash"]
    monkeypatch.setattr(AG, "wordpress_sites", lambda state: [])
    assert "wp_hash" in AG.build_report(state, {})
    assert "wp_hash" not in AG.build_report({}, {})                   # never had any: nothing at all


def test_reply_handling_in_the_source():
    src = (ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py").read_text()
    assert 'state["wp_sent"] = report["wp_hash"]' in src and 'get("send_wordpress")' in src


def test_wordpress_in_docker_containers(tmp_path):
    """Containers (owner's request, 27 Nov; 1.0.28): the web folder each one keeps on this computer, from docker's
    own inspect output, read like any other site; the site named after the compose service or the container."""
    vol = tmp_path / "volumes" / "shop_wp_data" / "_data"
    make_wp(vol, "6.7.1", {"woocommerce": ("WooCommerce", "9.4.0")}, {"twentytwentyfive": ("Twenty Twenty-Five", "1.0", None)})
    bind = tmp_path / "opt" / "blog" / "html"
    make_wp(bind, "6.6.2", {}, {})
    other = tmp_path / "opt" / "db"
    other.mkdir(parents=True)
    inspected = [
        {"Name": "/shop-wordpress-1", "Config": {"Labels": {"com.docker.compose.project": "shop", "com.docker.compose.service": "wordpress"}},
         "Mounts": [{"Type": "volume", "Source": str(vol), "Destination": "/var/www/html"}]},
        {"Name": "/blog", "Config": {"Labels": {}}, "Mounts": [{"Type": "bind", "Source": str(bind), "Destination": "/var/www/html/"}]},
        {"Name": "/db", "Config": {}, "Mounts": [{"Type": "bind", "Source": str(other), "Destination": "/var/lib/mysql"}]},
        {"Name": "/gone", "Mounts": [{"Source": str(tmp_path / "nope"), "Destination": "/var/www/html"}]},
    ]
    roots = AG.docker_roots(inspected)
    assert roots == [("shop/wordpress", "/", str(vol)), ("blog", "/", str(bind))]
    sites = {s["site"]: s for s in AG.wordpress_sites({}, roots=roots)}
    assert sites["shop/wordpress"]["version"] == "6.7.1" and sites["shop/wordpress"]["path"] == "/"
    assert [p["slug"] for p in sites["shop/wordpress"]["plugins"]] == ["woocommerce"]
    assert sites["blog"]["version"] == "6.6.2"
    # Without docker or podman: WordPress volumes in Docker's volumes folder, by volume name
    assert AG.docker_roots(None, volumes=(str(tmp_path / "volumes"),)) == [("shop_wp_data", "/", str(vol))] or AG.shutil.which("docker")
