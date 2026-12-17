"""A device's own web page through its relay's agent service (1.135, owner 15 Dec)."""
import asyncio
import base64
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import webproxy as W  # noqa: E402

PAGE = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
AGENT = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
P = "/api/hosts/prn01/web/s443"


def test_rewrite_html_and_css():
    html = ('<html><head><title>x</title></head><body><a href="/info/config.html">c</a><img src=\'/img/logo.png\'>'
            '<form action="/hp/device/save" method="post"></form><a href="//cdn.example.com/x">ext</a>'
            '<a href="rel.html">r</a><a href="https://192.168.1.50/abs">a</a><div style="background:url(/bg.png)"></div>'
            '<meta http-equiv="refresh" content="0; url=/home"></body></html>')
    out = W.rewrite_html(html, P, "https://192.168.1.50")
    assert f'href="{P}/info/config.html"' in out and f"src='{P}/img/logo.png'" in out and f'action="{P}/hp/device/save"' in out
    assert 'href="//cdn.example.com/x"' in out and 'href="rel.html"' in out and f'href="{P}/abs"' in out
    assert f"url({P}/bg.png)" in out and f"url={P}/home" in out
    assert out.index("<script>") > out.index("<head>") and "XMLHttpRequest" in out
    assert W.rewrite_css("a{background:url('/x.png')}", P, "") == f"a{{background:url('{P}/x.png')}}"
    assert W.rewrite_location("https://192.168.1.50/login", P, "https://192.168.1.50") == P + "/login"
    assert W.rewrite_location("https://elsewhere.example/", P, "https://192.168.1.50") == "https://elsewhere.example/"


def test_ports_cookies_headers_and_policy():
    assert W.ports("443, 80; 99999 x 443 1 2 3") == "443,80,1,2" and W.ports("") == ""
    got = W.to_browser("sid=abc; Path=/; Domain=10.0.1.50; HttpOnly; Expires=Thu, 01 Jan 2027 00:00:00 GMT, tok=x; path=/; secure", P, False)
    assert got == [f"rcw.sid=abc; Path={P}/; HttpOnly; Expires=Thu, 01 Jan 2027 00:00:00 GMT; SameSite=Strict",
                   f"rcw.tok=x; Path={P}/; SameSite=Strict"]                      # under its path only; no Secure on http
    assert "Secure" in W.to_browser("a=1; Secure", P, True)[0]
    assert W.device_cookies("ingress_session=zz; rcw.sid=abc; other=1; rcw.tok=x") == "sid=abc; tok=x"   # never HA's
    h = W.to_device({"X-CSRF-Token": "t", "X-Requested-With": "XMLHttpRequest", "Referer": "https://ha.example.local/x" + P + "/a.html",
                     "Origin": "https://ha.example.local", "X-Remote-User-Id": "1", "X-Hass-Source": "x", "X-Forwarded-For": "1.2.3.4",
                     "Cookie": "a=1", "Authorization": "Bearer z", "Host": "ha"}, "https://10.0.1.50", "https://ha.example.local", "/x" + P)
    assert h == {"X-CSRF-Token": "t", "X-Requested-With": "XMLHttpRequest", "Referer": "https://10.0.1.50/a.html",
                 "Origin": "https://10.0.1.50"}
    assert W.to_device({"Referer": "https://elsewhere.example/"}, "https://10.0.1.50", "https://ha.example.local", P) == {}
    o = W.Opened()
    assert o.first("admin", "prn01") and not o.first("admin", "prn01") and o.first("other", "prn01")
    c = W.csp(P, "https://ha.example.local:8123")
    assert f"connect-src https://ha.example.local:8123{P}/" in c and f"form-action https://ha.example.local:8123{P}/" in c
    assert "connect-src 'self'" in W.csp(P, "")
    assert "document,'cookie'" in W.shim(P) and "'rcw.'" in W.shim(P)


def test_through_rollcall(tmp_path):
    import main
    from aiohttp.test_utils import TestClient, TestServer
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc07", "name": "PC07", "host": "10.0.1.7", "checks": []},
                                   {"id": "prn01", "name": "PRN01", "host": "10.0.1.50", "checks": [], "relay": "pc07",
                                    "web_ports": "443, 80"},
                                   {"id": "prn02", "name": "PRN02", "host": "10.0.1.51", "checks": [], "relay": "pc07"}])
    assert m.hosts["prn01"].web_ports == "443,80" and m.hosts["prn02"].web_ports == ""
    sent = []

    class WS:
        closed = False
    mp.setattr(m, "relay_for", lambda h: (m.hosts["pc07"], WS()))

    async def probe_via(rh, ws, msg, timeout):
        sent.append(msg)
        if msg["url"].endswith("/moved"):
            return {"ok": True, "status": 302, "location": "https://10.0.1.50/start", "ctype": "", "data": ""}
        return {"ok": True, "status": 200, "ctype": "text/html", "setcookie": "sid=1; Path=/; HttpOnly",
                "data": base64.b64encode(b'<head></head><a href="/x">x</a>').decode()}
    mp.setattr(m, "probe_via", probe_via)
    mp.setattr(main, "SUPERVISOR_TOKEN", "")
    app = main.build_app(m, main.Access({**main.DEFAULTS, "admin_only_changes": False}, m.ha), None)

    async def go():
        async with TestClient(TestServer(app)) as c:
            r1 = await c.get("/api/hosts/prn01/web/s443/index.html?a=1")
            t1 = await r1.text()
            r2 = await c.get("/api/hosts/prn01/web/s443/next", headers={"Cookie": "rcw.sid=1; ingress_session=zz", "X-CSRF-Token": "t"})
            r3 = await c.get("/api/hosts/prn01/web/p80/moved", allow_redirects=False)
            r4 = await c.get("/api/hosts/prn01/web/s8443/")
            r5 = await c.get("/api/hosts/prn02/web/s443/")
            r6 = await c.post("/api/hosts/prn01/web/s443/save", data=b"a=b", headers={"Content-Type": "application/x-www-form-urlencoded"})
            return (r1.status, t1, r1.headers, r1.headers.getall("Set-Cookie", [])), r2.status, (r3.status, r3.headers.get("Location")), r4.status, r5.status, r6.status
    (s1, t1, h1, sc1), s2, (s3, loc), s4, s5, s6 = asyncio.run(go())
    mp.undo()
    assert s1 == 200 and 'href="/api/hosts/prn01/web/s443/x"' in t1 and "Content-Security-Policy" in h1
    assert sent[0]["kind"] == "web" and sent[0]["url"] == "https://10.0.1.50/index.html?a=1" and sent[0]["cookie"] == ""
    assert sc1 == ["rcw.sid=1; Path=/api/hosts/prn01/web/s443/; HttpOnly; SameSite=Strict"]   # kept in the browser
    assert s2 == 200 and sent[1]["cookie"] == "sid=1" and sent[1]["headers"].get("X-CSRF-Token") == "t"   # HA's cookie not sent
    assert s3 == 302 and loc == "/api/hosts/prn01/web/s443/start"          # http to https on the same device stays inside
    assert sent[2]["url"] == "http://10.0.1.50/moved"
    assert s4 == 403 and s5 == 403 and len(sent) == 4                     # port not allowed; device not turned on
    assert s6 == 200 and sent[3]["method"] == "POST" and "Cookie" not in sent[3]["headers"] and base64.b64decode(sent[3]["body"]) == b"a=b"


def test_agent_and_page():
    assert 'if (kind == "web")' in AGENT and "static void ProbeWeb(" in AGENT and "5 * 1024 * 1024" in AGENT
    assert 'id="fWebPorts"' in PAGE and "function webBtns(h)" in PAGE and "data-web=" in PAGE


def test_linux_agent_fetches_a_device_page():
    """The Linux agent (1.0.36) does the same: the page as it is, headers and cookies passed on, no redirects."""
    import http.server
    import importlib.util
    import threading
    spec = importlib.util.spec_from_file_location("lx_web_agent", Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "rollcall-agent.py")
    A = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(A)
    got = {}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            got["get"] = {k.lower(): v for k, v in self.headers.items()}   # urllib sends X-csrf-token: names are case-blind
            if self.path == "/moved":
                self.send_response(302)
                self.send_header("Location", "/start")
                self.end_headers()
                return
            body = b"<html>hi</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sid=1; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "lang=en; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            got["post"] = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        r = {}
        A.Live.probe_web(base + "/", {"cookie": "sid=0", "headers": {"X-CSRF-Token": "t", "Host": "evil", "Cookie": "x=1"}}, 5, r)
        assert r["ok"] and r["status"] == 200 and base64.b64decode(r["data"]) == b"<html>hi</html>" and r["ctype"] == "text/html"
        assert W.split_set_cookie(r["setcookie"]) == ["sid=1; Path=/; HttpOnly", "lang=en; Path=/"]
        assert got["get"]["x-csrf-token"] == "t" and got["get"]["cookie"] == "sid=0" and got["get"]["host"] != "evil"
        r = {}
        A.Live.probe_web(base + "/moved", {}, 5, r)
        assert r["status"] == 302 and r["location"] == "/start"                 # not followed: Rollcall rewrites it
        r = {}
        A.Live.probe_web(base + "/login", {"method": "POST", "body": base64.b64encode(b"u=a").decode(), "ctype": "application/x-www-form-urlencoded"}, 5, r)
        assert r["status"] == 401 and got["post"] == b"u=a"
    finally:
        srv.shutdown()
