"""Download and request apps read by the device's agent on localhost (owner, 25 Dec: "SABnzbd ... listen on localhost
only, can the agent read the status using the API key?"; Windows now, Linux too). Rollcall sends the apps and keys
signed with the reply's serial, only over HTTPS; the agent reads them at once with its own fixed requests, on this
computer only, and sends the answers (never the key) with its next report. Made-up keys only.

Run from the repository root:  python3 -m pytest tests/test_media_via_agent.py
"""
import http.server
import importlib.util
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import mediaapps as M  # noqa: E402

KEY = "0123456789abcdef0123456789abcdef"
spec = importlib.util.spec_from_file_location("rollcall_agent_media", APP / "agent" / "rollcall-agent.py")
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)


class SabHandler(http.server.BaseHTTPRequestHandler):
    """SABnzbd on localhost, as its API answers."""
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        SabHandler.seen.append((self.path, self.client_address[0]))
        q = dict(x.split("=", 1) for x in self.path.split("?", 1)[1].split("&")) if "?" in self.path else {}
        if q.get("apikey") != KEY:
            body = {"status": False, "error": "API Key Incorrect"}
        elif q.get("mode") == "version":
            body = {"version": "4.5.1"}
        elif q.get("mode") == "queue":
            body = {"queue": {"status": "Downloading", "paused": False, "kbpersec": "2048.0", "noofslots_total": 3,
                              "diskspace1": "100.0", "diskspacetotal1": "400.0", "have_warnings": "0"}}
        else:
            body = {"history": {"slots": []}}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def sab():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SabHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    SabHandler.seen = []
    yield srv.server_address[1]
    srv.shutdown()


def test_the_signed_text_and_local_addresses():
    jobs = [{"app": "sonarr", "port": 8989, "base": "/sonarr", "key": KEY}, {"app": "sabnzbd", "port": 8080, "base": "", "key": KEY}]
    assert M.jobs_text(jobs) == AG.media_jobs_text(jobs)                         # the agent checks the same text Rollcall signs
    assert M.jobs_text(jobs).decode().splitlines() == ["rollcall-media/1", f"app=sabnzbd;port=8080;base=;key={KEY}",
                                                       f"app=sonarr;port=8989;base=/sonarr;key={KEY}"]
    assert M.local_target("", "sabnzbd") == (8080, "") and M.local_target("http://localhost:9090/sab", "sabnzbd") == (9090, "/sab")
    with pytest.raises(ValueError, match="on the device itself"):
        M.local_target("http://192.168.1.20:8080", "sabnzbd")
    assert [r[0] for r in M.requests("prowlarr")] == ["status", "health", "update"]
    # the agents have the same requests built in
    for app, (api, header, family) in AG.MEDIA_APPS.items():
        assert (M.APPS[app][3], M.APPS[app][4], M.APPS[app][2]) == (api, header, family)
        assert [(n, api + p) for n, p in AG.MEDIA_REQUESTS[family] if n not in AG.MEDIA_SKIP.get(app, ())] == \
               [(n, p) for n, p, _ in M.requests(app)]


def test_linux_agent_reads_on_localhost_and_keeps_only_answers(tmp_path, monkeypatch, sab):
    monkeypatch.setattr(AG, "MEDIA_PATH", str(tmp_path / "media-answers.json"))
    monkeypatch.setattr(AG, "MEDIA_UPD_PATH", str(tmp_path / "media-update.json"))
    monkeypatch.setattr(AG, "rollcall_signed", lambda data, sig: sig == "good:" + data.decode())
    jobs = [{"app": "sabnzbd", "port": sab, "base": "", "key": KEY}]
    tail = b"serial=7\n"
    AG.run_media_jobs({"jobs": jobs, "sig": "bad"}, True, tail)
    assert AG.media_answers() is None and not SabHandler.seen                      # not signed: nothing read
    AG.run_media_jobs({"jobs": jobs, "sig": "good:" + (M.jobs_text(jobs) + tail).decode()}, True, tail)
    got = AG.media_answers()
    assert [p.split("&")[0] for p, _ in SabHandler.seen] == ["/api?mode=version", "/api?mode=queue", "/api?mode=history"]
    assert all(ip == "127.0.0.1" for _, ip in SabHandler.seen)
    assert KEY not in (tmp_path / "media-answers.json").read_text()                # the key is used, never kept
    d = M.parse_answers("sabnzbd", got[0]["answers"], got[0]["ms"])
    assert d["queue"]["total"] == 3 and M.evaluate(d)[2].startswith("SABnzbd 4.5.1; downloading at 2.0 MB/s; 3 in the queue")
    AG.run_media_jobs(None, True, tail)                                            # the next reply: last answers went
    assert AG.media_answers() is None


def test_nothing_listening_and_bad_jobs(tmp_path, monkeypatch):
    monkeypatch.setattr(AG, "MEDIA_PATH", str(tmp_path / "a.json"))
    monkeypatch.setattr(AG, "MEDIA_UPD_PATH", str(tmp_path / "u.json"))
    monkeypatch.setattr(AG, "rollcall_signed", lambda data, sig: True)
    AG.run_media_jobs({"jobs": [{"app": "sabnzbd", "port": 1, "base": "", "key": KEY},
                                {"app": "evil", "port": 80, "base": "", "key": KEY},
                                {"app": "sonarr", "port": 8989, "base": "/../x", "key": KEY}], "sig": "x"}, True, b"")
    got = AG.media_answers()
    assert [g["app"] for g in got] == ["sabnzbd"] and "can't connect" in got[0]["answers"]["version"]["error"]
    with pytest.raises(M.AppError, match="can't connect"):
        M.parse_answers("sabnzbd", got[0]["answers"])


def setup_monitor(tmp_path, monkeypatch):
    import main
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main, "MEDIA_AGENT_PATH", tmp_path / "media_agent.json")
    monkeypatch.setattr(main.SIGNER, "sign", lambda b: "sig:" + b.decode())
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc01", "name": "PC01", "host": "10.0.1.30", "checks": ["SABnzbd=media:sabnzbd"],
                                           "sabnzbd_key": KEY, "sabnzbd_url": "http://localhost:9090", "sabnzbd_via": "agent"}])
    h = m.hosts["pc01"]
    agent = {"id": "a1", "host_key": "pc01", "os_family": "windows", "agent_version": "2.1.9", "hostname": "PC01"}
    import types
    m.agents = types.SimpleNamespace(agents={"a1": agent})
    h.agent_id = "a1"
    return main, m, h, agent


def test_rollcall_sends_the_jobs_only_signed_over_https(tmp_path, monkeypatch):
    main, m, h, agent = setup_monitor(tmp_path, monkeypatch)
    assert h.ma_via == {"sabnzbd"} and m._entry(h)["sabnzbd_via"] == "agent"
    body = {"agent_version": "2.1.9"}
    r = m.media_reply(agent, body, "https", 5)["media_jobs"]
    assert r["jobs"] == [{"app": "sabnzbd", "port": 9090, "base": "", "key": KEY}]
    assert r["sig"] == "sig:" + (M.jobs_text(r["jobs"]) + b"serial=5\n").decode()
    assert m.media_reply(agent, body, "http", 5) == {}                             # plain HTTP: the key doesn't go
    assert "HTTPS" in asyncio_run(m.media_check(h, "sabnzbd"))[2]
    assert m.media_reply(agent, {"agent_version": "2.1.8"}, "https", 5) == {}       # too old to read it
    assert m.media_reply(agent, body, "https", None) == {}


def asyncio_run(c):
    import asyncio
    return asyncio.run(c)


def test_answers_from_the_report_become_the_check(tmp_path, monkeypatch):
    main, m, h, agent = setup_monitor(tmp_path, monkeypatch)
    m.started -= 3600                                                               # long after Rollcall started
    assert asyncio_run(m.media_check(h, "sabnzbd")) == (False, None, "waiting for the agent to read it (at its next report)", "warn")
    ans = {"version": {"code": 200, "body": json.dumps({"version": "4.5.1"})},
           "queue": {"code": 200, "body": json.dumps({"queue": {"status": "Paused", "paused": True, "noofslots_total": 1}})}}
    m.media_in(agent, [{"app": "sabnzbd", "at": time.time(), "ms": 4.0, "answers": ans}, {"app": "sonarr", "answers": {}}], time.time())
    assert set(h.ma_agent) == {"sabnzbd"}                                          # only apps it was asked to read
    ok, ms, detail, level = asyncio_run(m.media_check(h, "sabnzbd"))
    assert level == "warn" and detail.startswith("paused; SABnzbd 4.5.1") and h.ma_data["sabnzbd"]["via"] == "agent"
    h.ma_agent["sabnzbd"]["got"] -= 30 * 60                                         # the agent stopped reading it
    assert asyncio_run(m.media_check(h, "sabnzbd"))[:3] == (False, None, "the agent hasn't read it for 30 minutes")
    agent["agent_version"] = "2.1.8"
    assert "needs Windows agent 2.1.9" in asyncio_run(m.media_check(h, "sabnzbd"))[2]




class Redirecting(http.server.BaseHTTPRequestHandler):
    """Sonarr on localhost with a URL base: anything outside it is sent there; /elsewhere goes off this computer."""
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Redirecting.seen.append((self.path, self.headers.get("X-Api-Key")))
        if self.path.startswith("/away"):
            self.send_response(302)
            self.send_header("Location", "http://192.168.1.50:8989/sonarr/api/v3/system/status?k=1")
            self.end_headers()
            return
        if self.path.startswith("/login"):
            self.send_response(302)
            self.send_header("Location", "/sonarr/login?returnUrl=%2Fsonarr")
            self.end_headers()
            return
        if not self.path.startswith("/sonarr/"):
            self.send_response(301)
            self.send_header("Location", "/sonarr" + self.path)
            self.end_headers()
            return
        if self.path.startswith("/sonarr/login"):
            data = b"<html>login</html>"
        else:
            data = json.dumps({"appName": "Sonarr", "version": "4.0.11"}).encode() if self.path.endswith("/system/status") else b"[]"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_linux_agent_follows_redirects_only_on_this_computer():
    """Owner, 25 Dec: "redirected (HTTP 302)" reading apps on localhost."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirecting)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        Redirecting.seen = []
        a = AG.local_answer(port, "/api/v3/system/status", "X-Api-Key", KEY)     # URL base left out: followed
        assert a["code"] == 200 and json.loads(a["body"])["version"] == "4.0.11"
        assert [p for p, _ in Redirecting.seen] == ["/api/v3/system/status", "/sonarr/api/v3/system/status"]
        a = AG.local_answer(port, "/away", "X-Api-Key", KEY)                       # off this computer: not followed
        assert a == {"code": 302, "body": "", "location": "http://192.168.1.50:8989/sonarr/api/v3/system/status"}
        with pytest.raises(M.AppError, match="redirected \\(HTTP 302\\) to http://192.168.1.50:8989/sonarr"):
            M.parse_answers("sonarr", {"status": M.clean_agent_reading({"app": "sonarr", "answers": {"status": a}})["answers"]["status"]})
        a = AG.local_answer(port, "/login", "X-Api-Key", KEY)                      # to its login page: a web page
        with pytest.raises(M.AppError, match="answered with a web page, not Sonarr's API"):
            M.parse_answers("sonarr", {"status": a})
        with pytest.raises(M.AppError, match="sent it to its login page"):
            M.parse_answers("sonarr", {"status": {"code": 302, "body": "", "location": "http://192.168.1.50/login"}})
    finally:
        srv.shutdown()


def test_after_a_restart(tmp_path, monkeypatch):
    """Owner, 25 Dec: the media apps read through the agent went amber "waiting for the agent" after every Rollcall
    update, until the agents reported again. Now their answers are kept across a restart, and with none yet just after
    a start, it's grey "waiting" (no alert) rather than amber."""
    main, m, h, agent = setup_monitor(tmp_path, monkeypatch)
    ok, ms, detail, level = asyncio_run(m.media_check(h, "sabnzbd"))
    assert level == "info" and "first report since Rollcall started" in detail       # just started: grey, not amber
    ans = {"version": {"code": 200, "body": json.dumps({"version": "4.5.1"})},
           "queue": {"code": 200, "body": json.dumps({"queue": {"status": "Downloading", "paused": False, "noofslots_total": 1}})}}
    m.media_in(agent, [{"app": "sabnzbd", "at": time.time(), "ms": 4.0, "answers": ans}], time.time())
    m.save_media_agent(time.time(), force=True)
    assert (tmp_path / "media_agent.json").exists() and KEY not in (tmp_path / "media_agent.json").read_text()   # answers, never the key
    # Rollcall restarts (an update): the same device, its answers from before
    main2, m2, h2, agent2 = setup_monitor(tmp_path, monkeypatch)
    assert m2._ma_saved.get("pc01", {}).get("sabnzbd")
    r = asyncio_run(m2.media_check(h2, "sabnzbd"))
    assert r[0] is True and "SABnzbd 4.5.1" in r[2] and h2.ma_agent["sabnzbd"]
    # stopped for longer than the answers last: grey until the agent reports, then amber/red as usual once started
    h2.ma_agent["sabnzbd"]["got"] = m2.started - 40 * 60
    assert asyncio_run(m2.media_check(h2, "sabnzbd"))[3] == "info"
    m2.started -= 3600
    assert asyncio_run(m2.media_check(h2, "sabnzbd"))[2].startswith("the agent hasn't read it for")

