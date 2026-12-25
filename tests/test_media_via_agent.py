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


@pytest.mark.skipif(not shutil.which("pwsh"), reason="needs PowerShell")
def test_windows_agent_reads_on_localhost(tmp_path, sab):
    """The Windows agent's own functions, in PowerShell 7, against SABnzbd on localhost."""
    src = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    part = src[src.index("$MediaApps = @{"):src.index("# Rotate the LAPS password now")]
    part = part.replace("$MediaAnswersPath = Join-Path $DataPath 'media-answers.json'", f"$MediaAnswersPath = '{tmp_path / 'm.json'}'")
    jobs = json.dumps({"jobs": [{"app": "sabnzbd", "port": sab, "base": "", "key": KEY}], "sig": "ok"})
    script = ("function Write-AgentLog($m) { Write-Host $m }\n"
              "function Test-RollcallSignature([byte[]]$Data, [string]$Signature) { [IO.File]::WriteAllBytes('" + str(tmp_path / "signed.txt") + "', $Data); $Signature -eq 'ok' }\n"
              + part + f"\n$mj = '{jobs}' | ConvertFrom-Json\nInvoke-MediaJobs $mj 7 \"serial=7`n\"\n"
              "ConvertTo-Json -InputObject (Get-MediaAnswers) -Depth 6 -Compress\n")
    (tmp_path / "t.ps1").write_text(script)
    p = subprocess.run(["pwsh", "-NoProfile", "-File", str(tmp_path / "t.ps1")], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    assert (tmp_path / "signed.txt").read_bytes() == M.jobs_text([{"app": "sabnzbd", "port": sab, "base": "", "key": KEY}]) + b"serial=7\n"
    got = json.loads(p.stdout.strip().splitlines()[-1])
    got = got if isinstance(got, list) else [got]
    assert KEY not in (tmp_path / "m.json").read_text()
    d = M.parse_answers("sabnzbd", got[0]["answers"], got[0]["ms"])
    assert d["version"] == "4.5.1" and d["queue"]["total"] == 3
    assert [p.split("&")[0] for p, _ in SabHandler.seen] == ["/api?mode=version", "/api?mode=queue", "/api?mode=history"]
