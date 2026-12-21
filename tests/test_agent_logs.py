"""An agent's own logs, fetched through its agent service for an admin (1.135, owner 17 Dec)."""
import asyncio
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import agentlive  # noqa: E402

PS = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")


def test_linux_agent_sends_its_logs(tmp_path):
    spec = importlib.util.spec_from_file_location("lx_logs_agent", APP / "agent" / "rollcall-agent.py")
    A = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(A)
    (tmp_path / "agent.log").write_text("line one\nWARN something\n" + "x" * 500000 + "\nlast line\n")
    (tmp_path / "agent.log.old").write_text("older\n")
    A.DATA_DIR = str(tmp_path)
    live = A.Live.__new__(A.Live)
    sent = []
    live.send = sent.append
    live.probe({"kind": "logs", "id": 7})
    r = agentlive.clean_probe(sent[0])
    by = {f["name"]: f for f in r["files"]}
    assert r["ok"] and set(by) == {"agent.log", "agent.log.old"}
    assert by["agent.log"]["cut"] and by["agent.log"]["text"].endswith("last line\n") and len(by["agent.log"]["text"]) <= 393216
    assert by["agent.log.old"]["text"] == "older\n" and not by["agent.log.old"]["cut"]


def test_linux_agent_answers_logs_without_being_a_relay():
    src = (APP / "agent" / "rollcall-agent.py").read_text(encoding="utf-8")
    assert 'elif relay or pm.get("kind") == "logs":' in src
    assert 'if (Text(pm, "kind") != "logs" && !c.Relay) return;' in PS
    assert 'foreach (string n in new string[] { "agent.log", "agent.log.old", "service.log", "service.log.old" })' in PS
    assert "data-agentlogs" in PAGE and 'id="alogDlg"' in PAGE


def test_rollcall_fetches_them(tmp_path):
    import main
    from aiohttp.test_utils import TestClient, TestServer
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc01", "name": "PC01", "host": "10.0.1.1", "checks": []},
                                  {"id": "pc02", "name": "PC02", "host": "10.0.1.2", "checks": []}])
    m.hosts["pc01"].agent_id, m.hosts["pc02"].agent_id = "a1", "a2"
    m.hosts["pc01"].agent_report = {"os_family": "windows", "agent_version": "2.0.0"}
    m.hosts["pc02"].agent_report = {"os_family": "windows", "agent_version": "1.0.60"}   # Agent 2.0: one rule
    m.live = {"a1": {"status": {"service": "1.8.2"}}, "a2": {"status": {"service": "1.8.1"}}}
    mp.setattr(m, "live_ws_for", lambda h: object())
    asked = []

    async def probe_via(rh, ws, msg, timeout):
        asked.append((rh.key, msg))
        return agentlive.clean_probe({"ok": True, "files": [{"name": "agent.log", "size": 10, "text": "hello\n", "modified": 1}]})
    mp.setattr(m, "probe_via", probe_via)
    mp.setattr(main, "SUPERVISOR_TOKEN", "")
    app = main.build_app(m, main.Access({**main.DEFAULTS, "admin_only_changes": False}, m.ha), None)

    async def go():
        async with TestClient(TestServer(app)) as c:
            r1 = await c.get("/api/hosts/pc01/agent-logs")
            r2 = await c.get("/api/hosts/pc02/agent-logs")
            return r1.status, await r1.json(), r2.status, await r2.json()
    s1, j1, s2, j2 = asyncio.run(go())
    mp.undo()
    assert s1 == 200 and j1["files"][0]["text"] == "hello\n" and asked == [("pc01", {"kind": "logs"})]
    assert s2 == 409 and "2.0.0" in j2["error"]                       # an older agent updates itself first


def test_logs_come_gzipped_and_big_answers_fit():
    """Owner 19 Dec: a laptop over the internet "didn't answer in time". Four logs as JSON could pass the service's
    2 MB JSON limit, and a 5-second send was too short for 1.5 MB over a slow link. Now the service gzips each log."""
    import base64
    import gzip
    text = "2026-12-19 09:15 C:\\ProgramData\\Rollcall\\agent.log line\r\n" * 8000
    gz = base64.b64encode(gzip.compress(text.encode())).decode()
    r = agentlive.clean_probe({"ok": True, "files": [{"name": "agent.log", "size": len(text), "gz": gz, "modified": 1}]})
    assert r["files"][0]["text"] == text[:400000] and len(gz) < len(text) / 10
    assert agentlive.clean_probe({"ok": True, "files": [{"name": "x", "gz": "not base64!"}]})["files"][0]["text"] == ""
    assert "new GZipStream(ms, CompressionMode.Compress, true)" in PS and 'f["gz"] = Convert.ToBase64String' in PS
    assert "new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 }" in PS and "5000 + Math.Min(115000, data.Length / 20)" in PS
    assert "using System.IO.Compression;" in PS


def test_the_logs_window_starts_clean():
    """Owner 19 Dec: while fetching, it showed the last device's name and logs."""
    at = PAGE.index("async function loadAgentLogs()")
    body = PAGE[at:at + 1200]
    assert 'ALOG = {files: [], pick: 0, name: hh ? hh.name : ""};' in body and 'document.getElementById("alogTabs").innerHTML = "";' in body
