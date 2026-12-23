"""The Immich API key, set on the dashboard (owner, 23 Dec): admins set it on the device; Rollcall sends it in that
Linux agent's reply, signed with the reply's serial, only over HTTPS and only when the agent's own differs (the agent
reports a fingerprint, never the key). The agent keeps it in its root-only settings file. Made-up keys only."""
import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agents  # noqa: E402

spec = importlib.util.spec_from_file_location("rollcall_agent_imkey", ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py")
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
KEY = "AbCdEf0123456789xyzXYZ_-abcdef01"
KEY2 = "ZyXwVu9876543210abcABC_-zyxwvu98"


def test_fingerprint_and_signed_text_match_on_both_sides():
    assert agents.immich_key_id(KEY) == AG.immich_key_id(KEY) and len(agents.immich_key_id(KEY)) == 16
    assert agents.immich_key_id("") == AG.immich_key_id("") == ""
    assert agents.immich_key_text(KEY) == AG.immich_key_text(KEY) and KEY.encode() not in agents.immich_key_text(KEY)
    assert agents.IMMICH_KEY_RE.match(KEY) and not agents.IMMICH_KEY_RE.match("short") and not agents.IMMICH_KEY_RE.match("bad key with spaces!!")
    assert agents.version_at_least("2.0.2", "2.0.2") and agents.version_at_least("2.0.10", "2.0.2") and not agents.version_at_least("2.0.1", "2.0.2")
    assert not agents.version_at_least(None, "2.0.2")


def test_the_agent_takes_only_a_signed_key_and_keeps_it_root_only(tmp_path, monkeypatch):
    path = str(tmp_path / "conf.json")
    AG.save_json(path, {"server": "http://server.example.local:8099", "immich_api_key": KEY}, 0o600)
    tail = b"serial=7\n"
    good = {}
    monkeypatch.setattr(AG, "rollcall_signed", lambda data, sig: sig == "good:" + data.decode())
    monkeypatch.setattr(AG, "log", lambda m: good.setdefault("log", []).append(m))
    conf = {"immich_api_key": KEY}
    assert not AG.take_immich_key(conf, {"key": KEY2, "sig": "forged"}, tail, path)                 # not signed: kept
    assert AG.load_json(path, {})["immich_api_key"] == KEY
    assert not AG.take_immich_key(conf, {"key": KEY2, "sig": "good:" + AG.immich_key_text(KEY2).decode()}, b"serial=6\n", path)  # wrong serial
    sig = "good:" + (AG.immich_key_text(KEY2) + tail).decode()
    assert AG.take_immich_key(conf, {"key": KEY2, "sig": sig}, tail, path)
    disk = AG.load_json(path, {})
    assert disk["immich_api_key"] == KEY2 and conf["immich_api_key"] == KEY2 and disk["server"] == "http://server.example.local:8099"
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert AG.take_immich_key(conf, {"key": "", "sig": "good:" + (AG.immich_key_text("") + tail).decode()}, tail, path)  # removed
    assert "immich_api_key" not in AG.load_json(path, {}) and "immich_api_key" not in conf
    assert not AG.take_immich_key(conf, {"key": "bad key!", "sig": "x"}, tail, path)
    assert not any(KEY in m or KEY2 in m for m in good["log"])                                     # never logged
    src = (ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py").read_text()
    assert 'r["immich_key_id"] = immich_key_id(conf.get("immich_api_key") or "")' in src
    assert "if with_serial and signed and (body or {}).get(\"immich_key\") is not None:" in src


def setup_monitor(tmp_path, monkeypatch):
    import main
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main.SIGNER, "sign", lambda b: "sig:" + b.decode())
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.20", "checks": []}])
    h = m.hosts["srv01"]
    h.agent_id = "a1"
    h.agent_report = {"os_family": "linux", "agent_version": "2.0.2", "immich_key_id": "", "checks": {"immich": {"ping": True}}}
    return main, m, h


def test_rollcall_sends_it_only_when_needed_signed_and_over_https(tmp_path, monkeypatch):
    main, m, h = setup_monitor(tmp_path, monkeypatch)
    agent = {"id": "a1", "host_key": "srv01", "os_family": "linux", "agent_version": "2.0.2"}
    body = {"agent_version": "2.0.2", "immich_key_id": ""}
    assert m.immich_key_reply(agent, body, "https", 9) == {}                       # never set here: the install's stays
    h.im_key, h.im_key_managed = KEY, True
    r = m.immich_key_reply(agent, body, "https", 9)["immich_key"]
    assert r["key"] == KEY and r["sig"] == "sig:" + (agents.immich_key_text(KEY) + b"serial=9\n").decode()
    assert m.immich_key_reply(agent, body, "http", 9) == {}                        # plain HTTP: not sent
    assert m.immich_key_reply(agent, {**body, "immich_key_id": agents.immich_key_id(KEY)}, "https", 9) == {}   # already has it
    assert m.immich_key_reply(agent, {**body, "agent_version": "2.0.1"}, "https", 9) == {}                     # too old
    assert m.immich_key_reply({**agent, "os_family": "windows"}, body, "https", 9) == {}
    assert m.immich_key_reply(agent, body, "https", None) == {}                    # no serial, nothing signed
    h.im_key = ""                                                                  # removed here
    assert m.immich_key_reply(agent, {**body, "immich_key_id": agents.immich_key_id(KEY)}, "https", 9)["immich_key"]["key"] == ""
    v = m.immich_key_view(h)
    assert v == {"set": False, "managed": True, "found": True, "agent_has": False, "in_step": True, "agent_can": True}
    assert KEY not in json.dumps(v)


def test_it_is_kept_and_exported_as_a_secret(tmp_path, monkeypatch):
    main, m, h = setup_monitor(tmp_path, monkeypatch)
    h.im_key, h.im_key_managed = KEY, True
    m._save_hosts()
    saved = json.loads(main.HOSTS_PATH.read_text())
    e = next(x for x in (saved if isinstance(saved, list) else saved.get("hosts") or []) if x.get("id") == "srv01" or x.get("name") == "SRV01")
    assert e["immich_key"] == KEY and e["immich_key_managed"] is True
    assert "immich_key" in main.HOST_SECRETS
    clean, out = main.split_host_secrets([e])
    assert "immich_key" not in clean[0] and KEY in json.dumps(out)


def test_the_page():
    assert 'id="imKeyDlg"' in PAGE and "immichKeyRow(d.immich_key || {})" in PAGE
    assert '"/immich_key"' in PAGE and "data.can_admin" in PAGE[PAGE.index("function immichKeyRow"):PAGE.index("async function immichKeySend")]
    assert 'type="password"' in PAGE[PAGE.index('id="imKeyDlg"'):PAGE.index('id="imKeyDlg"') + 600]


def test_the_version_in_the_header_counts(tmp_path, monkeypatch):
    """Owner, 23 Dec: agent 2.0.2 in the header, but "needs Linux agent 2.0.2": the last report came from 2.0.1, just
    before the agent updated itself."""
    main, m, h = setup_monitor(tmp_path, monkeypatch)
    h.agent_report["agent_version"] = "2.0.1"
    import types
    m.agents = types.SimpleNamespace(agents={"a1": {"id": "a1", "os_family": "linux", "agent_version": "2.0.2"}})
    assert m.immich_key_view(h)["agent_can"] is True
    m.agents.agents["a1"]["agent_version"] = "2.0.1"
    assert m.immich_key_view(h)["agent_can"] is False


def test_the_device_details_carry_it(tmp_path, monkeypatch):
    """Owner, 23 Dec: no Set button, "None": the state was in the dashboard's list, not the device details the Immich
    section reads."""
    main, m, h = setup_monitor(tmp_path, monkeypatch)
    import types
    m.agents = types.SimpleNamespace(agents={"a1": {"id": "a1", "os_family": "linux", "agent_version": "2.0.2"}}, pending={})
    h.agent_report["immich_key_id"] = agents.immich_key_id(KEY)
    d = m.details(h, True)
    assert d["immich_key"]["agent_can"] is True and d["immich_key"]["agent_has"] is True
    assert KEY not in json.dumps(d, default=str)
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    snap = src[src.index("    def snapshot(self) -> dict:"):]
    assert "immich_key_view" not in snap[:snap.index("\n    def ", 10)]
