"""Voice announcements (owner's request, 5 Dec): alerts said on speakers (Alexa through Alexa Media Player, media
players with text-to-speech, Home Assistant Voice), short, gathered, only for the devices chosen and in the hours
chosen. Devices and speakers are made up."""
import asyncio
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import main  # noqa: E402
import voice  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402


def test_spoken_is_short():
    assert voice.spoken("🔴 SRV01 is down") == "SRV01 is down"
    assert voice.spoken("🔴 SRV01 is powered off") == "SRV01 is powered off"
    assert voice.spoken("🟠 SRV01: HTTP is down") == "SRV01's HTTP is down"
    assert voice.spoken("🟠 NAS01: Disk C: 95% full (12 GB free)") == "NAS01's Disk C, 95 percent full"
    assert voice.spoken("🟠 VBR01: Backups") == "VBR01's Backups has a problem"
    assert voice.spoken("🟢 VBR01: Backups", ok=True) == "VBR01's Backups is OK again"
    assert voice.spoken("🟢 SRV01 is back up (after 5 min)") == "SRV01 is back up"
    assert voice.spoken("🟢 FW01: OK again") == "FW01 is OK again"
    assert "192.168" not in voice.spoken("🔴 SRV01 192.168.1.10 is down")
    assert voice.sentence(["SRV01 is down"]) == "Rollcall: SRV01 is down."
    assert voice.sentence(["SRV01 is down", "NAS01's disk is full", "SRV01 is down"]) == "Rollcall: two alerts. SRV01 is down and NAS01's disk is full."
    many = voice.sentence([f"PC0{i} is down" for i in range(1, 8)])
    assert many.startswith("Rollcall: seven alerts. PC01 is down, PC02 is down, PC03 is down, PC04 is down, and three more")
    assert voice.sentence([]) == ""


def test_hours():
    def at(h, m):
        lt = time.localtime()
        return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, h, m, 0, 0, 0, -1))
    day = {"voice_from": "07:00", "voice_to": "22:00"}
    assert voice.allowed(day, at(12, 0)) and voice.allowed(day, at(7, 0)) and not voice.allowed(day, at(22, 0)) and not voice.allowed(day, at(3, 0))
    night = {"voice_from": "22:00", "voice_to": "07:00"}
    assert voice.allowed(night, at(23, 30)) and voice.allowed(night, at(6, 59)) and not voice.allowed(night, at(12, 0))
    assert voice.allowed({"voice_from": "", "voice_to": ""}, at(3, 0)) and voice.allowed({"voice_from": "09:00", "voice_to": "09:00"}, at(3, 0))
    assert voice.allowed({"voice_from": "", "voice_to": "18:00"}, at(3, 0)) and not voice.allowed({"voice_from": "", "voice_to": "18:00"}, at(19, 0))


def test_how_each_speaker_is_told():
    assert voice.call_for("notify.alexa_media_kitchen", "hi") == ("notify", "alexa_media_kitchen", {"message": "hi", "data": {"type": "announce"}})
    assert voice.call_for("alexa_media_kitchen", "hi")[1] == "alexa_media_kitchen"
    assert voice.call_for("media_player.lounge", "hi", "tts.piper") == ("tts", "speak", {"entity_id": "tts.piper", "media_player_entity_id": "media_player.lounge", "message": "hi", "cache": False})
    assert voice.call_for("media_player.lounge", "hi") is None                     # no text-to-speech set
    assert voice.call_for("assist_satellite.office", "hi") == ("assist_satellite", "announce", {"entity_id": "assist_satellite.office", "message": "hi"})
    assert voice.call_for("", "hi") is None


class SaidHA:
    def __init__(self):
        self.said = []

    async def run_service(self, domain, service, data):
        self.said.append((domain, service, data))
        return None

    async def service(self, *a, **k):
        pass

    async def fire(self, *a, **k):
        pass

    async def set_state(self, *a, **k):
        pass

    async def delete_state(self, *a, **k):
        pass

    async def get_json(self, *a, **k):
        return None


def test_announced_for_chosen_devices_only(tmp_path, monkeypatch):
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": [], "voice": True},
                                           {"id": "pc01", "name": "PC01", "host": "10.0.1.50", "checks": []},
                                           {"id": "nas01", "name": "NAS01", "host": "10.0.1.20", "checks": [], "voice": True}])
    assert m.hosts["srv01"].voice and not m.hosts["pc01"].voice
    m.ha = SaidHA()
    m.opts.update(voice_targets=["notify.alexa_media_kitchen", "media_player.lounge"], voice_tts="tts.piper", voice_from="", voice_to="",
                  voice_recovery=False)
    monkeypatch.setattr(voice, "GATHER", 0.05)

    async def go():
        await m.notify("🔴 SRV01 is down", "SRV01 (10.0.1.10) is DOWN. No reply to ping on two consecutive checks.", "ping_monitor_srv01")
        await m.notify("🟠 NAS01: Disk D: 96% full", "long text", "ping_monitor_nas01__agent_disks")
        await m.notify("🔴 PC01 is down", "x", "ping_monitor_pc01")                       # not chosen
        await m.notify("⬆️ SRV01: Immich v2 available", "x", "ping_monitor_srv01__x")     # not a problem
        await m.notify("🔴 Home Assistant's disk is nearly full", "x", "rollcall_ha_disk")  # no device
        await asyncio.sleep(0.2)
    asyncio.run(go())
    texts = {d["message"] for _, _, d in m.ha.said}
    assert texts == {"Rollcall: two alerts. SRV01 is down and NAS01's Disk D, 96 percent full."}
    assert [(a, b) for a, b, _ in m.ha.said] == [("notify", "alexa_media_kitchen"), ("tts", "speak")]
    # Recoveries only if chosen
    m.ha.said.clear()

    async def back():
        await m.notify("🟢 SRV01 is back up", "x", "ping_monitor_srv01")
        await asyncio.sleep(0.2)
    asyncio.run(back())
    assert m.ha.said == []
    m.opts["voice_recovery"] = True
    asyncio.run(back())
    assert m.ha.said[0][2]["message"] == "Rollcall: SRV01 is back up."
    # Outside the hours: not said (the rest of the alert is unaffected)
    m.ha.said.clear()
    lt = time.localtime()
    m.opts.update(voice_from=f"{(lt.tm_hour + 2) % 24:02d}:00", voice_to=f"{(lt.tm_hour + 3) % 24:02d}:00")
    asyncio.run(back())
    assert m.ha.said == []
    # A device set never to alert can't be chosen
    entry = main.validate_entry({"name": "X", "host": "10.0.1.9", "voice": True, "no_alerts": True})
    assert "voice" not in entry and main.validate_entry({"name": "X", "host": "10.0.1.9", "voice": True})["voice"] is True


def test_test_announcement_is_for_editors(tmp_path, monkeypatch):
    from aiohttp.test_utils import TestClient, TestServer
    from test_roles import AS, HA
    m, _ = monitor(tmp_path, monkeypatch, [])
    m.ha = SaidHA()
    monkeypatch.setattr(main, "SUPERVISOR_TOKEN", "test-token")   # as inside Home Assistant
    m.opts["editors"] = ["helper"]
    app = main.build_app(m, main.Access(m.opts, HA()), None)

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.post("/api/voice/test", json={"values": {}}, headers=AS["user"])
            assert r.status == 403
            r = await c.post("/api/voice/test", json={"values": {}}, headers=AS["editor"])
            assert r.status == 400 and "speaker" in (await r.json())["error"]
            r = await c.post("/api/voice/test", json={"values": {"voice_targets": ["media_player.lounge", "assist_satellite.office"]}}, headers=AS["editor"])
            res = (await r.json())["results"]
            assert res == {"media_player.lounge": "a media player needs the text-to-speech entity set", "assist_satellite.office": None}
            assert m.ha.said[0][1] == "announce" and "test announcement" in m.ha.said[0][2]["message"]
            assert m.opts["voice_tts"] == ""                                        # the dialog's value wasn't kept
    asyncio.run(go())
