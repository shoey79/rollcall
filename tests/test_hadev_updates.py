"""Updates on a linked Home Assistant device are amber (owner, 29 Dec: Pi-hole had three updates and "it didn't flag
on Rollcall, though if you dig down the device info you can see it"). Made-up entity names."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rollcall" / "app"))
import hadevice  # noqa: E402


def ent(eid, plat="pi_hole_v6"):
    return {"entity_id": eid, "platform": plat}


def st(state, **a):
    return {"state": state, "attributes": a}


def test_updates_are_amber_and_together():
    ents = [ent("update.pihole_core"), ent("update.pihole_ftl"), ent("update.pihole_web"), ent("sensor.pihole_queries")]
    states = {"update.pihole_core": st("on", title="Pi-hole Core", installed_version="v6.5", latest_version="v6.7"),
              "update.pihole_ftl": st("on", title="Pi-hole FTL", installed_version="v6.8", latest_version="v6.9.1"),
              "update.pihole_web": st("off", title="Pi-hole Web interface", installed_version="v6.6.2", latest_version="v6.6.2"),
              "sensor.pihole_queries": st("1200")}
    d = hadevice.read({"name": "Pi-hole"}, ents, states)
    up = [i for i in d["items"] if "update" in i["what"].lower()]
    assert up == [{"level": "warn", "what": "2 updates available",
                   "detail": "Pi-hole Core v6.7 (running v6.5); Pi-hole FTL v6.9.1 (running v6.8)"}], up
    states["update.pihole_ftl"] = st("off", title="Pi-hole FTL", installed_version="v6.9.1", latest_version="v6.9.1")
    d = hadevice.read({"name": "Pi-hole"}, ents, states)
    assert [i for i in d["items"] if "pdate" in i["what"]][0]["what"] == "Update available"
    states["update.pihole_core"] = st("off", title="Pi-hole Core", installed_version="v6.7", latest_version="v6.7")
    assert not [i for i in hadevice.read({"name": "Pi-hole"}, ents, states)["items"] if "pdate" in i["what"]]
