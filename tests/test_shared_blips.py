"""Shared blips and "Ignore single missed checks" (1.144, owner 26 Dec: "3 Smart IR receivers going offline, all at the
same time... they respond to requests... but RC sees them as down"). Made-up names only (IR01-IR03, 10.0.1.x)."""
import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import blips  # noqa: E402
import main  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_devices_that_keep_missing_together_are_linked(tmp_path):
    b = blips.Blips(tmp_path / "blips.json")
    now = time.time()
    for i in range(3):
        t = now - 3600 * (i + 1)
        b.note_miss("ir01", t, now)
        b.note_miss("ir02", t + 20, now)        # within the window
        b.note_miss("ir03", t + 40, now)
        b.note_miss("pc01", t + 1800, now)      # misses too, but at other times
    assert b.group("ir01", 90, now) == {"ir02", "ir03"} and b.group("pc01", 90, now) == set()
    assert [sorted(g) for g in b.groups(90, now)] == [["ir01", "ir02", "ir03"]]
    assert b.group("ir01", 10, now) == set()                       # a tighter window: not the same moment
    two = blips.Blips(tmp_path / "two.json")
    for i in range(2):                                             # twice isn't a pattern yet
        two.note_miss("a", now - 100 * i, now)
        two.note_miss("b", now - 100 * i, now)
    assert two.group("a", 90, now) == set()
    old = blips.Blips(tmp_path / "old.json")
    for i in range(3):                                             # more than a week ago: forgotten
        old.note_miss("a", now - 8 * 86400 - i, now - 8 * 86400)
        old.note_miss("b", now - 8 * 86400 - i, now - 8 * 86400)
    old.note_miss("c", now, now)
    assert old.group("a", 90, now) == set()
    # kept across restarts, and a removed device is forgotten
    assert b.shared_with("ir01", now - 3600, 90, now) == [("ir02", now - 3600 + 20), ("ir03", now - 3600 + 40)]
    assert b.mark_blip("ir01", now - 3600) and not b.mark_blip("ir01", now - 3600)
    b.save()
    again = blips.Blips(tmp_path / "blips.json")
    assert again.group("ir01", 90, now) == {"ir02", "ir03"} and again.count("ir01", now)[0] == 1
    again.forget("ir02")
    assert again.group("ir01", 90, now) == {"ir03"}
    (tmp_path / "bad.json").write_text("{nope")
    assert blips.Blips(tmp_path / "bad.json").misses == {}


def test_a_result_can_be_changed_waiting_or_saved(tmp_path):
    st = main.Store(tmp_path / "db.sqlite")
    st.add("ir01", 1000.5, False, None)
    st.set_ok("ir01", 1000.5, main.MAINT_OK)                       # still waiting
    st.add("ir01", 1060.0, False, None)
    st.flush()
    st.set_ok("ir01", 1060.0, main.MAINT_OK)                       # already saved
    assert [r[0] for r in st.db.execute("SELECT ok FROM checks WHERE host='ir01' ORDER BY ts")] == [2, 2]


def _setup(tmp_path, monkeypatch, hosts):
    monkeypatch.setattr(main, "BLIPS_PATH", tmp_path / "blips.json")
    m, sent = monitor(tmp_path, monkeypatch, hosts)
    up = {}

    async def fake_ping(ip, *a, **k):
        return up.get(ip, True), 1.0

    async def fake_resolve(h):
        return h
    monkeypatch.setattr(main, "ping", fake_ping)
    monkeypatch.setattr(main, "resolve", fake_resolve)
    return m, sent, up


def _rows(m, key):
    m.store.flush()
    return [r[0] for r in m.store.db.execute("SELECT ok FROM checks WHERE host=? ORDER BY ts", (key,))]


def test_ignore_one_missed_check(tmp_path, monkeypatch):
    m, sent, up = _setup(tmp_path, monkeypatch, [{"id": "ir01", "name": "IR01", "host": "10.0.1.41", "checks": [], "ignore_one": True}])
    h = m.hosts["ir01"]
    assert h.ignore_one and m._entry(h)["ignore_one"] is True
    asyncio.run(m.check(h))
    assert h.status == main.GREEN
    up["10.0.1.41"] = False
    asyncio.run(m.check(h))                                         # one miss: still green, re-checked soon
    assert h.status == main.GREEN and h.next_due - time.time() <= min(m.retry_interval, m.interval) + 1
    up["10.0.1.41"] = True
    asyncio.run(m.check(h))
    assert h.status == main.GREEN and _rows(m, "ir01") == [1, 2, 1]   # the miss is neither up nor down
    up["10.0.1.41"] = False
    asyncio.run(m.check(h))
    asyncio.run(m.check(h))                                         # still missing at the retry: amber...
    assert h.status == main.AMBER and _rows(m, "ir01")[-2:] == [0, 0]   # ...and the first miss counts after all
    asyncio.run(m.check(h))
    assert h.status == main.RED                                     # then red, as usual


def test_a_shared_blip_isnt_amber_or_counted(tmp_path, monkeypatch):
    hosts = [{"id": f"ir0{i}", "name": f"IR0{i}", "host": f"10.0.1.4{i}", "checks": []} for i in (1, 2, 3)]
    hosts.append({"id": "pc01", "name": "PC01", "host": "10.0.1.50", "checks": []})
    m, sent, up = _setup(tmp_path, monkeypatch, hosts)
    irs = [m.hosts[f"ir0{i}"] for i in (1, 2, 3)]
    pc = m.hosts["pc01"]
    for h in irs + [pc]:
        asyncio.run(m.check(h))

    clock = {"t": time.time()}                                     # blips an hour apart, checks a second apart
    monkeypatch.setattr(main.time, "time", lambda: clock["t"])

    def check(h):
        clock["t"] += 1
        asyncio.run(m.check(h))

    def blip(devs):
        clock["t"] += 3600
        for h in devs:
            up[h.host] = False
        for h in devs:
            check(h)
        seen = [h.status for h in devs]
        for h in devs:
            up[h.host] = True
        for h in devs:
            check(h)
        return seen
    # three times together before it's a pattern: amber each time, as before
    for _ in range(3):
        assert blip(irs) == [main.AMBER] * 3
    assert {h.key for h in irs} - {"ir01"} == m.blips.group("ir01", m.blip_window())
    # now a pattern: the next one isn't amber, and isn't counted against them
    assert blip(irs) == [main.GREEN] * 3
    assert all(_rows(m, h.key)[-2] == main.MAINT_OK for h in irs)
    assert m.blips.count("ir01")[0] >= 1 and "with IR02, IR03" in irs[0].blip_note
    v = m.blip_view(irs[0])
    assert v["with"] == ["IR02", "IR03"] and v["week"] >= 1
    ov = m.blips_overview()
    assert ov[0]["names"] == ["IR01", "IR02", "IR03"] and ov[0]["week"] >= 1
    # one of them missing alone: not shown amber, but counted as down
    assert blip([irs[0]]) == [main.GREEN]
    assert _rows(m, "ir01")[-2] == 0
    # still not answering at the retry: amber, then red
    clock["t"] += 3600
    up[irs[1].host] = False
    check(irs[1])
    assert irs[1].status == main.GREEN
    check(irs[1])
    assert irs[1].status == main.AMBER
    check(irs[1])
    assert irs[1].status == main.RED
    # a device outside the group is as before
    up[pc.host] = False
    check(pc)
    assert pc.status == main.AMBER


def test_page_and_edit():
    assert 'id="fIgnoreOne"' in PAGE and "ignore_one: document.getElementById(\"fIgnoreOne\").checked" in PAGE
    assert "function blipsHtml(now)" in PAGE and "html += blipsHtml(now);" in PAGE and "blipBox(hh)" in PAGE
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'snap["blips"] = monitor.blips_overview()' in src and "self.blips.forget(h.key)" in src
    assert main.validate_entry({"name": "IR01", "host": "10.0.1.41", "checks": [], "ignore_one": True})["ignore_one"] is True
