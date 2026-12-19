"""Phones through the Home Assistant Companion app (1.137, owner 18 Dec): what a linked Companion app device
(integration "mobile_app") says about the phone, as tiles on its Details and problems for its Home Assistant check.

Only what the app already sends to Home Assistant: Android version and security patch level (Android OS sensors,
which may need turning on in the app), battery, storage, the connection and when it last reported. Nothing about
where it is, and no list of its apps."""
from __future__ import annotations

import re
import time
from datetime import date

PATCH_OLD_DAYS = 90      # a security patch level older than this is amber
UNAVAILABLE = ("unavailable", "unknown", "", None)


def _find(ents: list[dict], *pats: str) -> dict | None:
    for p in pats:
        for e in ents:
            if re.search(p, e["entity_id"].split(".", 1)[-1]) and e["state"] not in UNAVAILABLE:
                return e
    return None


def _num(v):
    try:
        f = float(v)
        return int(f) if f.is_integer() else round(f, 1)
    except (TypeError, ValueError):
        return None


def patch_age(value, today: date | None = None) -> int | None:
    """Days since a security patch level such as "2026-11-05" (or "2026-11"), None if it isn't one."""
    m = re.match(r"^\s*(\d{4})-(\d{1,2})(?:-(\d{1,2}))?", str(value or ""))
    if not m:
        return None
    try:
        d = date(int(m.group(1)), int(m.group(2)), int(m.group(3) or 1))
    except ValueError:
        return None
    return ((today or date.today()) - d).days


def last_reported(ents: list[dict]) -> float | None:
    """When the app last sent anything: the newest last_reported (or last_updated) of its entities, as epoch seconds."""
    best = None
    for e in ents:
        t = e.get("reported_ts")
        if t and (best is None or t > best):
            best = t
    return best


def profile(d: dict, ents: list[dict], today: date | None = None) -> None:
    """Tiles, problems and a summary for a phone (hadevice.read_many calls this for mobile_app devices)."""
    tiles, items = d["tiles"], d["items"]
    patch = _find(ents, r"security_patch")
    os_ver = _find(ents, r"android_os_version|os_version")
    batt = _find(ents, r"battery_level$|battery_level\b")
    bstate = _find(ents, r"battery_state")
    charger = _find(ents, r"charger_type")
    storage = _find(ents, r"internal_storage")
    wifi = _find(ents, r"wifi_connection")
    net = _find(ents, r"network_type")
    bits = []
    if patch:
        age = patch_age(patch["state"], today)
        old = age is not None and age > PATCH_OLD_DAYS
        tiles.append({"label": "Security patch", "value": patch["state"], "level": "warn" if old else "",
                      "sub": f"{age} days old" if age is not None else ""})
        if old:
            items.append({"level": "warn", "what": "Security patch",
                          "detail": f"{patch['state']} is {age} days old: install the phone's system updates"})
        bits.append(f"patch {patch['state']}")
    else:
        items.append({"level": "info", "what": "Security patch",
                      "detail": "not sent: turn on Security patch level under the Companion app's Settings, Sensors"})
    if os_ver:
        tiles.append({"label": "Android", "value": os_ver["state"], "level": ""})
        bits.insert(0, f"Android {os_ver['state']}")
    if batt and _num(batt["state"]) is not None:
        st = (bstate["state"] if bstate else "") or ""
        if charger and charger["state"] not in ("none", "") and "charg" not in st.lower():
            st = f"charging ({charger['state']})"
        tiles.append({"label": "Battery", "value": _num(batt["state"]), "unit": "%", "level": "", "sub": st.replace("_", " ")})
        bits.append(f"battery {_num(batt['state'])}%")
    if storage and _num(storage["state"]) is not None:
        tiles.append({"label": "Storage free", "value": _num(storage["state"]), "unit": storage["unit"] or "", "level": ""})
    if wifi and wifi["state"] not in ("<not connected>", "not connected"):
        tiles.append({"label": "Connection", "value": "Wi-Fi", "level": "", "sub": wifi["state"]})
    elif net or wifi:
        tiles.append({"label": "Connection", "value": "Mobile data" if net and "cell" in net["state"].lower() else
                      (net["state"].title() if net else "Not on Wi-Fi"), "level": ""})
    seen = last_reported(ents)
    if seen:
        tiles.append({"label": "Last report", "value": time.strftime("%d %b, %H:%M", time.localtime(seen)), "level": ""})
    d["summary"] = "Phone: " + ", ".join(bits) if bits else "Phone"
