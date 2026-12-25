"""One PC, several operating systems (GitHub #29, 1.143): devices combined into one PC.

Each OS keeps its own device entry, agent, checks and history; combining only changes how they're shown and alerted
on. The first device is the PC's main entry (the one listed); the others are listed under it. Whichever OS is running
is monitored as usual; the others are "not running" (never an offline alert). When none is running, the main entry
alerts as the PC, by its own schedule; the others stay quiet.

Stored in multiboot.json as {"links": {other_key: main_key}}, so "Separate again" just removes a line.

Stage 3 (owner, 25 Dec, from tomvining's answers: the operating systems' names and addresses may differ or match, with
an agent on each): Rollcall suggests devices that look like one PC from their hardware, the serial number or a network
card's MAC address, never from names or addresses. Two that are running at the same time aren't suggested (one PC
runs one operating system at a time), and "Not the same PC" is remembered.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

MAX_MEMBERS = 4   # a main entry and up to three more operating systems


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.links: dict[str, str] = {}
        self.hidden: set[str] = set()   # devices where "Not needed here" was pressed (the offer to combine isn't shown)
        self.not_same: set[str] = set()   # "a|b" (sorted): suggested as one PC, and someone said they aren't
        try:
            raw = json.loads(self.path.read_text())
            links = raw.get("links") if isinstance(raw, dict) else None
            if isinstance(links, dict):
                self.links = {str(k): str(v) for k, v in links.items() if isinstance(k, str) and isinstance(v, str) and k != v}
            hid = raw.get("hidden") if isinstance(raw, dict) else None
            if isinstance(hid, list):
                self.hidden = {str(k) for k in hid if isinstance(k, str)}
            ns = raw.get("not_same") if isinstance(raw, dict) else None
            if isinstance(ns, list):
                self.not_same = {str(k) for k in ns if isinstance(k, str) and "|" in k}
        except (OSError, ValueError):
            pass

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"links": self.links, "hidden": sorted(self.hidden), "not_same": sorted(self.not_same)}, indent=1))
        os.replace(tmp, self.path)

    def main_of(self, key: str) -> str:
        """The PC's main entry for this device (itself when it's the main one or not combined)."""
        return self.links.get(key, key)

    def members(self, key: str) -> list[str]:
        """Every device of this one's PC, main entry first; [] when it isn't combined."""
        main = self.main_of(key)
        others = sorted(k for k, v in self.links.items() if v == main)
        return [main, *others] if others else []

    def combine(self, key: str, into: str, exists) -> str:
        """Lists `key` (and any devices already under it) under `into`'s PC. Returns the main entry's key."""
        if key == into:
            raise ValueError("A device can't be combined with itself")
        main = self.main_of(into)
        if main == key or self.main_of(key) == main:
            raise ValueError("They're already the same PC")
        moving = [key, *[k for k, v in self.links.items() if v == key]]
        if len(set(self.members(main) or [main]) | set(moving)) > MAX_MEMBERS:
            raise ValueError(f"A PC can have up to {MAX_MEMBERS} operating systems")
        for k in moving:
            if not exists(k):
                raise ValueError("That device isn't there any more")
            self.links[k] = main
        self.save()
        return main

    def separate(self, key: str) -> list[str]:
        """Takes `key` out of its PC. The main entry separated: the next one becomes the main entry for the rest."""
        main = self.main_of(key)
        rest = [k for k in self.members(main) if k != key]
        if not rest:
            return []
        for k in list(self.links):
            if k == key or self.links[k] == main:
                del self.links[k]
        if len(rest) > 1:
            for k in rest[1:]:
                self.links[k] = rest[0]
        self.save()
        return rest

    def forget(self, key: str) -> None:
        """A device was removed: take it out (its PC carries on with the others)."""
        if key in self.links or key in self.links.values():
            self.separate(key)
        gone = {p for p in self.not_same if key in p.split("|")}
        if key in self.hidden or gone:
            self.hidden.discard(key)
            self.not_same -= gone
            self.save()

    def dismiss(self, a: str, b: str) -> None:
        """"Not the same PC": never suggest these two together again."""
        self.not_same.add(pair(a, b))
        self.save()

    def hide(self, key: str) -> None:
        self.hidden.add(key)
        self.save()

    def show_all(self) -> None:
        if self.hidden:
            self.hidden.clear()
            self.save()


def running(members: list[dict], now: float, fresh: float) -> str:
    """Which member is running: {key, agent, live (agent service connected), seen (last report), up (answering now)}.
    An agent's word comes first, as two operating systems on one PC usually share its address, so a ping answers for
    whichever is up: the member whose agent service is connected or reported most recently (within `fresh`). With no
    agent speaking, the first member answering (main entry first). "" when none is."""
    talking = [m for m in members if m.get("agent") and (m.get("live") or (m.get("seen") and now - m["seen"] <= fresh))]
    if talking:
        return max(talking, key=lambda m: (bool(m.get("live")), m.get("seen") or 0))["key"]
    for m in members:
        if not m.get("agent") and m.get("up"):
            return m["key"]
    return ""


def pair(a: str, b: str) -> str:
    return "|".join(sorted((a, b)))


# Serial numbers that aren't one: boards that were never given one, and filler text
_NO_SERIAL = re.compile(r"^(0+|1234567890?|123456789|none|null|n/?a|not (specified|applicable|available)|default string|"
                        r"to be filled by o\.?e\.?m\.?|system serial number|chassis serial number|serial number|"
                        r"oem|xxxx+|[\s.\-_x*]*)$", re.I)


def serial_of(report: dict) -> str:
    s = str((report or {}).get("serial") or "").strip()
    return "" if len(s) < 4 or _NO_SERIAL.match(s) else s.upper()


# Hypervisors' own MAC prefixes: a VM's network card (cloned VMs can share one), never a PC's
VM_OUIS = {"005056", "000c29", "000569", "001c14", "00155d", "080027", "00163e", "001c42", "0003ff", "525400"}


def is_vm(report: dict) -> bool:
    """A virtual machine (its agent says so): VMs don't dual-boot, so they're never suggested (owner, 25 Dec)."""
    r = report or {}
    v = r.get("virtual")   # the Mac agent: true/false; Windows and Linux: what it runs on ("Hyper-V", "VMware"...), "" if physical
    if v is True or (isinstance(v, str) and v.strip()):
        return True
    return bool(re.search(r"Virtual Machine|VMware|VirtualBox|KVM|QEMU|Parallels|HVM domU|Standard PC \(", str(r.get("hw_model") or ""), re.I))


def macs_of(report: dict) -> set:
    """The device's physical network cards' MAC addresses: not virtual adapters, and not addresses a computer makes up
    itself (locally administered: VPNs, Wi-Fi privacy addresses, bridges), which another device could have too."""
    out = set()
    nics = (((report or {}).get("checks") or {}).get("nics") or {}).get("adapters") or []
    for a in nics:
        if not isinstance(a, dict) or a.get("virtual"):
            continue
        m = re.sub(r"[^0-9a-f]", "", str(a.get("mac") or "").lower())
        if len(m) != 12 or m in ("000000000000", "ffffffffffff"):
            continue
        if int(m[:2], 16) & 3 or m[:6] in VM_OUIS:   # multicast, locally administered, or a hypervisor's
            continue
        out.add(m)
    return out


def _mac_text(m: str) -> str:
    return ":".join(m[i:i + 2] for i in range(0, 12, 2))


def suggestions(devs: list, now: float, fresh: float, not_same=(), max_members: int = MAX_MEMBERS) -> list:
    """Pairs of devices that look like one PC. devs: [{key, name, serial, macs, seen, pc}] for devices with an agent,
    pc being the keys of the PC it's already part of ([] if none). Returns [{"a", "b", "why"}] (a, b: keys), strongest
    first: the same serial number, then the same network card. Not suggested: two already in one PC, a pair someone
    said isn't, a PC that's full, and two that are both reporting now (running at the same time)."""
    out = []
    for i, x in enumerate(devs):
        for y in devs[i + 1:]:
            if pair(x["key"], y["key"]) in not_same:
                continue
            px, py = set(x.get("pc") or [x["key"]]), set(y.get("pc") or [y["key"]])
            if px & py or len(px | py) > max_members:
                continue
            both_now = all(d.get("seen") and now - d["seen"] <= fresh for d in (x, y))
            if both_now:
                continue
            why, strong = [], False
            if x.get("serial") and x["serial"] == y.get("serial"):
                why.append(f"the same serial number ({x['serial']})")
                strong = True
            shared = sorted(set(x.get("macs") or ()) & set(y.get("macs") or ()))
            if shared:
                why.append(f"the same network card ({_mac_text(shared[0])})")
            if why:
                out.append({"a": x["key"], "b": y["key"], "why": " and ".join(why), "strong": strong})
    return sorted(out, key=lambda p: (not p["strong"], p["a"], p["b"]))
