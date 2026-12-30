"""Search everything Rollcall knows about each device (1.144, owner 26 Dec: "I'd like to be able to search for
anything...say...the brand of a pc... Or NIC brand"): its make, model and serial, operating system, who's signed in,
hardware (CPU, memory, disks, graphics, BIOS, board), network cards (name, maker, MAC, addresses), installed programs,
what UniFi says about its Wi-Fi, its checks, and its notes. Each word of the search must be found somewhere on the
device; each match says where it was found, so the dashboard can show why a device is listed."""
from __future__ import annotations

HW_LABEL = {"cpu": "CPU", "memory": "Memory", "modules": "Memory", "disks": "Disk", "gpu": "Graphics", "gpus": "Graphics",
            "bios": "BIOS", "board": "Motherboard", "system": "System", "monitors": "Monitor", "tpm": "TPM", "battery": "Battery"}
SKIP = {"hash", "updated", "read_at", "first", "changes", "code", "scope", "_since", "_rx", "size_gb", "size_mb", "mhz",
        "cores", "threads", "speed", "slot", "socket", "date"}


def _walk(x, label: str, out: list, depth: int = 0) -> None:
    """Every text value in a nested report, each with the part of the report it came from."""
    if depth > 5 or len(out) > 600:
        return
    if isinstance(x, dict):
        for k, v in x.items():
            if k in SKIP:
                continue
            _walk(v, HW_LABEL.get(k, label), out, depth + 1)
    elif isinstance(x, list):
        for v in x[:60]:
            _walk(v, label, out, depth + 1)
    elif isinstance(x, str):
        s = x.strip()
        if 1 < len(s) <= 200:
            out.append((label, s))


def fields(h, agent: dict | None, report: dict | None, hw: dict | None, sw: dict | None, wifi: dict | None) -> list:
    """(where, text) for one device: what search looks through."""
    out = [("Name", h.name), ("Address", h.host), ("Address", h.ip or ""), ("Notes", h.notes or "")]
    out += [("Check", s.label) for s in h.services]
    r = report or {}
    for k, where in (("hw_vendor", "Make"), ("hw_model", "Model"), ("serial", "Serial number"), ("os", "Operating system"),
                     ("os_build", "OS build"), ("os_version_id", "OS version"), ("domain", "Domain"), ("hostname", "Computer name")):
        if r.get(k):
            out.append((where, str(r[k])))
    try:   # the release as shown, e.g. "25H2", worked out from the build (1.149, owner 30 Dec: "25h2" found nothing)
        import oslife
        rel = oslife.release(r) if r else None
    except Exception:  # noqa: BLE001 - search mustn't fail over one odd report
        rel = None
    if rel:
        out.append(("OS release", str(rel)))
    out += [("Role", x) for x in r.get("roles") or [] if isinstance(x, str)]
    out += [("Signed in", x.get("user") or "") for x in r.get("sessions") or [] if isinstance(x, dict)]
    for a in ((r.get("checks") or {}).get("nics") or {}).get("adapters") or []:
        if not isinstance(a, dict):
            continue
        out += [("Network card", a.get("desc") or ""), ("Network card", a.get("name") or ""), ("MAC address", a.get("mac") or "")]
        out += [("Address", ip) for ip in a.get("ips") or []]
    _walk((hw or {}).get("hw") or {}, "Hardware", out)
    for a in (sw or {}).get("apps") or []:
        if isinstance(a, dict) and a.get("name"):   # one line each: its name, its version unless the name has it, its maker
            name, ver, pub = str(a["name"]), str(a.get("version") or ""), str(a.get("publisher") or "")
            out.append(("Program", name + (f" {ver}" if ver and ver not in name else "") + (f" ({pub})" if pub else "")))
    if wifi:
        out += [("Wi-Fi", wifi.get("on") or ""), ("Wi-Fi", wifi.get("essid") or ""), ("MAC address", wifi.get("mac") or "")]
    if agent:
        out.append(("Agent", str(agent.get("hostname") or "")))
    return [(w, t) for w, t in out if t]


def match(flds: list, q: str) -> list | None:
    """Where each word of q was found (best first), or None when a word isn't found anywhere."""
    words = [w for w in q.lower().split() if w]
    if not words:
        return None
    low = [(w, t, t.lower()) for w, t in flds]
    whole = [(w, t) for w, t, l in low if q.lower() in l]
    hits = list(whole)
    for word in words:
        got = [(w, t) for w, t, l in low if word in l]
        if not got:
            return None
        if not whole:
            hits += [x for x in got if x not in hits][:1]
    seen, out = set(), []
    for w, t in sorted(hits, key=lambda x: [y[0] for y in hits].index(x[0])):   # different kinds of match first
        if (w, t) not in seen and not any(o["where"] == w for o in out):
            seen.add((w, t))
            out.append({"where": w, "text": t[:120]})
    return out[:3]
