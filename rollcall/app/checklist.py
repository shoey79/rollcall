"""Get more from Rollcall (1.120): what Rollcall can do that isn't in use here yet, for admins.

Each item is worked out from the settings and what's been found (devices, agents, WordPress sites), so it ticks
itself once the feature is in use; an admin can mark one Not needed, which hides it. An item shows only where it'd
help: Relays only when devices aren't answering Home Assistant or a relay is already set, WordPress only when an
agent found sites, and so on. Nothing here changes a setting: Set up opens the right place to do it.
"""
from __future__ import annotations

import time

import rcsec

# id -> the version it arrived in: shown as New when it's in the release an admin has just updated to
NEW_IN = {"service": "1.119", "relays": "1.118", "digest": "1.120", "autoupdate": "1.133", "actions": "1.130", "messages": "1.127",
          "badlists": "1.131", "selfservice": "1.141", "appupdates": "1.144", "samepc": "1.144", "compromise": "1.144",
          "api": "1.135", "deploy": "1.146", "schedules": "1.147", "report": "1.147", "remote": "1.147", "avscan": "1.148"}


def _os(a: dict) -> str:
    """windows / linux / macos / openwrt / freebsd: the macOS agent is a shell agent that says os_family linux."""
    if a.get("agent_kind") == "sh":
        return "macos" if str(a.get("os") or "").startswith("macOS") or a.get("platform") == "macos" else \
            "openwrt" if a.get("usign") is not None and not a.get("sigcheck") else "freebsd"
    return "linux" if a.get("os_family") == "linux" else "windows"


def items(m) -> list[dict]:
    """m: the monitor. [{id, group, title, what, why, done, jump | open}], in the order the checklist shows them."""
    o, out = m.opts, []
    agents = list(((m.agents.agents if m.agents else None) or {}).values())
    win = [a for a in agents if a.get("os_family") in (None, "windows") and a.get("agent_kind") != "sh"]
    lin = [a for a in agents if a.get("os_family") == "linux" and a.get("agent_kind") != "sh"]
    mac = [a for a in agents if _os(a) == "macos"]   # (1.143) the Mac agent has the agent service too
    hosts = [h for h in m.hosts.values() if not h.removed]

    def add(id_, group, title, what, why, done, jump=None, open_=None):
        out.append({"id": id_, "group": group, "title": title, "what": what, "why": why, "done": bool(done),
                    **({"jump": jump} if jump else {}), **({"open": open_} if open_ else {})})

    # Alerts
    email_on = str(o.get("email_send") or "off") != "off" and bool(o.get("email_to"))
    add("email", "Alerts", "Email alerts", "Red and amber alerts by email, through your own mail server or Microsoft 365, "
        "and a daily summary of what needs attention.",
        f"In use: {len(o.get('email_to') or [])} address{'es' if len(o.get('email_to') or []) != 1 else ''}" if email_on else "Not set up",
        email_on, jump="email_send")
    if email_on:
        add("digest", "Alerts", "Daily summary email", "Once a day: what's red or amber, every red of the last 24 hours "
            "(cleared or not), and warnings not emailed at the time.",
            f"Sent at {o.get('email_digest_time') or '08:00'}" if o.get("email_digest", True) else "Turned off",
            o.get("email_digest", True), jump="email_digest")
    rep_ = ((getattr(getattr(m, "report", None), "data", None) or {}).get("settings") or {})
    add("report", "Alerts", "Monthly report", "A PDF for each month: uptime and outages, patching, backups, certificates, "
        "vulnerabilities and what changed, emailed on the 1st to the people you choose.",
        f"Emailed on the 1st to {len(rep_.get('to') or [])} address{'es' if len(rep_.get('to') or []) != 1 else ''}" if rep_.get("on")
        else "Not emailed (it can still be opened any time)", rep_.get("on"), open_="report")
    phone = list(o.get("notify_services") or [])
    add("phone", "Alerts", "Phone notifications", "Alerts on your phone through the Home Assistant app.",
        f"In use: {', '.join(phone[:2])}{'…' if len(phone) > 2 else ''}" if phone else "No phone chosen yet", phone, jump="notify_services")
    voice = list(o.get("voice_targets") or [])
    add("voice", "Alerts", "Voice announcements", "Short spoken alerts on your speakers, for the devices that matter most.",
        f"In use: {len(voice)} speaker{'s' if len(voice) != 1 else ''}" if voice else "No speakers chosen", voice, jump="voice_targets")
    # Agents
    add("agents", "Agents", "Agents on your computers", "Disk space, services, event logs, security, backups, installed "
        "software and updates from inside each Windows, Linux or macOS computer, not just whether it answers ping.",
        f"In use: {len(agents)} agent{'s' if len(agents) != 1 else ''}" if agents else "No agents yet", agents, open_="agents")
    if win or lin or mac:
        live = [a for a in win + lin + mac if (m.service_config(a) or {}).get("on")]
        missing = [a for a in win + lin + mac if a not in live]
        lmiss = [a for a in missing if _os(a) == "linux"]
        mmiss = [a for a in missing if _os(a) == "macos"]
        which = ", ".join(x for x in (f"{len(lmiss)} Linux" if lmiss else "", f"{len(mmiss)} macOS" if mmiss else "") if x)
        why = (f"On for all {len(live)}" if not missing else
               f"On for {len(live)} · {len(missing)} could have it too" + (f" ({which})" if which else "") if live else
               f"Off on all {len(missing)} agent{'s' if len(missing) != 1 else ''}")
        add("service", "Agents", "Agent service", "A live connection from each agent: alerts within a minute, Restarting "
            "instead of down, live CPU and memory, and Check now that runs the agent's checks at once.", why,
            live and not missing, jump="agent_service")
        relayed = [h for h in hosts if h.relay]
        now = time.time()
        quiet = [h for h in hosts if h.status == "red" and not h.relay and not h.maint_until and h.last_change
                 and now - h.last_change > 3600]
        if relayed or quiet:
            add("relays", "Agents", "Relays", "Check devices on another network through an agent there: ping, ports, web "
                "pages, SNMP and syslog, with nothing opened to the internet.",
                f"In use for {len(relayed)} device{'s' if len(relayed) != 1 else ''}" if relayed else
                f"{len(quiet)} device{'s' if len(quiet) != 1 else ''} not answering Home Assistant for over an hour: if they're "
                f"on another network, a relay there can check them", relayed, open_="relay")
        add("secrets", "Agents", "Passwords left in files", "Finds passwords saved in plain text in scripts and config "
            "files. Only redacted details ever leave the device.",
            "Off on every device" if str(o.get("agent_secret_scan") or "off") == "off" else "In use",
            str(o.get("agent_secret_scan") or "off") != "off", jump="agent_secret_scan")
    # Agents that update themselves (owner, 13 Dec): per kind of agent in use, which have it on. Router agents count
    # once they can check an update (usign), firewall agents once they have Rollcall's key (1.0.2)
    au = (m.agent_settings.get("auto_update") or {}) if getattr(m, "agent_settings", None) else {}
    kinds = [(k, n) for k, n, have in (("windows", "Windows", win), ("linux", "Linux", lin), ("macos", "macOS", mac),
                                        ("openwrt", "OpenWrt", [a for a in agents if _os(a) == "openwrt" and a.get("usign")]),
                                        ("freebsd", "pfSense / FreeBSD", [a for a in agents if _os(a) == "freebsd" and a.get("sigcheck")]))
             if have]
    if kinds:
        off = [n for k, n in kinds if not au.get(k)]
        add("autoupdate", "Agents", "Agents that update themselves", "Each new agent version installs itself on every "
            "device, one device first and the rest once it has reported on it. Every update is signed by Rollcall and "
            "checked by the agent; never a downgrade.",
            "On for every kind of agent here" if not off else ("Off for " + ", ".join(off)), not off, open_="agents")
        if win and au.get("windows"):
            scan = [k for k in ((m.agent_settings.get("av_scan") or {}).get("devices") or []) if k in m.hosts]
            add("avscan", "Agents", "Defender scan before an agent update", "Before a new Windows agent goes to any "
                "device, one you choose scans it with Microsoft Defender. If Defender flags it, the update stops and you're told.",
                f"On, on {len(scan)} device{'s' if len(scan) != 1 else ''}" if scan else "No device chosen", scan, open_="agents")
    if agents:
        add("actions", "Agents", "Updates, restarts and apps from Rollcall", "Install updates on Windows and Linux, restart "
            "or shut down Windows, Linux and Mac computers, start Hyper-V machines, and install or uninstall apps on "
            "Windows, from Rollcall, with a warning to signed-in users first. Off until an admin turns it on, since it "
            "changes things on the devices.",
            "In use" if o.get("agent_actions") else "Off", o.get("agent_actions"), jump="agent_actions")
        if o.get("agent_actions"):
            n = len(m.schedules()) if hasattr(m, "schedules") else 0
            add("schedules", "Agents", "Scheduled actions", "An action on a group or chosen devices, again and again at a "
                "time you set: updates on Patch Tuesday, restarts at night, a Defender scan each week.",
                f"{n} schedule{'s' if n != 1 else ''}" if n else "None yet", n, open_="schedules")
            if win:
                dep = getattr(m, "deploy", None)
                g = len(getattr(dep, "groups", None) or [])
                add("deploy", "Agents", "Deployment groups", "Groups of Windows computers that get the software you choose "
                    "for each, and keep it: installed on any that join or lose it. Rollcall comes with none; they're yours.",
                    f"{g} group{'s' if g != 1 else ''}" if g else "None yet", g, open_="deploy")
        add("remote", "Agents", "Remote control", "A command line, or the screen with the mouse and keyboard, on Windows, "
            "Linux and Mac computers through their agent, with nothing opened to the internet. Admins only; the person "
            "at the computer is told.", "In use" if o.get("remote_control") else "Off", o.get("remote_control"), jump="remote_control")
        if win and o.get("agent_actions"):
            add("appupdates", "Agents", "App updates from Rollcall", "Update apps like Chrome, Firefox, VLC and 7-Zip to "
                "their newest version from Rollcall: the publisher's own installer, checked against winget's catalogue, run "
                "silently.", "In use" if o.get("app_updates") else "Off", o.get("app_updates"), jump="app_updates")
        add("compromise", "Agents", "Compromise check", "Each Windows, Linux and macOS agent learns its computer's normal "
            "services, scheduled jobs, start-up entries, SSH keys and protections, and tells you when something new turns up.",
            "In use" if o.get("compromise_check", True) else "Off", o.get("compromise_check", True), jump="compromise_check")
        add("messages", "Agents", "Messages to signed-in users", "Send a short message to the people signed in to a "
            "computer, e.g. before a restart. Off until an admin turns it on.",
            "In use" if o.get("messages") else "Off", o.get("messages"), jump="messages")
        if o.get("compromise_check", True):
            add("badlists", "Agents", "Known-bad lists for the compromise check", "With a free abuse.ch key, the "
                "compromise check also compares connections and files against ThreatFox's and MalwareBazaar's lists "
                "of known-bad addresses and files.",
                "In use" if o.get("threatfox_api_key") else "No abuse.ch key", o.get("threatfox_api_key"), jump="threatfox_api_key")
    ws = [h for h in hosts if getattr(h, "agent_id", None) and (getattr(h, "agent_report", None) or {}).get("workstation") is True
          and _os((m.agents.agents if m.agents else {}).get(h.agent_id) or {}) == "windows"]
    if ws:
        ss = getattr(m, "ss", None)
        on = bool(ss and ss.cfg.get("on"))
        add("selfservice", "Agents", "Self Service", "A Rollcall icon by the clock on the Windows workstations you choose: "
            "users see what they can fix on their own computer (updates, disk space, passwords left in files), with one "
            "button each. Never on servers.", "In use" if on else "Off", on, open_="selfservice")
    # One PC, several operating systems (1.143, GitHub #29): shown once Rollcall sees devices that look like one PC
    boot = getattr(m, "boot", None)
    if boot is not None:
        combined = bool(getattr(boot, "links", None))
        sug = (m.same_pc() if hasattr(m, "same_pc") else []) if o.get("multiboot_offer", True) else []
        if combined or sug:
            add("samepc", "Devices", "One PC, several operating systems", "For a PC that starts Windows, Linux or macOS: "
                "combine their entries, so whichever is running is monitored and the others never alert for being off.",
                "In use" if combined else f"{len(sug)} pair{'s' if len(sug) != 1 else ''} of devices look like one PC "
                "(the same serial number or network card)", combined, open_="samepc")
    if win:
        add("sfc", "Agents", "System file check", "A weekly read-only check that Windows' own files are intact, taking "
            "turns so devices don't all load their disks at once.",
            "Off" if str(o.get("agent_sfc") or "off") == "off" else "In use", str(o.get("agent_sfc") or "off") != "off", jump="agent_sfc")
    if agents:
        tls = m.tls_builtin() or bool(o.get("agent_ssl"))
        add("https", "Agents", "HTTPS for agents", "Agents check Rollcall's own key, so their reports are encrypted and "
            "nothing else can pose as Rollcall.", "In use" if tls else "Agents report over plain HTTP", tls, open_="agents")
    # Connections
    a1 = bool(o.get("action1_client_id") and o.get("action1_client_secret"))
    if win:
        add("action1", "Connections", "Action1 patch status", "Critical updates waiting and endpoints missing, from your "
            "Action1 account (if you use it).", "In use" if a1 else "No API key", a1, jump="action1_client_id")
    sites = sum(len((m.wordpress(h.agent_id) or {}).get("sites") or []) for h in hosts if h.agent_id)
    if sites:
        wf = bool(o.get("wordfence_api_key"))
        add("wordpress", "Connections", "WordPress vulnerabilities", "Known vulnerabilities in the plugins and themes of the "
            "WordPress sites the agents found.", f"{sites} site{'s' if sites != 1 else ''} found" + ("" if wf else " · no Wordfence key"),
            wf, jump="wordfence_api_key")
    api_keys = (getattr(m, "agent_settings", None) or {}).get("api_keys") or []
    add("api", "Connections", "API for other programs", "Let Grafana, a script or a patching tool read Rollcall's devices, "
        "checks, alerts, software and vulnerabilities, with a key of its own (read only, or read and pause).",
        (f"On · {len(api_keys)} key{'s' if len(api_keys) != 1 else ''}"
         + (f" · {len(st)} unused for {rcsec.STALE_DAYS} days" if (st := rcsec.stale_keys(api_keys, time.time())) else "")) if o.get("api_enabled") else "Off",
        o.get("api_enabled") and api_keys, jump="api_enabled")
    add("hints", "Connections", "Hints from AI", "Suggestions for errors the built-in hints don't cover, from Claude or "
        "OpenAI with your own key.", "In use" if o.get("claude_hints") else "Off", o.get("claude_hints"), jump="claude_hints")
    return out


def view(m, skipped: list | None, version: str | None) -> dict:
    """For the checklist: the items with skipped marked, and the counts."""
    sk = set(skipped or [])
    rows = items(m)
    cur = ".".join(str(version or "").split(".")[:2])
    for r in rows:
        r["skipped"] = not r["done"] and r["id"] in sk
        r["new"] = bool(cur) and NEW_IN.get(r["id"]) == cur and not r["done"]
    todo = [r for r in rows if not r["done"] and not r["skipped"]]
    return {"items": rows, "todo": len(todo), "done": sum(r["done"] for r in rows),
            "total": len([r for r in rows if not r["skipped"]])}
