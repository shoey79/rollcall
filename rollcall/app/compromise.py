"""Compromise check (1.130; owner, 11 Dec: "indicators of compromise"): tripwires, compared with each device's own normal.

The Windows agent (1.0.89 on) lists the ways an intruder stays in (services, scheduled tasks, Run keys, startup
folders, WMI subscriptions, debugger entries) and the protections one switches off (Defender's real-time and tamper
protection and its exclusions, the firewall, Remote Desktop, the setting that keeps passwords readable in memory, the
sign-in screen's accessibility tools). The first list is this device's normal. After that, anything new is listed
until someone marks it Expected, on this device or everywhere. A few things are red at once, whenever they're found;
several new things on one device within an hour go red together.

Linux (agent 2.0.7) and macOS (agent 1.1.0) send the same kind of list (owner, 25 Dec: "are there indicators of
compromise for Linux and MAC?"): systemd services and timers, cron jobs, launchd daemons and agents, sign-in scripts,
SSH keys allowed to sign in, sudo rules and configuration profiles, compared with the device's normal; a library
preloaded into every program (/etc/ld.so.preload) and a second account with root's ID are red whenever found; and
the protections one switches off (the firewall, SELinux / AppArmor, System Integrity Protection, Gatekeeper) or on
(Remote Login, Screen Sharing).

It's a second opinion and a set of tripwires, not an EDR: an intruder with full control of a machine can also
change what its agent says.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from pathlib import Path

OK, WARN, CRIT = "ok", "warn", "crit"
KINDS = {"service": "Service", "task": "Scheduled task", "run": "Run key", "startup": "Startup folder", "wmi": "WMI subscription",
         "ifeo": "Program debugger", "defexcl": "Defender exclusion", "user": "Hidden account", "access": "Accessibility tool",
         "wdigest": "Passwords in memory", "state": "Protection switched off", "web": "Web page", "ps": "PowerShell", "badip": "Known-bad address", "badfile": "Known-bad file",
         # Linux and macOS (1.143)
         "launch": "Launch agent", "login": "Sign-in script", "sshkey": "SSH key", "sudo": "sudo rule",
         "profile": "Configuration profile", "preload": "Preloaded library", "root": "Second root account"}
UNIX_ITEMS = ("launch", "login", "sshkey", "sudo", "profile")
# Suspicious PowerShell (Windows agent 1.0.91): what each rule means, and whether it's red whenever found
PS_WORDS = {"cred_dump": ("Credential dumping in PowerShell", "Mimikatz-style commands, or dumping LSASS's memory: how passwords and hashes are stolen", True),
            "amsi_bypass": ("Antivirus scanning switched off in PowerShell", "an AMSI bypass, which stops Defender seeing what a script does", True),
            "shellcode": ("Code injected from PowerShell", "memory allocated and run as code (VirtualAlloc with CreateThread or WriteProcessMemory)", True),
            "download_run": ("PowerShell downloading and running code", "something downloaded and run straight away (IEX with DownloadString or similar)", False),
            "reflective": ("PowerShell loading a hidden program", "a program loaded from Base64 text, never written to disk", False),
            "defender_off": ("Defender switched off from PowerShell", "Set-MpPreference turning off real-time, behaviour or script scanning", False),
            "ad_recon": ("Active Directory attack tools in PowerShell", "Kerberoasting, BloodHound/SharpHound or Group Policy password hunting", False)}
# What each web shell rule (Windows agent 1.0.90, matched on the server itself) means
RULE_WORDS = {"aspx_eval": "it hands what it's sent to eval, so it runs whatever it's sent",
              "aspx_assembly": "it loads a program sent to it in Base64",
              "aspx_process": "it starts cmd or PowerShell with what it's sent",
              "php_eval": "it runs what it's sent, or hidden code, through eval or assert",
              "php_exec": "it runs commands it's sent",
              "php_preg_e": "it uses preg_replace's /e to run code",
              "php_in_uploads": "it's PHP in WordPress's uploads folder, where WordPress never puts code"}
BURST, BURST_N = 3600, 3
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "explorer.exe", "taskmgr.exe", "regedit.exe", "mmc.exe", "conhost.exe"}
# What makes a command line stand out (shown as the reason, never on its own a finding)
ODD = [(re.compile(r"-(e|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I), "an encoded PowerShell command"),
       (re.compile(r"-w(indowstyle)?\s+hid", re.I), "a hidden window"),
       (re.compile(r"\\(temp|tmp)\\|\\appdata\\local\\temp\\", re.I), "runs from a Temp folder"),
       (re.compile(r"^\"?[a-z]:\\programdata\\", re.I), "runs from ProgramData"),
       (re.compile(r"\\users\\public\\", re.I), "runs from the Public folder"),
       (re.compile(r"\b(mshta|regsvr32|rundll32|certutil|bitsadmin)(\.exe)?\b.*\bhttps?://", re.I), "fetches something from the internet"),
       (re.compile(r"(iwr|invoke-webrequest|downloadstring|downloadfile|net\.webclient)", re.I), "downloads something"),
       # Linux and macOS
       (re.compile(r"(^|[\s\"'=:])/(tmp|var/tmp|dev/shm|private/tmp)/", re.I), "runs from a temporary folder"),
       (re.compile(r"\b(curl|wget)\b[^|;]*\|\s*(ba|z|da)?sh\b", re.I), "downloads something and runs it"),
       (re.compile(r"base64\s+(-d|--decode|-D)\b", re.I), "decodes hidden text"),
       (re.compile(r"/dev/tcp/|\bnc(at)?\b[^|;]*\s-e\s|\bsocat\b[^|;]*exec", re.I), "opens a shell over the network")]
STATES = {"rdp": ("Remote Desktop turned on", True), "realtime": ("Defender's real-time protection turned off", False),
          "tamper": ("Defender's tamper protection turned off", False),
          # Linux and macOS (1.143): the agent says each is on (true) or off (false); True here: on is the unsafe way
          "fw": ("Firewall turned off", False), "selinux": ("SELinux no longer enforcing", False),
          "apparmor": ("AppArmor turned off", False), "sip": ("System Integrity Protection turned off", False),
          "gatekeeper": ("Gatekeeper turned off", False), "ssh": ("Remote Login (SSH) turned on", True),
          "screenshare": ("Screen Sharing turned on", True)}
UNIX_STATES = ("fw", "selinux", "apparmor", "sip", "gatekeeper", "ssh", "screenshare")


def _s(v, n=300) -> str:
    return "".join(c for c in str(v or "") if c.isprintable())[:n]


def normalize(ioc) -> dict | None:
    """The agent's list, tidied (anything unexpected dropped)."""
    if not isinstance(ioc, dict):
        return None
    items = []
    for i in ioc.get("items") or []:
        if isinstance(i, dict) and i.get("k") in ("service", "task", "run", "startup", "wmi", "ifeo") + UNIX_ITEMS and i.get("n"):
            h = str(i.get("h") or "").lower()
            items.append({"k": i["k"], "n": _s(i["n"], 200), "c": _s(i.get("c")), "x": _s(i.get("x"), 120),
                          **({"s": _s(i["s"], 80)} if isinstance(i.get("s"), str) else {}),
                          # the program's SHA-256 and where it is (agent 1.0.94), for the known-bad file lists
                          **({"h": h, "p": _s(i.get("p"), 260)} if re.match(r"^[0-9a-f]{64}$", h) else {})})
    d = ioc.get("defender") if isinstance(ioc.get("defender"), dict) else None
    return {"items": items[:3000],
            "access": [{"n": _s(a.get("n"), 40), "signer": _s(a["signer"], 80) if isinstance(a.get("signer"), str) else None, "orig": _s(a.get("orig"), 60)}
                       for a in ioc.get("access") or [] if isinstance(a, dict) and a.get("n")][:10],
            "wdigest": ioc.get("wdigest") if isinstance(ioc.get("wdigest"), int) and not isinstance(ioc.get("wdigest"), bool) else None,
            "rdp": ioc.get("rdp") if isinstance(ioc.get("rdp"), bool) else None,
            "firewall": [{"n": _s(f.get("n"), 20), "on": f.get("on") is True} for f in ioc.get("firewall") or [] if isinstance(f, dict) and f.get("n")][:3],
            "defender": None if d is None else {
                "realtime": d.get("realtime") if isinstance(d.get("realtime"), bool) else None,
                "tamper": d.get("tamper") if isinstance(d.get("tamper"), bool) else None,
                "exclusions": [{"t": _s(e.get("t"), 10), "v": _s(e.get("v"), 200), "gpo": e.get("gpo") is True}
                               for e in d.get("exclusions") or [] if isinstance(e, dict) and e.get("v")][:300]},
            "hidden_users": [_s(u, 40) for u in ioc.get("hidden_users") or [] if isinstance(u, str)][:20],
            # Linux and macOS (1.143)
            "preload": [_s(p, 200) for p in ioc.get("preload") or [] if isinstance(p, str) and p.strip()][:20],
            "root_users": [_s(u, 40) for u in ioc.get("root_users") or [] if isinstance(u, str) and u.strip()][:20],
            "hidden_admins": [_s(u, 40) for u in ioc.get("hidden_admins") or [] if isinstance(u, str) and u.strip()][:20],
            "unix": {k: v for k, v in (ioc.get("unix") if isinstance(ioc.get("unix"), dict) else {}).items()
                     if k in UNIX_STATES and isinstance(v, bool)}}


def access_bad(a: dict) -> str | None:
    """Why a sign-in screen accessibility tool isn't Windows' own (the "sticky keys" trick), or None."""
    # The signature only counts when the agent could check it (None: it couldn't, so it says nothing)
    if a["signer"] and "microsoft" not in a["signer"].lower():
        return f"signed by {a['signer']}, not Microsoft"
    if a["signer"] == "":
        return "not signed"
    if a["orig"].lower().replace(".mui", "") in SHELLS:
        return f"it's really {a['orig']}"  # cmd.exe copied over sethc.exe is still signed by Microsoft
    return None


# The rules the Windows agent matches on the device (1.0.92 on): web shells, and PowerShell. They're here and sent to
# the agent signed, Base64, in the reply to a report, rather than written in the agent: Defender's script scanning
# (AMSI) blocks a script that merely names these tools (owner, 11 Dec: agent 1.0.91 "contains malicious content").
WEB_RULES = {'aspx_eval': '(?i)eval\\s*\\(\\s*Request\\b|Request(\\.Item|\\.Form|\\.QueryString)?\\s*\\[[^\\]]{1,40}\\]\\s*,\\s*"unsafe"', 'aspx_assembly': '(?i)Assembly\\s*\\.\\s*Load\\s*\\(\\s*(Convert\\s*\\.\\s*FromBase64String|[a-z_]+\\s*\\(\\s*Convert)', 'aspx_process': '(?i)(ProcessStartInfo|Process\\s*\\.\\s*Start)[\\s\\S]{0,300}(cmd(\\.exe)?|powershell)[\\s\\S]{0,300}Request\\b', 'php_eval': '(?i)\\b(eval|assert)\\s*\\(\\s*(@?\\$_(POST|GET|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|gzuncompress|str_rot13)', 'php_exec': '(?i)\\b(system|shell_exec|passthru|exec|popen|proc_open)\\s*\\(\\s*@?\\$_(POST|GET|REQUEST|COOKIE)', 'php_preg_e': '(?i)preg_replace\\s*\\(\\s*[\'"][^\'"]{1,80}/e[\'"]'}
PS_RULES = {'cred_dump': '(?i)\\b(mimikatz|sekurlsa::|lsadump::|kerberos::golden|Invoke-Mimikatz|Out-Minidump)\\b|comsvcs(\\.dll)?[\\s\\S]{0,60}MiniDump', 'amsi_bypass': '(?i)\\b(AmsiUtils|amsiInitFailed|AmsiScanBuffer)\\b', 'shellcode': '(?i)VirtualAlloc[\\s\\S]{0,600}(CreateThread|WriteProcessMemory|CreateRemoteThread)', 'download_run': '(?i)\\b(IEX|Invoke-Expression)\\b[\\s\\S]{0,200}\\b(DownloadString|DownloadData|Invoke-WebRequest|Net\\.WebClient)\\b|\\b(DownloadString|DownloadData)\\s*\\([^)]{0,300}\\)\\s*\\|\\s*(IEX|Invoke-Expression)\\b', 'reflective': '(?i)(Reflection\\.Assembly\\]\\s*::\\s*Load|Assembly\\]::Load)\\s*\\(\\s*\\[(System\\.)?Convert\\]\\s*::\\s*FromBase64String', 'defender_off': '(?i)Set-MpPreference[^\\r\\n]{0,200}-Disable(RealtimeMonitoring|IOAVProtection|BehaviorMonitoring|ScriptScanning)\\s+(\\$true|1)\\b', 'ad_recon': '(?i)\\b(Invoke-Kerberoast|Get-GPPPassword|Invoke-BloodHound|SharpHound|Invoke-ShareFinder|Get-DomainSPNTicket)\\b'}


def rules_blob() -> tuple[str, str]:
    """(version, Base64 of the rules as JSON): what's signed and sent to agents."""
    import base64
    import hashlib
    raw = json.dumps({"web": WEB_RULES, "ps": PS_RULES}, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()[:12], base64.b64encode(raw).decode("ascii")


_OWN_DIR = re.compile(r"\\programdata\\(rollcall|pingmonitor)\\", re.I)
_OWN_STEP = re.compile(r"^\\?rollcall user step [0-9a-f]{8}$", re.I)
_OWN_STEP_CMD = re.compile(r"(\\taskkill\.exe|\\chrome\.exe|\\msedge\.exe)\b", re.I)
# The Self Service icon (agent 2.1): the agent builds it into Program Files (only SYSTEM and administrators can change
# it) and starts it from the sign-in list and a task for the Users group (owner, 23 Dec: its task was listed as new and
# unsigned). Only that one program, run with nothing after it.
_OWN_TRAY = re.compile(r'^\s*"?[a-z]:\\program files\\rollcall\\rollcalltray\.exe"?\s*$', re.I)


def own(e: dict) -> bool:
    """Rollcall's own agent: its scheduled tasks and service run from its folder (which only SYSTEM and
    administrators can change), and the few-second tasks it uses to close and reopen a browser (owner, 11 Dec: the
    check listed the agent's own tasks when it changed them), and the Self Service icon (_OWN_TRAY)."""
    if e["kind"] in ("service", "task") and _OWN_DIR.search(e.get("cmd") or ""):
        return True
    if e["kind"] in ("task", "run") and _OWN_TRAY.match(e.get("cmd") or ""):
        return True
    return e["kind"] == "task" and bool(_OWN_STEP.match(e["name"])) and bool(_OWN_STEP_CMD.search(e.get("cmd") or ""))


_PER_USER = re.compile(r"^(.+)_[0-9a-f]{4,8}$", re.I)
# Windows' own per-user service templates (Windows 10/11, Server 2019/2022/2025). Windows doesn't list the templates
# themselves to the agent (owner, 11 Dec: still listed after looking for the template), so they're named here.
WINDOWS_PER_USER = {n.lower() for n in (
    "AarSvc", "BcastDVRUserService", "BluetoothUserService", "CaptureService", "cbdhsvc", "CDPUserSvc", "CloudBackupRestoreSvc",
    "ConsentUxUserSvc", "CredentialEnrollmentManagerUserSvc", "DeviceAssociationBrokerSvc", "DevicePickerUserSvc",
    "DevicesFlowUserSvc", "MessagingService", "NPSMSvc", "OneSyncSvc", "P9RdrService", "PenService", "PimIndexMaintenanceSvc",
    "PrintWorkflowUserSvc", "UdkUserSvc", "UnistoreSvc", "UserDataSvc", "WpnUserService", "webthreatdefusersvc", "McmSvc",
    "LxssManagerUser", "GameInputSvc", "AssignedAccessManagerSvc")}
_WIN_PROGRAM = re.compile(r'^"?(%systemroot%|[a-z]:\\windows)\\system32\\', re.I)


def per_user_base(name: str, services: set, cmd: str = "") -> str | None:
    """Windows' per-user services (AarSvc_216594, CDPUserSvc_5f67cf): one copy of a template service for each person
    who signs in, with a new suffix each time (owner, 11 Dec: every sign-in listed a dozen "new services"). One of
    Windows' own templates running a program from Windows' System32 folder, or any whose template is in the list."""
    m = _PER_USER.match(name or "")
    if not m:
        return None
    base = m.group(1).lower()
    if base in services or (base in WINDOWS_PER_USER and (not cmd or _WIN_PROGRAM.match(cmd.strip()))):
        return m.group(1)
    return None


# Apps that update themselves (Edge, Chrome, OneDrive, Teams, Copilot, Office...) put a version number, an ID or a
# user's SID in their tasks', services' and Run keys' names and paths, so each update looked new (owner, 12 Dec). They're
# compared with those taken out; a different signer for the same thing still counts (see Store.update).
_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.I)
_SID = re.compile(r"s-1-5-21(-\d+)+", re.I)
_VER = re.compile(r"(?<![a-z])\d+(\.\d+){1,3}(?![\d.])", re.I)
_HEX = re.compile(r"(?<![0-9a-z])[0-9a-f]{16,}(?![0-9a-z])", re.I)
SAME_ACROSS_UPDATES = ("service", "task", "run", "startup", "wmi", "ifeo", "launch", "login")


def plain(text: str) -> str:
    """A name or command line with its versions, IDs and SIDs taken out."""
    t = _GUID.sub("{id}", text or "")
    t = _SID.sub("s-1-5-21-*", t)
    t = _HEX.sub("#", t)
    return _VER.sub("#", t)


def loose_pattern(name: str) -> str:
    """A name as an "Expected everywhere" pattern, with its IDs, SIDs and version numbers as * so the same thing still
    matches after an update (1.135, owner 17 Dec: msedge_cleanup_{GUID} with a new version each time)."""
    t = _GUID.sub("*", name or "")
    t = _SID.sub("*", t)
    t = _HEX.sub("*", t)
    return _VER.sub("*", t)


# Programs started at sign-in or by a task, signed by these and kept under Program Files or Windows, are treated as
# known good: updaters (Edge, Chrome, Office...) add and remove such entries all the time (1.135, owner 17 Dec).
# Never anything unsigned, or kept anywhere else.
TRUSTED_SIGNERS = ("microsoft corporation", "microsoft windows", "google llc", "mozilla corporation", "adobe inc.",
                   "adobe systems incorporated", "dell inc", "hp inc.", "intel corporation", "lenovo")
_TRUSTED_DIRS = re.compile(r"^[a-z]:\\(program files( \(x86\))?|windows)\\", re.I)
_EXE = re.compile(r'^\s*"?([a-z]:\\[^"]+?\.exe)"?', re.I)


# A Store app's own folder: Name_Version_Arch_Resource_PublisherId. Windows installs a package under Microsoft's
# publisher IDs only when Microsoft signed it, though its programs often aren't signed one by one (owner 18 Dec:
# WsaService.exe flagged as "its program isn't signed").
_MS_STORE = re.compile(r"^[a-z]:\\program files\\windowsapps\\[^\\]+_(8wekyb3d8bbwe|cw5n1h2txyewy)\\", re.I)


def ms_store_program(i: dict) -> bool:
    """True for a program inside a Microsoft-signed Store package (from an agent item: p, or the start of c)."""
    path = i.get("p") or ""
    if not path:
        m = _EXE.match(i.get("c") or "")
        path = m.group(1) if m else ""
    return bool(path) and bool(_MS_STORE.match(path)) and ".." not in path


def signed_known_good(e: dict) -> bool:
    if e.get("kind") not in ("run", "startup", "task"):
        return False
    signer = str(e.get("signer") or "").lower()
    if not signer or not any(signer == t or signer.startswith(t) for t in TRUSTED_SIGNERS):
        return False
    path = e.get("path") or ""
    if not path:
        m = _EXE.match(e.get("cmd") or "")
        path = m.group(1) if m else ""
    return bool(path) and bool(_TRUSTED_DIRS.match(path)) and ".." not in path


def nkey(key: str) -> str:
    """A compared item's key, as compared: kind|name|command with versions, IDs and SIDs taken out."""
    kind = key.split("|", 1)[0]
    if kind not in SAME_ACROSS_UPDATES:
        return key
    return "|".join([kind] + [plain(p) for p in key.split("|")[1:]]) if "|" in key else key


KEYV = 2  # 2: keys as nkey() makes them (1.131)


def entries(ioc: dict) -> dict:
    """key -> what it is, for everything compared. Keys hold what matters (a service's name and what it runs), so a
    service pointed at a new program is new too."""
    out = {}
    services = {i["n"].lower() for i in ioc["items"] if i["k"] == "service"}
    for i in ioc["items"]:
        if own({"kind": i["k"], "name": i["n"], "cmd": i["c"]}):
            continue
        if i["k"] == "service" and per_user_base(i["n"], services, i["c"]):
            continue  # its template is compared instead
        key = nkey(f"{i['k']}|{i['n']}|{i['c']}".lower() if i["k"] != "startup" else f"startup|{i['n']}".lower())
        signer = i.get("s")
        if "s" in i and not signer and ms_store_program(i):
            signer = "Microsoft Corporation (Store package)"
        out[key] = {"kind": i["k"], "name": i["n"], "cmd": i["c"], "extra": i["x"], **({"signer": signer} if "s" in i else {}),
                    **({"path": i["p"]} if i.get("p") else {})}
    for e in (ioc.get("defender") or {}).get("exclusions") or []:
        if not e["gpo"]:  # set by Group Policy: an admin's choice, not compared
            out[f"defexcl|{e['t']}|{e['v']}".lower()] = {"kind": "defexcl", "name": e["v"], "cmd": "", "extra": e["t"]}
    for u in ioc.get("hidden_users") or []:
        out[f"user|{u}".lower()] = {"kind": "user", "name": u, "cmd": "", "extra": ""}
    for u in ioc.get("hidden_admins") or []:   # macOS
        out[f"user|{u}".lower()] = {"kind": "user", "name": u, "cmd": "", "extra": "an administrator hidden from the sign-in window"}
    return out


def _unix_always(ioc: dict, out: dict) -> None:
    for p in ioc.get("preload") or []:
        out[f"preload|{p}".lower()] = {"kind": "preload", "name": p, "cmd": "", "extra": "", "red": True}
    for u in ioc.get("root_users") or []:
        out[f"root|{u}".lower()] = {"kind": "root", "name": u, "cmd": "", "extra": "", "red": True}


def always(ioc: dict) -> dict:
    """Red whenever found, normal or not: they're almost never done on purpose."""
    out = {}
    if ioc.get("wdigest") == 1:
        out["wdigest|1"] = {"kind": "wdigest", "name": "UseLogonCredential = 1", "cmd": "", "extra": "", "red": True}
    for a in ioc.get("access") or []:
        why = access_bad(a)
        if why:
            out[f"access|{a['n']}".lower()] = {"kind": "access", "name": a["n"], "cmd": "", "extra": why, "red": True}
    _unix_always(ioc, out)
    return out


def states(ioc: dict) -> dict:
    """name -> True when it's the safe way round, for protections that can be switched off."""
    out = {}
    if ioc.get("rdp") is not None:
        out["rdp"] = not ioc["rdp"]
    d = ioc.get("defender") or {}
    for k in ("realtime", "tamper"):
        if d.get(k) is not None:
            out[k] = d[k]
    for f in ioc.get("firewall") or []:
        out[f"firewall:{f['n']}"] = f["on"]
    for k, on in (ioc.get("unix") or {}).items():
        out[k] = (not on) if STATES[k][1] else on
    return out


def odd(e: dict) -> list:
    reasons = [why for rx, why in ODD if rx.search(e.get("cmd") or "")]
    if e["kind"] in ("service", "task", "run", "ifeo", "wmi") and e.get("cmd") and "signer" in e and not e["signer"]:
        reasons.append("its program isn't signed")
    return reasons


def describe(e: dict) -> tuple[str, str]:
    """(title, plain words) for one finding."""
    title, words = _describe(e)
    if e.get("resigned"):
        title = title.replace("New ", "", 1).replace(f" (no longer signed by {e['resigned']})", "")
        title = f"{title[:1].upper()}{title[1:]} no longer signed by {e['resigned']}"
    return title, words


def parts(e: dict) -> dict | None:
    """The same as describe()'s words, split up for the device's page (owner 18 Dec): its name, path (what it runs),
    info (start type, account, size) and why it stands out, one per line. None for kinds kept as one sentence."""
    k, n, c, x = e["kind"], e["name"], e.get("cmd") or "", e.get("extra") or ""
    why = []
    if e.get("resigned"):
        why.append(f"Signed by {e.get('signer') or 'nobody'} now, not {e['resigned']}")
    elif e.get("changed"):
        why.append("Changed: it ran something else before")
    if odd(e):
        why.append("Stands out: " + ", ".join(odd(e)))
    if k == "service":
        return {"name": n, "path": c, "info": re.sub(r"\s+as\s*$", "", x), "why": why}
    if k == "task":
        return {"name": n, "path": c, "info": f"Runs as {x}" if x else "", "why": why}
    if k == "run":
        return {"name": n, "path": c, "info": "", "why": why}
    if k == "wmi":
        return {"name": n, "path": c, "info": x, "why": why + ["WMI subscriptions are a favourite way to hide something that runs"]}
    if k == "ifeo":
        return {"name": n, "path": c, "info": "Starts this instead", "why": why + ["Usually a developer's setting, or an intruder's trick"]}
    if k == "startup":
        return {"name": n, "path": "", "info": f"{x} bytes", "why": ["It runs when someone signs in"]}
    if k == "launch":
        return {"name": n, "path": c, "info": f"For {x}" if x else "", "why": why + ["It runs when someone signs in"]}
    if k == "login":
        return {"name": n, "path": c, "info": x, "why": why + ["It runs when someone signs in"]}
    if k == "sshkey":
        return {"name": n, "path": "", "info": f"Fingerprint {c}" + (f" · {x}" if x else ""), "why": why + ["Whoever holds this key can sign in without a password"]}
    if k == "sudo":
        return {"name": n, "path": "", "info": f"In {x}" if x else "", "why": why}
    if k == "profile":
        return {"name": n, "path": "", "info": x, "why": why + ["A profile can change settings, add certificates or send traffic through a proxy"]}
    if k == "badfile":
        return {"name": n, "path": x, "info": f"SHA-256 {e.get('sha256', '')}",
                "why": [f"On {e.get('src') or 'a'} list of known-bad files as {e.get('what') or 'malware'}",
                        "Look at it with your antivirus before removing it"]}
    return None


def _describe(e: dict) -> tuple[str, str]:
    """(title, plain words) for one finding."""
    k, n, c, x = e["kind"], e["name"], e.get("cmd") or "", e.get("extra") or ""
    why = odd(e)
    tail = (" Stands out: " + ", ".join(why) + ".") if why else ""
    changed = " (changed: it ran something else before)" if e.get("changed") else ""
    if e.get("resigned"):
        changed = f" (no longer signed by {e['resigned']})"
        tail = f" Signed by {e.get('signer') or 'nobody'} now." + tail
    if k == "service":
        x = re.sub(r"\s+as\s*$", "", x)  # no account given (per-user and some driver services)
        return f"New service{changed}", f"{n}: {c} ({x}).{tail}"
    if k == "task":
        return f"New scheduled task{changed}", f"{n} runs {c}" + (f" as {x}" if x else "") + f".{tail}"
    if k == "run":
        return f"New Run key entry{changed}", f"{n}: {c}.{tail}"
    if k == "startup":
        return "New file in a Startup folder", f"{n} ({x} bytes): it runs when someone signs in."
    if k == "wmi":
        return "New WMI event subscription", f"{n} ({x}): {c}. WMI subscriptions are a favourite way to hide something that runs."
    if k == "ifeo":
        return "Debugger attached to a program", f"{n} now starts {c} instead. Usually a developer's setting, or an intruder's trick."
    if k == "defexcl":
        return "Defender told to ignore something", f"{x} exclusion {n}, set on this device (not by Group Policy)."
    if k == "user":
        if x:  # macOS (1.143)
            return "Hidden local account", f"{n}: {x}."
        return "Hidden local account", f"{n}: an enabled local account whose name ends in $, which hides it from some lists."
    if k == "launch":
        return f"New launch agent{changed}", f"{n} runs {c}" + (f" for {x}" if x else "") + f" when someone signs in.{tail}"
    if k == "login":
        return f"New sign-in script{changed}", f"{n}" + (f" ({x})" if x else "") + (f": {c}" if c else "") + f". It runs when someone signs in.{tail}"
    if k == "sshkey":
        return "New SSH key allowed to sign in", f"{n} ({c}" + (f", {x}" if x else "") + "): whoever holds this key can sign in without a password."
    if k == "sudo":
        return "New sudo rule", f"{n}" + (f" (in {x})" if x else "") + "."
    if k == "profile":
        return "New configuration profile", f"{n}" + (f" ({x})" if x else "") + ": a profile can change settings, add certificates or send traffic through a proxy."
    if k == "preload":
        return "Library preloaded into every program", f"{n} is in /etc/ld.so.preload, so every program loads it: a favourite way for rootkits to hide. Almost never set on purpose."
    if k == "root":
        return "Second account with root's rights", f"{n} has user ID 0, the same as root: anyone signing in as it is root. Almost never set on purpose."
    if k == "access":
        return "Accessibility tool replaced", f"{n} at the sign-in screen: {x}. Replacing it gives anyone at the sign-in screen a SYSTEM command prompt."
    if k == "wdigest":
        return "Windows set to keep passwords readable in memory", "WDigest UseLogonCredential = 1: lets anyone with admin rights read signed-in users' passwords. Almost never set on purpose since Windows 8.1."
    if k == "web":
        rules = [RULE_WORDS.get(r, r) for r in e.get("rules") or []]
        where = f"{n}" + (f" ({e['site']})" if e.get("site") else "") + (f", {e['z']:,} bytes, written {e['t'][:16].replace('T', ' ')}" if e.get("z") is not None and e.get("t") else "")
        hits = e.get("hits") or {}
        asked = ""
        if hits.get("n"):
            asked = (f" Asked for {hits['n']} time(s) in the last week ({hits['post']} sending something)" if hits.get("post") else f" Asked for {hits['n']} time(s) in the last week") + \
                (f" from {', '.join(hits['ips'][:4])}{' and more' if len(hits.get('ips') or []) > 4 else ''}" if hits.get("ips") else "") + \
                (f", last {hits['last'][:16].replace('T', ' ')}" if hits.get("last") else "") + "." + \
                (f" {', '.join(hits['bad'])} {'is' if len(hits['bad']) == 1 else 'are'} on a known-bad list." if hits.get("bad") else "")
        elif hits:
            asked = " Not asked for in the last week of the site's logs."
        if rules:
            return ("PHP in an uploads folder" if rules == [RULE_WORDS["php_in_uploads"]] else "Web page that looks like a web shell"), f"{where}: {'; '.join(rules)}.{asked}"
        return ("New web page" if x == "new" else "Changed web page"), f"{where}. Not part of an update to the site.{asked}"
    if k == "badfile":
        return "Known-bad program starts by itself", (f"{n} ({x}) is on {e.get('src') or 'a'} list of known-bad files as {e.get('what') or 'malware'}. "
                                                       f"SHA-256 {e.get('sha256', '')}. Look at it with your antivirus before removing it.")
    if k == "badip":
        return "Talking to a known-bad address", f"{n} ({e.get('what') or 'on a list of bad addresses'}, from {e.get('src') or 'abuse.ch'}): {x}; last {str(e.get('t') or '')[:16].replace('T', ' ')}, {e.get('count', 1)} time(s)."
    if k == "ps":
        t, words, _red = PS_WORDS.get(n, (f"PowerShell rule {n}", n, False))
        where = f" in {x}" if x else " (typed, or run without a script file)"
        return t, f"{words}{where}; {e.get('count', 1)} time(s), last {str(e.get('t') or '')[:16].replace('T', ' ')}. From PowerShell's own log (event 4104): only the rule, time and count were sent, never the script."
    if k == "state":
        title, was_off = STATES.get(n, (f"Firewall turned off ({n.split(':', 1)[-1]} profile)", False))
        return title, "It was off in this device's normal." if was_off else "It was on in this device's normal."
    return KINDS.get(k, k), n


def pattern_hit(patterns, e: dict) -> bool:
    """Expected everywhere: "kind:name", with * for any characters (e.g. service:Veeam*, task:\\GoogleSystem\\*)."""
    for p in patterns or []:
        kind, _, name = str(p).partition(":")
        if kind.strip().lower() == e["kind"] and (fnmatch.fnmatchcase(e["name"].lower(), name.strip().lower())
                                                 or fnmatch.fnmatchcase(loose_pattern(e["name"]).lower(), name.strip().lower())):
            return True
    return False


class Store:
    """One file per agent: what's normal, what's new, and the last summary."""

    def __init__(self, folder: Path):
        self.dir = Path(folder)
        self.cache: dict = {}

    def _path(self, agent_id: str) -> Path:
        return self.dir / f"{re.sub(r'[^A-Za-z0-9_-]', '', agent_id)[:64]}.json"

    def get(self, agent_id: str) -> dict:
        if agent_id not in self.cache:
            try:
                self.cache[agent_id] = json.loads(self._path(agent_id).read_text())
            except (OSError, ValueError):
                self.cache[agent_id] = {}
            d = self.cache[agent_id]
            if d.get("baseline_at") and d.get("keyv") != KEYV:
                self._rekey(d)
                try:
                    self.save(agent_id)
                except OSError:
                    pass
        return self.cache[agent_id]

    @staticmethod
    def _rekey(d: dict) -> None:
        """A normal saved before 1.131: its keys as nkey() makes them, and anything listed that's only a newer version of
        something in the normal (an app updating itself) goes."""
        d["known"] = {nkey(k): v for k, v in (d.get("known") or {}).items()}
        new = {}
        for k, e in (d.get("new") or {}).items():
            k2 = nkey(k)
            if k2 in d["known"] and e.get("kind") in SAME_ACROSS_UPDATES:
                continue
            new[k2] = e
        d["new"] = new
        d["signers"] = {nkey(k): v for k, v in (d.get("signers") or {}).items()}
        d["keyv"] = KEYV

    def save(self, agent_id: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        p = self._path(agent_id)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.cache.get(agent_id) or {}, separators=(",", ":")))
        os.replace(tmp, p)

    def update(self, agent_id: str, ioc: dict, ioc_hash: str, everywhere=(), now: float | None = None) -> dict:
        now = time.time() if now is None else now
        d = self.get(agent_id)
        cur = entries(ioc)
        first = not d.get("baseline_at")
        known = d.setdefault("known", {})
        new = d.setdefault("new", {})
        signers = d.setdefault("signers", {})
        if first:
            d["baseline_at"] = now
            d["keyv"] = KEYV
            for k in cur:
                known[k] = now
        else:
            names_known = {"|".join(k.split("|", 2)[:2]) for k in known if k.split("|", 1)[0] in ("service", "task", "run", "wmi", "ifeo", "launch", "login")}
            for k, e in cur.items():
                was = signers.get(k)
                if k in known and was and e.get("signer") is not None and e["signer"] != was and k not in new:
                    # The same thing as before, but no longer signed by whoever signed it in the normal
                    new[k] = {**e, "first": now, "resigned": was}
                    continue
                if k in known or k in new:
                    continue
                if pattern_hit(everywhere, e) or signed_known_good(e):
                    known[k] = now
                    continue
                parts = k.split("|", 2)
                changed = len(parts) == 3 and "|".join(parts[:2]) in names_known
                new[k] = {**e, "first": now, **({"changed": True} if changed else {})}
        for k in [k for k, e in new.items() if not e.get("resigned") and signed_known_good(e)]:
            known[k] = now   # already listed before 1.135 knew signed updaters as good
            del new[k]
        for k, e in cur.items():
            if e.get("signer") and k in known and k not in new:
                signers[k] = e["signer"]  # who signs it in the normal (an empty one isn't remembered)
        for k, e in always(ioc).items():
            if k not in new and not (k in known and d.get("expected_always", {}).get(k)):
                new[k] = {**e, "first": new.get(k, {}).get("first", now)}
        # Protections: their normal is how they were at first; going the unsafe way is a finding until it comes back
        st = states(ioc)
        normal = d.setdefault("states", {})
        for k, safe in st.items():
            if k not in normal:
                normal[k] = safe
            key = f"state|{k}"
            if normal[k] and not safe:
                new.setdefault(key, {"kind": "state", "name": k, "cmd": "", "extra": "", "first": now})
            elif safe:
                new.pop(key, None)
        svc_names = {i["n"].lower() for i in ioc["items"] if i["k"] == "service"}
        for k in [k for k, e in new.items() if e["kind"] in ("service", "task", "run") and (own(e) or (e["kind"] == "service" and per_user_base(e["name"], svc_names, e.get("cmd") or "")))]:
            new.pop(k)  # listed before Rollcall knew its own, or a per-user copy of a service
        for k, e in new.items():
            e["gone"] = e["kind"] not in ("state", "wdigest", "access", "web", "ps", "badip", "badfile", "preload", "root") and k not in cur
        for k in [k for k, e in new.items() if e["kind"] in ("wdigest", "access", "preload", "root") and k not in always(ioc)]:
            new.pop(k)  # put right: nothing to look at any more
        # Each program's SHA-256 (agent 1.0.94), kept to be checked against the known-bad file lists, now and when they change
        d["hashes"] = {nkey(f"{i['k']}|{i['n']}".lower()): {"k": i["k"], "n": i["n"], "p": i.get("p") or "", "h": i["h"]}
                       for i in ioc["items"] if i.get("h")}
        d.update(hash=ioc_hash, at=now, counts={kind: sum(1 for e in cur.values() if e["kind"] == kind) for kind in KINDS})
        self.save(agent_id)
        return d

    def web(self, agent_id: str, wf: dict, now: float | None = None) -> list:
        """Web files from the agent: new or changed pages, and pages matching a web shell rule. Returns the new
        findings. Many changes at once in one folder (an update) are kept as a note, not a finding."""
        now = time.time() if now is None else now
        d = self.get(agent_id)
        if not isinstance(wf, dict):
            return []
        d["web"] = {"at": now, "files": int(wf.get("files") or 0) if isinstance(wf.get("files"), int) else 0,
                    "roots": [_s(r, 200) for r in wf.get("roots") or [] if isinstance(r, str)][:100],
                    "unchecked": int(wf.get("unchecked") or 0) if isinstance(wf.get("unchecked"), int) else 0}
        known, new, fresh = d.setdefault("known", {}), d.setdefault("new", {}), []
        for ev in wf.get("events") or []:
            if not isinstance(ev, dict) or not ev.get("p"):
                continue
            p, what = _s(ev["p"], 260), _s(ev.get("ev"), 10)
            if what == "bulk":
                ups = d.setdefault("web_updates", [])
                ups.append({"p": p, "n": int(ev.get("n") or 0) if isinstance(ev.get("n"), int) else 0, "site": _s(ev.get("site"), 80), "at": now})
                d["web_updates"] = ups[-20:]
                continue
            if what not in ("new", "changed", "match"):
                continue
            rules = [_s(r, 30) for r in ev.get("r") or [] if isinstance(r, str)][:8]
            z = ev.get("z") if isinstance(ev.get("z"), int) and not isinstance(ev.get("z"), bool) else None
            key = f"web|{p}|{z}|{_s(ev.get('t'), 25)}".lower()
            if key in known or key in new:
                continue
            e = {"kind": "web", "name": p, "cmd": "", "extra": "new" if what == "match" and not rules else what, "rules": rules, "z": z,
                 "t": _s(ev.get("t"), 25), "site": _s(ev.get("site"), 80), "first": now, **({"red": True} if rules else {})}
            new[key] = e
            fresh.append(e)
        self.save(agent_id)
        return fresh

    def powershell(self, agent_id: str, hits, everywhere=(), now: float | None = None) -> list:
        """PowerShell rule hits from the agent: one finding per rule and script, counted while it's listed."""
        now = time.time() if now is None else now
        d = self.get(agent_id)
        known, new, fresh = d.setdefault("known", {}), d.setdefault("new", {}), []
        for h in hits if isinstance(hits, list) else []:
            if not isinstance(h, dict) or h.get("r") not in PS_WORDS:
                continue
            path = _s(h.get("p"), 200)
            key = f"ps|{h['r']}|{path}".lower()
            e = {"kind": "ps", "name": h["r"], "cmd": "", "extra": path}
            if key in known or pattern_hit(everywhere, e):
                continue
            n = h.get("n") if isinstance(h.get("n"), int) and not isinstance(h.get("n"), bool) else 1
            if key in new:
                new[key]["count"] = new[key].get("count", 0) + n
                new[key]["t"] = max(str(new[key].get("t") or ""), _s(h.get("t"), 25))
                continue
            new[key] = {**e, "count": n, "t": _s(h.get("t"), 25), "first": now, **({"red": True} if PS_WORDS[h["r"]][2] else {})}
            fresh.append(new[key])
        if fresh or hits:
            self.save(agent_id)
        return fresh

    def badip(self, agent_id: str, ip: str, info: dict, how: str, when: str, now: float | None = None) -> dict | None:
        """A device connected to (or seen by the firewall talking to) an address on a known-bad list. Red."""
        now = time.time() if now is None else now
        d = self.get(agent_id)
        key = f"badip|{ip}"
        if key in (d.get("known") or {}):
            return None
        new = d.setdefault("new", {})
        if key in new:
            new[key].update(count=new[key].get("count", 1) + 1, t=when or new[key].get("t"), extra=how)
            self.save(agent_id)
            return None
        new[key] = {"kind": "badip", "name": ip, "cmd": "", "extra": how, "what": _s(info.get("what"), 80), "src": _s(info.get("src"), 30),
                    "t": when, "count": 1, "first": now, "red": True, **({"ref": _s(info["ref"], 200)} if info.get("ref") else {})}
        self.save(agent_id)
        return new[key]

    def badfile(self, agent_id: str, item: dict, info: dict, now: float | None = None) -> dict | None:
        """A program this device starts by itself is on a known-bad file list (1.131). Red; once per file."""
        now = time.time() if now is None else now
        d = self.get(agent_id)
        key = f"badfile|{item.get('h')}"
        if key in (d.get("known") or {}) or key in (d.get("new") or {}):
            return None
        e = {"kind": "badfile", "name": _s(item.get("p") or item.get("n"), 260), "cmd": "", "extra": f"{KINDS.get(item.get('k'), item.get('k'))} {_s(item.get('n'), 200)}",
             "sha256": item.get("h"), "what": _s(info.get("what"), 80), "src": _s(info.get("src"), 30), "first": now, "red": True}
        d.setdefault("new", {})[key] = e
        self.save(agent_id)
        return e

    def web_hits(self, agent_id: str, hits, bad: dict | None = None) -> int:
        """Requests to flagged web pages, from the site's IIS logs (agent 1.0.94): added to each page's finding
        (who asked for it, how often, when). Returns how many findings it added to. A requester on a known-bad list
        is said."""
        d = self.get(agent_id)
        pages = {}
        for k, e in (d.get("new") or {}).items():
            if e.get("kind") == "web":
                pages.setdefault(str(e.get("name") or "").lower(), []).append(e)
        n = 0
        for h in hits if isinstance(hits, list) else []:
            if not isinstance(h, dict) or not h.get("p"):
                continue
            for e in pages.get(_s(h["p"], 260).lower(), []):
                ips = [_s(x, 45) for x in h.get("ips") or [] if isinstance(x, str)][:10]
                e["hits"] = {"url": _s(h.get("url"), 300), "n": int(h.get("n") or 0) if isinstance(h.get("n"), int) else 0, "ips": ips,
                             "first": _s(h.get("first"), 25), "last": _s(h.get("last"), 25), "post": int(h.get("post") or 0) if isinstance(h.get("post"), int) else 0,
                             "bad": [ip for ip in ips if bad and ip in bad]}
                if e["hits"]["bad"] or e["hits"]["post"]:
                    e["red"] = True   # asked for by a known-bad address, or sent something (a POST): likely in use
                n += 1
        if n:
            self.save(agent_id)
        return n

    def expect(self, agent_id: str, keys, now: float | None = None) -> int:
        """Mark findings Expected on this device: they become part of its normal."""
        now = time.time() if now is None else now
        d = self.get(agent_id)
        n = 0
        for k in keys:
            e = (d.get("new") or {}).pop(str(k), None)
            if e is None:
                continue
            n += 1
            if e["kind"] == "state":
                d.setdefault("states", {})[e["name"]] = False  # this is how it's meant to be now
            elif e["kind"] in ("wdigest", "access"):
                d.setdefault("expected_always", {})[str(k)] = now
                d.setdefault("known", {})[str(k)] = now
            else:
                d.setdefault("known", {})[str(k)] = now
                if e.get("signer") is not None:
                    d.setdefault("signers", {})[str(k)] = e["signer"]
        if n:
            self.save(agent_id)
        return n

    def forget(self, agent_id: str) -> None:
        """Start again from the next list: it becomes the normal."""
        self.cache[agent_id] = {}
        try:
            self._path(agent_id).unlink()
        except OSError:
            pass


def findings(d: dict, everywhere=()) -> list:
    """What's new on this device, newest first, each with its title, words and level."""
    out = []
    # Not only when a fresh list arrives (an agent sends one only when something changes, so a quiet device kept
    # these: owner, 11 Dec): Rollcall's own tasks and service, and per-user copies of a service whose template is known
    services = {k.split("|", 2)[1] for k in list(d.get("known") or {}) + list(d.get("new") or {}) if k.startswith("service|")}
    new = {k: e for k, e in (d.get("new") or {}).items()
           if not (e["kind"] in ("service", "task", "run") and (own(e) or (e["kind"] == "service" and per_user_base(e["name"], services, e.get("cmd") or ""))))}
    burst = {k for k, e in new.items() if sum(1 for o in new.values() if abs(o["first"] - e["first"]) <= BURST) >= BURST_N}
    for k, e in new.items():
        if e["kind"] not in ("wdigest", "access", "state", "preload", "root") and pattern_hit(everywhere, e):
            continue
        title, words = describe(e)
        red = bool(e.get("red")) or k in burst
        out.append({"key": k, "kind": e["kind"], "name": e["name"], "title": title, "detail": words, "first": e["first"],
                    "level": CRIT if red else WARN, "gone": bool(e.get("gone")), "odd": odd(e),
                    **({"ipinfo": e.get("ipinfo") or {}, "ref": e.get("ref") or ""} if e["kind"] == "badip" else {}),
                    **({"parts": parts(e)} if parts(e) else {})})
    return sorted(out, key=lambda f: (f["level"] != CRIT, -f["first"]))


def check(d: dict, everywhere=()) -> dict | None:
    """The Compromise check for a device's agent checks, or None before its first list."""
    if not d.get("baseline_at"):
        return None
    f = findings(d, everywhere)
    n = sum((d.get("counts") or {}).values())
    if not f:
        when = time.strftime("%d %b", time.gmtime(d["baseline_at"]))
        return {"key": "compromise", "label": "Compromise check", "level": OK, "detail": f"Nothing new since this device's normal ({when}): {n} things compared", "ids": []}
    lvl = CRIT if any(x["level"] == CRIT for x in f) else WARN
    head = f[0]
    # ids: what an acknowledgement covers, so anything found after it alerts again (owner, 13 Dec)
    return {"key": "compromise", "label": "Compromise check", "level": lvl,
            "detail": (f"{head['title']}: {head['detail']}")[:240] + (f"; {len(f) - 1} more" if len(f) > 1 else ""),
            "ids": sorted(x["key"] for x in f)}


TOGETHER_S = 86400   # "seen together": the same thing turning up on several devices within a day


def together_key(k: str, e: dict) -> str | None:
    """What makes two devices' findings the same thing: the address, the file, the item (as compared), the rule."""
    kind = e.get("kind")
    if kind == "badip":
        return f"badip|{e.get('name')}"
    if kind == "badfile":
        return f"badfile|{e.get('sha256')}"
    if kind in ("service", "task", "run", "wmi", "ifeo", "startup", "defexcl", "user", "launch", "login", "sshkey", "sudo", "profile", "preload", "root"):
        if kind == "startup":
            return "startup|" + re.split(r"[\\/]", str(e.get("name") or ""))[-1].lower()
        return k
    if kind == "web":
        return "web|" + re.split(r"[\\/]", str(e.get("name") or ""))[-1].lower() + "|" + ",".join(sorted(e.get("rules") or []))
    if kind == "ps":
        return f"ps|{e.get('name')}"
    return None


def seen_together(per_device: list, everywhere=()) -> list:
    """per_device: [(key, name, store dict)]. Groups of two or more devices whose findings are the same thing within
    a day of each other, biggest first: {"what", "title", "kind", "first", "last", "devices": [{key, name, first}], "red"}."""
    groups: dict = {}
    for key, name, d in per_device:
        for f in findings(d, everywhere):
            e = (d.get("new") or {}).get(f["key"]) or {}
            tk = together_key(f["key"], e)
            if not tk:
                continue
            g = groups.setdefault(tk, {"title": f["title"], "kind": f["kind"], "what": f["name"], "devices": {}, "red": False})
            g["red"] = g["red"] or f["level"] == CRIT
            g["devices"].setdefault(key, {"key": key, "name": name, "first": f["first"]})
    out = []
    for tk, g in groups.items():
        devs = sorted(g["devices"].values(), key=lambda x: x["first"])
        # within a day of each other: the largest run of devices whose first sightings fit in TOGETHER_S
        best, i = [], 0
        for j in range(len(devs)):
            while devs[j]["first"] - devs[i]["first"] > TOGETHER_S:
                i += 1
            if j - i + 1 > len(best):
                best = devs[i:j + 1]
        if len(best) >= 2:
            out.append({"key": tk, "title": g["title"], "kind": g["kind"], "what": g["what"], "red": g["red"], "devices": best,
                        "first": best[0]["first"], "last": best[-1]["first"], "others": len(devs) - len(best)})
    return sorted(out, key=lambda x: (not x["red"], -len(x["devices"]), -x["last"]))[:30]
