"""Actions from Rollcall (1.130): an admin asks a Windows agent device to do one of a fixed list of things, such as
install its updates, restart, or update Chrome.

Off unless the `agent_actions` option is on, and admins only. Nothing here is a command line: an action is a name
from the list below, and the agent has its own copy of that list and the code for each one, so Rollcall can only
ever choose among them. Each goes in Rollcall's reply to the device's next report (or straight away through the
agent service), signed with Rollcall's own key (updatesign.py) and bound to that one device (the first 16
characters of its token's SHA-256), with an expiry, so a reply changed on the way can't start anything, and one
device's action can't be replayed on another. The agent says in each report how far each action got.
"""
from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path

# name: (what the page calls it, the modes it can have). Modes, for things that would close someone's work:
#   later - do the part that disturbs nobody now; the rest happens the next time it's closed (browsers)
#   idle  - wait until nobody is using it (nobody signed in; for a browser, until it isn't open), then do it all
#   warn  - tell whoever is signed in, wait the chosen minutes, then do it all
#   now   - straight away (things that close nothing)
ACTIONS = {
    "updates_scan": ("Check for updates", ("now",)),
    "updates_install": ("Install updates", ("now",)),
    "updates_security": ("Install security updates only", ("now",)),
    "restart": ("Restart", ("idle", "warn")),
    "shutdown": ("Shut down", ("idle", "warn")),   # 1.147: confirmed with a code Rollcall gives (CODE_ACTIONS)
    "chrome_update": ("Update Google Chrome", ("later", "warn", "idle")),
    "edge_update": ("Update Microsoft Edge", ("later", "warn", "idle")),
    "defender_update": ("Update Defender definitions", ("now",)),
    "defender_scan": ("Defender quick scan", ("now",)),
    "app_update": ("Update an app", ("idle", "warn", "now")),   # 1.135: an installer named and signed by Rollcall
    "fix_on": ("Turn on a fix", ("now",)),      # 1.135: a fix's setting, from the agent's own fixed list (patchfix.py)
    "fix_undo": ("Undo a fix", ("now",)),       # puts back the values there before Turn on
    "ad_sync": ("Force AD replication", ("now",)),   # 1.137: repadmin /syncall /AdeP, domain controllers only
    "dc_health": ("Run DC health checks", ("now",)),   # 1.138: checks from a fixed list (dchealth.py), DCs only
    # 1.140 (owner, 21 Dec): the RD web client, on servers that have it (RDWebClientManagement's own commands)
    "rdweb_test": ("Install the newest RD web client on the test page", ("now",)),
    "rdweb_publish": ("Publish the RD web client to users", ("now",)),
    # 1.141, Self Service's Tools tab (owner, 22 Dec), from Rollcall too: Windows' own tools, nothing else
    "gp_refresh": ("Group Policy update (gpupdate /force)", ("now",)),   # in Actions too since 1.143; user settings from agent 2.1.8
    "net_fix": ("Fix the network connection (renew address, clear DNS)", ("now",)),
    "sfc_scan": ("Check system files (no repair)", ("now",)),
    "sc_install": ("Install from Software Center", ("now",)),   # one update Software Center offers, by name (signed)
    # 1.141 (owner, 24 Dec): Windows LAPS's own Reset-LapsPassword, so an overdue password needn't wait for LAPS
    "laps_rotate": ("Rotate the LAPS password now", ("now",)),
    # 1.143 (owner, 25 Dec: "the ability to UNINSTALL apps... VLC where both 32 and 64 bit versions existed"): one
    # program from the device's software list, by its Uninstall key; the agent finds how to remove it silently itself
    "app_uninstall": ("Uninstall an app", ("idle", "warn", "now")),
    # 1.143 (owner, 25 Dec): an app from Rollcall's own list (appupdate.CATALOG), its installer named and signed as for
    # an update
    "app_install": ("Install an app", ("now",)),
    # 1.144 (owner, 26 Dec): a WordPress plugin, theme or WordPress itself, from wordpress.org, checked by Rollcall first
    "wp_update": ("Update WordPress", ("now",)),
    # 1.146 (owner, 27 Dec: "add your own applications with transform files"): one of your own installers, kept on
    # Rollcall and fetched from Rollcall's own HTTPS with the agent's token, checked by SHA-256 (and its transform's)
    "pkg_install": ("Install your own installer", ("now", "idle", "warn")),
    # 1.146 (owner, 27 Dec): Wake-on-LAN on the wired cards (driver and Windows' own setting) and Fast Startup off
    "wol_on": ("Turn on Wake-on-LAN", ("now",)),
    # 1.146 (owner, 27 Dec: "none have to date"): each BitLocker drive's recovery key to AD (or Entra ID), as
    # manage-bde -protectors -adbackup; a drive with no recovery password gets one first
    "bl_backup": ("Back up BitLocker key to AD", ("now",)),
    # 1.147 (owner, 28 Dec: "can this be an option to perform within Rollcall"; he used IIS Crypto's best practices):
    # old TLS and weak ciphers off as that template does, from the agent's own fixed list; Undo puts the old values back
    "tls_harden": ("Turn off old TLS and weak ciphers", ("now",)),
    "tls_undo": ("Undo turning off old TLS", ("now",)),
    # 1.147 (owner, 28 Dec: "an action to start the feature update"): Windows Update's feature update, or Microsoft's
    # Windows 11 Installation Assistant (checked as signed by Microsoft); never past a policy or a block Windows recorded
    "fu_install": ("Start the feature update", ("idle", "now")),
    # 1.147 (owner, 28 Dec: a 21H2 PC on an unsupported CPU, no enablement package: "Opt 1 is good"): a Windows 11 ISO
    # you upload to Rollcall, fetched over Rollcall's HTTPS and checked by SHA-256, set up as an in-place upgrade with
    # MoSetup's AllowUpgradesWithUnsupportedTPMOrCPU (which the owner has found reliable)
    "fu_iso": ("Upgrade Windows from your ISO", ("idle", "now")),
    "fu_disc": ("Upgrade Windows from its DVD drive", ("idle", "now")),   # 1.147: an ISO mounted in a VM's DVD drive
    # 1.147 (owner, 29 Dec: "since VMs don't have WoL, can I power them on via RC if the Hyper-V host is running the
    # agent?"): asked of the Hyper-V host, for one of the VMs its own report lists, by name (signed)
    "vm_start": ("Start a virtual machine", ("now",)),
    # 1.148 (owner, 29 Dec): Rollcall's own, before a new Windows agent goes out: Defender on a chosen device scans it
    "av_scan": ("Scan the new agent with Microsoft Defender", ("now",)),
}
APP_FIELDS = ("app", "version", "url", "sha256", "itype", "args", "proc")
UNINSTALL_FIELDS = ("app", "version", "code", "arch")
WP_FIELDS = ("dir", "kind", "slug", "name", "from", "to", "url", "sha256")   # which site and item, and the checked zip   # which entry: its name, version and Uninstall key (64- or 32-bit)
FIX_ACTIONS = ("fix_on", "fix_undo")
NO_UNDO = ("secure_boot",)   # once Windows has applied the certificates to the firmware they stay
# Agent 2.0 (1.140): every action needs agent 2.0 or later (MIN_AGENT). An action added after 2.0 goes here with the
# first agent version that knows it.
ACTION_MIN: dict = {"gp_refresh": "2.1.0", "net_fix": "2.1.0", "sfc_scan": "2.1.0", "sc_install": "2.1.0", "laps_rotate": "2.1.3",
                         "app_uninstall": "2.1.12", "app_install": "2.1.12", "wp_update": "2.1.13", "pkg_install": "2.1.15", "wol_on": "2.1.16", "bl_backup": "2.1.18",
                         "tls_harden": "2.1.21", "tls_undo": "2.1.21", "fu_install": "2.1.22", "fu_iso": "2.1.26", "shutdown": "2.1.28", "fu_disc": "2.1.28",
                         "vm_start": "2.1.31", "av_scan": "2.1.38"}
ACTION_MIN_LINUX: dict = {"shutdown": "2.0.8"}   # the Linux agent's own version numbers   # fu_iso: 2.1.26 checks the ISO keeps apps and files first
VM_ACTIONS = ("vm_start",)   # name one VM on a Hyper-V host: from the VM's page or the host's VM list, never the menu
VM_STATES = ("Off", "Saved", "Paused")   # what Start can start (Paused is resumed)
PHYSICAL_ONLY = ("wol_on",)   # not on a virtual machine (its host starts it)
PROPS_MIN = "2.1.15"     # install options (props) on an install or update (1.146)
WARN_MINUTES = (0, 5, 10, 15, 30, 60)
EXPIRY_HOURS = (1, 4, 24, 72)
PER_DEVICE = 5           # waiting at once on one device
KEEP, KEEP_DAYS = 3000, 30
BATCH_MAX = 500          # devices in one "on many devices" request (1.131)
KEEP_BATCHES = 100
STATES = ("sent", "waiting", "running", "done", "failed", "expired", "cancelled")
FINAL = ("done", "failed", "expired", "cancelled")
MIN_AGENT = "2.0.0"      # Agent 2.0 (1.140): one rule for Windows and Linux, in place of a version for each action
MIN_LINUX = MIN_AGENT
MIN_MAC = "1.3.0"        # the Mac agent's own numbers: the first that checks and runs Rollcall's signed actions
# Which agents do which: Linux has updates (apt, dnf or zypper; security-only too) and restart; Windows the rest
OS_ACTIONS = {"windows": ("updates_scan", "updates_install", "restart", "chrome_update", "edge_update", "defender_update", "defender_scan", "app_update", "fix_on", "fix_undo", "ad_sync", "dc_health",
                          "rdweb_test", "rdweb_publish", "gp_refresh", "net_fix", "sfc_scan", "sc_install", "laps_rotate", "app_uninstall", "app_install", "wp_update",
                          "pkg_install", "wol_on", "bl_backup", "tls_harden", "tls_undo", "fu_install", "fu_iso", "shutdown", "fu_disc", "vm_start", "av_scan"),
              "linux": ("updates_scan", "updates_install", "updates_security", "restart", "shutdown"),
              "macos": ("restart", "shutdown")}   # the Mac agent (1.3.0, owner 29 Dec: "can shutdown and restart options be added")


DC_ONLY = ("ad_sync", "dc_health")    # only offered on (and only run by the agent on) a domain controller
LAPS_ONLY = ("laps_rotate",)          # only where Windows LAPS manages the password (legacy LAPS can't be asked)


def has_windows_laps(report: dict | None) -> bool:
    laps = ((report or {}).get("checks") or {}).get("laps")
    # Windows LAPS proper, backing up somewhere: not legacy emulation, and not "none" (nobody could read the new one)
    return isinstance(laps, dict) and laps.get("product") == "Windows LAPS" and str(laps.get("backup") or "").lower() != "none"
ONE_AT_A_TIME = ("app_update", "fu_install", "fu_iso", "fu_disc", "fix_on", "fix_undo", "ad_sync", "dc_health", "rdweb_test", "rdweb_publish", "sfc_scan", "sc_install",
                 "app_uninstall", "app_install", "wp_update", "pkg_install")
SOFTWARE_ONLY = ("app_uninstall", "app_install", "wp_update", "pkg_install")   # only from a device's Software list (it names one program there), never on many devices
SELF_ONLY = ("sc_install", "av_scan")   # sent by Rollcall itself, never from the Actions menu
GROUP_ONLY = ("pkg_install",)   # only sent by a deployment group (1.146), never asked for by hand   # only offered through Self Service (it names one update the computer's own Software Center offers)
RDWEB_ONLY = ("rdweb_test", "rdweb_publish")   # only offered on a server whose agent reports the RD web client


def has_rdweb(report: dict | None) -> bool:
    """Whether a Windows agent reports the RD web client's packages (agent 1.0.108 on)."""
    r = report or {}
    return isinstance((r.get("checks") or {}).get("rdweb"), dict)   # never from Actions on many devices


def is_dc(report: dict | None) -> bool:
    """Whether a Windows agent's report is from a domain controller (its AD section, or its time role)."""
    r = report or {}
    for c in (r.get("checks") or {}, r):   # agents.clean_report keeps them under "checks"
        if isinstance(c, dict) and (c.get("ad") or (c.get("time") or {}).get("role") in ("dc", "pdc")):
            return True
    return False


def device_tag(token_hash: str) -> str:
    """What binds an action to one device: the start of its token's SHA-256 (the agent works out the same)."""
    return str(token_hash or "")[:16].lower()


INSTALLS = ("app_update", "app_install", "pkg_install")


def signed_text(a: dict, device: str, props: str = "") -> bytes:
    """What's signed for an agent (it builds the same from the reply, with its own device tag). props: install options
    (1.146), only ever added at the moment of sending, never kept with the action."""
    t = (f"rollcall-action/1\nid={a['id']}\ndevice={device}\naction={a['action']}\nmode={a['mode']}\n"
         f"warn={int(a.get('warn') or 0)}\nexpires={int(a['expires'])}\n")
    if a["action"] in INSTALLS:   # exactly which file, its SHA-256 and how it's run
        t += "".join(f"{k}={a.get(k) or ''}\n" for k in APP_FIELDS)
        if a.get("mst"):     # your own installer's transform, by its SHA-256 (agent 2.1.15)
            t += f"mst={a['mst']}\n"
        if props:            # install options (agent 2.1.15): older agents don't sign them, so refuse such a step
            t += f"props={props}\n"
    if a["action"] in FIX_ACTIONS:     # which fix: the agent knows what each one writes
        t += f"fix={a.get('fix') or ''}\n"
    if a["action"] == "dc_health":     # which checks, by name: the agent has the commands
        t += f"tests={','.join(a.get('tests') or [])}\n"
    if a["action"] == "sc_install":    # which of Software Center's updates (1.141)
        t += f"sc={a.get('sc') or ''}\n"
    if a["action"] == "app_uninstall":   # which program (1.143): the agent checks the name and version still match
        t += "".join(f"{k}={a.get(k) or ''}\n" for k in UNINSTALL_FIELDS)
    if a["action"] == "wp_update":   # which site and item, from and to which version, and the zip's SHA-256 (1.144)
        t += "".join(f"{k}={a.get(k) or ''}\n" for k in WP_FIELDS)
    if a["action"] == "fu_iso":      # which ISO: its SHA-256 and size (1.147)
        t += f"sha256={a.get('sha256') or ''}\nsize={int(a.get('size') or 0)}\n"
    if a["action"] in VM_ACTIONS:    # which VM, by its Hyper-V name (1.147)
        t += f"vm={a.get('vm') or ''}\n"
    return t.encode("utf-8")


def clean_vm(name) -> str:
    """A VM's name as Hyper-V lists it, or ValueError: one line, no control characters (it's signed line by line)."""
    n = str(name or "")
    if not n.strip() or len(n) > 100 or any(ord(c) < 32 or ord(c) == 127 for c in n):
        raise ValueError("Which virtual machine?")
    return n


def _ver(v) -> tuple:
    out = []
    for p in str(v or "").split("."):
        digits = "".join(c for c in p if c.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)


def is_mac(agent: dict | None) -> bool:
    """The Mac agent: a shell agent like the router's, told apart by what it reports (as main.agent_os_key does)."""
    return bool(agent) and agent.get("agent_kind") == "sh" and (agent.get("platform") == "macos" or str(agent.get("os") or "").startswith("macOS"))


def agent_os(agent: dict) -> str | None:
    """"windows", "linux" or "macos" for an agent that can be asked to do things at all (not the router or firewall agents)."""
    if is_mac(agent):
        return "macos"
    if not agent or agent.get("agent_kind") == "sh":
        return None
    fam = agent.get("os_family") or "windows"
    return fam if fam in OS_ACTIONS else None


# Agent 2.0 (1.140): agents older than these can only check an update with a key made from their token, which
# Rollcall no longer sends. They keep reporting; updating them means reinstalling.
UPDATE_FLOOR = {"windows": "1.0.53", "linux": "1.0.21"}


def too_old_to_update(a: dict | None) -> bool:
    """A Windows or Linux agent that can't update itself any more (not the router or firewall agents)."""
    if not a or a.get("agent_kind") == "sh":
        return False
    v = a.get("agent_version")
    return bool(v) and _ver(v) < _ver(UPDATE_FLOOR["linux" if a.get("os_family") == "linux" else "windows"])


def needs(agent: dict | None) -> str:
    """What to do about an agent older than 2.0, in words."""
    if is_mac(agent):
        return f"its agent needs {MIN_MAC} or later (it updates itself)"
    return ("its agent is too old to update itself: reinstall it" if too_old_to_update(agent)
            else f"its agent needs {MIN_AGENT} or later (it updates itself)")


def agent_can_props(agent: dict | None) -> bool:
    """A Windows agent that takes install options and your own installers (2.1.15, Rollcall 1.146)."""
    return bool(agent) and agent_os(agent) == "windows" and _ver(agent.get("agent_version")) >= _ver(PROPS_MIN)


def agent_can(agent: dict) -> bool:
    """Windows agents from 1.0.87 and Linux agents from 1.0.35 know how (not the router agent)."""
    os_ = agent_os(agent)
    return bool(os_) and _ver(agent.get("agent_version")) >= _ver({"windows": MIN_AGENT, "macos": MIN_MAC}.get(os_, MIN_LINUX))


def why_not(agent: dict | None, action: str = "") -> str:
    """Why this agent can't be asked (for this action), or ''."""
    if not agent:
        return "no agent"
    os_ = agent_os(agent)
    if not os_:
        return "not Windows, Linux or a Mac"
    if not agent_can(agent):
        return needs(agent)
    if action and action not in OS_ACTIONS[os_]:
        return {"windows": "not on Windows", "linux": "not on Linux"}.get(os_, "not on a Mac")
    need = (ACTION_MIN_LINUX if os_ == "linux" else ACTION_MIN).get(action)
    if os_ == "linux" and action not in ACTION_MIN_LINUX:
        need = None   # Windows' version numbers don't apply to the Linux agent
    if os_ == "macos":
        need = None   # nor to the Mac agent: MIN_MAC covers both its actions
    if need and _ver(agent.get("agent_version")) < _ver(need):
        return f"its agent needs {need} or later for this"
    return ""


# Shutting down (1.147, owner 28 Dec: "Rollcall will require a code generated in the same way as a stats reset, to confirm
# the administrator is performing an action they want"): Rollcall gives a code for this admin, this action and these
# devices, good for CONFIRM_SECS and once; the request must carry it back. Unlike a restart, a shut-down computer
# stays off until someone or Wake-on-LAN starts it.
CODE_ACTIONS = ("shutdown",)
CONFIRM_SECS = 180


class Confirm:
    def __init__(self):
        self.open: dict[str, tuple] = {}

    def issue(self, user: str, action: str, keys: list, now: float | None = None) -> tuple[str, str]:
        import secrets
        now = time.time() if now is None else now
        self.open = {t: v for t, v in self.open.items() if v[4] > now}
        ticket, code = secrets.token_hex(12), f"{secrets.randbelow(900000) + 100000}"
        self.open[ticket] = (code, user, action, tuple(sorted(set(keys))), now + CONFIRM_SECS)
        return ticket, code

    def take(self, ticket, code, user: str, action: str, keys: list, now: float | None = None) -> str:
        """'' when the code is right for this admin, action and devices (and it's used up); else why not."""
        import hmac
        now = time.time() if now is None else now
        v = self.open.pop(str(ticket or ""), None)   # once only, right or wrong
        if not v or v[4] <= now:
            return "That code has run out: ask for a new one"
        if v[1] != user or v[2] != action or v[3] != tuple(sorted(set(keys))):
            return "That code was for something else: ask for a new one"
        if not hmac.compare_digest(v[0], str(code or "").strip()):
            return "That number didn't match, so nothing was sent"
        return ""


class Actions:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.items: list[dict] = []
        self.batches: list[dict] = []   # one action asked of many devices at once (1.131): the progress page
        try:
            d = json.loads(self.path.read_text())
            self.items = [a for a in d.get("items") or [] if isinstance(a, dict) and a.get("id") and a.get("key")][-KEEP:]
            self.batches = [b for b in d.get("batches") or [] if isinstance(b, dict) and b.get("id")][-KEEP_BATCHES:]
        except (OSError, ValueError):
            pass

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"items": self.items[-KEEP:], "batches": self.batches[-KEEP_BATCHES:]}, indent=1))
        os.replace(tmp, self.path)

    def add_many(self, keys: list[str], action: str, mode: str, warn: int, hours: int, by: str, why_not: dict,
                 source: str = "", now: float | None = None, route: dict | None = None) -> dict:
        """The same action for many devices (owner, 11 Dec: "Update Chrome on these 12"): each still its own
        action, signed for that one device as before. why_not: {key: reason} for devices that can't (no agent,
        too old...), which are listed as skipped, as are ones that already have it waiting. Returns the batch."""
        now = time.time() if now is None else now
        keys = list(dict.fromkeys(str(k) for k in keys))
        if not keys:
            raise ValueError("Choose some devices")
        if len(keys) > BATCH_MAX:
            raise ValueError(f"Up to {BATCH_MAX} devices at once")
        if action not in ACTIONS:
            raise ValueError("Rollcall can't do that")
        b = {"id": "b" + secrets.token_hex(6), "action": action, "mode": mode, "warn": int(warn or 0) if mode == "warn" else 0,
             "hours": hours, "by": str(by or "")[:80], "at": now, "source": str(source or "")[:120], "ids": [], "skipped": []}
        for k in keys:
            if why_not.get(k):
                b["skipped"].append({"key": k, "why": why_not[k]})
                continue
            try:
                to, vm = (route or {}).get(k) or (k, "")   # a VM's start goes to its Hyper-V host (1.147)
                a = self.add(to, action, mode, warn, hours, by, now, batch=b["id"], save=False, vm=vm)
                b["ids"].append(a["id"])
            except ValueError as err:
                if str(err) in ("Choose when it should happen", "Choose how long to warn people for", "Choose how long it may wait"):
                    raise
                b["skipped"].append({"key": k, "why": str(err)})
        self.batches.append(b)
        self.save()
        return b

    def batch(self, bid: str) -> dict | None:
        return next((b for b in self.batches if b["id"] == bid), None)

    def batch_items(self, b: dict) -> list[dict]:
        ids = set(b.get("ids") or [])
        return [a for a in self.items if a["id"] in ids]

    def batch_counts(self, b: dict) -> dict:
        out = {s: 0 for s in STATES}
        for a in self.batch_items(b):
            out[a["state"]] = out.get(a["state"], 0) + 1
        return out

    def cancel_batch(self, bid: str, now: float | None = None) -> int:
        """Withdraw every one of a batch that hasn't started."""
        now = time.time() if now is None else now
        b = self.batch(bid)
        n = 0
        for a in self.batch_items(b) if b else []:
            if a["state"] in ("sent", "waiting"):
                a.update(state="cancelled", detail="Withdrawn", updated=now)
                n += 1
        if n:
            self.save()
        return n

    def add(self, key: str, action: str, mode: str, warn: int, hours: int, by: str, now: float | None = None,
            batch: str = "", save: bool = True, app: dict | None = None, fix: str = "", tests: list | None = None,
            vm: str = "") -> dict:
        now = time.time() if now is None else now
        if action not in ACTIONS:
            raise ValueError("Rollcall can't do that")
        if mode not in ACTIONS[action][1]:
            raise ValueError("Choose when it should happen")
        warn = int(warn or 0) if mode == "warn" else 0
        if warn not in WARN_MINUTES:
            raise ValueError("Choose how long to warn people for")
        if hours not in EXPIRY_HOURS:
            raise ValueError("Choose how long it may wait")
        self.expire(now)
        live = [a for a in self.items if a["key"] == key and a["state"] not in FINAL]
        if any(a["action"] == action and (action not in INSTALLS or a.get("app") == (app or {}).get("app"))
               and (action != "app_uninstall" or (a.get("code"), a.get("arch")) == ((app or {}).get("code"), (app or {}).get("arch")))
               and (action != "wp_update" or (str(a.get("dir")).lower(), a.get("kind"), a.get("slug")) == (str((app or {}).get("dir")).lower(), (app or {}).get("kind"), (app or {}).get("slug")))
               and (action not in FIX_ACTIONS or a.get("fix") == fix)
               and (action not in VM_ACTIONS or a.get("vm") == vm) for a in live):
            raise ValueError("That's already on its way to this device")
        if len(live) >= PER_DEVICE:
            raise ValueError(f"This device already has {PER_DEVICE} actions waiting")
        a = {"id": secrets.token_hex(8), "key": str(key), "action": action, "mode": mode, "warn": warn, "by": str(by or "")[:80],
             "at": now, "expires": now + hours * 3600, "state": "sent", "detail": "", "updated": now, **({"batch": batch} if batch else {})}
        if action in INSTALLS:
            if not app or not all(app.get(k) for k in ("app", "version", "url", "sha256", "itype")):
                raise ValueError("Which app, and its installer, are needed")
            a.update({k: str(app.get(k) or "")[:500] for k in APP_FIELDS})
            if action == "pkg_install":
                import re
                if not re.fullmatch(r"rollcall:p[0-9a-f]{10}", a["url"]) or a["itype"] not in ("msi", "exe"):
                    raise ValueError("One of your own installers, by its id")
                if app.get("mst"):
                    if not re.fullmatch(r"[0-9A-F]{64}", str(app["mst"])):
                        raise ValueError("Its transform's SHA-256?")
                    a["mst"] = str(app["mst"])
            elif not a["url"].startswith("https://"):
                raise ValueError("An installer is fetched over https")
            if app.get("props_ref"):   # which install options to add when it's sent (never the options themselves)
                a["props_ref"] = str(app["props_ref"])[:80]
        if action == "fu_iso":
            import re
            if not app or not re.fullmatch(r"[0-9A-F]{64}", str(app.get("sha256") or "")) or not int(app.get("size") or 0) > 0:
                raise ValueError("Upload a Windows ISO first")
            a.update(sha256=str(app["sha256"]), size=int(app["size"]), app=str(app.get("app") or "Windows ISO")[:80])
        if action == "app_uninstall":
            if not app or not app.get("app") or not app.get("code"):
                raise ValueError("Which program?")
            a.update({k: str(app.get(k) or "")[:150] for k in UNINSTALL_FIELDS})
        if action == "wp_update":
            if not app or not all(app.get(k) for k in ("dir", "kind", "to", "url", "sha256")):
                raise ValueError("Which site and item?")
            a.update({k: str(app.get(k) or "")[:300] for k in WP_FIELDS})
        if action in FIX_ACTIONS:
            import patchfix
            if fix not in patchfix.BY_KEY:
                raise ValueError("Which fix?")
            if action == "fix_undo" and fix in NO_UNDO:
                raise ValueError("That one can't be undone from Rollcall")
            a["fix"] = fix
        if action in VM_ACTIONS:
            a["vm"] = clean_vm(vm)
        if action == "dc_health":
            import dchealth
            a["tests"] = dchealth.clean_tests(tests)
        self.items = [x for x in self.items if now - x.get("at", 0) < KEEP_DAYS * 86400 or x["state"] not in FINAL] + [a]
        if save:
            self.save()
        return a

    def cancel(self, aid: str, now: float | None = None) -> dict | None:
        """Withdraw one the agent hasn't started (once running, an update or restart can't be called back)."""
        now = time.time() if now is None else now
        for a in self.items:
            if a["id"] == aid and a["state"] in ("sent", "waiting"):
                a.update(state="cancelled", detail="Withdrawn", updated=now)
                self.save()
                return a
        return None

    def expire(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        changed = False
        for a in self.items:
            if a["state"] in ("sent", "waiting") and a["expires"] <= now:
                a.update(state="expired", detail=a.get("detail") or "The device didn't get to it in time", updated=now)
                changed = True
        if changed:
            self.save()

    def pending(self, key: str, now: float | None = None) -> list[dict]:
        """What this device should be told about: not finished, cancelled or expired (cancelled ones go too, so
        an agent holding one it hasn't started drops it)."""
        now = time.time() if now is None else now
        return [a for a in self.items if a["key"] == key and a["state"] in ("sent", "waiting") and a["expires"] > now]

    def cancelled_ids(self, key: str, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        return [a["id"] for a in self.items if a["key"] == key and a["state"] == "cancelled" and a["expires"] > now]

    def for_device(self, key: str) -> list[dict]:
        return [a for a in reversed(self.items) if a["key"] == key]

    def record(self, key: str, rows, now: float | None = None) -> list[dict]:
        """What a device said in its report: [{"id", "state", "detail"}]. Returns the ones that changed."""
        now = time.time() if now is None else now
        by_id = {a["id"]: a for a in self.items if a["key"] == key}
        changed = []
        for r in rows if isinstance(rows, list) else []:
            a = by_id.get(str((r or {}).get("id") or "")) if isinstance(r, dict) else None
            st = str(r.get("state") or "") if a else ""
            if not a or st not in ("waiting", "running", "done", "failed") or a["state"] in FINAL:
                continue
            detail = "".join(c for c in str(r.get("detail") or "") if c.isprintable())[:300]
            if (st, detail) != (a["state"], a.get("detail")):
                a.update(state=st, detail=detail, updated=now)
                changed.append(a)
        if changed:
            self.save()
        return changed


def uninstall_entry(apps: list, name: str, code: str, arch: str) -> dict:
    """The program to uninstall, from the device's own software list (1.143): it must be there, installed for the whole
    computer (a per-user copy needs that user), and not Rollcall's own agent. Returns the fields to sign, or raises."""
    for x in apps or []:
        if str(x.get("code") or "") == code and str(x.get("arch") or "") == arch and str(x.get("name") or "") == name:
            if x.get("scope") == "user":
                raise ValueError(f"{name} is installed for one user only: it can't be removed from Rollcall")
            if "rollcall" in name.lower():
                raise ValueError("Rollcall's own agent can't be uninstalled this way")
            if not code or any(c in code for c in "\\/*?\n\r"):
                raise ValueError("That entry can't be named safely")
            return {"app": name[:150], "version": str(x.get("version") or "")[:150], "code": code[:150], "arch": arch[:12]}
    raise ValueError(f"{name or 'That program'} isn't in this device's software list any more")
