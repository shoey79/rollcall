"""Agent support (Windows and Linux) for Rollcall.

- AgentStore: enrolment key, approved agents, pending requests, tokens (only
  SHA-256 hashes are stored) and each agent's last report.
- evaluate(): turns an agent report into dashboard checks (state checks such
  as disk space and services) and notable items (events, security, malware)
  that are alerted as they arrive.

Nothing here talks to Home Assistant; main.py does that.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import privfile
import cyberpanel as cplib
import rdweb as rdweblib
import logging
import fnmatch
import math
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

import patchfix

log = logging.getLogger("ping_monitor")

OK, WARN, CRIT = "ok", "warn", "crit"
# \Z, not $: with .match, $ also matches before a trailing newline (review F13)
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
TOKEN_RE = re.compile(r"^[0-9a-f]{64}\Z")
MAX_PENDING = 200
# Enrolment needs only the shared key, so one source can't fill the list (review F6): new requests per source address
# per hour, and pending requests per source; when the list is full, the busiest source's oldest goes first.
PER_SOURCE_HOUR, PER_SOURCE_PENDING = 10, 20

DEFAULT_EVENT_WATCH = ["Kernel-Power:41", "EventLog:6008", "BugCheck:1001", "disk:7", "disk:51",
                       "disk:153", "Ntfs:55", "Ntfs:98"]
DEFAULT_SECURITY_ALERT_IDS = [4740, 4720, 4726, 4728, 4732, 4756, 1102, 4719]


def security_alert_ids(opts: dict) -> set:
    """The Security event IDs that alert. An unlock (4767) alerts wherever a lockout (4740) does (1.149, owner 30 Dec:
    "unlocks should also flag and be set against this alert"), without changing anyone's saved list."""
    ids = set(int(i) for i in opts.get("agent_security_alert_ids", DEFAULT_SECURITY_ALERT_IDS))
    return ids | {4767} if 4740 in ids else ids
PASSIVE_AV_MODES = {"passive mode", "edr block mode", "sxs passive mode"}


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> float:
    return time.time()


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------
class AgentStore:
    def __init__(self, path: Path, reports_dir: Path):
        self.path = path
        self.reports_dir = reports_dir
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.data = {"enrol_key": None, "agents": {}, "pending": {}, "rejected": []}
        self._recent: dict[str, list[float]] = {}  # source address -> when it made new requests (last hour)
        if path.exists():
            try:
                self.data.update(json.loads(path.read_text()))
            except Exception as err:  # noqa: BLE001
                backup = path.with_suffix(f".bad-{int(_now())}.json")
                path.rename(backup)
                log.error("Could not read %s (%s); moved it to %s", path, err, backup.name)
        self._index()
        if not self.data.get("enrol_key"):
            self.data["enrol_key"] = secrets.token_urlsafe(24)
            self.save()
        self._index()

    def _index(self) -> None:
        self.by_hash = {a["token_hash"]: a for a in self.data["agents"].values()}
        self.pending_by_hash = {p["token_hash"]: p for p in self.data["pending"].values()}
        self.rejected = set(self.data.get("rejected") or [])

    def save(self) -> None:
        self.data["rejected"] = sorted(self.rejected)[-1000:]
        privfile.write(self.path, json.dumps(self.data, indent=2))
        self._index()

    # -- enrolment key ------------------------------------------------------
    @property
    def enrol_key(self) -> str:
        return self.data["enrol_key"]

    def check_key(self, key: str) -> bool:
        # As bytes: compare_digest raises on non-ASCII str, which turned a wrong key into an HTTP 500 (review F10)
        return hmac.compare_digest(str(key or "").encode("utf-8", "replace"), self.enrol_key.encode("utf-8", "replace"))

    def rotate_key(self) -> str:
        self.data["enrol_key"] = secrets.token_urlsafe(24)
        self.save()
        return self.enrol_key

    # -- agents ---------------------------------------------------------------
    @property
    def agents(self) -> dict:
        return self.data["agents"]

    @property
    def pending(self) -> dict:
        return self.data["pending"]

    def lookup(self, token: str) -> tuple[str | None, dict | None]:
        if not TOKEN_RE.match(token or ""):
            return None, None
        h = token_hash(token)
        if h in self.by_hash:
            return "approved", self.by_hash[h]
        if h in self.pending_by_hash:
            return "pending", self.pending_by_hash[h]
        if h in self.rejected:
            return "rejected", None
        return None, None

    def request(self, info: dict, token: str, source_ip: str | None) -> tuple[str, dict | None]:
        """Record an enrolment request. Returns (status, pending_record_if_new)."""
        state, rec = self.lookup(token)
        if state in ("approved", "pending", "rejected"):
            return state, None
        hostname = info["hostname"]
        src = str(source_ip or "?")
        now = _now()
        recent = [t for t in self._recent.get(src, []) if now - t < 3600]
        if len(recent) >= PER_SOURCE_HOUR:
            self._recent[src] = recent
            return "limited", None
        self._recent[src] = recent + [now]
        if len(self._recent) > 1000:  # forget the quietest sources
            for k in sorted(self._recent, key=lambda k: max(self._recent[k] or [0]))[:500]:
                del self._recent[k]
        # One pending request per hostname: a newer one replaces the older.
        for pid, p in list(self.pending.items()):
            if p["hostname"].lower() == hostname.lower():
                del self.pending[pid]
        mine = sorted((p for p in self.pending.values() if str(p.get("source_ip") or "?") == src), key=lambda p: p["requested_at"])
        for p in mine[:max(0, len(mine) - PER_SOURCE_PENDING + 1)]:
            del self.pending[p["id"]]
        if len(self.pending) >= MAX_PENDING:
            by_src: dict[str, list] = {}
            for p in self.pending.values():
                by_src.setdefault(str(p.get("source_ip") or "?"), []).append(p)
            busiest = max(by_src.values(), key=len)
            del self.pending[min(busiest, key=lambda p: p["requested_at"])["id"]]
        replaces = next((a["id"] for a in self.agents.values()
                         if a["hostname"].lower() == hostname.lower()), None)
        rec = {"id": secrets.token_hex(6), "token_hash": token_hash(token), "requested_at": _now(),
               "source_ip": source_ip, "replaces": replaces, **info}
        self.pending[rec["id"]] = rec
        self.save()
        return "new", rec

    def approve(self, pid: str) -> dict:
        p = self.pending.pop(pid)
        if p.get("replaces") and p["replaces"] in self.agents:
            old = self.agents.pop(p["replaces"])
            self.rejected.add(old["token_hash"])
            agent = {**old, **{k: p.get(k) for k in ("hostname", "fqdn", "ips", "os", "agent_version", "os_family", "agent_kind")},
                     "token_hash": p["token_hash"]}
        else:
            agent = {"id": secrets.token_hex(6), "host_key": None, "last_report": None,
                     **{k: p.get(k) for k in ("hostname", "fqdn", "ips", "os", "agent_version", "os_family", "agent_kind")},
                     "token_hash": p["token_hash"]}
        agent["approved_at"] = _now()
        agent["enrolled_from"] = p.get("source_ip")  # until its first report says where it sends from
        self.agents[agent["id"]] = agent
        self.save()
        return agent

    def reject(self, pid: str) -> dict:
        p = self.pending.pop(pid)
        self.rejected.add(p["token_hash"])
        self.save()
        return p

    def revoke(self, aid: str) -> dict:
        a = self.agents.pop(aid)
        self.rejected.add(a["token_hash"])
        self.save()
        try:
            (self.reports_dir / f"{aid}.json").unlink()
        except FileNotFoundError:
            pass
        return a

    # -- reports -----------------------------------------------------------------
    def save_report(self, aid: str, data: dict) -> None:
        privfile.write(self.reports_dir / f"{aid}.json", json.dumps(data))

    def load_report(self, aid: str) -> dict | None:
        try:
            return json.loads((self.reports_dir / f"{aid}.json").read_text())
        except (FileNotFoundError, ValueError):
            return None


def clean_enrol_info(raw: dict) -> dict:
    """Validate the identity fields an agent sends when asking to join."""
    hostname = str(raw.get("hostname") or "").strip()
    if not HOSTNAME_RE.match(hostname):
        raise ValueError("invalid hostname")
    fqdn = str(raw.get("fqdn") or hostname).strip().lower()[:253]
    ips = [str(i) for i in (raw.get("ips") or []) if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", str(i))][:8]
    return {"hostname": hostname.upper(), "fqdn": fqdn, "ips": ips,
            "os": str(raw.get("os") or "")[:120], "agent_version": str(raw.get("agent_version") or "")[:20],
            "os_family": "linux" if raw.get("os_family") == "linux" else "windows",
            "agent_kind": "sh" if raw.get("agent_kind") == "sh" else None}  # the OpenWrt/BusyBox shell agent


# --------------------------------------------------------------------------
# Report shape
# --------------------------------------------------------------------------
def _as_list(v) -> list:
    """PowerShell turns a one-item list into a bare object (and an empty one into
    null) in some places, so accept any of those wherever a list is expected."""
    if v is None:
        return []
    if isinstance(v, list):
        return [x for x in v if x is not None]
    return [v]


def _as_dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def admin_key(a: dict) -> str:
    """What identifies a member of the Administrators group across reports: its SID if known."""
    return (a.get("sid") or f'{a.get("type")}:{a.get("account")}').lower()


# What motherboard makers leave in the BIOS when nobody fills in the system details (custom-built PCs)
HW_PLACEHOLDER = re.compile(
    r"^\s*(system manufacturer|system product name|system version|system serial number|system sku|to be filled by o\.?e\.?m\.?|"
    r"default string|not applicable|not specified|not available|none|n/?a|o\.?e\.?m\.?|oem manufacturer|invalid|undefined|unknown|"
    r"type1productconfigid|sku|x+|0+|1234567890|0123456789|123456789|base board serial number|chassis serial number|"
    r"default|empty|\.+|-+)\s*$", re.I)


def clean_hw(v) -> str:
    """A make, model or serial number, or '' if it's only a placeholder."""
    t = str(v or "").strip()
    return "" if not t or HW_PLACEHOLDER.match(t) else t


# The ConfigMgr client's update states (CCM_SoftwareUpdate.EvaluationState), in words, and which are which
MECM_STATE = {0: "not started", 1: "available", 2: "submitted", 3: "detecting", 4: "downloading", 5: "downloading", 6: "waiting to install",
              7: "installing", 8: "restart needed", 9: "restart needed", 10: "waiting for a restart", 11: "verifying", 12: "installed",
              13: "failed", 14: "waiting for a maintenance window", 15: "waiting for a user to sign in", 16: "waiting for a user to sign out",
              17: "waiting for a user to sign in", 18: "waiting for a user to reconnect", 19: "waiting for a user to sign out",
              20: "waiting for another update", 21: "waiting to retry", 22: "waiting for presentation mode to end", 23: "waiting for orchestration"}
MECM_DONE = {8, 9, 10, 11, 12}           # installed, or only needs the restart (the pending reboot check covers that)
MECM_STALE_DAYS = 14                     # no hardware inventory for this long: the client may have stopped working


def mecm_window(rc_mecm: dict | None, now: float) -> float | None:
    """The end of the maintenance window it's in now (software updates, all deployments or restarts), or None."""
    for w in (rc_mecm or {}).get("windows") or []:
        st, en = _ts(w.get("start")), _ts(w.get("end"))
        if st and en and w.get("type") in (1, 3, 4, 5) and st - 60 <= now <= en:
            return en
    return None


ASR_RULES = {  # Defender attack surface reduction rules that can stop a program the agent builds itself
    "01443614-cd74-433a-b99e-2ecdc07bfc25": "Block executable files from running unless they meet a prevalence, age, or trusted list criteria",
    "d1e49aac-8f56-4280-b9ba-993a6d77406c": "Block process creations originating from PSExec and WMI commands",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "Block persistence through WMI event subscription",
}
SERVICE_EXE = r"C:\ProgramData\Rollcall\RollcallService.exe"


def service_check(sv: dict | None, now: float) -> dict | None:
    """The agent service, when it's on: amber when Defender's attack surface reduction blocked it in the last day
    (owner's report, 10 Dec), saying what to exclude; otherwise how often it had to be restarted. Rollcall never
    changes Defender or starts anything but its own service."""
    if not isinstance(sv, dict) or not sv.get("on"):
        return None
    asr = sv.get("asr") or {}
    at = _ts(asr.get("at"))
    if at and now - at < DAY and not sv.get("running"):
        rule = ASR_RULES.get(asr.get("rule") or "", "an attack surface reduction rule")
        return _check("agentsvc", "Agent service", WARN,
                      f"Blocked by Microsoft Defender ({rule}). The agent builds the service on this computer, so to "
                      f"Defender it's always new and unknown. Add an ASR exclusion for {SERVICE_EXE}: Group Policy, "
                      "Intune, or Add-MpPreference -AttackSurfaceReductionOnlyExclusions. The checks still run every "
                      "5 minutes; only the live connection is missing.")
    if sv.get("state") == "StopPending":   # owner, 14 Dec: one sat like this and every run failed to stop it
        return _check("agentsvc", "Agent service", WARN, "Stuck stopping: Windows couldn't stop it. The agent ends it and "
                      "starts it again at its next run, within 5 minutes" + (f" ({sv['error']})" if sv.get("error") else ""))
    n = sv.get("restarts_24h")
    if isinstance(n, int) and n >= 3:
        return _check("agentsvc", "Agent service", WARN, f"Stopped and was restarted {n} times in the last day; see "
                      "service.log in the agent folder")
    if sv.get("running"):
        return _check("agentsvc", "Agent service", OK, "running" + (f"; restarted {n} time{'s' if n > 1 else ''} in the "
                      "last day" if isinstance(n, int) and n else ""))
    return None


def tls_ignored(ign, ident: str) -> bool:
    """One item of the Weak TLS check ignored from the Security tab (1.131): tls:proto|TLS 1.0, tls:suite|<name>, …"""
    return bool(ign) and ign.has("tls", ident)


def tls_check(t: dict | None, mode: str = "warn", ign=None) -> dict | None:
    """Old TLS and weak algorithms the computer still allows (agent 1.0.80 / Linux 1.0.31): amber, saying what to turn
    off; "show" keeps it in the details without going amber; "off", no check. Acknowledging it covers what's there now.
    Items ignored one by one (ign, "tls:<id>") don't count."""
    if not isinstance(t, dict) or mode == "off":
        return None
    bad, ids = [], []
    protos = [p for p in t.get("protocols") or [] if isinstance(p, dict) and p.get("on") and not tls_ignored(ign, f"proto|{p.get('name')}")]
    if protos:
        names = [str(p.get("name")) for p in protos]
        dflt = all(p.get("how") == "default" for p in protos)
        bad.append(f"{' and '.join(names)} {'are' if len(names) > 1 else 'is'} on" + (" (Windows' default for this version)" if dflt else ""))
        ids += [f"proto|{n}" for n in names]
    kinds: dict = {}
    for x in t.get("suites") or []:
        if isinstance(x, dict) and x.get("name") and not tls_ignored(ign, f"suite|{x['name']}"):
            kinds.setdefault(str(x.get("kind")), []).append(str(x["name"]))
    for k, names in kinds.items():
        bad.append(f"{k} cipher suites enabled ({', '.join(names[:2])}{'…' if len(names) > 2 else ''})")
        ids += [f"suite|{n}" for n in names]
    ssh = [x for x in ((t.get("ssh") or {}).get("weak") or []) if isinstance(x, dict) and not tls_ignored(ign, f"ssh|{x.get('name')}")]
    if ssh:
        by = {"ciphers": "ciphers", "macs": "MACs", "kexalgorithms": "key exchanges"}
        grp: dict = {}
        for x in ssh:
            grp.setdefault(by.get(x.get("kind"), x.get("kind")), []).append(str(x.get("name")))
        bad.append("SSH allows weak " + "; ".join(f"{k} ({', '.join(v[:3])}{'…' if len(v) > 3 else ''})" for k, v in grp.items()))
        ids += [f"ssh|{x.get('name')}" for x in ssh]
    if t.get("openssl_min") and not tls_ignored(ign, f"openssl|{t['openssl_min']}"):
        bad.append(f"OpenSSL's system settings allow {t['openssl_min']} (MinProtocol)")
        ids.append(f"openssl|{t['openssl_min']}")
    if not bad:
        return _check("tls", "Weak TLS", OK, "no old protocols or weak cipher suites allowed" if t.get("os") == "windows"
                      else "no weak SSH algorithms or old TLS allowed")
    how = (" Turn them off from its page in Rollcall (Old TLS and weak ciphers), or with IIS Crypto" if t.get("os") == "windows"
           else " Remove them in sshd_config (Ciphers, MACs, KexAlgorithms) or the system crypto policy")
    return {**_check("tls", "Weak TLS", WARN if mode == "warn" else OK, "; ".join(bad) + "." + how), "ids": sorted(set(ids))}


# -- Feature updates (1.147, owner 28 Dec: a Pro PC on 24H2 got no updates; "can Rollcall check if a feature update can be
# installed, and what may be holding it back?") ----------------------------------------------------------------------
FU_SOON_DAYS = 60   # amber this long before the version's updates end
# Windows' EditionID, as people know the edition
FU_EDITIONS = {"core": "Home", "coresinglelanguage": "Home", "corecountryspecific": "Home", "professional": "Pro",
               "professionaleducation": "Pro Education", "professionalworkstation": "Pro for Workstations",
               "enterprise": "Enterprise", "education": "Education", "iotenterprise": "IoT Enterprise"}


def fu_edition(e: str) -> str:
    return FU_EDITIONS.get(str(e or "").lower(), str(e or ""))


def clean_feature_update(v) -> dict:
    d = _as_dict(v)
    s = lambda x, n: str(x or "")[:n]  # noqa: E731
    pol = _as_dict(d.get("policy"))
    dd = pol.get("defer_days")
    free = d.get("free_gb")
    return {"edition": s(d.get("edition"), 40), "version": s(d.get("version"), 10),
            "build": d["build"] if isinstance(d.get("build"), int) and not isinstance(d.get("build"), bool) else None,
            "ubr": d["ubr"] if isinstance(d.get("ubr"), int) and not isinstance(d.get("ubr"), bool) and 0 <= d["ubr"] < 1000000 else 0,
            "targets": [{"name": s(t.get("name"), 20), "verdict": s(t.get("verdict"), 20), "red": s(t.get("red"), 200),
                         "hold": s(t.get("hold"), 120), "hold_reason": s(t.get("hold_reason"), 200), "dest": s(t.get("dest"), 20),
                         "full": t.get("full") is True} for t in _as_list(d.get("targets")) if isinstance(t, dict)][:12],
            "policy": {"target": s(pol.get("target"), 20), "product": s(pol.get("product"), 40),
                       "defer_days": dd if isinstance(dd, int) and not isinstance(dd, bool) and 0 <= dd <= 3650 else None,
                       "disabled": pol.get("disabled") is True, "wsus": s(pol.get("wsus"), 120), "no_auto": pol.get("no_auto") is True,
                       "paused_until": s(pol.get("paused_until"), 25) or None},
            "free_gb": float(free) if isinstance(free, (int, float)) and not isinstance(free, bool) and 0 <= free < 1e6 else None,
            "tpm": s(d.get("tpm"), 10) or None, "secure_boot": d.get("secure_boot") if isinstance(d.get("secure_boot"), bool) else None,
            "mecm": d.get("mecm") is True,
            # a Windows installation disc or ISO in its DVD drive (Windows agent 2.1.28)
            "disc": ({"drive": s(disc.get("drive"), 3), "version": s(disc.get("version"), 40)}
                     if isinstance(disc := d.get("disc"), dict) and re.fullmatch(r"[A-Z]:", str(disc.get("drive") or "")) else None)}


# Versions whose next one comes as an enablement package (no hardware check): the agent's $FuEkb, which must match.
# (KB, version it becomes, the update revision it needs at least); the first that fits. 26H2's KB5121794 works from 24H2
# and 25H2 with the September 22, 2026 update (.9546) or later (support.microsoft.com/help/5121794).
FU_EKB = {"24H2": [("KB5121794", "26H2", 9546), ("KB5054156", "25H2", 5074)], "25H2": [("KB5121794", "26H2", 9546)]}


def fu_ekb(fu: dict):
    for kb, to, ubr in FU_EKB.get(str(fu.get("version") or ""), []):
        if (fu.get("ubr") or 0) >= ubr:
            return kb, to
    return None


def _fu_ver(v) -> tuple | None:
    """(year, half) from "26H2" or a verdict's name ("GE26H2", "NI23H2", "CO21H2"), else None."""
    m = re.search(r"(\d\d)H([12])$", str(v or ""), re.I)
    return (int(m.group(1)), int(m.group(2))) if m else None


def fu_newer(target, version) -> bool:
    """Whether a verdict is about a version newer than the one running (unknown either way: yes, it's listed)."""
    a, b = _fu_ver(target), _fu_ver(version)
    return a is None or b is None or a > b


def fu_up_to_date(fu) -> str:
    """Why a PC has no feature update to install (owner, 29 Dec: on 26H2, "this should not be an option to even execute
    if the machine is already up to date"), '' if it may have one: Windows 11, assessed by Windows, with no version
    newer than its own among Windows' verdicts (ones without a version, such as "UNV", don't count) and no enablement
    package for it."""
    if not isinstance(fu, dict) or (fu.get("build") or 0) < 22000 or _fu_ver(fu.get("version")) is None:
        return ""
    targets = [t for t in fu.get("targets") or [] if isinstance(t, dict)]
    if not targets or fu_ekb(fu):
        return ""
    cur = _fu_ver(fu.get("version"))
    if any((_fu_ver(t.get("name")) or (0, 0)) > cur for t in targets):
        return ""
    return f"Windows 11 {fu['version']} is the newest version Windows knows of for this PC"


def fu_disc_newer(fu) -> bool:
    """Whether the Windows setup in its DVD drive is newer than what's running (by build: 10.0.26200.x over 26100)."""
    m = re.match(r"10\.0\.(\d+)", str(((fu or {}).get("disc") or {}).get("version") or ""))
    return bool(m) and int(m.group(1)) > int((fu or {}).get("build") or 0)


def _set(x: str) -> bool:
    return bool(x) and x.strip().lower() not in ("none", "")


def feature_update_blockers(fu: dict) -> list[str]:
    """What's holding the feature update back, in words, from the agent's report: policies, Windows' own verdict
    (requirements it doesn't meet, Microsoft safeguard holds), space. The same rules the agent's action applies."""
    out = []
    p = fu.get("policy") or {}
    if p.get("disabled"):
        out.append("Group Policy turns feature updates off (DisableOSUpgrade)")
    if p.get("target") and p["target"] == fu.get("version"):
        out.append(f"Group Policy keeps it on {p['target']} (Select the target Feature Update version)")
    if p.get("paused_until"):
        out.append(f"updates are paused until {p['paused_until'][:10]}")
    ekb = fu_ekb(fu)
    hw = []
    for t in fu.get("targets") or []:
        if (fu.get("build") or 0) >= 22000 and not fu_newer(t.get("name"), fu.get("version")):
            continue   # its own version or an older one (GE24H2 on 26H2, owner 28 Dec): not in the way. Windows 10 22H2 isn't Windows 11's.
        if _set(t.get("hold")):
            out.append(f"Microsoft safeguard hold {t['hold']}" + (f" ({t['hold_reason']})" if _set(t.get("hold_reason")) else "") + f" for {t['name']}")
        if _set(t.get("red")):
            hw.append((t["name"], t["red"]))
        if t.get("full"):
            out.append(f"{t['name']}: not enough free space")
    if hw:   # one line per reason, with the versions it holds back (owner, 28 Dec: six versions, each "(CpuFms Tpm)")
        by: dict = {}
        for name, red in hw:
            by.setdefault(red, []).append(name)
        hw = [f"{', '.join(n)}: this computer doesn't meet {'its' if len(n) == 1 else 'their'} requirements ({red})" for red, n in by.items()]
    if hw and ekb:   # (owner, 28 Dec: an unsupported CPU) Windows Update won't offer it, but the enablement package has no check
        out.append("; ".join(hw) + f", so Windows Update won't offer it; Start the feature update installs {ekb[0]} (the {ekb[1]} "
                   "enablement package), which doesn't check")
    else:
        out += hw
    if fu.get("free_gb") is not None and fu["free_gb"] < 20:
        out.append(f"only {fu['free_gb']:g} GB free (about 20 GB needed)")
    said_tpm = any("tpm" in str(t.get("red") or "").lower() for t in fu.get("targets") or [])
    if fu.get("tpm") == "none" and not said_tpm:
        out.append("no TPM (Windows 11 needs TPM 2.0)")
    elif fu.get("tpm") and fu["tpm"] != "none" and not str(fu["tpm"]).startswith("2"):
        out.append(f"TPM {fu['tpm']} (Windows 11 needs 2.0)")
    if fu.get("secure_boot") is False:
        out.append("Secure Boot is off")
    return list(dict.fromkeys(out))


def feature_update_check(fu, report: dict, now: float | None = None, ign=None) -> dict | None:
    """The "Feature update" check (PCs with Windows agent 2.1.22+): amber when this edition's version has stopped
    getting updates, or stops within FU_SOON_DAYS; says what's holding the next one back. Ignore ("update",
    "Feature update") turns the amber off."""
    import oslife
    if not isinstance(fu, dict) or not fu.get("version"):
        return None
    now = now or time.time()
    rel = oslife.group(report)
    end = oslife.end(rel)
    win = "Windows 11" if (fu.get("build") or 0) >= 22000 else "Windows 10" if fu.get("build") else "Windows"
    name = f"{win} {fu_edition(fu.get('edition'))} {fu['version']}".replace("  ", " ")
    block = feature_update_blockers(fu)
    held = (" Holding it back: " + "; ".join(block) + ".") if block else ""
    how = " (from WSUS)" if (fu.get("policy") or {}).get("wsus") else " (through Configuration Manager)" if fu.get("mecm") else ""
    quiet = ign is not None and ign.has("update", "Feature update")
    if end:
        day = datetime.strptime(end, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        left = (day.timestamp() + 86400 - now) / 86400
        when = day.strftime("%d %b %Y").lstrip("0")
        if left <= 0:
            return _check("featureupd", "Feature update", OK if quiet else WARN,
                          f"{name} stopped getting security updates on {when}: it needs the feature update to a newer version{how}." + held)
        if left <= FU_SOON_DAYS:
            return _check("featureupd", "Feature update", OK if quiet else WARN,
                          f"{name} stops getting security updates on {when} ({int(left)} days): install the feature update{how}." + held)
        return _check("featureupd", "Feature update", OK, f"{name}, getting updates until {when}." + held)
    return _check("featureupd", "Feature update", OK, f"{name}." + held)


def mecm_check(m: dict | None, now: float) -> dict | None:
    """The "Updates (MECM)" check, from the Configuration Manager client: amber for updates that failed to install,
    updates past their deadline and not installed, or a client that's stopped sending inventory. Never red."""
    if not isinstance(m, dict):
        return None
    ups = [u for u in m.get("updates") or [] if isinstance(u, dict)]
    failed = [u for u in ups if u.get("state") == 13]
    late = [u for u in ups if u.get("state") not in MECM_DONE and u.get("state") != 13 and _ts(u.get("deadline")) and _ts(u["deadline"]) < now - 3600]
    inv = _ts(m.get("inventory"))
    stale = inv is not None and now - inv > MECM_STALE_DAYS * 86400
    kb = lambda us: ", ".join(f"KB{u['kb']}" if u.get("kb") else (u.get("name") or "?")[:40] for u in us[:3]) + ("…" if len(us) > 3 else "")  # noqa: E731
    bad = []
    if failed:
        codes = sorted({f"0x{int(u.get('error') or 0) & 0xFFFFFFFF:08X}" for u in failed if u.get("error")})
        bad.append(f"{len(failed)} update(s) failed to install ({kb(failed)}{'; ' + ', '.join(codes[:3]) if codes else ''})")
    if late:
        bad.append(f"{len(late)} update(s) past their deadline and not installed ({kb(late)})")
    if stale:
        bad.append(f"the ConfigMgr client hasn't sent inventory for {int((now - inv) // 86400)} days")
    if bad:
        # What it's amber about, so acknowledging it doesn't cover a new failure or deadline (as WordPress's)
        return {**_check("mecm", "Updates (MECM)", WARN, "; ".join(bad)),
                "ids": sorted({f"failed|{u.get('kb') or u.get('name')}" for u in failed} | {f"late|{u.get('kb') or u.get('name')}" for u in late}
                              | ({"stale"} if stale else set()))}
    pending = [u for u in ups if u.get("state") not in MECM_DONE]
    nxt = min((_ts(u["deadline"]) for u in pending if _ts(u.get("deadline"))), default=None)
    win = next((w for w in sorted(m.get("windows") or [], key=lambda w: _ts(w.get("start")) or 0) if (_ts(w.get("end")) or 0) > now), None)
    bits = [f"{len(pending)} update(s) to install" if pending else "nothing to install"]
    if nxt:
        bits.append("next deadline " + time.strftime("%d %b %H:%M", time.localtime(nxt)))
    if win:
        bits.append("next maintenance window " + time.strftime("%d %b %H:%M", time.localtime(_ts(win["start"]))))
    return _check("mecm", "Updates (MECM)", OK, ", ".join(bits))


def clean_hardware(raw) -> dict | None:
    """Hardware specs as an agent sends them (Windows 1.0.69, Linux 1.0.27), kept to what's shown and of sane sizes:
    {cpu: [{name, cores, threads, mhz, socket}], memory: {total_mb, slots, max_mb, modules: [...]},
    disks: [{name, model, size_gb, media, bus}] (Linux; Windows's are in its storage report), bios, board}."""
    if not isinstance(raw, dict):
        return None
    t = lambda v, n=80: clean_hw(re.sub(r"\s+", " ", str(v or "")))[:n]  # noqa: E731
    def n(v, hi=10 ** 9):
        try:
            x = int(float(v))
        except (TypeError, ValueError):
            return 0
        return x if 0 <= x <= hi else 0
    def items(v, k):
        return [x for x in (v if isinstance(v, list) else [v] if isinstance(v, dict) else []) if isinstance(x, dict)][:k]
    out = {"cpu": [{"name": t(c.get("name"), 120), "cores": n(c.get("cores"), 4096), "threads": n(c.get("threads"), 8192),
                    "mhz": n(c.get("mhz"), 100000), "socket": t(c.get("socket"), 30)} for c in items(raw.get("cpu"), 8)]}
    m = raw.get("memory") if isinstance(raw.get("memory"), dict) else {}
    mods = [{"slot": t(x.get("slot"), 40), "size_mb": n(x.get("size_mb")), "type": t(x.get("type"), 20), "speed": n(x.get("speed"), 100000),
             "maker": t(x.get("maker"), 40), "part": t(x.get("part"), 40)} for x in items(m.get("modules"), 64)]
    mods = [x for x in mods if x["size_mb"]]
    out["memory"] = {"modules": mods, **{k: n(m.get(k)) for k in ("total_mb", "slots", "max_mb") if n(m.get(k))}}
    if isinstance(raw.get("disks"), list):
        out["disks"] = [{"name": t(d.get("name"), 20), "model": t(d.get("model")), "size_gb": n(d.get("size_gb"), 10 ** 7),
                         "media": d.get("media") if d.get("media") in ("SSD", "HDD") else "", "bus": t(d.get("bus"), 12)}
                        for d in items(raw.get("disks"), 32)]
    b = raw.get("bios") if isinstance(raw.get("bios"), dict) else None
    if b and (t(b.get("version")) or t(b.get("vendor"))):
        out["bios"] = {"vendor": t(b.get("vendor"), 60), "version": t(b.get("version"), 60),
                       "date": str(b.get("date") or "")[:10] if re.match(r"^\d{4}-\d{2}-\d{2}$", str(b.get("date") or "")) else ""}
    bd = raw.get("board") if isinstance(raw.get("board"), dict) else None
    if bd and (t(bd.get("maker")) or t(bd.get("product"))):
        out["board"] = {"maker": t(bd.get("maker"), 60), "product": t(bd.get("product"), 60)}
    return out


def _veeam_issue(raw) -> dict | None:
    """Why a Veeam job's latest run warned or failed (agent 1.0.50+): each VM or item and its reason, and the
    run's warning/error lines. Kept short."""
    if not isinstance(raw, dict):
        return None
    t = lambda v, n: re.sub(r"\s+", " ", str(v or "")).strip()[:n]
    objs = [{"name": t(o.get("name"), 120), "status": t(o.get("status"), 20), "reason": t(o.get("reason"), 400),
             # the VM's own warning lines (agent 1.0.55+), e.g. why changed block tracking couldn't be used
             "details": [t(d, 400) for d in _as_list(o.get("details")) if d and isinstance(d, str)][:8]}
            for o in _as_list(raw.get("objects")) if isinstance(o, dict) and o.get("name")][:30]
    log = [{"status": "Failed" if o.get("status") == "Failed" else "Warning", "text": t(o.get("text"), 400)}
           for o in _as_list(raw.get("log")) if isinstance(o, dict) and o.get("text")][:20]
    return {"session": t(raw.get("session"), 60), "source": t(raw.get("source"), 30), "objects": objs, "log": log}


def fix_findings(report: dict) -> list[dict]:
    """Windows fixes that need a setting that isn't on here (patchfix, 1.135)."""
    if report.get("os_family", "windows") != "windows" or not report.get("fixes"):
        return []
    server = "server" in str(report.get("os") or "").lower()
    dc = any("domain controller" in str(x).lower() for x in report.get("roles") or [])
    return patchfix.findings(report.get("fixes"), server, dc)


def normalize_report(r) -> dict:
    """Make an agent report safe to evaluate whatever PowerShell did to its lists."""
    r = _as_dict(r)
    if "fixes" in r:
        r["fixes"] = patchfix.clean(r["fixes"])   # Windows 1.0.98: settings some fixes need (1.135)
    for k in ("hw_vendor", "hw_model", "serial"):
        if k in r:
            r[k] = clean_hw(r[k])
    if "sessions" in r:
        r["sessions"] = [
            {"user": str(x.get("user") or "")[:80], "session": str(x.get("session") or "")[:30],
             "state": "disconnected" if x.get("state") == "disconnected" else "active",
             "idle_min": x["idle_min"] if isinstance(x.get("idle_min"), int) and x["idle_min"] >= 0 else 0,
             "since": str(x.get("since") or "")[:30], "from": str(x.get("from") or "")[:80], "tty": str(x.get("tty") or "")[:20]}
            for x in _as_list(r["sessions"]) if isinstance(x, dict) and x.get("user")][:50]
    # Why a restart is pending, and what was installed since the last one (Windows agent 1.0.39+;
    # Linux agents send reboot_packages from /var/run/reboot-required.pkgs)
    for k, n, ln in (("reboot_reasons", 8, 160), ("reboot_packages", 20, 160)):
        if k in r:
            r[k] = [str(x)[:ln] for x in (r[k] if isinstance(r[k], list) else []) if x][:n]
    if "agent_integrity" in r:
        g = _as_dict(r["agent_integrity"])
        r["agent_integrity"] = {"at": str(g.get("at") or "")[:30], "first": g.get("first") is True,
                                "what": [str(x)[:200] for x in (g.get("what") if isinstance(g.get("what"), list) else []) if x][:10]}
        r["agent_integrity"].update(integrity_who(r["agent_integrity"]["what"]))
    for k, n in (("os_id", 30), ("os_version_id", 20)):  # Linux agent 1.0.20+: the distro and release
        if k in r:
            r[k] = re.sub(r"[^A-Za-z0-9._-]", "", str(r[k] or ""))[:n].lower()
    if "last_patch_title" in r:
        r["last_patch_title"] = str(r["last_patch_title"] or "")[:200]
    for k in ("roles", "ips", "disks", "errors"):
        r[k] = _as_list(r.get(k))
    r["disks"] = [d for d in r["disks"] if isinstance(d, dict)]
    svc = r["services"] = _as_dict(r.get("services"))
    for k in ("watched", "stopped_auto"):
        svc[k] = [x for x in _as_list(svc.get(k)) if isinstance(x, dict)]
        for x in svc[k]:  # Windows agent 1.0.48+: Automatic (Delayed Start)
            if "delayed" in x:
                x["delayed"] = x.get("delayed") is True
    ev = r["events"] = _as_dict(r.get("events"))
    ev["counts"] = {k: _as_dict(v) for k, v in _as_dict(ev.get("counts")).items()}
    ev["recent"] = [x for x in _as_list(ev.get("recent")) if isinstance(x, dict)]
    sec = r["security"] = _as_dict(r.get("security"))
    sec["items"] = [x for x in _as_list(sec.get("items")) if isinstance(x, dict)]
    for x in sec["items"]:   # Windows agent 2.1.20: a burst of audit policy changes Group Policy made, as one line
        if "gp" in x or "subcats" in x or "count" in x:
            x["gp"] = x.get("gp") is True and x.get("id") == 4719
            try:
                x["count"] = max(0, min(int(x.get("count") or 0), 100000))
            except (TypeError, ValueError):
                x["count"] = 0
            x["subcats"] = [str(v)[:80] for v in _as_list(x.get("subcats")) if isinstance(v, str)][:8]
    if "admins" in sec:  # absent from older agents, so the UI can say an update is needed
        sec["admins"] = [{k: (x.get(k) if k in ("disabled", "builtin") else str(x.get(k) or "")[:200])
                          for k in ("account", "name", "domain", "type", "source", "sid", "disabled", "builtin")}
                         | {"via": [str(v)[:60] for v in _as_list(x.get("via"))][:6]}
                         for x in _as_list(sec.get("admins")) if isinstance(x, dict) and (x.get("account") or x.get("sid"))][:200]
    fl = sec["failed_logons"] = _as_dict(sec.get("failed_logons"))
    fl["top"] = [{k: (str(x.get(k) or "")[:160] if k != "count" else x.get("count")) for k in
                  ("account", "source", "count", "reason", "type", "via", "machine", "asked_by")} for x in _as_list(fl.get("top")) if isinstance(x, dict)][:10]
    try:
        fl["count"] = int(fl.get("count") or 0)
    except (TypeError, ValueError):
        fl["count"] = 0
    if "secrets" in r:
        r["secrets"] = clean_secret_status(r["secrets"])
    if "service" in r:  # Windows agent 1.0.72+: how its agent service is doing (agentlive.py)
        g = _as_dict(r["service"])
        r["service"] = {"on": g.get("on") is True, "running": g.get("running") is True,
                        "version": str(g.get("version") or "")[:20], "error": str(g.get("error") or "")[:300]}
        n = g.get("restarts_24h")   # Windows 1.0.82: times it stopped when it shouldn't have, in the last day
        if isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= 10000:
            r["service"]["restarts_24h"] = n
        n = g.get("restarts")       # Linux 1.0.32: systemd's restarts of it since it was last started
        if isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= 100000:
            r["service"]["restarts"] = n
        st = str(g.get("state") or "")   # Windows 1.0.96: Windows' own state for it (Running, StopPending, ...)
        if re.fullmatch(r"[A-Za-z]{1,20}", st):
            r["service"]["state"] = st
        k = _as_dict(g.get("stuck"))     # Windows 1.0.96: it was stuck stopping and the agent ended it, in the last day
        if k.get("at"):
            r["service"]["stuck"] = {"at": str(k.get("at"))[:40], "note": str(k.get("note") or "")[:200]}
        a = _as_dict(g.get("asr"))  # Windows 1.0.82: Defender's attack surface reduction blocked it
        if a.get("at"):
            r["service"]["asr"] = {"at": str(a.get("at"))[:30], "rule": str(a.get("rule") or "")[:60].lower(),
                                   "path": str(a.get("path") or "")[:200]}
    c = r["checks"] = _as_dict(r.get("checks"))
    if "iis" in c:
        iis = c["iis"] = _as_dict(c["iis"])
        for k in ("app_pools", "sites"):
            iis[k] = [x for x in _as_list(iis.get(k)) if isinstance(x, dict)]
            for x in iis[k]:
                x["protocols"] = _as_list(x.get("protocols"))
    if "machine_keys" in c:
        mk = _as_dict(c["machine_keys"])
        c["machine_keys"] = {"files": int(mk.get("files") or 0) if isinstance(mk.get("files"), (int, float)) else 0,
                             "list": str(mk.get("list") or "")[:40],
                             "keys": [{"file": str(k.get("file") or "")[:300], "site": str(k.get("site") or "")[:120],
                                       "keys": str(k.get("keys") or "")[:30], "since": str(k.get("since") or "")[:25],
                                       "disclosed": k.get("disclosed") if isinstance(k.get("disclosed"), bool) else None}
                                      for k in _as_list(mk.get("keys")) if isinstance(k, dict) and k.get("file")][:50],
                             # files the agent couldn't read (1.0.84): listed, so a folder SYSTEM may not look in shows
                             "unreadable": [{"file": str(k.get("file") or "")[:300], "site": str(k.get("site") or "")[:120],
                                             "error": str(k.get("error") or "")[:160]}
                                            for k in _as_list(mk.get("unreadable")) if isinstance(k, dict) and k.get("file")][:10],
                             # folders on other servers it couldn't read (1.0.85): only counted
                             "remote_unchecked": min(999, int(mk.get("remote_unchecked") or 0)) if isinstance(mk.get("remote_unchecked"), (int, float)) else 0}
    if "ad" in c:
        ad = c["ad"] = _as_dict(c["ad"])
        ad["replication"] = [x for x in _as_list(ad.get("replication")) if isinstance(x, dict)]
    for k in ("dhcp", "hyperv", "printers"):
        if k in c:
            c[k] = [x for x in _as_list(c[k]) if isinstance(x, dict)]
    if "defender" in c:
        d = c["defender"] = _as_dict(c["defender"])
        d["detections"] = [x for x in _as_list(d.get("detections")) if isinstance(x, dict)]
        for k in ("quick_scan_end", "full_scan_end"):  # agent 1.0.52+
            d[k] = str(d[k])[:30] if isinstance(d.get(k), str) and d[k] else None
        d["signature_updated"] = str(d["signature_updated"])[:30] if isinstance(d.get("signature_updated"), str) and d["signature_updated"] else None  # 1.0.57+
        d["signature_version"] = str(d.get("signature_version") or "")[:40] or None
        age = d.get("signature_age_days")
        d["signature_age_days"] = int(age) if isinstance(age, (int, float)) and not isinstance(age, bool) else None
    if "firewall" in c:  # the pfSense / OPNsense agent
        c["firewall"] = clean_firewall(c["firewall"])
    if "temps" in c:
        t = _as_dict(c["temps"])
        c["temps"] = {"sensors": [{"name": str(x.get("name") or "")[:60], "celsius": _num(x.get("celsius"), None)}
                                  for x in _as_list(t.get("sensors")) if isinstance(x, dict)][:16], "virtual": t.get("virtual") is True}
    if "proxmox" in c:  # Linux agent 1.0.24+ on a Proxmox VE host
        c["proxmox"] = clean_proxmox(c["proxmox"])
    if "pbs" in c:
        c["pbs"] = clean_pbs(c["pbs"])
    if "sfc" in c:  # Windows agent 1.0.59+: the weekly read-only system file check
        c["sfc"] = clean_sfc(c["sfc"])
    if "rds" in c:
        c["rds"] = _as_dict(c["rds"])
    if "laps" in c:
        c["laps"] = {k: (v if isinstance(v, (bool, int, float)) or v is None else str(v)[:300]) for k, v in _as_dict(c["laps"]).items()}
    if "bitlocker" in c:
        bl = _as_dict(c["bitlocker"])
        c["bitlocker"] = {"volumes": [
            {"drive": str(v.get("drive") or "")[:3].upper(), "kind": "os" if v.get("kind") == "os" else "data",
             "protection": str(v.get("protection") or "unknown")[:10], "status": str(v.get("status") or "unknown")[:20],
             "percent": v.get("percent") if isinstance(v.get("percent"), (int, float)) else None,
             "method": str(v.get("method") or "")[:40], "protectors": [str(x)[:40] for x in _as_list(v.get("protectors"))][:12],
             # the recovery passwords' IDs (Windows agent 2.1.18), never the passwords: matched against AD's
             "rp_ids": [str(x).lower() for x in _as_list(v.get("rp_ids")) if GUID_RE.fullmatch(str(x))][:8],
             "locked": v.get("locked") if isinstance(v.get("locked"), bool) else None}
            for v in _as_list(bl.get("volumes")) if isinstance(v, dict) and v.get("drive")][:26]}
        tpm = _as_dict(bl.get("tpm"))
        if tpm:
            c["bitlocker"]["tpm"] = {"present": tpm.get("present") if isinstance(tpm.get("present"), bool) else None,
                                     **{k: tpm.get(k) if isinstance(tpm.get(k), bool) else None for k in ("enabled", "activated")},
                                     **{k: str(tpm.get(k) or "")[:20] for k in ("version", "maker")}}
    if "nics" in c:
        def n(v):
            return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None
        c["nics"] = {"adapters": [
            {"name": str(a.get("name") or "")[:80], "desc": str(a.get("desc") or "")[:120],
             "status": a.get("status") if a.get("status") in NIC_STATUS else "down",
             "speed_mbps": n(a.get("speed_mbps")) or 0, "mac": str(a.get("mac") or "")[:40], "virtual": a.get("virtual") is True,
             "media": str(a.get("media") or "")[:40], "ips": [str(x)[:50] for x in _as_list(a.get("ips"))][:8],
             # Wake-on-LAN (Windows agent 2.1.16): the card's own setting, and whether Windows lets it wake the computer
             **({"wol": a["wol"]} if a.get("wol") in ("on", "off", "unsupported") else {}),
             **({"wake_armed": a["wake_armed"]} if isinstance(a.get("wake_armed"), bool) else {}),
             **{k: n(a.get(k)) for k in NIC_COUNTERS if n(a.get(k)) is not None}}
            for a in _as_list(_as_dict(c["nics"]).get("adapters")) if isinstance(a, dict) and a.get("name")][:40],
            **({"fast_startup": _as_dict(c["nics"])["fast_startup"]} if isinstance(_as_dict(c["nics"]).get("fast_startup"), bool) else {})}
    if "certs" in c:
        c["certs"] = {"certs": [
            {"thumbprint": str(x.get("thumbprint") or "").lower()[:40], "store": str(x.get("store") or "")[:30],
             **{k: str(x.get(k) or "")[:120] for k in ("subject", "issuer", "not_before", "not_after", "template")},
             "names": [str(n)[:120] for n in _as_list(x.get("names"))][:6], "self_signed": x.get("self_signed") is True,
             "used_by": [str(n)[:60] for n in _as_list(x.get("used_by"))][:4]}
            for x in _as_list(_as_dict(c["certs"]).get("certs")) if isinstance(x, dict) and x.get("thumbprint")][:60]}
    if "domain" in c:
        dm = _as_dict(c["domain"])
        acct = lambda a: {"name": str(a.get("name") or "")[:64], "kind": str(a.get("kind") or "user")[:10], "enabled": a.get("enabled") is not False,  # noqa: E731
                          "last_logon": str(a.get("last_logon") or "")[:25], "pwd_set": str(a.get("pwd_set") or "")[:25]}
        lst = lambda k, n=200: [acct(a) for a in _as_list(dm.get(k)) if isinstance(a, dict) and a.get("name")][:n]  # noqa: E731
        c["domain"] = {"domain": str(dm.get("domain") or "")[:120], "checked": str(dm.get("checked") or "")[:25],
                       "krbtgt_pwd_set": str(dm.get("krbtgt_pwd_set") or "")[:25],
                       "sso_pwd_set": str(dm.get("sso_pwd_set") or "")[:25],
                       "groups": [{"name": str(g.get("name") or "")[:64], "members": [acct(a) for a in _as_list(g.get("members")) if isinstance(a, dict) and a.get("name")][:100]}
                                  for g in _as_list(dm.get("groups")) if isinstance(g, dict) and g.get("name")][:12],
                       **{k: lst(k) for k in ("never_expires", "no_password", "stale_users", "stale_computers")},
                       # BitLocker recovery keys in AD (Windows agent 2.1.18): the computer and ID of each, never the key
                       **({"bitlocker_keys": [{"c": str(k.get("c") or "")[:64].lower(), "id": str(k.get("id")).lower(), "at": str(k.get("at") or "")[:25]}
                                              for k in _as_list(dm.get("bitlocker_keys")) if isinstance(k, dict) and GUID_RE.fullmatch(str(k.get("id") or ""))
                                              and k.get("c")][:20000]} if "bitlocker_keys" in dm else {})}
    if "exchange" in c:
        x = _as_dict(c["exchange"])
        num = lambda v: int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None  # noqa: E731
        c["exchange"] = {
            "queues": {k: num(v) for k, v in _as_dict(x.get("queues")).items() if k in ("delivery", "submission", "poison", "unreachable", "retry")},
            "queues_error": str(x.get("queues_error") or "")[:160],
            "components": [{"name": str(m.get("name") or "")[:60], "active": m.get("active") is not False, "by": [str(b)[:30] for b in _as_list(m.get("by"))][:6]}
                           for m in _as_list(x.get("components")) if isinstance(m, dict) and m.get("name")][:60],
            "back_pressure": [{"id": num(e.get("id")) or 0, "time": str(e.get("time") or "")[:25], "message": str(e.get("message") or "")[:300]}
                              for e in _as_list(x.get("back_pressure")) if isinstance(e, dict)][:10],
            "databases": [{**{k: str(d.get(k) or "")[:200] for k in ("name", "status", "index", "message")}, "active": d.get("active") is True,
                           "copy_queue": num(d.get("copy_queue")), "replay_queue": num(d.get("replay_queue")),
                           "pref": num(d.get("pref")), "active_on": str(d.get("active_on") or "")[:63]}
                          for d in _as_list(x.get("databases")) if isinstance(d, dict) and d.get("name")][:50] if "databases" in x else None,
            "databases_error": str(x.get("databases_error") or "")[:200], "databases_checked": str(x.get("databases_checked") or "")[:25],
            "cluster_owner": str(x.get("cluster_owner") or "")[:63]}
    if "gpo" in c:
        g = _as_dict(c["gpo"])
        c["gpo"] = {"last_success": str(g.get("last_success") or "")[:25], "last_computer_success": str(g.get("last_computer_success") or "")[:25],
                    "failures_24h": g.get("failures_24h") if isinstance(g.get("failures_24h"), int) else 0,
                    "failures": [{"id": f.get("id") if isinstance(f.get("id"), int) else 0, "time": str(f.get("time") or "")[:25],
                                  "message": str(f.get("message") or "")[:300]} for f in _as_list(g.get("failures")) if isinstance(f, dict)][:10]}
    if "gpo_changes" in c:   # Group Policy changes on a domain controller (agent 2.1.14)
        g = _as_dict(c["gpo_changes"])
        c["gpo_changes"] = {"audit": g.get("audit") if isinstance(g.get("audit"), bool) else None,
                            "items": [{"time": str(i.get("time") or "")[:25], "id": i.get("id") if isinstance(i.get("id"), int) else 0,
                                       "what": str(i.get("what") or "")[:30], "gpo": str(i.get("gpo") or "")[:300],
                                       "guid": str(i.get("guid") or "")[:40], "target": str(i.get("target") or "")[:300],
                                       "by": str(i.get("by") or "")[:120]}
                                      for i in _as_list(g.get("items")) if isinstance(i, dict) and i.get("what")][:60]}
    if "sysvol" in c:
        v = _as_dict(c["sysvol"])
        c["sysvol"] = {"state": v.get("state") if isinstance(v.get("state"), int) else None,
                       "frs_migration": v.get("frs_migration") if isinstance(v.get("frs_migration"), int) else None,
                       "frs_running": v.get("frs_running") is True, "wmi_error": str(v.get("wmi_error") or "")[:160],
                       "events": [{"id": e.get("id") if isinstance(e.get("id"), int) else 0, **{k: str(e.get(k) or "")[:240] for k in ("time", "partner", "message")}}
                                  for e in _as_list(v.get("events")) if isinstance(e, dict)][:40]}
    if "time" in c:
        v = _as_dict(c["time"])
        off = v.get("offset_s")
        c["time"] = {"role": v.get("role") if v.get("role") in ("member", "dc", "pdc") else "member",
                     "offset_s": float(off) if isinstance(off, (int, float)) and not isinstance(off, bool) and abs(off) < 1e9 else None,
                     **{k: str(v.get(k) or "")[:160] for k in ("target", "error", "source", "type")}}
    if "dfsr" in c:
        v = _as_dict(c["dfsr"])
        c["dfsr"] = {"folders": [{"name": str(f.get("name") or "")[:120], "group": str(f.get("group") or "")[:120],
                                  "state": f.get("state") if isinstance(f.get("state"), int) else None}
                                 for f in _as_list(v.get("folders")) if isinstance(f, dict)][:100],
                     "service": str(v.get("service") or "")[:20], "wmi_error": str(v.get("wmi_error") or "")[:160],
                     "events": [{"id": e.get("id") if isinstance(e.get("id"), int) else 0,
                                 **{k: str(e.get(k) or "")[:240] for k in ("time", "partner", "folder", "volume", "message")}}
                                for e in _as_list(v.get("events")) if isinstance(e, dict)][:40],
                     "errors": [{"id": e.get("id") if isinstance(e.get("id"), int) else 0,
                                 "level": e.get("level") if e.get("level") in (1, 2, 3) else 2,
                                 "count": e.get("count") if isinstance(e.get("count"), int) else 1,
                                 **{k: str(e.get(k) or "")[:240] for k in ("time", "folder", "message")}}
                                for e in _as_list(v.get("errors")) if isinstance(e, dict)][:20]}
    if "sql" in c:
        insts = []
        for i in _as_list(_as_dict(c["sql"]).get("instances"))[:8]:
            if not isinstance(i, dict) or not i.get("instance"):
                continue
            dbs = [{**{k: str(d.get(k) or "")[:128] for k in ("name", "state", "recovery", "log_wait", "created", "last_full", "last_diff", "last_log")},
                    **{k: d.get(k) is True for k in ("read_only", "snapshot", "system", "ag")},
                    "ag_preferred": d.get("ag_preferred") if isinstance(d.get("ag_preferred"), bool) else None,
                    **{k: float(d[k]) if isinstance(d.get(k), (int, float)) and not isinstance(d.get(k), bool) else None for k in ("log_mb", "log_used_pct")}}
                   for d in _as_list(i.get("databases")) if isinstance(d, dict) and d.get("name")][:100]
            jobs = [{**{k: str(j.get(k) or "")[:300] for k in ("name", "outcome", "last_run", "message")}, "enabled": j.get("enabled") is True}
                    for j in _as_list(i.get("jobs")) if isinstance(j, dict) and j.get("name")][:60]
            insts.append({**{k: str(i.get(k) or "")[:200] for k in ("instance", "version", "edition", "level", "login", "connect_error")},
                          "databases": dbs, "jobs": jobs if "jobs" in i else None, "backups_read": i.get("backups_read") is True,
                          "internal": i.get("internal") is True or str(i.get("instance") or "").upper().startswith("MICROSOFT##"),
                          "denied": [str(x)[:20] for x in _as_list(i.get("denied"))][:6], "errors": [str(x)[:220] for x in _as_list(i.get("errors"))][:6]})
        c["sql"] = {"instances": insts}
    if "cyberpanel" in c:   # Linux agent 2.0.1: CyberPanel's version (GitHub issue #28)
        c["cyberpanel"] = cplib.clean(c["cyberpanel"])
        if not c["cyberpanel"]:
            del c["cyberpanel"]
    if "rdweb" in c:      # Windows agent 1.0.108: the Remote Desktop web client's versions
        c["rdweb"] = rdweblib.clean(c["rdweb"])
        if not c["rdweb"]:
            del c["rdweb"]
    if "browsers" in c:   # Windows agent 1.0.86: can Chrome and Edge update themselves
        def _int(v):
            return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
        c["browsers"] = [{"name": str(b.get("name") or "")[:40], "version": str(b.get("version") or "")[:40],
                          "staged": str(b.get("staged") or "")[:40], "running": b.get("running") is True,
                          "policy": _int(b.get("policy")), "policy_from": str(b.get("policy_from") or "")[:10],
                          "check_minutes": _int(b.get("check_minutes")),
                          "tasks": [{"name": str(t.get("name") or "")[:120], "state": str(t.get("state") or "")[:20],
                                     "last_run": str(t.get("last_run") or "")[:25], "result": _int(t.get("result"))}
                                    for t in _as_list(b.get("tasks")) if isinstance(t, dict) and t.get("name")][:6],
                          "services": [{"name": str(v.get("name") or "")[:80], "start": str(v.get("start") or "")[:20]}
                                       for v in _as_list(b.get("services")) if isinstance(v, dict) and v.get("name")][:6]}
                         for b in _as_list(c["browsers"]) if isinstance(b, dict) and b.get("name")][:4]
    if "tasks" in c:
        tk = _as_dict(c["tasks"])
        c["tasks"] = {"total": tk.get("total") if isinstance(tk.get("total"), int) else None, "tasks": [
            {**{k: str(x.get(k) or "")[:120] for k in ("name", "path", "state", "last_run", "next_run", "run_as", "action", "author")},
             "result": x.get("result") if isinstance(x.get("result"), int) and not isinstance(x.get("result"), bool) else None,
             "missed": x.get("missed") if isinstance(x.get("missed"), int) and not isinstance(x.get("missed"), bool) else None,
             "triggers": [str(t)[:20] for t in _as_list(x.get("triggers"))][:8]}
            for x in _as_list(tk.get("tasks")) if isinstance(x, dict) and x.get("name")][:80]}
    if "backups" in c:
        b = c["backups"] = _as_dict(c["backups"])
        b["jobs"] = [j for j in _as_list(b.get("jobs")) if isinstance(j, dict) and j.get("name")]
        for j in b["jobs"]:
            j["runs"] = [str(x) for x in _as_list(j.get("runs")) if x][-12:]
            j["issue"] = _veeam_issue(j.get("issue")) if j.get("result") in ("Warning", "Failed") else None
            f = j.get("fails")   # Windows agent 1.0.81+: failed runs in a row, since the last that didn't fail
            j["fails"] = f if isinstance(f, int) and not isinstance(f, bool) and 0 <= f <= 99 else 0
        w = _as_dict(b.get("windows"))   # Veeam backup windows (Windows agent 1.0.70+): each VM's, and jobs running now
        if w or "windows" in b:
            b["windows"] = {"windows": [{**{k: str(x.get(k) or "")[:100] for k in ("vm", "job")}, **{k: str(x.get(k) or "")[:30] for k in ("start", "end", "state")}}
                                        for x in _as_list(w.get("windows")) if isinstance(x, dict) and x.get("vm") and _ts(x.get("end"))][-400:],
                            "running": [{"job": str(x.get("job") or "")[:100], "start": str(x.get("start") or "")[:30]}
                                        for x in _as_list(w.get("running")) if isinstance(x, dict) and _ts(x.get("start"))][:40]}
    if "storage" in c:
        st = c["storage"] = _as_dict(c["storage"])
        for k in ("physical", "virtual", "volumes", "dyn_disks", "drives"):
            st[k] = [x for x in _as_list(st.get(k)) if isinstance(x, dict)]
        st["warnings"] = [str(x)[:300] for x in _as_list(st.get("warnings")) if x][:20]
        st["hardware"] = [x for x in _as_list(st.get("hardware")) if isinstance(x, dict)]
    if "containers" in c:
        c["containers"] = [x for x in _as_list(c["containers"]) if isinstance(x, dict)]
    if "macsec" in c:   # the Mac agent's security basics (1.143): each on, off or unknown
        ms = _as_dict(c["macsec"])
        c["macsec"] = {k: (ms.get(k) if isinstance(ms.get(k), bool) else None) for k in MACSEC}
    if "featureupd" in c:   # Windows agent 2.1.22: feature update readiness (PCs only)
        c["featureupd"] = clean_feature_update(c["featureupd"])
    if "immich" in c:
        im = c["immich"] = _as_dict(c["immich"])
        im["queues"] = [x for x in _as_list(im.get("queues")) if isinstance(x, dict)]
    r["os_family"] = "linux" if r.get("os_family") == "linux" else "windows"
    r["agent_kind"] = "sh" if r.get("agent_kind") == "sh" else None
    cc = r.get("cpu_cores")  # router agent 1.0.2+: for its load
    r["cpu_cores"] = cc if isinstance(cc, int) and not isinstance(cc, bool) and 0 < cc <= 1024 else None
    if "wan" in c:
        c["wan"] = {"interfaces": [{"name": str(i.get("name") or "")[:40], "proto": str(i.get("proto") or "")[:20],
                                    "up": i.get("up") is True, "autostart": i.get("autostart") is not False,
                                    "uptime_s": i.get("uptime_s") if isinstance(i.get("uptime_s"), int) else None,
                                    **{k: str(i.get(k) or "")[:80] for k in ("device", "ipv4", "ipv6", "gateway", "error")},
                                    "dns": [str(d)[:60] for d in _as_list(i.get("dns"))][:4]}
                                   for i in _as_list(_as_dict(c["wan"]).get("interfaces")) if isinstance(i, dict)][:10]}
    t = {}
    for k, v in _as_dict(r.get("timings")).items():
        try:
            t[str(k)[:40]] = int(v)
        except (TypeError, ValueError):
            pass
    r["timings"] = t
    for k in ("run_ms", "cpu_ms", "peak_mem_mb"):
        try:
            r[k] = int(r[k]) if r.get(k) is not None else None
        except (TypeError, ValueError):
            r[k] = None
    return r


# --------------------------------------------------------------------------
# Ignore list
# --------------------------------------------------------------------------
class Ignore:
    """`agent_ignore` entries: a service name, or kind:value for other things.

    service:Name (or just Name), event:10016, apppool:Name, site:Name,
    disk:D:, dhcp:10.0.5.0, printer:Name, vm:Name
    """

    def __init__(self, entries):
        self.items: dict[str, set[str]] = {}
        self.wild: dict[str, list] = {}   # entries with * in them: "service:GoogleUpdaterService*" takes in every version
        for e in entries or []:
            e = str(e).strip()
            if not e:
                continue
            kind, _, value = e.partition(":") if ":" in e else ("service", "", e)
            kind = kind.lower()
            if kind not in IGNORE_KINDS:
                kind, value = "service", e
            v = value.strip().lower().rstrip(":")
            self.items.setdefault(kind, set()).add(v)
            if "*" in v and kind != "secret":  # (a secret's folder ignore has its own rule: Ignore.secret)
                self.wild.setdefault(kind, []).append(re.compile(re.escape(v).replace(r"\*", ".*")))

    def has(self, kind: str, value) -> bool:
        v = str(value).strip().lower().rstrip(":")
        return v in self.items.get(kind, set()) or any(rx.fullmatch(v) for rx in self.wild.get(kind, ()))

    def secret(self, f: dict) -> bool:
        """A password-scan finding that's ignored: on its own (file, rule and setting), or because its folder is
        ("D:\\Logs\\*": everything in that folder and the ones below it, so a new daily log file stays quiet too)."""
        if self.has("secret", secret_key(f)):
            return True
        path = str(f.get("path") or "").lower().replace("\\", "/")
        return any(folder_rx(v).match(path) for v in self.items.get("secret", ()) if folder_ignore(v))


# --------------------------------------------------------------------------
# Security filters: expected, low-risk security events that shouldn't alert
# --------------------------------------------------------------------------
SEC_FILTER_FIELDS = ("account", "group", "by")
LOGON_FILTER_FIELDS = ("account", "source", "reason", "process")  # a failed-logon filter ("kind": "logon"); process: 1.141


def logon_process(t: dict) -> str:
    """The program that asked for a failed logon (MSExchangeMailboxAssistants.exe), from the end of the group's "via"
    (the agent sends "Kerberos, MSExchangeMailboxAssistants.exe"): what a filter's process matches (owner, 23 Dec)."""
    if t.get("process"):
        return str(t["process"])
    last = str(t.get("via") or "").split(",")[-1].strip()
    return last if last.lower().endswith(".exe") else ""


def _pretty_account(value) -> str:
    """A directory DN ("CN=Sam Smith,OU=...") shown as its name; anything else as it is."""
    v = str(value or "").strip()
    m = re.match(r"^CN=((?:[^,\\]|\\.)+)", v, re.I)
    return m.group(1).replace("\\", "") if m else v


def _wild(pattern: str) -> "re.Pattern":
    """A filter pattern as a regex: * is any run of characters, ? any one; the rest is literal.
    Matching ignores case and has to cover the whole value."""
    out = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile(out + r"\Z", re.I | re.S)


def clean_sec_filter(raw) -> dict:
    """Validate one security filter from the dashboard.

    {"events": [4732], "account": "*\\LAPSAdmin", "group": "Builtin\\Administrators", "by": "SYSTEM*", "note": "..."}
    Every part that's given has to match. An empty events list means any event; an empty pattern
    means anything. A filter with nothing in it, or only wildcards, is refused."""
    raw = raw if isinstance(raw, dict) else {}
    if raw.get("kind") == "logon":
        return _clean_logon_filter(raw)
    events = []
    for e in raw.get("events") or []:
        try:
            e = int(e)
        except (TypeError, ValueError):
            raise ValueError("event IDs must be numbers") from None
        if not 1 <= e <= 65535:
            raise ValueError("event IDs must be between 1 and 65535")
        if e not in events:
            events.append(e)
    if len(events) > 20:
        raise ValueError("a filter can name up to 20 events")
    out = {"events": sorted(events)}
    for k in SEC_FILTER_FIELDS:
        v = str(raw.get(k) or "").strip()
        if len(v) > 128 or not v.isprintable():
            raise ValueError("patterns are up to 128 ordinary characters")
        out[k] = "" if not v.strip("*?") else v  # only wildcards = anything
    note = str(raw.get("note") or "").strip()
    if len(note) > 80 or not note.isprintable():
        raise ValueError("the note is up to 80 ordinary characters")
    out["note"] = note
    if not out["events"] and not any(out[k] for k in SEC_FILTER_FIELDS):
        raise ValueError("a filter needs an event type or an account, group or 'done by' to match")
    return out


def _clean_logon_filter(raw: dict) -> dict:
    """A failed-logon filter: {"kind": "logon", "account": "CONTOSO\\PC01", "source": "::1",
    "reason": "user name doesn't exist", "process": "app.exe", "note": "..."}. Each part given has to match."""
    out = {"kind": "logon"}
    for k in (*LOGON_FILTER_FIELDS, "note"):
        v = str(raw.get(k) or "").strip()
        if len(v) > (80 if k == "note" else 128) or not v.isprintable():
            raise ValueError("patterns are up to 128 ordinary characters, the note up to 80")
        out[k] = v if k == "note" or v.strip("*?") else ""
    if not any(out[k] for k in LOGON_FILTER_FIELDS):
        raise ValueError("a failed-logon filter needs an account, source, reason or process to match")
    return out


def logon_filter_matches(f: dict, t: dict) -> bool:
    if f.get("kind") != "logon":
        return False
    return all(_wild(f[k]).match((logon_process(t) if k == "process" else str(t.get(k) or "")).strip())
               for k in LOGON_FILTER_FIELDS if f.get(k))


def apply_logon_filters(entry: dict, filters: list, threshold: int) -> None:
    """Mark the failed-logon groups a filter covers, and take them off the count that's compared with
    the threshold. The agent sends the five busiest groups, so expected noise is always among them."""
    filtered = 0
    for t in entry.get("top") or []:
        if logon_process(t):
            t["process"] = logon_process(t)   # for the page: what a filter's process box starts with
        hit = next((f for f in filters or [] if logon_filter_matches(f, t)), None)
        if hit:
            t["filtered"], t["filter_id"] = hit.get("note") or "filter", hit.get("id") or ""
            filtered += int(t.get("count") or 0)
        else:
            t.pop("filtered", None)
            t.pop("filter_id", None)
    entry["filtered"] = min(filtered, int(entry.get("count") or 0))
    entry["alert"] = int(entry.get("count") or 0) - entry["filtered"] >= threshold


def sec_filter_matches(f: dict, item: dict) -> bool:
    if f.get("kind") == "logon":
        return False
    if f.get("events") and int(item.get("id") or 0) not in f["events"]:
        return False
    for k in SEC_FILTER_FIELDS:
        pat = f.get(k)
        if not pat:
            continue
        value = _pretty_account(item.get(k)) if k == "account" else str(item.get(k) or "")
        if not _wild(pat).match(value.strip()):
            return False
    return True


def priv_covered(item: dict, priv_level) -> bool:
    """An addition to a privileged group that the Privileged access check alerts on (1.146), so the Security check
    doesn't alert on it too: on unless Additions to privileged groups is off. Changes by SYSTEM aren't Privileged
    access's, so they stay the Security check's."""
    return (priv_level not in (None, "off") and int(item.get("id") or 0) in PRIV_EVENT_IDS and priv_group(item.get("group"))
            and not str(item.get("by") or "").startswith("SYSTEM"))


def gp_audit_burst(item: dict) -> bool:
    """A line standing for audit policy changes Group Policy made (4719 by the computer itself), from Windows agent
    2.1.20: these come at every refresh, one per subcategory, while two settings disagree."""
    return item.get("gp") is True and int(item.get("id") or 0) == 4719 and str(item.get("by") or "").startswith("SYSTEM")


def apply_sec_filters(items: list, filters: list, alert_ids: set, priv_level=None) -> None:
    """Decide which security events alert: those whose ID is in alert_ids, unless a filter matches.
    A filtered event stays in the list, marked with the filter that matched it. With priv_level (the Security
    check's own list), additions Privileged access alerts on are shown, marked, and left to it."""
    for item in items:
        hit = next((f for f in filters or [] if sec_filter_matches(f, item)), None)
        # Group Policy re-applying audit policy (Windows agent 2.1.20, one line per burst): listed, never an alert. A
        # change made by an account still alerts
        item["alert"] = int(item.get("id") or 0) in alert_ids and not hit and not gp_audit_burst(item)
        if item["alert"] and priv_covered(item, priv_level):
            item["alert"], item["covered"] = False, "Privileged access"
        else:
            item.pop("covered", None)
        if hit:
            item["filtered"] = hit.get("note") or "filter"
            item["filter_id"] = hit.get("id") or ""
        else:
            item.pop("filtered", None)
            item.pop("filter_id", None)


# Events a VM logs while its snapshot is taken or removed (a few seconds' freeze): the disk retrying or resetting, VSS and
# volume shadow copy warnings, the clock jumping, SQL Server freezing its writes, DFS-R losing its partners for a moment.
# In a backup window they're labelled and don't alert (backupwin.py).
SNAPSHOT_NOISE = [("disk", {153, 129}), ("storvsc", {129}), ("lsi_sas", {129}), ("vmscsi", {129}), ("pvscsi", {129}), ("vhdmp", {129}),
                  ("volsnap", None), ("vss", None), ("vmicvss", None), ("integration-vss", None), ("time-service", {50}), ("w32time", {50}),
                  ("mssql", {833, 3197, 3198}), ("sqlwriter", None), ("dfsr", {5002, 5008, 5014})]


def snapshot_noise(source, event_id) -> bool:
    src = str(source or "").lower()
    try:
        i = int(event_id or 0)
    except (TypeError, ValueError):
        return False
    return any(k in src and (ids is None or i in ids) for k, ids in SNAPSHOT_NOISE)


def backup_label(settings: dict, t) -> str | None:
    """Why the device was being backed up at time t (backupwin.py), from evaluate()'s settings, or None."""
    import backupwin
    b = (settings or {}).get("backup") or {}
    tt = _ts(t) if not isinstance(t, (int, float)) else t
    if not b.get("windows") or not tt:
        return None
    return backupwin.label_at(b["windows"], b.get("usual"), tt, b.get("now") or _now())


def dfsr_partner_of(e: dict) -> str:
    """The partner a DFS-R event or error is about: its partner field, else named in its message ("...communicate with
    partner SRV02 for replication group...")."""
    p = str(e.get("partner") or "").strip()
    if not p:
        m = re.search(r"(?i)\bpartner\s+([A-Za-z0-9][\w.-]*?)[.,]?(?:\s|$)", str(e.get("message") or ""))
        p = m.group(1) if m else ""
    return p


def dfsr_partners(report: dict) -> set[str]:
    """Every partner the DFS-R and SYSVOL checks name, for their backup windows."""
    out = set()
    for k in ("dfsr", "sysvol"):
        v = ((report or {}).get("checks") or {}).get(k)
        if isinstance(v, dict):
            for e in list(v.get("events") or []) + list(v.get("errors") or []):
                p = dfsr_partner_of(e) if isinstance(e, dict) else ""
                if p:
                    out.add(p)
    return out


def dfsr_quiet(settings: dict | None):
    """quiet(e) -> why a DFS-R partner event or error is expected, or None: it happened while this server or the partner it
    names was being backed up (owner, 2 Jan: "the partner is being backed up"). From evaluate()'s settings."""
    import backupwin
    b = (settings or {}).get("backup") or {}
    parts = b.get("partners") or {}
    if not b.get("windows") and not parts:
        return None
    now = b.get("now") or _now()

    def quiet(e):
        t = _ts(e.get("time"))
        if not t:
            return None
        own = backupwin.label_at(b["windows"], b.get("usual"), t, now) if b.get("windows") else None
        if own:
            return own
        pw = parts.get(backupwin.short(dfsr_partner_of(e)))
        if pw and pw.get("windows"):
            lab = backupwin.label_at(pw["windows"], pw.get("usual"), t, now)
            return f"{dfsr_partner_of(e)} being backed up ({lab})" if lab else None
        return None
    return quiet


def backup_checkpoints_left(vms: list, settings: dict, now: float) -> list[str]:
    """Hyper-V VMs with a backup's checkpoint (a "Recovery" one, or named after Veeam or a backup) still there after
    the backup finished: it should have been merged away, and left alone it grows until the disk fills. Only for VMs
    Veeam backs up (backupwin.py), once their backup has ended. Replicas keep their restore points as checkpoints on
    purpose, so they're left alone, and so is any VM Rollcall has no backup windows for."""
    import backupwin
    out = []
    vmb = ((settings or {}).get("backup") or {}).get("vms") or {}
    for v in vms:
        if not v.get("checkpoints") or not v.get("oldest_checkpoint"):
            continue
        names = " ".join(v.get("checkpoint_names") or [])
        if re.search(r"(?i)replica", f"{v.get('name')} {names}") or str(v.get("replication") or "").strip() not in ("", "NotApplicable"):
            continue   # a replica: its restore points are checkpoints by design
        if "recovery" not in str(v.get("checkpoint_type") or "").lower() and not re.search(r"(?i)veeam|backup", names):
            continue
        made = _ts(v.get("oldest_checkpoint")) or now
        b = vmb.get(backupwin.vm_key(v.get("name")))
        if b and b.get("windows"):
            if backupwin.label_at(b["windows"], None, now, now):
                continue   # being backed up now
            last = next((w for w in reversed(b["windows"]) if w[1]), None)
            if not last or made > last[1] or now - made < 3600:
                continue   # made after its last backup (something else), or too new to say
            out.append(f"{v['name']}: the checkpoint from its backup is still there"
                       + (f" ({last[2]} finished {time.strftime('%d %b %H:%M', time.localtime(last[1]))})" if last[2] else ""))
    return out


def _watch_match(entries, source: str, event_id: int) -> bool:
    src = (source or "").lower()
    for e in entries or []:
        e = str(e).strip()
        if ":" in e:
            s, _, i = e.rpartition(":")
            if i.strip().isdigit() and int(i) == event_id and s.strip().lower() in src:
                return True
        elif e.isdigit() and int(e) == event_id:
            return True
    return False


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------
NIC_STATUS = ("up", "down", "disabled", "notpresent")
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def bitlocker_key_state(bl: dict, host: str, ad: dict | None, domain_joined: bool) -> tuple[str, str] | None:
    """Is each BitLocker-protected drive's current recovery password in AD? (1.146) bl: the device's BitLocker report;
    ad: {computer: {id: when}} from a domain controller's agent, or None before one has reported. None: nothing to say
    (not in a domain, no protected drive, or no domain controller's list yet)."""
    if not domain_joined or ad is None or not bl:
        return None
    vols = [v for v in bl.get("volumes") or [] if v.get("status") not in ("decrypted", "unknown")]
    if not vols:
        return None
    mine = ad.get(str(host or "").split(".")[0].lower()) or {}
    bad, good = [], []
    for v in vols:
        d = v["drive"].rstrip(":") + ":"
        ids = v.get("rp_ids") or []
        if not ids:
            bad.append(f"{d} has no recovery password to back up")
        elif any(i in mine for i in ids):
            good.append(d)
        elif mine:
            bad.append(f"{d}'s current recovery key isn't in AD (only an older one)")
        else:
            bad.append(f"{d}'s recovery key isn't in AD")
    if bad:
        return WARN, "; ".join(bad) + ". Back up BitLocker key to AD sends it"
    return OK, f"Recovery key{'s' if len(good) > 1 else ''} for {', '.join(good)} in AD"
NIC_COUNTERS = ("rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_drops", "tx_drops")


def nic_key(name: str) -> str:
    return str(name or "").strip().lower()[:80]


def nic_state(nics: dict, watch: dict) -> tuple[str, str, list] | None:
    """Ticked network adapters: red when disconnected or gone, amber when disabled or the link
    is slower than it was when ticked (e.g. 1 Gb/s down to 100 Mb/s). Unticked ones never alert."""
    if not watch:
        return None
    have = {nic_key(a["name"]): a for a in nics.get("adapters") or []}
    crit, warn = [], []
    for k, w in watch.items():
        a, nm = have.get(k), (w or {}).get("name") or k
        if not a or a["status"] == "notpresent":
            crit.append(f"{nm} missing")
        elif a["status"] == "down":
            crit.append(f"{nm} disconnected")
        elif a["status"] == "disabled":
            warn.append(f"{nm} disabled")
        elif (w or {}).get("speed") and a.get("speed_mbps") and a["speed_mbps"] < w["speed"]:
            warn.append(f"{nm} at {fmt_speed(a['speed_mbps'])} (was {fmt_speed(w['speed'])})")
    if crit:
        return CRIT, ", ".join(crit + warn), crit
    if warn:
        return WARN, ", ".join(warn), warn
    n = len(watch)
    return OK, f"{n} watched adapter{'s' if n != 1 else ''} up", []

# --------------------------------------------------------------------------
# Password exposure scan. The agents never send passwords: only where each one is
# (file, line, setting name, how many characters). Rollcall keeps only those fields.
# --------------------------------------------------------------------------
SECRET_RULES = {
    "cpassword": "Group Policy password (cpassword), readable by any domain user",
    "unattend": "Password in a Windows setup answer file",
    "securestring": "Password in a script (ConvertTo-SecureString -AsPlainText)",
    "param": "Password given on a command line",
    "netuse": "Password in a net use command",
    "netuser": "Password in a net user command",
    "url": "User name and password in a web address",
    "cmdline": "Password in a command (mysql, sshpass, curl)",
    "aws": "AWS access key",
    "github": "GitHub token",
    "slack": "Slack token",
    "azurekey": "Azure storage or Service Bus key",
    "connstring": "Password in a database connection string",
    "appsetting": "Password in an application setting",
    "xml": "Password in an XML setting",
    "keyvalue": "Password or secret in a setting",
    "notes": "Password written in a note or document",
    "savedlogin": "Saved password (.netrc or .pgpass)",
    "privkey": "Private key with no passphrase",
    "filename": "File name suggests it holds passwords",
    "sheet": "Spreadsheet with a password column",
    "autologon": "Automatic sign-in password in the registry",
}
SECRET_SCAN_MODES = ("off", "servers", "workstations", "all")
_SECRET_KEY_CHARS = re.compile(r"[^A-Za-z0-9_.\- ]")


def _int_or_none(v, hi):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= hi else None


def clean_secret_finding(f) -> dict | None:
    """One finding as Rollcall keeps it: only these five fields, whatever an agent sent."""
    if not isinstance(f, dict) or f.get("rule") not in SECRET_RULES or not str(f.get("path") or "").strip():
        return None
    return {"path": str(f["path"]).strip()[:400], "line": _int_or_none(f.get("line"), 10_000_000), "rule": f["rule"],
            "key": _SECRET_KEY_CHARS.sub("", str(f.get("key") or ""))[:40], "len": _int_or_none(f.get("len"), 100_000)}


def clean_secret_status(s) -> dict:
    s = _as_dict(s)
    if not s.get("on"):
        return {"on": False}
    out = {"on": True, "scanning": s.get("scanning") is True, "truncated": s.get("truncated") is True,
           "hash": str(s.get("hash") or "")[:64]}
    for k in ("pass_start", "done_at"):
        out[k] = str(s[k])[:30] if s.get(k) else None
    for k in ("files", "errors", "count"):
        out[k] = _int_or_none(s.get(k), 100_000_000) or 0
    return out


def all_versions(name: str) -> str | None:
    """For a name that ends in a version (GoogleUpdaterService159.0.8140.0, "Foo 2.1"), the ignore that takes in every
    version: GoogleUpdaterService*. None if it doesn't end in one."""
    m = re.match(r"^(.*?[A-Za-z_\-])[ _\-]?v?\d+(?:\.\d+)+$", str(name or "").strip())
    return m.group(1).rstrip(" _-") + "*" if m and len(m.group(1)) >= 3 else None


def folder_ignore(value: str) -> bool:
    """A password-scan ignore entry for a whole folder: its path ending in \\* or /* (one for a file has | in it)."""
    return "|" not in value and (value.endswith("\\*") or value.endswith("/*")) and len(value) > 2


def folder_rx(pattern: str) -> "re.Pattern":
    """A folder ignore as a pattern for file paths (lower case, / separators): "D:\\Logs\\*" is that folder and everything
    below it; * stands for any part of one folder's name; one that starts with "*\\" can be at any depth, so "*\\Logs\\*"
    is every folder called Logs, on any drive."""
    p = str(pattern).strip().lower().replace("\\", "/")
    p = p[:-2] if p.endswith("/*") else p.rstrip("/")
    anywhere = p.startswith("*/")
    if anywhere:
        p = p[2:]
    body = re.escape(p).replace(r"\*", "[^/]*")
    return re.compile(("(?:^|.*/)" if anywhere else "^") + body + "/")


def folder_entries(lines) -> list[str]:
    """The folders typed in Settings (secret_ignore_folders) as ignore entries for every device."""
    out = []
    for line in lines or []:
        v = str(line).strip()
        if len(v) < 2 or "|" in v:
            continue
        out.append("secret:" + (v if v.endswith(("\\*", "/*")) else v.rstrip("\\/") + ("/*" if "/" in v and "\\" not in v else "\\*")))
    return out


def secret_folder(path: str) -> str:
    """The ignore entry for the folder a file is in: D:\\Logs\\app-2026-11-27.txt -> D:\\Logs\\*."""
    p = str(path or "")
    i = max(p.rfind("\\"), p.rfind("/"))
    return p[:i + 1] + "*" if i > 0 else ""


def secret_key(f: dict) -> str:
    """What an Ignore button stores for a finding: the file, the rule and the setting (not the line, which moves)."""
    return f"{f.get('path') or ''}|{f.get('rule') or ''}|{f.get('key') or ''}"[:600]


def secrets_state(status: dict, findings: list, ign: "Ignore", ack_at: float = 0) -> tuple[str, str]:
    """Amber at most: a password in a file is worth fixing, not worth waking anyone for.
    ack_at: "Ignore all" was pressed then; findings first found by then don't count."""
    live = [f for f in findings if not ign.secret(f) and not (ack_at and (f.get("first") or 0) <= ack_at)]
    if live:
        files = sorted({f["path"] for f in live})
        names = ", ".join(re.split(r"[\\/]", p)[-1] for p in files[:3]) + (f" and {len(files) - 3} more" if len(files) > 3 else "")
        n = len(live)
        new = " new" if ack_at and any(not ign.secret(f) and (f.get("first") or 0) <= ack_at for f in findings) else ""
        return WARN, f"{n}{new} possible password{'s' if n != 1 else ''} in {len(files)} file{'s' if len(files) != 1 else ''}: {names}"
    if not status.get("done_at"):
        return OK, "First scan under way" if status.get("scanning") or not status.get("files") else "Scanning"
    ignored = len(findings)
    extra = f" ({ignored} ignored)" if ignored else ""
    return OK, f"None found in {status.get('files') or 0} files{extra}"


def fmt_speed(mbps: int) -> str:
    return f"{mbps / 1000:g} Gb/s" if mbps >= 1000 else f"{mbps} Mb/s"


def _num(v, default=0):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else default


def _rows(v, keys, n):
    """A list of dicts with only these keys (strings cut to 200), at most n."""
    out = []
    for x in _as_list(v)[:n]:
        if isinstance(x, dict):
            out.append({k: (str(x[k])[:200] if isinstance(x.get(k), str) else x.get(k)) for k in keys if k in x})
    return out


def _fw_ver(v) -> tuple:
    """"2.9.2-RELEASE" or "25.07" -> (2, 9, 2) / (25, 7): the numbers before anything else."""
    m = re.match(r"\s*(\d+(?:\.\d+)*)", str(v or ""))
    return tuple(int(x) for x in m.group(1).split(".")) if m else ()


def clean_firewall(raw) -> dict:
    d = _as_dict(raw)
    ip = d.get("ipsec") if isinstance(d.get("ipsec"), dict) else None
    st = d.get("states") if isinstance(d.get("states"), dict) else None
    up = d.get("update") if isinstance(d.get("update"), dict) else None
    if up and up.get("available") is True and _fw_ver(up.get("version")) and _fw_ver(up.get("version")) <= _fw_ver(d.get("version")):
        up = {**up, "available": False}   # already on it (owner, 24 Dec: the agent's daily check was from before the upgrade)
    return {"product": str(d.get("product") or "")[:20], "version": str(d.get("version") or "")[:40] or None,
            "gateways": _rows(d.get("gateways"), ("name", "monitor", "delay_ms", "stddev_ms", "loss_pct", "status", "substatus"), 32),
            "carp": _rows(d.get("carp"), ("interface", "state", "vhid"), 32),
            "openvpn": _rows(d.get("openvpn"), ("name", "kind", "state", "clients"), 32),
            "ipsec": {"configured": _num(ip.get("configured")), "mobile": _num(ip.get("mobile")), "up": _num(ip.get("up")),
                      "down": [str(x)[:60] for x in _as_list(ip.get("down")) if x][:20]} if ip else None,
            "states": {"current": _num(st.get("current")), "limit": _num(st.get("limit"))} if st else None,
            "update": {"checked": str(up.get("checked") or "")[:30] or None, "available": up.get("available") if isinstance(up.get("available"), bool) else None,
                       "version": str(up.get("version") or "")[:30] or None} if up else None}


GW_BAD = {"down": CRIT, "force_down": CRIT, "loss": WARN, "highloss": WARN, "delay": WARN, "highdelay": WARN}


def firewall_check(fw: dict, ign: "Ignore | None" = None) -> dict:
    """pfSense / OPNsense: a gateway down is red (after two reports); packet loss or high delay, an IPsec tunnel or
    OpenVPN client down, a CARP address in INIT, or the state table over 90% full are amber. An update waiting
    is said here, and is amber in its own check (firewall_update_check)."""
    crit, warn = [], []
    gws = [g for g in fw.get("gateways") or [] if not (ign and ign.has("wan", g.get("name")))]
    for g in gws:
        lv = GW_BAD.get(str(g.get("status") or "").lower())
        if lv:
            (crit if lv == CRIT else warn).append(f"gateway {g.get('name')} {g.get('status')}"
                                                  + (f" ({g['loss_pct']:g}% loss)" if _num(g.get("loss_pct")) else ""))
    for c in fw.get("carp") or []:
        if str(c.get("state") or "").upper() == "INIT":
            warn.append(f"CARP {c.get('interface')} vhid {c.get('vhid')} INIT")
    ip = fw.get("ipsec") or {}
    if ip.get("down"):
        warn.append("IPsec down: " + ", ".join(ip["down"][:5]))
    for o in fw.get("openvpn") or []:
        if o.get("kind") == "client" and str(o.get("state") or "").upper() not in ("CONNECTED", ""):
            warn.append(f"OpenVPN {o.get('name')} {o.get('state')}")
    st = fw.get("states") or {}
    if _num(st.get("limit")) and _num(st.get("current")) >= 0.9 * st["limit"]:
        warn.append(f"state table {100 * st['current'] / st['limit']:.0f}% full")
    if crit or warn:
        return _check("firewall", fw.get("product") or "Firewall", CRIT if crit else WARN, "; ".join(crit + warn), confirm=bool(crit))
    bits = [f"{len(gws)} gateway{'s' if len(gws) != 1 else ''} online" if gws else "no gateways monitored"]
    if ip.get("up"):
        bits.append(f"{ip['up']} IPsec up")
    m = [c for c in fw.get("carp") or [] if str(c.get("state") or "").upper() == "MASTER"]
    if fw.get("carp"):
        bits.append(f"CARP {'master' if len(m) == len(fw['carp']) else 'backup' if not m else 'mixed'}")
    up = fw.get("update") or {}
    if up.get("available"):
        bits.append(f"update {up.get('version') or ''} available".replace("  ", " "))
    return _check("firewall", fw.get("product") or "Firewall", OK, "; ".join(bits))


def firewall_update_check(fw: dict, ign: "Ignore | None" = None) -> dict | None:
    """pfSense's own update check (owner, 24 Dec): amber while a newer release waits, as Windows and Linux updates are;
    Ignore ("update" for the product) turns it off for this firewall."""
    up = fw.get("update") or {}
    product = fw.get("product") or "Firewall"
    if up.get("available") is None:
        return None
    if not up.get("available"):
        return _check("updates", "Updates", OK, f"{product} is up to date" + (f" ({fw['version']})" if fw.get("version") else ""))
    new = up.get("version") or "a newer release"
    level = OK if ign and ign.has("update", product) else WARN
    return _check("updates", "Updates", level, f"{product} {new} is available" + (f" (this firewall has {fw['version']})" if fw.get("version") else ""))


def temps_check(t: dict) -> dict | None:
    """Only when a sensor is hot: amber from 85 °C, red from 95 °C."""
    hot = [x for x in t.get("sensors") or [] if _num(x.get("celsius")) >= 85]
    if not hot:
        return None
    worst = max(x["celsius"] for x in hot)
    return _check("temps", "Temperature", CRIT if worst >= 95 else WARN, ", ".join(f"{x['name']} {x['celsius']:g} °C" for x in hot[:4]))


def clean_proxmox(raw) -> dict:
    d = _as_dict(raw)
    cl = d.get("cluster") if isinstance(d.get("cluster"), dict) else None
    return {"node": str(d.get("node") or "")[:80], "version": str(d.get("version") or "")[:40] or None,
            "cluster": {"name": str(cl.get("name") or "")[:80], "quorate": cl.get("quorate") is True, "votes": _num(cl.get("votes"))} if cl else None,
            "nodes": _rows(d.get("nodes"), ("name", "online", "local"), 64),
            "guests": _rows(d.get("guests"), ("vmid", "name", "kind", "node", "status", "uptime_s", "cpu_pct", "cpus", "mem_mb", "maxmem_mb", "ha"), 300),
            "storage": _rows(d.get("storage"), ("name", "type", "active", "enabled", "shared", "total", "used", "content"), 60),
            "zfs": _rows(d.get("zfs"), ("name", "health", "size", "alloc"), 20),
            "backup_schedules": _rows(d.get("backup_schedules"), ("id", "schedule", "enabled", "storage", "comment"), 40),
            "replication": _rows(d.get("replication"), ("id", "guest", "target", "last_sync", "fail_count", "error"), 100),
            "ha": _rows(d.get("ha"), ("sid", "state", "node", "status"), 100),
            "subscription": _rows([d.get("subscription")], ("status", "level"), 1)[0] if isinstance(d.get("subscription"), dict) else None,
            "ceph": {"health": str((d.get("ceph") or {}).get("health") or "")[:20], "checks": [str(x)[:200] for x in _as_list((d.get("ceph") or {}).get("checks"))][:20]}
            if isinstance(d.get("ceph"), dict) else None}


def clean_pbs(raw) -> dict:
    d = _as_dict(raw)
    return {"version": str(d.get("version") or "")[:40] or None, "datastores": _rows(d.get("datastores"), ("name", "total", "used", "error"), 40)}


def _pct(used, total):
    return 100 * _num(used) / _num(total) if _num(total) > 0 else 0


def proxmox_check(pv: dict, opts: dict) -> dict:
    """Proxmox VE: the cluster (quorum, nodes), storage, ZFS, replication, HA and Ceph. Backups are judged on the
    Backups check, like Veeam's."""
    crit, warn = [], []
    cl = pv.get("cluster")
    if cl and not cl.get("quorate"):
        crit.append(f"cluster {cl.get('name') or ''} has lost quorum".replace("  ", " "))
    off = [n["name"] for n in pv.get("nodes") or [] if n.get("online") is False]
    if off:
        (crit if cl and len(off) * 2 >= len(pv.get("nodes") or []) else warn).append("node(s) offline: " + ", ".join(map(str, off)))
    full_at = 90  # like a disk with 10% free
    for st in pv.get("storage") or []:
        if st.get("enabled") is not False and st.get("active") is False:
            warn.append(f"storage {st.get('name')} isn't active")
        elif _pct(st.get("used"), st.get("total")) >= full_at:
            (crit if _pct(st.get("used"), st.get("total")) >= 97 else warn).append(f"storage {st.get('name')} {_pct(st.get('used'), st.get('total')):.0f}% full")
    for z in pv.get("zfs") or []:
        h = str(z.get("health") or "").upper()
        if h and h != "ONLINE":
            (warn if h == "DEGRADED" else crit).append(f"ZFS pool {z.get('name')} {h}")
    for r in pv.get("replication") or []:
        if _num(r.get("fail_count")):
            warn.append(f"replication {r.get('id')} failing ({r.get('fail_count')}x){': ' + str(r['error'])[:80] if r.get('error') else ''}")
    for h in pv.get("ha") or []:
        if str(h.get("state") or "").lower() in ("error", "fence", "recovery"):
            crit.append(f"HA {h.get('sid')} {h.get('state')}")
    ceph = (pv.get("ceph") or {}).get("health")
    if ceph == "HEALTH_ERR":
        crit.append("Ceph HEALTH_ERR")
    elif ceph == "HEALTH_WARN":
        warn.append("Ceph HEALTH_WARN" + (": " + pv["ceph"]["checks"][0] if pv["ceph"].get("checks") else ""))
    guests = pv.get("guests") or []
    running = sum(1 for g in guests if g.get("status") == "running")
    if crit or warn:
        return _check("proxmox", "Proxmox VE", CRIT if crit else WARN, "; ".join(crit + warn), confirm=bool(crit))
    where = f"cluster {cl['name']}, {len(pv.get('nodes') or [])} nodes, " if cl else ""
    return _check("proxmox", "Proxmox VE", OK, f"{where}{running} of {len(guests)} guests running")


def pbs_check(pb: dict) -> dict:
    bad = []
    for ds in pb.get("datastores") or []:
        if ds.get("error"):
            bad.append((CRIT, f"datastore {ds.get('name')}: {ds['error']}"))
        elif _pct(ds.get("used"), ds.get("total")) >= 90:
            bad.append((CRIT if _pct(ds.get("used"), ds.get("total")) >= 97 else WARN, f"datastore {ds.get('name')} {_pct(ds.get('used'), ds.get('total')):.0f}% full"))
    if bad:
        return _check("pbs", "Proxmox Backup Server", CRIT if any(b[0] == CRIT for b in bad) else WARN, "; ".join(b[1] for b in bad))
    return _check("pbs", "Proxmox Backup Server", OK, f"{len(pb.get('datastores') or [])} datastore(s), space OK")


SFC_STATES = ("ok", "violations", "repaired", "failed", "running", "never")
DISM_STATES = ("healthy", "repairable", "not_repairable", "restored", "no_source", "failed")


def clean_sfc(raw) -> dict:
    """The system file check as the agent reports it, with only the fields Rollcall shows."""
    d = _as_dict(raw)
    st = d.get("state") if d.get("state") in SFC_STATES else "never"
    out = {"state": st, "started": str(d.get("started") or "")[:30] or None, "finished": str(d.get("finished") or "")[:30] or None,
           "files": [str(f)[:200] for f in _as_list(d.get("files")) if isinstance(f, str) and f][:30],
           "count": int(d["count"]) if isinstance(d.get("count"), int) and not isinstance(d.get("count"), bool) else None,
           "detail": str(d.get("detail") or "")[:300] or None, "trigger": d.get("trigger") if d.get("trigger") in ("schedule", "now", "repair") else None}
    dm = d.get("dism")
    if isinstance(dm, dict) and dm.get("state") in DISM_STATES:
        out["dism"] = {"state": dm["state"], "detail": str(dm.get("detail") or "")[:300] or None}
    return out


SFC_DEFAULT_IGNORE = ("LServer_PKConfig.xml", "tls_branding_config.xml")


def sfc_ignored(name: str, everywhere, here) -> str | None:
    """Whether a file sfc flagged is on an ignore list: "settings" (every device), "device" (this one), or None.
    Matched on the file's name, ignoring case; * stands for any part of it."""
    base = re.split(r"[\\/]", str(name or ""))[-1].lower()
    for where, lst in (("device", here), ("settings", everywhere)):
        for pat in lst or []:
            p = str(pat).strip().lower()
            if p and (fnmatch.fnmatchcase(base, p) or fnmatch.fnmatchcase(str(name).lower(), p)):
                return where
    return None


def sfc_check(sfc: dict | None, everywhere=None, here=None, boot: float | None = None) -> dict | None:
    """The "System files" check: amber when the read-only check found files that don't match what Windows
    expects (or DISM says its repair store is damaged). Never red: nothing is down because of it.
    everywhere / here: file names that don't count (Settings, and this device's own list). They're still
    listed, marked ignored; only the files left over (and the store) make it amber."""
    if not sfc or sfc.get("state") == "never":
        return None
    files = list(sfc.get("files") or [])
    ign = [f for f in files if sfc_ignored(f, everywhere, here)]
    if ign and sfc.get("state") == "violations":
        left = max(0, (sfc.get("count") or len(files)) - len(ign))
        sfc = {**sfc, "count": left, "files": [f for f in files if f not in ign]}
        if not left:
            sfc["state"] = "ok"
    note = f"; {len(ign)} ignored file(s) don't match: {', '.join(ign[:3])}{'…' if len(ign) > 3 else ''}" if ign else ""
    when = (sfc.get("finished") or sfc.get("started") or "")[:10]
    dm = sfc.get("dism") or {}
    store = {"repairable": "; component store damaged (repairable)", "not_repairable": "; component store damaged and can't be repaired"}.get(dm.get("state"), "")
    store = store or {"no_source": "; DISM couldn't find the files to repair from"}.get(dm.get("state"), "")
    fix = "Use Repair in its details (System files), or run DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scannow"
    if sfc["state"] == "running":
        return _check("sfc", "System files", OK, f"{'Repairing' if sfc.get('trigger') == 'repair' else 'Checking'} now "
                      f"(started {(sfc.get('started') or '')[:16].replace('T', ' ')})")
    if sfc["state"] == "violations":
        n = sfc.get("count") or len(sfc.get("files") or []) or None
        after = " after a repair" if sfc.get("trigger") == "repair" else ""
        return _check("sfc", "System files", WARN, f"Integrity violations{after}{f' in {n} file(s)' if n else ''} ({when}){store}{note}. {fix}")
    if sfc["state"] == "repaired":
        n = sfc.get("count") or len(sfc.get("files") or []) or None
        # Restarted since the repair finished (from its uptime): done, rather than asking for a restart until the next scan
        done = _ts(sfc.get("finished")) if sfc.get("finished") else None
        tail = "restarted since, so it's done" if boot and done and boot > done else "restart the device to finish"
        return _check("sfc", "System files", OK, f"Repaired{f' {n} file(s)' if n else ''} ({when}); {tail}")
    if store:
        return _check("sfc", "System files", WARN, f"No integrity violations ({when}){store}{note}. {fix}")
    if sfc["state"] == "failed":
        return _check("sfc", "System files", OK, f"Couldn't run ({when}): {sfc.get('detail') or 'see the details'}")
    if ign and sfc["state"] == "ok":
        return _check("sfc", "System files", OK, f"Only ignored files don't match ({when}): {', '.join(ign[:3])}{'…' if len(ign) > 3 else ''}")
    return _check("sfc", "System files", OK, f"No integrity violations ({when})")


def _check(key, label, level, detail, confirm=False, info=None):
    """confirm: a CRIT only goes red after two reports in a row (like ping)."""
    return {"key": key, "label": label, "level": level, "detail": detail, "confirm": confirm,
            "info": info or {}}


def _days_since(iso: str | None, now: float) -> float | None:
    if not iso:
        return None
    try:
        t = time.mktime(time.strptime(iso.replace("Z", ""), "%Y-%m-%dT%H:%M:%S")) - time.timezone
        return max(0.0, (now - t) / 86400)
    except (ValueError, OverflowError):
        return None


DAY = 86400
IGNORE_KINDS = ("admin", "fix", "service", "event", "apppool", "site", "disk", "dhcp", "printer", "vm", "storage", "hardware", "update", "backup", "laps", "bitlocker", "cert", "task", "sqldb", "sqljob", "gpo", "sysvol", "dfsr", "time", "wan", "exchange", "domain", "aduser", "secret", "machinekey", "browser", "tls", "macsec")


def disk_key(name) -> str:
    """'c', 'C:' and 'C:\\' all mean the same Windows volume; a Linux mount
    point ('/', '/srv/photos/') is kept as a path without a trailing slash."""
    s = str(name or "").strip()
    if s.startswith("/"):
        return s.rstrip("/") or "/"
    return s.rstrip("\\/").rstrip(":").upper() + ":"


def clean_ignore_item(kind: str, value: str) -> str:
    """Validate one ignore entry from the dashboard; returns 'kind:value'."""
    kind = str(kind or "").strip().lower()
    value = str(value or "").strip()
    if kind not in IGNORE_KINDS:
        raise ValueError(f"unknown kind '{kind}'")
    if not value or len(value) > (600 if kind in ("secret", "machinekey") else 128) or any(c in value for c in "\r\n\t"):
        raise ValueError("invalid value")
    if kind == "event" and not value.isdigit():
        raise ValueError("an event must be a number")
    if kind == "disk":
        value = disk_key(value)
    return f"{kind}:{value}"


def _vt(v) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:3])


def immich_update(im: dict) -> bool:
    """True when a newer Immich release than the one running is known."""
    return bool(im.get("latest") and im.get("version") and _vt(im["latest"]) > _vt(im["version"]))


def _ts(iso) -> float | None:
    try:
        return datetime.strptime(str(iso)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def defender_age(d: dict, collected, now: float) -> tuple[int | None, float | None]:
    """Defender's definitions: (days old now, when updated). The age the agent sends is as of its report, so on a PC
    that's been off for 9 days "0 days old" isn't today: measure from when they were updated (1.0.57+ sends the
    date), else from the report's time less the age it sent. (65535, None) when never updated; (None, None) not known."""
    age = d.get("signature_age_days")
    if isinstance(age, int) and age >= 65535:
        return 65535, None
    t = None
    if d.get("signature_updated"):
        try:
            t = datetime.fromisoformat(str(d["signature_updated"]).replace("Z", "+00:00"))
            t = (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            t = None
    if t is None and isinstance(age, int):
        rep = _ts(collected) if collected else None
        t = (rep if rep else now) - age * 86400
    if t is None:
        return None, None
    return max(0, int((now - t) // 86400)), t


def _day(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%d %b %Y").lstrip("0")


def laps_state(laps: dict, now: float, overdue_days: float = 3) -> tuple[str, str, dict]:
    """(level, detail, info) for LAPS: is the managed password being rotated on the policy's schedule?

    The due date comes from the password's expiry in AD when the agent could read it, otherwise from
    the last rotation (the account's password-last-set time, or Windows LAPS' own events) plus the
    policy's password age. Overdue by more than a day is amber; by more than overdue_days, red."""
    info: dict = {}
    if laps.get("problem"):
        return WARN, laps["problem"], info
    if not laps.get("enabled"):
        return WARN, f"{laps.get('product') or 'LAPS'} policy is set, but backup is disabled, so the password isn't managed", info
    if laps.get("dc") and not laps.get("legacy") and not laps.get("dsrm"):
        return OK, "Domain controller: LAPS isn't set to manage the DSRM password (ADBackupDSRMPassword is off)", info
    age = max(1, int(laps.get("age_days") or 30))
    rotated = max((t for t in (_ts(laps.get("password_set")), _ts(laps.get("last_rotation")), _ts(laps.get("last_backup"))) if t), default=None)
    exp = _ts(laps.get("expires")) if laps.get("expires") else None
    due = exp or (rotated + age * DAY if rotated else None)
    info = {"rotated": rotated, "due": due, "due_from": "Active Directory" if exp else "last rotation" if rotated else None}
    problems: list[tuple[str, str]] = []
    if laps.get("account_found") is False:
        problems.append((WARN, f"managed account '{laps.get('account') or 'built-in Administrator'}' not found"))
    if laps.get("expires") == "" and laps.get("backup") == "Active Directory":
        problems.append((WARN, "no LAPS password in Active Directory yet (not backed up, or the device can't write it)"))
    if laps.get("last_error"):
        problems.append((WARN, "last LAPS run failed: " + str(laps["last_error"]).split("\n")[0][:160]))
    level, detail = OK, ""
    if due is None:
        if not problems:
            problems.append((WARN, "no password rotation recorded yet"))
    else:
        late = now - due
        if late > overdue_days * DAY:
            level, detail = CRIT, f"Password not rotated: due {_day(due)}, {int(late // DAY)} days overdue"
        elif late > DAY:
            level, detail = WARN, f"Password rotation overdue since {_day(due)}"
        else:
            detail = (f"Rotated {_day(rotated)}; " if rotated else "") + f"next due {_day(due)} (every {age} day{'s' if age != 1 else ''})"
    for lvl, why in problems:
        level = max(level, lvl, key=[OK, WARN, CRIT].index)
        detail = (detail + "; " if detail else "") + why
    return level, detail[0].upper() + detail[1:], info


# Errors meaning "couldn't find or reach a domain controller", as Windows LAPS and Group Policy report them
DC_ERRORS = ("0x8007054b", "0x8007051f", "0x800706ba", "0x8007203a", "0x80072095", "domain controller",
             "no logon servers", "specified domain either does not exist", "server is not operational",
             "rpc server is unavailable", "ldap_server_down")
GP_DC_IDS = {1006, 1053, 1054, 1055, 1129}


def off_domain(laps: dict, rc: dict, now: float) -> tuple[float | None, str] | None:
    """(since, how we know) when the device can't reach a domain controller, else None. since is the last
    time Group Policy applied (it needs a domain controller), or None when that isn't known."""
    g = rc.get("gpo") or {}
    last_ok = _ts(g.get("last_computer_success") or g.get("last_success")) if (g.get("last_computer_success") or g.get("last_success")) else None
    fails = g.get("failures") or []
    latest = max(fails, key=lambda f: _ts(f.get("time")) or 0, default=None)
    gp_dc = bool(latest and latest.get("id") in GP_DC_IDS and (not last_ok or (_ts(latest.get("time")) or 0) > last_ok))
    gp_stale = bool(g) and last_ok is not None and now - last_ok > 2 * DAY
    err = str(laps.get("last_error") or "").lower()
    laps_dc = any(k in err for k in DC_ERRORS)
    t = rc.get("time") or {}
    time_dc = t.get("role", "member") == "member" and t.get("offset_s") is None and bool(t.get("error"))
    signs = [w for w, on in (("Group Policy", gp_dc or gp_stale), ("LAPS", laps_dc), ("time sync", time_dc)) if on]
    # LAPS alone saying so is enough (its error names the domain controller); otherwise two signs, or Group Policy
    # not having applied for days
    if not (laps_dc or gp_stale or len(signs) >= 2):
        return None
    return last_ok, " and ".join(signs) if len(signs) < 3 else "Group Policy, LAPS and time sync"


def laps_context(level: str, detail: str, info: dict, laps: dict, rc: dict, uptime_s, now: float) -> tuple[str, str, dict]:
    """Put a failing LAPS check in context: a device that hasn't been on the domain network can't rotate or back
    up its password, so say that instead of the bare error, and keep it amber (no alert for LAPS alone). A device
    only just started gets the same allowance: LAPS catches up within an hour or so of reaching the domain."""
    od = off_domain(laps, rc, now)
    if od:
        since, how = od
        info = {**info, "off_domain": since or True}
        when = f" since {_day(since)}" if since else " recently"
        return WARN, (f"Hasn't been on the domain network{when} ({how} can't reach a domain controller), so LAPS "
                      "can't rotate or back up the password; it catches up once the device is back on the network"), info
    if isinstance(uptime_s, int) and 0 <= uptime_s < 2 * 3600 and level == CRIT:
        info = {**info, "just_started": True}
        return WARN, detail + "; the device started less than 2 hours ago, and LAPS normally catches up within an hour", info
    return level, detail, info


BITLOCKER_REQUIRE = ("off", "workstations", "all")


def bitlocker_skip(bl: dict, workstation: bool, require: str = "workstations", virtual: str = "") -> str:
    """Why a device gets no BitLocker check ('' if it does, or might): one that uses BitLocker always does, a
    virtual machine as well (1.146); a virtual machine that doesn't never does; and a physical device that doesn't
    is only expected to when require covers it and it has a TPM."""
    if any(v["status"] != "decrypted" for v in bl.get("volumes") or []):
        return ""
    if virtual:
        return "virtual"
    if not (require == "all" or (require == "workstations" and workstation)):
        return "not_required"
    if (bl.get("tpm") or {}).get("present") is not True:  # no TPM, or an agent too old to say
        return "no_tpm"
    return ""


def bitlocker_state(bl: dict, workstation: bool, require: str = "workstations", ign: "Ignore | None" = None,
                    pending_reboot: bool = False, virtual: str = "") -> tuple[str, str] | None:
    """(level, detail) for BitLocker on the fixed drives, or None when there's nothing to check.

    Virtual machines that don't use BitLocker aren't checked. A physical device that doesn't use BitLocker only gets the
    check when encryption is expected of it (require = "workstations", the default, for Windows 10/11;
    "all" for servers too; or "off") and it has a TPM to use. One that does use BitLocker is always
    checked: every fixed drive encrypted with protection on, and a recovery password on the Windows
    drive. Never red: an unencrypted drive isn't an outage."""
    if bitlocker_skip(bl, workstation, require, virtual):
        return None
    vols = [v for v in bl.get("volumes") or [] if not (ign and ign.has("bitlocker", v["drive"]))]
    if not vols:
        return None
    if not any(v["status"] != "decrypted" for v in vols):
        drives = ", ".join(v["drive"] for v in vols)
        tpm = bl.get("tpm") or {}
        has = "TPM" + (f" {tpm['version']}" if tpm.get("version") else "") + (" (turned off)" if tpm.get("enabled") is False else "")
        return WARN, f"Not encrypted: {drives} (BitLocker is off, though this device has a {has})"
    problems, notes = [], []
    for v in vols:
        d, st = v["drive"], v["status"]
        pct = f" ({int(v['percent'])}%)" if v.get("percent") is not None else ""
        if v.get("locked"):
            problems.append(f"{d} is locked")
        elif st == "decrypted":
            problems.append(f"{d} isn't encrypted")
        elif st == "decrypting":
            problems.append(f"{d} is being decrypted{pct}")
        elif st in ("encrypting_paused", "decrypting_paused"):
            problems.append(f"{d} {'encryption' if st.startswith('enc') else 'decryption'} is paused{pct}")
        elif st == "encrypting":
            notes.append(f"{d} encrypting{pct}")
        elif v["protection"] == "off":
            # Windows Update and firmware updates suspend it until the next restart
            problems.append(f"{d} protection is suspended" + (" until the pending restart" if pending_reboot else ""))
        if v["kind"] == "os" and st != "decrypted" and v.get("protectors") and "Recovery password" not in v["protectors"]:
            problems.append(f"{d} has no recovery password")
    if problems:
        return WARN, _cap("; ".join(problems + notes))
    done = [v for v in vols if v["status"] == "encrypted"]
    methods = sorted({v["method"] for v in done if v.get("method")})
    detail = "; ".join(([", ".join(v["drive"] for v in done) + " encrypted" + (f" ({', '.join(methods)})" if methods else "")] if done else []) + notes)
    return OK, _cap(detail)


def _cap(s: str) -> str:
    return s[0].upper() + s[1:] if s else s


def cert_store_state(certs: list[dict], now: float, warn_days: int = 30, crit_days: int = 7,
                     ign: "Ignore | None" = None) -> tuple[str, str, dict] | None:
    """(level, detail, info) for the certificates in the device's own stores, or None if there are none.

    info["states"] maps each thumbprint to (state, text) for the Details table. A certificate that a newer,
    valid one with the same name has replaced doesn't count (renewal leaves the old one behind), and nor
    does one that expired over 30 days ago and isn't bound to anything: those are leftovers. Anything
    else counts, bound or not, since services such as LDAPS and SQL Server pick a certificate themselves."""
    if not certs:
        return None
    states, bad = {}, []
    for c in certs:
        t, exp, start = c["thumbprint"], _ts(c["not_after"]), _ts(c["not_before"])
        if exp is None:
            continue
        name = (c["subject"] or "").lower()
        newer = any(o["thumbprint"] != t and (o["subject"] or "").lower() == name and (_ts(o["not_after"]) or 0) > exp
                    and (_ts(o["not_before"]) or 0) <= now < (_ts(o["not_after"]) or 0) for o in certs)
        days = (exp - now) / DAY
        when = f"expired {_day(exp)}" if days < 0 else f"expires {_day(exp)}"
        if ign and (ign.has("cert", t) or (name and ign.has("cert", c["subject"]))):
            states[t] = ("ignored", when)
        elif newer:
            states[t] = ("replaced", when + ", replaced by a newer certificate")
        elif days < 0 and not c["used_by"] and days < -30:
            states[t] = ("old", when + ", not in use")
        elif days < 0:
            states[t] = ("crit", when)
            bad.append((CRIT, -1e9 + days, c, f"expired on {_day(exp)}"))
        elif days <= crit_days:
            states[t] = ("crit", when)
            bad.append((CRIT, days, c, "expires within a day" if days < 1 else f"expires in {math.ceil(days)} day{'s' if math.ceil(days) > 1 else ''}"))
        elif days <= warn_days:
            states[t] = ("warn", when)
            bad.append((WARN, days, c, f"expires in {math.ceil(days)} days"))
        else:
            states[t] = ("ok", when)
    info = {"states": states}
    if not bad:
        valid = [c for c in certs if states.get(c["thumbprint"], ("",))[0] == "ok"]
        if not valid:
            return None
        soonest = min(valid, key=lambda c: _ts(c["not_after"]) or 0)
        return OK, f"{len(valid)} certificate(s) valid; next to expire: {soonest['subject'] or soonest['thumbprint'][:8]} on {_day(_ts(soonest['not_after']))}", info
    bad.sort(key=lambda b: (b[0] != CRIT, b[1]))
    lvl, _d, c, why = bad[0]
    use = f" ({', '.join(c['used_by'][:2])})" if c["used_by"] else ""
    more = f"; {len(bad) - 1} more within {warn_days} days" if len(bad) > 1 else ""
    return lvl, f"{c['subject'] or c['thumbprint'][:8]} {why}{use}{more}", info


# Task Scheduler results that aren't failures: ready, running, disabled, not yet run, no more runs, queued
TASK_OK_RESULTS = {0, 0x41300, 0x41301, 0x41302, 0x41303, 0x41304, 0x41325, 0x8004131F}  # last: an instance was already running
TASK_RESULT_TEXT = {0x1: "incorrect function or script error", 0x2: "file not found", 0x3: "path not found", 0x5: "access denied",
                    0x41306: "stopped before it finished", 0x800710E0: "refused to start (its conditions or account)",
                    0x80070002: "file not found", 0x80070005: "access denied", 0x8007052E: "the account's password is wrong",
                    0x80070569: "the account isn't allowed to log on as a batch job", 0x8004131F: "an instance was already running",
                    0xC000013A: "stopped (Ctrl+C or shutdown)", 0x80041326: "the task is disabled"}
# Other vendors' updaters and per-user tasks that fail routinely: listed, never alerted on
TASK_NOISE = re.compile(r"^(MicrosoftEdgeUpdate|GoogleUpdate|GoogleUpdater|OneDrive |Adobe|User_Feed_Synchronization|"
                        r"CreateExplorerShellUnelevatedTask|Firefox (Default Browser Agent|Background Update)|Opera |"
                        r"BraveSoftwareUpdate|ZoomUpdate|Intel|NVIDIA|NvTm|Lenovo|Dropbox|npcapwatchdog)", re.I)
TASK_NOISE_PATHS = re.compile(r"^\\(Mozilla|Google|GoogleSystem|Adobe|Intel|NVIDIA|Lenovo|Apple|Dropbox|Zoom|Opera|BraveSoftware)\\", re.I)
TASK_TIMED = {"daily", "weekly", "monthly", "time"}
# Rollcall's own agent tasks: watched through the agent's reports, not as scheduled tasks (after a night off,
# Windows counts every 5-minute run it missed)
TASK_OWN = re.compile(r"^(Ping Monitor Agent|Rollcall Agent)( \(start-up\)| \(system file check\))?$", re.I)
# How long a task can go without running after the computer starts before missed runs count again
TASK_GRACE = {"time": 26 * 3600, "daily": 26 * 3600, "weekly": 8 * 86400, "monthly": 32 * 86400}


def task_result_text(code) -> str:
    if code is None:
        return ""
    return f"0x{code:X}" + (f", {TASK_RESULT_TEXT[code]}" if code in TASK_RESULT_TEXT else "")


def task_state(t: dict, now: float, ign: "Ignore | None" = None, boot: float | None = None) -> tuple[str, str]:
    """(state, why) for one scheduled task: ok, failed, missed, off (missed while the computer was off), disabled,
    vendor (routine noise), own (Rollcall's agent), running, ignored. boot is when the computer last started."""
    if TASK_OWN.match(t["name"]) and t.get("path", "\\") == "\\":
        return "own", "Rollcall's agent (watched through its reports)"
    if ign and (ign.has("task", t["name"]) or ign.has("task", (t["path"] + t["name"]))):
        return "ignored", ""
    if t["state"].lower() == "disabled":
        return "disabled", "disabled"
    if t["state"].lower() == "running":
        return "running", "running now"
    vendor = bool(TASK_NOISE.match(t["name"]) or TASK_NOISE_PATHS.match(t["path"]))
    code = t.get("result")
    if code is not None and code not in TASK_OK_RESULTS and t.get("last_run"):
        return ("vendor" if vendor else "failed"), "last run failed (" + task_result_text(code) + ")"
    trig = set(t.get("triggers") or [])
    timed = bool(TASK_TIMED & trig)
    due = _ts(t.get("next_run")) if t.get("next_run") else None
    last = _ts(t.get("last_run")) if t.get("last_run") else None
    n = t.get("missed") or 0
    if timed and not vendor and (n > 0 or (due and due < now - 3600)):
        runs = f"{n} scheduled run{'s' if n != 1 else ''}" if n else "its scheduled run"
        grace = max(TASK_GRACE.get(k, 0) for k in trig & TASK_TIMED)
        if boot and (last is None or last < boot) and (not due or due < boot or due >= now - 3600):
            # Nothing has been due since the computer started: these runs were missed while it was off
            if last and now - last > max(7 * 86400, 2 * grace):
                return "missed", (f"hasn't run since {_day(last)}: its runs fall while the computer is off (tick \"Run task as "
                                  "soon as possible after a scheduled start is missed\" in its settings)")
            if now - boot < grace:
                return "off", f"missed {runs} while the computer was off"
        return "missed", f"missed {runs}" if n else "was due over an hour ago and hasn't run"
    return ("vendor" if vendor else "ok"), ""


def boot_time(report: dict, now: float) -> float | None:
    """When the computer last started, from the agent's report (uptime when it was collected)."""
    up = report.get("uptime_s")
    if not isinstance(up, (int, float)) or isinstance(up, bool) or up < 0:
        return None
    at = _ts(report.get("collected")) if report.get("collected") else None
    return (at or now) - up


def tasks_check(tk: dict, now: float, ign: "Ignore | None" = None, boot: float | None = None) -> tuple[str, str] | None:
    tasks = tk.get("tasks") or []
    if not tasks:
        return None
    bad = [(t, why) for t in tasks for st, why in [task_state(t, now, ign, boot)] if st in ("failed", "missed")]
    if bad:
        t, why = bad[0]
        return WARN, f"{t['name']}: {why}" + (f"; {len(bad) - 1} more" if len(bad) > 1 else "")
    mine = [t for t in tasks if task_state(t, now, ign, boot)[0] in ("ok", "running", "off")]
    return OK, f"{len(mine)} scheduled task(s) OK" if mine else "No scheduled tasks of your own to watch"


GP_TEXT = {1006: "couldn't bind to a domain controller (LDAP)", 1030: "couldn't get the list of Group Policy objects",
           1053: "couldn't find the user or computer name", 1054: "couldn't find a domain controller",
           1055: "couldn't resolve the computer name", 1058: "couldn't read a policy from SYSVOL (gpt.ini)",
           1085: "a settings extension failed", 1096: "couldn't process a policy file (registry.pol)",
           1129: "no network connection to a domain controller"}


def gpo_state(g: dict, now: float) -> tuple[str, str] | None:
    """Group Policy: amber when the latest result is a failure and it hasn't applied for 3 hours (a refresh
    is every 90 minutes or so), or when it hasn't succeeded at all in 24 hours despite failing."""
    fails = g.get("failures") or []
    last_ok = _ts(g.get("last_success")) if g.get("last_success") else None
    last_fail = max((t for f in fails if (t := _ts(f.get("time")))), default=None)
    if last_fail and (not last_ok or last_fail > last_ok) and (not last_ok or now - last_ok > 3 * 3600):
        f = max(fails, key=lambda f: _ts(f.get("time")) or 0)
        what = GP_TEXT.get(f["id"]) or f"event {f['id']}"
        since = f"not applied for {int((now - last_ok) / 3600)} h" if last_ok else "not applied in the last 24 h"
        return WARN, f"Failing: {what}; {since}"
    if last_ok:
        return OK, "Applied " + (f"{int((now - last_ok) / 60)} min ago" if now - last_ok < 2 * 3600 else f"{int((now - last_ok) / 3600)} h ago") + \
            (f"; {g['failures_24h']} failure(s) in 24 h since resolved" if g.get("failures_24h") else "")
    return None


SYSVOL_STATES = {0: "uninitialised", 1: "initialised", 2: "initial sync", 3: "auto recovery", 4: "normal", 5: "in error"}


def gpo_changes_state(audit, changes: list, now: float, ack_at: float = 0, alert: bool = True) -> tuple[str, str]:
    """Group Policy changes on a domain controller (1.144): amber for 24 hours after one (unless acknowledged since, or
    alerting is off); else how many in 30 days. With auditing off, there's nothing to see: said so, not amber."""
    def line(c):
        name = c.get("gpo") or c.get("guid") or "a GPO"
        if c.get("what") == "links changed":
            where = re.sub(r",.*$", "", re.sub(r"^(OU|DC|CN)=", "", c.get("target") or "")) or "a container"
            txt = f"Links on {where} changed" + (f" ({name})" if c.get("gpo") else "")
        else:
            txt = f"{name} {c.get('what')}"
        return txt + (f" by {c['by']}" if c.get("by") else "")
    recent = [c for c in changes or [] if now - (_ts(c.get("time")) or 0) < DAY and (c.get("_rx") or _ts(c.get("time")) or 0) > ack_at]
    if recent and alert:
        newest = max(recent, key=lambda c: c.get("time") or "")
        return WARN, line(newest) + (f"; {len(recent) - 1} more in 24 hours" if len(recent) > 1 else "")
    month = [c for c in changes or [] if now - (_ts(c.get("time")) or 0) < 30 * DAY]
    if audit is False and not month:
        return OK, "Not audited: turn on Audit Directory Service Changes (Success) for the domain controllers to see GPO changes"
    if recent:
        return OK, line(max(recent, key=lambda c: c.get("time") or "")) + " (alerting is off)"
    return OK, f"{len(month)} change{'s' if len(month) != 1 else ''} in 30 days" if month else "No changes in 30 days"


def sysvol_state(v: dict, now: float, quiet=None) -> tuple[str, str]:
    ev = sorted(v.get("events") or [], key=lambda e: _ts(e.get("time")) or 0)
    if quiet:   # a partner lost while it (or this DC) was being backed up: expected
        ev = [e for e in ev if not (e.get("id") in (5002, 5008, 5014) and quiet(e))]
    latest = lambda ids: max((e for e in ev if e["id"] in ids), key=lambda e: _ts(e.get("time")) or 0, default=None)  # noqa: E731
    t = lambda e: (_ts(e.get("time")) or 0) if e else 0  # noqa: E731
    if v.get("frs_migration") is not None and v["frs_migration"] < 3 or (v.get("frs_migration") is None and v.get("state") is None and v.get("frs_running")):
        return WARN, "SYSVOL still replicates with FRS, which Windows Server 2019 and later don't support; migrate it to DFS-R (dfsrmig)"
    dirty, resumed = latest({2213}), latest({2214})
    if dirty and t(dirty) > t(resumed):
        return CRIT, "DFS-R stopped replicating SYSVOL after an unclean shutdown (event 2213); it needs resuming"
    stale = latest({4012})
    if stale and t(stale) > t(latest({4602, 4604, 4614})):
        return CRIT, "DFS-R stopped replicating SYSVOL: this DC was offline too long (event 4012); it needs a non-authoritative sync"
    st = v.get("state")
    if st == 5:
        return CRIT, "DFS-R reports SYSVOL replication in error"
    if st in (0, 1, 2, 3):
        return WARN, f"SYSVOL replication is in {SYSVOL_STATES[st]}"
    down, up = latest({5002, 5008, 5014}), latest({5004})
    if down and t(down) > t(up) and now - t(down) > 3600:
        who = f" with {down['partner']}" if down.get("partner") else ""
        return WARN, f"DFS-R can't replicate SYSVOL{who} (event {down['id']})"
    if st == 4:
        return OK, "SYSVOL replicating normally (DFS-R)"
    return OK, "SYSVOL replication: no problems logged" + (f" (couldn't read its state: {v['wmi_error'][:80]})" if v.get("wmi_error") else "")


def _dur(s: int | None) -> str:
    if not s:
        return ""
    return f"{s // 86400} d" if s >= 86400 else f"{s // 3600} h" if s >= 3600 else f"{max(1, s // 60)} min"


DELAYED_START_GRACE = 300  # seconds after Windows starts before a delayed-start service counts as stopped
IPV6_ONLY = ("dhcpv6", "6in4", "6to4", "6rd")


def wan_state(w: dict, ign: "Ignore | None" = None) -> tuple[str, str]:
    """A router's internet connections (OpenWrt agent): red when one that should be up is down."""
    ifs = [i for i in w.get("interfaces") or [] if not (ign and ign.has("wan", i.get("name")))]
    down = [i for i in ifs if i.get("autostart") and not i.get("up")]
    say = lambda xs: "; ".join(f"{i['name']} ({i['proto']})" + (f", {i['error']}" if i.get("error") else "") for i in xs)  # noqa: E731
    # IPv6-only connections (OpenWrt sets up wan6 by default) are often down because the ISP has no
    # IPv6: amber, not red. IPv4 (or any other) internet connections being down is red.
    v6 = [i for i in down if i.get("proto") in IPV6_ONLY]
    if len(v6) < len(down):
        return CRIT, "Down: " + say(down)
    if v6:
        return WARN, "IPv6 down: " + say(v6) + " (ignore it if your ISP doesn't provide IPv6)"
    up = [i for i in ifs if i.get("up")]
    if not up:
        return OK, "No internet connection set to start"
    return OK, "; ".join(f"{i['name']} up" + (f" {_dur(i.get('uptime_s'))}" if i.get("uptime_s") else "")
                         + (f", {i['ipv4'] or i['ipv6']}" if i.get("ipv4") or i.get("ipv6") else "") for i in up[:3])


FREE_RUNNING = ("local cmos clock", "free-running system clock")


def _secs(x: float) -> str:
    x = abs(x)
    return f"{x:.1f} s" if x < 90 else f"{x / 60:.1f} min"


def time_state(t: dict, warn_s: float = 60, crit_s: float = 240) -> tuple[str, str]:
    """The clock against the domain: amber over warn_s out or not syncing from anything, red over crit_s
    (Kerberos refuses sign-ins at 5 minutes). The PDC emulator is checked for a real time source."""
    src = t.get("source") or ""
    loose = src.lower().startswith(FREE_RUNNING) or (t.get("type") or "").lower() == "nosync"
    if t.get("role") == "pdc":
        if loose:
            return WARN, f"The PDC emulator isn't syncing from a time source ({src or 'NoSync'}); the whole domain drifts with it. Point it at an NTP server"
        return OK, "PDC emulator, syncing from " + (src or "its configured source")
    off = t.get("offset_s")
    vs = t.get("target") or "the domain controller"
    if off is None:
        note = f"Couldn't compare with {vs}" + (f": {t['error']}" if t.get("error") else "")
        return (WARN, note + f"; and Windows Time isn't syncing ({src or 'NoSync'})") if loose else (OK, note)
    way = "ahead of" if off > 0 else "behind"
    if abs(off) >= crit_s:
        return CRIT, f"{_secs(off)} {way} {vs}; Kerberos sign-ins fail at 5 minutes"
    if abs(off) >= warn_s:
        return WARN, f"{_secs(off)} {way} {vs}"
    if loose:
        return WARN, f"Within {_secs(off)} of {vs}, but Windows Time isn't syncing ({src or 'NoSync'})"
    return OK, f"Within {_secs(off)} of {vs}" + (f"; syncing from {src}" if src else "")


DFSR_EVENT_NAMES = {6404: "a replicated folder's local path is invalid or can't be reached",
                    4302: "a file couldn't be replicated because it's in use (sharing violation)",
                    4304: "files repeatedly blocked by sharing violations",
                    4202: "staging space above its limit", 4206: "couldn't clean up staging space"}


PARTNER_DOWN, PARTNER_UP = {5002, 5008, 5014}, {5004}
BLIP_BACK = 3600      # an interruption followed by "restored" within this: a blip, not a problem (longer: shown as one)
BLIP_GROUP = 10 * 60  # blips this close together are one line


def dfsr_rows(events: list, label=None) -> list[dict]:
    """DFS-R's events for the details, newest first, with each partner connection that was interrupted and then
    restored (5014/5002/5008, then 5004) folded into one muted line, and the interruptions within a few minutes of each
    other into one, with any other restores at the same time: {"time", "id", "kind": "blip"|"restored"|"event", "partners",
    "count" (interrupted), "restored" (restored without their interruption listed), "back_s", "during", "event"}.
    label(t): why the server was being backed up at t (backupwin.py), or None."""
    ev = sorted((e for e in events or [] if isinstance(e, dict)), key=lambda e: _ts(e.get("time")) or 0)
    used, blips = set(), []
    for i, e in enumerate(ev):
        if e.get("id") not in PARTNER_DOWN:
            continue
        t = _ts(e.get("time")) or 0
        up = next((j for j in range(i + 1, len(ev)) if j not in used and ev[j].get("id") in PARTNER_UP
                   and (not e.get("partner") or not ev[j].get("partner") or ev[j]["partner"] == e["partner"])
                   ), None)
        if up is None:
            continue
        used |= {i, up}
        blips.append((t, _ts(ev[up].get("time")) or t, e, ev[up]))
    rows = []
    for t, back, e, u in blips:
        r = rows[-1] if rows and rows[-1]["kind"] == "blip" and t - rows[-1]["_t"] <= BLIP_GROUP else None
        if not r:
            r = {"kind": "blip", "_t": t, "time": e.get("time"), "id": e.get("id"), "partners": [], "count": 0, "restored": 0, "back_s": 0, "ids": []}
            rows.append(r)
        r["count"] += 1
        r["back_s"] = max(r["back_s"], int(back - t))
        r["ids"] = sorted(set(r["ids"]) | {e.get("id")})
        for p in (e.get("partner"), u.get("partner")):
            if p and p not in r["partners"]:
                r["partners"].append(p)
    # Restores whose interruption isn't in the list (older than it, or not logged): grouped the same way
    for i, e in enumerate(ev):
        if i in used or e.get("id") not in PARTNER_UP:
            continue
        t = _ts(e.get("time")) or 0
        def fits(x):   # with interruptions just before it (or other restores at the same time)
            if x["kind"] == "blip":
                return 0 <= t - x["_t"] <= BLIP_GROUP + x["back_s"]
            return x["kind"] == "restored" and abs(t - x["_t"]) <= BLIP_GROUP
        r = next((x for x in rows if fits(x)), None)
        if not r:
            r = {"kind": "restored", "_t": t, "time": e.get("time"), "id": 5004, "partners": [], "count": 0, "restored": 0, "back_s": 0, "ids": [5004]}
            rows.append(r)
        r["restored"] += 1
        if e.get("partner") and e["partner"] not in r["partners"]:
            r["partners"].append(e["partner"])
        used.add(i)
    for i, e in enumerate(ev):
        if i not in used:
            rows.append({"kind": "event", "_t": _ts(e.get("time")) or 0, "time": e.get("time"), "id": e.get("id"), "event": e})
    for r in rows:
        partner = r["kind"] in ("blip", "restored") or r["id"] in PARTNER_DOWN
        r["during"] = label(r["_t"]) if label and partner else None
    rows.sort(key=lambda r: -r["_t"])
    for r in rows:
        r.pop("_t", None)
    return rows


def dfsr_errors(v: dict, now: float, ign: "Ignore | None" = None) -> list[dict]:
    """DFS-R errors (not warnings) from the last 24 hours that alert: not ignored by ID, and not about a
    folder that's been back to normal for over an hour since."""
    normal = {(f.get("name") or "").lower() for f in v.get("folders") or [] if f.get("state") == 4}
    out = []
    for e in v.get("errors") or []:
        t = _ts(e.get("time")) or 0
        if e.get("level") not in (1, 2) or now - t > DAY or (ign and ign.has("dfsr", f"event:{e['id']}")):
            continue
        if e.get("folder") and e["folder"].lower() in normal and now - t > 3600:
            continue
        out.append(e)
    return out


def dfsr_state(v: dict, now: float, ign: "Ignore | None" = None, quiet=None) -> tuple[str, str]:
    """DFS Replication on a file server: red when replication has stopped (after an unclean shutdown,
    or offline too long) or a folder is in error; amber while a folder is syncing or recovering (e.g. its
    volume being scanned after an unclean shutdown, when files may be unavailable), or a partner has
    been unreachable for over an hour. quiet(e) (dfsr_quiet): a partner lost, or an error talking to it, while it or this
    server was being backed up is expected and left out."""
    ev = sorted(v.get("events") or [], key=lambda e: _ts(e.get("time")) or 0)
    if quiet:
        ev = [e for e in ev if not (e.get("id") in (5002, 5008, 5014) and quiet(e))]
    latest = lambda ids: max((e for e in ev if e["id"] in ids), key=lambda e: _ts(e.get("time")) or 0, default=None)  # noqa: E731
    t = lambda e: (_ts(e.get("time")) or 0) if e else 0  # noqa: E731
    vol = lambda e: f" on {e['volume']}" if e and e.get("volume") else ""  # noqa: E731
    folders = [f for f in v.get("folders") or [] if not (ign and ign.has("dfsr", f.get("name")))]
    crit, warn = [], []
    if v.get("service") and v["service"] != "Running":
        crit.append(f"the DFS Replication service is {v['service'].lower()}")
    dirty, resumed, recovering = latest({2213}), latest({2214}), latest({2212})
    if dirty and t(dirty) > t(resumed):
        crit.append(f"stopped replicating{vol(dirty)} after an unclean shutdown (event 2213); it needs resuming")
    elif recovering and t(recovering) > t(resumed) and t(recovering) > t(dirty) and not (folders and all(f.get("state") == 4 for f in folders)):
        warn.append(f"recovering its database{vol(recovering)} after an unclean shutdown (event 2212); replication waits until it finishes")
    failed = latest({2104})
    if failed and t(failed) > t(resumed):
        crit.append(f"couldn't recover its database{vol(failed)} (event 2104)")
    stale = latest({4012})
    if stale and t(stale) > t(latest({4602, 4604, 4614})):
        what = f" {stale['folder']}" if stale.get("folder") else ""
        crit.append(f"stopped replicating{what}: offline too long (event 4012); it needs a non-authoritative sync")
    for f in folders:
        if f.get("state") == 5:
            crit.append(f"{f['name']} in error")
        elif f.get("state") in (0, 1, 2, 3):
            warn.append(f"{f['name']} in {SYSVOL_STATES[f['state']]}")
    down, up = latest({5002, 5008, 5014}), latest({5004})
    if down and t(down) > t(up) and now - t(down) > 3600:
        who = f" {down['partner']}" if down.get("partner") else " a partner"
        warn.append(f"can't reach{who} (event {down['id']})")
    for e in dfsr_errors(v, now, ign):
        if quiet and dfsr_partner_of(e) and quiet(e):
            continue
        what = DFSR_EVENT_NAMES.get(e["id"]) or e.get("message") or "error"
        where = f" ({e['folder']})" if e.get("folder") else ""
        times = f", {e['count']} times in 24 h" if e.get("count", 1) > 1 else ""
        warn.append(f"event {e['id']}{where}: {what[:120]}{times}")
    if crit:
        return CRIT, "DFS-R: " + "; ".join(crit + warn)
    if warn:
        return WARN, "DFS-R: " + "; ".join(warn)
    if not folders and v.get("wmi_error"):
        return OK, f"No problems logged (couldn't read the folders' state: {v['wmi_error'][:80]})"
    return OK, f"{len(folders)} replicated folder(s) replicating normally"


PRIVILEGED_GROUPS = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators")


# Privileged access (1.144, owner 26 Dec): groups whose members run the domain or the computer
PRIV_GROUPS = ("domain admins", "enterprise admins", "schema admins", "administrators", "account operators", "backup operators",
               "server operators", "dnsadmins", "group policy creator owners", "key admins", "enterprise key admins")
PRIV_EVENT_IDS = (4728, 4732, 4756)   # added to a global, local (or domain local) and universal security group


def priv_key(account, group) -> tuple:
    """The same addition, whichever way it's named: CONTOSO\\Group or Group, any case."""
    return tuple(str(x or "").split("\\")[-1].strip().lower() for x in (account, group))


def priv_group(group: str) -> bool:
    return str(group or "").split("\\")[-1].strip().lower() in PRIV_GROUPS


def privileged_state(admin_changes: list, priv_events: list, now: float, ack_at: float = 0, level: str = "red",
                     workstation: bool = False, ign: "Ignore | None" = None, linux: bool = False) -> tuple[str, str, list]:
    """Additions to a privileged group in the last 24 hours, not acknowledged since: from the Administrators group as each
    report lists it, and (at once, without waiting for the next look) from the security log's group-membership events.
    Red on a server unless Settings say amber; amber on a workstation; off lists them without alerting."""
    items = []
    for c in admin_changes or []:
        if c.get("change") == "added":
            items.append({"time": c.get("time") or 0, "account": c.get("account") or "", "group": "sudo / root" if linux else "Administrators",
                          "by": "", "how": "group"})
    for e in priv_events or []:
        items.append({"time": e.get("_rx") or 0, "account": e.get("account") or "", "group": e.get("group") or "", "by": e.get("by") or "",
                      "how": "event", "at": e.get("time") or ""})
    out, seen, acked = [], [], 0
    for i in sorted(items, key=lambda i: (i["time"], i["how"] != "event")):   # one line for the event and the group's own list
        if now - i["time"] >= DAY:
            continue
        acct = i["account"].lower().split("\\")[-1]
        if ign and (ign.has("admin", i["account"]) or ign.has("admin", acct)):
            continue
        g = i["group"].lower().split("\\")[-1]
        if any(s[0] == acct and (s[1] == g or "administrators" in (s[1], g)) and abs(s[2] - i["time"]) < 7200 for s in seen):
            continue
        seen.append((acct, g, i["time"]))
        if i["time"] <= ack_at:
            acked += 1          # still said, so green after acknowledging doesn't read as if nothing happened (1.146)
            continue
        out.append(i)
    if not out:
        if acked:
            return OK, f"{acked} addition{'s' if acked != 1 else ''} to a privileged group in 24 hours, acknowledged", []
        return OK, "No additions to privileged groups in 24 hours", []
    first = out[-1]
    txt = f"{first['account'] or 'An account'} added to {first['group']}" + (f" by {first['by']}" if first.get("by") else "")
    txt += f"; {len(out) - 1} more in 24 hours" if len(out) > 1 else ""
    if level == "off":
        return OK, txt + " (alerting is off)", out
    return (CRIT if level == "red" and not workstation else WARN), txt, out


def domain_key(group: str, name: str) -> str:
    return f"{group.lower()}|{name.lower()}"


def domain_state(dm: dict, changes: list, now: float, krbtgt_days: int = 180, ign: "Ignore | None" = None,
                 ack_at: float = 0, sso_days: int = 30, priv_level: str = "amber") -> tuple[str, str]:
    """Domain-wide security, from the PDC emulator: recent additions to privileged groups (24 h, unless
    acknowledged since), an old KRBTGT password, an old Entra Seamless SSO key (AZUREADSSOACC, only where
    that account exists), and enabled accounts that don't need a password. Other lists are for review."""
    bad = []
    added = [c for c in changes or [] if c.get("change") == "added" and now - (c.get("time") or 0) < DAY
             and (c.get("time") or 0) > ack_at and not c.get("covered")]   # covered: Privileged access alerted on it (1.146)
    if priv_level == "off":
        added = []
    for c in added[::-1]:
        bad.append(f"{c['account']} added to {c['group']}")
    k = _ts(dm.get("krbtgt_pwd_set")) if dm.get("krbtgt_pwd_set") else None
    if k and now - k > krbtgt_days * DAY:
        bad.append(f"KRBTGT password last reset {int((now - k) / DAY)} days ago")
    sso = _ts(dm.get("sso_pwd_set")) if dm.get("sso_pwd_set") else None
    if sso and now - sso > sso_days * DAY:
        bad.append(f"Seamless SSO key (AZUREADSSOACC) last rolled over {int((now - sso) / DAY)} days ago")
    nopw = [a for a in dm.get("no_password") or [] if not (ign and ign.has("aduser", a["name"]))]
    if nopw:
        bad.append(f"{len(nopw)} enabled account(s) don't require a password ({', '.join(a['name'] for a in nopw[:3])})")
    if bad:
        lvl = CRIT if added and priv_level == "red" and any(priv_group(c.get("group")) for c in added) else WARN
        return lvl, bad[0] + (f"; {len(bad) - 1} more" if len(bad) > 1 else "")
    priv = {a["name"].lower() for g in dm.get("groups") or [] if g["name"] in PRIVILEGED_GROUPS for a in g["members"] if a["kind"] == "user"}
    parts = [f"{len(priv)} privileged user account(s)"]
    if k:
        parts.append(f"KRBTGT reset {int((now - k) / DAY)} days ago")
    if sso:
        parts.append(f"Seamless SSO key rolled over {int((now - sso) / DAY)} days ago")
    if dm.get("stale_computers") or dm.get("stale_users"):
        parts.append(f"{len(dm.get('stale_computers') or [])} stale computer(s), {len(dm.get('stale_users') or [])} stale user(s) to review")
    return OK, "; ".join(parts)


_MK_LIST: tuple[str, str] | None = None


def machine_key_list() -> tuple[str, str]:
    """(version, comma-separated hash prefixes) of Microsoft's publicly disclosed machine keys (machinekeys.txt)."""
    global _MK_LIST
    if _MK_LIST is None:
        ver, hs = "", []
        try:
            for line in (Path(__file__).parent / "machinekeys.txt").read_text().splitlines():
                if line.startswith("# version:"):
                    ver = line.split(":", 1)[1].strip()
                elif re.fullmatch(r"[0-9A-F]{16}", line.strip()):
                    hs.append(line.strip())
        except OSError:
            pass
        _MK_LIST = (ver if hs else "", ",".join(hs))
    return _MK_LIST


def machine_key_list_due(report: dict) -> bool:
    """Whether to send the list with this reply: an agent with a fixed key that hasn't the current list."""
    mk = (report.get("checks") or {}).get("machine_keys") if isinstance(report.get("checks"), dict) else None
    if not isinstance(mk, dict) or not mk.get("keys"):
        return False
    ver = machine_key_list()[0]
    return bool(ver) and str(mk.get("list") or "") != ver


BROWSER_STALE = 7 * DAY   # an updater task that hasn't run for this long (the computer up for over a day) is stuck
BROWSER_POLICY = {0: "updates turned off", 1: "always allow updates", 2: "manual updates only", 3: "automatic silent updates only"}


def _short_day(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%d %b").lstrip("0")


def browser_problems(b: dict, now: float, mecm: bool, booted: float | None) -> list[str]:
    """Why this browser can't update itself, in plain words; empty when it can (or Configuration Manager does it).
    Group Policy / Intune: UpdateDefault, or the browser's own Update{app} (which wins): 0 off, 1 always, 2 manual
    (only when someone opens About), 3 automatic silent only. AutoUpdateCheckPeriodMinutes 0 turns checking off."""
    short = b["name"].split()[-1]   # Chrome, Edge
    pol = b.get("policy")
    if pol == 0:
        return [] if mecm else [f"{short}'s updates are turned off by policy, and there's no Configuration Manager client here to update it instead"]
    if pol == 2:
        return [f"{short} only updates when someone opens its About page (policy: manual updates only)"]
    if b.get("check_minutes") == 0:
        return [f"{short}'s automatic update checks are turned off by policy (AutoUpdateCheckPeriodMinutes 0)"]
    out = []
    tasks = b.get("tasks") or []
    on = [t for t in tasks if t.get("state", "").lower() != "disabled"]
    if not tasks:
        out.append(f"{short}'s update task is missing, so nothing starts its updater")
    elif not on:
        out.append(f"{short}'s update task is disabled, so {short} doesn't update")
    else:
        last = max((_ts(t["last_run"]) or 0 for t in on if t.get("last_run")), default=0)
        settled = booted is not None and now - booted > DAY   # just switched on after a while off: give it a chance
        if settled and not last:
            out.append(f"{short}'s update task has never run")
        elif settled and now - last > BROWSER_STALE:
            out.append(f"{short}'s update task hasn't run since {_short_day(last)}")
    svcs = b.get("services") or []
    if svcs and all(v.get("start", "").lower() == "disabled" for v in svcs):
        out.append(f"{short}'s update service is disabled")
    return out


def browser_check(rows: list, now: float, mecm: bool, booted: float | None, ign: "Ignore | None" = None) -> dict | None:
    """Browser updates: amber when Chrome or Edge can't update itself, saying why; an update that's downloaded and
    only waiting for the browser to be closed and opened again is said, not alerted."""
    if not rows:
        return None
    bad, notes = [], []
    for b in rows:
        if ign and ign.has("browser", b["name"]):
            continue
        bad += browser_problems(b, now, mecm, booted)
        if b.get("staged") and b["staged"] != b.get("version"):
            what = f"{b['name']} {b['staged']} is" if b["staged"] != "?" else f"An update to {b['name']} is"
            notes.append(f"{what} ready: it finishes when {b['name'].split()[-1]} is next closed and opened")
        elif b.get("policy") == 0 and mecm:
            notes.append(f"{b['name']} is updated through Software Center (its own updates are off by policy)")
    if bad:
        return _check("browsers", "Browser updates", WARN, "; ".join(bad + notes))
    names = " and ".join(b["name"].split()[-1] for b in rows)
    return _check("browsers", "Browser updates", OK, "; ".join(notes) or f"{names} update{'s' if len(rows) == 1 else ''} {'itself' if len(rows) == 1 else 'themselves'}")


def browsers_stuck(report: dict, now: float) -> list[str]:
    """Browsers that can't update themselves on this device (for the Vulnerabilities check to say why)."""
    rc = report.get("checks") or {}
    booted = boot_time(report, now)
    return [b["name"] for b in rc.get("browsers") or [] if browser_problems(b, now, bool(rc.get("mecm")), booted)]


def machine_key_state(mk: dict, now: float, days: int = 180, ign: "Ignore | None" = None) -> tuple[str, str]:
    """ASP.NET machine keys on an IIS server. Red for a key on Microsoft's list of publicly disclosed keys (the agent
    compares, so the key never leaves the server); amber for a fixed key unchanged for longer than `days` (0: never).
    A newer fixed key is listed but fine: Exchange, SharePoint and web farms need one."""
    keys = [k for k in mk.get("keys") or [] if not (ign and ign.has("machinekey", k.get("file")))]
    where = lambda k: (k.get("site") or "the server's .NET configuration") + f" ({k.get('file')})"  # noqa: E731
    bad = [k for k in keys if k.get("disclosed")]
    if bad:
        return CRIT, "Publicly disclosed ASP.NET machine key in " + where(bad[0]) + (f"; {len(bad) - 1} more" if len(bad) > 1 else "")
    old = []
    for k in keys:
        t = _ts(k.get("since"))
        if days and t and now - t > days * DAY:
            old.append((int((now - t) / DAY), k))
    if old:
        old.sort(key=lambda x: -x[0])
        n, k = old[0]
        return WARN, f"Fixed ASP.NET machine key unchanged for {n} days in " + where(k) + (f"; {len(old) - 1} more" if len(old) > 1 else "")
    files = mk.get("files") or 0
    nr = len(mk.get("unreadable") or [])
    unread = f"; couldn't read {nr} file(s)" if nr else ""
    if not keys:
        return OK, f"No fixed ASP.NET machine keys ({files} configuration file(s) checked{unread})"
    tail = ("" if mk.get("list") else "; checking against Microsoft's list of disclosed keys from the next report") + unread
    return OK, f"{len(keys)} fixed machine key(s), none disclosed or older than {days} days{tail}" if days else f"{len(keys)} fixed machine key(s), none disclosed{tail}"


EX_NORMALLY_INACTIVE = {"forwardsyncdaemon", "provisioningrps"}
EX_DB_BAD = {"failed", "failedandsuspended", "dismounted", "servicedown"}
EX_DB_WARN = {"suspended", "disconnected", "initializing", "resynchronizing", "seeding", "seedingsource", "dismounting", "mounting"}


def exchange_state(x: dict, now: float, queue_warn: int = 250, hostname: str = "") -> tuple[str, str] | None:
    bad = []  # (level, text)
    comps = x.get("components") or []
    off = [m for m in comps if not m["active"] and m["name"].lower() not in EX_NORMALLY_INACTIVE]
    if any(m["name"].lower() == "serverwideoffline" for m in off):
        bad.append((WARN, "in maintenance mode (ServerWideOffline is inactive)"))
    elif off:
        bad.append((WARN, "component(s) inactive: " + ", ".join(m["name"] for m in off[:4])))
    bp = sorted(x.get("back_pressure") or [], key=lambda e: _ts(e["time"]) or 0)
    if bp:
        last = bp[-1]
        m = re.search(r"\bto (Normal|Medium|High)\b", last["message"], re.I)
        level = m.group(1).capitalize() if m else ("High" if last["id"] in (15006, 15007) else None)
        if level == "High":
            bad.append((CRIT, "back pressure is High: transport has stopped accepting mail"))
        elif level == "Medium":
            bad.append((WARN, "back pressure is Medium: transport is slowing down incoming mail"))
    q = x.get("queues") or {}
    if (q.get("delivery") or 0) >= queue_warn:
        bad.append((WARN, f"{q['delivery']} messages waiting for delivery"))
    if (q.get("submission") or 0) >= max(50, queue_warn // 2):
        bad.append((WARN, f"{q['submission']} messages in the submission queue"))
    if (q.get("poison") or 0) > 0:
        bad.append((WARN, f"{q['poison']} message(s) in the poison queue"))
    if (q.get("unreachable") or 0) >= 10:
        bad.append((WARN, f"{q['unreachable']} messages unreachable"))
    for d in x.get("databases") or []:
        st = d["status"].lower()
        if st in EX_DB_BAD:
            bad.append((CRIT, f"{d['name']} copy {d['status']}" + (f": {d['message'][:80]}" if d.get("message") else "")))
        elif st in EX_DB_WARN:
            bad.append((WARN, f"{d['name']} copy {d['status']}"))
        elif (d.get("copy_queue") or 0) > 10:
            bad.append((WARN, f"{d['name']} copy queue {d['copy_queue']}"))
        if d.get("index", "").lower() in ("failed", "failedandsuspended"):
            bad.append((WARN, f"{d['name']} search index {d['index']}"))
        # Its first choice is this server but it's active elsewhere (after a failover, say): owner, 17 Dec
        if d.get("pref") == 1 and not d.get("active") and d.get("active_on") and st in ("healthy", "mounted", ""):
            bad.append((WARN, f"{d['name']} is active on {d['active_on'].split('.')[0]}, not here, its preferred server"))
    # The cluster's core group should be with the active databases: here, but none of this server's copies are active
    owner = (x.get("cluster_owner") or "").split(".")[0]
    here = str(hostname or "").split(".")[0]
    dbs_ = x.get("databases") or []
    if owner and here and owner.lower() == here.lower() and dbs_ and not any(d.get("active") for d in dbs_):
        elsewhere = sorted({d["active_on"].split(".")[0] for d in dbs_ if d.get("active_on")})
        if elsewhere:
            bad.append((WARN, f"Cluster core group is on this server, but its databases are active on {', '.join(elsewhere)}"))
    if bad:
        bad.sort(key=lambda b: b[0] != CRIT)
        lvl = CRIT if any(b[0] == CRIT for b in bad) else WARN
        return lvl, bad[0][1][0].upper() + bad[0][1][1:] + (f"; {len(bad) - 1} more" if len(bad) > 1 else "")
    parts = []
    if q:
        parts.append(f"{q.get('delivery') or 0} queued")
    dbs = x.get("databases")
    if dbs:
        parts.append(f"{sum(1 for d in dbs if d['status'].lower() == 'mounted')} database(s) mounted, {sum(1 for d in dbs if d['status'].lower() == 'healthy')} copies healthy")
    return OK, "Mail flowing: " + ", ".join(parts) if parts else "No problems found"


SQL_BAD_STATES = {"SUSPECT", "RECOVERY_PENDING", "EMERGENCY"}
# Databases their own application protects or can rebuild: SQL backups of them aren't expected
SQL_SELF_MANAGED = re.compile(r"^(VeeamBackup|VeeamBackupReporting|VeeamOne|VeeamONE\w*|VBR\w*|SUSDB)$", re.I)


def sql_db_state(i: dict, d: dict, now: float, backup_hours: float = 36, ign: "Ignore | None" = None) -> tuple[str, str, str]:
    """(level, state, why) for one database: OK/WARN/CRIT plus a short state for the table."""
    name = d["name"]
    if ign and (ign.has("sqldb", name) or ign.has("sqldb", f"{i['instance']}\\{name}") or ign.has("sqldb", f"{i['instance']}\\*")):
        return OK, "ignored", ""
    if d["state"] in SQL_BAD_STATES:
        return CRIT, "bad", d["state"].replace("_", " ").lower()
    if d["state"] == "OFFLINE":
        return WARN, "offline", "offline"
    if d["state"] != "ONLINE":
        return OK, "other", d["state"].replace("_", " ").lower()  # restoring (log shipping) or recovering
    if d["snapshot"]:
        return OK, "snapshot", "database snapshot"
    if i.get("internal"):  # Windows Internal Database: its role (WSUS, AD FS, RD Broker) looks after backups
        return OK, "ok", "managed by Windows"
    problems = []
    managed = bool(SQL_SELF_MANAGED.match(name))
    if not d["system"] and not managed and i.get("backups_read") and not (d.get("ag") and d.get("ag_preferred") is False):
        last = max((t for t in (_ts(d.get("last_full")), _ts(d.get("last_diff"))) if t), default=None)
        created = _ts(d.get("created"))
        if not (created and now - created < backup_hours * 3600):
            if last is None:
                problems.append("no backup in the last 35 days")
            elif now - last > backup_hours * 3600:
                problems.append(f"last backup {int((now - last) / 3600)} h ago")
    if d["recovery"] in ("FULL", "BULK_LOGGED") and d["log_wait"] == "LOG_BACKUP" and not d["system"]:
        lastlog = _ts(d.get("last_log"))
        if not lastlog or now - lastlog > 24 * 3600:
            size = f" ({d['log_mb']:.0f} MB)" if d.get("log_mb") else ""
            problems.append(f"full recovery, but the log isn't being backed up, so it keeps growing{size}")
    if problems:
        return WARN, "attention", "; ".join(problems)
    return OK, "ok", "backed up by its application" if managed else ""


def sql_state(sql: dict, now: float, backup_hours: float = 36, ign: "Ignore | None" = None) -> tuple[str, str] | None:
    insts = sql.get("instances") or []
    if not insts:
        return None
    bad = []  # (level, text)
    ok_dbs = wid_dbs = 0
    for i in insts:
        n = i["instance"]
        if ign and ign.has("sqldb", f"{n}\\*"):
            continue
        if i.get("internal") and i.get("connect_error"):
            continue  # a role's internal database we can't reach: not worth an alert
        if i.get("connect_error"):
            why = i["connect_error"]
            hint = " (the computer's account, SYSTEM, needs a login)" if re.search(r"login failed", why, re.I) else ""
            bad.append((WARN, f"{n}: can't connect{hint}: {why[:120]}"))
            continue
        for d in i.get("databases") or []:
            lvl, _st, why = sql_db_state(i, d, now, backup_hours, ign)
            if lvl != OK:
                bad.append((lvl, f"{d['name']}: {why}"))
            elif d["state"] == "ONLINE" and not i.get("internal"):
                ok_dbs += 1
            elif d["state"] == "ONLINE":
                wid_dbs += 1
        for j in i.get("jobs") or []:
            if j["enabled"] and j["outcome"] == "failed" and not (ign and ign.has("sqljob", j["name"])):
                t = _ts(j.get("last_run"))
                if t and now - t < 30 * DAY:
                    bad.append((WARN, f"job '{j['name']}' failed"))
        if i.get("denied") and not i.get("internal"):
            bad.append((WARN, f"{n}: can't read {', '.join(i['denied'])} (permission; see Details)"))
    if bad:
        bad.sort(key=lambda b: b[0] != CRIT)
        lvl = CRIT if any(b[0] == CRIT for b in bad) else WARN
        return lvl, bad[0][1] + (f"; {len(bad) - 1} more" if len(bad) > 1 else "")
    backed = all(i.get("backups_read") for i in insts if not i.get("internal"))
    user = [i for i in insts if not i.get("internal")]
    parts = [f"{ok_dbs} database(s) online" + (" and backed up" if backed else "") + (f" on {len(user)} instances" if len(user) > 1 else "")] if user else []
    if wid_dbs:
        parts.append(f"Windows Internal Database: {wid_dbs} database(s) online")
    return OK, "; ".join(parts) or "No databases to check"


def backup_job_key(j: dict) -> str:
    return str(j.get("id") or j.get("name") or "")[:200]


def backup_forgotten(j: dict, forgot: dict) -> bool:
    """Forgotten from the dashboard, and nothing newer has arrived for it since."""
    f = (forgot or {}).get(backup_job_key(j))
    return bool(f) and (_ts(j.get("finished")) or 0) <= (_ts(f.get("finished")) or 0)


POLICY_TYPE = re.compile(r"\b(agent|backup) policy\b", re.I)


def is_policy(j: dict) -> bool:
    """A Veeam agent policy (agents managed by Backup & Replication): its own session only runs when the policy's
    settings are pushed to the computers, so it says nothing about their backups."""
    return bool(POLICY_TYPE.search(str(j.get("type") or ""))) and "\\" not in str(j.get("name") or "")


def policy_computers(jobs: list, others: list) -> list:
    """A backup server's jobs, with each agent policy's computers filled in from Rollcall devices' own agents
    when the server didn't list them itself. others: [(device name, that device's jobs)]. A device's agent names
    a policy's job "<policy> - <computer>". Each becomes its own job, "<policy>\\<computer>", like a copy job's
    sources, marked with the device it came from."""
    jobs = [j for j in jobs if not j.get("from_device")]  # worked out afresh each time
    out = list(jobs)
    for p in jobs:
        if not is_policy(p):
            continue
        name = str(p.get("name") or "")
        if not name or any(str(c.get("name") or "").lower().startswith(name.lower() + "\\") for c in jobs):
            continue  # the server listed its computers itself
        pre = name.lower() + " - "
        for dev, theirs in others:
            for j in theirs or []:
                jn = str(j.get("name") or "")
                if j.get("source") != "Veeam Agent" or not jn.lower().startswith(pre):
                    continue
                comp = jn[len(pre):].strip() or dev
                out.append({k: j.get(k) for k in ("result", "finished", "last_success", "runs", "detail", "retry", "issue", "session", "fails")}
                           | {"source": "Veeam Agent", "id": f"{p.get('id') or name}\\{comp}", "name": f"{name}\\{comp}",
                              "type": "Agent backup", "from_device": dev})
    return out


def unscheduled_policies(reports) -> set:
    """Veeam agent policies that, by their Veeam servers' agents, have no schedule (agent 1.0.74 on)."""
    out = set()
    for r in reports:
        for j in ((((r or {}).get("checks") or {}).get("backups") or {}).get("jobs") or []):
            if j.get("scheduled") is False and "\\" not in str(j.get("name") or "") and j.get("name"):
                out.add(str(j["name"]))
    return out


def backup_jobs_view(jobs: list, forgot: dict | None = None, acked: dict | None = None, manual: dict | None = None,
                     unscheduled: set | None = None) -> list:
    """Veeam jobs as the checks should judge them.

    A backup copy job that copies several source jobs logs each source's copy as its own job,
    "<copy job>\\<source job>", and the copy job itself only logs a result when one of its own
    sessions ends (e.g. "Retry of Backup Copy job 'X' finished with Failed"). That can be hours
    or days later, so its failure would otherwise stick after every copy since has succeeded.
    It counts as superseded once copies have finished since it, and none of those failed.
    "Retry of " is also dropped from the type ("Retry of Backup Copy" -> "Backup Copy")."""
    out = []
    for j in jobs:
        if backup_forgotten(j, forgot):
            continue
        j = dict(j)
        a = (acked or {}).get(backup_job_key(j))
        if a and str(j.get("result") or "").lower() == "warning" and str(a.get("finished") or "") == str(j.get("finished") or ""):
            j["acked"] = {"by": a.get("by") or "", "at": a.get("at")}  # this run's warning: seen (backup_job_state)
        o = (acked or {}).get("overdue:" + backup_job_key(j))
        if o and str(o.get("finished") or "") == str(j.get("finished") or ""):
            j["overdue_acked"] = {"by": o.get("by") or "", "at": o.get("at")}  # overdue, and seen: until it runs again
        mh = (manual or {}).get(backup_job_key(j))
        if mh:
            j["manual"] = {"by": mh.get("by") or "", "at": mh.get("at")}       # run by hand: no overdue alert
        elif j.get("scheduled") is False:
            j["manual"] = {"policy": True}   # a Veeam agent policy (or its computer) with no schedule: run by hand
        elif unscheduled and str(j.get("source") or "") == "Veeam Agent":
            # A computer's own Veeam Agent job, "<policy> - <computer>", from a policy the Veeam server says isn't scheduled
            nm = str(j.get("name") or "").lower()
            if any(nm.startswith(p.lower() + " - ") for p in unscheduled):
                j["manual"] = {"policy": True}
        if str(j.get("type") or "").startswith("Retry of "):
            j["type"] = j["type"][len("Retry of "):]
        out.append(j)
    for j in out:
        name, res = str(j.get("name") or ""), str(j.get("result") or "").lower()
        if not name or "\\" in name:
            continue
        kids = [c for c in out if str(c.get("name") or "").lower().startswith(name.lower() + "\\")]
        if is_policy(j):
            j["policy"] = len(kids)  # 0: its computers' backups aren't visible here (backup_job_state)
        if kids:
            # Its copies are each checked for being overdue; the copy job itself only logs now and
            # then, so judge it by them: last success is the latest successful copy, and no overdue of its own.
            # An agent policy the same: by its computers' backups, not its own settings sessions.
            j["copies"] = len(kids)
            ok = [c.get("last_success") for c in kids if _ts(c.get("last_success"))]
            best = max(ok + [j.get("last_success")] if _ts(j.get("last_success")) else ok, key=_ts, default=None)
            if best:
                j["last_success"] = best
        if res not in ("failed", "warning", "stopped", "disconnected"):
            continue
        since = [c for c in kids if _ts(c.get("finished")) and _ts(j.get("finished")) and _ts(c.get("finished")) > _ts(j.get("finished"))]
        if since and all(str(c.get("result") or "").lower() in ("success", "warning") for c in since):
            j["superseded"] = {"result": j.get("result"), "finished": j.get("finished")}
            j["result"], j["detail"] = "Success", f"Last run {res}; {len(since)} copy session(s) have succeeded since"
            j["last_success"] = max((c.get("finished") for c in since), key=_ts)
    return out


# Veeam warns on every run once a backup repository's free space drops below its threshold, though the backup itself
# worked ("Backup repository is getting low on free disk space (803.4 GB free of 18.0 TB)"). A warning that says only
# that isn't a failed backup: shown, not alerted (owner's request, 5 Dec). Running out altogether fails the job.
REPO_SPACE = re.compile(r"(?i)\brepositor(y|ies)\b.*\b(low on (free )?(disk )?space|running (low|out) of (free )?(disk )?space|free (disk )?space is (low|below))")


def repo_space_only(j: dict) -> str | None:
    """When a job's warning is only its repository running low on space: that line, else None."""
    iss = j.get("issue") or {}
    lines = [str(j.get("detail") or "")]   # Veeam Agent jobs (on the computer itself) give the reason here
    lines += [x.get("text") or "" for x in iss.get("log") or []]
    lines += [x.get("reason") or "" for x in iss.get("objects") or [] if x.get("reason")]
    lines += [d for x in iss.get("objects") or [] for d in x.get("details") or []]
    lines = [x.strip() for x in lines if x and x.strip()]
    hits = [x for x in lines if REPO_SPACE.search(x)]
    return hits[0] if hits and len(hits) == len(lines) else None


RETRY_HOLD = 3 * 3600   # a failed run Veeam will retry is amber this long; no success by then and it's red


def backup_job_state(j: dict, now: float) -> tuple[str, str]:
    """(level, why) for one Veeam job: its last result, and whether it's overdue.

    A failed run Veeam says it will retry is amber, for RETRY_HOLD at most: its retries can't succeed if they never
    run or never report, e.g. a backup server that switches itself off at a set time (owner's report, 9 Dec). And a
    run stopped part-way after failed tries (`fails`, from the agent: failed runs since the last that didn't fail) is
    the job failing, not someone cancelling it: red."""
    res = (j.get("result") or "").lower()
    if j.get("source") == "Microsoft 365" and j.get("enabled") is False:
        return OK, "disabled"
    fails = int(j.get("fails") or 0) if str(j.get("fails") or "0").isdigit() else 0
    if res == "failed":
        if not j.get("retry"):
            return CRIT, f"failed {fails} times in a row" if fails > 1 else "failed"
        done = _ts(j.get("finished"))
        if done and now - done > RETRY_HOLD:
            return CRIT, f"failed, and no successful retry in {int((now - done) // 3600)} h"
        return WARN, "failed, will be retried"
    if res == "stopped" and fails:
        return CRIT, f"failed {fails} time{'s' if fails > 1 else ''}, then the last try was stopped (cancelled, or the server shut down)"
    if res in ("stopped", "disconnected", "notconfigured"):
        return WARN, res
    if j.get("source") == "Microsoft 365":
        nxt = _ts(j.get("next_run"))
        if nxt and now > nxt + 2 * 3600 and res not in ("running", "queued"):
            return WARN, "missed its scheduled run"
    elif j.get("policy") is not None:
        pass  # an agent policy: its own sessions only push settings; its computers are judged one by one
    elif j.get("manual") or j.get("overdue_acked"):
        pass  # run by hand (or its being overdue acknowledged, until it runs again): not expected on a schedule
    elif not j.get("copies"):  # a copy job with per-source copies is judged by them (backup_jobs_view)
        last = _ts(j.get("last_success")) or _ts(j.get("finished"))
        runs = sorted(t for t in (_ts(x) for x in j.get("runs") or []) if t)
        gaps = sorted(b - a for a, b in zip(runs, runs[1:]) if b - a > 600)
        limit = 8 * 86400
        if len(gaps) >= 2:  # learn the job's rhythm from its recent runs
            limit = min(35 * 86400, max(26 * 3600, 1.5 * gaps[len(gaps) // 2] + 2 * 3600))
        if last and now - last > limit:
            return WARN, f"no successful run for {int((now - last) // 3600)} h"
    if res == "warning":
        if j.get("acked"):  # acknowledged: green until a later run warns or fails again (owner's request, 26 Nov)
            return OK, "warning acknowledged"
        space = repo_space_only(j)
        if space:   # the backup worked; its repository is getting full: said, not alerted
            return OK, f"backed up; warning only that the repository is low on space ({re.sub(r'(?i)^.*?space\s*', '', space).strip(' ()') or space})"
        return WARN, "finished with warnings"
    return OK, ""


# Programs that keep most of a server's memory for themselves by design: memory limits there need setting by hand.
MEMORY_HUNGRY_ROLES = ("SQL Server", "Exchange")


def resource_limits(opts: dict, settings: dict) -> dict:
    """The memory and CPU limits for a device: its own (set in Details) or the add-on's. 0 is off."""
    own = settings.get("resources") or {}
    pick = lambda k, opt, dflt: float(own[k]) if own.get(k) is not None else float(opts.get(opt, dflt))
    return {"off": own.get("off") is True, "mem_warn": pick("mem_warn", "agent_memory_warn", 90),
            "mem_crit": pick("mem_crit", "agent_memory_crit", 95), "cpu_warn": pick("cpu_warn", "agent_cpu_warn", 90),
            "cpu_reports": max(1, int(opts.get("agent_cpu_reports", 3))),
            "mem_own": own.get("mem_warn") is not None or own.get("mem_crit") is not None}


def resources_state(report: dict, opts: dict, settings: dict) -> tuple[str, str] | None:
    """Memory, CPU and (routers) load against their limits: (level, detail), or None if off or not reported.

    Memory: amber at mem_warn % used, red at mem_crit. CPU: amber when it's at cpu_warn or more in the last
    cpu_reports reports (settings["cpu_recent"], newest first): each reading is a moment, so one spike doesn't
    count, and busy isn't broken, so never red. A router (agent_kind "sh") is amber when its 15-minute load is
    above its number of CPU cores. Memory is left alone on SQL Server and Exchange, which keep most of the
    memory by design, unless the device has its own memory limits."""
    lim = resource_limits(opts, settings)
    if lim["off"]:
        return None
    tot, free, cpu = report.get("mem_total_mb"), report.get("mem_free_mb"), report.get("cpu_pct")
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
    mem = round(100 * (1 - free / tot), 1) if num(tot) and num(free) and tot > 0 and 0 <= free <= tot else None
    cpu = float(cpu) if num(cpu) and 0 <= cpu <= 100 else None
    if mem is None and cpu is None:
        return None
    level, bad, info = OK, [], []
    hungry = next((r for r in report.get("roles") or [] if r in MEMORY_HUNGRY_ROLES), None)
    if mem is not None:
        if hungry and not lim["mem_own"]:
            info.append(f"memory {mem:g}% used (not checked: {hungry} keeps memory for itself)")
        elif lim["mem_crit"] and mem >= lim["mem_crit"]:
            level = CRIT
            bad.append(f"memory {mem:g}% used (red at {lim['mem_crit']:g}%)")
        elif lim["mem_warn"] and mem >= lim["mem_warn"]:
            level = WARN
            bad.append(f"memory {mem:g}% used (amber at {lim['mem_warn']:g}%)")
        else:
            info.append(f"memory {mem:g}% used")
    if cpu is not None:
        n = lim["cpu_reports"]
        recent = [float(x) for x in (settings.get("cpu_recent") or [cpu])][:n]
        busy = lim["cpu_warn"] and len(recent) >= n and all(x >= lim["cpu_warn"] for x in recent)
        b = settings.get("backup") or {}
        why = backup_label(settings, b.get("at") or b.get("now")) if busy else None
        if why:   # busy while it's being backed up: expected, shown but not alerted
            info.append(f"CPU {cpu:g}% during the {why}")
        elif busy:
            level = level if level == CRIT else WARN
            bad.append(f"CPU {cpu:g}%, at {lim['cpu_warn']:g}% or more in the last {n} report{'s' if n > 1 else ''}")
        else:
            info.append(f"CPU {cpu:g}%")
    load, cores = report.get("load"), report.get("cpu_cores")
    if report.get("agent_kind") == "sh" and isinstance(load, list) and len(load) == 3 and num(load[2]) and num(cores) and cores > 0:
        if load[2] > cores:
            level = level if level == CRIT else WARN
            bad.append(f"15-minute load {load[2]:.2f} on {int(cores)} CPU core{'s' if cores > 1 else ''}")
        else:
            info.append(f"load {load[2]:.2f}")
    text = "; ".join(bad) if bad else ", ".join(info)
    return level, text[0].upper() + text[1:]


_OWNED = re.compile(r"^.+? was owned by (.+)$")
_ACCESS = re.compile(r"^(.+?) had access to .+$")


def integrity_who(what: list) -> dict:
    """Who changed the agent's folder, from what the agent found (its wording, Windows and Linux):
    "the agent folder was owned by CONTOSO\\admin" -> who; "CONTOSO\\admin, BUILTIN\\Users had access to ..." -> access;
    "agent.log could be read by others (644)" -> opened. Windows doesn't record who changed permissions (without
    auditing), but taking ownership to change them leaves the owner, so that's the "who"."""
    who, access, opened = [], [], False
    for w in what or []:
        m = _OWNED.match(w)
        if m:
            who.append(m.group(1).strip())
            continue
        m = _ACCESS.match(w)
        if m:
            access += [x.strip() for x in m.group(1).split(",") if x.strip()]
        elif " by others" in w:
            opened = True
    who = list(dict.fromkeys(who))[:3]
    return {"who": who, "access": [a for a in dict.fromkeys(access) if a not in who][:5], "opened": opened}


def integrity_by(g: dict) -> str:
    """' by CONTOSO\\admin', ' to give BUILTIN\\Users access', ' so others could read them', or ''."""
    if g.get("who"):
        return " by " + " and ".join(g["who"])
    if g.get("access"):
        return " to give " + ", ".join(g["access"]) + " access"
    return " so others could read them" if g.get("opened") else ""


def _clock(ts: float) -> str:
    """'19:03 on 19 Nov'."""
    t = time.localtime(ts)
    return f"{time.strftime('%H:%M', t)} on {t.tm_mday} {time.strftime('%b', t)}"


# The Mac agent's security basics (1.143), in the order they're listed
MACSEC = {"filevault": "FileVault", "firewall": "Firewall", "gatekeeper": "Gatekeeper", "sip": "System Integrity Protection"}


# Windows Update items that never need a restart: browsers' and Defender's own updates, and the removal tool
NO_RESTART_UPDATES = re.compile(r"Microsoft Edge|WebView2|Security Intelligence Update|Malicious Software Removal Tool|"
                                r"Microsoft Defender Antivirus|Update for Microsoft Defender", re.I)


def evaluate(report: dict, opts: dict, now: float | None = None, settings: dict | None = None) -> dict:
    """Turn one agent report into {"checks": [...], "notable": {...}}.

    checks: state checks shown as chips (ok / warn / crit).
    notable: items to alert on as they arrive (events, security, malware).
    settings: per-server overrides from the dashboard:
              {"ignore": ["service:Spooler", ...], "disks": {"D:": {"warn": 8, "crit": 3}}}
    """
    now = now or _now()
    settings = settings or {}
    ign = Ignore(list(opts.get("agent_ignore") or []) + list(settings.get("ignore") or []) + folder_entries(opts.get("secret_ignore_folders")))
    checks = []

    # Disk space: each volume against its own thresholds (dashboard override or default).
    warn_default = float(opts.get("agent_disk_warn", 15))
    crit_default = float(opts.get("agent_disk_crit", 5))
    overrides = {disk_key(k): v for k, v in (settings.get("disks") or {}).items()}
    vols = []
    for d in report.get("disks") or []:
        try:
            size, free = float(d.get("size_gb") or 0), float(d.get("free_gb") or 0)
        except (TypeError, ValueError):
            continue
        if size < 0.5 or ign.has("disk", d.get("name", "")):
            continue
        o = overrides.get(disk_key(d.get("name")), {})
        warn = float(o["warn"]) if o.get("warn") is not None else warn_default
        crit = float(o["crit"]) if o.get("crit") is not None else crit_default
        pct = round(100 * free / size, 1)
        lvl = CRIT if pct < crit else WARN if pct < warn else OK
        vols.append({"name": d.get("name"), "pct": pct, "free_gb": free, "size_gb": size,
                     "warn": warn, "crit": crit, "level": lvl})
    if vols:
        order = [OK, WARN, CRIT]
        level = max((v["level"] for v in vols), key=order.index)
        low = [v for v in vols if v["level"] != OK]
        if low:
            detail = ", ".join(f"{v['name']} {v['pct']:g}% free ({v['free_gb']:g} GB)"
                               for v in sorted(low, key=lambda v: (-order.index(v["level"]), v["pct"])))
        else:
            worst = min(vols, key=lambda v: v["pct"])
            detail = f"Lowest: {worst['name']} {worst['pct']:g}% free"
        checks.append(_check("disk", "Disk", level, detail, info={"volumes": vols}))

    res = resources_state(report, opts, settings)
    if res:
        checks.append(_check("resources", "Resources", res[0], res[1], confirm=res[0] == CRIT))

    # Services: role services that stopped are red after two reports;
    # other stopped automatic services are amber (worth a look, no alert).
    linux = report.get("os_family") == "linux"
    svc = report.get("services") or {}
    watched = [s for s in svc.get("watched") or [] if not ign.has("service", s.get("name"))]
    # Windows starts Automatic (Delayed Start) services a couple of minutes after it starts, so they
    # don't count as stopped until it's been up for DELAYED_START_GRACE.
    up = report.get("uptime_s")
    starting = (lambda s: s.get("delayed") is True and isinstance(up, (int, float)) and 0 <= up < DELAYED_START_GRACE)
    down = [s for s in watched if s.get("state") != "Running" and not starting(s)]
    other = [s for s in svc.get("stopped_auto") or [] if not ign.has("service", s.get("name")) and not starting(s)]
    waiting = [s for s in watched if s.get("state") != "Running" and starting(s)]
    running = (f"{len(watched) - len(waiting)} of {len(watched)} watched services running; still starting after a restart "
               "(delayed start): " + ", ".join(s.get("display") or s.get("name") for s in waiting)) if waiting else \
              f"All {len(watched)} watched services running"
    if down:
        checks.append(_check("services", "Services", CRIT,
                             "Stopped: " + ", ".join(s.get("display") or s.get("name") for s in down),
                             confirm=True))
    elif other:
        # Just what's wrong (owner, 9 Dec): the watched ones running is the OK case, not news here
        checks.append(_check("services", "Services", WARN,
                             ("Failed systemd units: " if linux else "Set to start automatically but stopped: ")
                             + ", ".join(s.get("display") or s.get("name") for s in other[:8])
                             + (f" and {len(other) - 8} more" if len(other) > 8 else "")))
    else:
        checks.append(_check("services", "Services", OK,
                             running if watched else
                             ("No failed systemd units" if linux else "No stopped automatic services")))

    # Updates: reboot pending or not patched for a while.
    patch_days = _days_since(report.get("last_patch"), now)
    limit = float(opts.get("agent_patch_days", 60))  # 0 turns the age warning off
    kb = report.get("last_patch_kb")
    bits = []
    finishing = False
    if report.get("pending_reboot"):
        # Only Windows' component servicing asking, nothing installed found: it often clears by itself once an update
        # (Edge's, say) finishes, so not a warning until it has stayed an hour (owner, 15 Dec)
        asked = [str(x) for x in report.get("reboot_reasons") or [] if not str(x).startswith("Files waiting to be replaced")]
        since = (settings or {}).get("reboot_since")
        # Updates that never need a restart (owner, 28 Dec: Edge's own update, installed through Windows Update, showed
        # "Reboot pending" until it cleared by itself) don't count as something installed
        needs = [x for x in report.get("reboot_packages") or [] if not NO_RESTART_UPDATES.search(str(x))]
        finishing = (asked == ["Windows component servicing"] and not needs
                     and isinstance(since, (int, float)) and now - since < 3600)

    if report.get("pending_reboot") and not finishing:
        pk = report.get("reboot_packages") or []
        kbs = [m for x in pk for m in re.findall(r"KB\d{6,8}", x)] or [x if len(x) <= 60 else x[:57] + "..." for x in pk]
        bits.append("Reboot pending" + (f" ({', '.join(kbs[:2])}{f' and {len(kbs) - 2} more' if len(kbs) > 2 else ''})" if kbs else ""))
    if limit > 0 and patch_days is not None and patch_days > limit:
        bits.append(f"last update installed {int(patch_days)} days ago" + (f" ({kb})" if kb else ""))
    sec_upd, pend = report.get("security_updates"), report.get("updates_pending")
    # Ubuntu's unattended-upgrades installs security updates daily, so a few waiting is
    # normal; only flag them once nothing has been installed for a week.
    if isinstance(sec_upd, int) and sec_upd > 0 and (patch_days is None or patch_days > 7):
        bits.append(f"{sec_upd} security update(s) waiting" + (f" ({pend} in all)" if isinstance(pend, int) else ""))
    mac = report.get("platform") == "macos"   # the Mac agent (1.143): macOS's own updates, as for a computer (its
    # recommended ones count as security updates: warned of once nothing has been installed for a week)
    if (report.get("agent_kind") != "sh" or mac) and (bits or patch_days is not None or report.get("os_build")):  # routers: updated by firmware
        if bits:
            detail = "; ".join(bits)
        elif patch_days is not None:
            detail = f"Last update installed {int(patch_days)} day(s) ago" + (f" ({kb})" if kb else "")
            if isinstance(pend, int):
                detail += (f"; {pend} update(s) available" + (f" ({sec_upd} security)" if sec_upd else "")) if pend else "; up to date"
        else:
            detail = f"Build {report.get('os_build')}"
        if finishing and not bits:
            detail += "; Windows is finishing an update"
        checks.append(_check("updates", "Updates", WARN if bits else OK, detail[0].upper() + detail[1:]))
    # Fixes that need a setting as well as the update (1.135, owner 14 Dec)
    if report.get("fixes"):
        fx = [f for f in fix_findings(report) if not ign.has("fix", f["key"])]
        if fx:
            first = fx[0]
            checks.append(_check("fixes", "Fix settings", WARN, f"{len(fx)} fix(es) installed but not turned on: {first['title']} "
                                 f"({', '.join(first['cves'])}, {first['now']})" + (f"; {len(fx) - 1} more" if len(fx) > 1 else "")))
        else:
            checks.append(_check("fixes", "Fix settings", OK, "Every fix that needs a setting is turned on"))

    rc = report.get("checks") or {}
    ms = rc.get("macsec")
    if isinstance(ms, dict) and not ign.has("macsec", "macsec"):
        off = [MACSEC[k] for k in MACSEC if ms.get(k) is False and not ign.has("macsec", k)]
        known = [k for k in MACSEC if isinstance(ms.get(k), bool)]
        if off:
            checks.append(_check("macsec", "Mac security", WARN, f"{', '.join(off)} {'is' if len(off) == 1 else 'are'} off"))
        elif known:
            checks.append(_check("macsec", "Mac security", OK, ", ".join(MACSEC[k] for k in known) + " on"))
    wn = rc.get("wan")
    if wn and wn.get("interfaces") and not ign.has("wan", "wan"):
        res = wan_state(wn, ign)
        checks.append(_check("wan", "Internet (WAN)", res[0], res[1], confirm=res[0] == CRIT))
    iis = rc.get("iis")
    if iis:
        pools = [p for p in iis.get("app_pools") or [] if p.get("state") != "Started" and not ign.has("apppool", p.get("name"))]
        # "Unknown" means IIS couldn't say (e.g. an FTP site on an older agent): not a fault.
        sites = [s for s in iis.get("sites") or [] if s.get("state") not in ("Started", "Unknown")
                 and not ign.has("site", s.get("name"))]
        if pools or sites:
            parts = []
            if pools:
                parts.append("App pools stopped: " + ", ".join(p["name"] for p in pools))
            if sites:
                parts.append("Sites stopped: " + ", ".join(s["name"] for s in sites))
            checks.append(_check("iis", "IIS", CRIT, "; ".join(parts), confirm=True))
        else:
            checks.append(_check("iis", "IIS", OK, f"{len(iis.get('app_pools') or [])} app pools and "
                                 f"{len(iis.get('sites') or [])} sites started"))

    mk = rc.get("machine_keys")
    if mk:
        res = machine_key_state(mk, now, int(opts.get("agent_machine_key_days", 180)), ign)
        checks.append(_check("machinekeys", "ASP.NET machine keys", res[0], res[1]))

    ad = rc.get("ad")
    if ad:
        fails = ad.get("replication") or []
        problems = []
        if fails:
            problems.append("Replication failing with " + ", ".join(
                sorted({(f.get("partner") or "?") for f in fails})))
        if ad.get("sysvol_shared") is False:
            problems.append("SYSVOL not shared")
        if ad.get("netlogon_shared") is False:
            problems.append("NETLOGON not shared")
        checks.append(_check("ad", "AD", CRIT if problems else OK,
                             "; ".join(problems) if problems else
                             f"Replication OK with {ad.get('partners', 0)} link(s); SYSVOL and NETLOGON shared",
                             confirm=True))

    dhcp = rc.get("dhcp")
    if dhcp is not None:
        scopes = [s for s in dhcp if s.get("active", True) and not ign.has("dhcp", s.get("scope"))]
        full = sorted((s for s in scopes if (s.get("in_use_pct") or 0) >= 85), key=lambda s: -s["in_use_pct"])
        level = CRIT if any(s["in_use_pct"] >= 95 for s in full) else WARN if full else OK
        detail = (", ".join(f"{s['scope']} {s.get('name') or ''} {s['in_use_pct']:g}% used ({s.get('free', 0)} free)".replace("  ", " ")
                            for s in full) if full else f"{len(scopes)} active scope(s), all below 85% used")
        checks.append(_check("dhcp", "DHCP", level, detail))

    vms = rc.get("hyperv")
    if vms is not None:
        vms = [v for v in vms if not ign.has("vm", v.get("name"))]
        bad = [v for v in vms if "critical" in (v.get("state") or "").lower()]
        running = sum(1 for v in vms if (v.get("state") or "").lower() == "running")
        left = backup_checkpoints_left(vms, settings, now)
        detail = ("Critical state: " + ", ".join(f"{v['name']} ({v['state']})" for v in bad)) if bad else f"{running} of {len(vms)} VMs running"
        if left:
            detail += "; " + "; ".join(left)
        checks.append(_check("hyperv", "Hyper-V", CRIT if bad else WARN if left else OK, detail))

    if isinstance(rc.get("firewall"), dict):
        checks.append(firewall_check(rc["firewall"], ign))
        if (fu := firewall_update_check(rc["firewall"], ign)):
            checks.append(fu)
    if isinstance(rc.get("temps"), dict) and (tc := temps_check(rc["temps"])):
        checks.append(tc)
    if isinstance(rc.get("proxmox"), dict):
        checks.append(proxmox_check(rc["proxmox"], opts))
    if isinstance(rc.get("pbs"), dict):
        checks.append(pbs_check(rc["pbs"]))
    mode = str(opts.get("agent_weak_tls", "warn"))
    sc = service_check(report.get("service"), now or time.time())
    if sc:
        checks.append(sc)
    tc = tls_check(rc.get("tls"), "show" if settings.get("weak_tls_ok") and mode != "off" else mode, ign)
    if tc:
        checks.append(tc)
    bc = browser_check(rc.get("browsers"), now or time.time(), bool(rc.get("mecm")), boot_time(report, now or time.time()), ign)
    if bc:
        checks.append(bc)
    rw = rc.get("rdweb")
    if isinstance(rw, dict):   # 1.139: amber when Microsoft has a newer web client than users get; Ignore turns that off
        upd, line = rdweblib.state(rw, rw.get("latest"))
        checks.append(_check("rdweb", "RD web client", WARN if upd and not ign.has("update", "RD web client") else OK, line))
    cp = rc.get("cyberpanel")
    if isinstance(cp, dict) and cp.get("version"):   # 1.141: amber when a newer CyberPanel is out; Ignore turns that off
        upd, line = cplib.state(cp, cp.get("latest"))
        checks.append(_check("cyberpanel", "CyberPanel", WARN if upd and not ign.has("update", "CyberPanel") else OK, line))
    fc = feature_update_check(rc.get("featureupd"), report, now, ign)
    if fc:
        checks.append(fc)
    mc = mecm_check(rc.get("mecm"), now)
    if mc and not ign.has("update", "MECM"):
        checks.append(mc)
    sc = sfc_check(rc.get("sfc"), opts.get("agent_sfc_ignore", SFC_DEFAULT_IGNORE), settings.get("sfc_ignore"), boot_time(report, now))  # turned off in its details, not by Ignore
    if sc:
        checks.append(sc)

    printers = rc.get("printers")
    if printers:
        bad = [p for p in printers if (p.get("status") or "Normal") not in ("Normal", "0", "") and not ign.has("printer", p.get("name"))]
        checks.append(_check("printers", "Printers", WARN if bad else OK,
                             ", ".join(f"{p['name']}: {p['status']}" for p in bad) if bad
                             else f"{len(printers)} shared printer(s) ready"))

    im = rc.get("immich")
    if im:
        ver = f" {im['version']}" if im.get("version") else ""
        if not im.get("ping"):
            checks.append(_check("immich", "Immich", CRIT,
                                 f"Immich not answering at {im.get('url')}" + (f": {im['error']}" if im.get("error") else ""),
                                 confirm=True))
        else:
            qs = im.get("queues") or []
            failed = [q for q in qs if (q.get("failed") or 0) > 0]
            paused = [q for q in qs if q.get("paused")]
            busy = sum((q.get("active") or 0) + (q.get("waiting") or 0) for q in qs)
            bits, level = [], OK
            if paused:
                level = WARN
                bits.append("paused: " + ", ".join(q["name"] for q in paused))
            if failed:
                level = WARN
                bits.append("failed jobs: " + ", ".join(f"{q['name']} ({q['failed']})" for q in failed))
            if im.get("api_error"):
                bits.append(im["api_error"])
            if immich_update(im) and not ign.has("update", "immich"):
                level = max(level, WARN, key=[OK, WARN, CRIT].index)
                bits.insert(0, f"update available: v{im['latest']} (running v{im.get('version')})")
            if not bits:
                bits.append(f"{busy} job(s) queued" if qs else "API answering")
            checks.append(_check("immich", "Immich", level, f"Immich{ver}: " + "; ".join(bits)))

    st = rc.get("storage")
    if st:
        crit, warn, total = [], [], 0
        bad_words = ("lost communication", "failed", "detached", "incomplete", "missing", "error", "no redundancy")
        for d in st.get("physical") or []:
            nm = f"{d.get('name') or 'Disk'}" + (f" ({d.get('serial')})" if d.get("serial") else "")
            if ign.has("storage", d.get("name")) or ign.has("storage", d.get("serial")):
                continue
            total += 1
            h, s_ = (d.get("health") or "").lower(), (d.get("status") or "").lower()
            if h == "unhealthy" or any(w in s_ for w in bad_words):
                crit.append(f"disk {nm}: {d.get('status') or d.get('health')}")
            elif h == "warning" or "predictive" in s_:
                warn.append(f"disk {nm}: {d.get('status') or d.get('health')}")
        for v in st.get("virtual") or []:
            if ign.has("storage", v.get("name")):
                continue
            total += 1
            h, s_ = (v.get("health") or "").lower(), (v.get("status") or "").lower()
            label = f"{v.get('name')}" + (f" ({v.get('layout')})" if v.get("layout") else "")
            # Storage Spaces reports a failed disk as Degraded with health Warning; an
            # mdadm array that's already rebuilding says so, and is only amber.
            if h == "unhealthy" or ("degraded" in s_ and "rebuild" not in s_) or any(w in s_ for w in bad_words):
                crit.append(f"{label}: {v.get('status') or v.get('health')}")
            elif h == "warning":
                warn.append(f"{label}: {v.get('status') or v.get('health')}")
        for v in st.get("volumes") or []:
            name = f"{v.get('letter')}:" if v.get("letter") else (v.get("label") or v.get("volume"))
            if ign.has("storage", name) or ign.has("storage", v.get("volume")):
                continue
            total += 1
            s_ = (v.get("status") or "").lower()
            desc = f"{v.get('type')} {name} {v.get('status')}"
            if s_ in ("failed rd", "failed", "missing") or "fail" in s_:
                crit.append(desc.replace("Failed Rd", "failed redundancy (a disk has failed)"))
            elif s_ in ("rebuild", "resynching", "regenerating", "at risk") or s_ not in ("healthy", ""):
                warn.append(desc)
        for d in st.get("dyn_disks") or []:
            if ign.has("storage", d.get("disk")):
                continue
            crit.append(f"{d.get('disk')}: {d.get('status')}")
        for d in st.get("drives") or []:
            if ign.has("storage", d.get("name")):
                continue
            (warn if "pred" in (d.get("status") or "").lower() else crit).append(f"{d.get('name')}: {d.get('status')}")
        warn += [w for w in st.get("warnings") or [] if not ign.has("storage", w)]
        if crit or warn or total:
            if crit:
                checks.append(_check("storage", "Storage", CRIT, "; ".join(crit + warn), confirm=True))
            elif warn:
                checks.append(_check("storage", "Storage", WARN, "; ".join(warn)))
            else:
                checks.append(_check("storage", "Storage", OK, f"{total} disk(s) and array(s) healthy"))

    bk = rc.get("backups")
    if bk is not None:
        now_ = now or time.time()
        bad, warn, n = [], [], 0
        # "Runs by hand" and agent policies with no schedule, as the Backups table has them (owner's report, 9 Dec: the
        # table said Success, the check said no successful run for 42 h)
        for j in backup_jobs_view(bk.get("jobs") or [], settings.get("backup_forgot"), settings.get("backup_ack"),
                                  settings.get("backup_manual"), settings.get("backup_unscheduled")):
            if ign.has("backup", j.get("name")):
                continue
            n += 1
            lvl, why = backup_job_state(j, now_)
            if lvl == CRIT:
                bad.append(f"{j['name']}: {why}")
            elif lvl == WARN:
                warn.append(f"{j['name']}: {why}")
        if bad:
            checks.append(_check("backups", "Backups", CRIT, "; ".join(bad + warn)))
        elif warn:
            checks.append(_check("backups", "Backups", WARN, "; ".join(warn)))
        elif n:
            checks.append(_check("backups", "Backups", OK, f"All {n} job(s) OK"))

    # Server hardware from Dell OpenManage (power supplies, fans, temperatures, memory...).
    hw = [h for h in ((st or {}).get("hardware") or []) if not ign.has("hardware", h.get("component"))]
    if hw:
        # "Hardware Log" is how full the server's event log is, not a fault: shown in
        # Details, but it doesn't change the check.
        bad = [h for h in hw if (h.get("severity") or "Ok").lower() not in ("ok", "")
               and (h.get("component") or "").lower() != "hardware log"]
        crit_hw = [h for h in bad if (h.get("severity") or "").lower() in ("critical", "non-recoverable")]
        if bad:
            checks.append(_check("hardware", "Hardware", CRIT if crit_hw else WARN,
                                 "; ".join(f"{h.get('component')}: {h.get('severity')}" for h in bad), confirm=bool(crit_hw)))
        else:
            checks.append(_check("hardware", "Hardware", OK, f"All {len(hw)} components OK (OpenManage)"))

    laps = rc.get("laps")
    if laps and not ign.has("laps", "laps"):
        level, detail, info = laps_state(laps, now, float(opts.get("agent_laps_overdue_days", 3)))
        if level != OK:
            level, detail, info = laps_context(level, detail, info, laps, rc, report.get("uptime_s"), now)
        checks.append(_check("laps", "LAPS", level, detail, confirm=level == CRIT, info=info))

    dm = rc.get("domain")
    if dm and not ign.has("domain", "domain"):
        res = domain_state(dm, settings.get("domain_changes") or [], now, int(opts.get("agent_krbtgt_days", 180)), ign,
                           settings.get("domain_ack") or 0, int(opts.get("agent_sso_key_days", 30)), str(opts.get("agent_priv_alert") or "red"))
        checks.append(_check("domain", "Domain security", res[0], res[1]))

    ex = rc.get("exchange")
    if ex and not ign.has("exchange", "exchange"):
        res = exchange_state(ex, now, int(opts.get("agent_exchange_queue_warn", 250)), str(report.get("hostname") or ""))
        if res:
            checks.append(_check("exchange", "Exchange", res[0], res[1], confirm=res[0] == CRIT))

    if (report.get("security") or {}).get("admins") is not None and not ign.has("privileged", "privileged"):
        lvl, txt, items = privileged_state(settings.get("admin_changes") or [], settings.get("priv_events") or [], now,
                                           settings.get("priv_ack") or 0, str(opts.get("agent_priv_alert") or "red"),
                                           bool(report.get("workstation")), ign, linux)
        checks.append(_check("privileged", "Privileged access", lvl, txt, confirm=False))

    gch = rc.get("gpo_changes")
    if gch and not ign.has("gpochanges", "gpochanges"):
        res = gpo_changes_state(gch.get("audit"), settings.get("gpo_changes") or [], now, settings.get("gpo_ack") or 0,
                                opts.get("agent_gpo_alert", True) is not False)
        checks.append(_check("gpochanges", "Group Policy changes", res[0], res[1]))

    gp = rc.get("gpo")
    if gp and not ign.has("gpo", "gpo"):
        res = gpo_state(gp, now)
        if res:
            checks.append(_check("gpo", "Group Policy", res[0], res[1]))
    tm = rc.get("time")
    if tm and not ign.has("time", "time"):
        res = time_state(tm, float(opts.get("agent_time_warn_seconds", 60)), float(opts.get("agent_time_crit_seconds", 240)))
        checks.append(_check("time", "Time", res[0], res[1], confirm=res[0] == CRIT))

    dr = rc.get("dfsr")
    if dr and not ign.has("dfsr", "dfsr"):
        res = dfsr_state(dr, now, ign, dfsr_quiet(settings))
        checks.append(_check("dfsr", "DFS Replication", res[0], res[1], confirm=res[0] == CRIT))

    sv = rc.get("sysvol")
    if sv and not ign.has("sysvol", "sysvol"):
        res = sysvol_state(sv, now, dfsr_quiet(settings))
        checks.append(_check("sysvol", "SYSVOL replication", res[0], res[1], confirm=res[0] == CRIT))

    sq = rc.get("sql")
    if sq and not ign.has("sqldb", "sql"):
        res = sql_state(sq, now, float(opts.get("agent_sql_backup_hours", 36)), ign)
        if res:
            checks.append(_check("sql", "SQL Server", res[0], res[1], confirm=res[0] == CRIT))

    tk = rc.get("tasks")
    if tk and report.get("workstation") is not True and not ign.has("task", "tasks"):  # servers only: PCs are full of vendor tasks
        res = tasks_check(tk, now, ign, boot_time(report, now))
        if res:
            checks.append(_check("tasks", "Scheduled tasks", res[0], res[1]))

    cs = rc.get("certs")
    if cs and not ign.has("cert", "certs"):
        res = cert_store_state(cs.get("certs") or [], now, int(opts.get("cert_warn_days", 30)), int(opts.get("cert_crit_days", 7)), ign)
        if res:
            checks.append(_check("certs", "Certificates", res[0], res[1], confirm=res[0] == CRIT, info=res[2]))

    bl = rc.get("bitlocker")
    if bl and not ign.has("bitlocker", "bitlocker"):
        require = str(opts.get("agent_bitlocker_require", "workstations"))
        res = bitlocker_state(bl, report.get("workstation") is True, require if require in BITLOCKER_REQUIRE else "workstations", ign,
                              report.get("pending_reboot") is True, str(report.get("virtual") or ""))
        if res:
            checks.append(_check("bitlocker", "BitLocker", res[0], res[1]))

    nics = rc.get("nics")
    if nics:
        res = nic_state(nics, settings.get("nic_watch") or {})
        if res:
            checks.append(_check("nics", "Network", res[0], res[1], confirm=res[0] == CRIT))

    gi = report.get("agent_integrity")
    if gi and gi.get("at"):
        # The agent found its own folder's permissions changed (e.g. opened up to read its log) and put them back
        when = _ts(gi["at"])
        by = integrity_by(gi if "who" in gi else integrity_who(gi.get("what") or []))
        at = _clock(when) if when else "?"
        acked = float(settings.get("integrity_ack") or 0)
        if gi.get("first"):
            checks.append(_check("integrity", "Agent files", OK, "Locked down when the agent updated"))
        elif when and acked >= when:
            checks.append(_check("integrity", "Agent files", OK, f"Acknowledged: its folder's permissions were changed{by}; the agent reset them at {at}"))
        elif when and time.time() - when < 86400:
            checks.append(_check("integrity", "Agent files", WARN, f"Its folder's permissions were changed{by}; the agent reset them at {at}"))
        else:
            checks.append(_check("integrity", "Agent files", OK, f"Locked down (last reset {at}{by and ', changed' + by})"))

    rs = report.get("secrets")
    if rs and rs.get("on") and settings.get("secret_scan_on", True):  # turned off in Rollcall: gone straight away
        res = secrets_state(rs, settings.get("secret_findings") or [], ign, float(settings.get("secret_ack") or 0))
        checks.append(_check("secrets", "Passwords in files", res[0], res[1]))

    notable = {"events": [], "security": [], "detections": [], "failed_logons": None}

    defender = rc.get("defender")
    if defender and (defender.get("mode") or "").lower() not in PASSIVE_AV_MODES and defender.get("antivirus_enabled", True):
        level, bits = OK, []
        if defender.get("realtime") is False:
            level, bits = CRIT, ["Real-time protection is off"]
        age, upd = defender_age(defender, report.get("collected"), now)
        if (age or 0) > 7:
            level = max(level, WARN, key=[OK, WARN, CRIT].index)
            bits.append("virus definitions never updated" if age >= 65535 else f"virus definitions from {_day(upd)}" if upd else f"virus definitions {age} days old")
        dets = defender.get("detections") or []
        failed = [d for d in dets if not d.get("action_success", True)]
        if failed:
            level = CRIT
            bits.insert(0, "Threat not removed: " + ", ".join(sorted({d.get("threat") or "unknown" for d in failed})))
        notable["detections"] = dets
        # A date, not "today": this line is kept until the next report, which may be days away
        detail = "; ".join(bits) if bits else ("Protected" if age is None else
                                               f"Protected, definitions updated {_day(upd)}" if upd else
                                               f"Protected, definitions {age} day(s) old")
        checks.append(_check("defender", "Defender", level, detail[0].upper() + detail[1:]))

    # Events: Critical-level events and watched IDs are alerted as they arrive.
    watch = opts.get("agent_event_watch", DEFAULT_EVENT_WATCH)
    for e in (report.get("events") or {}).get("recent") or []:
        if ign.has("event", e.get("id")):
            continue
        e = dict(e)
        e["alert"] = e.get("level") == "Critical" or _watch_match(watch, e.get("source"), int(e.get("id") or 0))
        notable["events"].append(e)
    for e in report.get("elog_alerts") or []:  # other event logs chosen in Settings: their IDs set to alert
        if not ign.has("event", e.get("id")):
            notable["events"].append({**e, "alert": True})
    for e in notable["events"]:  # the usual noise of a snapshot, while it was being backed up: shown, not alerted
        if snapshot_noise(e.get("source") or e.get("log"), e.get("id")):
            why = backup_label(settings, e.get("time"))
            if why:
                e["alert"], e["backup"] = False, why

    sec = report.get("security") or {}
    alert_ids = security_alert_ids(opts)
    notable["security"] = [dict(item) for item in sec.get("items") or []]
    apply_sec_filters(notable["security"], settings.get("sec_filters") or [], alert_ids, str(opts.get("agent_priv_alert") or "red"))
    threshold = int(opts.get("agent_failed_logons", 20))
    fl = {**(sec.get("failed_logons") or {})}
    fl["top"] = [dict(t) for t in fl.get("top") or []]
    apply_logon_filters(fl, settings.get("sec_filters") or [], threshold)
    if fl.get("count"):
        notable["failed_logons"] = fl

    # Security check: red while a burst of failed logons is happening (not counting filtered ones).
    if fl["alert"]:
        top = [t for t in fl["top"] if not t.get("filtered")]
        who = ", ".join(f"{t.get('account') or '?'} from {t.get('source') or '?'} ({t.get('count')})" for t in top[:3])
        more = f" ({fl['filtered']} more filtered)" if fl["filtered"] else ""
        checks.append(_check("security", "Security", CRIT,
                             f"{fl['count'] - fl['filtered']} failed logons since last report{more}. {who}"))
    else:
        checks.append(_check("security", "Security", OK, "No unusual activity"))

    counts = (report.get("events") or {}).get("counts") or {}
    errs = sum((c.get("error") or 0) + (c.get("critical") or 0) for c in counts.values())
    if report.get("agent_kind") != "sh":  # the OpenWrt agent doesn't read a journal or event log
        checks.append(_check("events", "Journal" if linux else "Events", OK, f"{errs} new error(s) since last report"))
    return {"checks": checks, "notable": notable, "reboot_finishing": finishing}   # finishing: for the page (1.147)


# The Immich API key, set on the dashboard (1.141): the agent reports which key it has only as this fingerprint, and
# takes a new one only signed by Rollcall with the reply's serial.
IMMICH_KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{16,256}$")


def immich_key_id(key: str) -> str:
    """A fingerprint of the key ("" for none): the first 16 hex characters of its SHA-256."""
    import hashlib
    return hashlib.sha256(key.encode()).hexdigest()[:16] if key else ""


def immich_key_text(key: str) -> bytes:
    """What's signed: the key's whole SHA-256 (the key itself is in the reply, over HTTPS)."""
    import hashlib
    return ("rollcall-immich-key/1\nsha256=%s\n" % hashlib.sha256(key.encode()).hexdigest()).encode()


def version_at_least(v, want: str) -> bool:
    def t(x):
        m = re.match(r"^\s*(\d+(?:\.\d+)*)", str(x or ""))
        return tuple(int(p) for p in m.group(1).split(".")) if m else ()
    have = t(v)
    return bool(have) and have >= t(want)
