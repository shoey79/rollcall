"""The agent service's connection to Rollcall (Windows agent 1.0.72 on).

Where it's turned on, the Windows agent installs a small service beside its scheduled task. The scheduled task
still does all the checks, every 5 minutes, as before. The service only keeps a connection open to the agent port
(a WebSocket; or, where something in between won't carry one, a short post every minute), and sends:

- a small status every 30 seconds: how long Windows has been up, CPU and memory;
- a goodbye when it stops: Windows shutting down or restarting, going to sleep, or the service being stopped.

It also watches the event logs for what Rollcall alerts on (agent 1.0.73 on; watch() below says what): when one of
those events is written, it starts the agent's run straight away, so the alert comes within a minute or so instead of
at the next 5-minute run. The agent still reads and judges the events, as it always has.

From that, Rollcall knows within about a minute when a computer has gone (even one that doesn't answer ping), and a
restart it was told about is "Restarting", not down, for up to RESTART_HOLD. The connection works both ways. Rollcall
can ask it to run its checks now (Check now). Where an admin has made the computer a relay for devices on its network
(1.115 on) or allowed Tools there (1.131), Rollcall also sends it checks to do: ping, trace, a TCP or web check, SNMP
and TLS to ports Rollcall has said it may use, and Wake-on-LAN. Since 1.132 (security review R2) being a relay and
each check are signed with Rollcall's own key, a check for that one computer with an expiry, and agents from Windows
1.0.95 (service 1.7.0) / Linux 1.0.35 do nothing that isn't.

This file is the pure part: what a connection's messages mean, and what that says about the computer.
"""
from __future__ import annotations

import base64
import os
import zlib

KEEPALIVE = 30            # the service sends its status this often
POST_EVERY = 60           # without a WebSocket, it posts its status this often
FRESH_WS = 90             # nothing at all on a WebSocket for this long: gone (aiohttp's own heartbeat usually notices first)
FRESH_POST = 150          # a posted status counts for this long (two posts and a bit)
RESTART_HOLD = 15 * 60    # said Windows is shutting down or restarting: amber, "Restarting", for up to this long
LOST_AMBER = 90           # gone without a word, and no report since: amber after this
LOST_DOWN = 6 * 60        # ...and down after this: longer than the agent's 5-minute runs, so a service that has only
                          # crashed (the computer's fine) is noticed by the next report, which also restarts it
RUN_GAP = 60              # Check now asks the service to run the checks at most this often
POST_MAX = 16 * 1024        # a post (the fallback) only ever carries a status or a goodbye
MAX_MSG = 8 * 1024 * 1024   # a relay's answer can carry an iLO's health or a certificate (1.121; was 16 KB, which a busy
                            # relay's syslog batch could pass)

BYE_REASONS = {"shutdown", "sleep", "stopped"}
DEFENDER_LOG = "Microsoft-Windows-Windows Defender/Operational"
DEFENDER_IDS = [1116, 1117]   # malware found; action taken
MAX_IDS = 60                  # a log's event IDs the service listens for
if os.environ.get("PM_LIVE_TIMES"):  # for testing: hold,amber,down in seconds
    RESTART_HOLD, LOST_AMBER, LOST_DOWN = (int(x) for x in os.environ["PM_LIVE_TIMES"].split(","))


def _num(v, lo: float, hi: float) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return round(max(lo, min(hi, float(v))), 1)


def clean_status(msg: dict) -> dict:
    """The parts of a status message Rollcall keeps, checked and bounded."""
    out: dict = {}
    for k, lo, hi in (("cpu", 0, 100), ("mem", 0, 100)):
        n = _num(msg.get(k), lo, hi)
        if n is not None:
            out[k] = n
    up = _num(msg.get("up_s"), 0, 10 * 365 * 86400)
    if up is not None:
        out["up_s"] = int(up)
    for k in ("service", "agent"):
        v = msg.get(k)
        if isinstance(v, str) and v:
            out[k] = v[:20]
    w = _num(msg.get("watching"), 0, 1000)
    if w is not None:
        out["watching"] = int(w)
    sl = msg.get("syslog")   # a relay's syslog: received since it started (agent service 1.4.0)
    if isinstance(sl, dict):
        n = _num(sl.get("in"), 0, 10 ** 12)
        if n is not None:
            out["syslog_in"] = int(n)
        if isinstance(sl.get("listening"), bool):
            out["syslog_listening"] = sl["listening"]
    nudge = clean_nudge(msg)
    if nudge:
        out["last_run"] = nudge
    if msg.get("updating") is True:   # Windows installing updates, nobody signed in (service 1.9.14)
        out["updating"] = True
    return out


UPDATING_MAX = 2 * 3600   # held this long at most: still installing after that, the report alert goes as usual


def updating_since(rec: dict | None, now: float) -> float | None:
    """When the connected service began saying Windows is installing updates, if it still is."""
    if not rec or not rec.get("connected") and rec.get("via") != "post":
        return None
    st, _ = state(rec, now)
    if st != "live" or not (rec.get("status") or {}).get("updating"):
        return None
    return float(rec.get("updating_since") or now)


def bye_reason(msg: dict) -> str:
    r = str(msg.get("reason") or "")
    return r if r in BYE_REASONS else "stopped"


def state(rec: dict | None, now: float) -> tuple[str | None, float | None]:
    """What a connection says now, and since when:
    live        connected (or posting) and saying nothing's wrong
    restarting  said Windows is shutting down or restarting, less than RESTART_HOLD ago
    asleep      said it's going to sleep
    stopped     the service was stopped (by someone, or by the agent to update or remove it)
    lost        went without a word (or a restart took longer than RESTART_HOLD)
    None        no connection has ever been seen (since Rollcall started)
    """
    if not rec:
        return None, None
    bye = rec.get("bye")
    if bye:
        at = float(bye.get("at") or 0)
        if bye.get("reason") == "shutdown":
            return ("restarting", at) if now - at < RESTART_HOLD else ("lost", at)
        return ("asleep" if bye.get("reason") == "sleep" else "stopped"), at
    seen = float(rec.get("seen") or 0)
    if rec.get("connected"):
        return ("live", rec.get("since")) if now - seen <= FRESH_WS else ("lost", seen)
    if rec.get("via") == "post" and not rec.get("lost_at"):
        return ("live", rec.get("since")) if now - seen <= FRESH_POST else ("lost", seen)
    return "lost", float(rec.get("lost_at") or seen)


def verdict(rec: dict | None, now: float, agent_seen: float | None) -> tuple[str | None, float | None]:
    """What the connection says about whether the computer is there:
    up          it is (connected now)
    hold        restarting, as it said: amber, not down, until the hold runs out
    amber/down  gone without a word for LOST_AMBER / LOST_DOWN, and no agent report since
    None        nothing to add: no connection, stopped, asleep, or a report has come since it went
    The second value is when that started."""
    st, since = state(rec, now)
    if st == "live":
        return "up", since
    if st == "restarting":
        return "hold", since
    if st == "lost" and since:
        if agent_seen and agent_seen > since:
            return None, None  # the agent has reported since: the computer's there, only the service went
        gone = now - since
        if gone >= LOST_DOWN:
            return "down", since
        if gone >= LOST_AMBER:
            return "amber", since
    return None, None


def _ids(values) -> list[int]:
    out: list[int] = []
    for v in values or []:
        s = str(v).strip().rpartition(":")[2].strip()  # "Kernel-Power:41": the ID (the agent checks the source)
        if s.isdigit() and 0 < int(s) < 65536 and int(s) not in out:
            out.append(int(s))
    return out[:MAX_IDS]


MAX_SERVICES = 60


def watch(security_ids, event_watch, chosen: list[dict], failed_logons: int, services: list[str] | None = None) -> dict:
    """What the agent service listens for, from what Rollcall alerts on: the Security log's alerting IDs, failed
    logons (counted: a run once there are as many in 5 minutes as the threshold), Critical events and watched IDs in
    the System log, Critical ones in Application, Defender finding something, and chosen logs' alerting IDs."""
    logs = []
    sec = [i for i in _ids(security_ids) if i != 4625]
    if sec:
        logs.append({"log": "Security", "ids": sec})
    logs.append({"log": "System", "ids": _ids(event_watch), "critical": True})
    logs.append({"log": "Application", "ids": [], "critical": True})
    logs.append({"log": DEFENDER_LOG, "ids": list(DEFENDER_IDS)})
    for c in chosen or []:
        ids = _ids(c.get("alert"))
        if ids and c.get("log") and not any(x["log"].lower() == str(c["log"]).lower() for x in logs):
            logs.append({"log": str(c["log"])[:200], "ids": ids})
    # Watched Windows services (by the name Windows logs them under, their display name): a change of state starts
    # the agent's run; any service crashing does too (agent 1.0.74 on)
    svc = []
    for n in services or []:
        n = str(n).strip()
        if n and not any(c in n for c in "'\"<>&") and n.lower() not in {x.lower() for x in svc}:
            svc.append(n[:160])
    return {"logs": logs, "logons": max(0, int(failed_logons or 0)), "services": svc[:MAX_SERVICES]}


def clean_nudge(msg: dict) -> dict | None:
    """The status's note of the last time the service started the agent's run early, and why."""
    n = msg.get("last_run")
    if not isinstance(n, dict) or not isinstance(n.get("why"), str):
        return None
    ago = _num(n.get("ago_s"), 0, 30 * 86400)
    return {"why": n["why"][:120], "ago_s": int(ago) if ago is not None else None}


def _log_text(f: dict) -> str:
    """A log file's text: as sent, or gzipped and base64 (agent service 1.8.3, owner 19 Dec: a laptop's logs over the
    internet were too big to send in time). Unpacked to at most 4 MB."""
    gz = f.get("gz")
    if isinstance(gz, str) and gz:
        try:
            raw = base64.b64decode(gz[:3_000_000], validate=True)
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return d.decompress(raw, 4 * 1024 * 1024).decode("utf-8", "replace")
        except (ValueError, zlib.error, OSError):
            return ""
    return str(f.get("text") or "")


def clean_probe(msg: dict) -> dict:
    """A relay's answer to one check, checked and bounded."""
    import ipaddress
    ms = _num(msg.get("ms"), 0, 600000)
    ip = str(msg.get("ip") or "")
    try:
        ip = str(ipaddress.ip_address(ip)) if ip else ""
    except ValueError:
        ip = ""
    data = msg.get("data")
    out = {"ok": msg.get("ok") is True, "ms": ms, "detail": str(msg.get("detail") or "")[:200], "ip": ip}
    if isinstance(data, str) and len(data) <= 6 * 1024 * 1024:   # what came back (SNMP's UDP, a TLS hello, an iLO), base64
        out["data"] = data
    hops = msg.get("hops")   # traceroute (agent service 1.6.0 / Linux agent 1.0.33)
    if isinstance(hops, list):
        clean = []
        for h in hops[:30]:
            if not isinstance(h, dict):
                continue
            row = {"n": int(_num(h.get("n"), 0, 64) or 0)}
            try:
                if h.get("ip"):
                    row["ip"] = str(ipaddress.ip_address(str(h["ip"])))
            except ValueError:
                pass
            if h.get("ms") is not None:
                row["ms"] = _num(h.get("ms"), 0, 600000)
            clean.append(row)
        out["hops"] = clean
    files = msg.get("files")   # the agent's own logs (agent service 1.8.2 / Linux agent 1.0.37)
    if isinstance(files, list):
        out["files"] = [{"name": str(f.get("name") or "")[:60], "size": int(_num(f.get("size"), 0, 1 << 40) or 0),
                         "cut": f.get("cut") is True, "modified": int(_num(f.get("modified"), 0, 1 << 34) or 0),
                         "text": _log_text(f)[:400000], "error": str(f.get("error") or "")[:200]}
                        for f in files[:6] if isinstance(f, dict)]
    # A device's web page fetched through the relay (agent service 1.8.0): status and the headers Rollcall uses
    if isinstance(msg.get("status"), int) and 100 <= msg["status"] <= 599:
        out["status"] = msg["status"]
        for k, n in (("ctype", 200), ("location", 4000), ("setcookie", 8000), ("thumb", 64)):
            if isinstance(msg.get(k), str):
                out[k] = msg[k][:n]
    cert = msg.get("cert")
    if isinstance(cert, str) and len(cert) <= 64 * 1024:          # the certificate a TLS service presented, base64 DER
        out["cert"] = cert
    return out


def add_sample(acc: dict | None, status: dict) -> dict:
    """The agent service's CPU and memory readings since the last report, for that report's graph point."""
    acc = dict(acc or {})
    for k in ("cpu", "mem"):
        v = status.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            s, n, lo, hi = acc.get(k) or (0.0, 0, v, v)
            acc[k] = (s + v, n + 1, min(lo, v), max(hi, v))
    return acc


RECENT_S = 2 * 3600   # the live graph: the last two hours of readings, in memory only


def add_recent(recent: list | None, status: dict, now: float) -> list:
    """The service's readings as they arrive (every 30 s), for the graphs' Live view: [[time, cpu, mem], ...]."""
    out = [p for p in (recent or []) if now - p[0] <= RECENT_S]
    cpu, mem = status.get("cpu"), status.get("mem")
    ok = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)  # noqa: E731
    if ok(cpu) or ok(mem):
        out.append([round(now, 1), float(cpu) if ok(cpu) else None, float(mem) if ok(mem) else None])
    return out[-600:]


def live_series(recent: list | None, now: float) -> dict:
    """The Live view in the shape of the metrics endpoint: series -> [[t, v, v, v]]."""
    pts = [p for p in (recent or []) if now - p[0] <= RECENT_S]
    return {k: [[p[0], p[i], p[i], p[i]] for p in pts if p[i] is not None] for i, k in ((1, "cpu"), (2, "mem"))}


def summary(acc: dict | None) -> dict:
    """series -> (average, lowest, highest) from the readings, where there were at least two."""
    out = {}
    for k, (s, n, lo, hi) in (acc or {}).items():
        if n >= 2:
            out[k] = (round(s / n, 1), float(lo), float(hi))
    return out


def figures(rec: dict | None, now: float) -> dict | None:
    """The latest CPU and memory from a connected service, for the Overview."""
    if state(rec, now)[0] != "live":
        return None
    st = (rec or {}).get("status") or {}
    if st.get("cpu") is None and st.get("mem") is None:
        return None
    return {"cpu": st.get("cpu"), "mem": st.get("mem"), "at": rec.get("seen")}


def view(rec: dict | None, now: float) -> dict | None:
    """For the dashboard."""
    if not rec:
        return None
    st, since = state(rec, now)
    out = {"state": st, "since": since, "via": rec.get("via"), "connected_at": rec.get("since"), "seen": rec.get("seen"),
           "status": dict(rec.get("status") or {})}
    if rec.get("bye"):
        out["bye"] = {"reason": rec["bye"].get("reason"), "at": rec["bye"].get("at")}
    if st == "restarting":
        out["hold_until"] = float(rec["bye"]["at"]) + RESTART_HOLD
    return out


def relay_text(relay: dict) -> bytes:
    """What's signed when Rollcall tells an agent it's a relay (1.132, security review R2; agents build the same)."""
    r = relay if isinstance(relay, dict) else {}
    return ("rollcall-relay/1\non=%d\nsyslog=%d\nudp=%s\ntcp=%s\n" % (
        1 if r.get("on") else 0, 1 if r.get("syslog") else 0,
        ",".join(str(int(x)) for x in r.get("udp_ports") or []), ",".join(str(int(x)) for x in r.get("tcp_ports") or []))).encode()
