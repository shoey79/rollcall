"""Remote control (1.147, owner 28 Dec): an admin's command line or screen, mouse and keyboard on an agent device, through
the agent's own connection to Rollcall. Nothing on the device listens for it and no ports are opened: the agent service
already keeps a connection to Rollcall open (a WebSocket; a Mac posts every minute and, while a session is open, every
half second).

- Off unless an admin turns on **Remote control** in Settings (remote_control), and admins only.
- Each session is opened by a message Rollcall signs for that one device, with an expiry ("rollcall-remote/1\\n" + p,
  as relay checks are signed): an agent opens nothing that isn't signed. The session's id, in that signed message, is
  what its keystrokes and frames are known by afterwards.
- For the screen, whoever is signed in is told when it starts, sees a banner for as long as it's on, and is told when
  it ends. A command line isn't shown to them (owner, 29 Dec): it's in Rollcall's log and the device's list.
- Who opened what, on which device, when and for how long goes in Rollcall's log and the device's own list.

This file is the pure part: sessions, the signed message, and what may pass through.
"""
from __future__ import annotations

import json
import secrets
import re
import time

KINDS = ("shell", "desktop")
REMOTE_MIN = {"windows": "2.1.28", "linux": "2.0.8", "macos": "1.2.3"}   # agents that can
OPEN_SECS = 120          # an agent must pick up the signed message within this
IDLE_SECS = 30 * 60      # nothing typed, clicked or watched for this long: closed
MAX_SECS = 8 * 3600      # longest a session lasts
MAX_SESSIONS = 10
FRAME_MAX = 2 * 1024 * 1024    # one screen picture (base64), as it arrives from the agent
IN_MAX = 64 * 1024             # what the page sends in one go
KEEP_LOG = 30
AUDIO_MAX = 64 * 1024             # base64 of one piece of sound
AUDIO_RATES = (8000, 16000, 22050, 24000)
MIN_GRACE = 300                # a minimised session waits this long for its opener to come back (1.149)


def _ver(v) -> tuple:
    out = []
    for x in str(v or "0").split("."):
        try:
            out.append(int("".join(c for c in x if c.isdigit()) or 0))
        except ValueError:
            out.append(0)
    return tuple(out)


def can(os_key: str, version: str) -> str:
    """'' if an agent of this kind and version can be remote controlled, else why not."""
    need = REMOTE_MIN.get(os_key)
    if not need:
        return "only Windows, Linux and Mac agents can"
    if _ver(version) < _ver(need):
        return f"its agent needs {need} or later"
    return ""


def new_session(key: str, agent_id: str, kind: str, by: str, uid: str, via: str, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    return {"sid": secrets.token_hex(16), "key": key, "agent_id": agent_id, "kind": kind, "by": by, "uid": uid, "via": via,
            "started": now, "last": now, "state": "opening", "why": "", "inq": [], "viewers": set(), "w": 0, "h": 0}


def open_message(s: dict, device_tag: str, sign, now: float | None = None) -> dict:
    """The signed message that opens a session on the agent. sign(bytes) -> base64 signature."""
    now = time.time() if now is None else now
    body = {"sid": s["sid"], "kind": s["kind"], "by": s["by"][:80], "device": device_tag, "expires": int(now + OPEN_SECS)}
    p = json.dumps(body, separators=(",", ":"), sort_keys=True)
    return {"type": "remote_open", "p": p, "sig": sign(b"rollcall-remote/1\n" + p.encode("utf-8"))}


def clean_in(s: dict, msg: dict) -> dict | None:
    """What the page may send on to the agent: typing for a command line; mouse, keys and wheel for a screen."""
    if not isinstance(msg, dict):
        return None
    if s["kind"] == "shell":
        text = msg.get("text")
        if isinstance(text, str) and len(text) <= IN_MAX:
            return {"type": "remote_in", "sid": s["sid"], "text": text}
        if msg.get("ctrl") in ("c",):   # stop what's running
            return {"type": "remote_in", "sid": s["sid"], "ctrl": "c"}
        return None
    t = msg.get("t")
    num = lambda v, lo, hi: isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi   # noqa: E731
    if t == "m" and num(msg.get("x"), 0, 1) and num(msg.get("y"), 0, 1):
        ev = {"t": "m", "x": round(float(msg["x"]), 5), "y": round(float(msg["y"]), 5)}
        if msg.get("b") in (0, 1, 2) and msg.get("d") in (True, False):
            ev.update(b=msg["b"], d=msg["d"])
        return {"type": "remote_in", "sid": s["sid"], "ev": ev}
    if t == "w" and num(msg.get("dy"), -50, 50):
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "w", "dy": int(msg["dy"])}}
    if t == "k" and num(msg.get("vk"), 1, 254) and msg.get("d") in (True, False):
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "k", "vk": int(msg["vk"]), "d": msg["d"]}}
    if t == "text" and isinstance(msg.get("s"), str) and 0 < len(msg["s"]) <= 2000:   # pasted text, typed out
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "text", "s": msg["s"]}}
    if t == "cad":    # Ctrl+Alt+Del (Windows service 1.9.3): the sign-in screen
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "cad"}}
    if t == "scr" and isinstance(msg.get("n"), int) and not isinstance(msg.get("n"), bool) and -1 <= msg["n"] <= 15:
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "scr", "n": msg["n"]}}   # which screen (Windows service 1.9.7)
    if t == "ack" and isinstance(msg.get("n"), int) and not isinstance(msg.get("n"), bool) and 0 <= msg["n"] < 2 ** 53:
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "ack", "n": msg["n"]}}   # drawn up to here (1.9.8)
    if t == "q" and isinstance(msg.get("v"), int) and not isinstance(msg.get("v"), bool) and -1 <= msg["v"] <= 4:
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "q", "v": msg["v"]}}     # picture quality, -1 Auto (1.9.8)
    if t == "snd" and msg.get("on") in (True, False):   # the computer's sound on or off (Windows service 1.9.12, Linux agent 2.0.9)
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "snd", "on": msg["on"]}}
    if t == "full":   # a whole picture now (a new viewer)
        return {"type": "remote_in", "sid": s["sid"], "ev": {"t": "full"}}
    return None


def _seq(msg: dict) -> dict:
    """An update's number (Windows service 1.9.8), which the page sends back once it has drawn it."""
    n = msg.get("n")
    return {"n": n} if isinstance(n, int) and not isinstance(n, bool) and 0 < n < 2 ** 53 else {}


def clean_out(s: dict, msg: dict) -> dict | None:
    """What an agent sends for a session, as passed to the page."""
    kind = msg.get("type")
    if kind == "remote_out" and s["kind"] == "shell" and isinstance(msg.get("text"), str):
        return {"t": "out", "text": msg["text"][:256 * 1024]}
    if kind == "remote_frame" and s["kind"] == "desktop" and isinstance(msg.get("jpg"), str) and len(msg["jpg"]) <= FRAME_MAX:
        w, h = msg.get("w"), msg.get("h")
        if isinstance(w, int) and isinstance(h, int) and 0 < w <= 16384 and 0 < h <= 16384:
            return {"t": "frame", "jpg": msg["jpg"], "w": w, "h": h, **_seq(msg)}
        return None
    if kind == "remote_patch" and s["kind"] == "desktop" and isinstance(msg.get("p"), list) and 0 < len(msg["p"]) <= 1000:
        # The parts of the screen that changed (Windows service 1.9.6): drawn over the last picture at x, y
        w, h, pw, ph = msg.get("w"), msg.get("h"), msg.get("pw"), msg.get("ph")
        if not all(isinstance(v, int) and 0 < v <= 16384 for v in (w, h, pw, ph)):
            return None
        parts, total = [], 0
        for it in msg["p"]:
            if not (isinstance(it, list) and len(it) == 5 and all(isinstance(v, int) for v in it[:4]) and isinstance(it[4], str)):
                return None
            x, y, pw_, ph_ = it[:4]
            if x < 0 or y < 0 or pw_ <= 0 or ph_ <= 0 or x + pw_ > pw or y + ph_ > ph:
                return None
            total += len(it[4])
            if total > FRAME_MAX:
                return None
            parts.append([x, y, pw_, ph_, it[4]])
        return {"t": "patch", "w": w, "h": h, "pw": pw, "ph": ph, "p": parts, **_seq(msg)}
    if kind == "remote_screens" and s["kind"] == "desktop":   # its screens: "<picked> w,h;w,h" (Windows service 1.9.7)
        m = re.fullmatch(r"(-?\d{1,2})(?: (\d{1,5},\d{1,5}(?:;\d{1,5},\d{1,5}){0,15}))?", str(msg.get("screens") or ""))
        if not m:
            return None
        return {"t": "screens", "pick": int(m.group(1)), "sizes": [[int(v) for v in x.split(",")] for x in (m.group(2) or "").split(";") if x]}
    if kind == "remote_quality" and s["kind"] == "desktop":   # "<mode> <level>": Auto is -1 (Windows service 1.9.8)
        m = re.fullmatch(r"(-1|[0-4]) ([0-4])", str(msg.get("quality") or ""))
        return {"t": "quality", "mode": int(m.group(1)), "level": int(m.group(2))} if m else None
    if kind == "remote_audio" and s["kind"] == "desktop":   # a tenth of a second of sound: 16-bit mono PCM, base64
        pcm, rate = msg.get("pcm"), msg.get("rate")
        if isinstance(pcm, str) and 0 < len(pcm) <= AUDIO_MAX and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", pcm) and rate in AUDIO_RATES:
            return {"t": "audio", "pcm": pcm, "rate": rate}
        return None
    if kind == "remote_note":   # what the agent sees, e.g. a blank picture (Windows service 1.9.2)
        return {"t": "note", "note": str(msg.get("note") or "")[:300]}
    if kind == "remote_ready":
        return {"t": "ready", "note": str(msg.get("note") or "")[:300]}
    if kind == "remote_end":
        return {"t": "end", "why": str(msg.get("why") or "")[:300]}
    return None


# -- what's typed on a command line, for the record (1.150, review S4; owner 30 Dec: "ensuring that if passwords or
# sensitive data is entered, that it is not stored in Rollcall") ---------------------------------------------------------
# Only command lines are recorded, never a screen session's keys or pasted text. A line typed at a password prompt is
# never kept at all, and in the rest anything that looks like a password, key or token is replaced with ***.
CMD_KEEP = 50       # commands kept with each session
CMD_MAX = 200       # characters of each
_PROMPT = re.compile(r"(?i)(pass(word|phrase)?|passwd|pin|secret|token|api ?key|credential|otp|verification code|key)\b[^\n]{0,60}[:?>]\s*$"
                     r"|password for [^\n]{0,60}:\s*$|\(y/n\)\s*$(?!)")
_SECRET_WORDS = r"pass(?:word|wd|phrase)?|pwd|pw|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|key|credential|cred|auth|bearer|sas"
_RULES = [
    # -Password x, --password=x, -p:x and the like (PowerShell and command-line switches)
    (re.compile(r"(?i)(?<![\w-])(-{1,2}(?:\w*(?:%s)\w*|p)\b[\s=:]+)(\"[^\"]*\"|'[^']*'|\([^)]*\)|\S+)" % _SECRET_WORDS), r"\1***"),
    # password=x, Password: x, $pass = "x", "token":"x" (connection strings, variables, JSON)
    (re.compile(r"""(?i)(\$?["']?\b(?:%s)\w*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s;&,]+)""" % _SECRET_WORDS), r"\1***"),
    # any quoted value given to a variable ($p = "x"): it could be a password, so it isn't kept either
    (re.compile(r"""(\$[\w:]+\s*=\s*)("[^"]*"|'[^']*')"""), r'\1"***"'),
    # ConvertTo-SecureString "x" -AsPlainText
    (re.compile(r"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1***"),
    # net user NAME PASSWORD (not a switch such as /add or the * that asks for it)
    (re.compile(r"(?i)(\bnet(?:\.exe)?\s+user\s+(?:\"[^\"]*\"|\S+)\s+)(?![/*])(\"[^\"]*\"|\S+)"), r"\1***"),
    # user:password@ in an address, and curl -u user:password
    (re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s]+@", re.I), r"\1***@"),
    (re.compile(r"(?i)(\s-u\s+[^:\s]+:)\S+"), r"\1***"),
    # mysql -pPASSWORD
    (re.compile(r"(?i)(\bmysql\w*\b.*?\s-p)(?!\s)(\S+)"), r"\1***"),
    # Authorization: Bearer x, and long opaque strings that are likely keys or tokens
    (re.compile(r"(?i)(\bbearer\s+)\S+"), r"\1***"),
    (re.compile(r"(?<![\w/\\.-])[A-Za-z0-9+/_=-]{32,}(?![\w/\\.-])"), "***"),
]
_WHOLE = re.compile(r"(?i)\|\s*(chpasswd|passwd\s+--stdin)|ConvertTo-SecureString|-AsPlainText|\bReset-ComputerMachinePassword\b"
                    r"|\bSecureString\b|\bNetworkCredential\b")


# a command that may ask for a password with no prompt shown (Read-Host -AsSecureString over a redirected shell): the
# next line isn't kept either
_ASKS = re.compile(r"(?i)\bRead-Host\b|\bGet-Credential\b|\brunas\b|\bsudo\b|\bsu\b|\bpasswd\b|\bssh\b|\bscp\b|\bsftp\b"
                   r"|\bmysql\w*\b.*\s-p\s*$|\bpsql\b|\bkinit\b|\bftp\b|\btelnet\b|\bopenssl\b|\bgpg\b|\bcmdkey\b")


def at_password_prompt(output_tail: str) -> bool:
    """The command line's last output is asking for a password (or similar): what's typed next isn't kept."""
    return bool(_PROMPT.search((output_tail or "")[-200:]))


def redact(line: str) -> str:
    """A typed command, for the record, with passwords, keys and tokens replaced by ***."""
    t = str(line or "").replace("\r", "").strip()[:2000]
    if _WHOLE.search(t):
        cmd = t.split()[0] if t.split() else ""
        return f"{cmd[:40]} … (not recorded: it sets a password)"
    for rx, rep in _RULES:
        t = rx.sub(rep, t)
    return t[:CMD_MAX]


def record_input(s: dict, text: str, now: float | None = None) -> list:
    """What the page typed on a command line: each finished line, redacted, kept with the session. Returns the lines to
    log. A line typed while a password prompt was showing is kept only as "(typed at a password prompt)"."""
    if s.get("kind") != "shell" or not isinstance(text, str):
        return []
    now = time.time() if now is None else now
    pend = s.get("typing", "") + text
    out = []
    while "\n" in pend:
        line, pend = pend.split("\n", 1)
        if not line.strip():
            continue
        hidden = at_password_prompt(s.get("buf", "")) or s.pop("hide_next", False)
        shown = "(typed at a password prompt: not recorded)" if hidden else redact(line)
        if not hidden and _ASKS.search(line):
            s["hide_next"] = True
        cmds = s.setdefault("cmds", [])
        if len(cmds) < CMD_KEEP:
            cmds.append({"at": int(now), "cmd": shown})
        out.append(shown)
    s["typing"] = pend[-4000:]
    return out


def log_entry(s: dict, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    return {"kind": s["kind"], "by": s["by"], "at": int(s["started"]), "secs": int(now - s["started"]), "why": s.get("why") or "",
            **({"sound": True} if s.get("snd") else {}), **({"cmds": list(s["cmds"])} if s.get("cmds") else {})}
