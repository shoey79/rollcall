"""DC health checks from Rollcall (1.138, owner 19-20 Dec): an admin picks checks from a fixed list, a domain
controller's agent runs them (the dc_health action), and sends back what each printed. Rollcall works out the outcome
in plain words ("No replication errors", "dcdiag: 2 tests failed: DNS, SystemLog") and keeps the output for a log view.

The agent has its own copy of the list and builds each command itself: Rollcall only ever names checks from it, so
nothing here is a command line. Parsing is done here rather than in the agent, so it can be improved without
updating agents. The output is the tools' own text: replication partners, sites, DC names. Nothing secret, but
admins only, like other actions.
"""
from __future__ import annotations

import base64
import gzip
import json
import os
import re
import time
from pathlib import Path

# key: (what the page calls it, the command, as the agent runs it, on unless chosen). "<domain>" is this DC's own
# domain, filled in by the agent. Keep in step with $DcHealthTests in RollcallAgent.ps1.
TESTS = {
    "dcdiag": ("dcdiag: errors only", "dcdiag /q", True),
    "replsummary": ("Replication summary", "repadmin /replsummary", True),
    "showrepl": ("Replication errors", "repadmin /showrepl /errorsonly", True),
    "queue": ("Replication queue", "repadmin /queue", True),
    "fsmo": ("FSMO role holders", "netdom query fsmo", True),
    "time": ("Time across the DCs", "w32tm /monitor", True),
    "dsgetdc": ("Finding a DC", "nltest /dsgetdc:<domain>", True),
    "dns": ("DNS on every DC", "dcdiag /test:dns /e /q", False),          # every DC in the forest: can take minutes
    "dcdiag_full": ("dcdiag: everything", "dcdiag /v", False),            # long; the errors-only one says what failed
}
ORDER = list(TESTS)
KEEP_RUNS = 5          # per DC
MAX_TEXT = 2_000_000   # characters of output kept per check
LEVELS = ("ok", "warn", "fail", "error")   # error: the check couldn't run (tool missing, timed out)


def clean_tests(tests) -> list[str]:
    """The checks asked for, from the fixed list, in its order. ValueError if none or any unknown."""
    asked = [str(t) for t in (tests or [])]
    bad = [t for t in asked if t not in TESTS]
    if bad or not asked:
        raise ValueError("Choose checks from the list")
    return [k for k in ORDER if k in asked]


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _dcdiag(text: str, full: bool) -> tuple[str, str]:
    failed, seen = [], set()
    for m in re.finditer(r"\.{3,}\s*(\S+)\s+failed test\s+(\S+)", text, re.I):
        if m.group(2) not in seen:
            seen.add(m.group(2))
            failed.append(m.group(2))
    passed = len(re.findall(r"\.{3,}\s*\S+\s+passed test\s+\S+", text, re.I))
    fatal = re.search(r"(Ldap search capability attribute search failed[^\n]*|Could not find home server[^\n]*|"
                      r"Directory Binding Error[^\n]*)", text, re.I)
    if failed:
        return "fail", f"dcdiag: {_plural(len(failed), 'test')} failed: {', '.join(failed)}"
    if fatal:
        return "fail", f"dcdiag couldn't test this DC: {fatal.group(1).strip()[:200]}"
    if full:
        return "ok", f"dcdiag: all {passed} tests passed" if passed else "dcdiag: no errors"
    return "ok", "dcdiag: no errors"


def _dns(text: str) -> tuple[str, str]:
    lvl, s = _dcdiag(text, False)
    if lvl != "ok":
        return lvl, s.replace("dcdiag:", "DNS:", 1)
    warns = len(re.findall(r"^\s*(?:Warning|WARN)\b", text, re.I | re.M)) + len(re.findall(r"\sWARN\s", text))
    return ("warn", f"DNS: {_plural(warns, 'warning')}") if warns else ("ok", "DNS: no errors")


_ROW = re.compile(r"^\s*(\S+)\s+(\S.*?)\s+(\d+)\s*/\s*(\d+)\s+(\d+)\s*(.*)$")


def _replsummary(text: str) -> tuple[str, str]:
    """The Source DSA table (each link counted once): DC, largest delta, fails / total, %, error."""
    fails = total = 0
    bad, dcs, sect = [], set(), ""
    for line in text.splitlines():
        if re.match(r"^\s*Source DSA\b", line):
            sect = "src"
            continue
        if re.match(r"^\s*Destination DSA\b", line):
            sect = "dst"
            continue
        m = _ROW.match(line)
        if not m or not sect:
            continue
        dcs.add(m.group(1).lower())
        if sect != "src":
            continue
        f, t = int(m.group(3)), int(m.group(4))
        fails += f
        total += t
        if f:
            err = re.sub(r"^\((\d+)\)\s*", r"\1 ", re.sub(r"\s+", " ", m.group(6)).strip())   # "(1722) The RPC..." -> "1722 The RPC..."
            bad.append(f"{m.group(1)}" + (f": {err}" if err else ""))
    ops = re.search(r"operational errors.*?:\s*\n(.*?)(?:\n\s*\n|\Z)", text, re.I | re.S)
    op_lines = [re.sub(r"\s+", " ", x).strip() for x in (ops.group(1).splitlines() if ops else []) if x.strip()]
    if fails:
        return "fail", f"{fails} of {total} replication links failing: {'; '.join(bad[:4])}"
    if op_lines:
        return "fail", f"Couldn't check every DC: {'; '.join(op_lines[:3])}"[:400]
    if not dcs:
        return "error", "No replication summary in the output"
    return "ok", f"No replication errors ({_plural(len(dcs), 'DC')}, {_plural(total, 'link')})"


def _showrepl(text: str) -> tuple[str, str]:
    fails = []
    partner = ""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        p = re.match(r"^\s*([^\s\\]+)\\(\S+)\s+via\s+\S+", line)
        if p:
            partner = f"{p.group(2)} ({p.group(1)})"
        m = re.search(r"Last attempt @ .*? failed, result (\d+) \((0x[0-9a-f]+)\):", line, re.I)
        if m:
            msg = lines[i + 1].strip() if i + 1 < len(lines) else ""
            fails.append(f"{partner or 'a partner'}: {m.group(1)} {msg}".strip())
    if fails:
        uniq = list(dict.fromkeys(fails))
        return "fail", f"{_plural(len(uniq), 'replication link')} failing: {'; '.join(uniq[:3])}"[:500]
    if re.search(r"error", text, re.I) and not re.search(r"no errors|0 errors", text, re.I) and "Source DSA" not in text:
        first = next((x.strip() for x in lines if re.search(r"error", x, re.I)), "")
        return "warn", f"repadmin reported: {first[:200]}"
    return "ok", "No replication errors"


def _queue(text: str) -> tuple[str, str]:
    m = re.search(r"Queue contains (\d+) items?", text, re.I)
    if not m:
        return "error", "No queue length in the output"
    n = int(m.group(1))
    if not n:
        return "ok", "Replication queue is empty"
    return ("fail" if n >= 50 else "warn"), f"{_plural(n, 'item')} waiting to replicate"


_ROLES = (("Schema master", "schema"), ("Domain naming master", "naming"), ("PDC", "PDC"),
          ("RID pool manager", "RID"), ("Infrastructure master", "infrastructure"))


def _fsmo(text: str) -> tuple[str, str]:
    owners = {}
    for label, short in _ROLES:
        m = re.search(rf"^\s*{re.escape(label)}\s+(\S+)", text, re.I | re.M)
        if m:
            owners[short] = m.group(1).split(".")[0].upper()
    if len(owners) < len(_ROLES):
        miss = [s for _, s in _ROLES if s not in owners]
        err = re.search(r"(The command failed[^\n]*|error[^\n]*)", text, re.I)
        return "fail", (f"Couldn't find the {', '.join(miss)} role holder{'s' if len(miss) > 1 else ''}"
                        + (f": {err.group(1).strip()[:150]}" if err else ""))
    by: dict = {}
    for short, dc in owners.items():
        by.setdefault(dc, []).append(short)
    if len(by) == 1:
        return "ok", f"All 5 roles on {next(iter(by))}"
    return "ok", "; ".join(f"{', '.join(r)}: {dc}" for dc, r in by.items())


def _time(text: str) -> tuple[str, str]:
    """w32tm /monitor: each DC's line ends "]:", then its ICMP and NTP lines (offset, or an error)."""
    dcs, offs, errs, name = [], [], [], ""
    for line in text.splitlines():
        h = re.match(r"^(\S+?)(?:\s+\*\*\*.*?\*\*\*)?\[[^\]]*\]:\s*$", line.strip())
        if h:
            name = h.group(1).split(".")[0].upper()
            dcs.append(name)
            continue
        o = re.search(r"NTP:\s*([+-]?\d+(?:\.\d+)?)s offset", line)
        if o and name:
            offs.append((abs(float(o.group(1))), name, float(o.group(1))))
            continue
        e = re.search(r"NTP:\s*error\s+(\S+)", line, re.I)
        if e and name:
            errs.append(f"{name} ({e.group(1)})")
    if not dcs:
        return "error", "No DCs in the output"
    worst = max(offs) if offs else None
    if worst and worst[0] > 300:
        return "fail", f"{worst[1]} is {worst[2]:+.1f}s out (Kerberos allows 300s)"
    if errs:
        return "warn", f"{'; '.join(errs[:3])} didn't answer over NTP"
    if worst and worst[0] > 1:
        return "warn", f"{worst[1]} is {worst[2]:+.2f}s out"
    spread = f"within {worst[0]:.3f}s" if worst else "in step"
    return "ok", f"Time {spread} across {_plural(len(dcs), 'DC')}"


def _dsgetdc(text: str) -> tuple[str, str]:
    m = re.search(r"^\s*DC:\s*\\\\(\S+)", text, re.M)
    if m and re.search(r"completed successfully", text, re.I):
        dc = m.group(1).split(".")[0].upper()
        site = re.search(r"Dc Site Name:\s*(\S+)", text, re.I)
        flags = (re.search(r"Flags:\s*(.*)", text) or [None, ""])[1].split()
        roles = [r for r in ("PDC", "GC") if r in flags]
        return "ok", f"Found {dc}" + (f" in {site.group(1)}" if site else "") + (f" ({', '.join(roles)})" if roles else "")
    e = re.search(r"(Getting DC name failed:[^\n]*|ERROR_\w+)", text)
    return "fail", f"Couldn't find a DC: {e.group(1).strip()[:200]}" if e else "Couldn't find a DC"


PARSERS = {"dcdiag": lambda t: _dcdiag(t, False), "dcdiag_full": lambda t: _dcdiag(t, True), "dns": _dns,
           "replsummary": _replsummary, "showrepl": _showrepl, "queue": _queue, "fsmo": _fsmo, "time": _time,
           "dsgetdc": _dsgetdc}
TOOL = {"dcdiag": "dcdiag", "dcdiag_full": "dcdiag", "dns": "dcdiag", "replsummary": "repadmin", "showrepl": "repadmin",
        "queue": "repadmin", "fsmo": "netdom", "time": "w32tm", "dsgetdc": "nltest"}


def outcome(key: str, r: dict) -> dict:
    """One check's result as the agent sent it ({key, out, code, ms, missing, timedout}) -> level and summary."""
    text = str(r.get("out") or "")
    if r.get("missing"):
        lvl, s = "error", f"{TOOL.get(key, key)} isn't on this DC"
    elif r.get("timedout"):
        lvl, s = "error", f"Stopped after {round((r.get('ms') or 0) / 60000) or 10} minutes without finishing"
    else:
        try:
            lvl, s = PARSERS[key](text)
        except Exception as err:  # noqa: BLE001 (a tool's output we didn't expect: say so rather than fail the lot)
            lvl, s = "error", f"Couldn't read the output: {err}"[:200]
    return {"key": key, "label": TESTS[key][0], "command": TESTS[key][1], "level": lvl, "summary": s[:500],
            "ms": int(r.get("ms") or 0), "code": r.get("code"), "lines": text.count("\n") + (1 if text else 0)}


def overall(results: list[dict]) -> str:
    """The action's one line: all passed, or which found problems."""
    bad = [r for r in results if r["level"] != "ok"]
    if not bad:
        return f"All {_plural(len(results), 'check')} passed" if len(results) > 1 else results[0]["summary"]
    return (f"{len(bad)} of {_plural(len(results), 'check')} found problems: " + "; ".join(r["summary"].rstrip(".") for r in bad[:3]))[:300]


def unpack(payload: dict) -> list[dict]:
    """The agent's dc_health payload ({id, at, gz: base64 gzip JSON list}) -> its list of results."""
    raw = gzip.decompress(base64.b64decode(str(payload.get("gz") or "")))
    if len(raw) > 40_000_000:
        raise ValueError("too big")
    items = json.loads(raw.decode("utf-8", "replace"))
    out = []
    for r in items if isinstance(items, list) else []:
        if isinstance(r, dict) and r.get("key") in TESTS:
            out.append({**r, "out": str(r.get("out") or "")[:MAX_TEXT]})
    return out


class DcHealth:
    """The last few runs on each DC, with what each check printed: one JSON file per DC under the data folder."""

    def __init__(self, folder: Path):
        self.folder = Path(folder)   # made when the first run is saved

    def _path(self, key: str) -> Path:
        return self.folder / (re.sub(r"[^A-Za-z0-9_.-]", "_", key)[:120] + ".json")

    def runs(self, key: str) -> list[dict]:
        try:
            d = json.loads(self._path(key).read_text())
            return [r for r in d if isinstance(r, dict) and r.get("id")] if isinstance(d, list) else []
        except (OSError, ValueError):
            return []

    def has(self, key: str, rid: str) -> bool:
        return any(r["id"] == rid for r in self.runs(key))

    def add(self, key: str, rid: str, at: float, raw: list[dict], by: str = "") -> dict:
        results = [outcome(r["key"], r) for r in sorted(raw, key=lambda r: ORDER.index(r["key"]))]
        run = {"id": str(rid)[:32], "at": float(at or time.time()), "by": str(by or "")[:80], "results": results,
               "summary": overall(results) if results else "No checks ran",
               "output": {r["key"]: r.get("out") or "" for r in raw}}
        runs = [r for r in self.runs(key) if r["id"] != run["id"]] + [run]
        runs = sorted(runs, key=lambda r: r.get("at", 0))[-KEEP_RUNS:]
        p = self._path(key)
        self.folder.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(runs))
        os.replace(tmp, p)
        return run

    def summary(self, key: str) -> list[dict]:
        """The runs without their output, newest first, for the page."""
        return [{k: v for k, v in r.items() if k != "output"} for r in reversed(self.runs(key))]

    def output(self, key: str, rid: str) -> dict | None:
        for r in self.runs(key):
            if r["id"] == rid:
                return r
        return None

    def forget(self, key: str) -> None:
        try:
            self._path(key).unlink()
        except OSError:
            pass
