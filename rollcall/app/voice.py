"""Voice announcements (owner's request, 5 Dec): Rollcall's alerts said out loud on speakers, short.

A phone notification read aloud ("🔴 SRV01 is down. SRV01 (192.168.1.10) is DOWN. No reply to ping on two
consecutive checks...") is no use from a kitchen speaker. Announcements are made from the alert's title only, plainly
worded, several at once as one sentence, only for the devices chosen, and only in the hours chosen."""
import re
import time

GATHER = 20   # seconds: alerts this close together are said in one announcement
MAX_SAID = 4  # more than this at once: the first few, and "and N more"

_EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⬀-⯿️‍]+")
WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine", 10: "ten"}


STATE = re.compile(r"(?i)\b(is|are|has|have|was|down|up|failed|failing|full|expir\w*|error\w*|warn\w*|stopped|offline|online|off|"
                   r"low|high|late|missing|overdue|ok|again|alert|renewed|available|unreachable|critical|percent)\b")


def spoken(title: str, ok: bool = False) -> str:
    """An alert's title as a short spoken phrase: "🔴 SRV01 is down" -> "SRV01 is down"; "🟠 SRV01: HTTP is down" ->
    "SRV01's HTTP is down". Emoji, addresses, bracketed detail and symbols that read badly are dropped."""
    t = _EMOJI.sub("", str(title or "")).strip()
    t = re.sub(r"\s*\([^)]*\)", "", t)                                   # (192.168.1.10), (3 h)
    t = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b", "", t)              # addresses
    t = re.sub(r"(\d)\s*%", r"\1 percent", t)
    t = t.replace("&", " and ").replace("→", " to ").replace("_", " ")
    m = re.match(r"^([^:]{1,60}):\s+(.+)$", t)
    if m:   # "SRV01: HTTP is down" -> "SRV01's HTTP is down"; "SRV01: OK again" -> "SRV01 is OK again"
        who, what = m.group(1).strip(), m.group(2).strip().rstrip(".")
        if re.match(r"(?i)^(is|has|was|isn't|hasn't) ", what):
            t = f"{who} {what}"
        elif re.match(r"(?i)^(ok|back|up|down|offline|online|powered|not |no longer)\b", what):
            t = f"{who} is {what}"
        else:
            t = f"{who}'{'' if who.lower().endswith('s') else 's'} {what}"
    t = t.replace(":", ",")
    if t and not STATE.search(t.split("'s ", 1)[-1]):   # a bare name ("VBR01's Backups"): say what it means
        t += " is OK again" if ok else " has a problem"
    t = re.sub(r"\s{2,}", " ", t).strip(" .,;:-")
    return t


def sentence(items: list[str]) -> str:
    """What to say for alerts gathered together: "Rollcall: SRV01 is down." or "Rollcall: three problems. SRV01 is
    down, NAS01's disk is nearly full and the backup failed." Recoveries ("back up", "OK again") said as such."""
    items = [i for i in dict.fromkeys(x for x in items if x)]   # once each, in order
    if not items:
        return ""
    if len(items) == 1:
        return f"Rollcall: {items[0]}."
    said = items[:MAX_SAID]
    more = len(items) - len(said)
    body = ", ".join(said[:-1]) + (f", {said[-1]}" if more else f" and {said[-1]}")
    if more:
        body += f", and {WORDS.get(more, str(more))} more"
    n = len(items)
    return f"Rollcall: {WORDS.get(n, str(n))} alerts. {body}."


def _mins(hhmm: str) -> int | None:
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", str(hhmm or "").strip())
    return int(m.group(1)) * 60 + int(m.group(2)) if m else None


def allowed(opts: dict, now: float | None = None) -> bool:
    """Inside the hours set for announcements (Settings, Voice announcements). Both blank: any time. A window past
    midnight (22:00 to 07:00) works; from and until the same: any time."""
    a, b = _mins(opts.get("voice_from")), _mins(opts.get("voice_to"))
    if a is None and b is None:
        return True
    lt = time.localtime(now or time.time())
    m = lt.tm_hour * 60 + lt.tm_min
    a = 0 if a is None else a
    b = 1440 if b is None else b
    if a == b:
        return True
    return a <= m < b if a < b else (m >= a or m < b)


def call_for(target: str, text: str, tts: str = "") -> tuple[str, str, dict] | None:
    """The Home Assistant service call that says `text` on one speaker: (domain, service, data), or None if it
    can't be said there (a media player with no text-to-speech set)."""
    t = str(target or "").strip()
    if not t:
        return None
    if t.startswith("assist_satellite."):
        return "assist_satellite", "announce", {"entity_id": t, "message": text}
    if t.startswith("media_player."):
        if not tts:
            return None
        return "tts", "speak", {"entity_id": tts, "media_player_entity_id": t, "message": text, "cache": False}
    svc = t.removeprefix("notify.")
    if svc.startswith("alexa_media"):   # Alexa Media Player: an announcement (its chime, then the words)
        return "notify", svc, {"message": text, "data": {"type": "announce"}}
    return "notify", svc, {"message": text}   # any other notify service: just the words
