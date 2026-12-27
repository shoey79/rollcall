"""Is a phone's security patch the newest for it? (1.144, owner 26 Dec: "the phone itself reports an update...whilst
the sensors report nothing... can Rollcall put 2&2 together to identify missing patches? For the specific phone model")

The Companion app sends the phone's security patch level and Home Assistant knows its maker and model. Two places say
what the newest is:
  - Samsung: a page for each model and region (its CSC, e.g. BTU for unbranded UK phones, EUX for Europe)
    listing every release with its build number, release date and security patch level:
    https://doc.samsungmobile.com/<model>/<CSC>/doc.html, which links to the release notes (…/<id>/eng.html).
  - Any Android phone: Google's monthly Android Security Bulletins (the newest patch level any phone can have).
Read about twice a day each, and nothing about the phone is sent anywhere: only the model and region are in the
address. If a page changes shape, it's said that it couldn't be checked, never that the phone is up to date."""
from __future__ import annotations

import html
import re
import time
from datetime import date

import aiohttp

SAMSUNG = "https://doc.samsungmobile.com"
BULLETIN = "https://source.android.com/docs/security/bulletin/asb-overview"
MODEL_RE = re.compile(r"^SM-[A-Z0-9]{3,10}$")
CSC_RE = re.compile(r"^[A-Z0-9]{3}$")
# Regions tried for a Samsung with none given: unbranded UK, Europe, Germany, then the US unlocked
DEFAULT_CSCS = ("BTU", "EUX", "DBT", "XEU", "XAA")
MAX_BYTES = 2 * 1024 * 1024
FRESH = 12 * 3600


class FirmwareError(Exception):
    pass


async def _get(session, url: str, timeout: float = 15) -> tuple[int, str]:
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout), allow_redirects=True,
                               headers={"User-Agent": "Mozilla/5.0 (Rollcall; patch check)"}) as r:
            buf = bytearray()
            async for chunk in r.content.iter_chunked(1 << 16):   # the whole page (content.read(n) gives only what's come)
                buf += chunk
                if len(buf) > MAX_BYTES:
                    raise FirmwareError("the page was too big")
            return r.status, bytes(buf).decode("utf-8", "replace")
    except (aiohttp.ClientError, TimeoutError) as err:
        raise FirmwareError(f"couldn't reach it ({err.__class__.__name__})") from None


def _text(page: str) -> str:
    t = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", page)
    t = re.sub(r"(?i)<br\s*/?>|</(p|div|li|tr|h\d)>", "\n", t)
    return html.unescape(re.sub(r"<[^>]+>", " ", t))


def samsung_releases(page: str) -> list[dict]:
    """The releases on a Samsung release-notes page, newest first: {build, date, patch, android}."""
    t = _text(page)
    out = []
    # Each release: "Build Number : S921BXXS6EZL1 … Android version : C(Android 17) … Release Date : 2026-12-21 …
    # Security patch level : 2026-12-05"
    for m in re.finditer(r"Build\s*Number\s*[:：]\s*([A-Z0-9/ ]{6,80}?)\s*(?:\n|Android)", t, re.I):
        chunk = t[m.end():m.end() + 600]
        patch = re.search(r"Security\s*patch\s*level\s*[:：]\s*(\d{4}-\d{2}-\d{2})", chunk, re.I)
        when = re.search(r"Release\s*Date\s*[:：]\s*(\d{4}-\d{2}-\d{2})", chunk, re.I)
        andr = re.search(r"Android\s*version\s*[:：]\s*[^\n(]*\(?\s*Android\s*(\d+)", chunk, re.I)
        if patch:
            out.append({"build": m.group(1).split("/")[0].strip(), "patch": patch.group(1), "date": when.group(1) if when else "",
                        "android": andr.group(1) if andr else ""})
    return sorted(out, key=lambda r: (r["patch"], r["date"]), reverse=True)


async def samsung(session, model: str, csc: str = "") -> dict:
    """The newest release for a Samsung model in a region: {patch, build, date, android, csc, url}. FirmwareError if none."""
    model = model.strip().upper()
    if not MODEL_RE.match(model):
        raise FirmwareError(f"{model or 'its model'} isn't a Samsung model number (SM-…)")
    tries = [csc.strip().upper()] if csc else list(DEFAULT_CSCS)
    last = "no release notes found"
    for c in tries:
        if not CSC_RE.match(c):
            raise FirmwareError(f"{c} isn't a Samsung region code (three letters, e.g. BTU)")
        st, page = await _get(session, f"{SAMSUNG}/{model}/{c}/doc.html")
        m = re.search(r"(?:\.\./)*(%s/\d{6,}/)[a-z-]+\.html" % re.escape(model), page) if st == 200 else None
        if not m:
            last = f"Samsung has no release notes for {model} in region {c}"
            continue
        url = f"{SAMSUNG}/{m.group(1)}eng.html"
        st, notes = await _get(session, url)
        rel = samsung_releases(notes) if st == 200 else []
        if not rel:
            raise FirmwareError(f"Samsung's release notes for {model} couldn't be read (the page may have changed)")
        return {**rel[0], "csc": c, "url": f"{SAMSUNG}/{model}/{c}/doc.html", "source": "Samsung"}
    raise FirmwareError(last + ("" if csc else " (enter its region code under Edit: it's in the address of the phone's own update notes, e.g. BTU)"))


def newest_bulletin(page: str, today: date | None = None) -> str:
    """The newest full patch level (YYYY-MM-05) in Google's bulletin list, not after this month; "" if none."""
    today = today or date.today()
    got = {f"{y}-{mo}" for y, mo in re.findall(r"\b(20\d\d)-(\d\d)-0[15]\b", page)}
    now = f"{today.year:04d}-{today.month:02d}"
    ok = sorted(x for x in got if x <= now)
    return f"{ok[-1]}-05" if ok else ""


async def android(session) -> dict:
    st, page = await _get(session, BULLETIN)
    patch = newest_bulletin(page) if st == 200 else ""
    if not patch:
        raise FirmwareError("Google's Android security bulletins couldn't be read")
    return {"patch": patch, "build": "", "date": "", "android": "", "url": BULLETIN.replace("/asb-overview", ""), "source": "Android security bulletin"}


class Lookups:
    """What's newest for each model (and Android as a whole), read at most twice a day each."""
    def __init__(self):
        self.cache: dict[tuple, tuple[float, dict | None, str]] = {}   # key -> (read at, result, error)
        self._busy: set = set()

    @staticmethod
    def key(maker: str, model: str, csc: str = "") -> tuple:
        sam = "samsung" in (maker or "").lower() and MODEL_RE.match((model or "").strip().upper() or "-")
        return ("samsung", model.strip().upper(), csc.strip().upper()) if sam else ("android",)

    def peek(self, maker: str, model: str, csc: str = "") -> tuple[dict | None, str]:
        """What's known now, never waiting: a stale or missing one is read in the background, for the next check (a
        phone's own check mustn't wait on Samsung's or Google's site, or on reaching no site at all)."""
        import asyncio
        k = self.key(maker, model, csc)
        got = self.cache.get(k)
        fresh = got and time.time() - got[0] < (FRESH if got[1] else 3600)
        if not fresh and k not in self._busy:
            self._busy.add(k)

            async def read():
                try:
                    async with aiohttp.ClientSession() as session:
                        await self.newest(session, maker, model, csc)
                finally:
                    self._busy.discard(k)
            try:
                asyncio.get_running_loop().create_task(read())
            except RuntimeError:
                self._busy.discard(k)
        return (got[1], got[2]) if got else (None, "")

    async def newest(self, session, maker: str, model: str, csc: str = "") -> tuple[dict | None, str]:
        key = self.key(maker, model, csc)
        sam = key[0] == "samsung"
        got = self.cache.get(key)
        if got and time.time() - got[0] < (FRESH if got[1] else 3600):
            return got[1], got[2]
        try:
            res, err = (await samsung(session, model, csc) if sam else await android(session)), ""
        except FirmwareError as e:
            res, err = None, str(e)
        self.cache[key] = (time.time(), res, err)
        return res, err


def behind(patch: str, newest: dict | None) -> bool:
    return bool(newest and newest.get("patch") and re.match(r"\d{4}-\d{2}", str(patch or ""))
                and str(patch)[:10] < newest["patch"])
