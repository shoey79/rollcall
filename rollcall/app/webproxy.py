"""A device's own web page through an agent on its network (1.135, owner 15 Dec: printers on a customer's network).

Rollcall asks the device's relay (an agent service there) to fetch each request, signed for that relay with the exact
address, and rewrites the page so its links come back through Rollcall. The page is served sandboxed (its own origin,
so its scripts can't use Rollcall's own pages or settings), and the device's cookies stay in Rollcall, per person and
device, never passed on. Most simple device pages (printers, switches, UPS cards) work; ones built as large script
apps may not.
"""
from __future__ import annotations

import re
import time

IDLE = 30 * 60
_ATTR = re.compile(r"""(\s(?:href|src|action|poster|data-src|background)\s*=\s*)(["'])(/(?!/)[^"']*)\2""", re.I)
_CSSURL = re.compile(r"""url\(\s*(["']?)(/(?!/)[^"')]*)\1\s*\)""", re.I)
_REFRESH = re.compile(r"""(<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url=)(/[^"']*)""", re.I)
_BASE = re.compile(r"""<base\s+href\s*=\s*(["'])/\1""", re.I)
_HEAD = re.compile(r"<head[^>]*>", re.I)


def ports(v) -> str:
    """A device's web page ports as "80,443" (at most 4), or "" for off."""
    out = []
    for p in re.split(r"[\s,;]+", str(v or "")):
        if p.isdigit() and 0 < int(p) < 65536 and str(int(p)) not in out:
            out.append(str(int(p)))
    return ",".join(out[:4])


def csp(prefix: str, site: str = "") -> str:
    """The page may only talk to, frame and post back to its own path through Rollcall, not Rollcall's own API.
    site is the browser's scheme and host (e.g. https://ha.example.local:8123): paths need it; without it 'self'."""
    p = (site + prefix.rstrip("/") + "/") if re.fullmatch(r"https?://[A-Za-z0-9.\-:\[\]]{1,260}", site or "") else "'self'"
    return (f"default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; connect-src {p}; frame-src {p}; "
            f"form-action {p}; base-uri {p}; worker-src 'none'")


def shim(prefix: str) -> str:
    """Absolute paths in the page's own scripts (fetch, XHR, window.open, location) go through Rollcall too."""
    p = prefix.replace("\\", "\\\\").replace('"', '\\"')
    return ("<script>(function(){var P=\"" + p + "\";function f(u){return typeof u==='string'&&u[0]==='/'&&u[1]!=='/'"
            "&&u.indexOf(P)!==0?P+u:u}var F=window.fetch;if(F)window.fetch=function(u,o){return F.call(this,f(u),o)};"
            "var O=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=f(u);"
            "return O.apply(this,arguments)};var W=window.open;window.open=function(u){arguments[0]=f(u);"
            "return W.apply(this,arguments)}})();</script>")


def rewrite_html(text: str, prefix: str, origin: str) -> str:
    if origin:
        text = text.replace(origin + "/", "/")
    text = _ATTR.sub(lambda m: f"{m.group(1)}{m.group(2)}{prefix}{m.group(3)}{m.group(2)}", text)
    text = _CSSURL.sub(lambda m: f"url({m.group(1)}{prefix}{m.group(2)}{m.group(1)})", text)
    text = _REFRESH.sub(lambda m: m.group(1) + prefix + m.group(2), text)
    text = _BASE.sub(lambda m: f"<base href={m.group(1)}{prefix}/{m.group(1)}", text)
    s = shim(prefix)
    m = _HEAD.search(text)
    return text[:m.end()] + s + text[m.end():] if m else s + text


def rewrite_css(text: str, prefix: str, origin: str) -> str:
    if origin:
        text = text.replace(origin + "/", "/")
    return _CSSURL.sub(lambda m: f"url({m.group(1)}{prefix}{m.group(2)}{m.group(1)})", text)


def rewrite_location(loc: str, prefix: str, origin: str) -> str:
    if origin and loc.lower().startswith(origin.lower()):
        loc = loc[len(origin):] or "/"
    return prefix + loc if loc.startswith("/") and not loc.startswith("//") else loc


def split_cookies(header: str) -> dict:
    """name -> value from a Set-Cookie header (several may arrive joined with commas)."""
    out = {}
    for part in re.split(r",\s*(?=[^;,=\s]+=)", header or ""):
        nv = part.split(";", 1)[0].strip()
        if "=" in nv:
            n, v = nv.split("=", 1)
            if n and len(n) < 200:
                if "max-age=0" in part.lower() or "expires=thu, 01 jan 1970" in part.lower():
                    out[n] = None
                else:
                    out[n] = v[:4000]
    return out


class Jars:
    """The device's cookies, per person and device, forgotten after 30 minutes unused."""

    def __init__(self):
        self.jars: dict = {}

    def get(self, who: str, key: str) -> dict:
        now = time.time()
        for k in [k for k, (t, _j) in self.jars.items() if now - t > IDLE]:
            del self.jars[k]
        t, jar = self.jars.get((who, key), (now, {}))
        self.jars[(who, key)] = (now, jar)
        return jar

    def fresh(self, who: str, key: str) -> bool:
        return (who, key) not in self.jars or time.time() - self.jars[(who, key)][0] > IDLE

    def header(self, who: str, key: str) -> str:
        return "; ".join(f"{n}={v}" for n, v in self.get(who, key).items())

    def store(self, who: str, key: str, set_cookie: str) -> None:
        jar = self.get(who, key)
        for n, v in split_cookies(set_cookie).items():
            if v is None:
                jar.pop(n, None)
            else:
                jar[n] = v
