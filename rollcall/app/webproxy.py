"""A device's own web page through an agent on its network (1.135, owner 15 Dec: printers on a customer's network).

Rollcall asks the device's relay (an agent service there) to fetch each request, signed for that relay with the exact
address, and rewrites the page so its links come back through Rollcall. The page is NOT in an origin of its own: it's
served from Rollcall's address, which under Home Assistant's ingress is Home Assistant's own origin (review S2, 1.150).
Its Content-Security-Policy limits what it fetches, frames and posts to its own path through Rollcall (so not Rollcall's
or Home Assistant's API) and doesn't allow eval, but its own scripts run, and could read what the browser keeps for that
origin. So the page warns before a device's page is first opened: open only pages of devices you trust. The device's
cookies are kept in the person's own browser under that device's path only (renamed "rcw.<name>"), so the page's
scripts can read them as they expect, and only they are sent to it. Most simple device pages (printers, switches, UPS cards) work; ones built as large script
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
    return (f"default-src 'self' 'unsafe-inline' data: blob:; connect-src {p}; frame-src {p}; "   # no eval (review S2)
            f"form-action {p}; base-uri {p}; worker-src 'none'")


CP = "rcw."   # the device's cookies in the browser, under its path only


def shim(prefix: str) -> str:
    """Absolute paths in the page's own scripts (fetch, XHR, window.open) go through Rollcall too, and document.cookie
    shows and sets only the device's own cookies (rcw.<name>, under its path)."""
    p = prefix.replace("\\", "\\\\").replace('"', '\\"')
    return ("<script>(function(){var P=\"" + p + "\";function f(u){return typeof u==='string'&&u[0]==='/'&&u[1]!=='/'"
            "&&u.indexOf(P)!==0?P+u:u}var F=window.fetch;if(F)window.fetch=function(u,o){return F.call(this,f(u),o)};"
            "var O=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=f(u);"
            "return O.apply(this,arguments)};var W=window.open;window.open=function(u){arguments[0]=f(u);"
            "return W.apply(this,arguments)};"
            "var D=Object.getOwnPropertyDescriptor(Document.prototype,'cookie');if(D&&D.configurable)"
            "Object.defineProperty(document,'cookie',{configurable:true,get:function(){return D.get.call(document)"
            ".split(/;\\s*/).filter(function(c){return c.indexOf('" + CP + "')===0}).map(function(c){return c.slice("
            + str(len(CP)) + ")}).join('; ')},set:function(v){var a=String(v).split(';'),o=['" + CP + "'+a[0].trim()];"
            "for(var i=1;i<a.length;i++){var t=a[i].trim(),k=t.split('=')[0].toLowerCase();if(k!=='path'&&k!=='domain'"
            "&&k!=='secure')o.push(t)}o.push('path='+P+'/');D.set.call(document,o.join('; '))}})})();</script>")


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


def device_cookies(header: str) -> str:
    """The Cookie header for the device: only its own cookies (rcw.<name>), renamed back. Home Assistant's and
    Rollcall's own cookies are never sent to it."""
    out = []
    for part in (header or "").split(";"):
        part = part.strip()
        if part.startswith(CP) and "=" in part:
            out.append(part[len(CP):])
    return "; ".join(out)[:8000]


def split_set_cookie(header: str) -> list:
    """The separate cookies in a Set-Cookie header (several arrive joined with commas; Expires dates have them too)."""
    return [c.strip() for c in re.split(r",\s*(?=[^;,=\s]+=)", header or "") if "=" in c.split(";", 1)[0]]


def to_browser(header: str, prefix: str, https: bool) -> list:
    """The device's Set-Cookie, as the browser keeps it: renamed rcw.<name>, only under this device's path, no Domain,
    Secure only when Rollcall itself is on HTTPS. HttpOnly, Expires and Max-Age as the device set them."""
    out = []
    for c in split_set_cookie(header)[:30]:
        bits = [b.strip() for b in c.split(";")]
        name, value = bits[0].split("=", 1)
        if not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,200}", name.strip()):
            continue
        keep = [f"{CP}{name.strip()}={value.strip()[:4000]}", f"Path={prefix.rstrip('/')}/"]
        for b in bits[1:]:
            k = b.split("=", 1)[0].strip().lower()
            if k in ("expires", "max-age", "httponly") or (k == "secure" and https):
                keep.append(b)
        keep.append("SameSite=Strict")
        out.append("; ".join(keep))
    return out


SKIP_HEADERS = {"host", "cookie", "authorization", "connection", "content-length", "accept-encoding", "upgrade", "te",
                "transfer-encoding", "keep-alive", "proxy-authorization", "x-ingress-path", "content-type", "accept"}


def to_device(headers, origin: str, site: str, prefix: str) -> dict:
    """The browser's request headers worth passing on (a page's own X-... headers, its CSRF token, Referer and Origin
    pointed at the device), never Home Assistant's or Rollcall's (X-Remote-User-*, X-Hass-*, X-Forwarded-*, cookies)."""
    out, site_prefix = {}, site + prefix if site else ""
    for k, v in headers.items():
        lk = k.lower()
        if lk in SKIP_HEADERS or lk.startswith(("x-remote-", "x-hass", "x-forwarded", "x-real-ip", "sec-", "proxy-")):
            continue
        if lk in ("referer", "origin"):
            if lk == "origin" and site and v == site:
                v = origin
            elif lk == "referer" and site_prefix and v.startswith(site_prefix + "/"):
                v = origin + v[len(site_prefix):]
            else:
                continue
        if len(out) < 30 and len(k) < 100 and len(v) < 2000 and "\n" not in v and "\r" not in v:
            out[k] = v
    return out


class Opened:
    """Who has a device's page open, so each opening is logged once (again after 30 minutes unused)."""

    def __init__(self):
        self.seen: dict = {}

    def first(self, who: str, key: str) -> bool:
        now = time.time()
        new = now - self.seen.get((who, key), 0) > IDLE
        self.seen[(who, key)] = now
        return new
