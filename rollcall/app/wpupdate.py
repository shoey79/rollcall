"""Updating a WordPress plugin, theme or WordPress itself from Rollcall (1.144, owner 26 Dec: "can RC be adjusted to be
able to kick off that update? Same for WP updates themselves").

The agent swaps the files; the database and wp-config.php are never opened (the WordPress section's promise stands).
Rollcall picks and checks the release first: it downloads the zip from wordpress.org itself, checks every file in it
against wordpress.org's own checksums for that version (plugins and WordPress; wordpress.org publishes none for
themes, so a theme is taken as served over HTTPS), and signs the zip's SHA-256 into the action. The agent downloads the
same zip, checks it against that SHA-256, and only then unpacks it.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import time
import zipfile

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")
VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,39}$")
KINDS = ("plugin", "theme", "core")
MAX_ZIP = 80 * 1024 * 1024
CACHE_FOR = 24 * 3600


def zip_url(kind: str, slug: str, version: str) -> str:
    if kind == "core":
        # without wp-content: the agent never touches a site's own plugins, themes and uploads
        return f"https://downloads.wordpress.org/release/wordpress-{version}-no-content.zip"
    return f"https://downloads.wordpress.org/{kind}/{slug}.{version}.zip"


def sums_url(kind: str, slug: str, version: str) -> str | None:
    if kind == "plugin":
        return f"https://downloads.wordpress.org/plugin-checksums/{slug}/{version}.json"
    if kind == "core":
        return f"https://api.wordpress.org/core/checksums/1.0/?version={version}&locale=en_US"
    return None   # wordpress.org publishes no checksums for themes


def check_names(kind: str, slug: str, version: str) -> None:
    if kind not in KINDS:
        raise ValueError("A plugin, a theme or WordPress itself")
    if kind != "core" and not SLUG_RE.match(slug or ""):
        raise ValueError("That isn't a wordpress.org name")
    if not VERSION_RE.match(version or ""):
        raise ValueError("That isn't a version number")


def _entries(z: zipfile.ZipFile, top: str) -> dict:
    """{path inside the top folder: bytes} for the zip's files; refuses anything outside that folder."""
    out = {}
    for i in z.infolist():
        n = i.filename.replace("\\", "/")
        if i.is_dir():
            continue
        if n.startswith("/") or ".." in n.split("/") or not n.startswith(top + "/"):
            raise ValueError(f"The zip has a file outside {top}/: {n[:80]}")
        out[n[len(top) + 1:]] = z.read(i)
    return out


def verify(kind: str, slug: str, data: bytes, sums_text: str | None) -> int:
    """Checks the zip; returns how many files were compared with wordpress.org's checksums (0 for a theme)."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as err:
        raise ValueError("wordpress.org sent something that isn't a zip") from err
    files = _entries(z, "wordpress" if kind == "core" else slug)
    if not files:
        raise ValueError("The zip is empty")
    if kind == "theme":
        if "style.css" not in files:
            raise ValueError("The zip has no style.css: not a theme")
        return 0
    try:
        sums = json.loads(sums_text or "")
    except ValueError as err:
        raise ValueError("wordpress.org's checksums for that version couldn't be read") from err
    if kind == "plugin":
        want = (sums or {}).get("files") or {}
        if not want:
            raise ValueError("wordpress.org has no checksums for that version")
        for path, body in files.items():
            w = want.get(path)
            if not w:
                raise ValueError(f"{path[:80]} isn't in wordpress.org's checksums for that version")
            sha = w.get("sha256")
            shas = sha if isinstance(sha, list) else [sha]
            if hashlib.sha256(body).hexdigest() not in shas:
                raise ValueError(f"{path[:80]} doesn't match wordpress.org's checksum")
        return len(files)
    want = (sums or {}).get("checksums") or {}
    if isinstance(want, dict) and len(want) == 1 and isinstance(next(iter(want.values())), dict):
        want = next(iter(want.values()))   # the older answer: {"checksums": {"6.7.1": {...}}}
    if not want:
        raise ValueError("wordpress.org has no checksums for that version")
    n = 0
    for path, body in files.items():
        if path.startswith("wp-content/"):
            continue
        w = want.get(path)
        if not w:
            raise ValueError(f"{path[:80]} isn't in wordpress.org's checksums for that version")
        if hashlib.md5(body).hexdigest() != w:   # noqa: S324 - wordpress.org's core checksums are MD5
            raise ValueError(f"{path[:80]} doesn't match wordpress.org's checksum")
        n += 1
    for need in ("wp-includes/version.php", "wp-admin/index.php"):
        if need not in files:
            raise ValueError(f"The zip has no {need}: not WordPress")
    return n


_cache: dict = {}


async def resolve(session, kind: str, slug: str, version: str) -> dict:
    """{url, sha256, checked} for that release, checked as above; kept for a day."""
    check_names(kind, slug, version)
    key = (kind, slug, version)
    c = _cache.get(key)
    if c and time.time() - c["at"] < CACHE_FOR:
        return {k: c[k] for k in ("url", "sha256", "checked")}
    url = zip_url(kind, slug, version)
    async with session.get(url, timeout=180) as r:
        if r.status != 200:
            raise ValueError(f"wordpress.org answered {r.status} for {url.rsplit('/', 1)[-1]}")
        if int(r.headers.get("Content-Length") or 0) > MAX_ZIP:
            raise ValueError("The zip is too big")
        # the whole file (owner, 26 Dec: "sent something that isn't a zip": content.read(n) gives only what's come so far)
        buf = bytearray()
        async for chunk in r.content.iter_chunked(1 << 16):
            buf += chunk
            if len(buf) > MAX_ZIP:
                raise ValueError("The zip is too big")
        data = bytes(buf)
    if not data.startswith(b"PK"):
        raise ValueError(f"wordpress.org sent something that isn't a zip ({len(data):,} bytes, starting {data[:20]!r})")
    sums = None
    su = sums_url(kind, slug, version)
    if su:
        async with session.get(su, timeout=60) as r:
            if r.status != 200:
                raise ValueError(f"wordpress.org has no checksums for {slug or 'WordPress'} {version} (it answered {r.status})")
            sums = await r.text()
    checked = verify(kind, slug, data, sums)
    out = {"url": url, "sha256": hashlib.sha256(data).hexdigest().upper(), "checked": checked}
    _cache[key] = {**out, "at": time.time()}
    return out


def target(sites: list, upd: dict, folder: str, kind: str, slug: str) -> dict:
    """The site and item to update, from the agent's own list: {dir, kind, slug, name, from, to}. Raises if it isn't
    there, has no newer version, or can't be updated from wordpress.org (must-use plugins, ones not on wordpress.org)."""
    for i, w in enumerate(sites or []):
        if str(w.get("dir") or "").lower() != str(folder or "").lower():
            continue
        u = (upd.get("sites") or [{}] * (i + 1))[i] or {}
        if kind == "core":
            if not u.get("core"):
                raise ValueError("WordPress is up to date there")
            return {"dir": w["dir"], "kind": "core", "slug": "", "name": "WordPress", "from": w.get("version") or "", "to": u["core"]}
        for x in w.get(kind + "s") or []:
            if str(x.get("slug") or "").lower() != str(slug or "").lower():
                continue
            if x.get("mu"):
                raise ValueError("Must-use plugins aren't updated from wordpress.org")
            e = (u.get("items") or {}).get(f"{kind}:{x['slug'].lower()}") or {}
            if e.get("missing"):
                raise ValueError(f"{x.get('name') or slug} isn't on wordpress.org: update it in WordPress")
            if not e.get("latest"):
                raise ValueError(f"{x.get('name') or slug} is up to date")
            if not SLUG_RE.match(x["slug"]):
                raise ValueError("That isn't a wordpress.org name")
            return {"dir": w["dir"], "kind": kind, "slug": x["slug"], "name": x.get("name") or x["slug"],
                    "from": x.get("version") or "", "to": e["latest"]}
        raise ValueError(f"That {kind} isn't on that site any more")
    raise ValueError("That site isn't in the agent's list any more")
