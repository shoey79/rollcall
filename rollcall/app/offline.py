"""Offline data: the downloaded reference data (vulnerability lists and the winget catalogue) as one bundle, made on
a Rollcall that has the internet and imported on one that hasn't (an airgapped network).

Only that data is in a bundle: no devices, settings, keys or anything about the network it came from.

Checked (1.150, review S6): the manifest lists every file's SHA-256, and import refuses a bundle whose files don't match
it or that holds files it doesn't list. That catches damage, not someone who rewrites the manifest too, so the bundle
also has a code (from all its files' SHA-256s) that both Rollcalls show: compare the two, and a bundle altered on the way
shows a different one. It isn't signed: the Rollcall importing it has never had the other one's key to check it with.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import time
import zipfile
from pathlib import Path

FORMAT = 1
MAX_BYTES = 1536 * 1024 ** 2   # unpacked; Microsoft's months and OSV's indexes are the big parts
# The files a bundle may hold, relative to the vulnerability folder (the raw OSV downloads stay behind: Rollcall
# only reads the indexes made from them)
VULN_FILES = re.compile(r"\A(meta\.json|kev\.json|msrc/[A-Za-z0-9-]{1,40}\.json|osv/[a-z0-9_-]{1,40}-index\.json)\Z")
WINGET_NAME = "winget/source2.msix"
BADLIST_NAME = "known-bad.json"   # the compromise check's known-bad addresses and files (1.131)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def code_of(sums: dict) -> str:
    """The bundle's code, from every file's SHA-256: e.g. 3F2A-91C0-7D4E-B815, to compare by eye on both Rollcalls."""
    h = hashlib.sha256("".join(f"{k} {v}\n" for k, v in sorted(sums.items())).encode()).hexdigest()[:16].upper()
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def export_bundle(dest: Path, vuln_dir: Path, winget: Path, winget_meta: dict, made_by: str = "", badlist: Path | None = None) -> dict:
    """Write the bundle to dest. Returns what's in it."""
    files = sorted(p for p in vuln_dir.rglob("*") if p.is_file() and VULN_FILES.match(p.relative_to(vuln_dir).as_posix())) if vuln_dir.exists() else []
    meta = {}
    try:
        meta = json.loads((vuln_dir / "meta.json").read_text())
    except (OSError, ValueError):
        pass
    manifest = {"format": FORMAT, "kind": "rollcall-offline-data", "made": int(time.time()), "made_by": made_by[:80],
                "vulns": {"msrc_at": meta.get("msrc_at"), "kev_at": meta.get("kev_at"), "osv_at": meta.get("osv_at"),
                          "osv_mode": meta.get("osv_mode"), "files": len(files)},
                "winget": {"fetched": winget_meta.get("fetched"), "size": winget.stat().st_size} if winget.exists() else None,
                "badlist": _badlist_summary(badlist)}
    sums = {"vulns/" + p.relative_to(vuln_dir).as_posix(): _sha256(p) for p in files}
    if winget.exists():
        sums[WINGET_NAME] = _sha256(winget)
    if badlist is not None and badlist.exists():
        sums[BADLIST_NAME] = _sha256(badlist)
    manifest["sha256"], manifest["code"] = sums, code_of(sums)
    tmp = dest.with_suffix(".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, indent=1))
        for p in files:
            z.write(p, "vulns/" + p.relative_to(vuln_dir).as_posix())
        if winget.exists():
            z.write(winget, WINGET_NAME, compress_type=zipfile.ZIP_STORED)  # an msix is a zip already
        if badlist is not None and badlist.exists():
            z.write(badlist, BADLIST_NAME)
    tmp.replace(dest)
    return manifest


def _badlist_summary(path: Path | None) -> dict | None:
    try:
        d = json.loads(path.read_text()) if path is not None else None
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict):
        return None
    return {"ips": len(d.get("ips") or {}), "hashes": len(d.get("hashes") or {}), "info": d.get("info") or {}}


def clean_badlist(raw: bytes) -> dict:
    """A known-bad list from a bundle: only addresses and SHA-256s, with what and where from (anything else dropped)."""
    import ipaddress
    try:
        d = json.loads(raw)
    except ValueError as err:
        raise ValueError("The known-bad list in the bundle isn't readable") from err
    ips, hashes = {}, {}
    for ip, v in (d.get("ips") or {}).items() if isinstance(d, dict) else []:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if isinstance(v, dict):
            ips[ip] = {"what": str(v.get("what") or "")[:80], "src": str(v.get("src") or "")[:30]}
    for h, v in (d.get("hashes") or {}).items() if isinstance(d, dict) else []:
        if re.match(r"^[0-9a-f]{64}$", str(h)) and isinstance(v, dict):
            hashes[h] = {"what": str(v.get("what") or "")[:80], "src": str(v.get("src") or "")[:30],
                         **({"at": float(v["at"])} if isinstance(v.get("at"), (int, float)) else {})}
    info = d.get("info") if isinstance(d.get("info"), dict) else {}
    return {"ips": ips, "hashes": hashes, "info": {k: v for k, v in info.items() if isinstance(v, dict) and k != "error"}}


def import_bundle(src: Path, vuln_dir: Path, winget: Path, winget_meta_path: Path, badlist: Path | None = None) -> dict:
    """Check a bundle and put its data in place. Raises ValueError for anything that isn't a bundle (nothing is
    changed then). Returns the manifest, with what was imported."""
    try:
        z = zipfile.ZipFile(src)
    except (zipfile.BadZipFile, OSError) as err:
        raise ValueError("That isn't a Rollcall offline data file") from err
    with z:
        try:
            manifest = json.loads(z.read("manifest.json"))
        except (KeyError, ValueError) as err:
            raise ValueError("That isn't a Rollcall offline data file (no manifest)") from err
        if not isinstance(manifest, dict) or manifest.get("kind") != "rollcall-offline-data":
            raise ValueError("That isn't a Rollcall offline data file")
        if int(manifest.get("format") or 0) > FORMAT:
            raise ValueError("That file was made by a newer Rollcall: update this one first")
        names, total = [], 0
        for i in z.infolist():
            if i.is_dir() or i.filename == "manifest.json":
                continue
            rel = i.filename[len("vulns/"):] if i.filename.startswith("vulns/") else None
            if not ((rel and VULN_FILES.match(rel)) or i.filename in (WINGET_NAME, BADLIST_NAME)):
                raise ValueError(f"Unexpected file in the bundle: {i.filename[:80]}")
            names.append(i)
        sums = manifest.get("sha256")
        if sums is not None:   # (1.150) every file listed, and nothing more; checked as it's unpacked
            if not isinstance(sums, dict) or {i.filename for i in names} != set(sums):
                raise ValueError("The bundle's files don't match its list: it may have been changed or damaged")
        got_sums = {}
        stage = vuln_dir.parent / (vuln_dir.name + ".import")
        shutil.rmtree(stage, ignore_errors=True)
        try:
            for i in names:
                out = stage / i.filename
                out.parent.mkdir(parents=True, exist_ok=True)
                hs = hashlib.sha256()
                with z.open(i) as r, open(out, "wb") as w:  # counted as unpacked, whatever the zip claims
                    while chunk := r.read(1 << 20):
                        total += len(chunk)
                        if total > MAX_BYTES:
                            raise ValueError("The bundle is too big to be a Rollcall offline data file")
                        hs.update(chunk)
                        w.write(chunk)
                got_sums[i.filename] = hs.hexdigest()
                if sums is not None and sums.get(i.filename) != got_sums[i.filename]:
                    raise ValueError(f"{i.filename[:80]} doesn't match the bundle's list: it may have been changed or damaged")
            got_vulns = (stage / "vulns" / "meta.json").exists()
            if got_vulns:
                old = vuln_dir.parent / (vuln_dir.name + ".old")
                shutil.rmtree(old, ignore_errors=True)
                if vuln_dir.exists():
                    vuln_dir.replace(old)
                (stage / "vulns").replace(vuln_dir)
                shutil.rmtree(old, ignore_errors=True)
            got_winget = (stage / WINGET_NAME).exists()
            if got_winget:
                (stage / WINGET_NAME).replace(winget)
                wm = manifest.get("winget") or {}
                winget_meta_path.write_text(json.dumps({"fetched": wm.get("fetched") or manifest.get("made"), "size": winget.stat().st_size,
                                                        "imported": int(time.time())}))
            got_bad = (stage / BADLIST_NAME).exists() and badlist is not None
            if got_bad:
                badlist.write_text(json.dumps(clean_badlist((stage / BADLIST_NAME).read_bytes())))
        finally:
            shutil.rmtree(stage, ignore_errors=True)
    manifest["imported"] = {"at": int(time.time()), "vulns": got_vulns, "winget": got_winget, "badlist": got_bad,
                            "checked": sums is not None, "code": code_of(got_sums)}
    return manifest
