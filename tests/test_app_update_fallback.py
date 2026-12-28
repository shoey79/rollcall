"""App updates fall back to the newest version the agent can install (1.147, owner 28 Dec): PowerShell 7.7 only comes
as an MSIX package; 7.6 (LTS) still has an MSI. Manifests trimmed from winget-pkgs; hashes made up.

Run from the repository root:  python3 -m pytest tests/test_app_update_fallback.py
"""
import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import appupdate as A  # noqa: E402

H = "A" * 64
MSIX = f"""PackageIdentifier: Microsoft.PowerShell
PackageVersion: {{v}}
Commands:
- pwsh
Installers:
- Architecture: x64
  InstallerType: msix
  InstallerUrl: https://github.com/PowerShell/PowerShell/releases/download/v{{v}}/PowerShell-{{v}}.msixbundle
  InstallerSha256: {H}
"""
WITH_MSI = MSIX + f"""- Architecture: x64
  InstallerType: wix
  Scope: machine
  InstallerUrl: https://github.com/PowerShell/PowerShell/releases/download/v{{v}}/PowerShell-{{v}}-win-x64.msi
  InstallerSha256: {H}
"""
MANIFESTS = {"7.7.1.0": MSIX, "7.7.0.0": MSIX, "7.6.6.0": WITH_MSI, "7.6.5.0": WITH_MSI, "7.5.4.0": WITH_MSI}


class _Resp:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def text(self):
        return self.body

    async def json(self, content_type=None):
        return self.body


class _Session:
    def __init__(self, folders=None):
        self.lists, self.folders = 0, folders

    def get(self, url, **kw):
        if url.startswith(A.LIST):
            self.lists += 1
            names = self.folders if self.folders is not None else list(MANIFESTS) + ["6.2.7.0", "not-a-version", "..x"]
            return _Resp(200, [{"name": n, "type": "dir"} for n in names] + [{"name": "README.md", "type": "file"}])
        v = url.split("/")[-2]
        return _Resp(200, MANIFESTS[v].format(v=v)) if v in MANIFESTS else _Resp(404, "")


@pytest.fixture(autouse=True)
def _fresh():
    A._versions_cache.clear()


def run(coro):
    return asyncio.run(coro)


def test_msix_only_says_so():
    with pytest.raises(A.NoInstaller, match="only comes as an MSIX package"):
        A.choose(MSIX.format(v="7.7.1.0"), "x64", "Microsoft.PowerShell")


def test_falls_back_to_newest_with_msi():
    got = run(A.resolve_usable(_Session(), "Microsoft.PowerShell", "7.7.1.0", "x64", "7.6.5.0"))
    assert got["version"] == "7.6.6.0" and got["itype"] == "wix" and got["newest"] == "7.7.1.0" and got["url"].endswith("-win-x64.msi")


def test_already_on_the_newest_it_can_install():
    with pytest.raises(A.NoInstaller) as e:
        run(A.resolve_usable(_Session(), "Microsoft.PowerShell", "7.7.1.0", "x64", "7.6.6.0"))
    assert str(e.value).startswith("7.7.1.0 only comes as an MSIX package") and "7.6.6.0, already installed, is the newest it can install" in str(e.value)


def test_same_major_only():
    with pytest.raises(A.NoInstaller, match="No earlier 7.x version"):
        run(A.resolve_usable(_Session(folders=["7.7.1.0", "7.7.0.0", "6.2.7.0"]), "Microsoft.PowerShell", "7.7.1.0"))


def test_usable_newest_needs_no_listing():
    s = _Session()
    got = run(A.resolve_usable(s, "Microsoft.PowerShell", "7.6.6.0", "x64", "7.6.5.0"))
    assert got["version"] == "7.6.6.0" and "newest" not in got and s.lists == 0


def test_versions_sorted_checked_and_kept():
    s = _Session()
    v = run(A.versions(s, "Microsoft.PowerShell"))
    assert v[:3] == ["7.7.1.0", "7.7.0.0", "7.6.6.0"] and "not-a-version" not in v and "README.md" not in v
    run(A.versions(s, "Microsoft.PowerShell"))
    assert s.lists == 1


def test_wired_in_everywhere():
    main = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert "appupdate.resolve_usable(session, pkg, latest, arch, str(body.get(\"have\") or \"\")[:60])" in main
    assert "appupdate.resolve_usable(session, entry[0], latest, install=True)" in main
    assert "appupdate.resolve_usable(session, pid, ver, arch, have, install=install)" in main
    assert "appupdate.resolve(session" not in main and "appupdate.resolve_install(session" not in main
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'have: b.dataset.apphave || ""' in page and 'data-apphave="${esc(a.version)}"' in page
