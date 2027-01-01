"""A 32-bit copy, and the maker's only installer is labelled 64-bit but is an MSI that installs into Program Files (x86)
(owner, 1 Jan: Epic Games Launcher, "It has no 32-bit installer"): it updates that copy, so it's allowed. A lone
64-bit installer for a 32-bit copy (the VLC case) is still refused.

Run from the repository root:  python3 -m pytest tests/test_appupdate_msi_x86.py
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import appupdate as U  # noqa: E402

SHA = "D55D79710EDFEAA107A62F2EA007BEC1EEEAC8B715A43C2BA3858EEC7BC60337"
EPIC = f"""PackageIdentifier: Maker.Launcher
PackageVersion: 1.3.210.0
InstallerType: wix
Scope: machine
InstallationMetadata:
  DefaultInstallLocation: '%ProgramFiles(x86)%\\.\\Maker'
Installers:
- Architecture: x64
  InstallerUrl: https://download.example.com/Installer-20.3.3.msi
  InstallerSha256: {SHA}
"""


def test_msi_into_program_files_x86_updates_the_32bit_copy():
    got = U.choose(EPIC, "x86", "Maker.Launcher")
    assert got["itype"] == "wix" and got["url"].endswith(".msi")


def test_lone_64bit_installer_still_refused_for_a_32bit_copy():
    vlc = EPIC.replace("  DefaultInstallLocation: '%ProgramFiles(x86)%\\.\\Maker'\n", "  DefaultInstallLocation: '%ProgramFiles%\\Maker'\n")
    with pytest.raises(ValueError, match="no 32-bit installer"):
        U.choose(vlc, "x86", "Maker.Launcher")
    exe = EPIC.replace("InstallerType: wix", "InstallerType: nullsoft")
    with pytest.raises(ValueError, match="no 32-bit installer"):
        U.choose(exe, "x86", "Maker.Launcher")
