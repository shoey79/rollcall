"""The agent installer's own steps run inside Windows Installer's transaction. Some wixl versions put the uninstall
step (sequenced "Before RemoveFiles") ahead of InstallInitialize, and every uninstall failed with error 2762, so
the build sets both outright and refuses an installer with them anywhere else."""
import asyncio
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import msi  # noqa: E402

HEAD = "Action\tCondition\tSequence\r\ns72\tS255\tI2\r\nInstallExecuteSequence\tAction\r\n"


def table(rows):
    return HEAD + "".join(f"{a}\t{c}\t{n}\r\n" for a, c, n in rows)


# What a misbehaving wixl wrote: the uninstall step before InstallInitialize
BAD = table([("InstallValidate", "", 1400), ("RemoveExistingProducts", "", 1401), ("UnregisterAgent", 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', 1402),
             ("InstallInitialize", "", 1500), ("RemoveFiles", "", 3500), ("InstallFiles", "", 4000), ("RegisterAgent", "NOT REMOVE", 4001),
             ("InstallFinalize", "", 6600)])


def seq(idt):
    return {ln.split("\t")[0]: int(ln.split("\t")[2]) for ln in idt.split("\r\n")[3:] if ln.count("\t") >= 2}


def test_steps_placed_and_checked():
    with pytest.raises(RuntimeError, match="UnregisterAgent step is in the wrong place"):
        msi.check_steps(BAD)
    fixed = msi.place_steps(BAD)
    s = seq(fixed)
    assert s["UnregisterAgent"] == 3490 and s["RegisterAgent"] == 4010
    assert 'UnregisterAgent\tREMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE\t3490' in fixed   # conditions kept
    msi.check_steps(fixed)
    late = table([("InstallInitialize", "", 1500), ("RemoveFiles", "", 3500), ("UnregisterAgent", "", 3600), ("InstallFiles", "", 4000),
                  ("RegisterAgent", "", 4010), ("InstallFinalize", "", 6600)])
    with pytest.raises(RuntimeError, match="UnregisterAgent"):   # after the files have gone: the script would be missing
        msi.check_steps(late)


@pytest.mark.skipif(not (shutil.which("wixl") and shutil.which("msibuild") and shutil.which("msiinfo")), reason="needs msitools")
def test_built_installer(tmp_path):
    data = asyncio.run(msi.build(b"\xef\xbb\xbfWrite-Host 'test'\r\n", "1.0.66"))
    (tmp_path / "a.msi").write_bytes(data)
    out = subprocess.run(["msiinfo", "export", str(tmp_path / "a.msi"), "InstallExecuteSequence"], capture_output=True, text=True, check=True).stdout
    s = seq(out.replace("\n", "\r\n").replace("\r\r\n", "\r\n"))
    assert s["InstallInitialize"] < s["UnregisterAgent"] < s["RemoveFiles"] < s["InstallFiles"] < s["RegisterAgent"] < s["InstallFinalize"]
    ui = subprocess.run(["msiinfo", "export", str(tmp_path / "a.msi"), "InstallUISequence"], capture_output=True, text=True, check=True).stdout
    assert "RcDone\tNOT REMOVE\t-1" in ui and "RcFailed\tNOT REMOVE\t-3" in ui   # "installed and running" only when installing
