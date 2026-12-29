"""1.137.0-test.2 (owner 19 Dec): phones through the Home Assistant Companion app, Force AD replication on domain
controllers, and the compromise check's Expected-everywhere list grouped."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import actions as A  # noqa: E402
import hadevice  # noqa: E402
import phone  # noqa: E402

PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
AGENT_PS = APP / "agent" / "RollcallAgent.ps1"
WINDOWS = os.name == "nt"
PWSH = shutil.which("powershell.exe") if WINDOWS else (os.environ.get("PWSH") or shutil.which("pwsh"))
NOW_ISO = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())


def _phone_parts(patch="2026-11-05", wifi="HomeNet", reported=NOW_ISO):
    ents = [{"entity_id": f"sensor.pixel_{k}", "platform": "mobile_app"} for k in
            ("battery_level", "battery_state", "charger_type", "android_os_version", "android_os_security_patch",
             "internal_storage", "wifi_connection", "network_type")]
    states = {
        "sensor.pixel_battery_level": {"state": "67", "attributes": {"unit_of_measurement": "%"}, "last_reported": reported},
        "sensor.pixel_battery_state": {"state": "discharging", "attributes": {}, "last_reported": reported},
        "sensor.pixel_charger_type": {"state": "none", "attributes": {}, "last_reported": reported},
        "sensor.pixel_android_os_version": {"state": "16", "attributes": {}, "last_reported": reported},
        "sensor.pixel_android_os_security_patch": {"state": patch, "attributes": {}, "last_reported": reported},
        "sensor.pixel_internal_storage": {"state": "41.5", "attributes": {"unit_of_measurement": "%"}, "last_reported": reported},
        "sensor.pixel_wifi_connection": {"state": wifi, "attributes": {}, "last_reported": reported},
        "sensor.pixel_network_type": {"state": "cellular" if wifi.startswith("<") else "wifi", "attributes": {}, "last_reported": reported},
    }
    dev = {"id": "dev1", "name": "Pixel", "manufacturer": "Google", "model": "Pixel 9"}
    return dev, ents, states


def test_patch_age():
    assert phone.patch_age("2026-11-05", date(2026, 12, 19)) == 44
    assert phone.patch_age("2026-09", date(2026, 12, 19)) == 109
    assert phone.patch_age("not a date") is None and phone.patch_age(None) is None


def test_a_phone_through_the_companion_app():
    dev, ents, states = _phone_parts()
    d = hadevice.read(dev, ents, states)
    assert d["device"]["integration"] == "Home Assistant app"
    t = {x["label"]: x for x in d["tiles"]}
    assert t["Android"]["value"] == "16" and t["Battery"]["value"] == 67
    assert t["Connection"]["value"] == "Wi-Fi" and t["Connection"]["sub"] == "HomeNet"
    assert "Last report" in t and t["Storage free"]["value"] == 41.5
    assert d["summary"].startswith("Phone: Android 16, patch 2026-11-05")
    assert not [i for i in d["items"] if i["level"] in ("warn", "crit")]


def test_an_old_patch_level_is_amber_and_mobile_data_shown():
    dev, ents, states = _phone_parts(patch="2025-01-05", wifi="<not connected>")
    d = hadevice.read(dev, ents, states)
    warn = [i for i in d["items"] if i["level"] == "warn"]
    assert warn and "2025-01-05 is" in warn[0]["detail"] and "system updates" in warn[0]["detail"]
    assert {x["label"]: x for x in d["tiles"]}["Connection"]["value"] == "Mobile data"


def test_no_patch_sensor_says_how_to_turn_it_on():
    dev, ents, states = _phone_parts()
    ents = [e for e in ents if "security_patch" not in e["entity_id"]]
    d = hadevice.read(dev, ents, states)
    assert any("turn on Security patch level" in i["detail"] for i in d["items"] if i["level"] == "info")


def test_check_by_ha_is_accepted_and_needs_a_linked_device():
    import main as M
    e = M.validate_entry({"name": "Phone", "host": "pixel", "check_by": "ha", "ha_quiet_hours": 12,
                          "ha_device": "dev1", "ha_device_name": "Pixel"})
    assert e["check_by"] == "ha" and e["ha_quiet_hours"] == 12
    with pytest.raises(ValueError, match="needs a linked Home Assistant device"):
        M.validate_entry({"name": "Phone", "host": "pixel", "check_by": "ha", "ha_device": ""})
    with pytest.raises(ValueError, match="1 to 336"):
        M.validate_entry({"name": "Phone", "host": "pixel", "check_by": "ha", "ha_quiet_hours": 0, "ha_device": "dev1"})


def test_a_phone_is_up_while_it_reports_and_amber_never_red(tmp_path, monkeypatch):
    """Never pinged: up while the Companion app reports, amber after its quiet time, never red."""
    from test_ip_change_and_acks import monitor
    import asyncio
    mp = monkeypatch
    m, _ = monitor(tmp_path, mp, [{"id": "ph", "name": "Phone", "host": "203.0.113.9", "checks": [],
                                   "check_by": "ha", "ha_device": "dev1", "ha_quiet_hours": 24}])
    h = m.hosts["ph"]
    assert h.check_by == "ha" and h.ha_device == "dev1"
    dev, ents, states = _phone_parts(reported=time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()))

    class HA:
        def __getattr__(self, name):   # anything else a status change calls (fire, set_state, service...): nothing
            async def nothing(*a, **k):
                return None
            return nothing

        async def registry(self):
            return {"devices": {"dev1": dev}, "entities": {"dev1": ents}}

        async def states_map(self):
            return states

    m.ha = HA()

    async def no_ping(*a, **k):
        raise AssertionError("a phone is never pinged")
    mp.setattr(sys.modules["main"], "ping", no_ping)
    asyncio.run(m.check(h))
    assert h.status == "green" and h.ha_seen and abs(h.ha_seen - time.time()) < 120
    old = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - 3 * 86400))
    for st in states.values():
        st["last_reported"] = old
    for _ in range(3):
        asyncio.run(m.check(h))
    assert h.status == "amber"                      # quiet for 3 days: amber, never red
    assert 'value="ha"' in PAGE and 'id="fHaQuiet"' in PAGE and 'h.check_by === "ha" && h.status === "amber") return "Gone quiet"' in PAGE


# --- Force AD replication ------------------------------------------------------------------------------------------

def test_ad_sync_is_a_dc_only_one_at_a_time_action():
    assert A.ACTIONS["ad_sync"] == ("Force AD replication", ("now",))
    assert "ad_sync" in A.OS_ACTIONS["windows"] and "ad_sync" not in A.OS_ACTIONS["linux"]
    assert "ad_sync" in A.DC_ONLY and "ad_sync" in A.ONE_AT_A_TIME
    assert A.is_dc({"ad": {"partners": 2}}) and A.is_dc({"time": {"role": "pdc"}})
    # owner 19 Dec: the button showed but the Actions window had nothing under Active Directory; the stored report
    # keeps these under "checks" (agents.clean_report)
    assert A.is_dc({"checks": {"ad": {"partners": 2, "replication": []}}})
    assert A.is_dc({"checks": {"time": {"role": "dc"}}}) and not A.is_dc({"checks": {"time": {"role": "member"}}})
    import agents
    real = agents.normalize_report({"os": "Windows Server 2022", "checks": {"ad": {"partners": 1, "replication": []},
                                                                         "time": {"role": "pdc"}}})
    assert A.is_dc(real)
    assert not A.is_dc(agents.normalize_report({"os": "Windows 11 Pro", "checks": {"time": {"role": "member"}}}))
    assert "names.some(n => byName[n])" in PAGE and "if (actPick && !byName[actPick]) actPick = null;" in PAGE
    assert not A.is_dc({"time": {"role": "member"}}) and not A.is_dc(None)
    agent = {"os": "Windows Server 2022", "os_family": "windows", "agent_version": "1.0.104"}
    assert "2.0.0" in A.why_not(agent, "ad_sync")
    assert A.why_not({**agent, "agent_version": "2.0.0"}, "ad_sync") == ""
    assert '["Active Directory", ["ad_sync"]]' in PAGE and 'actBtn(null, "ad_sync", "Force replication…")' in PAGE
    src = (APP / "main.py").read_text(encoding="utf-8")
    assert "if k not in actlib.ONE_AT_A_TIME and k not in actlib.SELF_ONLY\n" in src and "it isn't a domain controller" in src


PS = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Get-AdSyncResult', 'Invoke-ActAdSync', 'Limit-Text') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
$ok = @('CALLBACK MESSAGE: The following replication is in progress:', 'Syncing partition: DC=contoso,DC=local',
        'Syncing partition: CN=Configuration,DC=contoso,DC=local', 'SyncAll terminated with no errors.')
$bad = @('Syncing partition: DC=contoso,DC=local',
         'CALLBACK MESSAGE: Error contacting server CN=NTDS Settings,CN=DC02,CN=Servers,CN=Site2,CN=Sites,CN=Configuration,DC=contoso,DC=local (network error): 1722 (0x6ba):',
         '    The RPC server is unavailable.',
         'Error issuing replication: 1722 (0x6ba): The RPC server is unavailable.',
         '    From: CN=NTDS Settings,CN=DC02,CN=Servers,CN=Site2,CN=Sites,CN=Configuration,DC=contoso,DC=local',
         '    To  : CN=NTDS Settings,CN=DC01,CN=Servers,CN=Site1,CN=Sites,CN=Configuration,DC=contoso,DC=local')
$script:pt = 1
function Get-CimInstance { [pscustomobject]@{ ProductType = $script:pt } }
function Invoke-RepAdmin($a) { $script:args = $a; $ok }
$out = [ordered]@{}
$out.ok = Get-AdSyncResult $ok
$out.bad = Get-AdSyncResult $bad
$out.member = Invoke-ActAdSync @{}
$script:pt = 2
$out.dc = Invoke-ActAdSync @{}
$out.args = $script:args -join ' '
$out | ConvertTo-Json -Depth 4 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_forces_replication_and_names_failed_partners():
    script = PS.replace("__AGENT__", str(AGENT_PS).replace("'", "''"))
    env = {k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")}
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True, timeout=300, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    o = json.loads(p.stdout.strip().splitlines()[-1])
    assert o["ok"]["state"] == "done" and o["ok"]["detail"] == "Replication pushed to every partner (2 partition(s)): no errors"
    assert o["bad"]["state"] == "failed" and o["bad"]["detail"] == "1 error(s): DC02: 1722 (0x6ba): The RPC server is unavailable."
    assert o["member"]["state"] == "failed" and "domain controller" in o["member"]["detail"]
    assert o["dc"]["state"] == "done" and o["args"] == "/syncall /AdeP"


def test_the_agent_knows_ad_sync():
    src = AGENT_PS.read_text(encoding="utf-8")
    assert "ad_sync         = @('now')" in src and "'ad_sync' { Invoke-ActAdSync $next }" in src


# --- Compromise check: Expected everywhere grouped ------------------------------------------------------------------

def test_expected_everywhere_is_grouped_and_tucked_away():
    assert "function cpEverywhere(list)" in PAGE and "${cpEverywhere(cp.everywhere || [])}" in PAGE
    assert "Expected on every device (${list.length})" in PAGE and 'data-cpunall="${esc(p)}"' in PAGE
    assert "Expected everywhere: ${cp.everywhere.map" not in PAGE
