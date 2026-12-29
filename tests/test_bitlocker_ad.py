"""BitLocker recovery keys in AD (1.146, Windows agent 2.1.18): each PC says which recovery passwords it has (their IDs,
never the passwords), the PDC emulator's agent lists the recovery entries in AD (their names), and Rollcall matches
them. An action backs them up. Made-up names only (CONTOSO, PC01, PC02).

Run from the repository root:  python3 -m pytest tests/test_bitlocker_ad.py
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import actions as A  # noqa: E402
import agents as agentlib  # noqa: E402

AGENT = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
ID1, ID2, OLD = "dfb478e6-8b3f-4dca-9576-c1905b49c71e", "0a1b2c3d-1111-2222-3333-444455556666", "99999999-8888-7777-6666-555544443333"


def vol(drive, ids, status="encrypted"):
    return {"drive": drive, "kind": "os" if drive == "C" else "data", "status": status, "protection": "on", "rp_ids": ids}


def test_the_matching():
    ad = {"pc01": {ID1: "2026-12-27T19:55:12"}, "pc02": {OLD: "2025-01-01"}}
    st = agentlib.bitlocker_key_state
    assert st({"volumes": [vol("C", [ID1])]}, "PC01", ad, True) == (agentlib.OK, "Recovery key for C: in AD")
    lvl, txt = st({"volumes": [vol("C", [ID2])]}, "pc02.contoso.local", ad, True)
    assert lvl == agentlib.WARN and "only an older one" in txt
    lvl, txt = st({"volumes": [vol("C", [ID1]), vol("D", [])]}, "PC01", ad, True)
    assert lvl == agentlib.WARN and "D: has no recovery password to back up" in txt
    assert st({"volumes": [vol("C", [ID2])]}, "PC03", ad, True)[1].startswith("C:'s recovery key isn't in AD")
    assert st({"volumes": [vol("C", [ID1])]}, "PC01", ad, False) is None            # not in a domain: Entra's, unseen
    assert st({"volumes": [vol("C", [ID1])]}, "PC01", None, True) is None           # no domain controller's list yet
    assert st({"volumes": [vol("C", [], "decrypted")]}, "PC01", ad, True) is None   # nothing encrypted


def test_the_report_keeps_ids_not_secrets():
    r = agentlib.normalize_report({"checks": {
        "bitlocker": {"volumes": [{"drive": "C", "rp_ids": [ID1, "not-an-id", "123456-789012-345678"]}]},
        "domain": {"groups": [], "bitlocker_keys": [{"c": "PC01", "id": ID1.upper(), "at": "2026-12-27T19:55:12-00:00"},
                                                    {"c": "PC02", "id": "nope"}, {"id": ID2}]}}})
    assert r["checks"]["bitlocker"]["volumes"][0]["rp_ids"] == [ID1]
    assert r["checks"]["domain"]["bitlocker_keys"] == [{"c": "pc01", "id": ID1, "at": "2026-12-27T19:55:12-00:00"}]


def test_rollcall_takes_the_newest_list(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "dc01", "name": "DC01", "host": "10.0.1.5", "checks": []},
                                           {"id": "pc01", "name": "PC01", "host": "192.168.1.21", "checks": []}])
    m.hosts["dc01"].agent_report = {"checks": {"domain": {"checked": "2026-12-27T20:00:00Z", "bitlocker_keys": [{"c": "pc01", "id": ID1, "at": ""}]}}}
    m.hosts["pc01"].agent_report = {"os_family": "windows", "hostname": "PC01", "part_of_domain": True,
                                    "checks": {"bitlocker": {"volumes": [vol("C", [ID1])]}}}
    c = m.bitlocker_key_check(m.hosts["pc01"])
    assert c == {"key": "blkey", "label": "BitLocker key in AD", "level": agentlib.OK, "detail": "Recovery key for C: in AD"}
    m.hosts["pc01"].agent_report["checks"]["bitlocker"]["volumes"][0]["rp_ids"] = [ID2]
    assert m.bitlocker_key_check(m.hosts["pc01"])["level"] == agentlib.WARN
    assert m.bitlocker_key_check(m.hosts["dc01"]) is None                               # no BitLocker report


def test_the_action_and_agent():
    assert A.ACTIONS["bl_backup"] == ("Back up BitLocker key to AD", ("now",)) and A.ACTION_MIN["bl_backup"] == "2.1.18"
    assert "bl_backup" in A.OS_ACTIONS["windows"] and "bl_backup" not in A.ONE_AT_A_TIME
    assert "$AgentVersion = '2.1.34'" in AGENT and AGENT.isascii() and "'bl_backup' { Invoke-ActBitLockerBackup $next }" in AGENT
    act = AGENT[AGENT.index("function Invoke-ActBitLockerBackup($A) {"):AGENT.index("function Invoke-ActNetFix($A) {")]
    for part in ("BackupRecoveryInformationToActiveDirectory", "BackupRecoveryInformationToCloudDomain", "ProtectKeyWithNumericalPassword",
                 "AzureAdJoined", "KeyProtectorType = [uint32]3"):
        assert part in act
    assert "NumericalPassword" not in act.replace("ProtectKeyWithNumericalPassword", "")   # the password itself is never read
    dom = AGENT[AGENT.index("function Get-DomainSecurity($State) {"):AGENT.index("function Get-MachineKeyFiles {")]
    assert "'(objectClass=msFVE-RecoveryInformation)' @('cn', 'distinguishedName')" in dom and "msFVE-RecoveryPassword" not in dom.replace("never msFVE-RecoveryPassword", "")
    assert "if ([int]$t.KeyProtectorType -eq 3 -and $rp.Count -lt 8)" in AGENT
    assert '["BitLocker", ["bl_backup"]]' in PAGE and 'actBtn(null, "bl_backup", "Back up BitLocker key to AD")' in PAGE
    assert 'blkey: ["security", "BitLocker"]' in PAGE


def test_a_drive_policy_refusal_names_the_policy():
    # (2.1.19) BackupRecoveryInformationToActiveDirectory returns 1 (S_FALSE) when Group Policy doesn't allow it for that
    # kind of drive: a fixed data drive has its own recovery policy, separate from the operating system drive's
    act = AGENT[AGENT.index("function Invoke-ActBitLockerBackup($A) {"):AGENT.index("function Invoke-ActNetFix($A) {")]
    assert "1 { \"Group Policy doesn't allow it: tick 'Save BitLocker recovery information to AD DS' in 'Choose how BitLocker-protected $kind drives can be recovered'\" }" in act
    assert "if ([int]$v.VolumeType -eq 0) { 'operating system' } else { 'fixed' }" in act
    assert '[void]$bad.Add("$d ($(Limit-Text $_.Exception.Message 200))")' in act
    worst = "Backed up the recovery keys of C: to AD. Not D: (Group Policy doesn't allow it: tick 'Save BitLocker recovery " \
            "information to AD DS' in 'Choose how BitLocker-protected operating system drives can be recovered')"
    assert len(worst) < 300                                      # the agent keeps 300 characters of a result


def test_a_virtual_machine_that_uses_bitlocker_is_checked():
    # (1.146, owner: "some of my VMs do have BitLocker") a VM that uses BitLocker is checked like any device; one that
    # doesn't still isn't expected to
    vol = {"drive": "C:", "kind": "os", "status": "encrypted", "protection": "on", "method": "XTS-AES 128",
           "protectors": ["TPM", "Recovery password"]}
    assert agentlib.bitlocker_skip({"volumes": [vol]}, False, "all", "Hyper-V") == ""
    assert agentlib.bitlocker_state({"volumes": [vol]}, False, "all", virtual="Hyper-V")[0] == agentlib.OK
    off = {**vol, "protection": "off"}
    assert agentlib.bitlocker_state({"volumes": [off]}, False, "all", virtual="Hyper-V")[0] == agentlib.WARN
    plain = {**vol, "status": "decrypted"}
    assert agentlib.bitlocker_skip({"volumes": [plain], "tpm": {"present": True}}, True, "all", "Hyper-V") == "virtual"
    assert agentlib.bitlocker_state({"volumes": [plain], "tpm": {"present": True}}, True, "all", virtual="Hyper-V") is None
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()
    assert "const why = used ? \"\" : r.virtual ? `BitLocker isn't in use on this virtual machine" in page
