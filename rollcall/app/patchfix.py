"""Windows fixes that need a setting as well as the update (1.135, owner 14 Dec).

Some of Microsoft's fixes do nothing until a registry value is set after the update is installed, and some are turned
off again by a value left over from testing. The Windows agent (1.0.98+) reads a fixed list of those values
(Get-FixSettings); this works out which apply to each computer and whether each fix is on. Rollcall only reads them,
unless an admin presses Turn on (1.135, owner 17 Dec): then the agent (1.0.101+) writes the values in its own fixed
list for that fix (FIX_ON below says what, for the confirmation), and keeps the old ones for Undo.
"""
from __future__ import annotations

FIXES = [
    {"key": "cert_padding", "title": "WinVerifyTrust signature padding check", "cves": ["CVE-2013-3900"],
     "setting": "HKLM\\SOFTWARE\\Microsoft\\Cryptography\\Wintrust\\Config\\EnableCertPaddingCheck = 1 (and under Wow6432Node)",
     "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2013-3900", "applies": "all",
     "why": "Opt-in: Microsoft never turned it on by default, so a signed file can carry extra data unchecked."},
    {"key": "spectre", "title": "Spectre and Meltdown protections on a server", "cves": ["CVE-2017-5715", "CVE-2017-5754"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\FeatureSettingsOverride and "
                "FeatureSettingsOverrideMask (KB4072698: e.g. 72 and 3 on Intel)",
     "url": "https://support.microsoft.com/kb/4072698", "applies": "server",
     "why": "On Windows Server some of these protections are off unless turned on with these values."},
    {"key": "secure_boot", "title": "Secure Boot 2023 certificates", "cves": ["CVE-2023-24932"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing\\UEFICA2023Status = Updated",
     "url": "https://support.microsoft.com/kb/5068202", "applies": "all",
     "why": "Microsoft's 2011 Secure Boot certificates expire in 2026; without the 2023 ones the computer stops getting "
            "boot manager fixes (BlackLotus). Applied by Windows' Secure-Boot-Update task once AvailableUpdates is set. "
            "Test first: firmware can refuse it."},
    {"key": "spooler_privacy", "title": "Print Spooler RPC privacy", "cves": ["CVE-2021-1678"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\RpcAuthnLevelPrivacyEnabled not 0",
     "url": "https://support.microsoft.com/kb/4599464", "applies": "all",
     "why": "On by default since 2022; a 0 left here turns the fix off again."},
    {"key": "netlogon", "title": "Netlogon secure channel (Zerologon)", "cves": ["CVE-2020-1472"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters\\FullSecureChannelProtection not 0",
     "url": "https://support.microsoft.com/kb/4557222", "applies": "dc",
     "why": "Enforced since February 2021; a 0 here lets vulnerable connections in again."},
    {"key": "cert_binding", "title": "Strong certificate binding on domain controllers", "cves": ["CVE-2022-26923", "CVE-2022-26931"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc\\StrongCertificateBindingEnforcement = 2 (or not set)",
     "url": "https://support.microsoft.com/kb/5014754", "applies": "dc",
     "why": "Full enforcement is the default now; 0 or 1 left here keeps the weak mapping allowed."},
    {"key": "pac_signature", "title": "Kerberos PAC signatures", "cves": ["CVE-2022-37967"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc\\KrbtgtFullPacSignature = 3 (or not set)",
     "url": "https://support.microsoft.com/kb/5020805", "applies": "dc",
     "why": "Enforced by default since October 2023; a lower value left here turns it down to audit or off."},
    {"key": "ldap_signing", "title": "LDAP signing required on domain controllers", "cves": ["ADV190023"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity = 2",
     "url": "https://msrc.microsoft.com/update-guide/vulnerability/ADV190023", "applies": "dc",
     "why": "Without it, LDAP traffic to the domain controller can be relayed or changed in transit."},
    {"key": "ldap_binding", "title": "LDAP channel binding on domain controllers", "cves": ["ADV190023"],
     "setting": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters\\LdapEnforceChannelBinding = 1 or 2",
     "url": "https://msrc.microsoft.com/update-guide/vulnerability/ADV190023", "applies": "dc",
     "why": "0 turns channel binding off, so LDAPS connections can be relayed."},
]
# What Turn on does, for the confirmation: what's written, the warning, and whether it needs a restart. The agent has
# the same list (its $FixTable); these must match it.
FIX_ON = {
    "cert_padding": ("EnableCertPaddingCheck = 1 (and under Wow6432Node)",
                     "Rarely, an installer with a badly made signature won't run any more.", False),
    "spectre": ("FeatureSettingsOverride = 0, FeatureSettingsOverrideMask = 3",
                "Turns on the Spectre variant 2 and Meltdown protections. Can slow some servers down a little.", True),
    "secure_boot": ("SecureBoot\\AvailableUpdates = 0x5944, then runs Windows' Secure-Boot-Update task",
                    "Writes the 2023 certificates into the firmware over the next restarts. Some firmware refuses "
                    "them, and it can't be undone. Check the maker has firmware that supports it, and keep BitLocker "
                    "recovery keys to hand.", True),
    "spooler_privacy": ("Removes RpcAuthnLevelPrivacyEnabled (Windows then has it on)",
                        "Very old print clients may not be able to print to this computer.", True),
    "netlogon": ("Removes FullSecureChannelProtection (Windows then enforces it)",
                 "Devices still using the old Netlogon secure channel (some old NAS boxes) stop working with the domain.", False),
    "cert_binding": ("Removes StrongCertificateBindingEnforcement (Windows then enforces it)",
                     "Certificate logins that rely on weak mapping stop working. Check the KDC events 39, 40 and 41 first.", False),
    "pac_signature": ("Removes KrbtgtFullPacSignature (Windows then enforces it)",
                      "Domain controllers not yet updated may refuse Kerberos tickets from this one.", False),
    "ldap_signing": ("LDAPServerIntegrity = 2",
                     "Anything still binding to LDAP without signing stops working. Check the Directory Service log "
                     "for event 2889 first.", False),
    "ldap_binding": ("LdapEnforceChannelBinding = 1 (when supported)",
                     "Old LDAPS clients that can't do channel binding may stop working. Check the Directory Service "
                     "log for event 3039 first.", False),
}
for _f in FIXES:
    _w = FIX_ON[_f["key"]]
    _f.update({"turn_on": _w[0], "risk": _w[1], "restart": _w[2], "undo": _f["key"] != "secure_boot"})
BY_KEY = {f["key"]: f for f in FIXES}


def clean(raw) -> dict | None:
    """The agent's values, tidied: whole numbers or short text, only known names."""
    if not isinstance(raw, dict):
        return None
    names = {"cert_padding", "cert_padding_wow", "fso", "fso_mask", "sb_on", "sb_status", "sb_error", "sb_updates",
             "spooler_privacy", "netlogon", "cert_binding", "pac_signature", "ldap_signing", "ldap_binding"}
    out = {}
    for k, v in raw.items():
        if k in names and isinstance(v, (int, str)) and not isinstance(v, bool):
            out[k] = v if isinstance(v, int) else str(v)[:60]
    out["wow64"] = raw.get("wow64") is True
    return out


def _int(v):
    try:
        return int(str(v).strip(), 0)
    except (TypeError, ValueError):
        return None


# UEFICA2023Error codes seen when Windows can't finish (owner 18 Dec: "error 2147942405" said nothing)
SB_ERRORS = {0x80070005: "access denied", 0x80070013: "write protected", 0x8007065E: "not supported",
             0x80070057: "parameter is incorrect", 0x800703E6: "invalid access to memory location"}


def sb_error(err) -> str:
    """A UEFICA2023Error value as hex, with what it means if known: "0x80070005 (access denied)"."""
    n = _int(err)
    if n is None:
        return str(err)[:40]
    n &= 0xFFFFFFFF
    name = SB_ERRORS.get(n)
    return f"0x{n:08X}" + (f" ({name})" if name else "")


def findings(fixes: dict | None, server: bool, dc: bool) -> list[dict]:
    """[{key, title, cves, setting, url, why, now}], the fixes not turned on for this computer. None or {} (an agent
    before 1.0.98): nothing known, so nothing listed."""
    if not fixes:
        return []
    out = []

    def add(key, now):
        out.append({**BY_KEY[key], "now": now})

    def missing(k):
        return k not in fixes

    if _int(fixes.get("cert_padding")) != 1 or (fixes.get("wow64") and _int(fixes.get("cert_padding_wow")) != 1):
        add("cert_padding", "not set" if missing("cert_padding") else f"EnableCertPaddingCheck = {fixes.get('cert_padding')}")
    if server:
        fso, mask = _int(fixes.get("fso")), _int(fixes.get("fso_mask"))
        if fso is None or mask is None:
            add("spectre", "not set")
        elif fso & 3 == 3:
            add("spectre", f"turned off (FeatureSettingsOverride = {fso})")
    if _int(fixes.get("sb_on")) == 1 and str(fixes.get("sb_status") or "").lower() != "updated":
        st = str(fixes.get("sb_status") or "not started")
        err = fixes.get("sb_error")
        add("secure_boot", st + (f", error {sb_error(err)}" if err not in (None, "", 0, "0") else ""))
    if _int(fixes.get("spooler_privacy")) == 0:
        add("spooler_privacy", "RpcAuthnLevelPrivacyEnabled = 0")
    if dc:
        if _int(fixes.get("netlogon")) == 0:
            add("netlogon", "FullSecureChannelProtection = 0")
        if _int(fixes.get("cert_binding")) in (0, 1):
            add("cert_binding", f"StrongCertificateBindingEnforcement = {fixes.get('cert_binding')}")
        pac = _int(fixes.get("pac_signature"))
        if pac is not None and pac < 3:
            add("pac_signature", f"KrbtgtFullPacSignature = {pac}")
        if _int(fixes.get("ldap_signing")) != 2:
            add("ldap_signing", "not set" if missing("ldap_signing") else f"LDAPServerIntegrity = {fixes.get('ldap_signing')}")
        if _int(fixes.get("ldap_binding")) == 0:
            add("ldap_binding", "LdapEnforceChannelBinding = 0")
    return out
