<#
.SYNOPSIS
    Rollcall agent for Windows (formerly Ping Monitor). Reports server health to the Rollcall
    Home Assistant add-on.

.DESCRIPTION
    The same script runs on every server. Each run it works out what the
    server does (domain controller, DNS, DHCP, SQL, IIS, Exchange, RDS, file
    and print, Hyper-V and so on) and reports what's relevant:

      - disk space, CPU, memory, uptime, pending reboot, last patch date
      - the services that matter for each detected role, plus any stopped
        automatic-start service
      - new Critical/Error events from the System and Application logs
      - notable Security events: failed logons, lockouts, account and
        admin-group changes, audit log cleared
      - role checks: IIS app pools and sites, AD replication and SYSVOL,
        DHCP scope usage, Hyper-V VM state, shared printer status,
        RDS sessions, Microsoft Defender status and detections
      - compromise check: the public addresses it's connected to (to match
        with known-bad lists); PowerShell script blocks matching a short list of
        known tricks (only the rule's name, time and count leave the device);
        new or changed web pages on IIS sites (Exchange's
        too), and pages that match a web shell rule (only the file's name,
        size, time and the rule leave the server); services, scheduled tasks, Run keys, startup folders,
        WMI subscriptions, debugger entries, the sign-in screen's accessibility
        tools, Defender exclusions and protection, firewall, Remote Desktop and
        WDigest settings, so Rollcall can spot what's new. Read only.
      - if turned on in the dashboard: files with passwords left in them. Only
        where they are is sent (file, line, setting name, length), never the
        passwords themselves.

    It runs every 5 minutes as a SYSTEM scheduled task and sends a small
    JSON report to the add-on. It never runs commands from the add-on. Where
    the agent service is turned on in Rollcall, it also installs a small service
    that keeps a connection open to Rollcall; the only thing that service accepts
    is a request to run this task's checks now.

    Actions from Rollcall (only with that option on in Rollcall): an admin can
    ask it to do one of a fixed list of things written in this script - check
    for or install updates, restart, update Chrome or Edge, update Defender or
    run a quick scan. Each must be signed with Rollcall's own key, be for this
    device and not have expired; anything else is refused.

    First run: the server asks to join, and an admin approves it in the
    Rollcall dashboard (Agents). Until then reports are refused.

.PARAMETER Install
    Copy the script to C:\ProgramData\Rollcall, create the scheduled task
    and run it once. Safe to run repeatedly (e.g. as a GPO startup script);
    it also updates the installed copy.

.PARAMETER Uninstall
    Remove the scheduled task and C:\ProgramData\Rollcall (and anything left under the old name, C:\ProgramData\PingMonitor).

.PARAMETER Action
    Install, Uninstall or Report: the same as the switches, as text. Use this
    from tools that can't pass switches, such as MECM Run Scripts.

.PARAMETER ShowReport
    Collect and print the report without sending it (troubleshooting).

.PARAMETER SecretTest
    Scan a folder for passwords left in files and print what would be reported: where each
    one is, never the password. Nothing is sent.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File \\example.local\NETLOGON\RollcallAgent.ps1 -Install

.EXAMPLE
    MECM, Software Library > Scripts: paste this script, approve it, then
    run it on a collection with Action = Install.
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$ShowReport,
    [string]$Action = '',
    [string]$Server = '__PM_SERVER__',
    [string]$EnrolKey = '__PM_ENROL_KEY__',
    [int]$IntervalMinutes = 5,
    [string[]]$ExtraServices = @(),
    [switch]$IgnoreCertificate,
    [string]$DataPath = '',
    [string]$SecretTest = ''
)

$AgentVersion = '2.1.44'
# The public half of Rollcall's own signing key, built in when the script is downloaded. Agent updates and the
# addresses Rollcall tells this agent to use must be signed with it. Not a parameter: it can't be swapped at run time.
$UpdateKey = '__PM_UPDATE_KEY__'
# Rollcall's own HTTPS (1.93.0): the port and its key's fingerprint, built in when it was on at download (else learnt
# from Rollcall's signed reply). Reports then go to https://<same address>:<port>, checked against exactly that key.
$TlsPin = '__PM_TLS_PIN__'
$TlsPort = 0
# Where this script is running from, captured at the top level so Install can
# copy it even when it's run from MECM's script store or as a script block.
$SelfPath = $PSCommandPath
$SelfText = $null
try { if ($MyInvocation.MyCommand.ScriptContents) { $SelfText = $MyInvocation.MyCommand.ScriptContents } } catch { }
if (-not $SelfText) { try { $SelfText = $MyInvocation.MyCommand.ScriptBlock.ToString() } catch { } }
$ErrorActionPreference = 'Stop'
# Windows PowerShell started from PowerShell 7 inherits 7's module path, and then can't load its own security module
# (Get-Acl, Set-Acl): load it from Windows PowerShell's own folder first
if ($PSVersionTable.PSVersion.Major -lt 6) {
    foreach ($m in 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility') {
        try { Import-Module (Join-Path $PSHOME "Modules\$m\$m.psd1") -ErrorAction Stop } catch { }
    }
}
# Rollcall's names (1.0.60 on); before, Ping Monitor's. An agent running from the old place keeps the old names
# until it has moved itself (Move-ToNewName).
$OldDataPath = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'PingMonitor'
$NewDataPath = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Rollcall'
$OldTaskName, $NewTaskName = 'Ping Monitor Agent', 'Rollcall Agent'
$OldScriptName, $NewScriptName = 'PingMonitorAgent.ps1', 'RollcallAgent.ps1'
$script:LegacyLayout = $false
if (-not $DataPath) {
    if ($PSCommandPath -and ((Split-Path $PSCommandPath -Parent) -eq $OldDataPath)) { $DataPath = $OldDataPath; $script:LegacyLayout = $true }
    else { $DataPath = $NewDataPath }
}
$TaskName = if ($script:LegacyLayout) { $OldTaskName } else { $NewTaskName }
$ScriptName = if ($script:LegacyLayout) { $OldScriptName } else { $NewScriptName }
$StatePath = Join-Path $DataPath 'state.json'
$LogPath = Join-Path $DataPath 'agent.log'
$script:Errors = New-Object System.Collections.ArrayList

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Write-AgentLog([string]$Message) {
    try {
        if ((Test-Path $LogPath) -and (Get-Item $LogPath).Length -gt 1MB) {
            Move-Item $LogPath "$LogPath.old" -Force
        }
        Add-Content -Path $LogPath -Value ("{0} {1}" -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message)
    } catch { }
    Write-Verbose $Message
}

function Add-CollectorError([string]$Collector, $Err) {
    $msg = "{0}: {1}" -f $Collector, ($Err.Exception.Message -replace '\s+', ' ')
    [void]$script:Errors.Add($msg.Substring(0, [Math]::Min(300, $msg.Length)))
    Write-AgentLog "WARN $msg"
}

$script:Timings = [ordered]@{}
$script:StepFile = $null  # set once a run has the lock: which step it's on, so a stuck run can be explained
function Measure-Step([string]$Name, [scriptblock]$Block) {
    # Runs one part of the collection and records how long it took (ms).
    if ($script:StepFile) { try { [IO.File]::WriteAllText($script:StepFile, "$Name`t$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))") } catch { } }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { return (& $Block) }
    finally { $script:Timings[$Name] = [int]$sw.ElapsedMilliseconds }
}

function ConvertTo-UtcString($Date) {
    if ($null -eq $Date) { return $null }
    return ([DateTime]$Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Limit-Lines([string]$Text, [int]$Max = 2000) {
    # Like Limit-Text, but keeps the line breaks (an event's message, shown whole when expanded)
    if (-not $Text) { return '' }
    $t = (($Text -replace "`r", '') -split "`n" | ForEach-Object { ($_ -replace '[ \t]+', ' ').TrimEnd() }) -join "`n"
    $t = ($t -replace "`n{3,}", "`n`n").Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max - 1) + [char]0x2026 }
    return $t
}

function Limit-Text([string]$Text, [int]$Max = 300) {
    if (-not $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max - 1) + [char]0x2026 }
    return $t
}

function New-Token {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Read-State {
    $state = @{ token = $null; last_run = $null; cursors = @{}; watch = @(); patch = $null; amd_raid = $null; veeam = $null; veeam_cursor = $null; veeam_win = $null; vbo = $null; vbo_checked = $null; apps_sent = $null; secrets_sent = $null; secret_scan = $null; reboot_pkgs = $null; integrity = $null; perm_checked = $false }
    if (Test-Path $StatePath) {
        try {
            $raw = Get-Content $StatePath -Raw | ConvertFrom-Json
            $state.token = $raw.token
            $state.last_run = $raw.last_run
            if ($raw.cursors) {
                foreach ($p in $raw.cursors.PSObject.Properties) { $state.cursors[$p.Name] = [long]$p.Value }
            }
            if ($raw.watch) { $state.watch = @($raw.watch) }
            if ($raw.last_server) { $state.last_server = [string]$raw.last_server }
            if ($raw.servers) { $state.servers = @($raw.servers | ForEach-Object { [string]$_ }) }
            if ($raw.route -and $raw.route.inside -and $raw.route.outside) {
                $state.route = @{ inside = [string]$raw.route.inside; outside = [string]$raw.route.outside
                    networks = @($raw.route.networks | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
            }
            if ($raw.route_side) { $state.route_side = [string]$raw.route_side }
            if ($raw.amd_raid) { $state.amd_raid = [string]$raw.amd_raid }
            if ($raw.veeam) { $state.veeam = [string]$raw.veeam }
            if ($raw.veeam_cursor) { $state.veeam_cursor = [int64]$raw.veeam_cursor }
            if ($raw.veeam_win) { $state.veeam_win = [string]$raw.veeam_win }
            if ($raw.veeam_agent) { $state.veeam_agent = [string]$raw.veeam_agent }
            if ($raw.veeam_agent_cursor) { $state.veeam_agent_cursor = [int64]$raw.veeam_agent_cursor }
            # Agent policies' computers (read hourly), other backup products' history, and the last signed serial
            if ($raw.veeam_policy) { $state.veeam_policy = [string]$raw.veeam_policy; $state.veeam_policy_key = [string]$raw.veeam_policy_key
                try { $state.veeam_policy_checked = [int64]$raw.veeam_policy_checked } catch { } }
            if ($raw.veeam_policy_sched) { $state.veeam_policy_sched = [string]$raw.veeam_policy_sched }
            foreach ($p in @($raw.PSObject.Properties | Where-Object { $_.Name -like 'bp_*' })) { $state[$p.Name] = [string]$p.Value }
            if ($raw.sig_serial) { try { $state.sig_serial = [int64]$raw.sig_serial } catch { } }
            if ($raw.sfc_job) { $state.sfc_job = [string]$raw.sfc_job }
            if ($raw.sfc_conf) { try { $state.sfc_conf = @{ on = [bool]$raw.sfc_conf.on; day = [int]$raw.sfc_conf.day; hour = [int]$raw.sfc_conf.hour; dism = [bool]$raw.sfc_conf.dism; run_now = [int64]$raw.sfc_conf.run_now; repair = [int64]$raw.sfc_conf.repair
                queued = [bool]$raw.sfc_conf.queued; go = [int64]$raw.sfc_conf.go } } catch { } }
            if ($raw.vbo) { $state.vbo = [string]$raw.vbo }
            if ($raw.apps_sent) { $state.apps_sent = [string]$raw.apps_sent }
            if ($raw.ioc_on) { $state.ioc_on = $true }
            if ($raw.ioc_sent) { $state.ioc_sent = [string]$raw.ioc_sent }
            if ($raw.dch_sent) { $state.dch_sent = [string]$raw.dch_sent }
            if ($raw.ioc_at) { try { $state.ioc_at = [int64]$raw.ioc_at } catch { } }
            if ($raw.web_at) { try { $state.web_at = [int64]$raw.web_at } catch { } }
            if ($raw.webhits_at) { try { $state.webhits_at = [int64]$raw.webhits_at } catch { } }
            if ($raw.ps_at) { try { $state.ps_at = [int64]$raw.ps_at } catch { } }
            if ($raw.ioc_rules) { $state.ioc_rules = [string]$raw.ioc_rules; $state.ioc_rules_v = [string]$raw.ioc_rules_v }
            if ($raw.wp_sent) { $state.wp_sent = [string]$raw.wp_sent }
            if ($raw.wp_cache) { $state.wp_cache = [string]$raw.wp_cache; try { $state.wp_at = [int64]$raw.wp_at } catch { } }
            if ($raw.hw_sent) { $state.hw_sent = [string]$raw.hw_sent }
            if ($raw.svc_sent) { $state.svc_sent = [string]$raw.svc_sent }
            if ($raw.hw_cache) { $state.hw_cache = [string]$raw.hw_cache; try { $state.hw_at = [int64]$raw.hw_at } catch { } }
            if ($raw.hw_boot) { $state.hw_boot = [string]$raw.hw_boot; try { $state.hw_mem = [int64]$raw.hw_mem } catch { } }
            if ($raw.secrets_sent) { $state.secrets_sent = [string]$raw.secrets_sent }
            if ($raw.elog_conf) { $state.elog_conf = [string]$raw.elog_conf }
            if ($raw.elog_listed) { try { $state.elog_listed = [int64]$raw.elog_listed } catch { } }
            if ($raw.secret_scan) { $state.secret_scan = @{ on = [bool]$raw.secret_scan.on; paths = @($raw.secret_scan.paths | Where-Object { $_ } | ForEach-Object { [string]$_ }); hours = [int]$raw.secret_scan.hours } }
            if ($raw.vbo_checked) { try { $state.vbo_checked = [int64]$raw.vbo_checked } catch { } }
            if ($raw.exch_dbs) { $state.exch_dbs = [string]$raw.exch_dbs }
            if ($raw.exch_checked) { try { $state.exch_checked = [int64]$raw.exch_checked } catch { } }
            if ($raw.ss_on) { $state.ss_on = $true }   # Self Service is installed here (2.1.0)
            if ($raw.ad_report) { $state.ad_report = [string]$raw.ad_report }
            if ($raw.mk_seen) { $state.mk_seen = [string]$raw.mk_seen }
            if ($raw.ad_checked) { try { $state.ad_checked = [int64]$raw.ad_checked } catch { } }
            if ($raw.laps_ad_at) { try { $state.laps_ad_at = [int64]$raw.laps_ad_at; $state.laps_ad_exp = [string]$raw.laps_ad_exp; $state.laps_ad_attr = [string]$raw.laps_ad_attr } catch { } }
            if ($raw.patch) {
                $state.patch = @{ checked = $raw.patch.checked; date = $raw.patch.date; kb = $raw.patch.kb; source = $raw.patch.source
                    title = $(if ($raw.patch.PSObject.Properties['title']) { [string]$raw.patch.title } else { $null }) }
            }
            if ($raw.integrity -and $raw.integrity.at) { $state.integrity = @{ at = [string]$raw.integrity.at; first = [bool]$raw.integrity.first; what = @($raw.integrity.what | Where-Object { $_ } | ForEach-Object { [string]$_ }) } }
            if ($raw.perm_checked) { $state.perm_checked = $true }
            if ($raw.svc_hash) { $state.svc_hash = [string]$raw.svc_hash }
            if ($raw.service) { $state.service = [ordered]@{ on = [bool]$raw.service.on; running = [bool]$raw.service.running; version = [string]$raw.service.version }
                if ($raw.service.error) { $state.service.error = [string]$raw.service.error }
                if ($null -ne $raw.service.restarts_24h) { $state.service.restarts_24h = [int]$raw.service.restarts_24h }
                if ($raw.service.asr) { $state.service.asr = [ordered]@{ at = [string]$raw.service.asr.at; rule = [string]$raw.service.asr.rule; path = [string]$raw.service.asr.path } }
                if ($raw.service.state) { $state.service.state = [string]$raw.service.state }
                if ($raw.service.stuck -and $raw.service.stuck.at) { $state.service.stuck = [ordered]@{ at = [string]$raw.service.stuck.at; note = [string]$raw.service.stuck.note } } }
            if ($raw.svc_stuck -and $raw.svc_stuck.at) { $state.svc_stuck = [ordered]@{ at = [string]$raw.svc_stuck.at; note = [string]$raw.svc_stuck.note } }
            if ($raw.svc_starts) { $state.svc_starts = @($raw.svc_starts | ForEach-Object { [string]$_ }) }
            if ($raw.svc_own) { $state.svc_own = @($raw.svc_own | ForEach-Object { [string]$_ }) }
            if ($raw.svc_starts_ver) { $state.svc_starts_ver = [string]$raw.svc_starts_ver }
            if ($raw.svc_count_from) { $state.svc_count_from = [string]$raw.svc_count_from }
            if ($raw.tls) { $state.tls = @{ port = [int]$raw.tls.port; pin = [string]$raw.tls.pin; off = [bool]$raw.tls.off; ok = [string]$raw.tls.ok } }
            if ($raw.messages_log) { $state.messages_log = @($raw.messages_log | Where-Object { $_ -and $_.id } | Select-Object -Last 20 | ForEach-Object {
                    $e = [ordered]@{ id = [string]$_.id; sessions = [int]$_.sessions }; if ($_.error) { $e.error = [string]$_.error }; $e }) }
            if ($raw.reboot_pkgs) { $state.reboot_pkgs = @{ boot = [string]$raw.reboot_pkgs.boot; checked = $raw.reboot_pkgs.checked; list = @($raw.reboot_pkgs.list | Where-Object { $_ } | ForEach-Object { [string]$_ }) } }
        } catch {
            Write-AgentLog "WARN state file unreadable, starting fresh: $($_.Exception.Message)"
        }
    }
    return $state
}

function Save-State($State) {
    if (-not (Test-Path $DataPath)) { New-Item -ItemType Directory -Path $DataPath -Force | Out-Null }
    $State | ConvertTo-Json -Depth 4 | Set-Content -Path $StatePath -Encoding UTF8
}

function Protect-DataFolder([string]$Path = $DataPath) {
    # The token lives here: SYSTEM and Administrators only. The folder's permissions are replaced
    # whole, in one step (anything else on it, e.g. an account Explorer added when someone opened the
    # folder, is dropped), then everything inside goes back to inheriting just that.
    $ErrorActionPreference = 'Continue'
    try {
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        $admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $sec.SetOwner($admins)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                        (New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        }
        $dir = New-Object System.IO.DirectoryInfo($Path)
        try { $dir.SetAccessControl($sec) } catch {
            [System.IO.FileSystemAclExtensions]::SetAccessControl($dir, $sec)  # PowerShell 7 has it here instead
        }
        $null = & icacls.exe (Join-Path $DataPath '*') /setowner '*S-1-5-32-544' /T /C /Q 2>&1
        $null = & icacls.exe (Join-Path $DataPath '*') /reset /T /C /Q 2>&1
    } catch { Write-AgentLog "WARN couldn't set folder permissions: $($_.Exception.Message)" }
}

# Who other than SYSTEM and Administrators could change the agent's folder: read back after Protect-DataFolder,
# so a folder that couldn't be locked down (an unusual file system, or a policy) is never run from (review F9).
# Returns their names; empty when it's locked down.
function Get-DataFolderWriters([string]$Path = $DataPath) {
    $ok = @('S-1-5-18', 'S-1-5-32-544')
    # write, append, extended attributes, delete children, attributes, delete, permissions, ownership, generic write/all
    $mask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
    $out = @()
    if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) { return @() }  # Windows file permissions only (tests run elsewhere)
    $acl = $null
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop }
    catch {
        # Get-Acl's module can fail to load in Windows PowerShell started from PowerShell 7 (its module path comes
        # along); .NET reads the same permissions without it
        try { $acl = [System.IO.Directory]::GetAccessControl($Path) } catch { }
    }
    if (-not $acl) {
        # Not being able to read the permissions isn't a sign anyone else can write: say so, and don't stop the agent
        $script:FolderCheckNote = "couldn't read the permissions on $Path, so they weren't checked"
        return @()
    }
    try {
        foreach ($r in @($acl.Access)) {
            if ([string]$r.AccessControlType -ne 'Allow') { continue }
            $rights = 0; try { $rights = [int64]$r.FileSystemRights } catch { $rights = $mask }  # unreadable: assume it can write
            if (($rights -band $mask) -eq 0) { continue }
            $sid = $null
            try { $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = [string]$r.IdentityReference }
            if ($ok -notcontains $sid) { $out += [string]$r.IdentityReference }
        }
    } catch { $script:FolderCheckNote = "couldn't read the permissions on $Path ($($_.Exception.Message)), so they weren't checked" }
    return @($out | Select-Object -Unique)
}

# Each run: the agent's folder and everything in it must still belong to SYSTEM or Administrators,
# give nobody else access and not inherit permissions from above (someone may have opened it up to
# read the log). Anything else is put back, and Rollcall is told what was found. Called after the
# report is sent, and can never fail a run.
function Test-AgentFolderSecurity($State) {
    $ErrorActionPreference = 'Continue'
    if ($env:OS -ne 'Windows_NT') { return }
    try {
        $allowed = @('S-1-5-18', 'S-1-5-32-544')
        $sidOf = {
            param($Ref)
            try { return $Ref.Translate([Security.Principal.SecurityIdentifier]).Value } catch { return [string]$Ref }
        }
        $found = New-Object System.Collections.ArrayList
        $items = @(Get-Item -LiteralPath $DataPath -Force) + @(Get-ChildItem -LiteralPath $DataPath -Force -Recurse -ErrorAction SilentlyContinue)
        foreach ($it in $items) {
            # Straight from .NET (no module to load); Get-Acl if that's not there (PowerShell 7)
            $acl = $null
            try { $acl = $it.GetAccessControl() } catch { $acl = Get-Acl -LiteralPath $it.FullName }
            $name = if ($it.FullName -eq (Get-Item -LiteralPath $DataPath -Force).FullName) { 'the agent folder' } else { $it.Name }
            $owner = & $sidOf ($acl.GetOwner([Security.Principal.NTAccount]))
            if ($allowed -notcontains $owner) { [void]$found.Add("$name was owned by $($acl.Owner)") }
            if ($name -eq 'the agent folder' -and -not $acl.AreAccessRulesProtected) { [void]$found.Add('the agent folder took permissions from the folder above it') }
            $who = @($acl.Access | Where-Object { $allowed -notcontains (& $sidOf $_.IdentityReference) } | ForEach-Object { [string]$_.IdentityReference } | Select-Object -Unique)
            if ($who.Count) { [void]$found.Add("$($who -join ', ') had access to $name") }
            if ($found.Count -ge 10) { break }
        }
        $first = -not $State.perm_checked  # the first check after updating to 1.0.40: just tidying up
        $State.perm_checked = $true
        if (-not $found.Count) { return }
        # Put it back: owner Administrators, SYSTEM and Administrators only, children inheriting just that
        Protect-DataFolder
        $what = @($found | Select-Object -Unique | ForEach-Object { Limit-Text $_ 200 })
        $State.integrity = @{ at = ConvertTo-UtcString (Get-Date); what = $what; first = $first }
        Write-AgentLog ("WARN Put back the permissions on the agent's folder: " + ($what -join '; '))
    } catch { Write-AgentLog "WARN Couldn't check the agent folder's permissions: $($_.Exception.Message)" }
}

# Thin wrappers around external tools, so they're easy to stub when testing.
function Invoke-AppCmd([string[]]$Arguments) {
    $exe = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
    if (-not $env:windir -or -not (Test-Path $exe)) { return $null }
    return (& $exe @Arguments) -join "`n"
}
function Invoke-RepAdmin([string[]]$Arguments) {
    $exe = Join-Path $env:windir 'system32\repadmin.exe'
    if (-not $env:windir -or -not (Test-Path $exe)) { return $null }
    return (& $exe @Arguments 2>$null)
}
function Invoke-W32tm([string[]]$Arguments) {
    $exe = Join-Path $env:windir 'system32\w32tm.exe'
    if (-not $env:windir -or -not (Test-Path $exe)) { return $null }
    return @(& $exe @Arguments 2>$null)
}
function Invoke-Nltest([string[]]$Arguments) {
    $exe = Join-Path $env:windir 'system32\nltest.exe'
    if (-not $env:windir -or -not (Test-Path $exe)) { return $null }
    return @(& $exe @Arguments 2>$null)
}
function Get-FtpSiteState([string]$Name, [string]$Fallback) {
    try {
        $dll = Join-Path $env:windir 'system32\inetsrv\Microsoft.Web.Administration.dll'
        if (Test-Path $dll) {
            Add-Type -Path $dll -ErrorAction Stop
            $site = (New-Object Microsoft.Web.Administration.ServerManager).Sites[$Name]
            if ($site) {
                $v = $site.GetChildElement('ftpServer').GetAttributeValue('state')
                $map = @{ 0 = 'Starting'; 1 = 'Started'; 2 = 'Stopping'; 3 = 'Stopped' }
                if ($null -ne $v -and $map.ContainsKey([int]$v)) { return $map[[int]$v] }
            }
        }
    } catch { }
    try {
        $svc = @(Get-CimInstance -ClassName Win32_Service -Filter "Name = 'FTPSVC'") | Where-Object { $_.Name -eq 'FTPSVC' } | Select-Object -First 1
        if ($svc) { if ($svc.State -eq 'Running') { return 'Started' } else { return 'Stopped' } }
    } catch { }
    return $Fallback
}
function Get-QUserOutput {
    try { return (& quser.exe 2>$null) } catch { return $null }
}

$ScanLimit = 200000   # most records read from one log in one run

function Get-RecentRecords([string]$Log, [DateTime]$Since, [long]$After) {
    # Reads the log backwards from the newest record and stops at the last record seen
    # (or $Since), so a run only touches what's new. A filtered query (Get-WinEvent with
    # IDs and StartTime) can't do that: the event log has no index, so Windows reads the
    # whole log every time, which takes minutes on a large Security log.
    if (-not ('System.Diagnostics.Eventing.Reader.EventLogQuery' -as [type])) {
        # Built in to Windows PowerShell 5.1; PowerShell 7 loads it with its Diagnostics module.
        try { Import-Module Microsoft.PowerShell.Diagnostics -ErrorAction Stop } catch { }
        try { Add-Type -AssemblyName System.Diagnostics.EventLog -ErrorAction Stop } catch { }
    }
    $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, '*')
    $q.ReverseDirection = $true
    $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
    $out = New-Object System.Collections.ArrayList
    $res = @{ records = $out; newest = $null; capped = $false }
    try {
        $n = 0
        while ($true) {
            $e = $reader.ReadEvent()
            if ($null -eq $e) { break }
            if ($null -eq $res.newest) { $res.newest = [long]$e.RecordId; if ($After -and $res.newest -lt $After) { $After = 0 } }  # log was cleared
            if ($After -and $e.RecordId -le $After) { $e.Dispose(); break }
            if ($e.TimeCreated -and $e.TimeCreated -lt $Since) { $e.Dispose(); break }
            [void]$out.Add($e)
            if (++$n -ge $ScanLimit) { $res.capped = $true; break }
        }
    } finally { $reader.Dispose() }
    return $res
}

function Get-NewEvents([string]$Log, [DateTime]$Since, [int[]]$Ids, [int[]]$Levels, [string]$CursorName, $State) {
    # Matching events newer than the last run, newest first. The cursor is the newest
    # record read, so the next run stops there.
    $after = 0
    if ($State.cursors.ContainsKey($CursorName)) { $after = [long]$State.cursors[$CursorName] }
    $res = Get-RecentRecords $Log $Since $after
    if ($res.capped) { Add-CollectorError "events-$Log" ([pscustomobject]@{ Exception = [pscustomobject]@{ Message = "more than $ScanLimit new records since the last run; only the newest were checked" } }) }
    if ($null -ne $res.newest) { $State.cursors[$CursorName] = [long]$res.newest }
    $idSet = $null; if ($Ids) { $idSet = New-Object 'System.Collections.Generic.HashSet[int]'; foreach ($i in $Ids) { [void]$idSet.Add($i) } }
    $out = New-Object System.Collections.ArrayList
    foreach ($e in $res.records) {
        $keep = (-not $idSet -or $idSet.Contains([int]$e.Id)) -and (-not $Levels -or ($Levels -contains [int]$e.Level))
        if ($keep) { [void]$out.Add($e) } else { $e.Dispose() }
    }
    return $out
}

function Get-EventMessage($Event) {
    if ($Event.PSObject.Properties['Message'] -and $Event.Message) { return [string]$Event.Message }
    try { $m = $Event.FormatDescription(); if ($m) { return [string]$m } } catch { }
    return '(no description)'
}

function Get-EventFields($Event) {
    $h = @{}
    try {
        $x = [xml]$Event.ToXml()
        foreach ($d in @($x.Event.EventData.Data)) {
            if ($d -and $d.Name) { $h[$d.Name] = [string]$d.'#text' }
        }
        if ($x.Event.UserData) {
            foreach ($n in $x.Event.UserData.ChildNodes) {
                foreach ($c in $n.ChildNodes) { $h[$c.LocalName] = [string]$c.InnerText }
            }
        }
    } catch { }
    return $h
}

# ---------------------------------------------------------------------------
# Role discovery
# ---------------------------------------------------------------------------
# Feature: regex against Win32_ServerFeature names (Windows Server roles).
# Marker: service that identifies the role when feature info isn't available.
# Services: services to watch when the role is present (only those that exist
#           and are set to start automatically).
# Pattern: regex of service names for apps that aren't Windows roles.
$RoleDefinitions = @(
    @{ Role = 'Domain controller'; Feature = '^Active Directory Domain Services$'; Marker = 'NTDS'; Services = @('NTDS', 'Netlogon', 'Kdc', 'DFSR', 'NtFrs', 'W32Time', 'ADWS', 'IsmServ') },
    @{ Role = 'DNS server'; Feature = '^DNS Server$'; Marker = 'DNS'; Services = @('DNS') },
    @{ Role = 'DHCP server'; Feature = '^DHCP Server$'; Marker = 'DHCPServer'; Services = @('DHCPServer') },
    @{ Role = 'File server'; Feature = '^File Server$'; Services = @('LanmanServer') },
    @{ Role = 'DFS Namespaces'; Feature = '^DFS Namespaces$'; Services = @('Dfs') },
    @{ Role = 'DFS Replication'; Feature = '^DFS Replication$'; Services = @('DFSR') },
    @{ Role = 'Print server'; Feature = '^Print Server$'; Services = @('Spooler') },
    @{ Role = 'IIS'; Feature = '^Web Server \(IIS\)$'; Marker = 'W3SVC'; Services = @('W3SVC', 'WAS') },
    @{ Role = 'Remote Desktop Session Host'; Feature = '^Remote Desktop Session Host$'; Services = @('TermService', 'SessionEnv', 'UmRdpService') },
    @{ Role = 'RD Connection Broker'; Feature = '^Remote Desktop Connection Broker$'; Marker = 'Tssdis'; Services = @('Tssdis') },
    @{ Role = 'RD Gateway'; Feature = '^Remote Desktop Gateway$'; Marker = 'TSGateway'; Services = @('TSGateway') },
    @{ Role = 'RD Licensing'; Feature = '^Remote Desktop Licensing$'; Marker = 'TermServLicensing'; Services = @('TermServLicensing') },
    @{ Role = 'Hyper-V'; Feature = '^Hyper-V$'; Marker = 'vmms'; Services = @('vmms', 'vmcompute') },
    @{ Role = 'WSUS'; Feature = '^Windows Server Update Services$'; Marker = 'WsusService'; Services = @('WsusService') },
    @{ Role = 'Certificate Services'; Feature = '^Certification Authority$'; Marker = 'CertSvc'; Services = @('CertSvc') },
    @{ Role = 'AD FS'; Feature = '^Federation Service'; Marker = 'adfssrv'; Services = @('adfssrv') },
    @{ Role = 'NPS'; Feature = '^Network Policy Server$'; Marker = 'IAS'; Services = @('IAS') },
    @{ Role = 'SQL Server'; Pattern = '^(MSSQLSERVER|MSSQL\$.+|SQLSERVERAGENT|SQLAgent\$.+|SQLBrowser|ReportServer.*|SQLServerReportingServices|MSSQLServerOLAPService|MSOLAP\$.+)$' },
    @{ Role = 'Exchange'; Pattern = '^MSExchange(IS|Transport|FrontEndTransport|ServiceHost|ADTopology|RPC|MailboxAssistants|Submission|Delivery|Repl|DagMgmt|EdgeSync|UM|MailboxReplication|HM|Throttling)$' },
    @{ Role = 'SharePoint'; Pattern = '^(SPTimerV4|SPAdminV4|SPSearchHostController|OSearch\d+|SPTraceV4)$' },
    @{ Role = 'Veeam Backup'; Pattern = '^Veeam(BackupSvc|BrokerSvc|CatalogSvc|DeploySvc|MountSvc|TransportSvc|BackupRESTSvc)$' },
    @{ Role = 'Veeam Backup for Microsoft 365'; Pattern = '^Veeam\.Archiver\.(Service|Proxy|REST)$' }
)

function Get-Discovery($AllServices, [string[]]$ExtraWatch, [bool]$Workstation = $false) {
    $features = $null
    try {
        # Windows Server roles only exist on Server; don't ask a workstation.
        if (-not $Workstation) {
            $features = @(Get-CimInstance -ClassName Win32_ServerFeature -ErrorAction Stop | ForEach-Object { $_.Name })
        }
    } catch {
        # Not a Server SKU, or WMI class unavailable: fall back to marker services.
        $features = $null
    }
    $byName = @{}
    foreach ($s in $AllServices) { $byName[$s.Name.ToLower()] = $s }

    $roles = New-Object System.Collections.ArrayList
    $watch = @{}
    foreach ($def in $RoleDefinitions) {
        $present = $false
        $candidates = @()
        if ($def.Pattern) {
            $candidates = @($AllServices | Where-Object { $_.Name -match $def.Pattern })
            $present = $candidates.Count -gt 0
        } else {
            if ($null -ne $features -and $def.Feature) {
                $present = @($features | Where-Object { $_ -match $def.Feature }).Count -gt 0
            }
            if (-not $present -and $def.Marker) {
                $present = $byName.ContainsKey($def.Marker.ToLower())
            }
            if ($present) {
                $candidates = @($def.Services | ForEach-Object { $byName[$_.ToLower()] } | Where-Object { $_ })
            }
        }
        if (-not $present) { continue }
        [void]$roles.Add($def.Role)
        foreach ($svc in $candidates) {
            if ($svc.StartMode -eq 'Auto' -and -not $watch.ContainsKey($svc.Name)) { $watch[$svc.Name] = $def.Role }
        }
    }
    foreach ($name in $ExtraWatch) {
        if (-not $name) { continue }
        $svc = $byName[$name.ToLower()]
        if ($svc -and -not $watch.ContainsKey($svc.Name)) { $watch[$svc.Name] = 'Requested' }
    }
    return @{ roles = @($roles); watch = $watch }
}

# ---------------------------------------------------------------------------
# Collectors (each one is independent; a failure is reported, not fatal)
# ---------------------------------------------------------------------------
$NoisyAutoServices = @(
    'gupdate', 'gupdatem', 'edgeupdate', 'edgeupdatem', 'MapsBroker', 'sppsvc', 'RemoteRegistry',
    'CDPSvc', 'tiledatamodelsvc', 'WbioSrvc', 'ShellHWDetection', 'DoSvc', 'UsoSvc', 'WaaSMedicSvc',
    'TrustedInstaller', 'BITS', 'wuauserv', 'NetTcpPortSharing', 'sysmain', 'stisvc', 'Wcmsvc',
    'GoogleUpdaterService', 'GoogleUpdaterInternalService', 'MozillaMaintenance', 'AdobeARMservice',
    'clr_optimization_v4.0.30319_32', 'clr_optimization_v4.0.30319_64', 'OneSyncSvc', 'CDPUserSvc',
    'WpnUserService', 'PimIndexMaintenanceSvc', 'UnistoreSvc', 'UserDataSvc', 'MessagingService',
    'BluetoothUserService', 'CaptureService', 'cbdhsvc', 'DevicesFlowUserSvc', 'PrintWorkflowUserSvc',
    'IntelAudioService', 'RtkAudioUniversalService', 'AGMService', 'AGSService'
)

function Get-VirtualKind([string]$Vendor, [string]$Model) {
    # What the machine is running on, from its system manufacturer and model; '' for physical.
    $t = "$Vendor $Model"
    if ($Vendor -match 'Microsoft' -and $Model -match 'Virtual') { return 'Hyper-V' }
    if ($t -match 'VMware') { return 'VMware' }
    if ($t -match 'VirtualBox|innotek') { return 'VirtualBox' }
    if ($t -match 'QEMU|KVM|Proxmox|Standard PC \(|oVirt|Red Hat|Nutanix|Bochs') { return 'KVM / QEMU' }
    if ($t -match 'Xen') { return 'Xen' }
    if ($t -match 'Parallels') { return 'Parallels' }
    if ($t -match 'Amazon EC2') { return 'AWS' }
    if ($t -match 'Google Compute') { return 'Google Cloud' }
    return ''
}

function Get-HardwareText($Value) {
    # A make, model or serial number, or '' when the BIOS only holds a placeholder
    $t = ([string]$Value).Trim()
    if ($t -match '^(system manufacturer|system product name|system version|system serial number|system sku|to be filled by o\.?e\.?m\.?|default string|not applicable|not specified|not available|none|n/?a|o\.?e\.?m\.?|oem manufacturer|invalid|undefined|unknown|type1productconfigid|sku|x+|0+|1234567890|0123456789|123456789|base board serial number|chassis serial number|default|empty|\.+|-+)$') { return '' }
    return $t
}

function Get-SystemInfo {
    $info = [ordered]@{}
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $build = [string]$os.Version
    try {
        $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).UBR
        if ($null -ne $ubr) { $build = "$build.$ubr" }
    } catch { }
    $info.os = Limit-Text ("{0} ({1})" -f $os.Caption, $build) 120
    $info.os_build = $build
    $info.boot_time = ConvertTo-UtcString $os.LastBootUpTime
    $info.uptime_s = [int]((Get-Date) - [DateTime]$os.LastBootUpTime).TotalSeconds
    $info.mem_total_mb = [int]($os.TotalVisibleMemorySize / 1024)
    $info.mem_free_mb = [int]($os.FreePhysicalMemory / 1024)
    $info.domain = [string]$cs.Domain
    $info.part_of_domain = [bool]$cs.PartOfDomain
    $vendor = Get-HardwareText $cs.Manufacturer
    $model = Get-HardwareText $cs.Model
    $info.virtual = Get-VirtualKind ([string]$cs.Manufacturer) ([string]$cs.Model)
    if (-not $info.virtual -and (-not $vendor -or -not $model)) {
        # A custom-built PC leaves the system fields as placeholders, so name it by its motherboard instead
        try {
            $board = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop | Select-Object -First 1
            $bv = Get-HardwareText $board.Manufacturer
            $bm = Get-HardwareText $board.Product
            if ($bv -or $bm) { $vendor = $bv; $model = $bm; $info.hw_board = $true }
        } catch { }
    }
    $info.hw_vendor = Limit-Text $vendor 80
    $info.hw_model = Limit-Text $model 80
    try {
        $serial = Get-HardwareText (Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop).SerialNumber
        if ($serial) { $info.serial = Limit-Text $serial 60 }
    } catch { }
    $info.workstation = ([int]$os.ProductType -eq 1)
    try {
        $cpu = Measure-Step 'cpu' { (Get-CimInstance -ClassName Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average }
        $info.cpu_pct = if ($null -ne $cpu) { [int]$cpu } else { $null }
    } catch { Add-CollectorError 'cpu' $_ }
    try {
        $ips = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' |
            ForEach-Object { $_.IPAddress } |
            Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notlike '169.254.*' -and $_ -ne '127.0.0.1' })
        $info.ips = $ips
    } catch { Add-CollectorError 'ip' $_ }
    # Restart pending, and which parts of Windows are asking for it
    $reasons = New-Object System.Collections.ArrayList
    try { if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { [void]$reasons.Add('Windows component servicing') } } catch { }
    try { if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { [void]$reasons.Add('Windows Update') } } catch { }
    try {
        $ccm = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
        if ($ccm -and ($ccm.RebootPending -or $ccm.IsHardRebootPending)) { [void]$reasons.Add('Configuration Manager client') }
    } catch { }  # no Configuration Manager client
    $info.pending_reboot = ($reasons.Count -gt 0)
    if ($info.pending_reboot) {
        # Files Windows will replace at the next restart (often an Exchange or SQL Server update);
        # only mentioned when a restart is already pending, as some programs leave these about.
        try {
            # Pairs of entries: the file, then what replaces it (blank = delete it)
            $pfro = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations |
                    ForEach-Object { ([string]$_) -replace '^\*\d+', '' -replace '^!', '' -replace '^\\\?\?\\', '' })
            $dirs = @{}
            for ($i = 0; $i -lt $pfro.Count; $i += 2) {
                if (-not $pfro[$i]) { continue }
                $d = Split-Path -Path $pfro[$i] -Parent -ErrorAction SilentlyContinue
                # Edge's and Chrome's updaters leave their own old files to delete at the next restart: tidying up,
                # not a reason to restart (owner, 15 Dec)
                if ($d -match '\\(EdgeUpdate|GoogleUpdate|Google\\Update|Microsoft\\EdgeWebView|Microsoft\\Edge\\Application)(\\|$)') { continue }
                if ($d) { $dirs[$d] = 1 + [int]$dirs[$d] }
            }
            foreach ($kv in @($dirs.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3)) {
                [void]$reasons.Add((Limit-Text ("Files waiting to be replaced in {0} ({1})" -f $kv.Key, $kv.Value) 160))
            }
        } catch { }
    }
    $info.reboot_reasons = @($reasons)
    return $info
}

# What was installed since the last restart, when one is pending: Windows Update history, and
# packages the Setup log says need a restart to finish. Re-checked every 30 minutes.
function Get-RebootPackages($State, $BootTime) {
    $c = $State.reboot_pkgs
    if ($c -and $c.boot -eq $BootTime -and $c.checked) {
        try { if (((Get-Date) - [DateTime]$c.checked).TotalMinutes -lt 30) { return @($c.list) } } catch { }
    }
    $boot = ([DateTime]$BootTime).ToLocalTime()
    $list = New-Object System.Collections.ArrayList
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, [Math]::Min($count, 50)))) {
                if ($h.Operation -ne 1 -or ($h.ResultCode -ne 2 -and $h.ResultCode -ne 3)) { continue }
                if (([DateTime]$h.Date).ToLocalTime() -le $boot) { continue }
                if ($h.Title -match 'Security Intelligence Update|Definition Update|Antimalware platform|Antivirus platform|KB2267602|KB4052623|KB915597') { continue }
                $title = Limit-Text ([string]$h.Title) 160
                if ($title -and -not $list.Contains($title)) { [void]$list.Add($title) }
            }
        }
    } catch { }
    try {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Id = 4; StartTime = $boot } -MaxEvents 30 -ErrorAction Stop)) {
            $kb = ([regex]'KB\d{6,8}').Match([string]$e.Message).Value
            if ($kb -and -not ($list | Where-Object { $_ -like "*$kb*" })) { [void]$list.Add($kb) }
        }
    } catch { }  # none since the restart
    $out = @($list | Select-Object -First 10)
    $State.reboot_pkgs = @{ boot = $BootTime; checked = ConvertTo-UtcString (Get-Date); list = $out }
    return $out
}

function Get-PatchInfo($State, $BootTime) {
    # The last-update date only changes when updates are installed (which means a
    # reboot), and finding it can be slow on some machines (Windows Update history
    # in particular), so it's re-checked every 6 hours or after a restart.
    $c = $State.patch
    $fresh = $false
    if ($c -and $c.checked) {
        try {
            $checked = [DateTime]$c.checked
            $fresh = ((Get-Date) - $checked).TotalHours -lt 6
            if ($fresh -and $BootTime -and ([DateTime]$BootTime) -gt $checked) { $fresh = $false }
        } catch { $fresh = $false }
    }
    if ($fresh -and $null -ne $c.title) { return @{ date = $c.date; kb = $c.kb; title = $c.title; source = $c.source; cached = $true } }
    $p = Get-LastPatch
    $State.patch = @{ checked = ConvertTo-UtcString (Get-Date); date = (ConvertTo-UtcString $p.date); kb = $p.kb; title = $p.title; source = $p.source }
    return @{ date = $State.patch.date; kb = $p.kb; title = $p.title; source = $p.source; cached = $false }
}

function Get-LastPatch {
    # The newest of three sources, because each can miss things:
    #  - Windows Update Agent history: includes MECM/WSUS installs (MECM uses the agent)
    #  - Setup event log: Windows Servicing records every package it installs,
    #    however it arrived, even with the Windows Update service disabled
    #  - Win32_QuickFixEngineering: its InstalledOn text is US-format; Get-HotFix
    #    can misread it on non-US servers, so it's parsed here explicitly
    $best = @{ date = $null; kb = $null; title = $null; source = $null }
    $consider = {
        param($Date, $Kb, $Source, $Title)
        if ($Date -and $Date -le (Get-Date).AddDays(1) -and (-not $best.date -or $Date -gt $best.date)) {
            $best.date = $Date; $best.kb = $Kb; $best.source = $Source; $best.title = $Title
        }
    }
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            # Newest first; the latest real update is nearly always in the last 100 entries.
            foreach ($h in @($searcher.QueryHistory(0, [Math]::Min($count, 100)))) {
                if ($h.Operation -ne 1 -or ($h.ResultCode -ne 2 -and $h.ResultCode -ne 3)) { continue }
                if ($h.Title -match 'Security Intelligence Update|Definition Update|Antimalware platform|Antivirus platform|KB2267602|KB4052623|KB915597') { continue }
                $kb = ([regex]'KB\d{6,8}').Match([string]$h.Title).Value
                & $consider ([DateTime]$h.Date).ToLocalTime() $kb 'Windows Update history' (Limit-Text ([string]$h.Title) 200)
            }
        }
    } catch { }
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Id = 2 } -MaxEvents 50 -ErrorAction Stop |
            Where-Object { $_.ProviderName -like '*Servicing*' })
        foreach ($e in $events) {
            $kb = ([regex]'KB\d{6,8}').Match([string]$e.Message).Value
            if ($kb) { & $consider $e.TimeCreated $kb 'Setup event log'; break }
        }
    } catch { }
    try {
        $formats = [string[]]@('M/d/yyyy', 'MM/dd/yyyy', 'M/d/yyyy h:mm:ss tt', 'yyyyMMdd', 'yyyy-MM-dd')
        foreach ($q in @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop)) {
            $d = $null
            if ($q.InstalledOn -is [DateTime]) { $d = $q.InstalledOn }
            else {
                $parsed = [DateTime]::MinValue
                if ([DateTime]::TryParseExact(([string]$q.InstalledOn).Trim(), $formats,
                        [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $d = $parsed }
            }
            & $consider $d ([string]$q.HotFixID) 'Installed updates list' ([string]$q.Description)
        }
    } catch { Add-CollectorError 'updates' $_ }
    return $best
}

function Get-Disks {
    return @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | Where-Object { $_.Size -gt 0 } | ForEach-Object {
            [ordered]@{
                name    = [string]$_.DeviceID
                label   = [string]$_.VolumeName
                size_gb = [Math]::Round($_.Size / 1GB, 1)
                free_gb = [Math]::Round($_.FreeSpace / 1GB, 1)
            }
        })
}

function Test-DelayedStart($Service) {
    # Automatic (Delayed Start): WMI reports these as 'Auto' too. Windows Server 2016 / 10 and later say so
    # in DelayedAutoStart; older ones only in the registry.
    if ($Service.StartMode -ne 'Auto') { return $false }
    if ($null -ne $Service.PSObject.Properties['DelayedAutoStart'] -and $null -ne $Service.DelayedAutoStart) { return [bool]$Service.DelayedAutoStart }
    try { return [int](Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($Service.Name)" -Name DelayedAutostart -ErrorAction Stop).DelayedAutostart -eq 1 } catch { return $false }
}

function Get-ServiceReport($AllServices, $Discovery) {
    $watched = @()
    foreach ($name in $Discovery.watch.Keys) {
        $s = $AllServices | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($s) {
            $watched += [ordered]@{
                name = [string]$s.Name; display = [string]$s.DisplayName; state = [string]$s.State
                start_mode = [string]$s.StartMode; role = [string]$Discovery.watch[$name]
                delayed = (Test-DelayedStart $s)
            }
        }
    }
    $stopped = @()
    foreach ($s in $AllServices) {
        if ($s.StartMode -ne 'Auto' -or $s.State -eq 'Running') { continue }
        if ($Discovery.watch.ContainsKey($s.Name)) { continue }
        $base = ($s.Name -split '_')[0]
        if ($NoisyAutoServices -contains $s.Name -or $NoisyAutoServices -contains $base) { continue }
        # Trigger-start services stop on their own when idle; not a fault.
        try {
            if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\TriggerInfo") { continue }
        } catch { }
        $stopped += [ordered]@{ name = [string]$s.Name; display = [string]$s.DisplayName; state = [string]$s.State; delayed = (Test-DelayedStart $s) }
        if ($stopped.Count -ge 50) { break }
    }
    return [ordered]@{ watched = @($watched | Sort-Object { $_.name }); stopped_auto = $stopped }
}

# ---------------------------------------------------------------------------
# Other event logs: which ones this computer has (names and sizes, daily), and events from the ones chosen in
# Rollcall's Settings. The choice only counts with Rollcall's signature (see the reply below), and PowerShell's
# script logging is never read, whatever is chosen.
# ---------------------------------------------------------------------------
$ElogNever = @{ 'microsoft-windows-powershell/operational' = @(4103, 4104, 4105, 4106); 'powershellcore/operational' = @(4103, 4104, 4105, 4106); 'windows powershell' = @(800) }
$ElogOwn = @('security', 'system', 'application')   # read already, in their own sections
$ElogPerRun = 100       # most events sent from one log per report
$ElogScan = 20000       # most records read from one log per report

function Get-EventLogList {
    $out = New-Object System.Collections.ArrayList
    foreach ($l in @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue)) {
        try {
            if (-not $l.IsEnabled -or -not $l.RecordCount) { continue }
            if ($ElogOwn -contains ([string]$l.LogName).ToLower()) { continue }
            $w = $null; if ($l.LastWriteTime) { $w = ConvertTo-UtcString $l.LastWriteTime }
            [void]$out.Add([ordered]@{ n = Limit-Text ([string]$l.LogName) 200; r = [int64]$l.RecordCount; kb = [int64]([int64]$l.FileSize / 1024); w = $w })
        } catch { }
        if ($out.Count -ge 800) { break }
    }
    return $out.ToArray()
}

function Get-ElogConfText($Conf) {
    # The logs to read as the exact text Rollcall signed (see eventlogs.py in the add-on)
    $lines = @('rollcall-agent-logs/1')
    foreach ($c in @($Conf)) {
        if ($null -eq $c) { continue }
        $ids = (@(@($c.ids) | Where-Object { $null -ne $_ } | ForEach-Object { [string][int]$_ })) -join ','
        $lines += "log=$([string]$c.log)|$([string]$c.what)|$ids"
    }
    return (($lines -join "`n") + "`n")
}

function ConvertTo-ElogConf($Conf) {
    # Only what makes sense: up to 20 logs, a known choice, never the logs read elsewhere
    $out = @()
    foreach ($c in @($Conf)) {
        if ($null -eq $c) { continue }
        $log = [string]$c.log; $what = [string]$c.what
        if (-not $log -or $log.Length -gt 200 -or $log -match '[\r\n]' -or $ElogOwn -contains $log.ToLower()) { continue }
        if (@('problems', 'all', 'ids') -notcontains $what) { continue }
        $ids = @(@($c.ids) | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ } | Where-Object { $_ -gt 0 -and $_ -le 65535 } | Select-Object -First 30)
        if ($what -eq 'ids' -and -not $ids.Count) { continue }
        $out += [ordered]@{ log = $log; what = $what; ids = $ids }
        if ($out.Count -ge 20) { break }
    }
    return $out
}

function Hide-Secrets([string]$Text) {
    # Anything written like password=..., in case a program logs one
    $Text = [regex]::Replace($Text, '(?i)(?<![\w-])(-(?:password|passwd|pwd|secret|token|apikey|api-key|credential)\b)(\s+)("[^"]*"|''[^'']*''|\S+)', '$1$2(hidden)')
    return [regex]::Replace($Text, '(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)("[^"]*"|''[^'']*''|\S+)', '$1$2(hidden)')
}

function Get-SidName([string]$Sid, [hashtable]$Cache) {
    if (-not $Sid -or $Sid -notmatch '^S-1-') { return $Sid }
    if ($Cache.ContainsKey($Sid)) { return $Cache[$Sid] }
    $n = $Sid
    try { $n = ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value } catch { }
    $Cache[$Sid] = $n
    return $n
}

function Get-ChosenLogEvents($State, [DateTime]$Since) {
    $conf = @()
    try { if ($State.elog_conf) { $conf = @(ConvertTo-ElogConf ($State.elog_conf | ConvertFrom-Json)) } } catch { }
    $events = New-Object System.Collections.ArrayList
    $more = [ordered]@{}
    $sids = @{}
    $levelName = @{ 1 = 'Critical'; 2 = 'Error'; 3 = 'Warning'; 4 = 'Information'; 0 = 'Information'; 5 = 'Verbose' }
    foreach ($c in $conf) {
        $log = $c.log
        $cursor = "elog:$log"
        $since = $Since
        if (-not $State.cursors.ContainsKey($cursor)) { $since = (Get-Date).AddHours(-24) }  # newly chosen: the last day
        $levels = $null; if ($c.what -eq 'problems') { $levels = @(1, 2, 3) }
        $ids = $null; if ($c.what -eq 'ids') { $ids = @($c.ids) }
        $never = $ElogNever[$log.ToLower()]
        $got = @()
        $old = $script:ScanLimit
        try {
            $script:ScanLimit = $ElogScan
            $got = @(Get-NewEvents $log $since $ids $levels $cursor $State)
        } catch {
            # A log this computer doesn't have isn't a problem: not every computer has every log
            if ($_.Exception.GetType().Name -notmatch 'NotFound' -and $_.Exception.Message -notmatch 'could not be found|does not exist|not found') { Add-CollectorError "event log $log" $_ }
            continue
        } finally { $script:ScanLimit = $old }
        $n = 0
        foreach ($e in $got) {
            try {
                if ($never -and ($never -contains [int]$e.Id)) { continue }
                if ($n -ge $ElogPerRun) { $n++; continue }
                $f = Get-EventFields $e
                $fields = [ordered]@{}
                foreach ($k in @($f.Keys | Select-Object -First 14)) {
                    $v = [string]$f[$k]
                    if ($k -match '(?i)password|passwd|secret|token') { $v = '(hidden)' }
                    elseif ($k -eq 'TargetUser' -or $k -eq 'UserSid' -or $k -eq 'SubjectUserSid') { $v = Get-SidName $v $sids }
                    $fields[[string]$k] = Limit-Text (Hide-Secrets $v) 240
                }
                $user = ''
                try { if ($e.UserId) { $user = Get-SidName ([string]$e.UserId.Value) $sids } } catch { }
                if (-not $user -and $fields.Contains('TargetUser')) { $user = $fields['TargetUser'] }
                [void]$events.Add([ordered]@{
                        log = $log; time = ConvertTo-UtcString $e.TimeCreated; id = [int]$e.Id
                        level = $levelName[[int]$e.Level]; source = [string]$e.ProviderName
                        message = Limit-Text (Hide-Secrets (Get-EventMessage $e)) 600; user = [string]$user; fields = $fields
                    })
                $n++
            } finally { $e.Dispose() }
        }
        if ($n -gt $ElogPerRun) { $more[$log] = $n - $ElogPerRun }
    }
    return [ordered]@{ events = $events.ToArray(); more = $more }
}

function Get-EventReport($State, [DateTime]$Since) {
    $counts = [ordered]@{}
    $recent = New-Object System.Collections.ArrayList
    foreach ($log in @('System', 'Application')) {
        $counts[$log] = [ordered]@{ critical = 0; error = 0 }
        try {
            $events = @(Get-NewEvents $log $Since $null @(1, 2) "$log-scan" $State | Select-Object -First 300)
            foreach ($e in $events) {
                if ($e.Level -eq 1) { $counts[$log].critical++ } else { $counts[$log].error++ }
            }
            foreach ($e in ($events | Sort-Object TimeCreated -Descending | Select-Object -First 25)) {
                [void]$recent.Add([ordered]@{
                        time    = ConvertTo-UtcString $e.TimeCreated
                        log     = $log
                        level   = if ($e.Level -eq 1) { 'Critical' } else { 'Error' }
                        id      = [int]$e.Id
                        source  = [string]$e.ProviderName
                        message = Limit-Lines (Hide-Secrets (Get-EventMessage $e)) 2000   # whole, lines kept, passwords hidden
                    })
            }
        } catch { Add-CollectorError "events-$log" $_ }
    }
    $top = @($recent | Sort-Object { $_.time } -Descending | Select-Object -First 30)
    return [ordered]@{ since = ConvertTo-UtcString $Since; counts = $counts; recent = $top }
}

$SecurityIds = @{
    4740 = 'Account locked out'; 4720 = 'User account created'; 4726 = 'User account deleted'
    4728 = 'Added to global security group'; 4732 = 'Added to local security group'; 4756 = 'Added to universal security group'
    4729 = 'Removed from global security group'; 4733 = 'Removed from local security group'; 4757 = 'Removed from universal security group'
    1102 = 'Security log cleared'; 4719 = 'Audit policy changed'; 4724 = 'Password reset by another account'
    4767 = 'Account unlocked'; 4722 = 'User account enabled'; 4725 = 'User account disabled'
}

# Group Policy changes (2.1.14, owner 26 Dec), on a domain controller: from the Security log's directory service
# events. 5136 modified (a GPO's versionNumber goes up when it's edited; gPLink on a domain, site or OU is a link), 5137
# created, 5141 deleted. Needs "Audit Directory Service Changes" (Success) on the domain controllers.
function Get-GpoChanges($State, [DateTime]$Since) {
    $out = [ordered]@{ audit = $null; items = @() }
    $nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($null -eq $State.gpo_audit_at -or ($nowUnix - [int64]$State.gpo_audit_at) -ge 86400) {
        try {
            # Directory Service Changes, by its GUID (the name is translated on other languages' Windows)
            $csv = @(& auditpol.exe /get '/subcategory:{0CCE923C-69AE-11D9-BED3-505054503030}' /r 2>$null)
            $row = @($csv | Where-Object { $_ -match '0CCE923C' }) | Select-Object -First 1
            if ($row) { $State.gpo_audit = [bool]($row -match ',[^,]*Success[^,]*,|Success') } else { $State.gpo_audit = $null }
        } catch { $State.gpo_audit = $null }
        $State.gpo_audit_at = $nowUnix
    }
    $out.audit = $State.gpo_audit
    $all = @(Get-NewEvents 'Security' $Since @(5136, 5137, 5141) $null 'Gpo-scan' $State)
    $names = @{}
    $gpoName = {
        param([string]$dn)
        if (-not $dn) { return '' }
        if (-not $names.ContainsKey($dn)) {
            $n = ''
            try { $o = [adsi]"LDAP://$dn"; $n = [string]$o.displayName } catch { }
            $names[$dn] = $n
        }
        return $names[$dn]
    }
    $seen = @{}
    $items = New-Object System.Collections.ArrayList
    foreach ($e in ($all | Sort-Object TimeCreated -Descending | Select-Object -First 400)) {
        $f = Get-EventFields $e
        $cls = [string]$f['ObjectClass']; $attr = [string]$f['AttributeLDAPDisplayName']; $dn = [string]$f['ObjectDN']
        $by = (@($f['SubjectDomainName'], $f['SubjectUserName']) | Where-Object { $_ -and $_ -ne '-' }) -join '\'
        $what = ''; $gpo = ''; $guid = ''; $target = ''
        if ($cls -eq 'groupPolicyContainer') {
            if ($dn -match '^CN=(\{[0-9A-Fa-f-]{36}\})') { $guid = $matches[1].ToUpper() }
            if ($e.Id -eq 5137) { $what = 'created' }
            elseif ($e.Id -eq 5141) { $what = 'deleted' }
            elseif ($attr -eq 'versionNumber' -and [string]$f['OperationType'] -match '14674') { $what = 'edited' }
            elseif ($attr -eq 'displayName' -and [string]$f['OperationType'] -match '14674') { $what = 'renamed' }
            elseif ($attr -eq 'flags' -and [string]$f['OperationType'] -match '14674') { $what = 'status changed' }
            else { continue }
            $gpo = if ($what -eq 'renamed') { [string]$f['AttributeValue'] } else { & $gpoName $dn }
        } elseif ($attr -eq 'gPLink' -and $e.Id -eq 5136) {
            if ([string]$f['OperationType'] -notmatch '14674') { continue }   # the new value (the old one goes as a delete)
            $what = 'links changed'; $target = $dn
            $gpo = (@([regex]::Matches([string]$f['AttributeValue'], 'cn=(\{[0-9A-Fa-f-]{36}\})', 'IgnoreCase') | ForEach-Object {
                $g = $_.Groups[1].Value; $n = & $gpoName ($dn -replace '^.*?(DC=.*)$', "CN=$g,CN=Policies,CN=System,`$1"); if ($n) { $n } else { $g } })) -join ', '
        } else { continue }
        # One change is often several events (each attribute, each part of an edit): one line per GPO, kind and minute
        $key = "$what|$guid|$target|$($e.TimeCreated.ToString('yyyyMMddHHmm'))"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        [void]$items.Add([ordered]@{ time = ConvertTo-UtcString $e.TimeCreated; id = [int]$e.Id; what = $what; gpo = (Limit-Text $gpo 300)
            guid = $guid; target = (Limit-Text $target 300); by = $by })
        if ($items.Count -ge 60) { break }
    }
    foreach ($e in $all) { try { $e.Dispose() } catch { } }
    $out.items = @($items)
    return $out
}

function Get-SecurityReport($State, [DateTime]$Since) {
    $report = [ordered]@{ since = ConvertTo-UtcString $Since; failed_logons = [ordered]@{ count = 0; top = @() }; items = @() }
    $all = @()
    try {
        $ids = @($SecurityIds.Keys | ForEach-Object { [int]$_ }) + 4625
        $all = @(Get-NewEvents 'Security' $Since $ids $null 'Security-scan' $State)
    } catch { Add-CollectorError 'security' $_; return $report }
    try {
        $self = "$($env:COMPUTERNAME)`$"
        # (2.1.20) Audit policy changes Group Policy makes (4719 by the computer itself, SYSTEM) come in bursts, one event
        # per subcategory at every refresh while two settings disagree: one line per minute, with how many and which
        # subcategories, so they don't fill the list and push other events out. A person's change stays its own line.
        $gpPol = New-Object System.Collections.ArrayList
        $rest = New-Object System.Collections.ArrayList
        foreach ($e in $all) {
            if ($e.Id -eq 4625) { continue }
            if ($e.Id -eq 4719) {
                $sf = Get-EventFields $e
                if ([string]$sf['SubjectUserSid'] -eq 'S-1-5-18' -or [string]$sf['SubjectUserName'] -eq $self) { [void]$gpPol.Add(@($e, $sf)); continue }
            }
            if ($rest.Count -lt 300) { [void]$rest.Add($e) }
        }
        $events = @($rest)
        $gpItems = @()
        if ($gpPol.Count) {
            $byMin = [ordered]@{}
            foreach ($p in ($gpPol | Sort-Object { $_[0].TimeCreated } -Descending | Select-Object -First 2000)) {
                $k = $p[0].TimeCreated.ToString('yyyyMMddHHmm')
                if (-not $byMin.Contains($k)) { $byMin[$k] = [ordered]@{ e = $p[0]; f = $p[1]; n = 0; subs = New-Object System.Collections.ArrayList } }
                $g = $byMin[$k]; $g.n++
                if ($g.subs.Count -lt 8 -and $g.n -le 60) {
                    $m = [regex]::Match([string](Get-EventMessage $p[0]), '(?m)^\s*Subcategory:\s*(.+?)\s*$')
                    if ($m.Success -and -not $g.subs.Contains($m.Groups[1].Value)) { [void]$g.subs.Add((Limit-Text $m.Groups[1].Value 80)) }
                }
            }
            foreach ($g in @($byMin.Values | Select-Object -First 20)) {
                $by = (@($g.f['SubjectDomainName'], $g.f['SubjectUserName']) | Where-Object { $_ -and $_ -ne '-' }) -join '\'
                $gpItems += [ordered]@{ time = ConvertTo-UtcString $g.e.TimeCreated; id = 4719; what = 'Audit policy re-applied by Group Policy'
                    account = ''; group = $null; by = "SYSTEM ($by)"; source = $null; gp = $true; count = [int]$g.n; subcats = @($g.subs) }
            }
        }
        $items = @()
        $names = @{}
        # Group-membership events name the member only by its SID for local accounts (MemberName is "-"),
        # and by its directory DN for domain ones: show it as DOMAIN-backslash-name for both.
        $member = {
            param($f)
            $sid = [string]$f['MemberSid']
            if ($sid -and $sid -ne '-' -and $sid -match '^S-1-') {
                if (-not $names.ContainsKey($sid)) {
                    $nm = ''
                    try { $nm = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch { }
                    $names[$sid] = $nm
                }
                if ($names[$sid]) { return $names[$sid] }
            }
            $n = [string]$f['MemberName']
            if ($n -match '^CN=((?:[^,\\]|\\.)+)') { return ($matches[1] -replace '\\(.)', '$1') }
            if ($n -and $n -ne '-') { return $n }
            if ($sid -and $sid -ne '-') { return $sid }
            return ''
        }
        foreach ($e in ($events | Sort-Object TimeCreated -Descending | Select-Object -First 50)) {
            $f = Get-EventFields $e
            $who = @($f['TargetDomainName'], $f['TargetUserName']) | Where-Object { $_ -and $_ -ne '-' }
            $items += [ordered]@{
                time    = ConvertTo-UtcString $e.TimeCreated
                id      = [int]$e.Id
                what    = $SecurityIds[[int]$e.Id]
                account = if ($e.Id -in 4728, 4732, 4756, 4729, 4733, 4757) { & $member $f } else { ($who -join '\') }
                group   = if ($e.Id -in 4728, 4732, 4756, 4729, 4733, 4757) { (@($f['TargetDomainName'], $f['TargetUserName']) | Where-Object { $_ }) -join '\' } else { $null }
                by      = (@($f['SubjectDomainName'], $f['SubjectUserName']) | Where-Object { $_ -and $_ -ne '-' }) -join '\'
                source  = if ($e.Id -eq 4740) { [string]$f['TargetDomainName'] } else { $null }
            }
            # Done by the computer's own account: Windows itself (SYSTEM), e.g. LAPS or Group Policy
            if ([string]$f['SubjectUserName'] -eq $self) { $items[-1].by = "SYSTEM ($($items[-1].by))" }
        }
        # 4740's TargetDomainName is the caller computer, not a domain
        foreach ($i in $items) { if ($i.id -eq 4740) { $i.account = ($i.account -split '\\')[-1] } }
        if ($gpItems.Count) { $items = @(@($items) + @($gpItems) | Sort-Object { $_.time } -Descending | Select-Object -First 60) }
        $report.items = $items
    } catch { Add-CollectorError 'security' $_ }
    try {
        $failed = @($all | Where-Object { $_.Id -eq 4625 })
        $report.failed_logons.count = $failed.Count
        $failed = @($failed | Select-Object -First 2000)
        if (@($failed).Count -gt 0) {
            # Why Windows refused the logon (SubStatus, or Status when that's 0)
            $reasons = @{ '0xc0000064' = "user name doesn't exist"; '0xc000006a' = 'wrong password'; '0xc0000234' = 'account locked out'
                '0xc0000072' = 'account disabled'; '0xc000006f' = 'outside allowed logon hours'; '0xc0000070' = 'not allowed from this workstation'
                '0xc0000071' = 'password expired'; '0xc0000193' = 'account expired'; '0xc0000224' = 'must change password at next logon'
                '0xc000015b' = 'logon type not granted on this computer'; '0xc0000133' = "clocks out of sync with the domain controller"
                '0xc000018c' = 'trust with the domain failed'; '0xc0000413' = 'blocked by authentication firewall'; '0xc000005e' = 'no logon server available'
                '0xc000006d' = 'bad user name or authentication information'; '0xc000006e' = 'account restriction'; '0xc0000192' = 'NetLogon service not started' }
            $types = @{ '2' = 'interactive'; '3' = 'network'; '4' = 'batch'; '5' = 'service'; '7' = 'unlock'; '8' = 'network (clear text)'
                '9' = 'new credentials'; '10' = 'remote desktop'; '11' = 'cached' }
            $sidNames = @{}
            $rows = foreach ($e in $failed) {
                $f = Get-EventFields $e
                $user = [string]$f['TargetUserName']; $dom = [string]$f['TargetDomainName']
                # A user name that already includes a domain was sent like that by the client: show it as received
                $account = if ($user -match '\\|@' -and $dom -and $dom -ne '-') { "$user (with domain $dom)" }
                           else { ((@($dom, $user) | Where-Object { $_ -and $_ -ne '-' }) -join '\') }
                # No name (1.139): Windows often leaves it out, e.g. when the account is disabled (NULL SID). Use the
                # account's SID if the event has one; if not, say which account asked for the logon (often a service)
                $sid = [string]$f['TargetUserSid']
                if (-not $account -and $sid -match '^S-1-5-' ) {
                    if (-not $sidNames.ContainsKey($sid)) {
                        try { $sidNames[$sid] = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch { $sidNames[$sid] = $sid }
                    }
                    $account = $sidNames[$sid]
                }
                $askedBy = if ($account) { '' } else { (@([string]$f['SubjectDomainName'], [string]$f['SubjectUserName']) | Where-Object { $_ -and $_ -ne '-' }) -join '\' }
                $code = ([string]$(if ($f['SubStatus'] -and $f['SubStatus'] -notmatch '^0x0+$') { $f['SubStatus'] } else { $f['Status'] })).ToLower()
                [pscustomobject]@{
                    account = $account
                    source  = if ($f['IpAddress'] -and $f['IpAddress'] -ne '-') { $f['IpAddress'] } else { [string]$f['WorkstationName'] }
                    reason  = if ($reasons[$code]) { $reasons[$code] } elseif ($code) { $code } else { '' }
                    type    = if ($types[[string]$f['LogonType']]) { $types[[string]$f['LogonType']] } else { [string]$f['LogonType'] }
                    via     = (@([string]$f['AuthenticationPackageName'], ([string]$f['ProcessName'] -split '\\')[-1]) | Where-Object { $_ -and $_ -ne '-' }) -join ', '
                    machine = [string]$f['WorkstationName']
                    asked_by = $askedBy
                }
            }
            $report.failed_logons.top = @($rows | Group-Object account, source, reason | Sort-Object Count -Descending |
                Select-Object -First 5 | ForEach-Object {
                    $g = $_.Group[0]
                    [ordered]@{ account = $g.account; source = $g.source; count = $_.Count; reason = $g.reason; type = $g.type; via = $g.via
                                asked_by = $g.asked_by
                                machine = if ($g.machine -and $g.machine -ne '-' -and $g.machine -ne $g.source) { $g.machine } else { '' } }
                })
        }
    } catch { Add-CollectorError 'failed-logons' $_ }
    return $report
}

function Get-AdsProperty($Object, [string]$Name) {
    try { return $Object.GetType().InvokeMember($Name, 'GetProperty', $null, $Object, $null) } catch { return $null }
}

function Get-AdminGroupMembers([string]$Machine) {
    # The built-in Administrators group is found by its well-known SID, so non-English Windows
    # works too; on a domain controller it's the domain's built-in Administrators group.
    $gname = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $group = [ADSI]"WinNT://$Machine/$gname,group"
    foreach ($m in @($group.psbase.Invoke('Members'))) {
        $sid = ''
        $bytes = Get-AdsProperty $m 'objectSid'
        # objectSid comes back as a list of numbers, not bytes: cast, or the SID was never read (before 1.0.67)
        if ($bytes) { try { $sid = (New-Object Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$bytes), 0).Value } catch { } }
        [pscustomobject]@{ path = [string](Get-AdsProperty $m 'ADsPath'); class = [string](Get-AdsProperty $m 'Class'); sid = $sid
            flags = Get-AdsProperty $m 'UserFlags' }
    }
}

function Get-LocalAdmins {
    # Direct members of the Administrators group. Groups inside it are listed, not expanded.
    $machine = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { [Environment]::MachineName }
    $list = @()
    foreach ($m in @(Get-AdminGroupMembers $machine)) {
        $parts = @(($m.path -replace '^WinNT://', '').Split('/') | Where-Object { $_ })
        $sid = [string]$m.sid
        $domain = ''; $name = ''
        if ($parts.Count -ge 3) { $domain = $parts[-2]; $name = $parts[-1] }
        elseif ($parts.Count -eq 2) { $domain = $parts[0]; $name = $parts[1] }
        elseif ($parts.Count -eq 1) { $name = $parts[0] }
        if (-not $sid -and $name -match '^S-1-\d') { $sid = $name }
        $source = 'Domain'
        if ($name -match '^S-1-\d') {
            # Windows couldn't name it: an Azure AD (Entra ID) account or group, or one that's been deleted
            $source = if ($name -like 'S-1-12-1-*') { 'Azure AD' } else { 'Unknown (deleted?)' }
            try { $n = (New-Object Security.Principal.SecurityIdentifier $name).Translate([Security.Principal.NTAccount]).Value; $domain, $name = $n.Split('\', 2) } catch { }
        }
        elseif ($domain -eq $machine) { $source = 'Local' }
        elseif ($domain -in 'NT AUTHORITY', 'BUILTIN', 'NT SERVICE') { $source = 'Built-in' }
        elseif ($domain -eq 'AzureAD') { $source = 'Azure AD' }
        $type = switch ($m.class) { 'User' { 'user' } 'Group' { 'group' } '' { 'unknown' } default { ([string]$m.class).ToLower() } }
        $disabled = $null
        if ($source -eq 'Local' -and $type -eq 'user' -and $null -ne $m.flags) { $disabled = [bool]([int]$m.flags -band 2) }
        $list += [ordered]@{
            account  = if ($domain) { "$domain\$name" } else { $name }
            name     = $name
            domain   = $domain
            type     = $type
            source   = $source
            sid      = $sid
            disabled = $disabled
            builtin  = ($sid -match '^S-1-5-21-.+-500$')
        }
        if ($list.Count -ge 200) { break }
    }
    return $list
}

function ConvertTo-IdleMinutes([string]$Idle) {
    # quser's idle time: "none" or ".", minutes, h:mm, or d+h:mm
    if ($Idle -match '^(\d+)\+(\d+):(\d+)$') { return [int]$Matches[1] * 1440 + [int]$Matches[2] * 60 + [int]$Matches[3] }
    if ($Idle -match '^(\d+):(\d+)$') { return [int]$Matches[1] * 60 + [int]$Matches[2] }
    if ($Idle -match '^\d+$') { return [int]$Idle }
    return 0
}

function Get-SignedInUsers {
    # Who is signed in: the console and every Remote Desktop session (quser), disconnected ones included.
    # Windows Home has no quser, so fall back to the console user.
    $out = New-Object System.Collections.Generic.List[object]
    $console = ''
    try { $console = [string](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName } catch { }
    $quser = Join-Path $env:SystemRoot 'System32\quser.exe'
    $lines = @()
    if (Test-Path $quser) { try { $lines = @(& $quser 2>$null) } catch { } }
    foreach ($l in ($lines | Select-Object -Skip 1)) {
        # USERNAME  SESSIONNAME  ID  STATE  IDLE TIME  LOGON TIME; disconnected sessions have no session name
        if ($l -notmatch '^.(\S+)\s+(?:(\S+)\s+)?(\d+)\s+(\S+)\s+(\S+)\s+(.+?)\s*$') { continue }
        $user, $sess, $state, $idle, $logon = $Matches[1], [string]$Matches[2], $Matches[4], $Matches[5], $Matches[6]
        if ($console -and $console.Split('\')[-1] -ieq $user) { $user = $console }
        $since = ''
        try { $since = ConvertTo-UtcString ([datetime]::Parse($logon, [Globalization.CultureInfo]::CurrentCulture)) } catch { }
        $out.Add([ordered]@{
            user = Limit-Text $user 80
            session = $(if ($sess -match '^console$') { 'console' } elseif ($sess -match '^rdp') { 'rdp' } elseif ($sess) { Limit-Text $sess.ToLower() 30 } else { '' })
            state = $(if ($state -match '^(Active|Aktiv|Actif|Activo|Attivo|Actief|Ativo|Aktywny)') { 'active' } else { 'disconnected' })
            idle_min = ConvertTo-IdleMinutes $idle; since = $since; from = ''
        })
        if ($out.Count -ge 50) { break }
    }
    if (-not $out.Count -and $console) {
        $out.Add([ordered]@{ user = Limit-Text $console 80; session = 'console'; state = 'active'; idle_min = 0; since = ''; from = '' })
    }
    return $out.ToArray()
}

function Get-PackedGuid([string]$Guid) {
    # How Windows Installer files a product code in the registry: {12345678-ABCD-EF01-2345-6789ABCDEF01} becomes
    # 87654321DCBA10FE32547698BADCFE10 (the first three parts reversed, then each byte's two digits swapped)
    $h = $Guid -replace '[{}-]', ''
    if ($h -notmatch '^[0-9A-Fa-f]{32}$') { return $null }
    $r = (-join $h.Substring(0, 8)[7..0]) + (-join $h.Substring(8, 4)[3..0]) + (-join $h.Substring(12, 4)[3..0])
    for ($i = 16; $i -lt 32; $i += 2) { $r += "$($h[$i + 1])$($h[$i])" }
    $r.ToUpperInvariant()
}

function Sync-ProgramsVersion([string]$Root = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                             [string]$Installer = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products') {
    # The agent updates itself, but Programs and Features shows the version the MSI installed, like a browser
    # still claiming to be the version it was installed as. So its own entry is given the version that's running:
    # the version shown (DisplayVersion), in the Uninstall key and in Windows Installer's copy. The MSI's own
    # version number (Version) is left alone, so installing, repairing or upgrading with an MSI still works as before.
    # Changed only when it differs. Returns the number of places changed.
    $n = 0
    foreach ($k in @(Get-ChildItem $Root -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
        if (-not $p -or [string]$p.DisplayName -ne 'Rollcall agent' -or [string]$p.Publisher -ne 'Rollcall') { continue }
        if ([string]$p.DisplayVersion -ne $AgentVersion) { Set-ItemProperty -Path $k.PSPath -Name DisplayVersion -Value $AgentVersion; $n++ }
        $packed = Get-PackedGuid $k.PSChildName
        $ip = if ($packed) { Join-Path (Join-Path $Installer $packed) 'InstallProperties' }
        if ($ip -and (Test-Path $ip)) {
            $q = Get-ItemProperty -Path $ip -ErrorAction SilentlyContinue
            if ($q -and [string]$q.DisplayVersion -ne $AgentVersion) { Set-ItemProperty -Path $ip -Name DisplayVersion -Value $AgentVersion; $n++ }
        }
    }
    $n
}

function Get-InstalledApps {
    # Installed programs as "Apps & features" lists them: the Uninstall keys for the machine (64- and 32-bit)
    # and for each signed-in user. Not Win32_Product, which is slow and can make MSI packages repair themselves.
    $sources = New-Object System.Collections.Generic.List[object]
    $sources.Add(@{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; arch = $(if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' }); scope = 'machine' })
    if ([Environment]::Is64BitOperatingSystem) { $sources.Add(@{ path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; arch = 'x86'; scope = 'machine' }) }
    try {
        foreach ($u in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
            # Whose list it is: the profile's folder name (Programs and Features only shows the signed-in user's own)
            $who = ''
            try { $who = Split-Path -Leaf ([string](Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($u.PSChildName)" -ErrorAction Stop).ProfileImagePath) } catch { }
            $sources.Add(@{ path = "Registry::HKEY_USERS\$($u.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"; arch = ''; scope = 'user'; who = $who })
        }
    } catch { }
    $seen = @{}
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($src in $sources) {
        foreach ($k in @(Get-ItemProperty -Path $src.path -ErrorAction SilentlyContinue)) {
            $name = ([string]$k.DisplayName).Trim()
            if (-not $name -or $k.SystemComponent -eq 1 -or $k.ParentKeyName -or [string]$k.ReleaseType -match 'Update|Hotfix') { continue }
            $ver = ([string]$k.DisplayVersion).Trim()
            $id = ('{0}|{1}|{2}' -f $name, $ver, $src.arch).ToLowerInvariant()
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $date = ''
            if ([string]$k.InstallDate -match '^(\d{4})(\d\d)(\d\d)$') { $date = '{0}-{1}-{2}' -f $Matches[1], $Matches[2], $Matches[3] }
            $size = 0
            try { if ($k.EstimatedSize) { $size = [math]::Round([double]$k.EstimatedSize / 1024, 1) } } catch { }
            $app = [ordered]@{
                name = Limit-Text $name 150; version = Limit-Text $ver 60; publisher = Limit-Text ([string]$k.Publisher).Trim() 100
                installed = $date; size_mb = $size; arch = $src.arch; scope = $src.scope
                code = Limit-Text ([string]$k.PSChildName) 100  # the Uninstall key name: an MSI product code, or what winget matches on
            }
            if ($src.who) { $app.user = Limit-Text $src.who 60 }
            # The program's own file (its icon), so a stale or left-over entry can be told apart from what's really
            # there: Chrome's business installer keeps the version first installed, and an entry can outlive its
            # program (a per-user copy deleted without uninstalling). The file's version is the real one.
            try {
                $icon = (([string]$k.DisplayIcon).Trim().Trim('"') -replace '"?,\s*-?\d+$', '').Trim('"')
                $exe = [Environment]::ExpandEnvironmentVariables($icon)
                $loc = [Environment]::ExpandEnvironmentVariables(([string]$k.InstallLocation).Trim().Trim('"'))
                if ($exe -match '^[A-Za-z]:\\.+\.exe$') {
                    $app.file = Limit-Text $exe 260
                    if (Test-Path -LiteralPath $exe -PathType Leaf) {
                        $fv = (Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo
                        $v2 = ([string]$(if ($fv.ProductVersion) { $fv.ProductVersion } else { $fv.FileVersion })).Trim()
                        if ($v2) { $app.file_ver = Limit-Text $v2 60 }
                    } else { $app.gone = $true }
                } elseif ($loc -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $loc)) {
                    $app.file = Limit-Text $loc 260; $app.gone = $true
                }
                if ($app.file_ver) { $app.file_ver = ($app.file_ver -replace '\s*,\s*', '.') }  # VLC writes 3,0,21,0
                # An MSI entry Windows Installer no longer knows: left behind by an upgrade that came in under a new
                # product code (Chrome's business installer does this). Programs and Features hides these too.
                if (-not $app.gone -and $k.WindowsInstaller -eq 1 -and $src.scope -eq 'machine') {
                    $packed = Get-PackedGuid ([string]$k.PSChildName)
                    if ($packed -and -not (Test-Path -LiteralPath "HKLM:\SOFTWARE\Classes\Installer\Products\$packed") -and
                        -not (Test-Path -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\*\Products\$packed")) { $app.gone = $true; $app.orphan = $true }
                }
            } catch { }
            $out.Add($app)
            if ($out.Count -ge 2000) { break }
        }
    }
    return @($out.ToArray() | Sort-Object { $_.name }, { $_.version })
}

function Get-AppsHash($Apps) {
    # A fingerprint of the list, so it's only sent when something changes
    $text = (@($Apps | ForEach-Object { '{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}' -f $_.name, $_.version, $_.publisher, $_.arch, $_.scope, $_.code, $_.file_ver, $_.gone }) -join "`n")
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))) -replace '-', '').Substring(0, 32).ToLower() } finally { $sha.Dispose() }
}

function Read-FileHead([string]$Path, [int]$Bytes = 8192) {
    # The start of a file (where WordPress keeps plugin and theme headers), without reading the rest
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] ([Math]::Min([int64]$Bytes, $fs.Length))
        $n = $fs.Read($buf, 0, $buf.Length)
        return [Text.Encoding]::UTF8.GetString($buf, 0, $n)
    } catch { return '' } finally { if ($fs) { $fs.Dispose() } }
}

function Get-WpHeader([string]$Text, [string]$Field) {
    if ($Text -match ('(?mi)^[ \t/*#@]*' + [regex]::Escape($Field) + ':[ \t]*(.+?)[ \t]*(\*/)?\r?$')) { return (Limit-Text $Matches[1] 120) }
    return ''
}

function Get-WordPressInstall([string]$Dir) {
    # One install, read from its files: the version from wp-includes\version.php, and each plugin's and theme's
    # name and version from the header at the top of its main file. wp-config.php (the database password) and the
    # database are never opened, so which plugins are switched on isn't known: every one present is listed.
    $vf = Join-Path $Dir 'wp-includes\version.php'
    $text = Read-FileHead $vf 16384
    if ($text -notmatch "\`$wp_version\s*=\s*'([^']+)'") { return $null }
    $wp = [ordered]@{ dir = $Dir; version = $Matches[1]; plugins = @(); themes = @() }
    $content = Join-Path $Dir 'wp-content'
    $plugins = New-Object System.Collections.ArrayList
    $pdir = Join-Path $content 'plugins'
    if (Test-Path -LiteralPath $pdir) {
        foreach ($d in @(Get-ChildItem -LiteralPath $pdir -Directory -ErrorAction SilentlyContinue | Select-Object -First 300)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d.FullName -Filter '*.php' -File -ErrorAction SilentlyContinue | Select-Object -First 40)) {
                $h = Read-FileHead $f.FullName
                $name = Get-WpHeader $h 'Plugin Name'
                if ($name) { [void]$plugins.Add([ordered]@{ slug = $d.Name; name = $name; version = (Get-WpHeader $h 'Version') }); break }
            }
        }
        foreach ($f in @(Get-ChildItem -LiteralPath $pdir -Filter '*.php' -File -ErrorAction SilentlyContinue | Select-Object -First 40)) {
            $h = Read-FileHead $f.FullName
            $name = Get-WpHeader $h 'Plugin Name'
            if ($name) { [void]$plugins.Add([ordered]@{ slug = $f.BaseName; name = $name; version = (Get-WpHeader $h 'Version') }) }
        }
    }
    $mdir = Join-Path $content 'mu-plugins'
    if (Test-Path -LiteralPath $mdir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $mdir -Filter '*.php' -File -ErrorAction SilentlyContinue | Select-Object -First 40)) {
            $h = Read-FileHead $f.FullName
            $name = Get-WpHeader $h 'Plugin Name'
            if ($name) { [void]$plugins.Add([ordered]@{ slug = $f.BaseName; name = $name; version = (Get-WpHeader $h 'Version'); mu = $true }) }
        }
    }
    $wp.plugins = @($plugins)
    $tdir = Join-Path $content 'themes'
    if (Test-Path -LiteralPath $tdir) {
        $wp.themes = @(foreach ($d in @(Get-ChildItem -LiteralPath $tdir -Directory -ErrorAction SilentlyContinue | Select-Object -First 100)) {
            $h = Read-FileHead (Join-Path $d.FullName 'style.css')
            $name = Get-WpHeader $h 'Theme Name'
            if ($name) {
                $t = [ordered]@{ slug = $d.Name; name = $name; version = (Get-WpHeader $h 'Version') }
                $parent = Get-WpHeader $h 'Template'
                if ($parent) { $t.parent = $parent }
                $t
            }
        })
    }
    return $wp
}

function Get-WordPressSites($State) {
    # WordPress sites on this IIS server, found from IIS's own list of sites and their folders (each site's and
    # virtual directory's folder, and the folders up to two levels below it). Looked for hourly; in between the
    # last result is reused.
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $rescan = $(if ($DataPath) { Join-Path $DataPath 'wp-rescan' } else { '' })   # (2.1.13) a WordPress update just ran: look again now
    if ($rescan -and (Test-Path -LiteralPath $rescan)) { Remove-Item -LiteralPath $rescan -Force -ErrorAction SilentlyContinue; $State.wp_at = 0 }
    if ($State.wp_cache -and $State.wp_at -and ($now - [int64]$State.wp_at) -lt 3600 -and ($now - [int64]$State.wp_at) -ge 0) {
        try { return @(([string]$State.wp_cache | ConvertFrom-Json) | Where-Object { $_ }) } catch { }
    }
    $xml = Invoke-AppCmd @('list', 'vdir', '/xml')
    $found = New-Object System.Collections.ArrayList
    $seen = @{}
    if ($xml) {
        foreach ($v in @(([xml]$xml).appcmd.VDIR | Where-Object { $_ })) {
            $root = [Environment]::ExpandEnvironmentVariables([string]$v.physicalPath).TrimEnd('\')
            if (-not $root -or $root.StartsWith('\\') -or -not (Test-Path -LiteralPath $root -PathType Container)) { continue }
            $full = [string]$v.'VDIR.NAME'                       # "Default Web Site/blog/"
            $i = $full.IndexOf('/')
            $site = if ($i -ge 0) { $full.Substring(0, $i) } else { $full }
            $url = if ($i -ge 0) { '/' + $full.Substring($i + 1).Trim('/') } else { '/' }
            $dirs = @($root)
            $level1 = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(wp-admin|wp-includes|wp-content|aspnet_client|\.)' } | Select-Object -First 200)
            $dirs += @($level1 | ForEach-Object { $_.FullName })
            foreach ($l in $level1) {
                $dirs += @(Get-ChildItem -LiteralPath $l.FullName -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(wp-admin|wp-includes|wp-content|\.)' } | Select-Object -First 50 | ForEach-Object { $_.FullName })
            }
            foreach ($d in $dirs) {
                if ($found.Count -ge 50) { break }
                $key = $d.ToLower()
                if ($seen.ContainsKey($key) -or -not (Test-Path -LiteralPath (Join-Path $d 'wp-includes\version.php'))) { continue }
                $seen[$key] = $true
                $wp = Get-WordPressInstall $d
                if ($wp) {
                    $sub = $d.Substring($root.Length).Replace('\', '/').Trim('/')
                    $wp.site = $site
                    $wp.path = ($url.TrimEnd('/') + '/' + $sub).TrimEnd('/')
                    if (-not $wp.path) { $wp.path = '/' }
                    [void]$found.Add($wp)
                }
            }
        }
    }
    $list = @($found)
    $State.wp_at = $now
    $State.wp_cache = (ConvertTo-Json -InputObject $list -Depth 5 -Compress)
    return $list
}

function Get-HardwareSpecs($State) {
    # Hardware specs (1.0.69): the processors, the memory modules and slots, and the BIOS. Read daily; in between the
    # last result is reused. (Disks are in the storage report already; make, model and serial in the system info.)
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    # Read again sooner (1.0.79) after a restart, or when Windows' memory total has moved by more than 5% (a VM given
    # more memory, even without a restart), at most hourly for that
    $boot = ''; $memMb = 0
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $boot = ConvertTo-UtcString $os.LastBootUpTime
        $memMb = [int64]([double]$os.TotalVisibleMemorySize / 1024)
    } catch { }
    $age = $now - [int64]$State.hw_at
    $moved = $memMb -and $State.hw_mem -and [math]::Abs($memMb - [int64]$State.hw_mem) -gt ([int64]$State.hw_mem * 0.05) -and $age -ge 3600
    $rebooted = $boot -and $State.hw_boot -and $boot -ne [string]$State.hw_boot
    if ($State.hw_cache -and $State.hw_at -and $age -lt 86400 -and $age -ge 0 -and -not $moved -and -not $rebooted -and ($State.hw_boot -or -not $boot)) {
        try { return ([string]$State.hw_cache | ConvertFrom-Json) } catch { }
    }
    $hw = [ordered]@{ cpu = @(); memory = [ordered]@{ modules = @() } }
    try {
        $hw.cpu = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | ForEach-Object {
                [ordered]@{ name = (([string]$_.Name) -replace '\s+', ' ').Trim(); cores = [int]$_.NumberOfCores; threads = [int]$_.NumberOfLogicalProcessors
                    mhz = [int]$_.MaxClockSpeed; socket = [string]$_.SocketDesignation }
            })
    } catch { }
    # SMBIOS memory types (Win32_PhysicalMemory.SMBIOSMemoryType; MemoryType on older Windows)
    $types = @{ 20 = 'DDR'; 21 = 'DDR2'; 22 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4'; 27 = 'LPDDR'; 28 = 'LPDDR2'; 29 = 'LPDDR3'; 30 = 'LPDDR4'; 34 = 'DDR5'; 35 = 'LPDDR5' }
    try {
        $hw.memory.modules = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop | ForEach-Object {
                $t = 0
                try { $t = [int]$_.SMBIOSMemoryType } catch { }
                if (-not $types.ContainsKey($t)) { try { $t = [int]$_.MemoryType } catch { } }
                $speed = 0
                try { $speed = [int]$_.ConfiguredClockSpeed } catch { }
                if (-not $speed) { try { $speed = [int]$_.Speed } catch { } }
                [ordered]@{ slot = [string]$_.DeviceLocator; size_mb = [int64]([double]$_.Capacity / 1MB); type = $(if ($types.ContainsKey($t)) { $types[$t] } else { '' })
                    speed = $speed; maker = (Get-HardwareText $_.Manufacturer); part = ([string]$_.PartNumber).Trim() }
            })
    } catch { }
    try {
        $arr = @(Get-CimInstance -ClassName Win32_PhysicalMemoryArray -ErrorAction Stop | Where-Object { $_.Use -eq 3 -or $null -eq $_.Use })
        $slots = 0; $maxkb = 0
        foreach ($a in $arr) {
            $slots += [int]$a.MemoryDevices
            $m = 0
            try { $m = [int64]$a.MaxCapacityEx } catch { }
            if (-not $m) { try { $m = [int64]$a.MaxCapacity } catch { } }
            $maxkb += $m
        }
        if ($slots) { $hw.memory.slots = $slots }
        if ($maxkb) { $hw.memory.max_mb = [int64]($maxkb / 1024) }
    } catch { }
    try {
        $b = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        $hw.bios = [ordered]@{ vendor = (Get-HardwareText $b.Manufacturer); version = ([string]$b.SMBIOSBIOSVersion).Trim()
            date = $(if ($b.ReleaseDate) { ([datetime]$b.ReleaseDate).ToString('yyyy-MM-dd') } else { '' }) }
    } catch { }
    try {
        $bb = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop
        $maker, $product = (Get-HardwareText $bb.Manufacturer), (Get-HardwareText $bb.Product)
        if ($maker -or $product) { $hw.board = [ordered]@{ maker = $maker; product = $product } }
    } catch { }
    $State.hw_at = $now
    $State.hw_boot = $boot
    $State.hw_mem = $memMb
    $State.hw_cache = (ConvertTo-Json -InputObject $hw -Depth 5 -Compress)
    return $hw
}

function Get-TextHash([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').Substring(0, 32).ToLower() } finally { $sha.Dispose() }
}

function Get-NetworkReport {
    # Every visible network adapter: status, link speed, addresses and traffic counters.
    # Get-NetAdapter is Windows 8 / Server 2012 and later; older systems fall back to WMI.
    $out = New-Object System.Collections.Generic.List[object]
    $ips = @{}
    try {
        foreach ($a in @(Get-NetIPAddress -ErrorAction Stop | Where-Object { $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -ne '::1' })) {
            $k = [int]$a.InterfaceIndex
            if (-not $ips.ContainsKey($k)) { $ips[$k] = New-Object System.Collections.Generic.List[string] }
            if ($ips[$k].Count -lt 8) { $ips[$k].Add(('{0}/{1}' -f $a.IPAddress, $a.PrefixLength)) }
        }
    } catch { }
    $adapters = $null
    try { $adapters = @(Get-NetAdapter -ErrorAction Stop) } catch { }
    # Wake-on-LAN (2.1.16): each physical card's "wake on magic packet", and whether Windows lets it wake the computer.
    # Not on a virtual machine (2.1.17): its cards look like hardware from inside, but it's started by its host.
    $pm = @{}
    $armed = @()
    $vm = $true
    try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop; $vm = [bool](Get-VirtualKind ([string]$cs.Manufacturer) ([string]$cs.Model)) } catch { }
    if (-not $vm) {
        try { foreach ($x in @(Get-NetAdapterPowerManagement -ErrorAction Stop)) { $pm[[string]$x.Name] = [string]$x.WakeOnMagicPacket } } catch { }
        try { $armed = @((Invoke-ToolCapture 'powercfg.exe' @('/devicequery', 'wake_armed') 30).out -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } catch { }
    }
    if ($null -ne $adapters) {
        $stats = @{}
        try { foreach ($x in @(Get-NetAdapterStatistics -ErrorAction Stop)) { $stats[[string]$x.Name] = $x } } catch { }
        foreach ($a in ($adapters | Sort-Object ifIndex | Select-Object -First 40)) {
            $status = switch ([string]$a.Status) { 'Up' { 'up' } 'Disabled' { 'disabled' } 'Not Present' { 'notpresent' } default { 'down' } }
            $x = $stats[[string]$a.Name]
            $speed = 0
            if ($status -eq 'up' -and $a.Speed -and [double]$a.Speed -lt 1e13) { $speed = [int64][math]::Round([double]$a.Speed / 1e6) }
            $row = [ordered]@{
                name = Limit-Text ([string]$a.Name) 80; desc = Limit-Text ([string]$a.InterfaceDescription) 120
                status = $status; speed_mbps = $speed; mac = ([string]$a.MacAddress).Replace('-', ':')
                virtual = -not [bool]$a.HardwareInterface; media = [string]$a.MediaType
                ips = @(if ($ips.ContainsKey([int]$a.ifIndex)) { $ips[[int]$a.ifIndex].ToArray() })
            }
            if ([bool]$a.HardwareInterface -and $pm.ContainsKey([string]$a.Name)) {
                $row.wol = switch ($pm[[string]$a.Name]) { 'Enabled' { 'on' } 'Disabled' { 'off' } default { 'unsupported' } }
                $row.wake_armed = $armed -contains ([string]$a.InterfaceDescription)
            }
            if ($x) {
                $row.rx_bytes = [int64]$x.ReceivedBytes; $row.tx_bytes = [int64]$x.SentBytes
                $row.rx_errors = [int64]$x.ReceivedPacketErrors; $row.tx_errors = [int64]$x.OutboundPacketErrors
                $row.rx_drops = [int64]$x.ReceivedDiscardedPackets; $row.tx_drops = [int64]$x.OutboundDiscardedPackets
            }
            $out.Add($row)
        }
    } else {
        foreach ($a in @(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter 'NetConnectionID IS NOT NULL' -ErrorAction Stop | Select-Object -First 40)) {
            $n = [int]$a.NetConnectionStatus
            $status = if ($a.NetEnabled -eq $false -and $n -ne 4) { 'disabled' } elseif ($n -eq 2) { 'up' } elseif ($n -eq 4) { 'notpresent' } else { 'down' }
            $out.Add([ordered]@{
                name = Limit-Text ([string]$a.NetConnectionID) 80; desc = Limit-Text ([string]$a.Name) 120; status = $status
                speed_mbps = $(if ($status -eq 'up' -and $a.Speed -and [double]$a.Speed -lt 1e13) { [int64][math]::Round([double]$a.Speed / 1e6) } else { 0 })
                mac = [string]$a.MACAddress; virtual = -not [bool]$a.PhysicalAdapter; media = ''
                ips = @(if ($ips.ContainsKey([int]$a.InterfaceIndex)) { $ips[[int]$a.InterfaceIndex].ToArray() })
            })
        }
    }
    $fs = $null
    if (-not $vm) { try { $fs = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -ErrorAction Stop).HiberbootEnabled -eq 1 } catch { } }
    $res = [ordered]@{ adapters = $out.ToArray() }
    if ($null -ne $fs) { $res.fast_startup = [bool]$fs }   # on, a shut-down computer can't be woken by most cards
    return $res
}

function Get-BitLockerStatus {
    # BitLocker state of each fixed drive, from WMI (works without the BitLocker PowerShell module).
    # Reads states and which kinds of key protector exist; never the keys or recovery passwords themselves.
    $vols = $null
    try { $vols = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop) }
    catch { return $null }  # BitLocker isn't installed here (a server without the feature)
    $methods = @{ 1 = 'AES 128 with Diffuser'; 2 = 'AES 256 with Diffuser'; 3 = 'AES 128'; 4 = 'AES 256'; 5 = 'Hardware encryption'; 6 = 'XTS-AES 128'; 7 = 'XTS-AES 256' }
    $kinds = @{ 1 = 'TPM'; 2 = 'External key'; 3 = 'Recovery password'; 4 = 'TPM and PIN'; 5 = 'TPM and startup key'; 6 = 'TPM, PIN and startup key'
        7 = 'Certificate'; 8 = 'Password'; 9 = 'TPM certificate'; 10 = 'Active Directory account' }
    $states = @('decrypted', 'encrypted', 'encrypting', 'decrypting', 'encrypting_paused', 'decrypting_paused')
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($v in $vols) {
        $type = [int]$v.VolumeType
        if (-not $v.DriveLetter -or $type -eq 2) { continue }  # no letter, or removable (BitLocker To Go)
        $conv = [int]$v.ConversionStatus
        $pct = $null
        try {
            $cs = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus -ErrorAction Stop
            if ([int]$cs.ReturnValue -eq 0) { $conv = [int]$cs.ConversionStatus; $pct = [int]$cs.EncryptionPercentage }
        } catch { }
        $prot = New-Object System.Collections.Generic.List[string]
        $rp = New-Object System.Collections.Generic.List[string]   # 2.1.18: the recovery passwords' IDs (never the passwords)
        try {
            $kp = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]0 } -ErrorAction Stop
            foreach ($id in @($kp.VolumeKeyProtectorID)) {
                if (-not $id) { continue }
                $t = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = [string]$id } -ErrorAction Stop
                $n = $kinds[[int]$t.KeyProtectorType]
                if ($n -and -not $prot.Contains($n)) { $prot.Add($n) }
                if ([int]$t.KeyProtectorType -eq 3 -and $rp.Count -lt 8) { $rp.Add(([string]$id).Trim('{}').ToLower()) }
            }
        } catch { }
        $locked = $null
        try {
            $ls = Invoke-CimMethod -InputObject $v -MethodName GetLockStatus -ErrorAction Stop
            if ([int]$ls.ReturnValue -eq 0) { $locked = ([int]$ls.LockStatus -eq 1) }
        } catch { }
        $ps = [int]$v.ProtectionStatus
        $list.Add([ordered]@{
            drive      = ([string]$v.DriveLetter).ToUpper()
            kind       = if ($type -eq 0) { 'os' } else { 'data' }
            protection = if ($ps -eq 1) { 'on' } elseif ($ps -eq 0) { 'off' } else { 'unknown' }
            status     = if ($conv -ge 0 -and $conv -lt $states.Count) { $states[$conv] } else { 'unknown' }
            percent    = $pct
            method     = [string]$methods[[int]$v.EncryptionMethod]
            protectors = @($prot)
            rp_ids     = @($rp)
            locked     = $locked
        })
        if ($list.Count -ge 26) { break }
    }
    return [ordered]@{ volumes = @($list | Sort-Object { $_.kind -ne 'os' }, { $_.drive }); tpm = Get-TpmInfo }
}

function Get-TpmInfo {
    # Whether this computer has a TPM that Windows can use. No instance means no TPM (or it's turned off
    # in the firmware); an error means it couldn't be checked, which is left as unknown.
    $t = $null
    try { $t = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop) | Select-Object -First 1 }
    catch { return [ordered]@{ present = $null } }
    if (-not $t) { return [ordered]@{ present = $false } }
    $ver = ([string]$t.SpecVersion -split ',')[0].Trim()
    return [ordered]@{
        present   = $true
        version   = Limit-Text $ver 10
        enabled   = if ($null -ne $t.IsEnabled_InitialValue) { [bool]$t.IsEnabled_InitialValue } else { $null }
        activated = if ($null -ne $t.IsActivated_InitialValue) { [bool]$t.IsActivated_InitialValue } else { $null }
        maker     = Limit-Text ([string]$t.ManufacturerIdTxt).Trim() 20
    }
}

function Get-StoreCerts([string]$Store) {
    if (-not (Test-Path -LiteralPath "Cert:\LocalMachine\$Store")) { return @() }  # e.g. WebHosting, only with IIS
    @(Get-ChildItem -Path "Cert:\LocalMachine\$Store" -ErrorAction Stop)
}

function Get-CertBindings {
    # Thumbprints of certificates in use: HTTP.sys bindings (IIS, RD Gateway, WinRM HTTPS, ADFS...)
    # and the Remote Desktop listener. Lower-case hex, no spaces.
    $map = @{}
    try {
        $out = & netsh.exe http show sslcert 2>$null
        $where = ''
        foreach ($line in $out) {
            # The labels are in the system's language, so go by the values: an address:port, then a 40-hex hash
            if ($line -match '^\s*\S.*?\s+:\s*((?:\d{1,3}\.){3}\d{1,3}:\d+|\[[0-9a-fA-F:]+\]:\d+|[A-Za-z0-9.*_-]+:\d+)\s*$') { $where = $Matches[1] }
            elseif ($line -match '^\s*\S.*?\s+:\s*([0-9a-fA-F]{40})\s*$') {
                $t = $Matches[1].ToLower()
                if (-not $map[$t]) { $map[$t] = New-Object System.Collections.Generic.List[string] }
                if ($where -and $map[$t].Count -lt 4) { $map[$t].Add("HTTPS $where") }
            }
        }
    } catch { }
    try {
        $ts = Get-CimInstance -Namespace 'root\cimv2\TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -ErrorAction Stop
        $t = ([string]$ts.SSLCertificateSHA1Hash).ToLower()
        if ($t -match '^[0-9a-f]{40}$') {
            if (-not $map[$t]) { $map[$t] = New-Object System.Collections.Generic.List[string] }
            $map[$t].Add('Remote Desktop')
        }
    } catch { }
    return $map
}

function Get-CertificateReport {
    # Certificates with a private key in the computer's Personal, Remote Desktop and Web Hosting stores:
    # what they're for and when they expire. Never exports a key.
    $bind = Get-CertBindings
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($store in 'My', 'Remote Desktop', 'WebHosting') {
        $certs = @()
        try { $certs = Get-StoreCerts $store } catch { continue }
        foreach ($c in $certs) {
            if (-not $c.HasPrivateKey) { continue }
            $self = $c.Subject -eq $c.Issuer
            if ($store -eq 'Remote Desktop' -and $self) { continue }  # Windows makes and renews these itself
            $t = ([string]$c.Thumbprint).ToLower()
            $tpl = ''
            foreach ($e in @($c.Extensions)) {
                if ($e.Oid.Value -in '1.3.6.1.4.1.311.21.7', '1.3.6.1.4.1.311.20.2') {
                    $f = $e.Format($false)
                    $tpl = if ($f -match 'Template=([^(,]+)') { $Matches[1].Trim() } else { $f.Trim() }
                    break
                }
            }
            $dns = @()
            try { $dns = @($c.DnsNameList | ForEach-Object { [string]$_.Unicode } | Select-Object -First 6) } catch { }
            $list.Add([ordered]@{
                thumbprint = $t
                store      = $store
                subject    = Limit-Text ($c.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)) 120
                issuer     = Limit-Text ($c.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)) 120
                names      = @($dns)
                not_before = ConvertTo-UtcString $c.NotBefore
                not_after  = ConvertTo-UtcString $c.NotAfter
                self_signed = $self
                template   = Limit-Text $tpl 80
                used_by    = @(if ($bind[$t]) { $bind[$t] })
            })
            if ($list.Count -ge 60) { break }
        }
    }
    return [ordered]@{ certs = $list.ToArray() }  # @() of an empty List fails inside a hashtable literal
}

# ---------------------------------------------------------------------------
# Browser updates (1.0.86): whether Chrome and Edge can update themselves here. Their updaters run from scheduled
# tasks (and services), and Group Policy or Intune can turn updates off or leave them to the user ("manual": only
# when someone opens About). Owner, 11 Dec: a PC whose Chrome only updated when About was opened. Read only; nothing
# is changed. The add-on decides what's worth saying, knowing whether Configuration Manager is here to do it instead.
$BrowserList = @(
    @{ name = 'Google Chrome'; app = '{8A69D345-D564-463C-AFF1-A69D9E530F96}'; policy = 'HKLM:\SOFTWARE\Policies\Google\Update'
       exe = @('Google\Chrome\Application\chrome.exe'); staged = 'new_chrome.exe'; process = 'chrome'
       tasks = @('GoogleUpdaterTaskSystem*', 'GoogleUpdateTaskMachine*'); services = @('GoogleUpdater*', 'gupdate', 'gupdatem') }
    @{ name = 'Microsoft Edge'; app = '{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}'; policy = 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate'
       exe = @('Microsoft\Edge\Application\msedge.exe'); staged = 'new_msedge.exe'; process = 'msedge'
       tasks = @('MicrosoftEdgeUpdateTaskMachine*'); services = @('edgeupdate', 'edgeupdatem') }
)

function Get-BrowserRegValue([string]$Path, [string]$Name) {
    try { $v = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name; return $v } catch { return $null }
}

function Get-FixSettings {
    # Settings some Windows fixes need besides the update itself (1.0.98, owner 14 Dec): read only, a fixed list.
    # Rollcall works out which apply to this computer and whether each is turned on.
    $r = 'HKLM:\SYSTEM\CurrentControlSet'
    $out = [ordered]@{}
    $read = [ordered]@{
        cert_padding = @('HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck')
        cert_padding_wow = @('HKLM:\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck')
        fso = @("$r\Control\Session Manager\Memory Management", 'FeatureSettingsOverride')
        fso_mask = @("$r\Control\Session Manager\Memory Management", 'FeatureSettingsOverrideMask')
        sb_on = @("$r\Control\SecureBoot\State", 'UEFISecureBootEnabled')
        sb_status = @("$r\Control\SecureBoot\Servicing", 'UEFICA2023Status')
        sb_error = @("$r\Control\SecureBoot\Servicing", 'UEFICA2023Error')
        sb_updates = @("$r\Control\SecureBoot", 'AvailableUpdates')
        spooler_privacy = @("$r\Control\Print", 'RpcAuthnLevelPrivacyEnabled')
        netlogon = @("$r\Services\Netlogon\Parameters", 'FullSecureChannelProtection')
        cert_binding = @("$r\Services\Kdc", 'StrongCertificateBindingEnforcement')
        pac_signature = @("$r\Services\Kdc", 'KrbtgtFullPacSignature')
        ldap_signing = @("$r\Services\NTDS\Parameters", 'LDAPServerIntegrity')
        ldap_binding = @("$r\Services\NTDS\Parameters", 'LdapEnforceChannelBinding')
    }
    foreach ($k in $read.Keys) {
        $v = Get-BrowserRegValue $read[$k][0] $read[$k][1]
        if ($null -ne $v) { $out[$k] = $(if ($v -is [int] -or $v -is [long]) { [int64]$v } else { Limit-Text ([string]$v) 60 }) }
    }
    $out.wow64 = [Environment]::Is64BitOperatingSystem
    return $out
}

function Get-BrowserFile([string[]]$Relative) {
    # The browser's program, from either Program Files
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | Select-Object -Unique) {
        foreach ($r in $Relative) {
            $p = Join-Path $root $r
            if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
        }
    }
    return $null
}

function Get-RdWebClient {
    # The Remote Desktop web client (1.139, owner 21 Dec): the packages the RDWebClientManagement module has
    # installed, which one IIS publishes to users (RDWeb/webclient) and for testing (RDWeb/webclient-test), and the
    # module's own version. Read from files only; the module isn't loaded. Nothing here when it isn't installed.
    $root = Join-Path $env:ProgramFiles 'RemoteDesktopWeb\Internal\Clients'
    if (-not (Test-Path -LiteralPath $root)) { return $null }
    $published = @{}
    $cfg = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $cfg) {
        try {
            [xml]$x = Get-Content -LiteralPath $cfg -Raw -ErrorAction Stop
            foreach ($app in @($x.SelectNodes('//application'))) {
                if ([string]$app.path -ne '/RDWeb' -and [string]$app.path -ne '/rdweb') { continue }
                foreach ($vd in @($app.SelectNodes('virtualDirectory'))) {
                    $kind = switch -Regex ([string]$vd.path) { '^/webclient$' { 'Production' } '^/webclient-test$' { 'Test' } default { $null } }
                    if ($kind) { $published[$kind] = [Environment]::ExpandEnvironmentVariables([string]$vd.physicalPath).Replace('/', '\').TrimEnd('\').ToLowerInvariant() }
                }
            }
        } catch { }
    }
    $packages = @()
    foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)) {
        $mf = Join-Path $d.FullName 'manifest.json'
        if (-not (Test-Path -LiteralPath $mf)) { continue }
        try { $m = Get-Content -LiteralPath $mf -Raw -ErrorAction Stop | ConvertFrom-Json } catch { continue }
        $v = [string]$m.version
        if (-not $v) { continue }
        $content = (Join-Path $d.FullName 'content').Replace('/', '\').TrimEnd('\').ToLowerInvariant()
        $as = @()
        foreach ($k in 'Production', 'Test') { if ($published[$k] -and $published[$k] -eq $content) { $as += $k } }
        $packages += [ordered]@{ version = $v.Substring(0, [Math]::Min(40, $v.Length)); published = $as }
    }
    $module = $null
    try {
        $mod = Get-Module -ListAvailable -Name RDWebClientManagement -ErrorAction Stop | Sort-Object Version -Descending | Select-Object -First 1
        if ($mod) { $module = [string]$mod.Version }
    } catch { }
    return [ordered]@{ packages = @($packages | Select-Object -First 20); module = $module;
                       production_set = [bool]$published['Production']; test_set = [bool]$published['Test'] }
}

function Get-BrowserUpdates {
    $out = New-Object System.Collections.Generic.List[object]
    $allTasks = $null
    foreach ($b in $BrowserList) {
        $exe = Get-BrowserFile $b.exe
        if (-not $exe) { continue }
        $ver = ''
        try { $ver = [string](Get-Item -LiteralPath $exe).VersionInfo.ProductVersion } catch { }
        $dir = Split-Path -Parent $exe
        # Downloaded but not in use yet: Chrome and Edge put it beside themselves and switch at their next start
        $staged = ''
        if (Test-Path -LiteralPath (Join-Path $dir $b.staged)) {
            try { $staged = [string](Get-Item -LiteralPath (Join-Path $dir $b.staged)).VersionInfo.ProductVersion } catch { }
            if (-not $staged) { $staged = '?' }   # there, but without a version we can read
        }
        $appPol = Get-BrowserRegValue $b.policy ('Update' + $b.app)
        $defPol = Get-BrowserRegValue $b.policy 'UpdateDefault'
        $policy = $null; $from = ''
        if ($null -ne $appPol) { $policy = [int]$appPol; $from = 'app' } elseif ($null -ne $defPol) { $policy = [int]$defPol; $from = 'default' }
        $periodRaw = Get-BrowserRegValue $b.policy 'AutoUpdateCheckPeriodMinutes'
        $period = $null; if ($null -ne $periodRaw) { $period = [int]$periodRaw }
        if ($null -eq $allTasks) {
            $allTasks = @()
            try { $allTasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\Windows\*' }) } catch { }
        }
        $tasks = New-Object System.Collections.Generic.List[object]
        foreach ($t in $allTasks) {
            $hit = $false
            foreach ($pat in $b.tasks) { if ([string]$t.TaskName -like $pat) { $hit = $true } }
            if (-not $hit -or $tasks.Count -ge 6) { continue }
            $info = $null
            try { $info = Get-ScheduledTaskInfo -InputObject $t -ErrorAction Stop } catch { }
            $tasks.Add([ordered]@{
                name     = Limit-Text ([string]$t.TaskName) 120
                state    = [string]$t.State
                last_run = if ($info -and $info.LastRunTime -and ([DateTime]$info.LastRunTime).Year -gt 2000) { ConvertTo-UtcString $info.LastRunTime } else { $null }
                result   = if ($info -and $null -ne $info.LastTaskResult) { [int64][uint32]$info.LastTaskResult } else { $null }
            })
        }
        $svcs = New-Object System.Collections.Generic.List[object]
        foreach ($pat in $b.services) {
            foreach ($sv in @(Get-Service -Name $pat -ErrorAction SilentlyContinue)) {
                if ($svcs.Count -ge 6) { break }
                $start = ''
                try { $start = [string]$sv.StartType } catch { }
                $svcs.Add([ordered]@{ name = Limit-Text ([string]$sv.Name) 80; start = $start })
            }
        }
        $running = $false
        try { $running = [bool](@(Get-Process -Name $b.process -ErrorAction SilentlyContinue).Count) } catch { }
        $out.Add([ordered]@{
            name = $b.name; version = $ver; staged = $staged; running = $running
            policy = $policy; policy_from = $from; check_minutes = $period
            tasks = $tasks.ToArray(); services = $svcs.ToArray()
        })
    }
    return $out.ToArray()
}

# ---------------------------------------------------------------------------
# Compromise check (1.0.89; owner, 11 Dec): the ways an intruder stays in, and protections switched off, listed so
# Rollcall can compare them with this device's own normal. Read only: nothing is changed. Every 15 minutes, and only
# sent when something in the list changed. Command lines are cut to 300 characters; no file contents are read.
$IocAccessTools = @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')

function Get-ExePath([string]$Command) {
    # The program a command line runs: quoted, or up to the first .exe
    $c = [Environment]::ExpandEnvironmentVariables(([string]$Command).Trim())
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|dll|scr))\b') { return $Matches[1] }
    return ($c -split '\s+')[0]
}

function Resolve-IocFile([string]$Command) {
    # The program file a command line runs, if it's there
    $p = Get-ExePath $Command
    if (-not $p) { return $null }
    if ($p -notmatch '\\') {
        $w = Join-Path $env:SystemRoot "System32\$p"
        if (Test-Path -LiteralPath $w) { $p = $w }
    }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
    return Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
}

function Get-IocHash($File, $Cache, [ref]$Budget) {
    # 1.0.94: a program's SHA-256, for Rollcall to match with known-bad file lists. Remembered by path, size and time,
    # so each file is read once; up to 64 MB, and only so many new ones a run.
    if (-not $File -or $File.Length -gt 64MB) { return $null }
    $k = "$($File.FullName)|$($File.Length)|$($File.LastWriteTimeUtc.Ticks)"
    if ($Cache.ContainsKey($k)) { return [string]$Cache[$k] }
    if ($Budget.Value -le 0) { return $null }
    $Budget.Value--
    # .NET's own SHA-256 (Get-FileHash is a module command that isn't always loaded), sharing the file with whoever has it open
    $fs = $null; $sha = $null
    try {
        $fs = New-Object IO.FileStream($File.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $sha = [Security.Cryptography.SHA256]::Create()
        $h = (([BitConverter]::ToString($sha.ComputeHash($fs))) -replace '-', '').ToLower()
        $Cache[$k] = $h
        return $h
    } catch { return $null } finally { if ($fs) { $fs.Dispose() }; if ($sha) { $sha.Dispose() } }
}

function Get-IocSigner([string]$Path, $Cache) {
    # Who signed a program: its certificate's name, '' if not signed (or the signature is bad), $null if it isn't
    # there. Remembered by path, size and time, so each file is checked once.
    $p = Get-ExePath $Path
    if (-not $p) { return $null }
    if ($p -notmatch '\\') {
        $w = Join-Path $env:SystemRoot "System32\$p"
        if (Test-Path -LiteralPath $w) { $p = $w }
    }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
    $f = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
    if (-not $f) { return $null }
    $k = "$($f.FullName)|$($f.Length)|$($f.LastWriteTimeUtc.Ticks)"
    if ($Cache.ContainsKey($k)) { return [string]$Cache[$k] }
    # Only a definite answer is kept: a signer's name, or '' for not signed or a broken signature. Anything else
    # (the check couldn't be done) is $null, unknown, and never counts against the program.
    $who = $null
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop
        $st = [string]$s.Status
        if ($st -eq 'Valid' -and $s.SignerCertificate) { $who = [string]$s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
        elseif ($st -eq 'NotSigned' -or $st -eq 'HashMismatch') { $who = '' }
    } catch { }
    if ($null -ne $who) { $Cache[$k] = $who }
    return $who
}

function Get-IocReport {
    $sigPath = Join-Path $DataPath 'ioc-signers.json'
    $cache = @{}
    try { $raw = Get-Content -LiteralPath $sigPath -Raw | ConvertFrom-Json; foreach ($p in $raw.PSObject.Properties) { $cache[$p.Name] = [string]$p.Value } } catch { }
    $hashPath = Join-Path $DataPath 'ioc-hashes.json'
    $hashes = @{}
    try { $raw = Get-Content -LiteralPath $hashPath -Raw | ConvertFrom-Json; foreach ($p in $raw.PSObject.Properties) { $hashes[$p.Name] = [string]$p.Value } } catch { }
    $budget = 400
    $items = New-Object System.Collections.Generic.List[object]
    $add = {
        param([string]$Kind, [string]$Name, [string]$Cmd, [string]$Extra)
        if ($items.Count -ge 3000) { return }
        $e = [ordered]@{ k = $Kind; n = Limit-Text $Name 200; c = Limit-Text $Cmd 300 }
        if ($Extra) { $e.x = Limit-Text $Extra 120 }
        if ($Cmd -and $Kind -ne 'defexcl') { $sg = Get-IocSigner $Cmd $cache; if ($null -ne $sg) { $e.s = Limit-Text $sg 80 } }
        $file = $null
        if ($Kind -eq 'startup') { $file = Get-Item -LiteralPath $Name -ErrorAction SilentlyContinue } elseif ($Cmd -and $Kind -ne 'defexcl') { $file = Resolve-IocFile $Cmd }
        if ($file) { $h = Get-IocHash $file $hashes ([ref]$budget); if ($h) { $e.h = $h; $e.p = Limit-Text $file.FullName 260 } }
        $items.Add($e)
    }
    try {
        # Services: what each runs, and as whom
        foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)) {
            & $add 'service' ([string]$s.Name) ([string]$s.PathName) ("$($s.StartMode) as $($s.StartName)")
        }
    } catch { Add-CollectorError 'compromise check' $_ }
    try {
        # Scheduled tasks: every folder (intruders like \Microsoft\Windows\ too), what each runs
        foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            $acts = @($t.Actions | Where-Object { $_.Execute } | ForEach-Object { (([string]$_.Execute) + ' ' + ([string]$_.Arguments)).Trim() })
            if (-not $acts.Count) { continue }
            & $add 'task' ("$($t.TaskPath)$($t.TaskName)") ($acts -join ' & ') ([string]$t.Principal.UserId)
        }
    } catch { Add-CollectorError 'compromise check' $_ }
    # Run keys, for the computer and for each user whose profile is loaded
    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    foreach ($sid in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $runKeys += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runKeys += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($rk in $runKeys) {
        $props = $null
        try { $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop } catch { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            & $add 'run' ((($rk -replace '^Registry::HKEY_USERS\\(S-1-5-21-[\d-]+)', 'HKU\$1') -replace '^HKLM:\\', 'HKLM\') + '\' + $p.Name) ([string]$p.Value) ''
        }
    }
    try {
        # Startup folders: everyone's, and each profile's
        $folders = @([Environment]::GetFolderPath('CommonStartup'))
        foreach ($prof in @(Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue)) {
            $folders += Join-Path $prof.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        }
        foreach ($fd in $folders) {
            foreach ($f in @(Get-ChildItem -LiteralPath $fd -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
                & $add 'startup' $f.FullName '' ([string]$f.Length)
            }
        }
        try {
        } catch { Add-CollectorError 'compromise check' $_ }
    # WMI event subscriptions: a favourite way to hide something that runs
        foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
            foreach ($c in @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction SilentlyContinue)) {
                $what = if ($cls -eq 'CommandLineEventConsumer') { [string]$c.CommandLineTemplate } else { "script: " + (Limit-Text ([string]$c.ScriptText) 200) }
                & $add 'wmi' ([string]$c.Name) $what $cls
            }
        }
    } catch { Add-CollectorError 'compromise check' $_ }
    try {
        # Debuggers attached to programs (Image File Execution Options), and SilentProcessExit monitors
        foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
            foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
                $d = Get-BrowserRegValue $k.PSPath 'Debugger'
                if ($d) { & $add 'ifeo' $k.PSChildName ([string]$d) '' }
            }
        }
        foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue)) {
            $m = Get-BrowserRegValue $k.PSPath 'MonitorProcess'
            if ($m) { & $add 'ifeo' "$($k.PSChildName) (on exit)" ([string]$m) '' }
        }
    } catch { Add-CollectorError 'compromise check' $_ }
    $out = [ordered]@{ items = $items.ToArray() }
    # Accessibility tools at the sign-in screen: each should be Windows' own program, signed by Microsoft
    try {
        $acc = New-Object System.Collections.Generic.List[object]
        foreach ($n in $IocAccessTools) {
            $p = Join-Path $env:SystemRoot "System32\$n"
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $orig = ''; try { $orig = [string](Get-Item -LiteralPath $p).VersionInfo.OriginalFilename } catch { }
            $sg = Get-IocSigner $p $cache
            $acc.Add([ordered]@{ n = $n; signer = $sg; orig = Limit-Text $orig 60 })
        }
    } catch { Add-CollectorError 'compromise check' $_ }
    $out.access = $acc.ToArray()
    # Settings an intruder changes
    $out.wdigest = Get-BrowserRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    $out.rdp = $(if ((Get-BrowserRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0) { $true } else { $false })
    $fw = New-Object System.Collections.Generic.List[object]
    try { foreach ($p in @(Get-NetFirewallProfile -ErrorAction Stop)) { $fw.Add([ordered]@{ n = [string]$p.Name; on = [bool]($p.Enabled -eq $true -or [string]$p.Enabled -eq 'True') }) } } catch { }
    $out.firewall = $fw.ToArray()
    $def = $null
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        $pref = Get-MpPreference -ErrorAction Stop
        $gpo = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
        $ex = New-Object System.Collections.Generic.List[object]
        foreach ($pair in @(@('path', 'ExclusionPath', 'Paths'), @('process', 'ExclusionProcess', 'Processes'), @('extension', 'ExclusionExtension', 'Extensions'))) {
            $pol = @()
            try { $pol = @((Get-Item -LiteralPath "$gpo\$($pair[2])" -ErrorAction Stop).Property) } catch { }
            foreach ($v in @($pref.($pair[1]) | Where-Object { $_ })) {
                if ($ex.Count -ge 300) { break }
                $ex.Add([ordered]@{ t = $pair[0]; v = Limit-Text ([string]$v) 200; gpo = [bool]($pol -contains [string]$v) })
            }
        }
        $def = [ordered]@{ realtime = [bool]$st.RealTimeProtectionEnabled; tamper = $(if ($null -ne $st.IsTamperProtected) { [bool]$st.IsTamperProtected } else { $null })
            exclusions = $ex.ToArray() }
    } catch { }
    $out.defender = $def
    $users = New-Object System.Collections.Generic.List[object]
    try { foreach ($u in @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled -and $_.Name.EndsWith('$') })) { $users.Add([string]$u.Name) } } catch { }
    $out.hidden_users = $users.ToArray()
    try { Set-Content -LiteralPath $sigPath -Value (ConvertTo-Json -InputObject $cache -Compress) -Encoding UTF8 } catch { }
    try {
        # Only the files still in use are remembered, so the list doesn't grow for ever
        $inUse = @{}; foreach ($i in $items) { if ($i.p) { $inUse[[string]$i.p] = $true } }
        $keep = @{}; foreach ($k in $hashes.Keys) { if ($inUse.ContainsKey(($k -split '\|')[0])) { $keep[$k] = $hashes[$k] } }
        Set-Content -LiteralPath $hashPath -Value (ConvertTo-Json -InputObject $keep -Compress) -Encoding UTF8
    } catch { }
    return $out
}

# Web files (1.0.90, compromise check stage 2): web shells. Every 6 hours the agent walks each IIS site's and virtual
# directory's folder (Exchange's OWA and ECP among them) for script pages, and keeps its own list of them. It sends
# what's new or changed since its last look, and any page that matches a web shell rule, read here on the server:
# only the file's name, size, time and the rule's name leave it, never what's in it. Many changes at once in one
# folder (an Exchange CU, a WordPress or plugin update) are sent as one line, not one per file, unless a page in
# them matches a rule or is PHP in an uploads folder.
$WebExt = '\.(aspx|ashx|asmx|asp|php|phtml|jsp|jspx|cshtml)$'
# The web shell rules come from Rollcall, signed, in the reply to a report (Get-IocRules): written out here, their
# own words made antivirus block this script (owner, 11 Dec: 1.0.91 "contains malicious content").

function Get-WebRoots {
    # Each IIS site's and virtual directory's local folder, without folders inside another one already listed
    $xml = Invoke-AppCmd @('list', 'vdir', '/xml')
    if (-not $xml) { return @() }
    $roots = @()
    foreach ($v in @(([xml]$xml).appcmd.VDIR | Where-Object { $_ })) {
        $p = [Environment]::ExpandEnvironmentVariables([string]$v.physicalPath).TrimEnd('\')
        if (-not $p -or $p.StartsWith('\\') -or -not (Test-Path -LiteralPath $p -PathType Container)) { continue }
        $roots += [pscustomobject]@{ path = $p; site = ((([string]$v.'VDIR.NAME') -split '/')[0]) }
    }
    $roots = @($roots | Sort-Object { $_.path.Length })
    $keep = @()
    foreach ($r in $roots) {
        if (@($keep | Where-Object { $r.path.StartsWith($_.path + '\', [StringComparison]::OrdinalIgnoreCase) -or $r.path -eq $_.path }).Count) { continue }
        $keep += $r
    }
    return $keep
}

function Test-WebFile([string]$Path, $Rules) {
    # The rules a page matches (names only). PHP in an uploads folder counts whatever it holds.
    $hit = @()
    if ($Path -match '(?i)\\wp-content\\uploads\\.*\.(php|phtml)$') { $hit += 'php_in_uploads' }
    try {
        $f = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($f.Length -le 1MB) {
            $text = [IO.File]::ReadAllText($Path)
            foreach ($k in $Rules.Keys) { if ($text -match $Rules[$k]) { $hit += $k } }
        }
    } catch { }
    return $hit
}

function Get-WebFilesReport([string[]]$Roots = $null, [int]$Budget = 240, $RuleSet = $null, [string]$RulesV = '') {
    # Without Rollcall's rules yet, pages are listed but not read; new rules mean every page is read again
    $idxPath = Join-Path $DataPath 'web-index.json'
    $old = @{}
    $first = -not (Test-Path -LiteralPath $idxPath)
    if (-not $first) { try { $raw = Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json; foreach ($p in $raw.PSObject.Properties) { $old[$p.Name] = [string]$p.Value } } catch { $first = $true } }
    $canRead = [bool]($RuleSet -and $RuleSet.Count)
    $reread = $canRead -and ([string]$old['|rules'] -ne $RulesV)
    $old.Remove('|rules')
    $rootList = if ($Roots) { @($Roots | ForEach-Object { [pscustomobject]@{ path = $_; site = '' } }) } else { @(Get-WebRoots) }
    $new = @{}
    $events = New-Object System.Collections.Generic.List[object]
    $byRoot = @{}
    $end = (Get-Date).AddSeconds($Budget)
    $files = 0; $unchecked = 0
    foreach ($r in $rootList) {
        $list = @()
        try { $list = @(Get-ChildItem -LiteralPath $r.path -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $WebExt } | Select-Object -First 60000) } catch { }
        foreach ($f in $list) {
            $files++
            $sig = "$($f.Length)|$([int64](($f.LastWriteTimeUtc - [DateTime]'1970-01-01').TotalSeconds))"
            $prev = $old[$f.FullName]
            $rules = '?'
            if ($prev -and $prev.StartsWith("$sig|") -and -not $reread) { $rules = $prev.Substring($sig.Length + 1) }
            if ($rules -eq '?') {
                if ($canRead -and (Get-Date) -lt $end) { $rules = (@(Test-WebFile $f.FullName $RuleSet) -join ',') } else { $unchecked++ }
            }
            $new[$f.FullName] = "$sig|$rules"
            $what = if (-not $prev) { 'new' } elseif (-not $prev.StartsWith("$sig|")) { 'changed' } else { '' }
            $matched = $rules -and $rules -ne '?'
            $wasMatched = $prev -and ($prev -split '\|', 3)[2] -and ($prev -split '\|', 3)[2] -ne '?'
            if ($matched -and (-not $wasMatched -or $what)) { $what = $(if ($what) { $what } else { 'match' }) }
            elseif ($first -or -not $what) { continue }
            $e = [ordered]@{ p = Limit-Text $f.FullName 260; z = [int64]$f.Length; t = ConvertTo-UtcString $f.LastWriteTimeUtc; ev = $what; site = Limit-Text ([string]$r.site) 80 }
            if ($matched) { $e.r = @($rules -split ',' | Where-Object { $_ }) }
            if (-not $byRoot.ContainsKey($r.path)) { $byRoot[$r.path] = New-Object System.Collections.Generic.List[object] }
            $byRoot[$r.path].Add($e)
        }
    }
    foreach ($k in $byRoot.Keys) {
        $l = $byRoot[$k]
        $loud = @($l | Where-Object { $_.r })
        if ($l.Count -gt 20) {
            # An update: one line for the folder, and only the pages that match a rule one by one
            $events.Add([ordered]@{ p = Limit-Text $k 260; ev = 'bulk'; n = $l.Count; site = $l[0].site })
            foreach ($e in $loud) { $events.Add($e) }
        } else { foreach ($e in $l) { $events.Add($e) } }
    }
    if ($canRead) { $new['|rules'] = $RulesV }
    try { Set-Content -LiteralPath $idxPath -Value (ConvertTo-Json -InputObject $new -Compress) -Encoding UTF8 } catch { }
    # Kept until a report gets through, so a page found while Rollcall can't be reached isn't lost
    $pendPath = Join-Path $DataPath 'web-pending.json'
    $all = New-Object System.Collections.Generic.List[object]
    if (Test-Path -LiteralPath $pendPath) { try { foreach ($e in @((Get-Content -LiteralPath $pendPath -Raw | ConvertFrom-Json))) { if ($e -and $e.ev) { $all.Add($e) } } } catch { } }
    foreach ($e in $events) { $all.Add($e) }
    $events = @($all.ToArray() | Select-Object -Last 200)
    try { Set-Content -LiteralPath $pendPath -Value (ConvertTo-Json -InputObject @($events) -Depth 4 -Compress) -Encoding UTF8 } catch { }
    return [ordered]@{ roots = @($rootList | ForEach-Object { Limit-Text $_.path 200 }); files = $files; unchecked = $unchecked; first = $first
        events = @($events) }
}

# Requests to flagged web pages (1.0.94): for each page that matches a web shell rule, the site's IIS logs from the
# last week are read for requests to it (Exchange's OWA and ECP are IIS sites too): how many, from which addresses,
# how many sent something (POST), and when. Only those counts and addresses leave the server.
function Get-WebHits([int]$Budget = 45) {
    $idxPath = Join-Path $DataPath 'web-index.json'
    if (-not (Test-Path -LiteralPath $idxPath)) { return @() }
    $flagged = @()
    try {
        $raw = Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json
        foreach ($p in $raw.PSObject.Properties) {
            if ($p.Name -eq '|rules') { continue }
            $rules = ([string]$p.Value -split '\|', 3)[2]
            if ($rules -and $rules -ne '?') { $flagged += $p.Name }
        }
    } catch { return @() }
    if (-not $flagged.Count) { return @() }
    $xml = Invoke-AppCmd @('list', 'vdir', '/xml')
    $sx = Invoke-AppCmd @('list', 'site', '/config', '/xml')
    if (-not $xml -or -not $sx) { return @() }
    $logDir = @{}
    foreach ($site in @(([xml]$sx).appcmd.SITE | Where-Object { $_ })) {
        $d = [string]$site.site.logFile.directory
        if (-not $d) { $d = '%SystemDrive%\inetpub\logs\LogFiles' }
        $logDir[[string]$site.'SITE.NAME'] = Join-Path ([Environment]::ExpandEnvironmentVariables($d)) ("W3SVC" + [string]$site.'SITE.ID')
    }
    $vdirs = @()
    foreach ($v in @(([xml]$xml).appcmd.VDIR | Where-Object { $_ })) {
        $phys = [Environment]::ExpandEnvironmentVariables([string]$v.physicalPath).TrimEnd('\')
        $name = [string]$v.'VDIR.NAME'
        $site = ($name -split '/')[0]
        $url = '/' + (($name.Substring($site.Length)).Trim('/'))
        if ($phys) { $vdirs += [pscustomobject]@{ phys = $phys; site = $site; url = $url.TrimEnd('/') } }
    }
    $vdirs = @($vdirs | Sort-Object { $_.phys.Length } -Descending)
    $want = @{}
    foreach ($f in ($flagged | Select-Object -First 20)) {
        $v = $vdirs | Where-Object { $f.StartsWith($_.phys + '\', [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
        if (-not $v -or -not $logDir.ContainsKey($v.site)) { continue }
        $url = $v.url + '/' + ($f.Substring($v.phys.Length + 1) -replace '\\', '/')
        $want[$f] = [ordered]@{ p = Limit-Text $f 260; url = Limit-Text $url 300; site = $v.site; n = 0; post = 0; ips = @{}; first = $null; last = $null }
    }
    if (-not $want.Count) { return @() }
    $end = (Get-Date).AddSeconds($Budget)
    foreach ($site in @($want.Values | ForEach-Object { $_.site } | Sort-Object -Unique)) {
        $mine = @($want.Values | Where-Object { $_.site -eq $site })
        $logs = @(Get-ChildItem -LiteralPath $logDir[$site] -Filter '*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-7) } | Sort-Object LastWriteTime -Descending | Select-Object -First 8)
        foreach ($lf in $logs) {
            if ((Get-Date) -gt $end) { break }
            $cols = @{}
            try {
                foreach ($line in [IO.File]::ReadLines($lf.FullName)) {
                    if ($line.StartsWith('#Fields:')) { $i = 0; $cols = @{}; foreach ($c in ($line.Substring(8).Trim() -split ' ')) { $cols[$c] = $i; $i++ }; continue }
                    if ($line.StartsWith('#') -or -not $cols.ContainsKey('cs-uri-stem')) { continue }
                    foreach ($w in $mine) {
                        if ($line.IndexOf($w.url, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                        $parts = $line -split ' '
                        if ($parts[$cols['cs-uri-stem']] -ne $w.url -and -not $parts[$cols['cs-uri-stem']].Equals($w.url, [StringComparison]::OrdinalIgnoreCase)) { continue }
                        $w.n++
                        if ($cols.ContainsKey('cs-method') -and $parts[$cols['cs-method']] -eq 'POST') { $w.post++ }
                        if ($cols.ContainsKey('c-ip') -and $w.ips.Count -lt 50) { $w.ips[$parts[$cols['c-ip']]] = $true }
                        if ($cols.ContainsKey('date') -and $cols.ContainsKey('time')) {
                            $t = "$($parts[$cols['date']])T$($parts[$cols['time']])Z"
                            if (-not $w.first -or $t -lt $w.first) { $w.first = $t }
                            if (-not $w.last -or $t -gt $w.last) { $w.last = $t }
                        }
                    }
                    if ((Get-Date) -gt $end) { break }
                }
            } catch { }
        }
    }
    return @($want.Values | ForEach-Object { [ordered]@{ p = $_.p; url = $_.url; n = $_.n; post = $_.post; ips = @($_.ips.Keys | Select-Object -First 10); first = $_.first; last = $_.last } })
}

# Suspicious PowerShell (1.0.91, compromise check stage 3): PowerShell writes script blocks to its Operational log
# (event 4104): all of them where script block logging is on, and ones it finds suspicious anyway. They're matched
# here against a short list of known tricks, and only which rule, when and how often leave the device, never the
# script itself (4104 is never forwarded as an event either). The agent's own scripts are skipped.
# The rules come from Rollcall, signed (Get-IocRules), for the same reason as the web shell rules.

function Get-IocRules($State, [string]$Kind) {
    # Rollcall's rules (web shells, PowerShell): kept Base64 as signed, read into memory only when used
    $out = [ordered]@{}
    if (-not $State.ioc_rules) { return $out }
    try {
        $doc = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$State.ioc_rules)) | ConvertFrom-Json
        foreach ($p in @($doc.$Kind.PSObject.Properties)) { $out[$p.Name] = [string]$p.Value }
    } catch { }
    return $out
}

function Get-PsRuleHits($State, $Rules = $null) {
    if ($null -eq $Rules) { $Rules = Get-IocRules $State 'ps' }
    if (-not $Rules.Count) { return @() }
    $since = [int64]$State.ps_at
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($since -le 0 -or $since -gt $now) { $since = $now - 86400 }  # the first look goes back a day
    $start = ([DateTime]'1970-01-01').AddSeconds($since).ToLocalTime()
    $events = @()
    try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $start } -MaxEvents 2000 -ErrorAction Stop) } catch { }
    $State.ps_next = $now  # becomes ps_at once the report gets through, so nothing is lost while Rollcall can't be reached
    $mine = @($DataPath, $PSCommandPath) | Where-Object { $_ }
    $hits = @{}
    foreach ($e in $events) {
        $text = ''; $path = ''
        try { $text = [string]$e.Properties[2].Value; $path = [string]$e.Properties[4].Value } catch { }
        if (-not $text) { continue }
        if ($path -and @($mine | Where-Object { $path.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
        foreach ($k in $Rules.Keys) {
            if ($text -notmatch $Rules[$k]) { continue }
            $id = "$k|$path"
            if (-not $hits.ContainsKey($id)) { $hits[$id] = [ordered]@{ r = $k; p = Limit-Text $path 200; n = 0; t = $null } }
            $hits[$id].n++
            $t = ConvertTo-UtcString $e.TimeCreated
            if (-not $hits[$id].t -or $t -gt $hits[$id].t) { $hits[$id].t = $t }
        }
    }
    return @($hits.Values | Select-Object -First 50)
}

function Get-TaskReport {
    # Scheduled tasks outside \Microsoft\ (yours, and other vendors'): when each last ran, its result and
    # when it's next due. The server decides which ones alert.
    $kinds = @{ MSFT_TaskDailyTrigger = 'daily'; MSFT_TaskWeeklyTrigger = 'weekly'; MSFT_TaskMonthlyTrigger = 'monthly'
        MSFT_TaskMonthlyDOWTrigger = 'monthly'; MSFT_TaskTimeTrigger = 'time'; MSFT_TaskBootTrigger = 'startup'; MSFT_TaskLogonTrigger = 'logon'
        MSFT_TaskEventTrigger = 'event'; MSFT_TaskIdleTrigger = 'idle'; MSFT_TaskSessionStateChangeTrigger = 'session'; MSFT_TaskRegistrationTrigger = 'registration' }
    $all = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($t in $all) {
        if ($list.Count -ge 80) { break }
        $info = $null
        try { $info = Get-ScheduledTaskInfo -InputObject $t -ErrorAction Stop } catch { }
        $last = if ($info -and $info.LastRunTime -and ([DateTime]$info.LastRunTime).Year -gt 2000) { ConvertTo-UtcString $info.LastRunTime } else { $null }
        $next = if ($info -and $info.NextRunTime -and ([DateTime]$info.NextRunTime).Year -gt 2000) { ConvertTo-UtcString $info.NextRunTime } else { $null }
        $trig = @(@($t.Triggers) | Where-Object { $_ -and $_.Enabled -ne $false } | ForEach-Object {
            $k = $kinds[[string]$_.CimClass.CimClassName]; if ($k) { $k } else { 'other' } } | Select-Object -Unique)
        $user = ''
        try { $user = [string]$t.Principal.UserId; if (-not $user) { $user = [string]$t.Principal.GroupId } } catch { }
        $action = ''
        try { $a = @($t.Actions)[0]; if ($a.Execute) { $action = (Split-Path -Leaf ([string]$a.Execute).Trim('"')) } } catch { }
        $list.Add([ordered]@{
            name     = Limit-Text ([string]$t.TaskName) 120
            path     = Limit-Text ([string]$t.TaskPath) 120
            state    = [string]$t.State
            last_run = $last
            result   = if ($info -and $null -ne $info.LastTaskResult) { [int64][uint32]$info.LastTaskResult } else { $null }
            next_run = $next
            missed   = if ($info -and $null -ne $info.NumberOfMissedRuns) { [int]$info.NumberOfMissedRuns } else { $null }
            triggers = @($trig)
            run_as   = Limit-Text $user 80
            action   = Limit-Text $action 80
            author   = Limit-Text ([string]$t.Author) 80
        })
    }
    return [ordered]@{ tasks = $list.ToArray(); total = $all.Count }
}

function Invoke-SqlQuery([string]$Instance, [string]$Query, [int]$Timeout = 15) {
    # One query against a local SQL Server instance as this computer's account (SYSTEM). Rows as ordered hashtables.
    $cn = [System.Data.SqlClient.SqlConnection]::new("Server=$Instance;Database=master;Integrated Security=SSPI;Connect Timeout=5;Application Name=Rollcall agent")
    try {
        $cn.Open()
        $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = $Timeout
        $rd = $cmd.ExecuteReader()
        $rows = New-Object System.Collections.Generic.List[object]
        while ($rd.Read()) {
            $h = [ordered]@{}
            for ($i = 0; $i -lt $rd.FieldCount; $i++) { $v = $rd.GetValue($i); $h[$rd.GetName($i)] = if ($v -is [DBNull]) { $null } else { $v } }
            $rows.Add($h)
        }
        $rd.Close()
        return $rows.ToArray()  # callers wrap this in @(), so one row or none still makes a list
    } finally { $cn.Dispose() }
}

function Get-SqlReport($AllServices) {
    # Each running SQL Server instance: databases and their state, backups, log use and SQL Agent jobs.
    # Each part is tried on its own, so a missing permission only loses that part (and says so).
    $names = @($AllServices | Where-Object { $_.State -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*') } | ForEach-Object { $_.Name } | Sort-Object | Select-Object -First 8)
    if (-not $names.Count) { return $null }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($svc in $names) {
        $inst = if ($svc -eq 'MSSQLSERVER') { '.' } else { '.\' + $svc.Substring(6) }
        $label = if ($svc -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { $svc.Substring(6) }
        # Windows Internal Database (WSUS, AD FS, RD Connection Broker, IPAM) only listens on a local pipe
        $internal = $label -like 'MICROSOFT##*'
        if ($label -eq 'MICROSOFT##WID') { $inst = 'np:\\.\pipe\MICROSOFT##WID\tsql\query' }
        elseif ($label -eq 'MICROSOFT##SSEE') { $inst = 'np:\\.\pipe\MSSQL$MICROSOFT##SSEE\sql\query' }
        $i = [ordered]@{ instance = $label; internal = $internal; denied = @(); errors = @() }
        $fail = { param($part, $err) $m = Limit-Text ([string]$err.Exception.InnerException.Message + [string]$(if (-not $err.Exception.InnerException) { $err.Exception.Message })) 200
            if ($m -match 'permission|denied|not able to access|Login failed') { $i.denied += $part } else { $i.errors += "${part}: $m" } }
        try {
            $v = @(Invoke-SqlQuery $inst "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(40)) AS version, CAST(SERVERPROPERTY('Edition') AS nvarchar(80)) AS edition, CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(20)) AS level, SUSER_SNAME() AS login")[0]
            $i.version = [string]$v.version; $i.edition = [string]$v.edition; $i.level = [string]$v.level; $i.login = [string]$v.login
        } catch {
            $m = Limit-Text ([string]$_.Exception.Message) 200
            $i.connect_error = $m
            $out.Add($i); continue
        }
        try {
            $i.databases = @(Invoke-SqlQuery $inst @"
SELECT name, state_desc AS state, recovery_model_desc AS recovery, is_read_only AS read_only, log_reuse_wait_desc AS log_wait,
       create_date AS created, CASE WHEN source_database_id IS NULL THEN 0 ELSE 1 END AS snapshot, database_id AS id
FROM sys.databases WHERE name <> 'tempdb' ORDER BY name
"@ | Select-Object -First 100 | ForEach-Object { [ordered]@{ name = [string]$_.name; state = [string]$_.state; recovery = [string]$_.recovery
                read_only = [bool]$_.read_only; log_wait = [string]$_.log_wait; created = ConvertTo-UtcString $_.created; snapshot = [bool]$_.snapshot; system = ([int]$_.id -le 4) } })
        } catch { & $fail 'databases' $_ }
        try {
            $ag = @(Invoke-SqlQuery $inst "SELECT d.name, sys.fn_hadr_backup_is_preferred_replica(d.name) AS preferred FROM sys.databases d WHERE d.replica_id IS NOT NULL")
            foreach ($r in $ag) { foreach ($d in @($i.databases)) { if ($d.name -eq $r.name) { $d.ag = $true; $d.ag_preferred = [bool]$r.preferred } } }
        } catch { }  # before SQL Server 2012, or no availability groups
        try {
            $bk = @(Invoke-SqlQuery $inst @"
SELECT database_name AS db, type, MAX(backup_finish_date) AS finished FROM msdb.dbo.backupset
WHERE type IN ('D', 'I', 'L') AND backup_finish_date > DATEADD(day, -35, GETDATE()) GROUP BY database_name, type
"@)
            foreach ($d in @($i.databases)) {
                foreach ($r in $bk | Where-Object { $_.db -eq $d.name }) {
                    $k = @{ D = 'last_full'; I = 'last_diff'; L = 'last_log' }[[string]$r.type]
                    if ($k) { $d[$k] = ConvertTo-UtcString $r.finished }  # SQL Server's times are this computer's local time
                }
            }
            $i.backups_read = $true
        } catch { & $fail 'backups' $_ }
        try {
            $ls = @(Invoke-SqlQuery $inst 'DBCC SQLPERF(LOGSPACE) WITH NO_INFOMSGS')
            foreach ($d in @($i.databases)) {
                $r = $ls | Where-Object { $_['Database Name'] -eq $d.name } | Select-Object -First 1
                if ($r) { $d.log_mb = [math]::Round([double]$r['Log Size (MB)'], 1); $d.log_used_pct = [math]::Round([double]$r['Log Space Used (%)'], 1) }
            }
        } catch { & $fail 'log space' $_ }
        if ($i.edition -notlike 'Express*' -and -not $internal) {  # no SQL Agent in Express or WID
            try {
                $i.jobs = @(Invoke-SqlQuery $inst @"
SELECT j.name, j.enabled, h.run_status, h.run_date, h.run_time, LEFT(h.message, 300) AS message
FROM msdb.dbo.sysjobs j
OUTER APPLY (SELECT TOP 1 run_status, run_date, run_time, message FROM msdb.dbo.sysjobhistory WHERE job_id = j.job_id AND step_id = 0 ORDER BY instance_id DESC) h
ORDER BY j.name
"@ | Select-Object -First 60 | ForEach-Object {
                    $when = $null
                    if ($_.run_date) { try { $when = ConvertTo-UtcString ([datetime]::ParseExact(('{0:D8}{1:D6}' -f [int]$_.run_date, [int]$_.run_time), 'yyyyMMddHHmmss', $null)) } catch { } }
                    [ordered]@{ name = Limit-Text ([string]$_.name) 120; enabled = [bool]$_.enabled; outcome = @{ 0 = 'failed'; 1 = 'succeeded'; 2 = 'retry'; 3 = 'cancelled'; 4 = 'running' }[[int]$(if ($null -ne $_.run_status) { $_.run_status } else { -1 })]
                        last_run = $when; message = Limit-Text ([string]$_.message) 300 } })
            } catch { & $fail 'jobs' $_ }
        }
        $out.Add($i)
    }
    return [ordered]@{ instances = $out.ToArray() }
}

function Get-LogEvents([string]$Log, [string]$Provider, [int[]]$Ids, [DateTime]$Since, [int]$Max = 200) {
    $f = @{ LogName = $Log; StartTime = $Since }
    if ($Provider) { $f.ProviderName = $Provider }
    if ($Ids) { $f.Id = $Ids }
    try { @(Get-WinEvent -FilterHashtable $f -MaxEvents $Max -ErrorAction Stop) }
    catch {
        # "No events found" is an error in Get-WinEvent; its message is in the system's language, so go by its ID
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -match 'No events were found|specified query') { @() } else { throw }
    }
}

function Get-GroupPolicyStatus {
    # Group Policy's own results in the System log over the last 24 hours: when it last applied, and failures since.
    $ok = 1500, 1501, 1502, 1503
    $ev = @(Get-LogEvents 'System' 'Microsoft-Windows-GroupPolicy' $null (Get-Date).AddHours(-24) 300)
    $succ = @($ev | Where-Object { $ok -contains $_.Id } | Sort-Object TimeCreated -Descending)
    $errs = @($ev | Where-Object { $ok -notcontains $_.Id -and [int]$_.Level -in 1, 2, 3 } | Sort-Object TimeCreated -Descending)
    $first = { param($e) $m = ([string]$e.Message -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' '; Limit-Text $m 300 }
    return [ordered]@{
        last_success          = if ($succ.Count) { ConvertTo-UtcString $succ[0].TimeCreated } else { $null }
        last_computer_success = ConvertTo-UtcString (@($succ | Where-Object { $_.Id -in 1500, 1502 } | Select-Object -First 1).TimeCreated)
        failures              = @($errs | Select-Object -First 10 | ForEach-Object {
            [ordered]@{ id = [int]$_.Id; time = ConvertTo-UtcString $_.TimeCreated; level = [int]$_.Level; message = & $first $_ } })
        failures_24h          = $errs.Count
    }
}

function Get-SysvolStatus {
    # SYSVOL replication on a domain controller: DFS-R's state for the SYSVOL folder, the DFS-R events
    # that mean replication has stopped or a partner can't be reached, and whether it still uses FRS.
    $out = [ordered]@{}
    try {
        $mig = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DFSR\Parameters\SysVols\Migrating SysVols' -ErrorAction Stop
        $out.frs_migration = [int]$mig.'Local State'  # 3 = FRS eliminated
    } catch { }
    try {
        $rf = @(Get-CimInstance -Namespace 'root\MicrosoftDFS' -ClassName DfsrReplicatedFolderInfo -ErrorAction Stop | Where-Object { $_.ReplicatedFolderName -eq 'SYSVOL Share' }) | Select-Object -First 1
        if ($rf) { $out.state = [int]$rf.State }
    } catch { $out.wmi_error = Limit-Text ([string]$_.Exception.Message) 160 }
    try {
        $out.frs_running = ((Get-Service -Name NtFrs -ErrorAction Stop).Status -eq 'Running')
    } catch { $out.frs_running = $false }
    $ids = 2212, 2213, 2214, 4012, 4602, 4604, 4614, 5002, 5004, 5008, 5014
    $ev = @(Get-LogEvents 'DFS Replication' $null $ids (Get-Date).AddDays(-7) 200)
    $out.events = @($ev | Sort-Object TimeCreated -Descending | Select-Object -First 40 | ForEach-Object {
        $partner = ''
        if ([string]$_.Message -match '(?im)^\s*(Partner|Connected Partner|Partner DNS Address|Partner Name)\s*:\s*(\S+)') { $partner = $Matches[2] }
        [ordered]@{ id = [int]$_.Id; time = ConvertTo-UtcString $_.TimeCreated; partner = Limit-Text $partner 120
            message = Limit-Text (([string]$_.Message -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1) -join ' ') 240 } })
    return $out
}

function Get-DfsrStatus {
    # DFS Replication on a file server: DFS-R's state for each replicated folder (SYSVOL is checked
    # separately on domain controllers), and the events that mean replication has stopped, is
    # recovering its database (e.g. scanning the volume after an unclean shutdown) or can't reach a partner.
    $out = [ordered]@{ folders = @() }
    try {
        $out.folders = @(Get-CimInstance -Namespace 'root\MicrosoftDFS' -ClassName DfsrReplicatedFolderInfo -ErrorAction Stop |
            Where-Object { $_.ReplicatedFolderName -ne 'SYSVOL Share' } | Select-Object -First 100 | ForEach-Object {
                [ordered]@{ name = Limit-Text ([string]$_.ReplicatedFolderName) 120; group = Limit-Text ([string]$_.ReplicationGroupName) 120; state = [int]$_.State } })
    } catch { $out.wmi_error = Limit-Text ([string]$_.Exception.Message) 160 }
    try { $out.service = [string](Get-Service -Name DFSR -ErrorAction Stop).Status } catch { }
    if ($out.folders.Count -eq 0 -and -not $out.wmi_error) { return $null }   # only SYSVOL, or nothing set up yet
    $ids = 2104, 2212, 2213, 2214, 4012, 4602, 4604, 4614, 5002, 5004, 5008, 5014
    $ev = @(Get-LogEvents 'DFS Replication' $null $ids (Get-Date).AddDays(-7) 300)
    $out.events = @($ev | Sort-Object TimeCreated -Descending | Select-Object -First 40 | ForEach-Object {
        $partner = ''; $folder = ''; $volume = ''
        if ([string]$_.Message -match '(?im)^\s*(Partner|Connected Partner|Partner DNS Address|Partner Name)\s*:\s*(\S+)') { $partner = $Matches[2] }
        if ([string]$_.Message -match '(?im)^\s*Replicated Folder Name\s*:\s*(.+?)\s*$') { $folder = $Matches[1] }
        if ([string]$_.Message -match '(?im)^\s*Volume\s*:\s*(.+?)\s*$') { $volume = $Matches[1] }
        [ordered]@{ id = [int]$_.Id; time = ConvertTo-UtcString $_.TimeCreated; partner = Limit-Text $partner 120
            folder = Limit-Text $folder 120; volume = Limit-Text $volume 120
            message = Limit-Text (([string]$_.Message -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1) -join ' ') 240 } })
    # Every other error and warning in the last 24 hours (e.g. 6404, a replicated folder's path can't be
    # reached), grouped by event ID, so problems it has no specific rule for still show.
    $other = @(Get-WinEventSafe @{ LogName = 'DFS Replication'; Level = 2, 3; StartTime = (Get-Date).AddHours(-24) } 500 |
        Where-Object { $ids -notcontains [int]$_.Id -and [string]$_.Message -notmatch 'SYSVOL Share|Domain System Volume' })
    $out.errors = @($other | Group-Object Id | ForEach-Object {
        $last = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
        $folder = ''
        if ([string]$last.Message -match '(?im)^\s*Replicated Folder Name\s*:\s*(.+?)\s*$') { $folder = $Matches[1] }
        [ordered]@{ id = [int]$_.Name; level = [int]$last.Level; count = $_.Count; time = ConvertTo-UtcString $last.TimeCreated
            folder = Limit-Text $folder 120
            message = Limit-Text (([string]$last.Message -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1) -join ' ') 240 }
    } | Sort-Object @{ Expression = { $_.level } }, @{ Expression = { $_.time }; Descending = $true } | Select-Object -First 20)  # errors first, newest first
    return $out
}

function Get-WinEventSafe([hashtable]$Filter, [int]$Max = 200) {
    # Get-WinEvent with "no events found" as an empty list rather than an error.
    try { @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -match 'No events were found|specified query') { @() } else { throw } }
}

function Get-TimeStatus([string]$Domain, [bool]$IsDc) {
    # This computer's clock against the domain: members against the DC they use, other DCs against the
    # PDC emulator (which the domain takes its time from). The PDC emulator itself reports where it syncs from.
    $out = [ordered]@{ role = 'member'; target = ''; offset_s = $null; error = ''; source = ''; type = '' }
    try { $out.type = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction Stop).Type } catch { }
    $src = @(Invoke-W32tm @('/query', '/source') | Where-Object { [string]$_ -match '\S' })
    if ($src.Count) { $out.source = Limit-Text ([string]$src[0]).Trim() 120 }
    if ($IsDc) {
        $out.role = 'dc'
        try { if (Test-IsPdc) { $out.role = 'pdc'; return $out } } catch { }
    }
    $dc = @(Invoke-Nltest (@("/dsgetdc:$Domain") + $(if ($IsDc) { @('/pdc') } else { @() })))
    $line = @($dc | Where-Object { [string]$_ -match '^\s*DC:\s*\\\\(\S+)' } | Select-Object -First 1)
    if ($line.Count -and [string]$line[0] -match '^\s*DC:\s*\\\\(\S+)') { $out.target = $Matches[1] }
    if (-not $out.target) { $out.error = "couldn't find a domain controller"; return $out }
    if ($out.target -replace '\..*$', '' -eq $env:COMPUTERNAME) { $out.error = 'this device is the domain controller it would compare with'; return $out }
    $chart = @(Invoke-W32tm @("/stripchart", "/computer:$($out.target)", '/samples:1', '/dataonly'))
    $hit = @($chart | Where-Object { [string]$_ -match ',\s*([+-]?\d+(?:[.,]\d+)?)s\s*$' } | Select-Object -First 1)
    if ($hit.Count -and [string]$hit[0] -match ',\s*([+-]?\d+(?:[.,]\d+)?)s\s*$') {
        $out.offset_s = [Math]::Round([double]($Matches[1] -replace ',', '.'), 3)
    } else {
        $e = @($chart | Where-Object { [string]$_ -match 'error|0x[0-9a-f]{8}' } | Select-Object -First 1)
        $out.error = if ($e.Count) { Limit-Text ([string]$e[0]).Trim() 160 } else { "no answer from $($out.target)" }
    }
    return $out
}

function Get-ExchangeCounters {
    # Transport queue lengths from Exchange's performance counters (no Exchange permissions needed).
    $names = @{ 'aggregate delivery queue length (all queues)' = 'delivery'; 'submission queue length' = 'submission'; 'poison queue length' = 'poison'
        'unreachable queue length' = 'unreachable'; 'retry remote delivery queue length' = 'retry' }
    $paths = @($names.Keys | ForEach-Object { "\MSExchangeTransport Queues(_total)\$_" })
    $out = [ordered]@{}
    $samples = @((Get-Counter -Counter $paths -ErrorAction SilentlyContinue).CounterSamples)
    foreach ($c in $samples) {
        $k = $names[($c.Path -split '\\')[-1].ToLower()]
        if ($k) { $out[$k] = [int][math]::Round($c.CookedValue) }
    }
    return $out
}

function Get-ExComponentStates {
    # Exchange records each server component's state in the registry: a value per requester
    # (Functional, Maintenance, Sidelined...), "state:timestamp", 0 = inactive. Inactive if any requester says so.
    $root = 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\ServerComponentStates'
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($k in @(Get-ChildItem -Path $root -ErrorAction Stop)) {
        $vals = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
        $inactive = @()
        foreach ($p in @($vals.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
            if ([string]$p.Value -match '^0:') { $inactive += $p.Name }
        }
        $list.Add([ordered]@{ name = [string]$k.PSChildName; active = (-not $inactive.Count); by = @($inactive) })
    }
    return $list.ToArray()
}

function Get-ExDatabaseCopies {
    # Database copies on this server, from the Exchange snap-in (needs the computer account to be allowed).
    Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop
    @(Get-MailboxDatabaseCopyStatus -Server $env:COMPUTERNAME -ErrorAction Stop | ForEach-Object {
        [ordered]@{ name = [string]$_.DatabaseName; status = [string]$_.Status; index = [string]$_.ContentIndexState
            copy_queue = [int]$_.CopyQueueLength; replay_queue = [int]$_.ReplayQueueLength; active = [bool]($_.ActiveCopy)
            pref = [int]$_.ActivationPreference; active_on = Limit-Text ([string]$_.ActiveDatabaseCopy) 63
            message = Limit-Text ([string]$_.ErrorMessage) 200 } })
}

function Get-ClusterCoreOwner {
    # Which node holds the failover cluster's core group (the DAG's cluster), or '' when not clustered (1.0.97)
    try {
        Import-Module FailoverClusters -ErrorAction Stop
        return [string](Get-ClusterGroup -Name 'Cluster Group' -ErrorAction Stop).OwnerNode.Name
    } catch { }
    try {
        $g = Get-CimInstance -Namespace 'root\MSCluster' -ClassName MSCluster_ResourceGroup -Filter "Name='Cluster Group'" -ErrorAction Stop
        if ($g) { return [string](@(Get-CimAssociatedInstance -InputObject $g -Association MSCluster_NodeToActiveGroup -ErrorAction Stop)[0]).Name }
    } catch { }
    return ''
}

function Get-ExchangeReport($State) {
    $out = [ordered]@{}
    try { $out.queues = Get-ExchangeCounters } catch { $out.queues_error = Limit-Text ([string]$_.Exception.Message) 160 }
    try { $out.components = @(Get-ExComponentStates) } catch { }
    try {
        $ev = @(Get-LogEvents 'Application' 'MSExchangeTransport' @(15004, 15005, 15006, 15007) (Get-Date).AddDays(-2) 50)
        $out.back_pressure = @($ev | Sort-Object TimeCreated -Descending | Select-Object -First 10 | ForEach-Object {
            [ordered]@{ id = [int]$_.Id; time = ConvertTo-UtcString $_.TimeCreated
                message = Limit-Text (([string]$_.Message -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1) -join ' ') 300 } })
    } catch { }
    # Database copies: the snap-in takes several seconds to load, so this runs every 15 minutes
    $nowTs = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if (-not $State.exch_checked -or $nowTs - [int64]$State.exch_checked -ge 900) {
        try { $State.exch_dbs = (@{ ok = $true; dbs = @(Get-ExDatabaseCopies); cluster_owner = (Get-ClusterCoreOwner) } | ConvertTo-Json -Depth 4 -Compress) }
        catch { $State.exch_dbs = (@{ ok = $false; error = (Limit-Text ([string]$_.Exception.Message) 200) } | ConvertTo-Json -Compress) }
        $State.exch_checked = $nowTs
    }
    if ($State.exch_dbs) {
        try {
            $c = $State.exch_dbs | ConvertFrom-Json
            if ($c.ok) { $out.databases = @($c.dbs); if ($c.cluster_owner) { $out.cluster_owner = [string]$c.cluster_owner } } else { $out.databases_error = [string]$c.error }
            $out.databases_checked = ConvertTo-UtcString ([DateTimeOffset]::FromUnixTimeSeconds([int64]$State.exch_checked).LocalDateTime)
        } catch { }
    }
    return $out
}

function Test-IsPdc {
    # The domain-wide checks run on one DC only: the one holding the PDC emulator role.
    $d = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    return ([string]$d.PdcRoleOwner.Name -split '\.')[0] -eq $env:COMPUTERNAME
}

function Find-AdObjects([string]$Filter, [string[]]$Props, [int]$Max = 200, [string]$Base = '') {
    # LDAP search of this domain as the computer's account. Rows as ordered hashtables (first value of each property).
    if (-not $Base) { $Base = ([ADSI]'LDAP://RootDSE').defaultNamingContext }
    $s = [System.DirectoryServices.DirectorySearcher]::new([ADSI]"LDAP://$Base", $Filter)
    $s.PageSize = 500; $s.SizeLimit = $Max
    foreach ($p in $Props) { [void]$s.PropertiesToLoad.Add($p) }
    $out = New-Object System.Collections.Generic.List[object]
    $res = $s.FindAll()
    try {
        foreach ($r in $res) {
            $h = [ordered]@{}
            foreach ($p in $Props) { $v = $r.Properties[$p.ToLower()]; $h[$p] = if ($v -and $v.Count) { $v[0] } else { $null } }
            $out.Add($h)
            if ($out.Count -ge $Max) { break }
        }
    } finally { $res.Dispose() }
    return $out.ToArray()
}

function Get-DomainSecurity($State) {
    # Once an hour, on the PDC emulator: privileged group members, KRBTGT's password age, and accounts worth reviewing.
    $nowTs = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($State.ad_report -and $State.ad_checked -and $nowTs - [int64]$State.ad_checked -lt 3600) {
        if ($State.ad_report -eq 'not-pdc') { return $null }
        return ($State.ad_report | ConvertFrom-Json)
    }
    if (-not (Test-IsPdc)) { $State.ad_report = 'not-pdc'; $State.ad_checked = $nowTs; return $null }
    $ft = { param($v) if ($null -eq $v -or [int64]$v -le 0 -or [int64]$v -ge 9223372036854775807) { $null } else { ConvertTo-UtcString ([DateTime]::FromFileTimeUtc([int64]$v)) } }
    $acct = { param($o) [ordered]@{ name = [string]$o.sAMAccountName; kind = $(if ([string]$o.objectClass -eq 'group' -or "$($o.objectCategory)" -like 'CN=Group,*') { 'group' } elseif ("$($o.objectCategory)" -like 'CN=Computer,*') { 'computer' } else { 'user' })
        enabled = -not ([int]$o.userAccountControl -band 2); last_logon = & $ft $o.lastLogonTimestamp; pwd_set = & $ft $o.pwdLastSet } }
    $props = 'sAMAccountName', 'objectCategory', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated', 'distinguishedName'
    $out = [ordered]@{ domain = ''; groups = @(); checked = ConvertTo-UtcString (Get-Date) }
    try { $out.domain = [string]([System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()).Name } catch { }
    $names = 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators', 'Backup Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners'
    foreach ($g in $names) {
        $grp = @(Find-AdObjects "(&(objectClass=group)(sAMAccountName=$g))" @('distinguishedName') 1) | Select-Object -First 1
        if (-not $grp) { continue }
        $dn = ([string]$grp.distinguishedName).Replace('\', '\5c').Replace('(', '\28').Replace(')', '\29').Replace('*', '\2a')  # LDAP filter escaping
        $members = @(Find-AdObjects "(memberOf=$dn)" $props 100 | ForEach-Object { & $acct $_ })
        $out.groups += [ordered]@{ name = $g; members = $members }
    }
    $k = @(Find-AdObjects '(&(objectCategory=person)(objectClass=user)(sAMAccountName=krbtgt))' @('pwdLastSet') 1) | Select-Object -First 1
    if ($k) { $out.krbtgt_pwd_set = & $ft $k.pwdLastSet }
    # Entra Seamless SSO (1.0.83): its computer account's password is the Kerberos key shared with Entra ID, and it
    # never changes by itself. Only there when Seamless SSO has been set up.
    $sso = @(Find-AdObjects '(&(objectCategory=computer)(sAMAccountName=AZUREADSSOACC$))' @('pwdLastSet') 1) | Select-Object -First 1
    if ($sso) { $out.sso_pwd_set = & $ft $sso.pwdLastSet }
    $enabled = '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
    $out.never_expires = @(Find-AdObjects "(&(objectCategory=person)(objectClass=user)$enabled(userAccountControl:1.2.840.113556.1.4.803:=65536))" $props 200 | ForEach-Object { & $acct $_ })
    $out.no_password = @(Find-AdObjects "(&(objectCategory=person)(objectClass=user)$enabled(userAccountControl:1.2.840.113556.1.4.803:=32))" $props 100 | ForEach-Object { & $acct $_ })
    $cut = (Get-Date).AddDays(-90).ToFileTimeUtc()
    $created = (Get-Date).AddDays(-90).ToUniversalTime().ToString('yyyyMMddHHmmss.0Z')
    $stale = "(|(lastLogonTimestamp<=$cut)(&(!(lastLogonTimestamp=*))(whenCreated<=$created)))"
    $out.stale_users = @(Find-AdObjects "(&(objectCategory=person)(objectClass=user)$enabled$stale)" $props 200 | ForEach-Object { & $acct $_ })
    $out.stale_computers = @(Find-AdObjects "(&(objectCategory=computer)$enabled$stale)" $props 200 | ForEach-Object { & $acct $_ })
    # BitLocker recovery keys stored in AD (2.1.18): for each, the computer it's under and the ID it's named with
    # ("<when>{ID}"), never msFVE-RecoveryPassword itself. Rollcall matches each computer's own IDs against these.
    $bl = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($o in @(Find-AdObjects '(objectClass=msFVE-RecoveryInformation)' @('cn', 'distinguishedName') 20000)) {
            $cn = [string]$o.cn
            if ($cn -notmatch '\{([0-9A-Fa-f-]{36})\}$') { continue }
            $id = $Matches[1].ToLower()
            $parts = ([string]$o.distinguishedName) -split '(?<!\\),'
            if ($parts.Count -lt 2 -or $parts[1] -notmatch '^CN=(.+)$') { continue }
            $bl.Add([ordered]@{ c = Limit-Text ($Matches[1] -replace '\\(.)', '$1') 64; id = $id; at = Limit-Text ($cn.Substring(0, [Math]::Max(0, $cn.Length - 38))) 25 })
        }
        $out.bitlocker_keys = $bl.ToArray()
    } catch { }
    $State.ad_report = ($out | ConvertTo-Json -Depth 5 -Compress)
    $State.ad_checked = $nowTs
    return $out
}

# ---------------------------------------------------------------------------
# ASP.NET machine keys (1.0.83): a fixed validationKey or decryptionKey lets whoever has it forge ViewState, and that
# runs code on the server. Looks in machine.config and the root web.config of each .NET version, and the web.config
# of each IIS site, application and virtual folder. The keys themselves never leave this server: each is hashed here
# and compared here with Microsoft's list of publicly disclosed keys (SHA-256 of the key in capitals, the first 16
# hex digits), which Rollcall sends once. The report says only which file has a fixed key, since when, and whether
# it's on that list. Since when: the first time this agent saw that key, starting from the file's last change (the
# key can't be newer than that); a new key starts the count again.
function Get-MachineKeyFiles {
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $add = { param($path, $site)
        if (-not $path) { return }
        $p = [Environment]::ExpandEnvironmentVariables([string]$path)
        $k = $p.ToLower()
        if ($seen.ContainsKey($k)) { return }
        $seen[$k] = 1
        # A folder SYSTEM may not look in (a share, or permissions changed by hand) is listed, not the end of the
        # check (1.0.84: one such folder on one server stopped it, "Access is denied")
        $there = $false; $err = ''
        try { $there = Test-Path -LiteralPath $p -PathType Leaf } catch { $err = $_.Exception.Message }
        if ($there -or $err) { $out.Add([pscustomobject]@{ path = $p; site = [string]$site; error = $err }) }
    }
    if ($env:windir) {
        foreach ($fw in 'Framework', 'Framework64') {
            foreach ($v in 'v2.0.50727', 'v4.0.30319') {
                $cfg = Join-Path $env:windir "Microsoft.NET\$fw\$v\Config"
                & $add (Join-Path $cfg 'machine.config') ''
                & $add (Join-Path $cfg 'web.config') ''
            }
        }
    }
    $vd = Invoke-AppCmd @('list', 'vdir', '/xml')
    if ($vd) {
        foreach ($d in @(([xml]$vd).appcmd.VDIR)) {
            if (-not $d -or -not $d.physicalPath) { continue }
            $phys = [Environment]::ExpandEnvironmentVariables([string]$d.physicalPath)
            # [IO.Path]::Combine, not Join-Path: Join-Path asks PowerShell's drive for the path, and fails on some
            & $add ([IO.Path]::Combine($phys, 'web.config')) ((([string]$d.'VDIR.NAME') -split '/')[0])
        }
    }
    return $out
}

function Get-MachineKeys($State) {
    $listV = ''; $list = $null
    $lp = Join-Path $DataPath 'disclosed-keys.txt'
    if (Test-Path -LiteralPath $lp) {
        $lines = @(Get-Content -LiteralPath $lp)
        if ($lines.Count -gt 1) {
            $listV = [string]$lines[0]
            $list = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($l in $lines[1..($lines.Count - 1)]) { $null = $list.Add(([string]$l).Trim().ToUpper()) }
        }
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fp = { param($k) ([BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(([string]$k).ToUpper()))) -replace '-', '').Substring(0, 16) }
    $was = @{}
    if ($State.mk_seen) { try { foreach ($p in ($State.mk_seen | ConvertFrom-Json).PSObject.Properties) { $was[$p.Name] = $p.Value } } catch { } }
    $now = @{}
    $files = @(Get-MachineKeyFiles)
    $keys = New-Object System.Collections.Generic.List[object]
    $unreadable = New-Object System.Collections.Generic.List[object]
    $checked = 0; $remote = 0
    foreach ($f in $files) {
        # A folder on another server (\\server\share) is checked when this server may read it; when it may not, it's
        # only counted: IIS reaches it with its own credentials, and this server's account usually has none there
        # (1.0.85, owner: a virtual folder on another server listed as a problem on every report)
        $unc = $f.path.StartsWith('\\')
        if ($f.error) { if ($unc) { $remote++ } else { $unreadable.Add([ordered]@{ file = $f.path; site = $f.site; error = $f.error }) }; continue }
        $x = $null; $raw = $null
        try { $raw = Get-Content -LiteralPath $f.path -Raw }
        catch { if ($unc) { $remote++ } else { $unreadable.Add([ordered]@{ file = $f.path; site = $f.site; error = $_.Exception.Message }) }; continue }
        $checked++
        try { $x = [xml]$raw } catch { continue }   # not XML: nothing to say (IIS wouldn't read it either)
        $raw = $null
        $n = 0
        foreach ($m in @($x.SelectNodes("//*[local-name()='machineKey']"))) {
            $fixed = { param($v) $v -and -not ([string]$v).StartsWith('AutoGenerate', [StringComparison]::OrdinalIgnoreCase) }
            $vk = $m.GetAttribute('validationKey'); $dk = $m.GetAttribute('decryptionKey')
            $hasV = & $fixed $vk; $hasD = & $fixed $dk
            if (-not ($hasV -or $hasD)) { continue }
            $fv = if ($hasV) { & $fp $vk } else { '' }
            $fd = if ($hasD) { & $fp $dk } else { '' }
            $vk = $null; $dk = $null
            $id = "$($f.path.ToLower())#$n"; $n++
            $print = "$fv/$fd"
            # Kept as seconds: PowerShell 7's ConvertFrom-Json turns a date string into a local-format date
            $at = [int64]0
            if ($was.ContainsKey($id) -and [string]$was[$id].fp -eq $print) { try { $at = [int64]$was[$id].at } catch { } }
            if ($at -le 0) {
                try { $at = [DateTimeOffset]::new((Get-Item -LiteralPath $f.path).LastWriteTimeUtc).ToUnixTimeSeconds() } catch { $at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
            }
            $now[$id] = [ordered]@{ fp = $print; at = $at }
            $since = ConvertTo-UtcString ([DateTimeOffset]::FromUnixTimeSeconds($at).UtcDateTime)
            $which = @(); if ($hasV) { $which += 'validation' }; if ($hasD) { $which += 'decryption' }
            $e = [ordered]@{ file = $f.path; site = $f.site; keys = ($which -join ' and '); since = $since }
            if ($list) { $e.disclosed = [bool](($fv -and $list.Contains($fv)) -or ($fd -and $list.Contains($fd))) }
            $keys.Add($e)
        }
    }
    $sha.Dispose()
    $State.mk_seen = ($now | ConvertTo-Json -Depth 3 -Compress)
    $out = [ordered]@{ files = $checked; keys = @($keys | Select-Object -First 50) }
    if ($unreadable.Count) { $out.unreadable = @($unreadable | Select-Object -First 10) }
    if ($remote) { $out.remote_unchecked = $remote }
    if ($listV) { $out.list = $listV }
    return $out
}

# ---------------------------------------------------------------------------
# System file check (1.0.59): sfc /verifyonly, read only, never repairs. It takes 10-30 minutes of CPU and disk,
# so it runs as its own scheduled task in the background; each report says how it's going and, once it's done,
# what it found (from CBS.log: sfc's own output is UTF-16 and in the device's language).
# Repair (1.0.68): only when someone asks for it from the device's details. The same task runs
# DISM /RestoreHealth (which may fetch files from Windows Update), then sfc /scannow. It never restarts the device.
# ---------------------------------------------------------------------------
$SfcTaskName = "$TaskName (system file check)"
$SfcRunner = @'
param([switch]$Dism, [switch]$Repair)
$ErrorActionPreference = 'Continue'
$out = Join-Path $PSScriptRoot 'sfc-result.json'
$r = [ordered]@{ started = (Get-Date).ToUniversalTime().ToString('o') }
$sys = if (Test-Path "$env:SystemRoot\Sysnative") { "$env:SystemRoot\Sysnative" } else { "$env:SystemRoot\System32" }
function Run([string]$Exe, [string[]]$Arguments, [string]$Log) {
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -PassThru -RedirectStandardOutput $Log
    try { $p.PriorityClass = 'BelowNormal' } catch { }
    $p.WaitForExit()
    return $p.ExitCode
}
if ($Repair) {
    # The store sfc repairs from first, then the files themselves
    try { $r.dism_exit = Run "$sys\dism.exe" @('/Online', '/Cleanup-Image', '/RestoreHealth', '/English') (Join-Path $PSScriptRoot 'dism-output.txt') } catch { $r.dism_error = $_.Exception.Message }
    try { $r.sfc_exit = Run "$sys\sfc.exe" @('/scannow') (Join-Path $PSScriptRoot 'sfc-output.txt') } catch { $r.error = $_.Exception.Message }
} else {
    try { $r.sfc_exit = Run "$sys\sfc.exe" @('/verifyonly') (Join-Path $PSScriptRoot 'sfc-output.txt') } catch { $r.error = $_.Exception.Message }
}
if ($Dism -and -not $Repair) {
    try { $r.dism_exit = Run "$sys\dism.exe" @('/Online', '/Cleanup-Image', '/ScanHealth', '/English') (Join-Path $PSScriptRoot 'dism-output.txt') } catch { $r.dism_error = $_.Exception.Message }
}
$r.finished = (Get-Date).ToUniversalTime().ToString('o')
$r | ConvertTo-Json | Set-Content -Path $out -Encoding ASCII
'@

function Read-TextLoose([string]$Path) {
    # sfc writes UTF-16 with stray NULs; this reads either kind as plain text
    if (-not (Test-Path $Path)) { return '' }
    $b = [IO.File]::ReadAllBytes($Path)
    $nul = @($b | Where-Object { $_ -eq 0 }).Count
    $enc = if ($b.Length -and $nul * 4 -gt $b.Length) { [Text.Encoding]::Unicode } else { [Text.Encoding]::ASCII }  # sfc: UTF-16; DISM: one byte each
    return ($enc.GetString($b) -replace "`0", '') -replace "[^\x09\x0A\x0D\x20-\x7E]", ''
}

function Read-CbsSince([DateTime]$Since) {
    # The lines CBS.log has from the run on (the last 40 MB of each file at most); its times are local. A long scan
    # can fill CBS.log, which Windows then moves to CbsPersist_<time>.log and starts again (1.0.75): those read too.
    $dir = Join-Path $env:SystemRoot 'Logs\CBS'
    $paths = @(Get-ChildItem -Path $dir -Filter 'CbsPersist_*.log' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $Since.ToLocalTime().AddMinutes(-1) } | Sort-Object LastWriteTime | ForEach-Object { $_.FullName })
    # Windows then compresses CbsPersist_<time>.log into a .cab of the same name, sometimes within minutes (1.0.78):
    # those are unpacked into a folder of the agent's own, read, and the copy deleted
    $tmp = Join-Path $DataPath 'cbs-unpacked'
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    $cabs = @(Get-ChildItem -Path $dir -Filter 'CbsPersist_*.cab' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $Since.ToLocalTime().AddMinutes(-1) -and $_.Length -lt 200MB } | Sort-Object LastWriteTime | Select-Object -Last 5)
    foreach ($cab in $cabs) {
        if (Test-Path (Join-Path $dir ($cab.BaseName + '.log'))) { continue }   # still there unpacked: read already
        $null = New-Item -ItemType Directory -Path $tmp -Force
        try { $null = & expand.exe $cab.FullName "-F:*" $tmp 2>&1 } catch { }
        $got = Join-Path $tmp ($cab.BaseName + '.log')
        if (Test-Path $got) { $paths += $got }
    }
    $paths = @($paths | Sort-Object { (Get-Item $_).LastWriteTime })
    $paths += Join-Path $dir 'CBS.log'
    $from = $Since.ToLocalTime().AddMinutes(-1).ToString('yyyy-MM-dd HH:mm:ss')
    $out = New-Object System.Collections.ArrayList
    foreach ($path in $paths) {
        if (-not (Test-Path $path)) { continue }
        $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
        try {
            $len = $fs.Length; $max = 40MB
            if ($len -gt $max) { $null = $fs.Seek(-$max, 'End') }
            $text = (New-Object IO.StreamReader($fs)).ReadToEnd()
        } finally { $fs.Dispose() }
        foreach ($l in $text -split "`r?`n") { if ($l.Length -gt 19 -and $l.Substring(0, 19) -ge $from) { [void]$out.Add($l) } }
    }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    return @($out)
}

function Get-SfcVerdict($Job, $Done) {
    $lines = @(Read-CbsSince ([DateTime]::Parse([string]$Job.started, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')))
    $files = New-Object System.Collections.ArrayList
    foreach ($l in $lines) {
        foreach ($pat in @("do not match actual file \[l:\d+\]'([^']+)'", "Hashes for file member \[l:\d+\]'([^']+)' do not match", "Cannot (?:repair|verify) member file \[l:\d+\]'([^']+)'",
                           "corrupted file .*\\([^\\;']+?)'?(?:;| from store)", "Cannot verify component files for ([^,]+), manifest is damaged",
                           "\[Pnp\] Corrupt file: (.+?)\s*$")) {
            if ($l -match $pat -and -not $files.Contains($Matches[1].Trim())) { $null = $files.Add($Matches[1].Trim()) }
        }
    }
    # Newer Windows (11 24H2, Server 2025) checks drivers too and logs those as "DEPLOY [Pnp] Corrupt file: <path>", not
    # under [SR] (1.0.77); a repair logs "[Pnp] Repaired file: <path>"
    $pnpFixed = @($lines | ForEach-Object { if ($_ -match "\[Pnp\] Repaired file: (.+?)\s*$") { $Matches[1] } } | Select-Object -Unique)
    # What Windows logged about problems, for when it names no file (1.0.75): its [SR] and [Pnp] lines that say something's wrong
    $sr = @($lines | Where-Object { $_ -match '\[SR\]|\[Pnp\]' -and $_ -match '(?i)cannot|corrupt|damaged|mismatch|not match|fail|missing' } |
        ForEach-Object { ($_ -replace '^.{19},\s*\w+\s+CSI\s+[0-9a-f]+\s*', '').Trim() } | Select-Object -Unique -First 5)
    $complete = [bool]($lines | Where-Object { $_ -match '\[SR\] (?:Verify|Repair) complete' } | Select-Object -First 1)
    $out = Read-TextLoose (Join-Path $DataPath 'sfc-output.txt')
    $v = [ordered]@{ state = 'failed'; started = $Job.started; finished = $(if ($Done) { [string]$Done.finished } else { $null }); trigger = $Job.trigger; files = @($files | Select-Object -First 30); count = $files.Count; detail = $null }
    if ($Job.trigger -eq 'repair') {
        # sfc /scannow: what it couldn't fix is still a violation; the rest were repaired
        $left = New-Object System.Collections.ArrayList
        foreach ($l in $lines) { if ($l -match "Cannot repair member file \[l:\d+\]'([^']+)'" -and -not $left.Contains($Matches[1])) { $null = $left.Add($Matches[1]) } }
        foreach ($f in $files) { if ($f -match '^[A-Za-z]:\\' -and $pnpFixed -notcontains $f -and -not $left.Contains($f)) { $null = $left.Add($f) } }   # a driver not repaired
        if ($left.Count -or $out -match 'unable to fix some') {
            $v.state = 'violations'; $v.detail = "the repair couldn't fix them all"
            if ($left.Count) { $v.files = @($left | Select-Object -First 30); $v.count = $left.Count }
        }
        elseif ($out -match 'successfully repaired' -or ($complete -and $files.Count) -or $pnpFixed.Count) { $v.state = 'repaired'; if ($pnpFixed.Count -and -not $files.Count) { $v.files = @($pnpFixed | Select-Object -First 30); $v.count = $pnpFixed.Count } }
        elseif ($out -match 'did not find any integrity violations' -or $complete) { $v.state = 'ok'; $v.files = @(); $v.count = 0 }
    }
    if ($Job.trigger -eq 'repair' -and $v.state -ne 'failed') { }  # decided above
    elseif ($files.Count) { $v.state = 'violations' }
    elseif ($out -match 'did not find any integrity violations') { $v.state = 'ok' }
    elseif ($out -match 'found (?:integrity violations|corrupt files)') {
        $v.state = 'violations'
        $v.detail = $(if ($sr.Count) { 'Windows named no file; its log says: ' + (Limit-Text ($sr -join ' | ') 250) }
            else { "Windows named no file, and its log (C:\Windows\Logs\CBS) had nothing more; Repair still fixes what it found" })
    }
    elseif ($complete) { $v.state = 'ok' }
    else {
        $last = @($out -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^(Beginning|Verification)\b' }) | Select-Object -Last 1
        $v.detail = $(if ($out -match 'repair pending|requires? (?:a )?reboot') { 'a repair is waiting for a restart' }
            elseif ($out -match 'could not perform|servicing operation') { 'another servicing operation (Windows Update, an install) was running' }
            elseif ($Done -and $Done.error) { [string]$Done.error } elseif ($last) { $last } else { "no result (exit code $($Done.sfc_exit))" })
    }
    if ($Done -and $null -ne $Done.dism_exit) {
        $d = Read-TextLoose (Join-Path $DataPath 'dism-output.txt')
        $v.dism = [ordered]@{ state = $(if ($Job.trigger -eq 'repair' -and $d -match 'restore operation completed successfully') { 'restored' }
                elseif ($d -match 'source files could not be found') { 'no_source' }
                elseif ($d -match 'No component store corruption detected') { 'healthy' } elseif ($d -match 'component store is repairable') { 'repairable' }
                elseif ($d -match 'cannot be repaired') { 'not_repairable' } else { 'failed' }); detail = $null }
        if ($v.dism.state -eq 'failed') { $v.dism.detail = (@($d -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) | Select-Object -Last 1) }
    }
    return $v
}

function Start-SystemFileCheck([bool]$Dism, [bool]$Repair = $false) {
    $runner = Join-Path $DataPath 'sfc-run.ps1'
    Set-Content -Path $runner -Value $SfcRunner -Encoding ASCII
    foreach ($f in 'sfc-result.json', 'sfc-output.txt', 'dism-output.txt') { Remove-Item (Join-Path $DataPath $f) -Force -ErrorAction SilentlyContinue }
    $cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$runner`"" + $(if ($Repair) { ' -Repair' } elseif ($Dism) { ' -Dism' } else { '' })
    $ErrorActionPreference = 'Continue'
    $null = & schtasks.exe /Create /TN $SfcTaskName /TR $cmd /SC ONCE /SD 01/01/2000 /ST 00:00 /RU SYSTEM /RL HIGHEST /F 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Couldn't create the system file check task (schtasks exit code $LASTEXITCODE)" }
    try { Set-TaskTimeLimit @($SfcTaskName) $(if ($Repair) { 'PT4H' } else { 'PT3H' }) $false } catch { }  # on mains power only, as Windows has it
    $null = & schtasks.exe /Run /TN $SfcTaskName 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Couldn't start the system file check (schtasks exit code $LASTEXITCODE)" }
}

function Get-SfcSlot($Conf, [DateTime]$Now) {
    # The latest weekly start time at or before now (local time)
    $d = $Now.Date.AddHours([int]$Conf.hour)
    $d = $d.AddDays(-((7 + [int]$d.DayOfWeek - [int]$Conf.day) % 7))
    if ($d -gt $Now) { $d = $d.AddDays(-7) }
    return $d
}

function Get-SystemFileCheck($State, $Conf) {
    $job = $null
    if ($State.sfc_job) { try { $job = $State.sfc_job | ConvertFrom-Json } catch { } }
    $nowUtc = (Get-Date).ToUniversalTime()
    if ($job -and $job.state -eq 'running') {
        $done = $null; $res = Join-Path $DataPath 'sfc-result.json'
        if (Test-Path $res) { try { $done = Get-Content $res -Raw | ConvertFrom-Json } catch { } }
        $started = [DateTime]::Parse([string]$job.started, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')
        if ($done -and $done.finished) {
            $v = Get-SfcVerdict $job $done
            $v.requested_now = $job.requested_now; $v.requested_repair = $job.requested_repair; $v.since = $job.since; $v.requested_go = $job.requested_go
            $job = $v
            Write-AgentLog "System file check finished: $($v.state)$(if ($v.count) { " ($($v.count) file(s))" })"
        } elseif (($nowUtc - $started).TotalHours -gt $(if ($job.trigger -eq 'repair') { 4 } else { 3 })) {
            $job = [ordered]@{ state = 'failed'; started = $job.started; finished = $null; trigger = $job.trigger; detail = "it didn't finish within $(if ($job.trigger -eq 'repair') { 4 } else { 3 }) hours"
                requested_now = $job.requested_now; requested_repair = $job.requested_repair; since = $job.since; requested_go = $job.requested_go }
        }
    }
    $on = $Conf -and $Conf.on
    $now = [int64]$Conf.run_now -gt [int64]$(if ($job) { $job.requested_now } else { 0 })
    $fix = [int64]$Conf.repair -gt [int64]$(if ($job) { $job.requested_repair } else { 0 })
    if ($fix) { $now = $false }  # a repair checks everything too
    if (-not $on -and -not $now -and -not $fix -and -not $job) { return $null }
    if (-not $job) { $job = [ordered]@{ state = 'never'; since = ConvertTo-UtcString (Get-Date) } }
    if (-not ($job.state -eq 'running')) {
        $due = $false
        if ($on -and $Conf.queued) {
            # Rollcall says when (1.0.74): devices take turns, so VMs on one physical server don't all check at once
            $due = [int64]$Conf.go -gt [int64]$(if ($job.requested_go) { $job.requested_go } else { 0 })
        } elseif ($on) {
            $slot = Get-SfcSlot $Conf (Get-Date)
            $last = if ($job.started) { [DateTime]::Parse([string]$job.started, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal').ToLocalTime() } else { $null }
            $since = if ($job.since) { [DateTime]::Parse([string]$job.since, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal').ToLocalTime() } else { [DateTime]::MinValue }
            # Not straight away when it's first turned on (a weekday afternoon): from the next weekly time
            $due = $slot -gt $since -and (-not $last -or $last -lt $slot)
        }
        if ($due -or $now -or $fix) {
            $trig = $(if ($fix) { 'repair' } elseif ($now) { 'now' } else { 'schedule' })
            # A repair also counts as the Run now asked for before it
            $rn = $(if ($now -or $fix) { [int64]$Conf.run_now } else { $job.requested_now })
            $rr = $(if ($fix) { [int64]$Conf.repair } else { $job.requested_repair })
            $rg = $(if ($Conf.queued) { [Math]::Max([int64]$Conf.go, [int64]$(if ($job.requested_go) { $job.requested_go } else { 0 })) } else { $job.requested_go })
            try {
                Start-SystemFileCheck ([bool]$Conf.dism) $fix
                $job = [ordered]@{ state = 'running'; started = ConvertTo-UtcString (Get-Date); trigger = $trig; requested_now = $rn; requested_repair = $rr; since = $job.since; requested_go = $rg }
                Write-AgentLog "System file check started ($trig)"
            } catch {
                $job = [ordered]@{ state = 'failed'; started = ConvertTo-UtcString (Get-Date); trigger = $trig; detail = $_.Exception.Message
                    requested_now = $rn; requested_repair = $rr; since = $job.since; requested_go = $rg }
            }
        }
    }
    $State.sfc_job = ($job | ConvertTo-Json -Compress -Depth 4)
    if (-not $on -and $job.state -eq 'never') { return $null }
    $out = [ordered]@{}
    foreach ($k in 'state', 'started', 'finished', 'trigger', 'files', 'count', 'detail', 'dism') { if ($null -ne $job.$k) { $out[$k] = $job.$k } }
    return $out
}

function Get-LapsStatus($State, [bool]$IsDc, [bool]$Domain) {
    # Which LAPS applies and whether it's rotating the managed password on schedule. Never reads the password.
    # Windows LAPS uses the first of these policy roots that has any setting (Microsoft's documented order).
    $roots = @(
        @('HKLM:\Software\Microsoft\Policies\LAPS', 'Intune / MDM'),
        @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'Group Policy'),
        @('HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config', 'Local configuration'))
    $policy = $null; $source = ''
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r[0])) { continue }
        try {
            $p = Get-ItemProperty -Path $r[0] -ErrorAction Stop
            if (@($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Count) { $policy = $p; $source = $r[1]; break }
        } catch { }
    }
    $legacy = $null
    if (Test-Path -LiteralPath 'HKLM:\Software\Policies\Microsoft Services\AdmPwd') {
        try { $legacy = Get-ItemProperty -Path 'HKLM:\Software\Policies\Microsoft Services\AdmPwd' -ErrorAction Stop } catch { }
    }
    $winLaps = Test-Path "$env:SystemRoot\System32\laps.dll"
    $legacyCse = Test-Path "$env:ProgramFiles\LAPS\CSE\AdmPwd.dll"
    $out = [ordered]@{ product = ''; source = ''; enabled = $false; backup = ''; age_days = 30; account = ''; legacy = $false; dc = $IsDc }
    if ($policy -and $winLaps) {
        $bd = if ($null -ne $policy.BackupDirectory) { [int]$policy.BackupDirectory } else { 0 }
        $out.product = 'Windows LAPS'; $out.source = $source
        $out.enabled = $bd -in 1, 2
        $out.backup = switch ($bd) { 1 { 'Microsoft Entra ID' } 2 { 'Active Directory' } default { 'none (backup disabled)' } }
        if ($null -ne $policy.PasswordAgeDays) { $out.age_days = [int]$policy.PasswordAgeDays }
        $out.account = [string]$policy.AdministratorAccountName
        if ([int]$policy.AutomaticAccountManagementEnabled -eq 1) {
            $out.account = if ($policy.AutomaticAccountManagementNameOrPrefix) { [string]$policy.AutomaticAccountManagementNameOrPrefix } else { 'WLapsAdmin' }
            $out.auto_account = $true
        }
        if ($IsDc) { $out.dsrm = ([int]$policy.ADBackupDSRMPassword -eq 1) }
    } elseif ($legacy -and [int]$legacy.AdmPwdEnabled -eq 1) {
        $out.legacy = $true; $out.source = 'Group Policy (legacy LAPS)'; $out.backup = 'Active Directory'
        $out.product = if ($legacyCse) { 'Microsoft LAPS (legacy)' } elseif ($winLaps) { 'Windows LAPS (legacy emulation)' } else { 'Microsoft LAPS (legacy)' }
        $out.enabled = $legacyCse -or $winLaps
        if (-not $out.enabled) { $out.problem = "The legacy LAPS policy is set, but neither the LAPS client (AdmPwd) nor Windows LAPS is installed" }
        if ($null -ne $legacy.PasswordAgeDays) { $out.age_days = [int]$legacy.PasswordAgeDays }
        $out.account = [string]$legacy.AdminAccountName
    } elseif ($policy) {
        $out.product = 'Windows LAPS'; $out.source = $source; $out.backup = 'none'
        $out.problem = "A LAPS policy is set, but this version of Windows doesn't include Windows LAPS (it needs the April 2023 update or later)"
    } else {
        return $null  # LAPS isn't configured here
    }

    # The managed account's password age (domain controllers manage the DSRM password instead)
    if (-not $IsDc -and -not $out.auto_account) {
        try {
            $u = $null
            if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
                $u = if ($out.account) { Get-LocalUser -Name $out.account -ErrorAction Stop }
                     else { Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -match '^S-1-5-21-.+-500$' } | Select-Object -First 1 }
                if ($u) {
                    $out.account = [string]$u.Name; $out.account_enabled = [bool]$u.Enabled
                    if ($u.PasswordLastSet) { $out.password_set = ConvertTo-UtcString $u.PasswordLastSet }
                }
            } else {
                $name = $out.account
                if (-not $name) { $name = [string](Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount = TRUE AND SID LIKE '%-500'" | Select-Object -First 1).Name }
                $a = [ADSI]"WinNT://$env:COMPUTERNAME/$name,user"
                $age = $a.PasswordAge.Value
                if ($null -ne $age) {
                    $u = $true; $out.account = $name
                    $out.password_set = ConvertTo-UtcString ((Get-Date).AddSeconds(-[int]$age))
                    $out.account_enabled = -not ([int]$a.UserFlags.Value -band 2)
                }
            }
            $out.account_found = [bool]$u
        } catch { $out.account_found = $false }
    }

    # Windows LAPS logs each policy run and each password it backs up
    if ($out.product -like 'Windows LAPS*') {
        $log = 'Microsoft-Windows-LAPS/Operational'
        $newest = { param([int[]]$Ids) try { Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $Ids } -MaxEvents 1 -ErrorAction Stop } catch { $null } }
        $b = & $newest @(10018, 10029)
        if ($b) { $out.last_backup = ConvertTo-UtcString $b.TimeCreated; $out.last_backup_to = if ($b.Id -eq 10029) { 'Microsoft Entra ID' } else { 'Active Directory' } }
        $c = & $newest @(10020)
        if ($c) { $out.last_rotation = ConvertTo-UtcString $c.TimeCreated }
        $ok = & $newest @(10004)
        $fail = & $newest @(10005)
        if ($ok) { $out.last_run = ConvertTo-UtcString $ok.TimeCreated }
        if ($fail -and (-not $ok -or $fail.TimeCreated -gt $ok.TimeCreated)) {
            $out.last_error = Limit-Text (Get-EventMessage $fail) 300
            $out.last_error_time = ConvertTo-UtcString $fail.TimeCreated
            $out.last_run = $out.last_error_time
        }
    }

    # When the password expires, from the computer's own AD object (the expiry is readable; the password isn't).
    # Asked at most hourly; kept for a day so a laptop away from the office still shows it.
    if ($out.enabled -and $out.backup -eq 'Active Directory' -and $Domain) {
        $attr = if ($out.legacy) { 'ms-Mcs-AdmPwdExpirationTime' } else { 'msLAPS-PasswordExpirationTime' }
        $nowTs = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if (-not $State.laps_ad_at -or $nowTs - [int64]$State.laps_ad_at -gt 3600 -or $State.laps_ad_attr -ne $attr) {
            try {
                $ds = New-Object DirectoryServices.DirectorySearcher
                $ds.Filter = "(&(objectCategory=computer)(sAMAccountName=$($env:COMPUTERNAME)`$))"
                [void]$ds.PropertiesToLoad.Add($attr)
                $ds.ClientTimeout = [TimeSpan]::FromSeconds(10)
                $res = $ds.FindOne()
                $exp = ''
                if ($res -and $res.Properties[$attr.ToLower()].Count) { $exp = ConvertTo-UtcString ([DateTime]::FromFileTimeUtc([int64]$res.Properties[$attr.ToLower()][0]).ToLocalTime()) }
                $State.laps_ad_at = $nowTs; $State.laps_ad_exp = $exp; $State.laps_ad_attr = $attr
            } catch {
                $out.ad_error = Limit-Text $_.Exception.Message 200
            }
        }
        if ($State.laps_ad_at -and $nowTs - [int64]$State.laps_ad_at -lt 86400 -and $State.laps_ad_attr -eq $attr) {
            $out.expires = $State.laps_ad_exp  # '' = no expiry in AD: the password has never been backed up
            $out.expires_checked = ConvertTo-UtcString ([DateTimeOffset]::FromUnixTimeSeconds([int64]$State.laps_ad_at).LocalDateTime)
        }
    }
    return $out
}

# Old TLS and weak cipher suites Windows still allows (1.0.80): SCHANNEL's server-side protocol switches, where they're
# set, else Windows' own default for this version (TLS 1.0 and 1.1 are off by default from build 26100, Windows 11 24H2
# and Server 2025); and the enabled cipher suites of weak kinds, unless SCHANNEL has that cipher turned off
# Feature updates (2.1.22, owner 28 Dec: a Pro PC on 24H2 had stopped getting updates; "can Rollcall check if a feature
# update can be installed, and what may be holding it back?"). PCs only (not servers): the edition and version, Windows'
# own verdict on each newer version (the compatibility appraiser's TargetVersionUpgradeExperienceIndicators: hardware it
# can't run on, and Microsoft safeguard holds), the update policies that hold it back, and free space. Registry and CIM
# reads only.
$FuPolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'

function Get-FuPolicy {
    $p = [ordered]@{ target = ''; product = ''; defer_days = $null; disabled = $false; wsus = ''; no_auto = $false; paused_until = $null }
    $w = Get-ItemProperty -Path $FuPolicyKey -ErrorAction SilentlyContinue
    if ($w) {
        if ([int64]$w.TargetReleaseVersion -eq 1) { $p.target = Limit-Text ([string]$w.TargetReleaseVersionInfo) 20; $p.product = Limit-Text ([string]$w.ProductVersion) 40 }
        if ([int64]$w.DeferFeatureUpdates -eq 1) { $p.defer_days = [int]$w.DeferFeatureUpdatesPeriodInDays }
        $p.disabled = ([int64]$w.DisableOSUpgrade -eq 1)
    }
    $au = Get-ItemProperty -Path "$FuPolicyKey\AU" -ErrorAction SilentlyContinue
    if ($au -and [int64]$au.UseWUServer -eq 1 -and $w -and $w.WUServer) { $p.wsus = Limit-Text ([string]$w.WUServer) 120 }
    if ($au) { $p.no_auto = ([int64]$au.NoAutoUpdate -eq 1) }
    $ux = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -ErrorAction SilentlyContinue
    foreach ($n in 'PauseFeatureUpdatesEndTime', 'PauseUpdatesExpiryTime') {
        $v = $(if ($ux) { [string]$ux.$n } else { '' })
        $t = [datetime]::MinValue
        if ($v -and [datetime]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$t) -and $t -gt (Get-Date).ToUniversalTime()) {
            if (-not $p.paused_until -or $t -gt [datetime]$p.paused_until) { $p.paused_until = $t.ToString('yyyy-MM-ddTHH:mm:ssZ') }
        }
    }
    return $p
}

function Get-FeatureUpdateReport {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    if ([int]$os.ProductType -ne 1) { return $null }   # servers move by in-place upgrade, not feature updates
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $r = [ordered]@{ edition = Limit-Text ([string]$cv.EditionID) 40; version = Limit-Text ([string]$cv.DisplayVersion) 10
        build = [int]$cv.CurrentBuild; ubr = [int]$cv.UBR; targets = @(); policy = (Get-FuPolicy); free_gb = $null; tpm = $null; secure_boot = $null
        mecm = [bool](Get-MecmClient) }
    # An ISO left from an upgrade (2.1.25): removed once it's 3 days old (still mounted, it stays until it isn't)
    $old = Join-Path $DataPath 'featureupdate\windows.iso'
    if ((Test-Path -LiteralPath $old) -and (Get-Item -LiteralPath $old).LastWriteTime -lt (Get-Date).AddDays(-3)) {
        $img = Get-DiskImage -ImagePath $old -ErrorAction SilentlyContinue
        if (-not $img -or -not $img.Attached) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
    }
    $ind = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators'
    foreach ($k in @(Get-ChildItem -Path $ind -ErrorAction SilentlyContinue | Select-Object -First 12)) {
        $i = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if (-not $i) { continue }
        $r.targets += , [ordered]@{ name = Limit-Text ([string]$k.PSChildName) 20; verdict = Limit-Text ([string]$i.UpgEx) 20
            red = Limit-Text ([string]$i.RedReason) 200; hold = Limit-Text ([string]$i.GatedBlockId) 120; hold_reason = Limit-Text ([string]$i.GatedBlockReason) 200
            dest = Limit-Text ([string]$i.DestBuildNum) 20; full = ([int64]$i.SystemDriveTooFull -eq 1) }
    }
    try {
        $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'" -ErrorAction Stop
        if ($d) { $r.free_gb = [math]::Round($d.FreeSpace / 1GB, 1) }
    } catch { }
    $t = Get-TpmInfo
    if ($t.present -ne $null) { $r.tpm = $(if ($t.present) { [string]$t.version } else { 'none' }) }
    try { $r.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }   # throws on BIOS (non-UEFI) computers: unknown
    try {   # a Windows installation disc or ISO in its DVD drive (2.1.28): what it is, for "Upgrade from its DVD drive"
        $dr = Find-FuDisc
        if ($dr) { $r.disc = [ordered]@{ drive = $dr; version = [string](Get-Item -LiteralPath "$dr\setup.exe").VersionInfo.ProductVersion } }
    } catch { }
    return $r
}

function Get-TlsReport {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $build = [Environment]::OSVersion.Version.Build
    $protos = @()
    foreach ($p in @(@('SSL 3.0', $false), @('TLS 1.0', ($build -lt 26100)), @('TLS 1.1', ($build -lt 26100)))) {
        $k = "$root\Protocols\$($p[0])\Server"
        $on = $p[1]; $how = 'default'
        if (Test-Path $k) {
            $i = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if ($null -ne $i.Enabled) { $on = ([int64]$i.Enabled -ne 0); $how = 'set' }
            elseif ($null -ne $i.DisabledByDefault -and [int64]$i.DisabledByDefault -ne 0) { $on = $false; $how = 'set' }
        }
        $protos += [ordered]@{ name = $p[0]; on = [bool]$on; how = $how }
    }
    $cipherOff = @{}
    foreach ($c in @('RC4 128/128', 'RC4 64/128', 'RC4 56/128', 'RC4 40/128', 'Triple DES 168', 'DES 56/56', 'NULL')) {
        # .NET, not Get-ItemProperty: PowerShell reads the "/" in "RC4 128/128" as a path separator (2.1.21)
        $v = (Get-TlsRegValue "$TlsSchannel\Ciphers\$c" 'Enabled').value
        $cipherOff[$c] = ($null -ne $v -and [int64]$v -eq 0)
        if ($c -eq 'NULL') { $cipherOff[$c] = -not ($null -ne $v -and [int64]$v -ne 0) }   # NULL: only used when turned on
    }
    $suites = @()
    if (Get-Command Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
        foreach ($s in @(Get-TlsCipherSuite -ErrorAction SilentlyContinue)) {
            $n = [string]$s.Name
            $kind = $null
            if ($n -match '_anon_') { $kind = 'anonymous' }
            elseif ($n -match 'EXPORT') { $kind = 'EXPORT' }
            elseif ($n -match '_NULL_') { if (-not $cipherOff['NULL']) { $kind = 'NULL' } }
            elseif ($n -match '_RC4_') { if (-not ($cipherOff['RC4 128/128'] -and $cipherOff['RC4 56/128'] -and $cipherOff['RC4 40/128'])) { $kind = 'RC4' } }
            elseif ($n -match '3DES') { if (-not $cipherOff['Triple DES 168']) { $kind = '3DES' } }
            elseif ($n -match '_DES_') { if (-not $cipherOff['DES 56/56']) { $kind = 'DES' } }
            if ($kind) { $suites += [ordered]@{ kind = $kind; name = $n } }
        }
    }
    $r = [ordered]@{ os = 'windows'; build = $build; protocols = $protos; suites = @($suites | Select-Object -First 30) }
    # Turned off from Rollcall (2.1.21): Undo is offered, and a restart is still needed if it was done since the last one
    $u = Get-TlsUndo
    if ($u) {
        $r.hardened = $true
        try { $r.restart_pending = (([datetime]$u.at).ToUniversalTime() -gt (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime()) } catch { }
    }
    return $r
}

function Get-MecmReport {
    # The Configuration Manager (MECM / SCCM) client, if this computer has one (1.0.69): its version and site, when it
    # last sent hardware inventory, the updates deployed to it (with deadlines, state and any error) and its maintenance
    # windows. Read locally over WMI; nothing is asked of the site server. $null without a client.
    try { $client = Get-CimInstance -Namespace 'root\ccm' -ClassName SMS_Client -ErrorAction Stop } catch { return $null }
    if (-not $client) { return $null }
    $r = [ordered]@{ version = [string]$client.ClientVersion; site = ''; mp = ''; inventory = $null; updates = @(); windows = @() }
    try {
        $auth = Get-CimInstance -Namespace 'root\ccm' -ClassName SMS_Authority -ErrorAction Stop | Select-Object -First 1
        if ($auth) { $r.site = ([string]$auth.Name) -replace '^SMS:', ''; $r.mp = Limit-Text ([string]$auth.CurrentManagementPoint) 120 }
    } catch { }
    try {
        # Hardware inventory's last run: a sign the client is working and talking to its site
        $inv = Get-CimInstance -Namespace 'root\ccm\invagt' -ClassName InventoryActionStatus -ErrorAction Stop |
            Where-Object { $_.InventoryActionID -eq '{00000000-0000-0000-0000-000000000001}' } | Select-Object -First 1
        if ($inv -and $inv.LastCycleStartedDate) { $r.inventory = ConvertTo-UtcString $inv.LastCycleStartedDate }
    } catch { }
    try {
        $r.updates = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdate -ErrorAction Stop | Select-Object -First 100 | ForEach-Object {
                [ordered]@{ kb = [string]$_.ArticleID; name = Limit-Text ([string]$_.Name) 200; state = [int]$_.EvaluationState
                    deadline = $(if ($_.Deadline -and ([datetime]$_.Deadline).Year -gt 2000) { ConvertTo-UtcString $_.Deadline } else { $null })
                    error = [int64]$_.ErrorCode; pct = [int]$_.PercentComplete }
            })
    } catch { }
    try {
        $r.windows = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ServiceWindow -ErrorAction Stop | Select-Object -First 20 | ForEach-Object {
                [ordered]@{ start = ConvertTo-UtcString $_.StartTime; end = ConvertTo-UtcString $_.EndTime; type = [int]$_.Type }
            })
    } catch { }
    return $r
}

function Get-RoleChecks($Roles, [DateTime]$Since, $State) {
    $checks = [ordered]@{}
    $null = Measure-Step 'tls' {
        try { $checks.tls = Get-TlsReport } catch { Add-CollectorError 'tls' $_ }
    }
    $null = Measure-Step 'featureupd' {
        try { $fu = Get-FeatureUpdateReport; if ($fu) { $checks.featureupd = $fu } } catch { Add-CollectorError 'featureupd' $_ }
    }
    $null = Measure-Step 'mecm' {
        try { $m = Get-MecmReport; if ($m) { $checks.mecm = $m } } catch { Add-CollectorError 'mecm' $_ }
    }
    $null = Measure-Step 'iis' {
    if ($Roles -contains 'IIS') {
        try {
            $pools = Invoke-AppCmd @('list', 'apppool', '/xml')
            $sites = Invoke-AppCmd @('list', 'site', '/xml')
            if ($pools -or $sites) {
                $checks.iis = [ordered]@{
                    app_pools = @(if ($pools) { ([xml]$pools).appcmd.APPPOOL | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = $_.'APPPOOL.NAME'; state = $_.state } } })
                    sites     = @(if ($sites) { ([xml]$sites).appcmd.SITE | Where-Object { $_ } | ForEach-Object {
                                $protos = @(([string]$_.bindings -split ',') | ForEach-Object { ($_ -split '/')[0].Trim().ToLower() } |
                                    Where-Object { $_ } | Select-Object -Unique)
                                $state = [string]$_.state
                                # FTP sites are run by the FTP service, so appcmd (which asks the web
                                # service) always says "Unknown". Ask the FTP side instead.
                                if ($protos.Count -gt 0 -and @($protos | Where-Object { $_ -ne 'ftp' }).Count -eq 0) {
                                    $state = Get-FtpSiteState ([string]$_.'SITE.NAME') $state
                                }
                                [ordered]@{ name = $_.'SITE.NAME'; state = $state; protocols = $protos }
                            } })
                }
            }
        } catch { Add-CollectorError 'iis' $_ }
    }
    }
    $null = Measure-Step 'machine keys' {
    if ($Roles -contains 'IIS') {
        try { $mk = Get-MachineKeys $State; if ($mk) { $checks.machine_keys = $mk } } catch { Add-CollectorError 'machine keys' $_ }
    }
    }
    $null = Measure-Step 'ad replication' {
    if ($Roles -contains 'Domain controller') {
        try {
            $ad = [ordered]@{ replication = @(); partners = 0; sysvol_shared = $null; netlogon_shared = $null }
            $csv = Invoke-RepAdmin @('/showrepl', $env:COMPUTERNAME, '/csv')
            if ($csv) {
                $rows = @($csv | ConvertFrom-Csv | Where-Object { $_.'showrepl_COLUMNS' -eq 'showrepl_INFO' })
                $ad.partners = $rows.Count
                $ad.replication = @($rows | Where-Object { [int]$_.'Number of Failures' -gt 0 } | ForEach-Object {
                        [ordered]@{
                            partner = [string]$_.'Source DSA'; naming_context = [string]$_.'Naming Context'
                            failures = [int]$_.'Number of Failures'; last_error = [string]$_.'Last Failure Status'
                            last_success = [string]$_.'Last Success Time'
                        }
                    })
            }
            $shares = @(Get-CimInstance -ClassName Win32_Share | ForEach-Object { $_.Name })
            $ad.sysvol_shared = $shares -contains 'SYSVOL'
            $ad.netlogon_shared = $shares -contains 'NETLOGON'
            $checks.ad = $ad
        } catch { Add-CollectorError 'ad' $_ }
    }
    }
    $null = Measure-Step 'dhcp scopes' {
    if ($Roles -contains 'DHCP server' -and (Get-Command Get-DhcpServerv4ScopeStatistics -ErrorAction SilentlyContinue)) {
        try {
            $scopes = @{}
            foreach ($s in @(Get-DhcpServerv4Scope)) { $scopes[[string]$s.ScopeId] = $s }
            $checks.dhcp = @(Get-DhcpServerv4ScopeStatistics | ForEach-Object {
                    $sc = $scopes[[string]$_.ScopeId]
                    [ordered]@{
                        scope = [string]$_.ScopeId; name = if ($sc) { [string]$sc.Name } else { '' }
                        active = if ($sc) { [string]$sc.State -eq 'Active' } else { $true }
                        in_use_pct = [Math]::Round([double]$_.PercentageInUse, 1); free = [int]$_.Free
                    }
                })
        } catch { Add-CollectorError 'dhcp' $_ }
    }
    }
    $null = Measure-Step 'hyper-v' {
    if ($Roles -contains 'Hyper-V' -and (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
        try {
            # Each VM's state, uptime, CPU and memory, and its checkpoints (snapshots): one call for all of them
            $snaps = @{}
            try { foreach ($c in @(Get-VM | Get-VMSnapshot -ErrorAction SilentlyContinue)) { $k = [string]$c.VMName; if (-not $snaps[$k]) { $snaps[$k] = @() }; $snaps[$k] += $c } } catch { }
            $checks.hyperv = @(Get-VM | ForEach-Object {
                    $v = $_; $mine = @($snaps[[string]$v.Name] | Where-Object { $_ } | Sort-Object CreationTime)
                    $up = $null; try { if ($v.Uptime) { $up = [int64]$v.Uptime.TotalSeconds } } catch { }
                    $mb = { param($b) if ($null -eq $b) { $null } else { [int64]([int64]$b / 1MB) } }
                    [ordered]@{ name = [string]$v.Name; state = [string]$v.State; status = [string]$v.Status
                        uptime_s = $up; cpu_pct = $(try { [int]$v.CPUUsage } catch { $null }); cpus = $(try { [int]$v.ProcessorCount } catch { $null })
                        mem_mb = (& $mb $v.MemoryAssigned); mem_demand_mb = (& $mb $v.MemoryDemand); mem_startup_mb = (& $mb $v.MemoryStartup)
                        mem_max_mb = $(if ($v.DynamicMemoryEnabled) { & $mb $v.MemoryMaximum } else { $null }); dynamic = [bool]$v.DynamicMemoryEnabled
                        generation = $(try { [int]$v.Generation } catch { $null }); replication = [string]$v.ReplicationHealth
                        checkpoints = $mine.Count
                        oldest_checkpoint = $(if ($mine.Count) { ConvertTo-UtcString $mine[0].CreationTime } else { $null })
                        checkpoint_names = @($mine | Select-Object -Last 5 | ForEach-Object { Limit-Text ([string]$_.Name) 80 })
                        checkpoint_type = $(if ($mine.Count) { [string]$mine[-1].SnapshotType } else { $null }) }
                })
        } catch { Add-CollectorError 'hyperv' $_ }
    }
    }
    $null = Measure-Step 'printers' {
    if ($Roles -contains 'Print server' -and (Get-Command Get-Printer -ErrorAction SilentlyContinue)) {
        try {
            $checks.printers = @(Get-Printer | Where-Object { $_.Shared } | ForEach-Object {
                    [ordered]@{ name = [string]$_.Name; status = [string]$_.PrinterStatus; jobs = [int]$_.JobCount }
                })
        } catch { Add-CollectorError 'printers' $_ }
    }
    }
    $null = Measure-Step 'rds sessions' {
    if ($Roles -contains 'Remote Desktop Session Host') {
        try {
            $lines = @(Get-QUserOutput | Select-Object -Skip 1)
            $checks.rds = [ordered]@{
                active       = @($lines | Where-Object { $_ -match '\sActive\s' }).Count
                disconnected = @($lines | Where-Object { $_ -match '\sDisc\s' }).Count
            }
        } catch { Add-CollectorError 'rds' $_ }
    }
    }
    $null = Measure-Step 'defender' {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus
            $mode = [string]$mp.AMRunningMode
            $def = [ordered]@{
                mode = $mode; antivirus_enabled = [bool]$mp.AntivirusEnabled
                realtime = [bool]$mp.RealTimeProtectionEnabled
                signature_age_days = $(if ($null -ne $mp.AntivirusSignatureAge) { [int]$mp.AntivirusSignatureAge } else { $null })
                signature_updated = $null; signature_version = [string]$mp.AntivirusSignatureVersion
                quick_scan_end = $null; full_scan_end = $null
                detections = @()
            }
            # When the last quick and full scans finished (never: empty, or year 1601 on some builds)
            # When the definitions were last updated on this PC (the age above is as of this report, not now)
            foreach ($p in @(@('quick_scan_end', 'QuickScanEndTime'), @('full_scan_end', 'FullScanEndTime'), @('signature_updated', 'AntivirusSignatureLastUpdated'))) {
                try { $t = $mp.($p[1]); if ($t -and ([DateTime]$t).Year -gt 2000) { $def[$p[0]] = ConvertTo-UtcString $t } } catch { }
            }
            try {
                $names = @{}
                foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$t.ThreatID] = [string]$t.ThreatName }
                # Only detections not reported before (tracked by detection time).
                $after = $Since
                if ($State.cursors.ContainsKey('Defender')) { $after = [DateTime]::FromFileTimeUtc([long]$State.cursors['Defender']).ToLocalTime() }
                $new = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
                    Where-Object { $_.InitialDetectionTime -gt $after } | Sort-Object InitialDetectionTime)
                if ($new.Count -gt 0) {
                    $State.cursors['Defender'] = ([DateTime]$new[-1].InitialDetectionTime).ToFileTimeUtc()
                }
                $def.detections = @($new | Select-Object -Last 20 | ForEach-Object {
                        [ordered]@{
                            time = ConvertTo-UtcString $_.InitialDetectionTime
                            threat = if ($names[[string]$_.ThreatID]) { $names[[string]$_.ThreatID] } else { "Threat $($_.ThreatID)" }
                            resource = Limit-Text ([string](@($_.Resources)[0])) 200
                            action_success = [bool]$_.ActionSuccess
                        }
                    })
            } catch { }
            $checks.defender = $def
        } catch { Add-CollectorError 'defender' $_ }
    }
    }
    return $checks
}

function ConvertFrom-DiskPartTable([string[]]$Lines) {
    # diskpart prints fixed-width tables; the row of dashes under the header gives the columns.
    $dash = -1
    for ($i = 1; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match '^\s*-{3,}(\s+-{2,})+\s*$') { $dash = $i; break } }
    if ($dash -lt 1) { return @() }
    $starts = @(); $lens = @()
    foreach ($m in [regex]::Matches($Lines[$dash], '-+')) { $starts += $m.Index; $lens += $m.Length }
    $header = $Lines[$dash - 1].PadRight($Lines[$dash].Length)
    $names = @(for ($c = 0; $c -lt $starts.Count; $c++) { $header.Substring($starts[$c], $lens[$c]).Trim() })
    $rows = @()
    for ($i = $dash + 1; $i -lt $Lines.Count; $i++) {
        $line = $Lines[$i]
        if (-not $line.Trim()) { break }
        $row = [ordered]@{}
        for ($c = 0; $c -lt $starts.Count; $c++) {
            $a = $starts[$c]
            $b = if ($c + 1 -lt $starts.Count) { $starts[$c + 1] } else { [Math]::Max($line.Length, $a) }
            $row[$names[$c]] = if ($line.Length -gt $a) { $line.Substring($a, [Math]::Min($b, $line.Length) - $a).Trim() } else { '' }
        }
        $rows += , $row
    }
    return , $rows
}

function Invoke-DiskPart([string]$Command) {
    $tmpDir = New-AgentTempDir
    $tmp = Join-Path $tmpDir 'script.txt'
    $outFile = "$tmp.out"
    try {
        Set-Content -Path $tmp -Value $Command -Encoding ASCII
        $p = Start-Process -FilePath 'diskpart.exe' -ArgumentList "/s `"$tmp`"" -RedirectStandardOutput $outFile -NoNewWindow -PassThru
        if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { }; throw 'diskpart timed out' }
        return @(Get-Content -Path $outFile -ErrorAction SilentlyContinue)
    } finally { Remove-TreeSafe $tmpDir }
}

function Get-AmdRaidHealth($State) {
    # AMD RAIDXpert2 writes array and disk events to the System log as "AMD RAID API".
    # The array state is worked out from them (latest event per logical drive) and kept
    # in the state file, so an array that went critical long ago is still known.
    $src = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\AMD RAID API'
    if (-not (Test-Path $src) -and -not $State.amd_raid) { return $null }
    $drives = @{}
    if ($State.amd_raid) {
        try { foreach ($p in ($State.amd_raid | ConvertFrom-Json).PSObject.Properties) { $drives[$p.Name] = @{ state = [string]$p.Value.state; detail = [string]$p.Value.detail; time = (ConvertTo-IsoText $p.Value.time) } } } catch { }
    }
    $since = (Get-Date).AddDays(-90)
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'AMD RAID API'; StartTime = $since } -MaxEvents 2000 -ErrorAction Stop | Sort-Object TimeCreated, RecordId)
    } catch {
        if (-not ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like 'No events were found*')) { throw }
    }
    $warnings = @()
    $recent = (Get-Date).AddHours(-24)
    $ports = @{}
    foreach ($e in $events) {
        $msg = [string]$e.Message
        if (-not $msg) { try { $msg = [string](([xml]$e.ToXml()).Event.EventData.Data | Select-Object -First 1) } catch { } }
        $when = ConvertTo-UtcString $e.TimeCreated
        if ($msg -match 'Logical drive "\s*(.+?)\s*" goes (\w+)') {
            $name = $Matches[1]; $word = $Matches[2].ToLower()
            # (not $state: PowerShell variable names ignore case, so it would overwrite $State)
            $driveState = switch -regex ($word) { '^(online|normal|functional|ready)$' { 'Healthy' } '^(critical|degraded)$' { 'Critical' } default { 'Offline' } }
            $drives[$name] = @{ state = $driveState; detail = ''; time = $when }
        } elseif ($msg -match 'Rebuild on logical drive "\s*(.+?)\s*" (.+)$') {
            $name = $Matches[1]; $what = $Matches[2].Trim().ToLower()
            if (-not $drives.ContainsKey($name)) { $drives[$name] = @{ state = 'Critical'; detail = ''; time = $when } }
            if ($what -eq 'completed') { $drives[$name] = @{ state = 'Healthy'; detail = 'rebuild completed'; time = $when } }
            elseif ($drives[$name].state -ne 'Healthy' -or $what -eq 'started') {
                $pct = if ($what -match '(\d+)%') { "$($Matches[1])%" } elseif ($what -match 'resumed|started') { $what } else { $what }
                $drives[$name] = @{ state = 'Rebuilding'; detail = $pct; time = $when }
                if ($what -match 'paused|aborted|stopped|failed') { $drives[$name].state = 'Critical'; $drives[$name].detail = "rebuild $what" }
            }
        } elseif ($e.TimeCreated -ge $recent -and $msg -match '[Pp]ort (\d+) target (\d+)') {
            $key = "port $($Matches[1]) target $($Matches[2])"
            if (-not $ports.ContainsKey($key)) { $ports[$key] = @{ down = 0; timeout = 0; bad = 0; unplugged = 0 } }
            if ($msg -match 'set down') { $ports[$key].down++ }
            elseif ($msg -match 'timeout') { $ports[$key].timeout++ }
            elseif ($msg -match 'BSL update') { $ports[$key].bad++ }
            elseif ($msg -match 'unplugged') { $ports[$key].unplugged++ }
        }
    }
    foreach ($k in $ports.Keys) {
        $p = $ports[$k]; $bits = @()
        if ($p.down) { $bits += "dropped out $($p.down) time(s)" }
        if ($p.unplugged) { $bits += "unplugged" }
        if ($p.timeout) { $bits += "$($p.timeout) timeout(s)" }
        if ($p.bad) { $bits += "$($p.bad) bad sector(s) remapped" }
        if ($bits) { $warnings += "AMD RAID disk on $($k): $($bits -join ', ') in the last 24 h" }
    }
    $State.amd_raid = ($drives | ConvertTo-Json -Depth 3 -Compress)
    $volumes = @(foreach ($n in ($drives.Keys | Sort-Object)) {
        $d = $drives[$n]
        $status = switch ($d.state) {
            'Healthy' { 'Healthy' }
            'Rebuilding' { "Rebuilding $($d.detail)".Trim() }
            'Critical' { 'Critical (a disk has failed)' + $(if ($d.detail) { ", $($d.detail)" } else { '' }) }
            default { 'Offline (failed)' }
        }
        [ordered]@{ volume = $n; letter = ''; label = $n; type = 'AMD RAID'; status = $status; info = "since $($d.time)" }
    })
    return [ordered]@{ volumes = $volumes; warnings = $warnings }
}

function Test-ProgramFilesPath([string]$Path) {
    # Under Program Files (either), with no '..': folders only administrators can write to, by default
    if (-not $Path -or $Path -match '\.\.' -or $Path -match '^\\\\') { return $false }
    $full = $Path.Replace('/', '\')
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432)) {
        if ($root -and $full.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Test-SignedBy([string]$Path, [string]$Publisher) {
    # A valid Authenticode signature, from a certificate naming $Publisher
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        return ($sig.Status -eq 'Valid' -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -match [regex]::Escape($Publisher))
    } catch { return $false }
}

function Find-OmReport {
    # Only where Dell installs it (1.0.95, security review R5): before, the first omreport.exe on the PATH, which runs
    # as SYSTEM every few minutes, and a folder on the PATH may be one other users can write to
    foreach ($p in @("$env:ProgramFiles\Dell\SysMgt\oma\bin\omreport.exe", "${env:ProgramFiles(x86)}\Dell\SysMgt\oma\bin\omreport.exe")) {
        if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    }
    return $null
}

function Invoke-OmReport([string]$Exe, [string[]]$Arguments) {
    # omreport's semicolon-separated output: tables of "Header;Header" then rows.
    $tmpDir = New-AgentTempDir
    $outFile = Join-Path $tmpDir 'out.txt'
    try {
        $p = Start-Process -FilePath $Exe -ArgumentList ($Arguments + @('-fmt', 'ssv')) -RedirectStandardOutput $outFile -NoNewWindow -PassThru
        if (-not $p.WaitForExit(90000)) { try { $p.Kill() } catch { }; throw "omreport $($Arguments -join ' ') timed out" }
        return ConvertFrom-OmSsv @(Get-Content -Path $outFile -ErrorAction SilentlyContinue)
    } finally { Remove-TreeSafe $tmpDir }
}

function ConvertFrom-OmSsv([string[]]$Lines) {
    $rows = @(); $head = $null; $section = ''
    foreach ($line in $Lines) {
        $t = $line.Trim()
        if (-not $t) { $head = $null; continue }
        if ($t -notmatch ';') { $section = $t; $head = $null; continue }
        $cells = @($t.Split(';') | ForEach-Object { $_.Trim() })
        if (-not $head) { $head = $cells; continue }
        $row = [ordered]@{ '_section' = $section }
        for ($i = 0; $i -lt $head.Count; $i++) { $row[$head[$i]] = if ($i -lt $cells.Count) { $cells[$i] } else { '' } }
        $rows += , $row
    }
    return , $rows
}

function Get-DellOmsaHealth {
    # Dell OpenManage Server Administrator: PERC controllers, virtual and physical
    # disks, and the chassis health summary (power, fans, temperatures, memory...).
    $exe = Find-OmReport
    if (-not $exe) { return $null }
    $res = [ordered]@{ physical = @(); volumes = @(); drives = @(); hardware = @() }
    $ctrls = Invoke-OmReport $exe @('storage', 'controller')
    foreach ($c in $ctrls) {
        if (-not $c['ID']) { continue }
        $cname = $c['Name']
        if ($c['Status'] -and $c['Status'] -ne 'Ok') {
            $res.drives += [ordered]@{ name = "Controller $cname"; index = [int]$c['ID']; status = "$($c['Status']) ($($c['State']))" }
        }
        foreach ($v in (Invoke-OmReport $exe @('storage', 'vdisk', "controller=$($c['ID'])"))) {
            if ($null -eq $v['ID'] -or $v['ID'] -eq '') { continue }
            $st = [string]$v['State']; $sev = [string]$v['Status']
            $status = if ($st -match 'Degraded') { 'Degraded (a disk has failed)' }
                      elseif ($st -match 'Failed|Offline') { "Failed ($st)" }
                      elseif ($st -match 'Rebuild|Resynch|Reconstruct') { $(if ($st -eq 'Rebuilding') { 'Rebuilding' } else { "Rebuilding ($st)" }) }
                      elseif ($sev -eq 'Critical' -or $sev -eq 'Non-Recoverable') { "Failed ($st, $sev)" }
                      elseif ($sev -and $sev -ne 'Ok') { "Warning ($st)" }
                      else { 'Healthy' }
            $res.volumes += [ordered]@{ volume = "$cname VD $($v['ID'])"; letter = ''; label = $(if ($v['Name']) { $v['Name'] } else { "VD $($v['ID'])" })
                type = "PERC $($v['Layout'])".Trim(); status = $status; info = [string]$v['Device Name'] }
        }
        foreach ($d in (Invoke-OmReport $exe @('storage', 'pdisk', "controller=$($c['ID'])"))) {
            if (-not $d['ID']) { continue }
            $sev = [string]$d['Status']; $st = [string]$d['State']
            $pred = [string]$d['Failure Predicted'] -eq 'Yes'
            $health = if ($sev -eq 'Critical' -or $sev -eq 'Non-Recoverable' -or $st -match 'Failed|Offline|Removed') { 'Unhealthy' }
                      elseif ($pred -or ($sev -and $sev -ne 'Ok')) { 'Warning' } else { 'Healthy' }
            $res.physical += [ordered]@{ name = "Disk $($d['ID'])"; serial = [string]$d['Serial No.']; media = [string]$d['Media']; bus = [string]$d['Bus Protocol']
                health = $health; status = $(if ($pred) { "Predictive failure, $st" } else { $st }); size_gb = $(if ($d['Capacity'] -match '([\d.,]+)\s*GB') { [Math]::Round([double]($Matches[1] -replace ',', ''), 0) } else { 0 }) }
        }
    }
    foreach ($h in (Invoke-OmReport $exe @('chassis'))) {
        if ($h['COMPONENT']) { $res.hardware += [ordered]@{ component = [string]$h['COMPONENT']; severity = [string]$h['SEVERITY'] } }
    }
    return $res
}

function ConvertTo-IsoText($Value) {
    # PowerShell 7's ConvertFrom-Json turns ISO date strings into DateTimes; keep them as text.
    if ($Value -is [DateTime]) { return ConvertTo-UtcString $Value }
    return [string]$Value
}

function Get-PreviousRun($Runs, [string]$Finished) {
    # When the run before this one finished (so this run's events come after it), else a day earlier
    $before = @(@($Runs) | Where-Object { $_ -and [string]$_ -lt $Finished } | Sort-Object)
    if ($before.Count) { return [string]$before[-1] }
    try { return ConvertTo-UtcString ([DateTime]::Parse($Finished).ToUniversalTime().AddDays(-1)) } catch { return '' }
}

# Why one run warned or failed, from Veeam's PowerShell: each VM or item's status, Veeam's reason and its own
# warning lines, and the run's warning and error lines. Run in this PowerShell, or in PowerShell 7 when Veeam's
# module needs it (Backup & Replication 13 needs 7.6), so it's kept as text.
function Get-VeeamLookupScript { return @'
param([string]$Session)
function Cut([string]$t, [int]$n) { $t = ($t -replace '\s+', ' ').Trim(); if ($t.Length -gt $n) { $t.Substring(0, $n - 1) + [char]0x2026 } else { $t } }
Import-Module Veeam.Backup.PowerShell -ErrorAction Stop -WarningAction SilentlyContinue -DisableNameChecking
$s = $null
try { $s = Get-VBRBackupSession -Id ([guid]$Session) -ErrorAction Stop } catch { $s = [Veeam.Backup.Core.CBackupSession]::Get([guid]$Session) }
if (-not $s) { return $null }
$tasks = @()
try { $tasks = @(Get-VBRTaskSession -Session $s -ErrorAction Stop) } catch { try { $tasks = @($s.GetTaskSessions()) } catch { } }
$objects = @($tasks | Sort-Object { if ([string]$_.Status -eq 'Success') { 1 } else { 0 } }, Name | Select-Object -First 30 | ForEach-Object {
    $details = @()
    if ([string]$_.Status -ne 'Success') {  # the VM's own warning and error lines (e.g. why changed block tracking couldn't be used)
        try { $details = @($_.Logger.GetLog().UpdatedRecords | Where-Object { [string]$_.Status -in 'EWarning', 'EFailed' } | Select-Object -First 8 |
            ForEach-Object { Cut ([string]$_.Title) 400 } | Where-Object { $_ } | Select-Object -Unique) } catch { }
    }
    [ordered]@{ name = (Cut ([string]$_.Name) 120); status = [string]$_.Status; reason = (Cut ([string]$_.Info.Reason) 400); details = @($details) } })
$log = @()
try {
    $log = @($s.Logger.GetLog().UpdatedRecords | Where-Object { [string]$_.Status -in 'EWarning', 'EFailed' } | Select-Object -First 20 | ForEach-Object {
        [ordered]@{ status = $(if ([string]$_.Status -eq 'EFailed') { 'Failed' } else { 'Warning' }); text = (Cut ([string]$_.Title) 400) } })
} catch { }
[ordered]@{ objects = @($objects); log = @($log) }
'@ }

function Get-VeeamPolicyScript { return @'
param([string]$Names)
# Each agent policy's computers and their latest backup: the policy's own sessions (named "<policy>") only send
# its settings to the computers; each computer's backup is a session named "<policy> - <computer>". Read only.
Import-Module Veeam.Backup.PowerShell -ErrorAction Stop -WarningAction SilentlyContinue -DisableNameChecking
$since = (Get-Date).AddDays(-14)
$all = $null
$out = @()
$sched = @()
foreach ($n in @($Names -split "`n" | Where-Object { $_ })) {
    # Whether the policy runs on a schedule (1.0.74): an unscheduled one's computers back up only when someone runs it,
    # so not having run lately isn't a problem. Only a clear answer counts.
    $on = $null
    try {
        $pj = @(Get-VBRComputerBackupJob -Name $n -ErrorAction Stop | Where-Object { [string]$_.Name -eq $n }) | Select-Object -First 1
        if ($pj) {
            foreach ($pn in 'ScheduleEnabled', 'IsScheduleEnabled', 'EnableSchedule', 'JobScheduleEnabled') {
                if ($pj.PSObject.Properties[$pn] -and $pj.$pn -is [bool]) { $on = [bool]$pj.$pn; break }
            }
        }
    } catch { }
    $sched += [ordered]@{ policy = $n; scheduled = $on }
    $rows = @{}
    $sess = @()
    try { $sess = @(Get-VBRComputerBackupJobSession -Name "$n*" -ErrorAction Stop) } catch {
        try { if ($null -eq $all) { $all = @(Get-VBRComputerBackupJobSession -ErrorAction Stop) }
              $sess = @($all | Where-Object { ([string]$_.Name + [string]$_.JobName) -like "*$n*" }) } catch { } }
    foreach ($x in $sess) {
        $nm = [string]$(if ($x.Name) { $x.Name } else { $x.JobName })
        if ($nm -notlike "$n - *") { continue }
        $comp = $nm.Substring($n.Length + 3).Trim()
        $end = $x.EndTime
        if (-not ($end -is [DateTime]) -or $end.Year -lt 2000 -or $end -lt $since) { continue }  # still running, or old
        $res = switch -regex ([string]$x.Result) { '^Succe' { 'Success' } '^Warn' { 'Warning' } '^Fail' { 'Failed' } default { '' } }
        if (-not $res) { continue }
        $t = $end.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $r = $rows[$comp]; if (-not $r) { $r = @{ computer = $comp; result = ''; finished = ''; last_success = ''; runs = @() }; $rows[$comp] = $r }
        if ($t -gt $r.finished) { $r.finished = $t; $r.result = $res }
        if ($res -ne 'Failed' -and $t -gt $r.last_success) { $r.last_success = $t }
        $r.runs = @(@($r.runs) + $t | Sort-Object -Unique | Select-Object -Last 12)
    }
    if (-not $rows.Count) {  # no sessions to read: the restore points say when each computer last backed up
        try {
            foreach ($b in @(Get-VBRBackup -ErrorAction Stop | Where-Object { [string]$_.JobName -eq $n -or [string]$_.Name -like "$n*" })) {
                foreach ($rp in @(Get-VBRRestorePoint -Backup $b -ErrorAction Stop)) {
                    $comp = [string]$rp.Name; $ct = $rp.CreationTime
                    if (-not $comp -or -not ($ct -is [DateTime])) { continue }
                    $t = $ct.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    $r = $rows[$comp]; if (-not $r) { $r = @{ computer = $comp; result = 'Success'; finished = ''; last_success = ''; runs = @(); from = 'restore points' }; $rows[$comp] = $r }
                    if ($t -gt $r.finished) { $r.finished = $t; $r.last_success = $t }
                    $r.runs = @(@($r.runs) + $t | Sort-Object -Unique | Select-Object -Last 12)
                }
            }
        } catch { }
    }
    foreach ($r in $rows.Values) { $out += [ordered]@{ policy = $n; computer = $r.computer; result = $r.result; finished = $r.finished
        last_success = $r.last_success; runs = @($r.runs); from = $(if ($r.from) { $r.from } else { 'sessions' }) } }
}
[ordered]@{ computers = @($out); schedules = @($sched) }
'@ }

function Invoke-VeeamScript([string]$Script, [string]$Arg) {
    # One of the read-only scripts above, with Veeam's PowerShell: in this PowerShell, or PowerShell 7 when the
    # module needs it (Backup & Replication 13). $null if the module isn't there.
    $mod = Get-Module -ListAvailable -Name 'Veeam.Backup.PowerShell' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $mod) { return $null }
    $needs = $null; try { $needs = [version]$mod.PowerShellVersion } catch { }
    if ($needs -and $needs -gt $PSVersionTable.PSVersion) {
        $pwsh = Find-Pwsh
        if (-not $pwsh) { throw "Veeam's PowerShell needs PowerShell $needs or later, which isn't installed" }
        $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Arg))
        $cmd = "& { $Script } ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$b64'))) | ConvertTo-Json -Depth 6 -Compress"
        $txt = Invoke-InPwsh $pwsh $cmd
        $line = @($txt -split "`r?`n" | Where-Object { $_.Trim().StartsWith('{') }) | Select-Object -Last 1
        if ($line) { return ($line | ConvertFrom-Json) }
        return $null
    }
    return (& ([scriptblock]::Create($Script)) $Arg)
}

function Get-VeeamPolicyComputers($State, [string[]]$Policies) {
    # Agent policies' computers (Get-VeeamPolicyScript), read at most hourly; the last answer in between
    $Policies = @($Policies | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $Policies.Count) { return @() }
    $nowSecs = [int64]([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds
    $key = $Policies -join "`n"
    $script:veeamPolicySched = @{}
    if ($State.veeam_policy_sched) { try { foreach ($x in @(ConvertFrom-Json $State.veeam_policy_sched)) { if ($x -and $null -ne $x.scheduled) { $script:veeamPolicySched[[string]$x.policy] = [bool]$x.scheduled } } } catch { } }
    if ($State.veeam_policy -and $State.veeam_policy_key -eq $key -and ($nowSecs - [int64]$State.veeam_policy_checked) -lt 3600) {
        try { return @(@(ConvertFrom-Json $State.veeam_policy) | Where-Object { $_ }) } catch { }
    }
    $rows = @()
    try {
        $r = Invoke-VeeamScript (Get-VeeamPolicyScript) $key
        if ($r) {
            $script:veeamPolicySched = @{}
            foreach ($x in @($r.schedules)) { if ($x -and $null -ne $x.scheduled) { $script:veeamPolicySched[[string]$x.policy] = [bool]$x.scheduled } }
            $State.veeam_policy_sched = (ConvertTo-Json @(foreach ($k in $script:veeamPolicySched.Keys) { [ordered]@{ policy = $k; scheduled = $script:veeamPolicySched[$k] } }) -Compress)
        }
        if ($r) { $rows = @(@($r.computers) | Where-Object { $_ } | ForEach-Object { [ordered]@{ policy = [string]$_.policy; computer = [string]$_.computer
            result = [string]$_.result; finished = (ConvertTo-IsoText $_.finished); last_success = (ConvertTo-IsoText $_.last_success)
            runs = @(@($_.runs) | Where-Object { $_ } | ForEach-Object { ConvertTo-IsoText $_ }); from = [string]$_.from } }) }
    } catch { Write-AgentLog "WARN Veeam PowerShell couldn't read the agent policies' computers: $($_.Exception.Message)" }
    $State.veeam_policy = (ConvertTo-Json @($rows) -Depth 5 -Compress); $State.veeam_policy_key = $key; $State.veeam_policy_checked = $nowSecs
    return $rows
}

function Find-Pwsh {
    # PowerShell 7, for modules that need it: where its installer puts it, or where it says it did (signed by
    # Microsoft then), never the PATH (1.0.95, security review R5)
    foreach ($c in @("$env:ProgramFiles\PowerShell\7\pwsh.exe", "$env:ProgramFiles\PowerShell\7-preview\pwsh.exe")) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions' -ErrorAction SilentlyContinue)) {
        $dir = (Get-ItemProperty -LiteralPath $k.PSPath -Name InstallLocation -ErrorAction SilentlyContinue).InstallLocation
        if (-not $dir) { continue }
        $c = Join-Path $dir 'pwsh.exe'
        if ((Test-Path -LiteralPath $c) -and ((Test-ProgramFilesPath $c) -or (Test-SignedBy $c 'Microsoft'))) { return $c }
    }
    return $null
}

function Invoke-InPwsh([string]$Pwsh, [string]$Command, [int]$TimeoutSec = 180) {
    # Runs a command in PowerShell 7 and returns what it printed; stopped after TimeoutSec
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Pwsh
    $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc"
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch { }; throw "PowerShell 7 didn't finish within $TimeoutSec s" }
    if ($p.ExitCode -ne 0) { throw ("PowerShell 7: " + (($err.Result -split "`r?`n" | Where-Object { $_ } | Select-Object -First 1) -as [string])) }
    return $out.Result
}

function Get-VeeamRunIssue([string]$Log, [string]$Session, [string]$JobId = '', [string]$Since, [string]$Until, [switch]$NoPowerShell) {
    # Why one run of a Veeam job warned or failed: from Veeam's PowerShell on a backup server (Backup &
    # Replication 11 or later; 13 and later through PowerShell 7), else from the Veeam event log between the
    # run before and this one finishing.
    $issue = [ordered]@{ session = $Session; source = ''; objects = @(); log = @() }
    $mod = if (-not $NoPowerShell -and $Session -match '^[0-9a-fA-F-]{36}$') { Get-Module -ListAvailable -Name 'Veeam.Backup.PowerShell' -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($mod) {
        try {
            $r = $null
            $needs = $null; try { $needs = [version]$mod.PowerShellVersion } catch { }
            if ($needs -and $needs -gt $PSVersionTable.PSVersion) {
                $pwsh = Find-Pwsh
                if (-not $pwsh) { throw "Veeam's PowerShell needs PowerShell $needs or later, which isn't installed" }
                $cmd = "& { $(Get-VeeamLookupScript) } '$Session' | ConvertTo-Json -Depth 6 -Compress"
                $txt = Invoke-InPwsh $pwsh $cmd
                $line = @($txt -split "`r?`n" | Where-Object { $_.Trim().StartsWith('{') }) | Select-Object -Last 1
                if ($line) { $r = $line | ConvertFrom-Json }
            } else {
                $r = & ([scriptblock]::Create((Get-VeeamLookupScript))) $Session
            }
            if ($r) {
                $issue.source = 'Veeam PowerShell'
                $issue.objects = @(@($r.objects) | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = [string]$_.name; status = [string]$_.status
                    reason = [string]$_.reason; details = @(@($_.details) | Where-Object { $_ } | ForEach-Object { [string]$_ }) } })
                $issue.log = @(@($r.log) | Where-Object { $_ } | ForEach-Object { [ordered]@{ status = [string]$_.status; text = [string]$_.text } })
                return $issue
            }
        } catch { Write-AgentLog "WARN Veeam PowerShell couldn't read the run: $($_.Exception.Message)" }
    }
    # The event log: warnings and errors written during the run (not the job's own "finished" event)
    $issue.source = 'event log'
    try {
        $from = [DateTime]::Parse($Since).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
        $to = [DateTime]::Parse($Until).ToUniversalTime().AddSeconds(5).ToString('yyyy-MM-ddTHH:mm:ss.000Z')
        $xp = "*[System[(Level=2 or Level=3) and TimeCreated[@SystemTime>'$from' and @SystemTime<='$to']]]"
        $evs = @(Get-WinEvent -LogName $Log -FilterXPath $xp -MaxEvents 200 -ErrorAction Stop | Sort-Object RecordId)
        $mine = @($evs | Where-Object { $x = $_.ToXml(); ($Session -match '^[0-9a-fA-F-]{36}$' -and $x -match [regex]::Escape($Session)) -or ($JobId -match '^[0-9a-fA-F-]{36}$' -and $x -match [regex]::Escape($JobId)) })
        if ($mine.Count) { $evs = $mine }  # events that name this run or job, when there are any
        $issue.log = @($evs | Where-Object { $_.Id -notin 190, 191, 490, 790 } | Select-Object -Last 20 | ForEach-Object {
            $t = ''; try { $t = [string]$_.Message } catch { }
            [ordered]@{ status = $(if ($_.Level -eq 2) { 'Failed' } else { 'Warning' }); text = (Limit-Text (($t -split "`r?`n")[0] -replace '\s+', ' ') 400) } } | Where-Object { $_.text })
    } catch { }
    return $issue
}

function Get-VeeamJobs($State) {
    # Veeam Backup & Replication: every job writes a "... job '<name>' finished with
    # <result>" event to the Veeam Backup log (190 backup and replication, 490 backup
    # copy, 790 agent backup...). Each job's latest result and recent run times are kept
    # in the state file, so a job that stops running at all can be spotted too.
    $jobs = @{}
    if ($State.veeam) {
        try {
            foreach ($p in ($State.veeam | ConvertFrom-Json).PSObject.Properties) {
                $v = $p.Value
                $jobs[$p.Name] = @{ name = [string]$v.name; type = [string]$v.type; result = [string]$v.result; finished = (ConvertTo-IsoText $v.finished)
                    retry = [bool]$v.retry; fails = [int]$v.fails; detail = [string]$v.detail; last_success = (ConvertTo-IsoText $v.last_success); session = [string]$v.session
                    runs = @($v.runs | Where-Object { $_ } | ForEach-Object { ConvertTo-IsoText $_ }); issue = $v.issue }
            }
        } catch { }
    }
    # Backup windows: when each job started (event 110, or 710 for agent jobs) and when each VM's task in it finished
    # (event 150), so Rollcall knows when a server was being backed up: its snapshot is taken and removed in between.
    $win = @{ started = @{}; windows = @() }
    if ($State.veeam_win) {
        try {
            $w = $State.veeam_win | ConvertFrom-Json
            foreach ($p in @($w.started.PSObject.Properties)) {
                $win.started[$p.Name] = @{ name = [string]$p.Value.name; start = (ConvertTo-IsoText $p.Value.start); done = (ConvertTo-IsoText $p.Value.done) } }
            $win.windows = @($w.windows | Where-Object { $_ } | ForEach-Object { [ordered]@{ vm = [string]$_.vm; job = [string]$_.job
                start = (ConvertTo-IsoText $_.start); end = (ConvertTo-IsoText $_.end); state = [string]$_.state } })
        } catch { }
    }
    $hasLog = $false
    try { $hasLog = [bool](Get-WinEvent -ListLog 'Veeam Backup' -ErrorAction Stop) } catch { }
    if (-not $hasLog -and -not $jobs.Count) { return $null }
    if ($hasLog) {
        Reset-LogCursor $State 'veeam_cursor' 'Veeam Backup'
        $xp = if ($State.veeam_cursor) { "*[System[EventRecordID>$([int64]$State.veeam_cursor)]]" }
              else { "*[System[TimeCreated[timediff(@SystemTime) <= $(30 * 86400000)]]]" }
        $events = @()
        try { $events = @(Get-WinEvent -LogName 'Veeam Backup' -FilterXPath $xp -MaxEvents 5000 -ErrorAction Stop | Sort-Object RecordId) }
        catch { if (-not ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like 'No events were found*')) { throw } }
        foreach ($e in $events) {
            if ($e.RecordId -gt [int64]$State.veeam_cursor) { $State.veeam_cursor = [int64]$e.RecordId }
            $vals = @()
            try { $vals = @(([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_) { [string]$_.'#text' } else { '' } }) } catch { continue }
            if ([int]$e.Id -in 110, 150, 710) {
                $desc = if ($vals.Count) { [string]$vals[$vals.Count - 1] } else { '' }
                if ($desc -notmatch '(?i)\b(job|task)\b' -and $e.Message) { $desc = [string]$e.Message }
                $jid = if ($vals.Count -gt 1 -and [string]$vals[1] -match '^[0-9a-fA-F-]{36}$') { [string]$vals[1] } else { '' }
                $when = ConvertTo-UtcString $e.TimeCreated
                if ([int]$e.Id -ne 150) {
                    $jn = if ($desc -match "(?i)\bjob\s+['`"](?<n>.+?)['`"]\s") { $Matches['n'] }
                          elseif ($desc -match '(?i)\bjob\s+(?<n>.+?)\s+(?:has\s+been\s+|was\s+|is\s+)?started') { $Matches['n'] } else { '' }
                    if (-not $jid -and -not $jn) { continue }
                    $win.started[$(if ($jid) { $jid } else { $jn })] = @{ name = $jn; start = $when; done = '' }
                } elseif ($desc -match "(?i)\bVM\s+['`"]?(?<vm>.+?)['`"]?\s+task\s+has\s+finished\s+with\s+['`"]?(?<st>\w+)") {
                    $vm = $Matches['vm']; $st = $Matches['st']
                    # Its job: by ID when the event carries it, else the one started most recently and still running
                    $k = if ($jid -and $win.started.ContainsKey($jid)) { $jid } else {
                        @($win.started.Keys | Where-Object { -not $win.started[$_].done -and [string]$win.started[$_].start -le $when } |
                          Sort-Object { [string]$win.started[$_].start } -Descending | Select-Object -First 1) }
                    $j = if ($k) { $win.started[[string]$k] } else { $null }
                    $jname = if ($j -and $j.name) { $j.name } elseif ($k -and $jobs.ContainsKey([string]$k)) { $jobs[[string]$k].name } else { '' }
                    $win.windows = @(@($win.windows) + [ordered]@{ vm = (Limit-Text $vm 100); job = (Limit-Text $jname 100)
                        start = $(if ($j) { $j.start } else { $when }); end = $when; state = (Limit-Text $st 20) })
                }
                continue
            }
            if ($vals.Count -lt 3) { continue }
            $desc = [string]$vals[$vals.Count - 1]
            # Most say "Backup job 'Name' finished with Success."; agent backup jobs (event 790) leave
            # out the quotes: "Agent Backup job Name finished with Success."
            if ($desc -notmatch "^(?<type>.+?) job (?:'(?<name>.+)'|(?<bare>.+?)) finished with (?<res>\w+)\.?\s*(?<detail>.*)$") { continue }
            $jname = if ($Matches['name']) { $Matches['name'] } else { $Matches['bare'] }
            $jtype = $Matches['type']; $jdetail = $Matches['detail']; $jres = $Matches['res']
            if ($vals.Count -gt 6 -and [string]$vals[6]) { $jname = [string]$vals[6] }  # the job's own spelling
            $res = switch ([string]$vals[2]) { '0' { 'Success' } '1' { 'Warning' } '2' { 'Failed' } default { $jres } }
            $id = if ([string]$vals[1] -match '^[0-9a-fA-F-]{36}$') { [string]$vals[1] } else { $jname }
            $when = ConvertTo-UtcString $e.TimeCreated
            $j = if ($jobs.ContainsKey($id)) { $jobs[$id] } else { @{ runs = @(); last_success = '' } }
            # Failed runs in a row (a stop part-way keeps the count: retries cut off by a shutdown are still failing)
            if (@($j.runs) -notcontains $when) { $j.fails = $(if ($res -eq 'Failed') { [int]$j.fails + 1 } elseif ($res -eq 'Stopped') { [int]$j.fails } else { 0 }) }
            $j.name = $jname; $j.type = $jtype; $j.result = $res; $j.finished = $when
            $j.detail = Limit-Text $jdetail 200; $j.session = [string]$vals[0]
            $j.retry = ($res -eq 'Failed' -and $vals.Count -gt 5 -and [string]$vals[5] -eq 'True')
            if ($res -ne 'Failed') { $j.last_success = $when }
            if (@($j.runs) -notcontains $when) { $j.runs = @(@($j.runs) + $when | Select-Object -Last 12) }
            $jobs[$id] = $j
            foreach ($wk in @($id, $jname)) { if ($wk -and $win.started.ContainsKey([string]$wk) -and -not $win.started[[string]$wk].done) { $win.started[[string]$wk].done = $when } }
        }
    }
    # Forget jobs with no run for 60 days (deleted, or retired).
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-60).ToString('yyyy-MM-ddTHH:mm:ssZ')
    foreach ($k in @($jobs.Keys)) { if ($jobs[$k].finished -and [string]$jobs[$k].finished -lt $cutoff) { $jobs.Remove($k) } }
    # Why the latest run of a job warned or failed: looked up once per run
    $looked = 0
    foreach ($k in @($jobs.Keys)) {
        $j = $jobs[$k]
        if ($j.result -notin 'Warning', 'Failed') { $j.issue = $null; continue }
        if ($j.issue -and [string]$j.issue.session -eq [string]$j.session) { continue }
        if ($looked -ge 5) { continue }  # a few per run, so one bad night doesn't make a slow run
        $looked++
        $since = Get-PreviousRun $j.runs $j.finished
        $j.issue = Get-VeeamRunIssue -Log 'Veeam Backup' -Session $j.session -JobId $k -Since $since -Until $j.finished
    }
    $State.veeam = ($jobs | ConvertTo-Json -Depth 7 -Compress)
    # Keep the last 36 hours of windows (Rollcall keeps its own history), and jobs started in the last day
    $wcut = (Get-Date).ToUniversalTime().AddHours(-36).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $scut = (Get-Date).ToUniversalTime().AddHours(-24).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $win.windows = @($win.windows | Where-Object { $_ -and [string]$_.end -ge $wcut } | Select-Object -Last 400)
    foreach ($k in @($win.started.Keys)) { if ([string]$win.started[$k].start -lt $scut) { $win.started.Remove($k) } }
    $State.veeam_win = ([ordered]@{ started = $win.started; windows = @($win.windows) } | ConvertTo-Json -Depth 5 -Compress)
    $script:veeamWindows = [ordered]@{ windows = @($win.windows)
        running = @(foreach ($k in $win.started.Keys) { $x = $win.started[$k]; if (-not $x.done) { [ordered]@{ job = $(if ($x.name) { $x.name } elseif ($jobs.ContainsKey($k)) { $jobs[$k].name } else { $k }); start = $x.start } } }) }
    $list = @(foreach ($k in $jobs.Keys) { $j = $jobs[$k]
        [ordered]@{ source = 'Backup & Replication'; id = $k; name = $j.name; type = $j.type; result = $j.result; finished = $j.finished
            retry = [bool]$j.retry; fails = [int]$j.fails; detail = $j.detail; last_success = $j.last_success; session = $j.session; runs = @($j.runs); issue = $j.issue } })
    # Agent policies: each computer's own backups, listed under the policy as "<policy>\<computer>"
    $pol = @($list | Where-Object { [string]$_.type -match '(?i)\b(agent|backup) policy\b' })
    if ($pol.Count) {
        foreach ($c in @(Get-VeeamPolicyComputers $State @($pol | ForEach-Object { [string]$_.name }))) {
            $p = $pol | Where-Object { [string]$_.name -eq [string]$c.policy } | Select-Object -First 1
            $item = [ordered]@{ source = 'Backup & Replication'; id = "$(if ($p) { $p.id } else { $c.policy })\$($c.computer)"
                name = "$($c.policy)\$($c.computer)"; type = 'Agent backup'; result = $c.result; finished = $c.finished; retry = $false
                detail = $(if ($c.from -eq 'restore points') { 'from its restore points' } else { '' }); last_success = $c.last_success
                session = $c.finished; runs = @($c.runs); issue = $null }
            if ($script:veeamPolicySched -and $script:veeamPolicySched.ContainsKey([string]$c.policy)) { $item.scheduled = $script:veeamPolicySched[[string]$c.policy] }
            $list += $item
        }
        foreach ($p in $pol) { if ($script:veeamPolicySched -and $script:veeamPolicySched.ContainsKey([string]$p.name)) { $p.scheduled = $script:veeamPolicySched[[string]$p.name] } }
    }
    return $list
}

function Reset-LogCursor($State, [string]$Name, [string]$Log) {
    # A log cleared or made afresh (e.g. Veeam reinstalled or upgraded) numbers its records from 1 again: a place kept
    # from before would then never see a new one. When the newest record is below it, read the last 30 days again.
    if (-not $State.$Name) { return }
    $top = $null
    try { $top = [int64](@(Get-WinEvent -LogName $Log -MaxEvents 1 -ErrorAction Stop)[0].RecordId) } catch { }
    if ($null -ne $top -and $top -lt [int64]$State.$Name) {
        $State.$Name = $null
        Write-AgentLog "The $Log log starts again from the beginning (cleared, or Veeam reinstalled): reading its last 30 days again"
    }
}

function Get-VeeamAgentJobs($State) {
    # Veeam Agent for Microsoft Windows on this computer (standalone, or managed by a backup server
    # through a backup policy or agent backup job): each session writes event 190 "Veeam Agent
    # 'Name' finished with Success." (191 when it failed and will be retried) to its own log.
    $jobs = @{}
    if ($State.veeam_agent) {
        try {
            foreach ($p in ($State.veeam_agent | ConvertFrom-Json).PSObject.Properties) {
                $v = $p.Value
                $jobs[$p.Name] = @{ name = [string]$v.name; result = [string]$v.result; finished = (ConvertTo-IsoText $v.finished)
                    retry = [bool]$v.retry; fails = [int]$v.fails; detail = [string]$v.detail; last_success = (ConvertTo-IsoText $v.last_success)
                    runs = @($v.runs | Where-Object { $_ } | ForEach-Object { ConvertTo-IsoText $_ }); issue = $v.issue }
            }
        } catch { }
    }
    $hasLog = $false
    try { $hasLog = [bool](Get-WinEvent -ListLog 'Veeam Agent' -ErrorAction Stop) } catch { }
    if (-not $hasLog -and -not $jobs.Count) { return $null }
    if ($hasLog) {
        Reset-LogCursor $State 'veeam_agent_cursor' 'Veeam Agent'
        $xp = if ($State.veeam_agent_cursor) { "*[System[(EventID=190 or EventID=191) and EventRecordID>$([int64]$State.veeam_agent_cursor)]]" }
              else { "*[System[(EventID=190 or EventID=191) and TimeCreated[timediff(@SystemTime) <= $(30 * 86400000)]]]" }
        $events = @()
        try { $events = @(Get-WinEvent -LogName 'Veeam Agent' -FilterXPath $xp -MaxEvents 2000 -ErrorAction Stop | Sort-Object RecordId) }
        catch { if (-not ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like 'No events were found*')) { throw } }
        foreach ($e in $events) {
            if ($e.RecordId -gt [int64]$State.veeam_agent_cursor) { $State.veeam_agent_cursor = [int64]$e.RecordId }
            $texts = @()
            try { $texts = @(([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_) { [string]$_.'#text' } else { '' } }) } catch { }
            try { $texts += [string]$e.Message } catch { }
            $m = $null
            foreach ($x in $texts) {
                if ($x -match "Veeam Agent (?:'(?<name>[^']+)'|(?<bare>.+?)) finished with (?<res>\w+)") { $m = $Matches; break }
            }
            if (-not $m) { continue }
            $jname = if ($m['name']) { $m['name'] } else { $m['bare'] }
            $res = switch -regex ([string]$m['res']) { '^Succe' { 'Success' } '^Warn' { 'Warning' } '^(Fail|Err)' { 'Failed' } default { [string]$m['res'] } }
            if ($e.Id -eq 191) { $res = 'Failed' }
            elseif ($e.Level -eq 2) { $res = 'Failed' } elseif ($e.Level -eq 3 -and $res -eq 'Success') { $res = 'Warning' }
            $detail = ''
            foreach ($x in $texts) { if ($x -match 'Job details:\s*(?<d>.+)') { $detail = $Matches['d'].Trim(); break } }
            $id = "agent:$jname"
            $when = ConvertTo-UtcString $e.TimeCreated
            $j = if ($jobs.ContainsKey($id)) { $jobs[$id] } else { @{ runs = @(); last_success = '' } }
            if (@($j.runs) -notcontains $when) { $j.fails = $(if ($res -eq 'Failed') { [int]$j.fails + 1 } elseif ($res -eq 'Stopped') { [int]$j.fails } else { 0 }) }
            $j.name = $jname; $j.result = $res; $j.finished = $when; $j.detail = Limit-Text $detail 200
            $j.retry = ($e.Id -eq 191)
            if ($res -ne 'Failed') { $j.last_success = $when }
            if (@($j.runs) -notcontains $when) { $j.runs = @(@($j.runs) + $when | Select-Object -Last 12) }
            $jobs[$id] = $j
        }
    }
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-60).ToString('yyyy-MM-ddTHH:mm:ssZ')
    foreach ($k in @($jobs.Keys)) { if ($jobs[$k].finished -and [string]$jobs[$k].finished -lt $cutoff) { $jobs.Remove($k) } }
    foreach ($k in @($jobs.Keys)) {
        $j = $jobs[$k]
        if ($j.result -notin 'Warning', 'Failed') { $j.issue = $null; continue }
        if ($j.issue -and [string]$j.issue.session -eq [string]$j.finished) { continue }
        $since = Get-PreviousRun $j.runs $j.finished
        $j.issue = Get-VeeamRunIssue -Log 'Veeam Agent' -Session $j.finished -Since $since -Until $j.finished -NoPowerShell
    }
    $State.veeam_agent = ($jobs | ConvertTo-Json -Depth 7 -Compress)
    return @(foreach ($k in $jobs.Keys) { $j = $jobs[$k]
        [ordered]@{ source = 'Veeam Agent'; id = $k; name = $j.name; type = 'Agent backup (this device)'; result = $j.result; finished = $j.finished
            retry = [bool]$j.retry; fails = [int]$j.fails; detail = $j.detail; last_success = $j.last_success; session = $j.finished; runs = @($j.runs); issue = $j.issue } })
}

# ---- Other backup products ----------------------------------------------------------------------------------------
# Each is a small definition: how to find its command on this computer, and how to turn the command's output into
# job results ({ id; name; type; result = Success | Warning | Failed; finished (UTC); detail }). Get-BackupProductJobs
# keeps each job's history in the state file (as for Veeam), so a job that stops running is spotted too, and feeds
# the same Backups check and tab. Only read: each command lists jobs and changes nothing.
function Get-NbuStatusText([int]$Code) {
    $t = @{ 1 = 'partially successful: some files were not backed up'; 2 = 'none of the requested files were backed up'
    13 = 'file read failed'; 24 = 'socket write failed'; 25 = 'cannot connect on socket'; 41 = 'network connection timed out'
    42 = 'network read failed'; 48 = 'client hostname could not be found'; 50 = 'client process aborted'
    54 = 'timed out connecting to client'; 58 = "can't connect to client"; 59 = 'access to the client was not allowed'
    71 = 'none of the files in the file list exist'; 84 = 'media write error'; 96 = 'unable to allocate new media for backup'
    150 = 'termination requested by administrator'; 156 = 'snapshot error encountered'
    196 = 'client backup was not attempted because the backup window closed'; 800 = 'resource request failed'
    2074 = 'disk volume is down'; 2106 = 'disk storage server is down' }
    if ($t.ContainsKey($Code)) { return $t[$Code] }
    return 'see the NetBackup status code reference'
}

function ConvertFrom-NbuJobs([string[]]$Lines) {
    # bpdbjobs -report -all_columns: one job per line, commas between fields ("\," inside one). Fields: jobid, jobtype,
    # state, status, policy, schedule, client, server, started, elapsed, ended (Unix times), ... Backups (type 0) and
    # catalog backups (6) that are done (state 3); status 0 is success, 1 partly successful, anything else failed.
    $out = @()
    foreach ($ln in $Lines) {
        $f = @([regex]::Split([string]$ln, '(?<!\\),') | ForEach-Object { $_ -replace '\\,', ',' })
        if ($f.Count -lt 11 -or $f[0] -notmatch '^\d+$') { continue }
        if ($f[1] -notin '0', '6' -or $f[2] -ne '3' -or $f[3] -notmatch '^\d+$' -or $f[10] -notmatch '^\d+$' -or [int64]$f[10] -le 0) { continue }
        $code = [int]$f[3]
        $res = if ($code -eq 0) { 'Success' } elseif ($code -eq 1) { 'Warning' } else { 'Failed' }
        $policy = $(if ($f[1] -eq '6') { 'Catalog backup' } else { $f[4] }); $client = $f[6]
        $why = if ($code -eq 0) { '' } else { "status ${code}: $(Get-NbuStatusText $code)" }
        $out += [ordered]@{ id = "nbu:$policy|$client"; name = "$policy / $client"; type = "NetBackup $(if ($f[5]) { $f[5] } else { 'backup' })"
            result = $res; finished = ([DateTime]'1970-01-01Z').AddSeconds([int64]$f[10]).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            detail = $why; job = $f[0] }
    }
    return $out
}

function ConvertFrom-DpSessions([string[]]$Lines) {
    # omnirpt -report list_sessions -tab: lines starting # are headings (the last one names the columns), the rest
    # one session each, tabs between. Backup sessions that have finished: Completed is a success, Completed/Errors and
    # Completed/Failures finished with warnings, Failed and Aborted failed.
    $head = $null; $out = @()
    foreach ($ln in $Lines) {
        if ([string]$ln -match '^#') { if ($ln -match "`t") { $head = @(($ln -replace '^#\s*', '') -split "`t" | ForEach-Object { $_.Trim() }) }; continue }
        if (-not $head -or [string]$ln -notmatch "`t") { continue }
        $v = @($ln -split "`t"); $r = @{}
        for ($i = 0; $i -lt [Math]::Min($head.Count, $v.Count); $i++) { $r[$head[$i]] = ([string]$v[$i]).Trim() }
        if ($r['Session Type'] -and $r['Session Type'] -ne 'Backup') { continue }
        $res = switch -regex ([string]$r['Status']) { '^Completed$' { 'Success' } '^Completed/' { 'Warning' } '^(Failed|Aborted)' { 'Failed' } default { '' } }
        if (-not $res) { continue }  # in progress, queuing, waiting for a mount
        $end = $null
        foreach ($k in 'End Time_t', 'Start Time_t') { if ($r[$k] -match '^\d{9,}$') { $end = ([DateTime]'1970-01-01Z').AddSeconds([int64]$r[$k]).ToUniversalTime(); break } }
        if (-not $end) { foreach ($k in 'End Time', 'Start Time') { $t = [DateTime]::MinValue; if ($r[$k] -and [DateTime]::TryParse($r[$k], [ref]$t)) { $end = $t.ToUniversalTime(); break } } }
        if (-not $end) { continue }
        $spec = $(if ($r['Specification']) { $r['Specification'] } else { 'Interactive' })
        $bits = @()
        if ($res -ne 'Success') { $bits += ([string]$r['Status']).ToLower() -replace '/', ' with ' }
        foreach ($k in 'Errors', 'Warnings') { if ($r[$k] -match '^\d+$' -and [int]$r[$k] -gt 0) { $bits += "$($r[$k]) $($k.ToLower().TrimEnd('s'))(s)" } }
        if ($r['Failed DA'] -match '^\d+$' -and [int]$r['Failed DA'] -gt 0) {
            $all = [int]$r['Failed DA'] + $(if ($r['Completed DA'] -match '^\d+$') { [int]$r['Completed DA'] } else { 0 })
            $bits += "$($r['Failed DA']) of $all disk agents failed"
        }
        $out += [ordered]@{ id = "dp:$spec"; name = $spec; type = "Data Protector $(if ($r['Mode']) { $r['Mode'] } else { 'backup' })"
            result = $res; finished = $end.ToString('yyyy-MM-ddTHH:mm:ssZ'); detail = ($bits -join '; '); job = [string]$r['Session ID'] }
    }
    return $out
}

function Get-BackupProducts {
    return @(
        @{ name = 'NetBackup'; key = 'nbu'
           find = { foreach ($c in @("$env:ProgramFiles\Veritas\NetBackup\bin\admincmd\bpdbjobs.exe", "${env:ProgramFiles(x86)}\Veritas\NetBackup\bin\admincmd\bpdbjobs.exe")) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } } }   # not the PATH (1.0.95, review R5)
           read = { param($exe) ConvertFrom-NbuJobs @(& $exe -report -all_columns 2>$null) } },
        @{ name = 'Data Protector'; key = 'dp'
           find = { foreach ($c in @("$env:ProgramFiles\OmniBack\bin\omnirpt.exe", "${env:ProgramFiles(x86)}\OmniBack\bin\omnirpt.exe")) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } } }
           read = { param($exe) ConvertFrom-DpSessions @(& $exe -report list_sessions -timeframe 168 168 -tab 2>$null) } }
    )
}

function Get-BackupProductJobs($State, $Products = (Get-BackupProducts)) {
    # Every product found on this computer: its jobs' latest results, with their history kept here. $null if none.
    $all = @(); $found = $false
    foreach ($p in $Products) {
        $exe = & $p.find
        $key = "bp_$($p.key)"
        if (-not $exe -and -not $State.$key) { continue }
        $found = $true
        $jobs = @{}
        if ($State.$key) {
            try { foreach ($q in ($State.$key | ConvertFrom-Json).PSObject.Properties) { $v = $q.Value
                $jobs[$q.Name] = @{ name = [string]$v.name; type = [string]$v.type; result = [string]$v.result; finished = (ConvertTo-IsoText $v.finished)
                    detail = [string]$v.detail; last_success = (ConvertTo-IsoText $v.last_success); job = [string]$v.job
                    runs = @($v.runs | Where-Object { $_ } | ForEach-Object { ConvertTo-IsoText $_ }) } } } catch { }
        }
        if ($exe) {
            $rows = @()
            try { $rows = @(& $p.read $exe) } catch { Write-AgentLog "WARN $($p.name): couldn't read its jobs: $($_.Exception.Message)" }
            foreach ($r in @($rows | Sort-Object { $_.finished })) {
                $j = if ($jobs.ContainsKey($r.id)) { $jobs[$r.id] } else { @{ runs = @(); last_success = '' } }
                if ($j.finished -and [string]$r.finished -lt [string]$j.finished) { continue }
                $j.name = $r.name; $j.type = $r.type; $j.result = $r.result; $j.finished = $r.finished; $j.detail = Limit-Text $r.detail 300; $j.job = $r.job
                if ($r.result -ne 'Failed') { $j.last_success = $r.finished }
                if (@($j.runs) -notcontains $r.finished) { $j.runs = @(@($j.runs) + $r.finished | Select-Object -Last 12) }
                $jobs[$r.id] = $j
            }
        }
        $cutoff = (Get-Date).ToUniversalTime().AddDays(-60).ToString('yyyy-MM-ddTHH:mm:ssZ')
        foreach ($k in @($jobs.Keys)) { if ($jobs[$k].finished -and [string]$jobs[$k].finished -lt $cutoff) { $jobs.Remove($k) } }
        $State.$key = ($jobs | ConvertTo-Json -Depth 5 -Compress)
        foreach ($k in $jobs.Keys) { $j = $jobs[$k]
            $issue = if ($j.result -in 'Warning', 'Failed' -and $j.detail) { [ordered]@{ session = $j.finished; source = $p.name; objects = @()
                log = @([ordered]@{ status = $j.result; text = $j.detail }) } } else { $null }
            $all += [ordered]@{ source = $p.name; id = $k; name = $j.name; type = $j.type; result = $j.result; finished = $j.finished
                retry = $false; detail = $j.detail; last_success = $j.last_success; session = "$($j.job)"; runs = @($j.runs); issue = $issue } }
    }
    if (-not $found) { return $null }
    return $all
}

function Get-VboJobs($State) {
    # Veeam Backup for Microsoft 365, through its PowerShell module. Loading the module
    # is slow, so this runs every 30 minutes and the last answer is reused in between.
    if (-not (Get-Service -Name 'Veeam.Archiver.Service' -ErrorAction Ignore)) { return $null }
    $nowSecs = [int64]([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds
    if ($State.vbo -and $State.vbo_checked -and ($nowSecs - [int64]$State.vbo_checked) -lt 1800) {
        # Windows PowerShell 5.1's ConvertFrom-Json returns a JSON array as one object rather
        # than one item per job, so unwrap it with foreach instead of the pipeline.
        try {
            $cached = ConvertFrom-Json $State.vbo
            return @(foreach ($j in @($cached)) { if ($null -eq $j) { continue }
                    $o = [ordered]@{}; foreach ($p in $j.PSObject.Properties) { $o[$p.Name] = $(if ($p.Value -is [DateTime]) { ConvertTo-UtcString $p.Value } else { $p.Value }) }; $o })
        } catch { }
    }
    try { Import-Module Veeam.Archiver.PowerShell -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null }
    catch {
        $mod = Get-ChildItem -Path "$env:ProgramFiles\Veeam" -Filter 'Veeam.Archiver.PowerShell.psd1' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $mod) { throw "Veeam Backup for Microsoft 365's PowerShell module isn't installed or can't be loaded: $($_.Exception.Message)" }
        Import-Module $mod.FullName -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null
    }
    $list = @()
    $sets = @(@{ type = 'Backup'; cmd = 'Get-VBOJob' }, @{ type = 'Backup copy'; cmd = 'Get-VBOCopyJob' })
    foreach ($set in $sets) {
        if (-not (Get-Command $set.cmd -ErrorAction SilentlyContinue)) { continue }
        $jobs = @()
        try { $jobs = @(& $set.cmd -ErrorAction Stop) } catch { Add-CollectorError "veeam m365 ($($set.cmd))" $_; continue }
        foreach ($j in $jobs) {
            $last = $null; $next = $null
            try { if ($j.LastRun -and ([DateTime]$j.LastRun).Year -gt 2000) { $last = ConvertTo-UtcString $j.LastRun } } catch { }
            try { if ($j.NextRun -and ([DateTime]$j.NextRun).Year -gt 2000) { $next = ConvertTo-UtcString $j.NextRun } } catch { }
            $list += [ordered]@{ source = 'Microsoft 365'; id = "vbo:$($j.Name)"; name = [string]$j.Name; type = $set.type; result = [string]$j.LastStatus
                finished = $last; next_run = $next; enabled = [bool]$j.IsEnabled; retry = $false; detail = ''; runs = @() }
        }
    }
    $State.vbo = (ConvertTo-Json -InputObject @($list) -Depth 3 -Compress)
    $State.vbo_checked = $nowSecs
    return $list
}

function Get-StorageHealth($State) {
    # Physical disks and Storage Spaces (Windows 8 / Server 2012 and later), software RAID on
    # dynamic disks (mirrors, RAID-5) from diskpart, and SMART status from the disk drives.
    $st = [ordered]@{ physical = @(); virtual = @(); volumes = @(); dyn_disks = @(); drives = @(); warnings = @(); hardware = @() }
    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        try {
            $st.physical = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
                    [ordered]@{ name = [string]$_.FriendlyName; serial = ([string]$_.SerialNumber).Trim(); media = [string]$_.MediaType; bus = [string]$_.BusType
                        health = [string]$_.HealthStatus; status = (@($_.OperationalStatus) -join ', '); size_gb = [Math]::Round($_.Size / 1GB, 0) }
                })
        } catch { Add-CollectorError 'physical disks' $_ }
        try {
            $st.virtual = @(Get-VirtualDisk -ErrorAction Stop | ForEach-Object {
                    [ordered]@{ name = [string]$_.FriendlyName; layout = [string]$_.ResiliencySettingName
                        health = [string]$_.HealthStatus; status = (@($_.OperationalStatus) -join ', ') }
                })
        } catch { }
    }
    try {
        $st.drives = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop | Where-Object { $_.Status -and $_.Status -ne 'OK' } | ForEach-Object {
                [ordered]@{ name = [string]$_.Model; index = [int]$_.Index; status = [string]$_.Status }
            })
    } catch { }
    try {
        $amd = Get-AmdRaidHealth $State
        if ($amd) {
            $st.volumes = @($st.volumes) + @($amd.volumes)
            $st.warnings = @($amd.warnings)
        }
    } catch { Add-CollectorError 'amd raid' $_ }
    try {
        $dell = Get-DellOmsaHealth
        if ($dell) {
            $st.physical = @($st.physical) + @($dell.physical)
            $st.volumes = @($st.volumes) + @($dell.volumes)
            $st.drives = @($st.drives) + @($dell.drives)
            $st.hardware = @($dell.hardware)
        }
    } catch { Add-CollectorError 'dell omsa' $_ }
    $dynamic = $false
    try { $dynamic = [bool](@(Get-CimInstance -ClassName Win32_DiskPartition -ErrorAction Stop | Where-Object { $_.Type -match 'Logical Disk Manager' }).Count) } catch { }
    if ($dynamic) {
        try {
            $vols = ConvertFrom-DiskPartTable (Invoke-DiskPart 'list volume')
            $st.volumes = @($st.volumes) + @($vols | Where-Object { $_['Type'] -and $_['Type'] -ne 'Partition' -and $_['Type'] -ne 'Removable' -and $_['Type'] -ne 'DVD-ROM' } | ForEach-Object {
                    [ordered]@{ volume = [string]$_['Volume ###']; letter = [string]$_['Ltr']; label = [string]$_['Label']; type = [string]$_['Type']
                        status = [string]$_['Status']; info = [string]$_['Info'] }
                })
            $disks = ConvertFrom-DiskPartTable (Invoke-DiskPart 'list disk')
            $st.dyn_disks = @($disks | Where-Object { $_['Status'] -and $_['Status'] -ne 'Online' } | ForEach-Object {
                    [ordered]@{ disk = ([string]$_['Disk ###']).TrimStart('*', ' '); status = [string]$_['Status']; size = [string]$_['Size'] }
                })
        } catch { Add-CollectorError 'software raid' $_ }
    }
    return $st
}

# ---------------------------------------------------------------------------
# Password exposure scan (opt-in: turned on per computer in the Rollcall dashboard)
# ---------------------------------------------------------------------------
# PRIVACY: no password ever leaves this computer. Not the password, not part of it, not a hash
# of it and not the text around it. A finding holds only:
#   path - the file it is in        line - the line (or paragraph) number
#   rule - which kind of thing matched, e.g. "keyvalue"
#   key  - the setting's name, e.g. "DbPassword" (letters, digits, space and ._- only, up to 40)
#   len  - how many characters the value has
# The matched value is measured and then dropped; it is never stored, logged or sent. The
# findings kept between runs in secrets.json on this computer hold the same fields, nothing more.
# File and folder names are sent as they are, so the admin can find the file.
# The rules are generated from the Linux agent's, so both agents find the same things.
$SecretsPath = Join-Path $DataPath 'secrets.json'
$SecretFilesPath = Join-Path $DataPath 'secrets-files.txt'
$SecretBudget = 45          # seconds of scanning per agent run; carries on next run
$SecretMaxText = 2MB
$SecretMaxOffice = 10MB
$SecretPerFile = 20
$SecretMax = 500
$SecretRules = @(
    ,@('cpassword', '\bcpassword[ \t]*=[ \t]*"([^"\r\n]+)"', 'cpassword', @(1), $null, 'any')
    ,@('unattend', '(?is)<(AdministratorPassword|Password)>\s*<Value>([^<]{1,200})</Value>', '{1}', @(2), $null, 'any')
    ,@('securestring', '(?i)ConvertTo-SecureString[ \t]+(?:-String[ \t]+)?(["\''])([^\r\n]{1,200}?)\1', 'ConvertTo-SecureString', @(2), '(?i)-AsPlainText', 'any')
    ,@('securestring', '(?i)ConvertTo-SecureString\b[^|;\r\n]*?-String[ \t]+(["\''])([^\r\n]{1,200}?)\1', 'ConvertTo-SecureString', @(2), '(?i)-AsPlainText', 'any')
    ,@('param', '(?i)(?:^|[ \t(])-(Password|Passwd|Pwd|Pass|PlainPassword|Secret|ApiKey|Token|ClientSecret)[ \t]+(["\''])([^\r\n]{1,200}?)\2', '-{1}', @(3), $null, 'any')
    ,@('netuse', '(?i)\bnet(?:\.exe)?[ \t]+use\b[^\r\n]*?[ \t]/user:[^ \t\r\n]+[ \t]+("[^"\r\n]+"|[^ \t\r\n/"]+)', 'net use', @(1), $null, 'any')
    ,@('netuse', '(?i)\bnet(?:\.exe)?[ \t]+use[ \t]+(?:[a-z]:[ \t]+|\*[ \t]+)?\\\\[^ \t\r\n]+[ \t]+("[^"\r\n]+"|[^ \t\r\n/"]+)', 'net use', @(1), $null, 'any')
    ,@('netuser', '(?i)\bnet(?:\.exe)?[ \t]+user[ \t]+(?:"[^"\r\n]+"|[^ \t\r\n/"]+)[ \t]+("[^"\r\n]+"|[^ \t\r\n/"*]+)', 'net user', @(1), $null, 'any')
    ,@('url', '(?i)\b([a-z][a-z0-9+.\-]{1,15})://[^ \t\r\n/:@"\''<>]{1,64}:([^ \t\r\n/@"\''<>]{1,128})@[\w.\-]', '{1}', @(2), $null, 'any')
    ,@('cmdline', '\b[Mm]ysql(?:dump|admin)?\b[^|;\r\n]*?[ \t]-p([^ \t\r\n\''"\-][^ \t\r\n\''"]{2,199})', 'mysql -p', @(1), $null, 'any')
    ,@('cmdline', '(?:^|[ \t;|&])sshpass[ \t]+-p[ \t]*(["\'']?)([^ \t\r\n"\'']{1,200})\1', 'sshpass -p', @(2), $null, 'any')
    ,@('cmdline', '(?i)\bcurl\b[^|;\r\n]*?[ \t](?:-u|--user)[ \t]+["\'']?[^: \t\r\n"\'']+:([^ \t\r\n"\'']{1,200})', 'curl -u', @(1), $null, 'any')
    ,@('aws', '\b((?:AKIA|ASIA)[0-9A-Z]{16})\b', 'AWS access key', @(1), $null, 'any')
    ,@('github', '\b(gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,250})\b', 'GitHub token', @(1), $null, 'any')
    ,@('slack', '\b(xox[abposr]-[A-Za-z0-9\-]{10,200})', 'Slack token', @(1), $null, 'any')
    ,@('azurekey', '(?i)\b(AccountKey|SharedAccessKey)[ \t]*=[ \t]*([A-Za-z0-9+/]{20,}={0,2})', '{1}', @(2), $null, 'any')
    ,@('connstring', '(?i)(?:^|[;"\'' \t])(password|pwd)[ \t]*=[ \t]*([^;"\''<> \t\r\n][^;"\''<>\r\n]{0,199})', '{1}', @(2), '(?i)(server|data source|user id|uid|host|database|initial catalog)[ \t]*=[^;\r\n]*;', 'any')
    ,@('appsetting', '(?i)\bkey[ \t]*=[ \t]*"([^"\r\n]*(?:password|passwd|pwd|secret|api[_\-]?key|token)[^"\r\n]*)"[ \t]+value[ \t]*=[ \t]*"([^"\r\n]{1,200})"', '{1}', @(2), $null, 'any')
    ,@('xml', '(?i)<([a-z0-9_:.\-]*(?:password|passwd|pwd|secret)[a-z0-9_:.\-]*)(?:[ \t][^>\r\n]*)?>([^<\r\n]{1,200})</', '{1}', @(2), $null, 'any')
    ,@('keyvalue', '(?i)(?:^|[ \t;,{(\[&?"\''<$@])([a-z0-9_.\-]*(?:password|passwd|passwort|kennwort|wachtwoord|pwd|secret|api[_\-]?key|access[_\-]?key|auth[_\-]?token|access[_\-]?token|client[_\-]?secret|private[_\-]?key)[a-z0-9_.\-]*)["\'']?[ \t]*[:=][ \t]*(?:"([^"\r\n]{1,200})"|\''([^\''\r\n]{1,200})\''|([^ \t\r\n"\'',;}<>]{1,200}))', '{1}', @(2, 3, 4), $null, 'any')
    ,@('notes', '(?i)(?:^|[ \t(\[,;:\-])(password|passwd|passcode|pass|pwd|pw|kennwort|passwort|wachtwoord)[ \t]*(?:is[ \t]+|:|=|-)[ \t]*["\'']?([^ \t\r\n"\'']{4,200})', '{1}', @(2), $null, 'doc')
    ,@('savedlogin', '(?i)\bpassword[ \t]+([^ \t\r\n]{1,200})', 'password', @(1), $null, 'netrc')
    ,@('savedlogin', '(?m)^[^#:\r\n]+:[^:\r\n]*:[^:\r\n]*:[^:\r\n]*:([^\r\n]{1,200})', '.pgpass', @(1), $null, 'pgpass')
    ,@('privkey', '(?m)^Encryption:[ \t]*none', 'PuTTY key', @(), $null, 'any')
)
$SecretKeySkip = New-Object Text.RegularExpressions.Regex('(?i)(expir|polic|length|_len|maxage|minage|age$|hint|reset|requir|change|complex|histor|never|last|count|min[_\-]|max[_\-]|_min|_max|minimum|maximum|enabled|type|format|prompt|label|file|path|url|uri|hash|salt|field|column|placeholder|validat|strength|rule|mode|timeout|attempt|lockout|forgot|manager)')
$SecretPlaceholder = New-Object Text.RegularExpressions.Regex('(?i)^(\$[\w{(]|%[\w()]+%|\{\{|\{%|<%|<[\w/!]|#\{|@\{|@\(|\[\[|env[:.]|process\.env|os\.environ|getenv|\(|vault[:(]|enc\(|encrypted[:(]|\{cipher\}|!vault|secretref|keyvault|/|\\\\|[a-z]:\\)')
$SecretSheetHeader = New-Object Text.RegularExpressions.Regex('(?i)^[ \t"]*(passwords?|passwd|pwd|pw|pass|kennwort|passwort|wachtwoord)[ \t"]*$')
$SecretFileName = New-Object Text.RegularExpressions.Regex('(?i)^((my[ _\-]?)?(password|passwd|pwd|login|credential|secret)s?|creds|(.*[^a-z])?(passwords|passwds|pwds|logins|credentials|creds|kennw(\u00f6|oe)rter|passw(\u00f6|oe)rter|wachtwoorden)([^a-z].*)?)$')
$SecretWords = @('always', 'auto', 'default', 'disabled', 'dummy', 'empty', 'enabled', 'example', 'false', 'fixme', 'hidden', 'masked', 'n/a', 'never', 'nil', 'no', 'none', 'not_set', 'notset', 'null', 'optional', 'pass', 'passwd', 'password', 'placeholder', 'prompt', 'redacted', 'required', 'sample', 'secret', 'string', 'tbd', 'todo', 'token', 'true', 'undefined', 'unset', 'yes', 'your-password', 'your_password', 'yourpassword')
$SecretSkipDirs = @('$recycle.bin', '.cache', '.cargo', '.config', '.gem', '.git', '.gradle', '.hg', '.local', '.m2',
    '.mozilla', '.npm', '.nuget', '.nvm', '.pyenv', '.rbenv', '.rustup', '.svn', '.thunderbird', '.trash', '.venv',
    '.vscode-server', '__pycache__', 'anaconda3', 'appdata', 'bower_components', 'dist-packages', 'miniconda3',
    'node_modules', 'packages', 'program files', 'program files (x86)', 'programdata', 'site-packages', 'snap',
    'system volume information', 'trash', 'vendor', 'venv', 'windows', 'winsxs')
$SecretTextExt = @('bash', 'bat', 'cfg', 'cmd', 'cnf', 'conf', 'config', 'cs', 'csv', 'env', 'go', 'inc', 'ini',
    'java', 'js', 'json', 'key', 'md', 'pem', 'php', 'ppk', 'properties', 'ps1', 'psd1', 'psm1', 'py', 'rb', 'reg',
    'rtf', 'sh', 'sql', 'tfvars', 'toml', 'ts', 'txt', 'udl', 'vbs', 'xml', 'yaml', 'yml', 'zsh')
$SecretTextNames = @('.bash_history', '.boto', '.env', '.git-credentials', '.my.cnf', '.mysql_history', '.netrc',
    '.npmrc', '.pgpass', '.psql_history', '.pypirc', '.python_history', '.s3cfg', '.sh_history', '.zsh_history',
    '_netrc', 'credentials', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'id_rsa')
$SecretDocExt = @('csv', 'docx', 'md', 'rtf', 'txt', 'xlsx')
$SecretCodeExt = @('cs', 'go', 'java', 'js', 'php', 'ps1', 'psm1', 'py', 'rb', 'ts', 'vbs')
$SecretNameOnlyExt = @('doc', 'ods', 'odt', 'pdf', 'xls')

function Get-SecretRules {
    if (-not $script:SecretRx) {
        $script:SecretRx = @(foreach ($r in $SecretRules) {
                $need = $null
                if ($r[4]) { $need = New-Object Text.RegularExpressions.Regex($r[4]) }
                @{ id = $r[0]; rx = New-Object Text.RegularExpressions.Regex($r[1], [Text.RegularExpressions.RegexOptions]::Multiline)
                    key = $r[2]; vals = @($r[3]); need = $need; scope = $r[5] }
            })
    }
    return $script:SecretRx
}

# How long the value is if it looks like a real secret, else $null. The value itself is not kept.
function Get-SecretValueLength([string]$Value, [string]$Key, [bool]$Quoted, [string]$Kind) {
    $v = $Value.Trim()
    if (-not $Quoted) { $v = $v.TrimEnd([char[]]'.,;)') }
    if ($v.Length -ge 2 -and ($v[0] -eq [char]'"' -or $v[0] -eq [char]"'") -and $v[$v.Length - 1] -eq $v[0]) {
        $v = $v.Substring(1, $v.Length - 2); $Quoted = $true
    }
    $low = $v.ToLowerInvariant()
    if ($v.Length -lt 4 -or $SecretPlaceholder.IsMatch($v) -or [regex]::IsMatch($v, '^(.)\1+$') -or $SecretWords -ccontains $low) { return $null }
    if ($low.Contains('example') -or $low.Contains('xxxx') -or $v.Contains('****') -or $v.Contains([string][char]0x2026) -or $v.Contains('<') -or $low -ceq $Key.ToLowerInvariant()) { return $null }
    if (-not $Quoted) {
        if ($Kind -eq 'code' -or $v.Contains('(') -or [regex]::IsMatch($v, '^[A-Za-z_]\w*(\.\w+)+$')) { return $null }
    }
    return $v.Length
}

# For free text: the word after "password" only counts if it looks like one (a digit or symbol,
# or a capital letter after the first character).
function Test-SecretComplex([string]$Value) {
    $v = $Value.Trim().TrimEnd([char[]]'.,;)')
    return ([regex]::IsMatch($v, '[^A-Za-z]') -or ($v.Length -gt 1 -and [regex]::IsMatch($v.Substring(1), '[A-Z]')))
}

function New-SecretFinding($Line, [string]$Rule, [string]$Key, $Len) {
    return [ordered]@{ line = $Line; rule = $Rule; key = $Key; len = $Len }
}

# Run the rules over a file's text. Returns findings without any of the matched text.
function Get-SecretTextFindings([string]$Text, [string]$Kind, [string]$Special = '') {
    $out = New-Object System.Collections.ArrayList
    $seen = @{}; $hitLines = @{}
    $starts = New-Object 'System.Collections.Generic.List[int]'
    $starts.Add(0)
    foreach ($m in [regex]::Matches($Text, "`n")) { $starts.Add($m.Index + 1) }
    $sa = $starts.ToArray()
    foreach ($r in (Get-SecretRules)) {
        if ($r.scope -eq 'doc' -and $Kind -ne 'doc') { continue }
        if (($r.scope -eq 'netrc' -or $r.scope -eq 'pgpass') -and $Special -ne $r.scope) { continue }
        foreach ($m in $r.rx.Matches($Text)) {
            $ln = [Array]::BinarySearch($sa, $m.Index)
            if ($ln -lt 0) { $ln = (-bnot $ln) - 1 }
            if ($r.need) {
                $end = if ($ln + 1 -lt $sa.Length) { $sa[$ln + 1] } else { $Text.Length }
                if (-not $r.need.IsMatch($Text.Substring($sa[$ln], $end - $sa[$ln]))) { continue }
            }
            $k = $r.key
            for ($g = 1; $g -lt $m.Groups.Count; $g++) { $k = $k.Replace("{$g}", $m.Groups[$g].Value) }
            $k = [regex]::Replace($k, '[^A-Za-z0-9_.\- ]', '')
            if ($k.Length -gt 40) { $k = $k.Substring(0, 40) }
            $generic = ($r.id -eq 'xml' -or $r.id -eq 'keyvalue' -or $r.id -eq 'notes')
            if (($generic -or $r.id -eq 'appsetting') -and $SecretKeySkip.IsMatch($k)) { continue }
            if ($generic -and $hitLines.ContainsKey($ln)) { continue }  # a more specific rule already reported this line
            $n = $null
            if ($r.vals.Count) {
                $gi = $null
                foreach ($g in $r.vals) { if ($m.Groups[$g].Success) { $gi = $g; break } }
                if ($null -eq $gi) { continue }
                $quoted = -not ($r.id -eq 'notes' -or ($r.id -eq 'keyvalue' -and $gi -eq 4))
                $n = Get-SecretValueLength $m.Groups[$gi].Value $k $quoted $Kind
                if ($null -eq $n) { continue }
                if (($r.id -eq 'notes' -or ($r.id -eq 'keyvalue' -and $gi -eq 4 -and $Kind -eq 'doc')) -and -not (Test-SecretComplex $m.Groups[$gi].Value)) { continue }
            }
            $sig = "$ln|$($k.ToLowerInvariant())"
            if ($seen.ContainsKey($sig)) { continue }
            $seen[$sig] = $true
            if (-not $generic) { $hitLines[$ln] = $true }
            [void]$out.Add((New-SecretFinding ($ln + 1) $r.id $k $n))
        }
    }
    # Private keys with no passphrase
    foreach ($m in [regex]::Matches($Text, '-----BEGIN ((?:RSA |EC |DSA |OPENSSH )?)PRIVATE KEY-----')) {
        $kind = $m.Groups[1].Value.Trim()
        $body = $Text.Substring($m.Index + $m.Length, [Math]::Min(20000, $Text.Length - $m.Index - $m.Length))
        if ($kind -eq 'OPENSSH') {
            $b64 = [regex]::Replace(($body -split '-----END', 2)[0], '\s', '')
            if ($b64.Length -gt 200) { $b64 = $b64.Substring(0, 200) }
            while ($b64.Length % 4) { $b64 += '=' }
            try { $raw = [Convert]::FromBase64String($b64) } catch { continue }
            if ($raw.Length -lt 19 -or [Text.Encoding]::ASCII.GetString($raw, 0, 15) -ne "openssh-key-v1`0") { continue }
            $n = ([int]$raw[15] -shl 24) + ([int]$raw[16] -shl 16) + ([int]$raw[17] -shl 8) + [int]$raw[18]
            if ($raw.Length -lt 19 + $n -or [Text.Encoding]::ASCII.GetString($raw, 19, $n) -ne 'none') { continue }
        } elseif ($body.Substring(0, [Math]::Min(200, $body.Length)).Contains('ENCRYPTED')) { continue }
        $ln = [Array]::BinarySearch($sa, $m.Index)
        if ($ln -lt 0) { $ln = (-bnot $ln) - 1 }
        $label = if ($kind) { "$kind private key" } else { 'private key' }
        [void]$out.Add((New-SecretFinding ($ln + 1) 'privkey' $label $null))
    }
    # Sort by line, keeping the rules' order within a line
    $i = 0
    $sorted = @($out | ForEach-Object { $i++; [pscustomobject]@{ f = $_; l = [int]$_.line; i = $i } } | Sort-Object l, i | ForEach-Object { $_.f })
    return , $sorted
}

function ConvertFrom-XmlText([string]$Xml) {
    $Xml = [regex]::Replace($Xml, '<w:tab/>|<w:br/>', ' ')
    $Xml = [regex]::Replace($Xml, '<[^>]+>', '')
    return $Xml.Replace('&lt;', '<').Replace('&gt;', '>').Replace('&quot;', '"').Replace('&apos;', "'").Replace('&amp;', '&')
}

function Read-ZipEntry($Zip, [string]$Name) {
    $e = $Zip.GetEntry($Name)
    if (-not $e) { return $null }
    $sr = New-Object IO.StreamReader($e.Open(), [Text.Encoding]::UTF8)
    try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
}

function Get-SecretExtension([string]$Name) {
    $low = $Name.ToLowerInvariant()
    $t = $low.TrimStart('.')
    if ($t.Contains('.')) { return $low.Substring($low.LastIndexOf('.') + 1) }
    return ''
}

function Get-SecretDedupe($Found) {
    $out = New-Object System.Collections.ArrayList
    $seen = @{}
    foreach ($f in $Found) {
        $r = if ($f.rule -eq 'filename' -or $f.rule -eq 'sheet') { $f.rule } else { '' }
        $s = "$($f.line)|$r|$($f.key.ToLowerInvariant())"
        if (-not $seen.ContainsKey($s)) { $seen[$s] = $true; [void]$out.Add($f) }
        if ($out.Count -ge $SecretPerFile) { break }
    }
    return , $out
}

function Get-SheetKey([string]$Cell) {
    $k = [regex]::Replace($Cell.Trim([char[]]" `t`"`r"), '[^A-Za-z0-9_.\- ]', '')
    if ($k.Length -gt 40) { $k = $k.Substring(0, 40) }
    return $k
}

# Findings for one file (no values). Throws if it can't be read.
function Get-SecretFileFindings([string]$Path, [string]$Name) {
    $low = $Name.ToLowerInvariant()
    $ext = Get-SecretExtension $Name
    $stem = if ($ext) { $Name.Substring(0, $Name.Length - $ext.Length - 1) } else { $Name }
    $kind = if ($SecretDocExt -contains $ext) { 'doc' } elseif ($SecretCodeExt -contains $ext) { 'code' } else { 'config' }
    $found = New-Object System.Collections.ArrayList
    if (($SecretDocExt -contains $ext -or $SecretNameOnlyExt -contains $ext) -and $SecretFileName.IsMatch($stem)) {
        [void]$found.Add((New-SecretFinding $null 'filename' '' $null))
    }
    if ($SecretNameOnlyExt -contains $ext) { return , $found }
    if ($ext -eq 'docx' -or $ext -eq 'xlsx') {
        try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
        $zip = $null
        try { $zip = [IO.Compression.ZipFile]::OpenRead($Path) } catch [IO.InvalidDataException] { return , $found }
        try {
            if ($ext -eq 'docx') {
                $xml = Read-ZipEntry $zip 'word/document.xml'
                if ($null -ne $xml) {
                    $text = (@($xml -split '</w:p>') | ForEach-Object { ConvertFrom-XmlText $_ }) -join "`n"
                    foreach ($f in (Get-SecretTextFindings $text 'doc')) { [void]$found.Add($f) }
                }
            } else {
                $xml = Read-ZipEntry $zip 'xl/sharedStrings.xml'
                if ($null -eq $xml) { $xml = '' }
                $cells = @(foreach ($m in [regex]::Matches($xml, '<si>(.*?)</si>', [Text.RegularExpressions.RegexOptions]::Singleline)) { ConvertFrom-XmlText $m.Groups[1].Value })
                foreach ($c in $cells) {
                    if ($SecretSheetHeader.IsMatch($c)) { [void]$found.Add((New-SecretFinding $null 'sheet' (Get-SheetKey $c) $null)); break }
                }
                foreach ($f in (Get-SecretTextFindings (($cells | ForEach-Object { $_.Replace("`n", ' ') }) -join "`n") 'doc')) {
                    $f.line = $null; [void]$found.Add($f)
                }
            }
        } finally { $zip.Dispose() }
        return Get-SecretDedupe $found
    }
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try {
        $buf = New-Object byte[] ([Math]::Min($fs.Length, $SecretMaxText + 1))
        $got = 0
        while ($got -lt $buf.Length) { $n = $fs.Read($buf, $got, $buf.Length - $got); if ($n -le 0) { break }; $got += $n }
    } finally { $fs.Dispose() }
    if ($got -ge 2 -and $buf[0] -eq 0xFF -and $buf[1] -eq 0xFE) { $text = [Text.Encoding]::Unicode.GetString($buf, 2, $got - 2) }
    elseif ($got -ge 2 -and $buf[0] -eq 0xFE -and $buf[1] -eq 0xFF) { $text = [Text.Encoding]::BigEndianUnicode.GetString($buf, 2, $got - 2) }
    elseif ([Array]::IndexOf($buf, [byte]0, 0, [Math]::Min($got, 8000)) -ge 0) { return , $found }
    else {
        $start = 0
        if ($got -ge 3 -and $buf[0] -eq 0xEF -and $buf[1] -eq 0xBB -and $buf[2] -eq 0xBF) { $start = 3 }
        try { $text = (New-Object Text.UTF8Encoding($false, $true)).GetString($buf, $start, $got - $start) }
        catch {
            $enc = $null
            try { $enc = [Text.Encoding]::GetEncoding(1252) } catch { $enc = [Text.Encoding]::GetEncoding(28591) }
            $text = $enc.GetString($buf, 0, $got)
        }
    }
    $special = ''
    if ($low -eq '.netrc' -or $low -eq '_netrc') { $special = 'netrc' } elseif ($low -eq '.pgpass') { $special = 'pgpass' }
    if ($ext -eq 'csv') {
        foreach ($c in (($text -split "`n", 2)[0] -split ',')) {
            if ($SecretSheetHeader.IsMatch($c.Trim())) { [void]$found.Add((New-SecretFinding 1 'sheet' (Get-SheetKey $c) $null)); break }
        }
    }
    foreach ($f in (Get-SecretTextFindings $text $kind $special)) { [void]$found.Add($f) }
    return Get-SecretDedupe $found
}

function Test-SecretCandidate([string]$Name, [long]$Size) {
    $low = $Name.ToLowerInvariant()
    $ext = Get-SecretExtension $Name
    if ($ext -eq 'docx' -or $ext -eq 'xlsx') { return $Size -le $SecretMaxOffice }
    if ($SecretNameOnlyExt -contains $ext) { return $true }
    if ($SecretTextExt -contains $ext -or $SecretTextNames -contains $low -or $low.StartsWith('.env.')) { return $Size -le $SecretMaxText }
    return $false
}

# Where to look by default: users' folders (not AppData), PowerShell command histories, setup answer
# files, IIS, SYSVOL on domain controllers and common script folders, plus the dashboard's extra folders.
function Get-SecretRoots($Conf) {
    $roots = New-Object System.Collections.ArrayList
    $sd = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $win = if ($env:SystemRoot) { $env:SystemRoot } else { "$sd\Windows" }
    $users = "$sd\Users"
    $cands = @($users, "$sd\inetpub", "$sd\Scripts", "$sd\Temp", "$sd\Install", "$sd\Deploy",
        "$win\Panther\unattend.xml", "$win\Panther\Unattend\unattend.xml", "$win\System32\sysprep\unattend.xml",
        "$win\System32\sysprep\Panther\unattend.xml", "$sd\unattend.xml", "$sd\autounattend.xml")
    if (Test-Path $users) {
        foreach ($u in @(Get-ChildItem -LiteralPath $users -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
            $cands += $u.FullName + '\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        }
    }
    try {
        $sv = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop).SysVol  # only on a DC
        if ($sv) { $cands += $sv }
    } catch { }
    foreach ($p in @($Conf.paths)) { if ([string]$p -match '^([A-Za-z]:\\|\\\\)') { $cands += [string]$p } }
    foreach ($c in $cands) { if ($c -and (Test-Path -LiteralPath $c) -and -not $roots.Contains($c)) { [void]$roots.Add($c) } }
    return [string[]]$roots.ToArray()
}

function Read-SecretState {
    $st = @{ sig = $null; stack = @(); done_at = $null; pass_start = $null; errors = 0; truncated = $false; ms = 0
        found = (New-Object System.Collections.ArrayList); files = @{}; cur = @{} }
    if (Test-Path $SecretsPath) {
        try {
            $raw = Get-Content -Path $SecretsPath -Raw | ConvertFrom-Json
            foreach ($k in 'sig', 'done_at', 'pass_start', 'errors', 'truncated', 'ms') { if ($null -ne $raw.$k) { $st[$k] = $raw.$k } }
            $st.stack = @($raw.stack | Where-Object { $_ } | ForEach-Object { [string]$_ })
            foreach ($f in @($raw.found)) { if ($f) { [void]$st.found.Add([ordered]@{ path = [string]$f.path; line = $f.line; rule = [string]$f.rule; key = [string]$f.key; len = $f.len }) } }
        } catch { }
    }
    if (Test-Path $SecretFilesPath) {
        foreach ($l in [IO.File]::ReadAllLines($SecretFilesPath)) {
            $p = $l.Split("`t", 3)
            if ($p.Count -eq 3) { if ($l[0] -eq [char]'P') { $st.files[$p[2]] = $p[1] } else { $st.cur[$p[2]] = $p[1] } }
        }
    }
    return $st
}

function Save-SecretState($St) {
    $o = [ordered]@{ sig = $St.sig; stack = @($St.stack); done_at = $St.done_at; pass_start = $St.pass_start; errors = $St.errors
        truncated = $St.truncated; ms = $St.ms; found = @($St.found) }
    $o | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path $SecretsPath -Encoding UTF8
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($kv in $St.files.GetEnumerator()) { $lines.Add("P`t$($kv.Value)`t$($kv.Key)") }
    foreach ($kv in $St.cur.GetEnumerator()) { $lines.Add("C`t$($kv.Value)`t$($kv.Key)") }
    [IO.File]::WriteAllLines($SecretFilesPath, $lines)
}

# Scan for up to $Budget seconds, carrying on where the last run stopped. Returns the scan state.
function Invoke-SecretScan($State, [int]$Budget = $SecretBudget, [string[]]$Roots = $null) {
    $conf = $State.secret_scan
    if (-not $Roots -and -not ($conf -and $conf.on)) {
        foreach ($p in $SecretsPath, $SecretFilesPath) { if (Test-Path $p) { Remove-Item -Path $p -Force } }
        return $null
    }
    $hours = 24
    if ($conf -and $conf.hours) { $hours = [Math]::Max(1, [int]$conf.hours) }
    if (-not $Roots) { $Roots = @(Get-SecretRoots $conf) }
    $st = if ($Budget) { Read-SecretState } else { $null }
    if (-not $st) { $st = @{ sig = $null; stack = @(); done_at = $null; found = (New-Object System.Collections.ArrayList); files = @{}; cur = @{}; errors = 0; truncated = $false } }
    $sha = [Security.Cryptography.SHA256]::Create()
    $sig = (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes((($Roots -join "`n") + "|$hours"))) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16)
    $now = [long]([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds
    if ($st.sig -ne $sig) { $st.sig = $sig; $st.stack = @(); $st.done_at = $null }
    if (-not @($st.stack).Count) {
        if ($st.done_at -and ($now - [long]$st.done_at) -lt $hours * 3600) { return $st }
        $list = @($Roots); [Array]::Reverse($list)
        $st.stack = $list; $st.cur = @{}; $st.pass_start = $now; $st.errors = 0; $st.truncated = $false
        if ($Budget) {
            # Automatic sign-in (autologon) password kept in the registry in plain text
            $wl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            $keep = @($st.found | Where-Object { $_.path -ne $wl })
            $st.found = New-Object System.Collections.ArrayList
            foreach ($f in $keep) { [void]$st.found.Add($f) }
            try {
                $dp = (Get-ItemProperty -Path ('Registry::' + $wl) -Name DefaultPassword -ErrorAction Stop).DefaultPassword
                if ($dp) { [void]$st.found.Add([ordered]@{ path = $wl; line = $null; rule = 'autologon'; key = 'DefaultPassword'; len = ([string]$dp).Length }) }
                $dp = $null
            } catch { }
            $st.cur[$wl] = '0'
        }
    }
    $stack = New-Object System.Collections.ArrayList
    foreach ($s in @($st.stack)) { [void]$stack.Add([string]$s) }
    $cur = $st.cur; $prev = $st.files; $found = $st.found
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if ($Budget) { try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch { } }
    $visit = {
        param($Item)
        $path = $Item.FullName
        if ($cur.ContainsKey($path)) { return }
        $sig_ = "$([long]($Item.LastWriteTimeUtc.Ticks / 10000000)):$($Item.Length)"
        $cur[$path] = $sig_
        if ($prev[$path] -eq $sig_) { return }  # unchanged since the last pass: its findings stand
        for ($j = $found.Count - 1; $j -ge 0; $j--) { if ($found[$j].path -eq $path) { $found.RemoveAt($j) } }
        try { $new = Get-SecretFileFindings $path $Item.Name } catch { $st.errors = [int]$st.errors + 1; return }
        foreach ($f in $new) {
            if ($found.Count -ge $SecretMax) { $st.truncated = $true; break }
            $f.Insert(0, 'path', $path)
            [void]$found.Add($f)
        }
    }
    while ($stack.Count) {
        if ($Budget -and $sw.Elapsed.TotalSeconds -gt $Budget) { break }
        $d = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
        $items = $null
        try {
            if ([IO.File]::Exists($d)) { & $visit (New-Object IO.FileInfo($d)); continue }
            $items = @((New-Object IO.DirectoryInfo($d)).GetFileSystemInfos() | Sort-Object Name)
        } catch { continue }
        $subdirs = New-Object System.Collections.ArrayList
        $stopped = $false
        foreach ($e in $items) {
            try {
                $attr = [int]$e.Attributes
                if ($e -is [IO.DirectoryInfo]) {
                    # Skip junctions and links (they loop back), except OneDrive's own folders
                    if (($attr -band 0x400) -and $e.FullName -notmatch '\\OneDrive') { continue }
                    if ($SecretSkipDirs -notcontains $e.Name.ToLowerInvariant() -and @($e.FullName.Split([char[]]'\/')).Count -lt 40) { [void]$subdirs.Add($e.FullName) }
                } elseif (-not ($attr -band 0x441000)) {
                    # (cloud-only files are skipped so the scan never downloads them)
                    if (Test-SecretCandidate $e.Name $e.Length) { & $visit $e }
                }
            } catch { continue }
            if ($Budget -and $sw.Elapsed.TotalSeconds -gt $Budget) { [void]$stack.Add($d); $stopped = $true; break }  # finish this folder next time
        }
        if (-not $stopped) { for ($j = $subdirs.Count - 1; $j -ge 0; $j--) { [void]$stack.Add($subdirs[$j]) } }
    }
    $st.stack = @($stack)
    $st.ms = [int]$sw.Elapsed.TotalMilliseconds
    if (-not $stack.Count) {
        $st.files = $cur
        $keep = @($found | Where-Object { $cur.ContainsKey($_.path) })
        $st.found = New-Object System.Collections.ArrayList
        foreach ($f in $keep) { [void]$st.found.Add($f) }
        $st.cur = @{}
        $st.done_at = $now
        $st.finished = $true  # this run completed a pass
    }
    if ($Budget) { Save-SecretState $st }
    return $st
}

# What the report says about the scan: its status, and the findings when they changed.
function Get-SecretReport($State) {
    $conf = $State.secret_scan
    if (-not ($conf -and $conf.on)) { return [ordered]@{ on = $false } }
    $st = Read-SecretState
    $found = @($st.found | Sort-Object @{ e = { $_.path } }, @{ e = { [int]$_.line } }, @{ e = { $_.rule } } |
            ForEach-Object { [ordered]@{ path = $_.path; line = $_.line; rule = $_.rule; key = $_.key; len = $_.len } })
    $text = ($found | ForEach-Object { "$($_.path)|$($_.line)|$($_.rule)|$($_.key)|$($_.len)" }) -join "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    $h = (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16)
    $iso = { param($t) if ($t) { ([DateTime]'1970-01-01').AddSeconds([double]$t).ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null } }
    $r = [ordered]@{ on = $true; scanning = [bool]@($st.stack).Count; pass_start = (& $iso $st.pass_start); done_at = (& $iso $st.done_at)
        files = $st.files.Count; errors = [int]$st.errors; truncated = [bool]$st.truncated; count = $found.Count; hash = $h }
    if ($State.secrets_sent -ne $h) { $r.findings = $found }
    return $r
}

function Get-Report($State, [string[]]$ExtraWatch) {
    $now = Get-Date
    $since = if ($State.last_run) { ([DateTime]$State.last_run).ToLocalTime().AddMinutes(-2) } else { $now.AddMinutes(-60) }
    if ($since -lt $now.AddHours(-24)) { $since = $now.AddHours(-24) }

    $name = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { [Environment]::MachineName }
    $report = [ordered]@{ agent_version = $AgentVersion; ps_version = $PSVersionTable.PSVersion.ToString(); hostname = $name; collected = ConvertTo-UtcString $now }

    $script:Timings = [ordered]@{}
    $sys = $null
    try {
        $sys = Measure-Step 'system info' { Get-SystemInfo }
        foreach ($k in $sys.Keys) { $report[$k] = $sys[$k] }
        $report.fqdn = if ($sys.part_of_domain -and $sys.domain) { "$name.$($sys.domain)".ToLower() } else { $name.ToLower() }
    } catch { Add-CollectorError 'system' $_ }

    try {
        $patch = Measure-Step 'update history' { Get-PatchInfo $State $(if ($sys) { $sys.boot_time } else { $null }) }
        if ($patch.date) {
            $report.last_patch = $patch.date
            $report.last_patch_kb = $patch.kb
            $report.last_patch_title = $patch.title
            $report.last_patch_source = $patch.source
        }
        $report.last_patch_cached = [bool]$patch.cached
    } catch { Add-CollectorError 'updates' $_ }
    if ($sys -and $sys.pending_reboot -and $sys.boot_time) {
        try { $report.reboot_packages = @(Measure-Step 'pending restart' { Get-RebootPackages $State $sys.boot_time }) } catch { Add-CollectorError 'pending restart' $_ }
    }

    $allServices = @()
    try { $allServices = @(Measure-Step 'service list' { Get-CimInstance -ClassName Win32_Service }) } catch { Add-CollectorError 'services' $_ }
    $discovery = Measure-Step 'roles' { Get-Discovery $allServices $ExtraWatch $(if ($sys) { [bool]$sys.workstation } else { $false }) }
    $report.roles = $discovery.roles

    # @() keeps a single disk as a list: PowerShell unwraps one-item arrays returned from functions
    try { $report.disks = @(Measure-Step 'disks' { Get-Disks }) } catch { Add-CollectorError 'disks' $_ }
    try { $report.sessions = @(Measure-Step 'signed-in users' { Get-SignedInUsers }) } catch { Add-CollectorError 'signed-in users' $_ }
    try { $report.fixes = Measure-Step 'fix settings' { Get-FixSettings } } catch { Add-CollectorError 'fix settings' $_ }
    try { [void](Sync-ProgramsVersion) } catch { }  # before the list below, so it shows the right version too
    try {
        $apps = @(Measure-Step 'installed software' { Get-InstalledApps })
        $report.apps_hash = Get-AppsHash $apps
        if ($State.apps_sent -ne $report.apps_hash) { $report.apps = $apps }  # only when it changed, or Rollcall asked
    } catch { Add-CollectorError 'installed software' $_ }
    try { $report.secrets = Measure-Step 'password scan' { Get-SecretReport $State } } catch { Add-CollectorError 'password scan' $_ }
    $nowS = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($State.ioc_on -and (-not $State.ioc_sent -or $nowS - [int64]$State.ioc_at -ge 840)) {
        # Compromise check: every 15 minutes, sent only when something in it changed (or Rollcall asked)
        try {
            $ioc = Measure-Step 'compromise check' { Get-IocReport }
            $report.ioc_hash = Get-TextHash (ConvertTo-Json -InputObject $ioc -Depth 5 -Compress)
            if ($State.ioc_sent -ne $report.ioc_hash) { $report.ioc = $ioc }
            $State.ioc_at = $nowS
        } catch { Add-CollectorError 'compromise check' $_ }
    }
    if ($State.ioc_on) { $report.ioc_rules_v = [string]$State.ioc_rules_v }  # Rollcall sends its rules when this differs
    try { Get-DcHealthReport $State $report } catch { Add-CollectorError 'DC health checks' $_ }
    if ($State.ioc_on) {
        # Suspicious PowerShell since the last run: rule names, times and counts only
        try { $ph = @(Measure-Step 'powershell rules' { Get-PsRuleHits $State }); if ($ph.Count) { $report.psrules = $ph } } catch { Add-CollectorError 'powershell rules' $_ }
        # Public addresses this device is connected to now, for Rollcall to match with known-bad lists (addresses only)
        try {
            $cn = @(Get-NetTCPConnection -State Established -ErrorAction Stop | ForEach-Object { [string]$_.RemoteAddress } |
                Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.)' } | Sort-Object -Unique | Select-Object -First 300)
            if ($cn.Count) { $report.conns = $cn }
        } catch { }
    }
    if ($State.ioc_on -and ($nowS - [int64]$State.web_at -ge 21600 -or $nowS -lt [int64]$State.web_at)) {
        # Web files: every 6 hours; what's new or changed since the last look (Get-WebFilesReport)
        try {
            $wf = Measure-Step 'web files' { Get-WebFilesReport -RuleSet (Get-IocRules $State 'web') -RulesV ([string]$State.ioc_rules_v) }
            if (@($wf.roots).Count) { $report.webfiles = $wf }
            $State.web_at = $nowS
        } catch { Add-CollectorError 'web files' $_ }
    }
    if ($State.ioc_on -and ($nowS - [int64]$State.webhits_at -ge 3600 -or $nowS -lt [int64]$State.webhits_at)) {
        # Requests to flagged web pages, from the site's IIS logs: hourly, only where a page matches a rule
        try {
            $wh = @(Measure-Step 'web page requests' { Get-WebHits })
            if ($wh.Count) { $report.webhits = $wh }
            $State.webhits_at = $nowS
        } catch { Add-CollectorError 'web page requests' $_ }
    }
    if ($State.integrity) { $report.agent_integrity = $State.integrity }  # its folder's permissions had been changed (put back)
    if ($State.messages_log) { $report.messages_shown = @($State.messages_log) }  # which messages it showed, and to how many sessions
    if (Test-Path -LiteralPath $ActionsPath) { try { $report.actions_done = @(Get-ActionsDone) } catch { } }  # how far each action from Rollcall got
    $ueFile = Join-Path $DataPath 'update-error.json'   # an update that didn't go in, and why (2.1.29)
    if (Test-Path -LiteralPath $ueFile) { try { $ue = Get-Content -LiteralPath $ueFile -Raw | ConvertFrom-Json; $report.update_error = [ordered]@{ version = [string]$ue.version; error = [string]$ue.error; at = [string]$ue.at } } catch { } }
    try { $ssr = Get-SelfServiceReport; if ($ssr) { $report.self_service = $ssr } } catch { }   # Self Service (2.1.0)
    try { $mr = Get-MediaAnswers; if ($null -ne $mr) { $report.media = $mr } } catch { }   # apps read on localhost (2.1.9)
    try { $report.services = Measure-Step 'services' { Get-ServiceReport $allServices $discovery } } catch { Add-CollectorError 'services' $_ }
    try {
        # Every service this computer has (1.0.69), so Rollcall can offer them to watch: names and how each starts,
        # not whether it's running. Sent only when the list changes, or Rollcall asks.
        $sl = @($allServices | Sort-Object Name | ForEach-Object { [ordered]@{ n = Limit-Text ([string]$_.Name) 120; d = Limit-Text ([string]$_.DisplayName) 160; m = [string]$_.StartMode } } | Select-Object -First 1500)
        $report.svc_hash = Get-TextHash (ConvertTo-Json -InputObject $sl -Depth 3 -Compress)
        if ($State.svc_sent -ne $report.svc_hash) { $report.svc_list = $sl }
    } catch { Add-CollectorError 'service list' $_ }
    $report.events = Measure-Step 'event logs' { Get-EventReport $State $since }
    try {
        $el = [ordered]@{}
        $nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if (-not $State.elog_listed -or ($nowUnix - [int64]$State.elog_listed) -ge 86400) { $el.list = @(Measure-Step 'event log list' { Get-EventLogList }) }
        if ($State.elog_conf) {
            $ce = Measure-Step 'chosen event logs' { Get-ChosenLogEvents $State $since }
            $el.events = @($ce.events)
            if ($ce.more.Count) { $el.more = $ce.more }
        }
        if ($el.Count) { $report.event_logs = $el }
    } catch { Add-CollectorError 'other event logs' $_ }
    $report.security = Measure-Step 'security log' { Get-SecurityReport $State $since }
    try { $report.security.admins = @(Measure-Step 'administrators' { Get-LocalAdmins }) } catch { Add-CollectorError 'administrators' $_ }
    $report.checks = Get-RoleChecks $discovery.roles $since $State
    if ($discovery.roles -contains 'Domain controller') {
        try { $report.checks.gpo_changes = Measure-Step 'gpo changes' { Get-GpoChanges $State $since } } catch { Add-CollectorError 'gpo changes' $_ }
    }
    try {
        $hws = Measure-Step 'hardware' { Get-HardwareSpecs $State }
        $report.hw_hash = Get-TextHash (ConvertTo-Json -InputObject $hws -Depth 5 -Compress)
        if ($State.hw_sent -ne $report.hw_hash) { $report.hardware = $hws }  # only when something changed, or Rollcall asked
    } catch { Add-CollectorError 'hardware' $_ }
    if ($discovery.roles -contains 'IIS') {
        try {
            $wps = @(Measure-Step 'wordpress' { Get-WordPressSites $State })
            $report.wp_hash = Get-TextHash (ConvertTo-Json -InputObject $wps -Depth 5 -Compress)
            if ($State.wp_sent -ne $report.wp_hash) { $report.wordpress = $wps }  # only when something changed, or Rollcall asked
        } catch { Add-CollectorError 'wordpress' $_ }
    }
    try {
        $bjobs = @()
        $vbr = Measure-Step 'veeam b&r' { Get-VeeamJobs $State }
        if ($null -ne $vbr) { $bjobs += @($vbr) }
        $vaw = $null
        try { $vaw = Measure-Step 'veeam agent' { Get-VeeamAgentJobs $State } } catch { Add-CollectorError 'veeam agent' $_ }
        if ($null -ne $vaw) { $bjobs += @($vaw) }
        $vbo = $null
        try { $vbo = Measure-Step 'veeam m365' { Get-VboJobs $State } } catch { Add-CollectorError 'veeam m365' $_ }
        if ($null -ne $vbo) { $bjobs += @($vbo) }
        $other = $null
        try { $other = Measure-Step 'other backups' { Get-BackupProductJobs $State } } catch { Add-CollectorError 'other backups' $_ }
        if ($null -ne $other) { $bjobs += @($other) }
        if ($null -ne $vbr -or $null -ne $vbo -or $null -ne $vaw -or $null -ne $other) { $report.checks.backups = [ordered]@{ jobs = @($bjobs) } }
        if ($null -ne $vbr -and $script:veeamWindows -and $report.checks.backups) { $report.checks.backups.windows = $script:veeamWindows }
    } catch { Add-CollectorError 'veeam' $_ }
    try {
        $laps = Measure-Step 'laps' { Get-LapsStatus $State ($discovery.roles -contains 'Domain controller') $(if ($sys) { [bool]$sys.part_of_domain } else { $false }) }
        if ($laps) { $report.checks.laps = $laps }
    } catch { Add-CollectorError 'laps' $_ }
    try {
        $sfc = Measure-Step 'system file check' { Get-SystemFileCheck $State $State.sfc_conf }
        if ($sfc) { $report.checks.sfc = $sfc }
    } catch { Add-CollectorError 'system file check' $_ }
    try {
        $bl = Measure-Step 'bitlocker' { Get-BitLockerStatus }
        if ($bl) { $report.checks.bitlocker = $bl }
    } catch { Add-CollectorError 'bitlocker' $_ }
    try {
        $nics = Measure-Step 'network' { Get-NetworkReport }
        if ($nics -and $nics.adapters.Count) { $report.checks.nics = $nics }
    } catch { Add-CollectorError 'network' $_ }
    if ($sys -and $sys.part_of_domain) {
        try { $report.checks.gpo = Measure-Step 'group policy' { Get-GroupPolicyStatus } } catch { Add-CollectorError 'group policy' $_ }
        try { $report.checks.time = Measure-Step 'time' { Get-TimeStatus $sys.domain ($discovery.roles -contains 'Domain controller') } } catch { Add-CollectorError 'time' $_ }
    }
    if ($discovery.roles -contains 'DFS Replication') {
        try {
            $dfsr = Measure-Step 'dfs replication' { Get-DfsrStatus }
            if ($dfsr) { $report.checks.dfsr = $dfsr }
        } catch { Add-CollectorError 'dfs replication' $_ }
    }
    if ($discovery.roles -contains 'Domain controller') {
        try { $report.checks.sysvol = Measure-Step 'sysvol replication' { Get-SysvolStatus } } catch { Add-CollectorError 'sysvol replication' $_ }
        try {
            $dsec = Measure-Step 'domain security' { Get-DomainSecurity $State }
            if ($dsec) { $report.checks.domain = $dsec }
        } catch { Add-CollectorError 'domain security' $_ }
    }
    if ($discovery.roles -contains 'Exchange') {
        try { $report.checks.exchange = Measure-Step 'exchange' { Get-ExchangeReport $State } } catch { Add-CollectorError 'exchange' $_ }
    }
    try {
        $sql = Measure-Step 'sql server' { Get-SqlReport $allServices }
        if ($sql) { $report.checks.sql = $sql }
    } catch { Add-CollectorError 'sql server' $_ }
    try {
        $tasks = Measure-Step 'scheduled tasks' { Get-TaskReport }
        if ($tasks -and $tasks.total) { $report.checks.tasks = $tasks }
    } catch { Add-CollectorError 'scheduled tasks' $_ }
    try {
        $rdw = Measure-Step 'rd web client' { Get-RdWebClient }
        if ($rdw) { $report.checks.rdweb = $rdw }
    } catch { Add-CollectorError 'rd web client' $_ }
    try {
        $br = @(Measure-Step 'browser updates' { Get-BrowserUpdates })
        if ($br.Count) { $report.checks.browsers = $br }
    } catch { Add-CollectorError 'browser updates' $_ }
    try {
        $certs = Measure-Step 'certificates' { Get-CertificateReport }
        if ($certs -and $certs.certs.Count) { $report.checks.certs = $certs }
    } catch { Add-CollectorError 'certificates' $_ }
    try {
        $storage = Measure-Step 'storage health' { Get-StorageHealth $State }
        if ($storage) { $report.checks.storage = $storage }
    } catch { Add-CollectorError 'storage' $_ }
    $report.errors = @($script:Errors)
    try {
        $proc = [Diagnostics.Process]::GetCurrentProcess()
        $report.run_ms = [int]((Get-Date) - $proc.StartTime).TotalMilliseconds   # includes PowerShell starting up
        $report.cpu_ms = [int]$proc.TotalProcessorTime.TotalMilliseconds
        $report.peak_mem_mb = [int]($proc.PeakWorkingSet64 / 1MB)
    } catch { }
    $report.timings = $script:Timings
    return $report
}

# ---------------------------------------------------------------------------
# Talking to the add-on
# ---------------------------------------------------------------------------
function Test-InNetwork([string]$Ip, [string]$Cidr) {
    # Is this IPv4 address in this subnet (e.g. 10.0.1.0/24)?
    try {
        $parts = $Cidr.Trim() -split '/'
        $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { 32 }
        if ($bits -lt 0 -or $bits -gt 32) { return $false }
        $a = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes(); $n = [System.Net.IPAddress]::Parse($parts[0]).GetAddressBytes()
        if ($a.Count -ne 4 -or $n.Count -ne 4) { return $false }
        $ai = ([uint64]$a[0] -shl 24) + ([uint64]$a[1] -shl 16) + ([uint64]$a[2] -shl 8) + [uint64]$a[3]
        $ni = ([uint64]$n[0] -shl 24) + ([uint64]$n[1] -shl 16) + ([uint64]$n[2] -shl 8) + [uint64]$n[3]
        $size = [uint64][math]::Pow(2, 32 - $bits)
        return ([math]::Floor($ai / $size) -eq [math]::Floor($ni / $size))
    } catch { return $false }
}

function Get-OwnIPv4 {
    # This computer's IPv4 addresses on connected adapters (not loopback or self-assigned 169.254.x.x)
    try {
        return @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } |
            ForEach-Object { $_.GetIPProperties().UnicastAddresses } |
            Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } |
            ForEach-Object { $_.Address.ToString() } | Where-Object { $_ -notlike '169.254.*' -and $_ -notlike '127.*' })
    } catch { return @() }
}

function Get-RouteSide($Route) {
    # 'inside' when this computer has an address on one of the internal networks set under Agents
    foreach ($ip in @(Get-OwnIPv4)) {
        foreach ($net in @($Route.networks)) { if (Test-InNetwork $ip $net) { return 'inside' } }
    }
    return 'outside'
}

function Get-ServerList {
    # With Rollcall's own HTTPS on, each plain HTTP address gets its HTTPS twin (same address, the HTTPS port)
    # tried first. The HTTP one is the fallback only until this agent has reported over that HTTPS once (1.0.95,
    # security review F-01); after that it goes back to plain HTTP only when Rollcall says, signed, that HTTPS is off.
    $plain = @(Get-ServerListPlain)
    if (-not $script:TlsPinNow) { return $plain }
    $out = New-Object Collections.ArrayList
    foreach ($u in $plain) {
        if ($u -like 'http://*') {
            try { $h = ([uri]$u).Host; [void]$out.Add("https://${h}:$($script:TlsPortNow)") } catch { }
            if ($script:TlsStrict) { continue }
        }
        [void]$out.Add($u)
    }
    return @($out | Select-Object -Unique)
}

function Test-PinnedUrl([string]$Url) {
    if (-not $script:TlsPinNow -or $Url -notlike 'https://*') { return $false }
    try { return ([uri]$Url).Port -eq $script:TlsPortNow } catch { return $false }
}

function Initialize-PinCheck {
    if ('Rollcall.Pin' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
namespace Rollcall {
    public static class Pin {
        // A P-256 key's SubjectPublicKeyInfo: this header, then the 65-byte point (as Rollcall hashes it)
        static readonly byte[] Header = { 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00 };
        static readonly byte[] P256 = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
        public static string Expected;
        public static string Seen;
        public static string Of(X509Certificate cert) {
            var c = new X509Certificate2(cert);
            byte[] key = c.PublicKey.EncodedKeyValue.RawData, prm = c.PublicKey.EncodedParameters.RawData;
            if (c.PublicKey.Oid.Value != "1.2.840.10045.2.1" || key.Length != 65 || prm.Length != P256.Length) return "";
            for (int i = 0; i < P256.Length; i++) if (prm[i] != P256[i]) return "";
            var all = new byte[Header.Length + key.Length];
            Buffer.BlockCopy(Header, 0, all, 0, Header.Length);
            Buffer.BlockCopy(key, 0, all, Header.Length, key.Length);
            using (var sha = SHA256.Create()) return Convert.ToBase64String(sha.ComputeHash(all));
        }
        public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
            // Exactly Rollcall's key; names and certificate authorities don't come into it
            Seen = cert == null ? "" : Of(cert);
            return !string.IsNullOrEmpty(Expected) && Seen == Expected;
        }
        public static readonly RemoteCertificateValidationCallback Callback = Check;
    }
}
'@
}

function Invoke-PinnedRequest([string]$Uri, [string]$Method, [byte[]]$Body, [string]$Token, [int]$TimeoutSec = 30) {
    # A request to Rollcall's own HTTPS, refused unless the server has exactly the key Rollcall told this agent about
    Initialize-PinCheck
    [Rollcall.Pin]::Expected = $script:TlsPinNow
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $req = [Net.HttpWebRequest][Net.WebRequest]::Create($Uri)
    $req.Method = $Method; $req.Timeout = $TimeoutSec * 1000; $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.ServerCertificateValidationCallback = [Rollcall.Pin]::Callback
    try { $req.ServicePoint.Expect100Continue = $false } catch { }
    if ($Token) { $req.Headers['Authorization'] = "Bearer $Token" }
    $resp = $null
    try {
        if ($Body) {
            $req.ContentType = 'application/json; charset=utf-8'; $req.ContentLength = $Body.Length
            $s = $req.GetRequestStream(); try { $s.Write($Body, 0, $Body.Length) } finally { $s.Close() }
        }
        $resp = $req.GetResponse()
    } catch {
        $e = $_.Exception
        while ($e -and -not ($e -is [Net.WebException])) { $e = $e.InnerException }
        if ($e -and $e.Response) { $resp = $e.Response }
        elseif ([Rollcall.Pin]::Seen -and [Rollcall.Pin]::Seen -ne [Rollcall.Pin]::Expected) { throw "the server at $Uri doesn't have Rollcall's key (it has $([Rollcall.Pin]::Seen.Substring(0, [Math]::Min(12, [Rollcall.Pin]::Seen.Length)))...), so nothing was sent" }
        else { throw }
    }
    try {
        $ms = New-Object IO.MemoryStream
        $resp.GetResponseStream().CopyTo($ms)
        return @{ status = [int]$resp.StatusCode; bytes = $ms.ToArray() }
    } finally { $resp.Close() }
}

function Save-PinnedFile([string]$Uri, [string]$Token, [string]$Dest, [int]$TimeoutSec = 600) {
    # Invoke-PinnedRequest for a large file (2.1.25: a Windows ISO): streamed to $Dest, not held in memory, and carried
    # on from where a broken download stopped (Range). Returns the HTTP status.
    Initialize-PinCheck
    [Rollcall.Pin]::Expected = $script:TlsPinNow
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $have = $(if (Test-Path -LiteralPath $Dest) { (Get-Item -LiteralPath $Dest).Length } else { 0 })
    $req = [Net.HttpWebRequest][Net.WebRequest]::Create($Uri)
    $req.Method = 'GET'; $req.Timeout = $TimeoutSec * 1000; $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.ServerCertificateValidationCallback = [Rollcall.Pin]::Callback
    $req.Headers['Authorization'] = "Bearer $Token"
    if ($have -gt 0) { $req.AddRange([long]$have) }
    $resp = $null
    try { $resp = $req.GetResponse() } catch {
        $e = $_.Exception
        while ($e -and -not ($e -is [Net.WebException])) { $e = $e.InnerException }
        if ($e -and $e.Response) { $resp = $e.Response }
        elseif ([Rollcall.Pin]::Seen -and [Rollcall.Pin]::Seen -ne [Rollcall.Pin]::Expected) { throw "the server at $Uri doesn't have Rollcall's key, so nothing was fetched" }
        else { throw }
    }
    try {
        $code = [int]$resp.StatusCode
        if ($code -ne 200 -and $code -ne 206) { return $code }
        $mode = $(if ($code -eq 206) { [IO.FileMode]::Append } else { [IO.FileMode]::Create })   # 200: the whole file again
        $out = New-Object IO.FileStream($Dest, $mode, [IO.FileAccess]::Write)
        try { $resp.GetResponseStream().CopyTo($out, 1048576) } finally { $out.Close() }
        return $code
    } finally { $resp.Close() }
}

function Get-RollcallIso([string]$Dest, [string]$Path = '/agent/fu-iso') {
    # The Windows ISO uploaded to Rollcall (2.1.25), as Get-RollcallPackage fetches your installers: only over
    # Rollcall's HTTPS, with this agent's token. The caller checks its SHA-256. Returns '' or why not.
    $st = Read-State
    if (-not $st.token) { return 'this agent has no token' }
    $script:PushedServers = @($st.servers | Where-Object { $_ -match '^https?://[^\s,;]+$' })
    $script:PreferredServer = [string]$st.last_server
    if (-not $script:TlsPinNow -and $st.tls -and -not $st.tls.off -and $st.tls.pin -and $st.tls.port -gt 0) { $script:TlsPinNow = [string]$st.tls.pin; $script:TlsPortNow = [int]$st.tls.port }
    $last = 'no address of Rollcall over HTTPS'
    foreach ($base in @(Get-ServerList | Where-Object { $_ -like 'https://*' })) {
        $uri = "$base$Path"
        try {
            if (Test-PinnedUrl $uri) {
                $code = Save-PinnedFile $uri ([string]$st.token) $Dest
                if ($code -ne 200 -and $code -ne 206) { $last = "HTTP $code"; continue }
            } else {
                if ($IgnoreCertificate) { $last = 'only with a certificate that checks out'; continue }
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                $ProgressPreference = 'SilentlyContinue'
                Invoke-WebRequest -Uri $uri -Headers @{ Authorization = "Bearer $([string]$st.token)" } -OutFile $Dest -UseBasicParsing -TimeoutSec 7200
            }
            return ''
        } catch { $last = Limit-Text $_.Exception.Message 120 }
    }
    return $last
}

function Get-ServerListPlain {
    # -Server can list several addresses, e.g. internal then external:
    # 'http://10.0.0.5:8100,https://rollcall.example.com:8100'. The one that worked last is tried first.
    # Addresses the add-on sent (set under Agents) come first; the ones this copy was installed with
    # stay on the end, so a mistake in the dashboard can't cut the agent off.
    # With internal networks set under Agents, the address is chosen afresh each run instead: on an internal
    # network, the inside address first; elsewhere, the outside one first. The other is the fallback.
    $all = @(@($script:PushedServers) + @($Server -split '[,;\s]+') | Where-Object { $_ } | ForEach-Object { $_.Trim().TrimEnd('/') } | Select-Object -Unique)
    if ($script:Route) {
        $pair = if ($script:RouteSide -eq 'inside') { @($script:Route.inside, $script:Route.outside) } else { @($script:Route.outside, $script:Route.inside) }
        return @(@($pair) + @($all) | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().TrimEnd('/') } | Select-Object -Unique)
    }
    if ($script:PreferredServer -and $all -contains $script:PreferredServer) {
        $all = @($script:PreferredServer) + @($all | Where-Object { $_ -ne $script:PreferredServer })
    }
    return $all
}

# Just after Windows starts (the start-up run, a minute after boot), the network can take a while longer:
# DHCP, the domain network profile, a VPN. Rather than failing that run (and Rollcall only hearing about
# the restart at the next one, up to 5 minutes later), wait up to 3 minutes for Rollcall to be reachable.
# Any other time, and once it answers, this returns at once.
function Wait-Network([int]$MaxSeconds = 180, [int]$BootWindow = 600) {
    try { $upFor = ((Get-Date) - [DateTime](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime).TotalSeconds } catch { return }
    if ($upFor -gt $BootWindow) { return }
    $servers = @(Get-ServerList)
    $started = Get-Date
    while ($true) {
        foreach ($srv in $servers) {
            if (Test-Reachable $srv 2000) {
                $waited = [int]((Get-Date) - $started).TotalSeconds
                if ($waited -ge 5) { Write-AgentLog "Network ready $waited s into the start-up run" }
                return
            }
        }
        if (((Get-Date) - $started).TotalSeconds -ge $MaxSeconds) {
            Write-AgentLog "WARN Still can't reach Rollcall $MaxSeconds s after starting ($([int]$upFor) s after Windows started); trying anyway"
            return
        }
        Start-Sleep -Seconds 10
    }
}

function Test-Reachable([string]$Url, [int]$Ms = 3000) {
    # Quick TCP check, so an address that can't be reached from here doesn't hold up the run.
    try {
        $u = [uri]$Url
        $port = if ($u.Port -gt 0) { $u.Port } elseif ($u.Scheme -eq 'https') { 443 } else { 80 }
        $c = New-Object System.Net.Sockets.TcpClient
        try { $t = $c.ConnectAsync($u.Host, $port); return ($t.Wait($Ms) -and $c.Connected) } finally { $c.Close() }
    } catch { return $false }
}

function Get-HttpsState {
    # None of Rollcall's HTTPS addresses answered as Rollcall, and this agent no longer falls back to plain HTTP: ask
    # Rollcall over plain HTTP whether its HTTPS is off, or on another port or key (1.0.95). No token goes with it; the
    # answer counts only signed with Rollcall's key for a number this agent has just made up, so an old one can't be
    # sent again. Returns @{ off = $true }, @{ port; pin }, or $null.
    foreach ($u in @(Get-ServerListPlain | Where-Object { $_ -like 'http://*' })) {
        $bytes = New-Object byte[] 16; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($bytes)
        $nonce = -join ($bytes | ForEach-Object { $_.ToString('x2') })
        try { $got = Invoke-RestMethod -Uri "$u/agent/tls-state?nonce=$nonce" -TimeoutSec 15 -UseBasicParsing -ErrorAction Stop } catch { continue }
        $st = [string]$got.https; $port = 0; $pin = ''
        if ($st -eq 'off') { $text = "rollcall-agent-tls-state/1`nnonce=$nonce`nhttps=off`n" }
        else { try { $port = [int]$got.port } catch { $port = 0 }; $pin = [string]$got.pin; $text = "rollcall-agent-tls-state/1`nnonce=$nonce`nhttps=on`nport=$port`npin=$pin`n" }
        if (($st -eq 'on' -or $st -eq 'off') -and (Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes($text)) ([string]$got.sig))) {
            if ($st -eq 'off') { return @{ off = $true } }
            if ($port -gt 0 -and $pin -match '^[A-Za-z0-9+/]{43}=$') { return @{ off = $false; port = $port; pin = $pin } }
            return $null
        }
        Write-AgentLog "WARN $u answered whether HTTPS is on without Rollcall's signature; ignored"
    }
    return $null
}

function Send-Json([string]$Path, $Body, [string]$Token) {
    try { return Send-JsonOnce $Path $Body $Token }
    catch {
        if (-not $script:TlsStrict) { throw }
        $first = $_.Exception.Message
        $got = Get-HttpsState
        if ($got -and $got.off) {
            Write-AgentLog "Rollcall says, signed, that its HTTPS is off: reports go over the address this agent has"
            $script:TlsPinNow = $null; $script:TlsPortNow = 0; $script:TlsStrict = $false; $script:TlsWentOff = $true
        } elseif ($got -and ($got.port -ne $script:TlsPortNow -or $got.pin -ne $script:TlsPinNow)) {
            Write-AgentLog ("Rollcall says, signed, that its HTTPS is now on port $($got.port)" + $(if ($got.pin -ne $script:TlsPinNow) { ' with a new key' } else { '' }))
            $script:TlsPinNow = $got.pin; $script:TlsPortNow = $got.port; $script:TlsMoved = $got
        } else {
            throw "Couldn't reach Rollcall over its HTTPS ($first). This agent doesn't fall back to plain HTTP once it has used HTTPS: check Rollcall's HTTPS port"
        }
        return Send-JsonOnce $Path $Body $Token
    }
}

function Send-JsonOnce([string]$Path, $Body, [string]$Token) {
    $servers = @(Get-ServerList)
    $lastErr = $null
    foreach ($srv in $servers) {
        if ($servers.Count -gt 1 -and -not (Test-Reachable $srv)) { $lastErr = "can't reach $srv"; continue }
        try {
            $r = Send-JsonTo $srv $Path $Body $Token
            $script:ActiveServer = $srv
            return $r
        } catch {
            $lastErr = $_.Exception.Message
            if ($servers.Count -gt 1 -or $script:TlsStrict) { Write-AgentLog ("WARN $srv didn't answer ($lastErr)" + $(if ($servers.Count -gt 1) { '; trying the next address' } else { '' })) }
        }
    }
    throw "Couldn't reach Rollcall at any of its addresses ($($servers -join ', ')): $lastErr"
}

function Send-JsonTo([string]$Srv, [string]$Path, $Body, [string]$Token) {
    $uri = $Srv + $Path
    if ($Body -is [System.Collections.IDictionary]) { $Body['sent_to'] = $Srv }  # so Rollcall knows which address was used
    $json = $Body | ConvertTo-Json -Depth 10 -Compress
    $params = @{
        Uri = $uri; Method = 'Post'; Body = [Text.Encoding]::UTF8.GetBytes($json)
        ContentType = 'application/json; charset=utf-8'; TimeoutSec = 30; UseBasicParsing = $true
    }
    if ($Token) { $params.Headers = @{ Authorization = "Bearer $Token" } }
    if (Test-PinnedUrl $uri) {
        $r = Invoke-PinnedRequest $uri 'POST' $params.Body $Token
        $content = $null
        if ($r.bytes.Length) { try { $content = [Text.Encoding]::UTF8.GetString($r.bytes) | ConvertFrom-Json } catch { } }
        return @{ status = $r.status; body = $content }
    }
    # Windows PowerShell 5.1 otherwise asks permission before sending (Expect: 100-continue): an extra
    # round trip, and if Rollcall is slow to answer that, the request can be abandoned half-way.
    [Net.ServicePointManager]::Expect100Continue = $false
    if ($uri -like 'https:*') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        if ($IgnoreCertificate) {
            if ($PSVersionTable.PSVersion.Major -ge 6) { $params.SkipCertificateCheck = $true }
            else { $prevCb = [Net.ServicePointManager]::ServerCertificateValidationCallback; [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }; $cbSet = $true }
        }
    }
    try {
        $r = Invoke-WebRequest @params
        $content = $null
        if ($r.Content) { try { $content = $r.Content | ConvertFrom-Json } catch { } }
        return @{ status = [int]$r.StatusCode; body = $content }
    } catch {
        $resp = $_.Exception.Response
        if ($resp) { return @{ status = [int]$resp.StatusCode; body = $null } }
        throw
    } finally {
        # -IgnoreCertificate: only for this request to Rollcall, not every later HTTPS call (review F14)
        if ($cbSet) { [Net.ServicePointManager]::ServerCertificateValidationCallback = $prevCb }
    }
}

function Test-NewerVersion([string]$A, [string]$B) {
    # True when version A is newer than version B (e.g. 1.0.10 > 1.0.9).
    try { return ([version]($A -replace '[^\d.]', '')) -gt ([version]($B -replace '[^\d.]', '')) } catch { return $false }
}

function Test-RollcallSignature([byte[]]$Data, [string]$Signature) {
    # True if $Signature (base64) is Rollcall's signature of $Data: RSASSA-PKCS1-v1_5 with SHA-256, checked with
    # the public key built into this script. The whole expected padded block is built and compared byte for byte
    # (RFC 8017), so nothing in the signature is parsed. BigInteger keeps it working on .NET 4.5 and PowerShell 7.
    if (-not $UpdateKey -or $UpdateKey -like '__PM_*' -or -not $Signature) { return $false }
    try {
        Add-Type -AssemblyName System.Numerics -ErrorAction SilentlyContinue
        $nb = [Convert]::FromBase64String($UpdateKey); $sb = [Convert]::FromBase64String($Signature)
        $k = $nb.Length
        if ($k -lt 256 -or $sb.Length -ne $k) { return $false }
        $big = {  # big-endian unsigned bytes -> BigInteger (which wants little-endian, with a sign byte)
            param([byte[]]$B)
            $le = New-Object byte[] ($B.Length + 1)
            for ($i = 0; $i -lt $B.Length; $i++) { $le[$i] = $B[$B.Length - 1 - $i] }
            New-Object Numerics.BigInteger (, $le)
        }
        $n = & $big $nb; $s = & $big $sb
        if ($s -ge $n) { return $false }
        $le = [Numerics.BigInteger]::ModPow($s, 65537, $n).ToByteArray()
        $m = New-Object byte[] $k
        for ($i = 0; $i -lt $le.Length; $i++) {
            if ($i -lt $k) { $m[$k - 1 - $i] = $le[$i] } elseif ($le[$i] -ne 0) { return $false }
        }
        $hash = (New-Object Security.Cryptography.SHA256Managed).ComputeHash($Data)
        $t = [byte[]](0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20) + $hash
        $want = New-Object byte[] $k
        $want[1] = 1
        for ($i = 2; $i -lt $k - $t.Length - 1; $i++) { $want[$i] = 0xff }
        [Array]::Copy([byte[]]$t, 0, $want, $k - $t.Length, $t.Length)
        $diff = 0
        for ($i = 0; $i -lt $k; $i++) { $diff = $diff -bor ($m[$i] -bxor $want[$i]) }
        return $diff -eq 0
    } catch { return $false }
}

function Get-ConfigText($Body) {
    # The addresses in Rollcall's reply as the exact text it signed (see updatesign.py in the add-on).
    $servers = @(@($Body.servers) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) -join ','
    $rt = $Body.route
    $route = if ($rt) { ([string]$rt.inside) + '|' + ([string]$rt.outside) + '|' + ((@(@($rt.networks) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })) -join ',') } else { '' }
    return [Text.Encoding]::UTF8.GetBytes("rollcall-agent-config/1`nservers=$servers`nroute=$route`n")
}

$MessageHeading = 'Message from the Rollcall Administrator'  # fixed here: the sender can't change it

function Get-MessageText($M) {
    # A message as the exact text Rollcall signed (see messages.py in the add-on)
    $text = ([string]$M.text) -replace "`r`n", "`n" -replace "`r", "`n"
    return [Text.Encoding]::UTF8.GetBytes("rollcall-message/1`nid=$([string]$M.id)`nexpires=$([long]$M.expires)`n$text")
}

function Send-SessionMessage([string]$Title, [string]$Text, [switch]$ListOnly) {
    # Show a message box in every signed-in session (console and Remote Desktop), as 'msg *' does, without
    # waiting for anyone to choose OK. Returns how many sessions it went to. -ListOnly shows nothing, and puts how
    # many sessions are in use (active or disconnected) in $script:SessionCount.
    if (-not ('Rollcall.Wts' -as [type])) {
        Add-Type -Namespace Rollcall -Name Wts -MemberDefinition @'
[DllImport("wtsapi32.dll", SetLastError = true)]
public static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version, out IntPtr sessions, out int count);
[DllImport("wtsapi32.dll")]
public static extern void WTSFreeMemory(IntPtr memory);
[DllImport("wtsapi32.dll", EntryPoint = "WTSSendMessageW", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool WTSSendMessage(IntPtr hServer, int sessionId, string title, int titleBytes, string message, int messageBytes, int style, int timeout, out int response, bool wait);
[StructLayout(LayoutKind.Sequential)]
public struct SessionInfo { public int SessionId; public IntPtr WinStationName; public int State; }
'@
    }
    $list = [IntPtr]::Zero; $count = 0
    if (-not [Rollcall.Wts]::WTSEnumerateSessions([IntPtr]::Zero, 0, 1, [ref]$list, [ref]$count)) { throw "couldn't list the signed-in sessions" }
    $sent = 0; $script:SessionCount = 0
    try {
        $size = [Runtime.InteropServices.Marshal]::SizeOf([type][Rollcall.Wts+SessionInfo])
        for ($i = 0; $i -lt $count; $i++) {
            $info = [Runtime.InteropServices.Marshal]::PtrToStructure([IntPtr]($list.ToInt64() + $i * $size), [type][Rollcall.Wts+SessionInfo])
            if ($ListOnly) { if ($info.SessionId -ne 0 -and ($info.State -eq 0 -or $info.State -eq 4)) { $script:SessionCount++ }; continue }  # 4 = disconnected
            if ($info.SessionId -eq 0 -or $info.State -ne 0) { continue }  # session 0 is services; 0 = WTSActive (someone signed in)
            $resp = 0
            # MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST; no timeout; don't wait
            if ([Rollcall.Wts]::WTSSendMessage([IntPtr]::Zero, $info.SessionId, $Title, $Title.Length * 2, $Text, $Text.Length * 2, 0x00050040, 0, [ref]$resp, $false)) { $sent++ }
        }
    } finally { [Rollcall.Wts]::WTSFreeMemory($list) }
    return $sent
}

function Show-RollcallMessages($State, $Messages) {
    # Messages from a Rollcall admin (only on devices an admin included, and only with the messages option on).
    # Each must be signed with Rollcall's own key, so a reply changed on the way can't put words on anyone's
    # screen. Shown once; with nobody signed in it's tried again at each report until it expires. What happened
    # goes in the next report (messages_shown).
    $log = [Collections.ArrayList]@(@($State.messages_log) | Where-Object { $_ -and $_.id })
    $done = @($log | Where-Object { $_.sessions -gt 0 } | ForEach-Object { [string]$_.id })
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    foreach ($m in @($Messages | Select-Object -First 3)) {
        $id = [string]$m.id
        if (-not $id -or $done -contains $id -or [long]$m.expires -le $now) { continue }
        if (-not (Test-RollcallSignature (Get-MessageText $m) ([string]$m.sig))) { Write-AgentLog "WARN A message from Rollcall didn't have a good signature, so it wasn't shown"; continue }
        $text = ([string]$m.text) -replace "`r`n", "`n" -replace "`n", "`r`n"
        $n = 0; $err = $null
        try { $n = Send-SessionMessage $MessageHeading $text } catch { $err = $_.Exception.Message }
        $entry = [ordered]@{ id = $id; sessions = [int]$n }
        if ($err) { $entry.error = $err }
        foreach ($old in @($log | Where-Object { [string]$_.id -eq $id })) { $log.Remove($old) }
        [void]$log.Add($entry)
        Write-AgentLog $(if ($err) { "WARN Couldn't show a message from Rollcall: $err" } elseif ($n) { "Showed a message from Rollcall in $n session(s)" } else { "A message from Rollcall is waiting: nobody is signed in" })
    }
    $State.messages_log = @($log | Select-Object -Last 20)
}

# ---------------------------------------------------------------------------
# Actions from Rollcall (1.0.87): an admin can ask this device to do one of a fixed list of things (install its
# updates, restart, update Chrome or Edge, update Defender). Only names from $ActionList are accepted, and the code
# for each is here, in this script: Rollcall can choose among them, never send a command of its own. Each must be
# signed with Rollcall's own key (as agent updates are), name this device (the start of its token's SHA-256) and
# not have expired. Off unless the agent_actions option is on in Rollcall. They run in their own SYSTEM task
# ("Rollcall Agent (actions)"), so an update that takes an hour never holds up a report; how far each got goes in
# the next report (actions_done), and the task asks for a report as soon as it has finished one.
$ActionList = @{
    updates_scan    = @('now')
    updates_install = @('now')
    restart         = @('idle', 'warn')
    shutdown        = @('idle', 'warn')
    fu_disc         = @('idle', 'now')
    vm_start        = @('now')
    av_scan         = @('now')
    chrome_update   = @('later', 'warn', 'idle')
    edge_update     = @('later', 'warn', 'idle')
    defender_update = @('now')
    defender_scan   = @('now')
    app_update      = @('idle', 'warn', 'now')
    fix_on          = @('now')
    fix_undo        = @('now')
    ad_sync         = @('now')
    dc_health       = @('now')
    rdweb_test      = @('now')
    rdweb_publish   = @('now')
    gp_refresh      = @('now')
    net_fix         = @('now')
    sfc_scan        = @('now')
    sc_install      = @('now')
    laps_rotate     = @('now')
    app_uninstall   = @('idle', 'warn', 'now')
    app_install     = @('now')
    wp_update       = @('now')
    pkg_install     = @('now', 'idle', 'warn')   # 2.1.15: one of your own installers, from Rollcall (deployment groups)
    wol_on          = @('now')   # 2.1.16: Wake-on-LAN on the wired network cards, and Fast Startup off
    bl_backup       = @('now')   # 2.1.18: BitLocker recovery keys backed up to AD (or Entra ID)
    tls_harden      = @('now')   # 2.1.21: old TLS and weak ciphers off, as IIS Crypto's Best Practices
    tls_undo        = @('now')   # 2.1.21: the values from before tls_harden put back
    fu_install      = @('idle', 'now')   # 2.1.22: the feature update, from Windows Update or Microsoft's Installation Assistant
    fu_iso          = @('idle', 'now')   # 2.1.25: an in-place upgrade from the Windows ISO uploaded to Rollcall
}
$ActionWarnMinutes = @(0, 5, 10, 15, 30, 60)
$ActionTaskName = "$TaskName (actions)"
$ActionsPath = Join-Path $DataPath 'actions.json'

function Get-DeviceTag([string]$Token) {
    # The first 16 characters of the SHA-256 of this agent's token: Rollcall works out the same from what it holds
    $sha = New-Object Security.Cryptography.SHA256Managed
    $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Token))
    return (([BitConverter]::ToString($h) -replace '-', '').ToLower()).Substring(0, 16)
}

function Get-ActionText($A, [string]$Device) {
    # An action as the exact text Rollcall signed (see actions.py in the add-on). An app update signs exactly which
    # file to fetch, its SHA-256 and how to run it, so nothing else can be run that way.
    $t = "rollcall-action/1`nid=$([string]$A.id)`ndevice=$Device`naction=$([string]$A.action)`nmode=$([string]$A.mode)`nwarn=$([int]$A.warn)`nexpires=$([long]$A.expires)`n"
    if ([string]$A.action -eq 'app_update' -or [string]$A.action -eq 'app_install' -or [string]$A.action -eq 'pkg_install') {
        $t += "app=$([string]$A.app)`nversion=$([string]$A.version)`nurl=$([string]$A.url)`nsha256=$([string]$A.sha256)`nitype=$([string]$A.itype)`nargs=$([string]$A.args)`nproc=$([string]$A.proc)`n"
        if ([string]$A.mst) { $t += "mst=$([string]$A.mst)`n" }       # 2.1.15: your own installer's transform, by its SHA-256
        if ([string]$A.props) { $t += "props=$([string]$A.props)`n" }   # 2.1.15: install options, signed with the rest
    }
    if ([string]$A.action -eq 'fix_on' -or [string]$A.action -eq 'fix_undo') { $t += "fix=$([string]$A.fix)`n" }
    if ([string]$A.action -eq 'dc_health') { $t += "tests=$(@($A.tests | ForEach-Object { [string]$_ }) -join ',')`n" }
    if ([string]$A.action -eq 'sc_install') { $t += "sc=$([string]$A.sc)`n" }
    if ([string]$A.action -eq 'app_uninstall') { $t += "app=$([string]$A.app)`nversion=$([string]$A.version)`ncode=$([string]$A.code)`narch=$([string]$A.arch)`n" }
    if ([string]$A.action -eq 'wp_update') { foreach ($f in 'dir', 'kind', 'slug', 'name', 'from', 'to', 'url', 'sha256') { $t += "$f=$([string]$A.$f)`n" } }
    if ([string]$A.action -eq 'fu_iso') { $t += "sha256=$([string]$A.sha256)`nsize=$([long]$A.size)`n" }   # 2.1.25: which ISO
    if ([string]$A.action -eq 'vm_start') { $t += "vm=$([string]$A.vm)`n" }   # 2.1.31: which of this host's VMs
    return [Text.Encoding]::UTF8.GetBytes($t)
}

function Test-ActionGood($A, [string]$Token) {
    # Returns '' when the action may run here, otherwise why not
    if (-not $A -or -not ([string]$A.id -match '^[0-9a-f]{16}$')) { return 'no id' }
    $name = [string]$A.action
    if (-not $ActionList.ContainsKey($name)) { return "this agent doesn't know '$(Limit-Text $name 40)'" }
    if ($ActionList[$name] -notcontains [string]$A.mode) { return 'not a way this action can be done' }
    if ($ActionWarnMinutes -notcontains [int]$A.warn) { return 'not a warning time this agent allows' }
    if ([long]$A.expires -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { return 'it had expired' }
    if (-not $Token) { return 'this agent has no token' }
    if (-not (Test-RollcallSignature (Get-ActionText $A (Get-DeviceTag $Token)) ([string]$A.sig))) { return "it didn't have a good signature for this device" }
    return ''
}

function Use-ActionsFile([scriptblock]$Change) {
    # Read actions.json, let $Change alter the list (an ArrayList of hashtables), write it back: one at a time
    # between the report run and the actions task. Returns the list.
    $uafMutex = New-Object Threading.Mutex($false, 'Global\RollcallActionsFile')
    $uafGot = $false
    try {
        try { $uafGot = $uafMutex.WaitOne(30000) } catch [Threading.AbandonedMutexException] { $uafGot = $true }
        $uafList = New-Object Collections.ArrayList
        if (Test-Path -LiteralPath $ActionsPath) {
            try {
                $uafData = (Get-Content -LiteralPath $ActionsPath -Raw) | ConvertFrom-Json  # a variable, so PowerShell 5.1 goes through the array
                foreach ($uafRow in $uafData) {
                    if (-not $uafRow -or -not $uafRow.id) { continue }
                    $uafH = @{}
                    foreach ($uafP in $uafRow.PSObject.Properties) { $uafH[$uafP.Name] = $uafP.Value }
                    [void]$uafList.Add($uafH)
                }
            } catch { }
        }
        if ($Change) {
            & $Change $uafList
            while ($uafList.Count -gt 20) { $uafList.RemoveAt(0) }
            $uafTmp = "$ActionsPath.tmp"
            Set-Content -LiteralPath $uafTmp -Value (ConvertTo-Json -InputObject @($uafList.ToArray()) -Depth 4) -Encoding UTF8
            Move-Item -LiteralPath $uafTmp -Destination $ActionsPath -Force
        }
        return ,$uafList
    } finally { if ($uafGot) { $uafMutex.ReleaseMutex() }; $uafMutex.Dispose() }
}

function Get-SeenActions([hashtable]$Add) {
    # Every action id taken, kept until it expires (1.0.95, security review R6): actions.json keeps only the last 20,
    # so one captured on the way could have been sent again once 20 more had come
    $path = Join-Path $DataPath 'actions-seen.json'
    $now = [long]((Get-Date).ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds
    $seen = @{}
    if (Test-Path -LiteralPath $path) {
        try { $raw = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json; foreach ($p in $raw.PSObject.Properties) { if ([long]$p.Value -gt $now) { $seen[$p.Name] = [long]$p.Value } } } catch { }
    }
    if ($Add) {
        foreach ($k in $Add.Keys) { $seen[$k] = [long]$Add[$k] }
        $keep = [ordered]@{}; foreach ($e in @($seen.GetEnumerator() | Sort-Object Value | Select-Object -Last 2000)) { $keep[$e.Key] = $e.Value }
        [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $keep -Compress), (New-Object Text.UTF8Encoding $false))
    }
    return $seen
}

function Receive-RollcallActions($State, $Actions, $Cancel) {
    # From the reply to a report: new actions are checked and put in actions.json; withdrawn ones not yet started go
    $token = [string]$State.token
    $seen = Get-SeenActions $null
    $null = Use-ActionsFile {
        param($list)
        foreach ($id in @($Cancel | Where-Object { $_ } | ForEach-Object { [string]$_ })) {
            foreach ($a in @($list | Where-Object { $_.id -eq $id -and ($_.state -eq 'queued' -or $_.state -eq 'waiting') })) {
                $a.state = 'failed'; $a.detail = 'Withdrawn in Rollcall'
                Write-AgentLog "Rollcall withdrew an action: $($a.action)"
            }
        }
        foreach ($a in @($Actions | Where-Object { $_ } | Select-Object -First 5)) {
            $id = [string]$a.id
            if (@($list | Where-Object { $_.id -eq $id }).Count -or $seen.ContainsKey($id)) { continue }  # already have it (or done it)
            $why = Test-ActionGood $a $token
            if ($why) {
                Write-AgentLog "WARN An action from Rollcall wasn't accepted: $why"
                if ($id -match '^[0-9a-f]{16}$') { [void]$list.Add(@{ id = $id; action = Limit-Text ([string]$a.action) 40; state = 'failed'; detail = "Not accepted: $why" }) }
                continue
            }
            $item = @{ id = $id; action = [string]$a.action; mode = [string]$a.mode; warn = [int]$a.warn; expires = [long]$a.expires
                sig = [string]$a.sig; state = 'queued'; detail = '' }
            if ([string]$a.action -eq 'app_update' -or [string]$a.action -eq 'app_install' -or [string]$a.action -eq 'pkg_install') { foreach ($f in 'app', 'version', 'url', 'sha256', 'itype', 'args', 'proc', 'mst', 'props') { $item[$f] = [string]$a.$f } }
            if ([string]$a.action -eq 'fix_on' -or [string]$a.action -eq 'fix_undo') { $item.fix = [string]$a.fix }
            if ([string]$a.action -eq 'dc_health') { $item.tests = @($a.tests | ForEach-Object { [string]$_ }) }
            if ([string]$a.action -eq 'app_uninstall') { foreach ($f in 'app', 'version', 'code', 'arch') { $item[$f] = [string]$a.$f } }
            if ([string]$a.action -eq 'wp_update') { foreach ($f in 'dir', 'kind', 'slug', 'name', 'from', 'to', 'url', 'sha256') { $item[$f] = [string]$a.$f } }
            # Every other field Rollcall sent is kept too (2.1.28): the actions task checks the signature again before it
            # runs, and a signed field left out here failed it then (owner, 28 Dec: the ISO upgrade's sha256 and size,
            # and Software Center's sc, were dropped). The signature still covers only what Rollcall signed.
            foreach ($p in $a.PSObject.Properties) {
                if (-not $item.ContainsKey($p.Name) -and $p.Name -match '^[a-z][a-z0-9_]{0,19}$' -and ($p.Value -is [string] -or $p.Value -is [int] -or $p.Value -is [long] -or $p.Value -is [double] -or $p.Value -is [decimal] -or $p.Value -is [bool])) { $item[$p.Name] = $p.Value }
            }
            [void]$list.Add($item)
            $null = Get-SeenActions @{ $id = [long]$a.expires }
            Write-AgentLog "Rollcall asked for: $($a.action) ($($a.mode))"
        }
    }
}

function Get-ActionsDone {
    # For the report: how far each action got
    $list = Use-ActionsFile $null
    return @($list | Where-Object { $_.source -ne 'self' } | ForEach-Object { [ordered]@{ id = [string]$_.id; state = $(if ($_.state -eq 'queued') { 'waiting' } else { [string]$_.state }); detail = Limit-Text ([string]$_.detail) 300 } })
}

function Start-ActionTask {
    # Start the actions task if anything is waiting (it does nothing, and stops, if another copy is running)
    # (and if one says it's running: if the task isn't, it stopped part way, and the task says so)
    $todo = @((Use-ActionsFile $null) | Where-Object { $_.state -eq 'queued' -or $_.state -eq 'waiting' -or $_.state -eq 'running' })
    if (-not $todo.Count) { return }
    $dest = Join-Path $DataPath $ScriptName
    if (-not (Test-Path -LiteralPath $dest)) { $dest = $PSCommandPath }
    $cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$dest`" -Action RunActions"
    if ($IgnoreCertificate) { $cmd += ' -IgnoreCertificate' }
    $ErrorActionPreference = 'Continue'
    $null = & schtasks.exe /Query /TN $ActionTaskName 2>&1
    if ($LASTEXITCODE -ne 0) {
        $null = & schtasks.exe /Create /TN $ActionTaskName /TR $cmd /SC ONCE /SD 01/01/2000 /ST 00:00 /RU SYSTEM /RL HIGHEST /F 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Couldn't create the actions task (schtasks exit code $LASTEXITCODE)" }
        try { Set-TaskTimeLimit @($ActionTaskName) 'PT4H' $true } catch { }
    }
    $null = & schtasks.exe /Run /TN $ActionTaskName 2>&1
}

function Get-InUseSessions {
    # Signed-in sessions, console or Remote Desktop, active or disconnected (someone's work is open in either)
    $null = Send-SessionMessage '' '' -ListOnly
    return [int]$script:SessionCount
}

function Send-ActionNotice([string]$Text) {
    try { return [int](Send-SessionMessage $MessageHeading $Text) } catch { return 0 }
}

function Get-MecmClient {
    try { return [bool](Get-CimInstance -Namespace 'root\ccm' -ClassName SMS_Client -ErrorAction Stop) } catch { return $false }
}

# The Configuration Manager client's own cycles, as its Actions tab runs them (agent 2.1.7; owner, 24 Dec: "can the
# update button also invoke MECM activities?"). Policy first, so newly deployed updates and apps are known, then the
# evaluations; the inventories go last so IT's console sees the result. Returns how many ran.
$MecmCycles = [ordered]@{
    policy    = @(@('{00000000-0000-0000-0000-000000000021}', 'Machine Policy Retrieval'), @('{00000000-0000-0000-0000-000000000022}', 'Machine Policy Evaluation'))
    evaluate  = @(@('{00000000-0000-0000-0000-000000000121}', 'Application Deployment Evaluation'), @('{00000000-0000-0000-0000-000000000113}', 'Software Updates Scan'),
                  @('{00000000-0000-0000-0000-000000000108}', 'Software Updates Deployment Evaluation'))
    inventory = @(@('{00000000-0000-0000-0000-000000000001}', 'Hardware Inventory'), @('{00000000-0000-0000-0000-000000000002}', 'Software Inventory'))
}

function Invoke-MecmCycles([string[]]$Groups, $A) {
    $ran = 0; $bad = @()
    foreach ($g in $Groups) {
        foreach ($c in $MecmCycles[$g]) {
            try {
                $null = Invoke-CimMethod -Namespace 'root\ccm' -ClassName SMS_Client -MethodName TriggerSchedule -Arguments @{ sScheduleID = $c[0] } -ErrorAction Stop
                $ran++
            } catch { $bad += $c[1] }
        }
        if ($A) { Set-ActionProgress $A "Configuration Manager: $g cycles started" }
        if ($g -eq 'policy') { Start-Sleep -Seconds 45 }   # the new policy is read before the evaluations use it
    }
    if ($bad.Count) { Write-AgentLog "Configuration Manager cycles that wouldn't start: $($bad -join ', ')" }
    return @{ ran = $ran; bad = $bad }
}

function Invoke-ActUpdatesScan($A) {
    if (Get-MecmClient) {
        $c = Invoke-MecmCycles @('policy', 'evaluate') $A
        if (-not $c.ran) { return @{ state = 'failed'; detail = 'Configuration Manager would not start its cycles: ' + ($c.bad -join ', ') } }
        Start-Sleep -Seconds 120
        $n = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdate -ErrorAction SilentlyContinue | Where-Object { $_.ComplianceState -eq 0 }).Count
        $apps = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_Application -ErrorAction SilentlyContinue | Where-Object { $_.ApplicabilityState -eq 'Applicable' -and $_.InstallState -eq 'NotInstalled' -and $_.IsMachineTarget }).Count
        $i = Invoke-MecmCycles @('inventory') $null
        $detail = "Configuration Manager: machine policy, application deployment, update scan and evaluation run; $n update(s) and $apps app(s) waiting in Software Center; inventory sent"
        if ($c.bad.Count -or $i.bad.Count) { $detail += '; would not start: ' + (@($c.bad) + @($i.bad) -join ', ') }
        return @{ state = 'done'; detail = $detail }
    }
    $s = New-Object -ComObject Microsoft.Update.Session
    $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $titles = @($r.Updates | Select-Object -First 3 | ForEach-Object { Limit-Text ([string]$_.Title) 80 })
    return @{ state = 'done'; detail = "Windows Update checked: $($r.Updates.Count) update(s) waiting" + $(if ($titles.Count) { ': ' + ($titles -join '; ') } else { '' }) }
}

function Invoke-ActUpdatesInstall($A) {
    if (Get-MecmClient) {
        # Fresh policy and evaluations first (agent 2.1.7), so updates deployed since the client last looked are included
        $null = Invoke-MecmCycles @('policy', 'evaluate') $A
        Start-Sleep -Seconds 120
        $u = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdate -ErrorAction Stop | Where-Object { $_.ComplianceState -eq 0 })
        if (-not $u.Count) { return @{ state = 'done'; detail = 'Nothing waiting in Software Center' } }
        $null = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdatesManager -MethodName InstallUpdates -Arguments @{ CCMUpdates = [ciminstance[]]$u } -ErrorAction Stop
        Set-ActionProgress $A "Installing $($u.Count) update(s) through Configuration Manager"
        $end = (Get-Date).AddHours(3)
        do {
            Start-Sleep -Seconds 60
            $now = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdate -ErrorAction SilentlyContinue)
            $busy = @($now | Where-Object { @(2, 3, 4, 5, 6, 7, 11) -contains [int]$_.EvaluationState })
        } while ($busy.Count -and (Get-Date) -lt $end)
        $restart = @($now | Where-Object { @(8, 9, 10) -contains [int]$_.EvaluationState }).Count
        $failed = @($now | Where-Object { [int]$_.EvaluationState -eq 13 }).Count
        $window = @($now | Where-Object { [int]$_.EvaluationState -eq 14 }).Count
        $bits = @("$($u.Count) update(s) sent to Configuration Manager")
        if ($busy.Count) { $bits += "$($busy.Count) still going after 3 hours" }
        if ($window) { $bits += "$window waiting for a maintenance window" }
        if ($restart) { $bits += "$restart waiting for a restart" }
        if ($failed) { $bits += "$failed failed" }
        $null = Invoke-MecmCycles @('evaluate', 'inventory') $null   # so Software Center and IT's console show the result
        return @{ state = $(if ($failed) { 'failed' } else { 'done' }); detail = $bits -join '; ' }
    }
    $s = New-Object -ComObject Microsoft.Update.Session
    $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    if (-not $r.Updates.Count) { return @{ state = 'done'; detail = 'Windows Update has nothing waiting' } }
    $col = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($x in $r.Updates) { if (-not $x.EulaAccepted) { try { $x.AcceptEula() } catch { } }; [void]$col.Add($x) }
    Set-ActionProgress $A "Downloading $($col.Count) update(s) from Windows Update"
    $d = $s.CreateUpdateDownloader(); $d.Updates = $col; $null = $d.Download()
    Set-ActionProgress $A "Installing $($col.Count) update(s) from Windows Update"
    $i = $s.CreateUpdateInstaller(); $i.Updates = $col
    $res = $i.Install()
    $ok = 0; $bad = 0
    for ($k = 0; $k -lt $col.Count; $k++) { if ($res.GetUpdateResult($k).ResultCode -eq 2) { $ok++ } else { $bad++ } }
    $detail = "$ok of $($col.Count) update(s) installed" + $(if ($bad) { "; $bad failed" } else { '' }) + $(if ($res.RebootRequired) { '; waiting for a restart' } else { '' })
    return @{ state = $(if ($bad -and -not $ok) { 'failed' } else { 'done' }); detail = $detail }
}

# Start the feature update (2.1.22, owner 28 Dec). Never past a policy that holds it back, or a block Windows itself has
# recorded: those are said instead. Windows Update first (Windows Update for Business, or WSUS when IT has approved one);
# on a PC that gets its updates from Microsoft and isn't offered one, Microsoft's Windows 11 Installation Assistant, from
# Microsoft's own address, run only when it carries a valid Microsoft signature. PCs under WSUS or Configuration Manager
# are left to those.
$FuAssistantUrl = 'https://go.microsoft.com/fwlink/?linkid=2171764'
$FuUpgradesCategory = '3689BDC8-B205-4AF4-8D4A-A63924C5E9D5'   # Windows Update's "Upgrades" classification

# Enablement packages (owner, 28 Dec: a Pro PC on 24H2 with an unsupported CPU, an E5-2690 v2): a version that shares
# its system files with the next only needs Microsoft's small "master switch" update, which has no hardware check.
# Windows Update won't offer it to a PC that doesn't meet the requirements, so the agent fetches it from the Microsoft
# Update Catalog itself. (The MoSetup AllowUpgradesWithUnsupportedTPMOrCPU value only helps setup run from install media.)
# 26H2's (KB5121794) works from 24H2 and 25H2 once the September 22, 2026 update (build .9546) or later is in; 24H2
# without it gets 25H2's (KB5054156). The first that fits; agentlib.FU_EKB must match.
# Microsoft doesn't list enablement packages in the Update Catalog's search (owner, 28 Dec: "wasn't found"); the files
# are on Microsoft's delivery CDN, at these fixed addresses. Their names carry the file's SHA-1, which is checked.
$FuEkbFiles = @{
    'KB5121794-x64'   = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/94520a88-858f-4832-a57d-7211f6d84a4e/public/Windows11.0-KB5121794-x64_5e20a3cce48d6611b16bdec42b07167f5456586a.msu'
    'KB5121794-arm64' = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/9d8dc3d0-9cbf-4eb1-9411-722e3e6a19b3/public/Windows11.0-KB5121794-arm64_77a76caf2d362bb293a4d18058388f2717365abe.msu'
    'KB5054156-x64'   = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/fa84cc49-18b2-4c26-b389-90c96e6ae0d2/public/windows11.0-kb5054156-x64_a0c1638cbcf4cf33dbe9a5bef69db374b4786974.msu'
    'KB5054156-arm64' = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/78b265e5-83a8-4e0a-9060-efbe0bac5bde/public/windows11.0-kb5054156-arm64_3d5c91aaeb08a87e0717f263ad4a61186746e465.msu'
}
$FuEkb = @{ '24H2' = @(@{ kb = 'KB5121794'; to = '26H2'; ubr = 9546 }, @{ kb = 'KB5054156'; to = '25H2'; ubr = 5074 })
    '25H2' = @(, @{ kb = 'KB5121794'; to = '26H2'; ubr = 9546 }) }

function Get-FuEkb($R) {
    foreach ($e in @($FuEkb[[string]$R.version])) { if ($e -and [int]$R.ubr -ge $e.ubr) { return $e } }
    return $null
}

function Test-FuNewer([string]$Target, [string]$Version) {
    # Whether a verdict ("GE26H2") is about a version newer than the one running ("24H2"); unknown either way: yes
    $a = [regex]::Match($Target, '(\d\d)H([12])$'); $b = [regex]::Match($Version, '(\d\d)H([12])$')
    if (-not $a.Success -or -not $b.Success) { return $true }
    return ([int]$a.Groups[1].Value * 10 + [int]$a.Groups[2].Value) -gt ([int]$b.Groups[1].Value * 10 + [int]$b.Groups[2].Value)
}

function Get-FuBlockers($R, [switch]$HardwareOk) {
    $why = @()
    $p = $R.policy
    if ($p.disabled) { $why += 'Group Policy turns feature updates off (DisableOSUpgrade)' }
    if ($p.target -and $p.target -eq $R.version) { $why += "Group Policy keeps it on $($p.target) (Select the target Feature Update version)" }
    if ($p.paused_until) { $why += "Updates are paused until $($p.paused_until.Substring(0, 10))" }
    $hw = [ordered]@{}
    foreach ($t in @($R.targets)) {
        if ($R.build -ge 22000 -and -not (Test-FuNewer $t.name $R.version)) { continue }   # its own version or an older one (GE24H2 on 26H2); Windows 10 22H2 isn't Windows 11's
        if ($t.hold -and $t.hold -notmatch '^(None)?$') { $why += "Microsoft safeguard hold $($t.hold)$(if ($t.hold_reason -and $t.hold_reason -ne 'None') { " ($($t.hold_reason))" }) for $($t.name)" }
        if (-not $HardwareOk -and $t.red -and $t.red -notmatch '^(None)?$') { $hw[[string]$t.red] = @($hw[[string]$t.red]) + @($t.name) | Where-Object { $_ } }
    }
    # one line per reason, with the versions it holds back (owner, 28 Dec: the list ran past the result's length)
    foreach ($k in $hw.Keys) { $n = @($hw[$k]); $why += "$($n -join ', '): this computer doesn't meet $(if ($n.Count -eq 1) { 'its' } else { 'their' }) requirements ($k)" }
    return $why
}

function Install-FuEnablement($A, $E) {
    # From Microsoft's delivery CDN at its fixed address; installed only when the file's SHA-1 is the one in its name and
    # Windows confirms it's signed by Microsoft
    $arch = $(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' })
    $kb = $E.kb
    $url = $FuEkbFiles["$kb-$arch"]
    if (-not $url) { return @{ state = 'failed'; detail = "Not started: this agent has no download for $kb ($arch)" } }
    $sha1 = ([regex]::Match($url, '_([0-9a-f]{40})\.msu$')).Groups[1].Value
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $dir = Join-Path $DataPath 'featureupdate'
    $null = New-Item -ItemType Directory -Path $dir -Force
    $msu = Join-Path $dir "$kb-$arch.msu"
    Remove-Item -LiteralPath $msu -Force -ErrorAction SilentlyContinue
    Set-ActionProgress $A "Downloading $kb from Microsoft"
    Invoke-WebRequest -Uri $url -OutFile $msu -UseBasicParsing -ErrorAction Stop
    $got = (Get-FileHash -LiteralPath $msu -Algorithm SHA1).Hash.ToLowerInvariant()
    if (-not $sha1 -or $got -ne $sha1) {
        Remove-Item -LiteralPath $msu -Force -ErrorAction SilentlyContinue
        return @{ state = 'failed'; detail = "Not installed: $kb's download isn't the file Microsoft published (SHA-1 $got)" }
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $msu
    if ($sig.Status -ne 'Valid' -or [string]$sig.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        Remove-Item -LiteralPath $msu -Force -ErrorAction SilentlyContinue
        return @{ state = 'failed'; detail = "Not installed: $kb isn't signed by Microsoft ($($sig.Status))" }
    }
    Set-ActionProgress $A "Installing $kb"
    $p = Start-Process -FilePath "$env:SystemRoot\System32\wusa.exe" -ArgumentList @("`"$msu`"", '/quiet', '/norestart') -Wait -PassThru -ErrorAction Stop
    Remove-Item -LiteralPath $msu -Force -ErrorAction SilentlyContinue
    switch ([int64]$p.ExitCode) {
        0 { return @{ state = 'done'; detail = "Installed ${kb}: it's Windows 11 $($E.to) after the next restart" } }
        3010 { return @{ state = 'done'; detail = "Installed ${kb}: it's Windows 11 $($E.to) after the next restart" } }
        2359302 { return @{ state = 'done'; detail = "${kb} is already installed: it's Windows 11 $($E.to) after the next restart" } }
        -2145124329 { return @{ state = 'failed'; detail = "$kb doesn't apply here (it needs a recent monthly update first: install updates, then try again)" } }
        default { return @{ state = 'failed'; detail = "$kb didn't install (wusa exit code $($p.ExitCode))" } }
    }
}

function Invoke-ActFeatureUpdate($A) {
    $R = Get-FeatureUpdateReport
    if (-not $R) { return @{ state = 'failed'; detail = 'Not done: feature updates are for Windows 10 and 11 PCs, not servers' } }
    $ekb = Get-FuEkb $R
    $newer = @($R.targets | Where-Object { Test-FuNewer $_.name $R.version })
    if ($R.build -ge 22000 -and $R.targets.Count -and -not $newer.Count -and -not $ekb) {
        return @{ state = 'done'; detail = "Nothing to do: Windows 11 $($R.version) is the newest version Windows knows of for this PC" }
    }
    $why = @(Get-FuBlockers $R -HardwareOk:([bool]$ekb))   # an enablement package has no hardware check
    if ($why.Count) { return @{ state = 'failed'; detail = 'Not started: ' + ($why -join '; ') } }
    $unsupported = @(Get-FuBlockers $R).Count -gt 0
    if ($A.mode -eq 'idle') {
        $n = Get-InUseSessions
        if ($n) { return @{ state = 'waiting'; detail = "Waiting for nobody to be signed in ($n signed in)" } }
    }
    if ($R.free_gb -ne $null -and $R.free_gb -lt 20) { return @{ state = 'failed'; detail = "Not started: only $($R.free_gb) GB free on $($env:SystemDrive); a feature update needs about 20 GB" } }
    if ($R.policy.wsus) { $wsus = $true } else { $wsus = $false }
    # A PC that doesn't meet the requirements: Windows Update won't offer it, so the enablement package straight away
    if ($unsupported -and $ekb) {
        if ($wsus -or $R.mecm) { return @{ state = 'failed'; detail = "Not started: this PC doesn't meet the next version's requirements, and its updates come from $(if ($wsus) { 'WSUS' } else { 'Configuration Manager' }). Deploy $($ekb.kb) (the $($ekb.to) enablement package) from there" } }
        return Install-FuEnablement $A $ekb
    }
    # Windows Update first: its Upgrades classification
    $s = New-Object -ComObject Microsoft.Update.Session
    $found = $null
    try { $found = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software' and CategoryIDs contains '$FuUpgradesCategory'") } catch { }
    if ($found -and $found.Updates.Count) {
        $col = New-Object -ComObject Microsoft.Update.UpdateColl
        $x = $found.Updates.Item(0)
        if (-not $x.EulaAccepted) { try { $x.AcceptEula() } catch { } }
        [void]$col.Add($x)
        $title = Limit-Text ([string]$x.Title) 120
        Set-ActionProgress $A "Downloading $title from Windows Update"
        $d = $s.CreateUpdateDownloader(); $d.Updates = $col; $null = $d.Download()
        Set-ActionProgress $A "Installing $title"
        $i = $s.CreateUpdateInstaller(); $i.Updates = $col
        $res = $i.Install()
        if ($res.GetUpdateResult(0).ResultCode -ne 2) { return @{ state = 'failed'; detail = "$title didn't install (Windows Update result $($res.GetUpdateResult(0).ResultCode), HRESULT 0x$('{0:X8}' -f $res.GetUpdateResult(0).HResult))" } }
        return @{ state = 'done'; detail = "$title installed$(if ($res.RebootRequired) { '; it finishes at the next restart' })" }
    }
    if ($R.policy.wsus) { return @{ state = 'failed'; detail = "Not started: this PC gets its updates from WSUS ($($R.policy.wsus)), which offers no feature update for it. Approve one there" } }
    if ($R.mecm) { return @{ state = 'failed'; detail = 'Not started: Configuration Manager manages this PC''s updates; deploy the feature update from there' } }
    if ($ekb) { return Install-FuEnablement $A $ekb }   # quicker than a full upgrade: one restart
    # Microsoft's Windows 11 Installation Assistant
    $dir = Join-Path $DataPath 'featureupdate'
    $null = New-Item -ItemType Directory -Path $dir -Force
    $exe = Join-Path $dir 'Windows11InstallationAssistant.exe'
    Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
    Set-ActionProgress $A 'Downloading the Windows 11 Installation Assistant from Microsoft'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $FuAssistantUrl -OutFile $exe -UseBasicParsing -MaximumRedirection 5 -ErrorAction Stop
    $sig = Get-AuthenticodeSignature -LiteralPath $exe
    if ($sig.Status -ne 'Valid' -or [string]$sig.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
        return @{ state = 'failed'; detail = "Not started: the download isn't signed by Microsoft ($($sig.Status))" }
    }
    $logs = Join-Path $dir 'logs'
    $null = New-Item -ItemType Directory -Path $logs -Force
    $null = Start-Process -FilePath $exe -ArgumentList @('/QuietInstall', '/SkipEULA', '/Auto', 'Upgrade', '/NoRestartUI', '/CopyLogs', "`"$logs`"") -PassThru -ErrorAction Stop
    return @{ state = 'done'; detail = "Started the Windows 11 Installation Assistant (signed by Microsoft). It downloads and installs the newest Windows 11 in the background, usually in an hour or two, then restarts the computer by itself" }
}

function Test-FuIsoFits([string]$Drive, $R) {
    # '' when the mounted ISO can upgrade this PC keeping apps and files, otherwise why not: its languages (sources\lang.ini)
    # must include this PC's install language, and it must have an image of this PC's architecture and edition
    $lcid = ''; try { $lcid = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\Language' -ErrorAction Stop).InstallLanguage } catch { }
    $mine = ''; try { if ($lcid) { $mine = ([Globalization.CultureInfo]::GetCultureInfo([Convert]::ToInt32($lcid, 16))).Name } } catch { }
    $ini = Join-Path $Drive 'sources\lang.ini'
    if ($mine -and (Test-Path -LiteralPath $ini)) {
        $sect = [regex]::Match((Get-Content -LiteralPath $ini -Raw), '(?is)\[Available UI Languages\](.*?)(\r?\n\s*\[|$)').Groups[1].Value   # not [Fallback Languages]
        $langs = @([regex]::Matches($sect, '(?im)^\s*([a-z]{2,3}-[a-z0-9-]+)\s*=') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
        if ($langs.Count -and -not ($langs | Where-Object { $_ -ieq $mine })) { return "the ISO is $($langs -join ', '), but this PC's Windows is $mine. Setup can only keep apps and files with an ISO in the same language" }
    }
    $wim = @('install.wim', 'install.esd') | ForEach-Object { Join-Path $Drive "sources\$_" } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $wim) { return "the ISO has no Windows image (sources\install.wim or install.esd)" }
    if (-not (Get-Command Get-WindowsImage -ErrorAction SilentlyContinue)) { return '' }   # left to setup's own scan
    $arch = $(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 12 } else { 9 })
    $eds = @(); $read = 0
    foreach ($img in @(Get-WindowsImage -ImagePath $wim -ErrorAction SilentlyContinue | Select-Object -First 20)) {
        try { $d = Get-WindowsImage -ImagePath $wim -Index $img.ImageIndex -ErrorAction Stop } catch { continue }
        $read++
        if ([int]$d.Architecture -ne $arch) { continue }
        $eds += [string]$d.EditionId
    }
    if (-not $read) { return '' }   # its images couldn't be read here: left to setup's own scan
    if (-not $eds.Count) { return "the ISO has no $(if ($arch -eq 12) { 'ARM64' } else { '64-bit' }) Windows image for this PC" }
    if ($R.edition -and -not ($eds | Where-Object { $_ -ieq $R.edition })) { return "the ISO has $(($eds | Select-Object -Unique) -join ', '), but not this PC's edition ($($R.edition))" }
    return ''
}

# Upgrade from your ISO (2.1.25, owner 28 Dec: a 21H2 PC on an unsupported CPU, with no enablement package to take it on;
# "the registry key has worked reliably for the ones I've upgraded"). The ISO uploaded to Rollcall, fetched over its
# HTTPS and checked against the SHA-256 Rollcall signed; MoSetup's AllowUpgradesWithUnsupportedTPMOrCPU set, as
# Microsoft documents for upgrading a PC that doesn't meet the requirements; Windows setup from the ISO, signed by
# Microsoft, run as an upgrade that keeps apps and files. Setup restarts the PC itself when it's ready.
function Invoke-ActFeatureIso($A) {
    $R = Get-FeatureUpdateReport
    if (-not $R) { return @{ state = 'failed'; detail = 'Not done: upgrading from an ISO is for Windows 10 and 11 PCs, not servers' } }
    $sha = [string]$A.sha256; $size = [int64]$A.size
    if ($sha -notmatch '^[0-9A-F]{64}$' -or $size -le 0) { return @{ state = 'failed'; detail = 'Not started: no ISO named' } }
    if ($A.mode -eq 'idle') {
        $n = Get-InUseSessions
        if ($n) { return @{ state = 'waiting'; detail = "Waiting for nobody to be signed in ($n signed in)" } }
    }
    $dir = Join-Path $DataPath 'featureupdate'
    $null = New-Item -ItemType Directory -Path $dir -Force
    $iso = Join-Path $dir 'windows.iso'
    $have = $(if (Test-Path -LiteralPath $iso) { (Get-Item -LiteralPath $iso).Length } else { 0 })
    $needGb = [math]::Ceiling(($size - $have) / 1GB) + 20
    if ($R.free_gb -ne $null -and $R.free_gb -lt $needGb) { return @{ state = 'failed'; detail = "Not started: only $($R.free_gb) GB free on $($env:SystemDrive); the ISO and the upgrade need about $needGb GB" } }
    if ($have -gt $size) { Remove-Item -LiteralPath $iso -Force -ErrorAction SilentlyContinue; $have = 0 }
    if ($have -lt $size) {
        Set-ActionProgress $A "Downloading the Windows ISO from Rollcall ($([math]::Round($size / 1GB, 1)) GB)"
        $why = Get-RollcallIso $iso
        if ($why) { return @{ state = 'failed'; detail = "Couldn't get the ISO from Rollcall: $why (run it again to carry on)" } }
    }
    Set-ActionProgress $A 'Checking the ISO'
    if ((Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash -ne $sha) {
        Remove-Item -LiteralPath $iso -Force -ErrorAction SilentlyContinue
        return @{ state = 'failed'; detail = "Not started: the download isn't the ISO uploaded to Rollcall (SHA-256 differs)" }
    }
    $img = Get-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue
    if (-not $img -or -not $img.Attached) { $img = Mount-DiskImage -ImagePath $iso -StorageType ISO -PassThru -ErrorAction Stop }
    $letter = ($img | Get-Volume | Select-Object -First 1).DriveLetter
    $release = { $null = Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue }.GetNewClosure()
    if (-not $letter -or -not (Test-Path -LiteralPath "$($letter):\setup.exe")) {
        & $release
        return @{ state = 'failed'; detail = 'Not started: the ISO has no setup.exe (is it a Windows installation ISO?)' }
    }
    return Invoke-FuSetup $A $R "$($letter):" $release 'the ISO'
}

function Find-FuDisc {
    # A Windows installation disc in a DVD drive (2.1.28, owner 28 Dec: "mount the ISO via the Virtual Optical drive"):
    # the first CD/DVD drive with setup.exe and sources\install.wim or .esd. Returns its root (e.g. 'D:') or $null.
    foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' -ErrorAction SilentlyContinue)) {
        $root = [string]$d.DeviceID
        if (-not $root) { continue }
        if ((Test-Path -LiteralPath "$root\setup.exe") -and ((Test-Path -LiteralPath "$root\sources\install.wim") -or (Test-Path -LiteralPath "$root\sources\install.esd"))) { return $root }
    }
    return $null
}

function Invoke-ActFeatureDisc($A) {
    $R = Get-FeatureUpdateReport
    if (-not $R) { return @{ state = 'failed'; detail = 'Not done: upgrading from a disc is for Windows 10 and 11 PCs, not servers' } }
    if ($A.mode -eq 'idle') {
        $n = Get-InUseSessions
        if ($n) { return @{ state = 'waiting'; detail = "Waiting for nobody to be signed in ($n signed in)" } }
    }
    $root = Find-FuDisc
    if (-not $root) { return @{ state = 'failed'; detail = "Not started: there's no Windows installation disc or ISO in its DVD drive (for a virtual machine, insert the ISO in its DVD drive in the host's settings)" } }
    if ($R.free_gb -ne $null -and $R.free_gb -lt 20) { return @{ state = 'failed'; detail = "Not started: only $($R.free_gb) GB free on $($env:SystemDrive); the upgrade needs about 20 GB" } }
    return Invoke-FuSetup $A $R $root {} "the disc in $root"
}

function Invoke-FuSetup($A, $R, [string]$Root, [scriptblock]$Release, [string]$From) {
    # Windows setup from $Root (a mounted ISO, or a disc): Microsoft's signature, the language, edition and architecture
    # checked, setup's own compatibility scan waited for, then an upgrade that keeps apps and files. $Release: what
    # to do (dismount) if it stops before setup starts.
    $setup = "$Root\setup.exe"
    $null = New-Item -Path 'HKLM:\SYSTEM\Setup\MoSetup' -Force
    $null = New-ItemProperty -Path 'HKLM:\SYSTEM\Setup\MoSetup' -Name 'AllowUpgradesWithUnsupportedTPMOrCPU' -PropertyType DWord -Value 1 -Force
    $sig = Get-AuthenticodeSignature -LiteralPath $setup
    if ($sig.Status -ne 'Valid' -or [string]$sig.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        & $Release
        return @{ state = 'failed'; detail = "Not started: setup.exe on $From isn't signed by Microsoft ($($sig.Status))" }
    }
    $ver = ''; try { $ver = [string](Get-Item -LiteralPath $setup).VersionInfo.ProductVersion } catch { }
    # It must be able to keep apps and files (owner, 28 Dec: "if the wrong language ISO is uploaded..."). /auto upgrade
    # never falls back to a clean install, but it would only fail later, unseen; so the ISO is checked first: its
    # language, architecture and edition against this PC's, then setup's own compatibility scan, waited for.
    $why = Test-FuIsoFits $Root $R
    if ($why) {
        & $Release
        return @{ state = 'failed'; detail = "Not started, nothing changed: $why" }
    }
    Set-ActionProgress $A 'Windows setup is checking it can upgrade, keeping apps and files (5 to 15 minutes)'
    $scan = Start-Process -FilePath $setup -ArgumentList @('/auto', 'upgrade', '/quiet', '/eula', 'accept', '/dynamicupdate', 'disable', '/compat', 'scanonly') -Wait -PassThru -ErrorAction Stop
    $code = '{0:X8}' -f [int]$scan.ExitCode
    if ($code -ne 'C1900210') {
        & $Release
        $what = switch ($code) {
            'C1900204' { "setup can't keep apps and files with this ISO (its edition, language or architecture doesn't match this PC's)" }
            'C1900208' { 'an app or driver on this PC blocks the upgrade' }
            'C1900200' { "this PC doesn't meet the requirements, and setup didn't accept the override" }
            'C1900201' { "this PC doesn't meet the requirements" }
            'C190020E' { 'there isn''t enough free space' }
            default { 'setup''s compatibility scan didn''t pass' }
        }
        return @{ state = 'failed'; detail = "Not started, nothing changed: $what (setup 0x$code; its logs are in C:\`$WINDOWS.~BT\Sources\Panther)" }
    }
    Set-ActionProgress $A 'Starting Windows setup'
    $null = Start-Process -FilePath $setup -ArgumentList @('/auto', 'upgrade', '/quiet', '/eula', 'accept', '/dynamicupdate', 'disable', '/compat', 'ignorewarning', '/showoobe', 'none', '/telemetry', 'disable') -PassThru -ErrorAction Stop
    return @{ state = 'done'; detail = "Windows setup$(if ($ver) { " $ver" }) started from $From, as an upgrade that keeps apps and files. It takes about an hour and restarts the computer by itself; setup's logs are in C:\`$WINDOWS.~BT\Sources\Panther" }
}

function Invoke-ActRestart($A, [switch]$Shutdown) {
    # -Shutdown (2.1.28): the same, turning the computer off instead. Rollcall only sends it after the admin has typed
    # back a code it gave them; it stays off until someone or Wake-on-LAN starts it.
    $sw = $(if ($Shutdown) { '/s' } else { '/r' })
    $verb = $(if ($Shutdown) { 'shut down' } else { 'restart' })
    $n = Get-InUseSessions
    if ($A.mode -eq 'idle') {
        if ($n) { return @{ state = 'waiting'; detail = "Waiting for nobody to be signed in ($n signed in)" } }
        $null = & shutdown.exe $sw /t 60 /d p:0:0 /c "$((Get-Culture).TextInfo.ToTitleCase($verb)) asked for by IT (Rollcall)" 2>&1
        if ($LASTEXITCODE -ne 0) { return @{ state = 'failed'; detail = "shutdown.exe exit code $LASTEXITCODE" } }
        return @{ state = 'done'; detail = $(if ($Shutdown) { 'Nobody was signed in: shutting down' } else { 'Nobody was signed in: restarting' }) }
    }
    $mins = [int]$A.warn
    $secs = [Math]::Max(60, $mins * 60)
    $when = (Get-Date).AddSeconds($secs).ToString('HH:mm')
    $sent = 0
    $who = $(if ($A.source -eq 'self') { "As asked for in Rollcall Self Service, this computer will $verb" } else { "IT will $verb this computer" })
    if ($n) { $sent = Send-ActionNotice "$who at $when$(if ($mins) { " (in $mins minutes)" } else { '' }).`r`n`r`nPlease save your work and close your programs before then." }
    $null = & shutdown.exe $sw /t $secs /d p:0:0 /c "$who at $when. Please save your work." 2>&1
    if ($LASTEXITCODE -ne 0) { return @{ state = 'failed'; detail = "shutdown.exe exit code $LASTEXITCODE" } }
    return @{ state = 'done'; detail = "$(if ($Shutdown) { 'Shutting down' } else { 'Restarting' }) at $when" + $(if ($n) { "; told $sent session(s)" } else { '; nobody was signed in' }) }
}

function Get-BrowserUpdater($B) {
    # The browser's own updater, as its scheduled task runs it
    $x86 = ${env:ProgramFiles(x86)}; if (-not $x86) { $x86 = $env:ProgramFiles }
    if ($B.process -eq 'chrome') {
        $new = @(Get-ChildItem -Path (Join-Path $x86 'Google\GoogleUpdater') -Filter updater.exe -Recurse -ErrorAction SilentlyContinue | Sort-Object { try { [version]$_.Directory.Name } catch { [version]'0.0' } } -Descending)
        if ($new.Count) { return @{ exe = $new[0].FullName; args = '--wake --system' } }
        $old = Join-Path $x86 'Google\Update\GoogleUpdate.exe'
        if (Test-Path -LiteralPath $old) { return @{ exe = $old; args = '/ua /installsource scheduler' } }
    } else {
        $e = Join-Path $x86 'Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe'
        if (Test-Path -LiteralPath $e) { return @{ exe = $e; args = '/ua /installsource scheduler' } }
    }
    return $null
}

function Invoke-BrowserOnDemand($B, [switch]$CheckOnly) {
    # What Chrome's and Edge's About page does (1.0.88): ask the updater itself, through its own COM interface, to
    # check now and install what it finds. Running the updater's program only wakes it, and it skips the check if
    # it checked recently (owner, 11 Dec: "Already up to date" with a newer Chrome out). Returns @{ state; version;
    # error }: state is none (no update), installed, error, or check (with -CheckOnly: what it found).
    $progId = if ($B.process -eq 'chrome') { 'GoogleUpdate.Update3WebMachine' } else { 'MicrosoftEdgeUpdate.Update3WebMachine' }
    $server = New-Object -ComObject $progId
    $bundle = $server.createAppBundleWeb()
    $bundle.initialize()
    $null = $bundle.createInstalledApp($B.app)
    $app = $bundle.appWeb(0)
    $wait = {
        param([int[]]$Until, [int]$Seconds)
        $end = (Get-Date).AddSeconds($Seconds)
        do {
            Start-Sleep -Milliseconds 1500
            $st = $app.currentState
            $v = [int]$st.stateValue
        } while ($Until -notcontains $v -and (Get-Date) -lt $end)
        return $st
    }
    $bundle.checkForUpdate()
    $st = & $wait @(4, 16, 17) 180   # update available, no update, error
    $v = [int]$st.stateValue
    $avail = ''; try { $avail = [string]$st.availableVersion } catch { }
    if ($CheckOnly) { return @{ state = 'check'; value = $v; version = $avail } }
    if ($v -eq 16) { return @{ state = 'none' } }
    if ($v -ne 4) {
        $code = ''; try { $code = '0x{0:X8}' -f [uint32]$st.errorCode } catch { }
        return @{ state = 'error'; error = $(if ($v -eq 17) { "its updater said no ($code)" } else { "its updater didn't answer in 3 minutes" }) }
    }
    $bundle.install()
    $st = & $wait @(14, 16, 17) 1200  # install complete, no update, error
    $v = [int]$st.stateValue
    if ($v -eq 14) { return @{ state = 'installed'; version = $avail } }
    $code = ''; try { $code = '0x{0:X8}' -f [uint32]$st.errorCode } catch { }
    return @{ state = 'error'; error = $(if ($v -eq 17) { "the update failed ($code)" } else { "the update didn't finish in 20 minutes" }) }
}

function Get-BrowserOwners([string]$Process) {
    # Who has the browser open: user names (DOMAIN\user), one each
    $who = @()
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='$Process.exe'" -ErrorAction SilentlyContinue)) {
        try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $who += "$($o.Domain)\$($o.User)" } } catch { }
    }
    return @($who | Select-Object -Unique)
}

function Invoke-AsSignedInUser([string]$User, [string]$Exe, [string]$Arguments) {
    # Run something in a signed-in user's own session (to close the browser the way they would, and open it again)
    $name = 'Rollcall user step ' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $p = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive
    $act = New-ScheduledTaskAction -Execute $Exe -Argument $Arguments
    $null = Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $act -Principal $p -Force -ErrorAction Stop
    try { Start-ScheduledTask -TaskName $name -ErrorAction Stop; Start-Sleep -Seconds 5 } finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue }
}

function Complete-BrowserSwitch($B, [string]$Exe) {
    # With the browser closed: put the downloaded version in place, as the browser itself would at its next start
    $cmdline = $null
    foreach ($root in 'HKLM:\SOFTWARE\WOW6432Node', 'HKLM:\SOFTWARE') {
        foreach ($vendor in 'Google\Update', 'Microsoft\EdgeUpdate') {
            $v = Get-BrowserRegValue "$root\$vendor\Clients\$($B.app)" 'cmd'
            if ($v) { $cmdline = [string]$v; break }
        }
        if ($cmdline) { break }
    }
    # Not through cmd.exe (1.0.95, security review F-05): the command's program must be the browser maker's own, signed,
    # in Program Files; it's run with its arguments as they are, and nothing else on the line runs
    $run = $null
    if ($cmdline -and $cmdline -match '^\s*"([^"]+\.exe)"\s*(.*)$') {
        $exe = $Matches[1]; $rest = $Matches[2]
        $publisher = 'Google'; if ($B.process -ne 'chrome') { $publisher = 'Microsoft' }
        if ((Test-ProgramFilesPath $exe) -and (Test-SignedBy $exe $publisher)) { $run = @{ exe = $exe; args = $rest } }
        else { Write-AgentLog "WARN The browser's switch-over command isn't its maker's own signed program in Program Files; not run" }
    }
    if ($run) { $null = Start-Process -FilePath $run.exe -ArgumentList $run.args -Wait -PassThru -WindowStyle Hidden }
    else { $u = Get-BrowserUpdater $B; if ($u) { $null = Start-Process -FilePath $u.exe -ArgumentList $u.args -Wait -PassThru -WindowStyle Hidden } }
    Start-Sleep -Seconds 10
    $dir = Split-Path -Parent $Exe
    return -not (Test-Path -LiteralPath (Join-Path $dir $B.staged))
}

function Invoke-ActBrowserUpdate($A, [string]$Name) {
    $b = $BrowserList | Where-Object { $_.name -eq $Name } | Select-Object -First 1
    $short = ($Name -split ' ')[-1]
    $exe = Get-BrowserFile $b.exe
    if (-not $exe) { return @{ state = 'failed'; detail = "$Name isn't installed here" } }
    $appPol = Get-BrowserRegValue $b.policy ('Update' + $b.app); $defPol = Get-BrowserRegValue $b.policy 'UpdateDefault'
    $pol = if ($null -ne $appPol) { [int]$appPol } elseif ($null -ne $defPol) { [int]$defPol } else { 1 }
    if ($pol -eq 0) { return @{ state = 'failed'; detail = "$short's updates are turned off by policy here: install the update from Software Center (or turn them back on)" } }
    $verOf = { param($p) try { [string](Get-Item -LiteralPath $p).VersionInfo.ProductVersion } catch { '' } }
    $before = & $verOf $exe
    $dir = Split-Path -Parent $exe
    $staged = Join-Path $dir $b.staged
    $open = { [bool](@(Get-Process -Name $b.process -ErrorAction SilentlyContinue).Count) }
    if ($A.mode -eq 'idle' -and (& $open)) { return @{ state = 'waiting'; detail = "Waiting for $short to be closed (it's at $before)" } }
    $asked = $null
    if (-not (Test-Path -LiteralPath $staged)) {
        Set-ActionProgress $A "Asking $short's updater to check now (it's at $before)"
        try { $asked = Invoke-BrowserOnDemand $b } catch { Write-AgentLog "WARN $short's updater couldn't be asked directly ($($_.Exception.Message)); waking it instead" }
        if ($asked -and $asked.state -eq 'error') { return @{ state = 'failed'; detail = "$short is at $before; $($asked.error)" } }
    }
    if (-not $asked -and -not (Test-Path -LiteralPath $staged)) {
        $u = Get-BrowserUpdater $b
        if (-not $u) { return @{ state = 'failed'; detail = "$short's updater isn't here" } }
        $proc = Start-Process -FilePath $u.exe -ArgumentList $u.args -PassThru -WindowStyle Hidden
        $end = (Get-Date).AddMinutes(15)
        while ((Get-Date) -lt $end) {
            Start-Sleep -Seconds 15
            if ((Test-Path -LiteralPath $staged) -or ((& $verOf $exe) -ne $before)) { break }
            if ($proc.HasExited -and (Get-Date) -gt $end.AddMinutes(-12)) { break }
        }
    }
    $now = & $verOf $exe
    if (-not (Test-Path -LiteralPath $staged)) {
        if ($now -ne $before) { return @{ state = 'done'; detail = "Updated from $before to $now" } }
        if ($asked -and $asked.state -eq 'none') { return @{ state = 'done'; detail = "Already up to date ($now): its updater checked just now" } }
        return @{ state = 'done'; detail = "Its updater found nothing newer than $now" }
    }
    $next = & $verOf $staged; if (-not $next) { $next = 'a newer version' }
    if (-not (& $open)) {
        if (Complete-BrowserSwitch $b $exe) { return @{ state = 'done'; detail = "Updated from $before to $(& $verOf $exe)" } }
        return @{ state = 'done'; detail = "$next is downloaded; it starts the next time $short is opened" }
    }
    if ($A.mode -eq 'later') { return @{ state = 'done'; detail = "$next is downloaded; it starts the next time $short is closed and opened (it's open now)" } }
    if ($A.mode -eq 'idle') { return @{ state = 'waiting'; detail = "$next is downloaded; waiting for $short to be closed" } }
    # warn: tell them, wait, close it the way they would, switch over and open it again with their tabs
    $mins = [int]$A.warn
    $owners = @(Get-BrowserOwners $b.process)
    $sent = Send-ActionNotice ("IT will close $Name $(if ($mins) { "in $mins minutes" } else { 'in a minute' }) to finish an update. It will open again with your tabs.`r`n`r`n" +
        "Please finish anything you're typing in it before then.")
    Set-ActionProgress $A "$next is downloaded; told $sent session(s), closing $short at $((Get-Date).AddMinutes([Math]::Max(1, $mins)).ToString('HH:mm'))"
    Start-Sleep -Seconds ([Math]::Max(60, $mins * 60))
    foreach ($u in $owners) { try { Invoke-AsSignedInUser $u "$env:SystemRoot\System32\taskkill.exe" "/IM $($b.process).exe" } catch { Write-AgentLog "WARN Couldn't close $short for $u : $($_.Exception.Message)" } }
    $end = (Get-Date).AddSeconds(30)
    while ((& $open) -and (Get-Date) -lt $end) { Start-Sleep -Seconds 3 }
    if (& $open) { Get-Process -Name $b.process -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3 }
    $switched = Complete-BrowserSwitch $b $exe
    foreach ($u in $owners) { try { Invoke-AsSignedInUser $u $exe '--restore-last-session' } catch { Write-AgentLog "WARN Couldn't open $short again for $u : $($_.Exception.Message)" } }
    if ($switched) { return @{ state = 'done'; detail = "Updated from $before to $(& $verOf $exe); reopened for $($owners.Count) user(s)" } }
    return @{ state = 'failed'; detail = "$short was closed but $next didn't go in; it will at its next start" }
}

# A new folder for files run or read as SYSTEM, inside the agent's own folder (SYSTEM and Administrators only), never
# the shared Windows Temp folder, where any user can add files (review S2/S5). Old ones (over a day) are tidied away.
function New-AgentTempDir {
    $base = Join-Path $DataPath 'tmp'
    if (-not (Test-Path -LiteralPath $base)) { $null = New-Item -ItemType Directory -Path $base -Force }
    foreach ($o in @(Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -lt (Get-Date).ToUniversalTime().AddDays(-1) })) { Remove-TreeSafe $o.FullName }
    $d = Join-Path $base ([guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $d
    return $d
}

function Get-RollcallPackage([string]$Path, [string]$Dest) {
    # One of your own installers or its transform, from Rollcall itself (2.1.15): only over Rollcall's HTTPS (pinned to
    # its key, or your own certificate checked as usual), with this agent's token. Rollcall sends it only while this
    # device has a step for it; the caller checks its SHA-256. Returns '' or why not.
    if ($Path -notmatch '^p[0-9a-f]{10}/(installer|transform)$') { return 'not an installer Rollcall keeps' }
    $st = Read-State
    if (-not $st.token) { return 'this agent has no token' }
    $script:PushedServers = @($st.servers | Where-Object { $_ -match '^https?://[^\s,;]+$' })
    $script:PreferredServer = [string]$st.last_server
    if (-not $script:TlsPinNow -and $st.tls -and -not $st.tls.off -and $st.tls.pin -and $st.tls.port -gt 0) { $script:TlsPinNow = [string]$st.tls.pin; $script:TlsPortNow = [int]$st.tls.port }
    $last = 'no address of Rollcall over HTTPS'
    foreach ($base in @(Get-ServerList | Where-Object { $_ -like 'https://*' })) {
        $uri = "$base/agent/package/$Path"
        try {
            if (Test-PinnedUrl $uri) {
                $r = Invoke-PinnedRequest $uri 'GET' $null ([string]$st.token) 900
                if ($r.status -ne 200) { $last = "HTTP $($r.status)"; continue }
                [IO.File]::WriteAllBytes($Dest, $r.bytes)
            } else {
                if ($IgnoreCertificate) { $last = 'only with a certificate that checks out'; continue }
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest -Uri $uri -Headers @{ Authorization = "Bearer $([string]$st.token)" } -OutFile $Dest -UseBasicParsing -TimeoutSec 900
            }
            return ''
        } catch { $last = Limit-Text $_.Exception.Message 120 }
    }
    return $last
}

function Test-SameVersion([string]$Have, [string]$Want) {
    # 13.0.1.1009 is 13.0.1.1009.0; a listing can also leave off the build (13.0.1 for 13.0.1.1009)
    $n = { param($v) ((([string]$v).Trim() -replace '^[vV]', '') -replace '(\.0+)+$', '') }
    $h = & $n $Have; $w = & $n $Want
    if (-not $h -or -not $w) { return $false }
    return ($h -eq $w -or $w.StartsWith("$h.") -or $h.StartsWith("$w."))
}

function Test-AppNowAt([string]$Name, [string]$Version) {
    # Whether Windows lists a program of this name (for the whole computer) at this version, once its installer is done
    if (-not $Name -or -not $Version) { return $false }
    Start-Sleep -Seconds 5
    try {
        $want = $Name.ToLower()
        foreach ($a in @(Get-InstalledApps)) {
            if ($a.scope -ne 'machine' -or $a.gone) { continue }
            $have = ([string]$a.name).ToLower()
            if ($have.Length -lt 4 -or -not ($have.Contains($want) -or $want.Contains($have))) { continue }
            if (Test-SameVersion ([string]$a.version) $Version) { return $true }
        }
    } catch { }
    return $false
}

function Invoke-ActAppUpdate($A) {
    # An app's newer version from its publisher (1.0.98, owner 15 Dec): the installer Rollcall named and signed, only
    # over https, only if its SHA-256 matches, run silently as SYSTEM. idle: once the app isn't open; warn: tell
    # whoever is signed in, wait, close it; now: straight away.
    $name = Limit-Text ([string]$A.app) 60
    $own = [string]$A.action -eq 'pkg_install'
    if ($own) { if ([string]$A.url -notmatch '^rollcall:p[0-9a-f]{10}$') { return @{ state = 'failed'; detail = 'Not one of your installers on Rollcall' } } }
    elseif ([string]$A.url -notmatch '^https://[^\s"]+$') { return @{ state = 'failed'; detail = 'Not an https download' } }
    if ([string]$A.mst -and [string]$A.mst -notmatch '^[0-9A-F]{64}$') { return @{ state = 'failed'; detail = "Its transform has no SHA-256 to check it against" } }
    # Install options (2.1.15): NAME=value pairs only, as Rollcall checked them; nothing else reaches the command line
    $props = @(([string]$A.props) -split ' ' | Where-Object { $_ })
    foreach ($pp in $props) {
        if ($pp -cnotmatch '^[A-Z][A-Z0-9_.]{0,63}=[A-Za-z0-9._:/@#{}+,\\-]{0,256}$') { return @{ state = 'failed'; detail = 'Its install options have something other than NAME=value pairs' } }
        if (@('TRANSFORMS', 'PATCH') -contains ($pp -split '=', 2)[0]) { return @{ state = 'failed'; detail = 'TRANSFORMS and PATCH aren''t taken as install options' } }
    }
    if ([string]$A.sha256 -notmatch '^[0-9a-fA-F]{64}$') { return @{ state = 'failed'; detail = 'No SHA-256 to check it against' } }
    if (@('msi', 'wix', 'nullsoft', 'inno', 'exe', 'burn') -notcontains [string]$A.itype) { return @{ state = 'failed'; detail = "Not an installer type this agent runs ($([string]$A.itype))" } }
    if ([string]$A.args -notmatch '^[A-Za-z0-9 /\-_=:.]*$') { return @{ state = 'failed'; detail = 'Its install options have characters this agent won''t pass on' } }
    $proc = [string]$A.proc -replace '\.exe$', ''
    $open = { $proc -and @(Get-Process -Name $proc -ErrorAction SilentlyContinue).Count -gt 0 }
    if ($A.mode -eq 'idle' -and (& $open)) { return @{ state = 'waiting'; detail = "Waiting for $name to be closed" } }
    if ($A.mode -eq 'warn' -and (& $open)) {
        $mins = [int]$A.warn
        $sent = Send-ActionNotice ("IT will close $name $(if ($mins) { "in $mins minutes" } else { 'in a minute' }) to update it.`r`n`r`nPlease save anything open in it before then.")
        Set-ActionProgress $A "Told $sent session(s); closing $name at $((Get-Date).AddMinutes([Math]::Max(1, $mins)).ToString('HH:mm'))"
        Start-Sleep -Seconds ([Math]::Max(60, $mins * 60))
        Get-Process -Name $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
    }
    $ext = $(if (@('msi', 'wix') -contains [string]$A.itype) { '.msi' } else { '.exe' })
    $tmpDir = New-AgentTempDir   # nobody but SYSTEM and Administrators can change it between the check and the run
    $file = Join-Path $tmpDir ("setup$ext")
    Set-ActionProgress $A "Downloading $name $([string]$A.version)"
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        if ($own) {
            $why = Get-RollcallPackage (([string]$A.url).Substring(9) + '/installer') $file
            if ($why) { return @{ state = 'failed'; detail = "Couldn't fetch it from Rollcall: $why" } }
        } else { (New-Object Net.WebClient).DownloadFile([string]$A.url, $file) }
        $got = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        if ($got -ne ([string]$A.sha256).ToUpper()) { return @{ state = 'failed'; detail = "The download didn't match its SHA-256, so it wasn't run" } }
        $mstFile = $null
        if ([string]$A.mst) {
            $mstFile = Join-Path $tmpDir 'settings.mst'
            $why = Get-RollcallPackage (([string]$A.url).Substring(9) + '/transform') $mstFile
            if ($why) { return @{ state = 'failed'; detail = "Couldn't fetch its transform from Rollcall: $why" } }
            if ((Get-FileHash -LiteralPath $mstFile -Algorithm SHA256).Hash -ne [string]$A.mst) { return @{ state = 'failed'; detail = "Its transform didn't match its SHA-256, so it wasn't run" } }
        }
        $extra = $(if ($props.Count) { ' ' + ($props -join ' ') } else { '' })
        Set-ActionProgress $A "Installing $name $([string]$A.version)"
        if ($ext -eq '.msi') {
            $mstArg = $(if ($mstFile) { " TRANSFORMS=`"$mstFile`"" } else { '' })
            $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/i `"$file`"$mstArg$extra /qn /norestart" -PassThru -WindowStyle Hidden
        }
        else { $p = Start-Process -FilePath $file -ArgumentList (([string]$A.args) + $extra) -PassThru -WindowStyle Hidden }
        if (-not $p.WaitForExit(3600000)) { try { $p.Kill() } catch { }; return @{ state = 'failed'; detail = "The installer didn't finish within an hour" } }
        $code = $p.ExitCode
        if ($code -eq 0) { return @{ state = 'done'; detail = "Installed $name $([string]$A.version)" } }
        if ($code -eq 3010 -or $code -eq 1641) { return @{ state = 'done'; detail = "Installed $name $([string]$A.version); it needs a restart to finish" } }
        # An installer with codes of its own (2.1.40, owner 30 Dec: Veeam Agent updated, but "ended with code 1000",
        # which is Veeam's code for success): what Windows now lists decides, not the code
        if (Test-AppNowAt $name ([string]$A.version)) { return @{ state = 'done'; detail = "Installed $name $([string]$A.version) (its installer ended with code $code, its own way of saying so)" } }
        return @{ state = 'failed'; detail = "The installer ended with code $code" }
    } finally { Remove-TreeSafe $tmpDir }
}

# Uninstalling one program from Rollcall (2.1.12; owner 25 Dec: "both 32 and 64 bit versions of VLC"). Rollcall names
# only the entry: its Uninstall key, 64- or 32-bit, and the name and version it listed. How to remove it comes from
# this computer's own registry (only administrators can change HKLM): Windows Installer for an MSI, else the
# program's own quiet uninstall command, else NSIS's /S or Inno Setup's /VERYSILENT where the uninstaller is one of
# those. Anything else isn't run, as it would sit waiting for someone to click. Done when the entry has gone.
function Get-UninstallKeyPath($A) {
    $code = [string]$A.code
    if (-not $code -or $code -match '[\\/*?\r\n]') { return $null }
    $base = $(if ([string]$A.arch -eq 'x86' -and [Environment]::Is64BitOperatingSystem) { 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' }
        else { 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' })
    $p = Join-Path $base $code
    if (Test-Path -LiteralPath $p) { return $p }
    return $null
}

function Split-CommandLine([string]$Line) {
    # "C:\path\x.exe" /a /b  or  C:\path\x.exe /a: returns the program and the rest
    $Line = [Environment]::ExpandEnvironmentVariables($Line.Trim())
    if ($Line -match '^"([^"]+)"\s*(.*)$') { return @($Matches[1], $Matches[2].Trim()) }
    if ($Line -match '^(.+?\.exe)(\s+.*)?$') { return @($Matches[1], ([string]$Matches[2]).Trim()) }
    return $null
}

function Test-NsisUninstaller([string]$Exe) {
    # NSIS writes "Nullsoft" into the programs it builds
    try {
        $fs = [IO.File]::OpenRead($Exe)
        try {
            $buf = New-Object byte[] ([Math]::Min(4MB, $fs.Length)); $n = $fs.Read($buf, 0, $buf.Length)
            return ([Text.Encoding]::ASCII.GetString($buf, 0, $n)).Contains('Nullsoft')
        } finally { $fs.Dispose() }
    } catch { return $false }
}

function Get-UninstallCommand($K, [string]$Code) {
    $u = ([string]$K.UninstallString).Trim(); $q = ([string]$K.QuietUninstallString).Trim()
    if ($Code -match '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$' -and ($K.WindowsInstaller -eq 1 -or $u -match 'msiexec')) {
        return @{ file = "$env:SystemRoot\System32\msiexec.exe"; args = "/x $Code /qn /norestart"; how = 'Windows Installer' }
    }
    if ($q) { $p = Split-CommandLine $q; if ($p) { return @{ file = $p[0]; args = $p[1]; how = 'its quiet uninstall' } } }
    if ($u) {
        $p = Split-CommandLine $u
        if ($p -and (Test-Path -LiteralPath $p[0] -PathType Leaf)) {
            if ((Split-Path -Leaf $p[0]) -match '^unins\d{3}\.exe$') { return @{ file = $p[0]; args = ("$($p[1]) /VERYSILENT /SUPPRESSMSGBOXES /NORESTART").Trim(); how = 'Inno Setup' } }
            if (Test-NsisUninstaller $p[0]) { return @{ file = $p[0]; args = ("$($p[1]) /S").Trim(); how = 'NSIS' } }
        }
    }
    return $null
}

function Invoke-ActAppUninstall($A) {
    $name = Limit-Text ([string]$A.app) 80
    $path = Get-UninstallKeyPath $A
    if (-not $path) { return @{ state = 'done'; detail = "$name isn't installed any more" } }
    $k = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
    if (([string]$k.DisplayName).Trim() -ne [string]$A.app) { return @{ state = 'failed'; detail = "That entry is now $(Limit-Text ([string]$k.DisplayName) 80), not $name, so nothing was removed" } }
    if (([string]$k.DisplayVersion).Trim() -ne [string]$A.version) { return @{ state = 'failed'; detail = "$name is now version $(Limit-Text ([string]$k.DisplayVersion) 40), not $([string]$A.version): nothing was removed. Refresh its software list and try again" } }
    $cmd = Get-UninstallCommand $k ([string]$A.code)
    if (-not $cmd) { return @{ state = 'failed'; detail = "$name doesn't say how to uninstall it without someone clicking through it, so it wasn't started" } }
    # The program itself, from its icon: closed first (idle waits for that; warn tells whoever is signed in)
    $exe = (([string]$k.DisplayIcon).Trim().Trim('"') -replace '"?,\s*-?\d+$', '').Trim('"')
    $proc = $(if ($exe -match '\\([^\\]+)\.exe$') { $Matches[1] } else { '' })
    $open = { $proc -and @(Get-Process -Name $proc -ErrorAction SilentlyContinue).Count -gt 0 }
    if ($A.mode -eq 'idle' -and (& $open)) { return @{ state = 'waiting'; detail = "Waiting for $name to be closed" } }
    if ($A.mode -eq 'warn' -and (& $open)) {
        $mins = [int]$A.warn
        $sent = Send-ActionNotice ("IT will close $name $(if ($mins) { "in $mins minutes" } else { 'in a minute' }) to remove it.`r`n`r`nPlease save anything open in it before then.")
        Set-ActionProgress $A "Told $sent session(s); closing $name at $((Get-Date).AddMinutes([Math]::Max(1, $mins)).ToString('HH:mm'))"
        Start-Sleep -Seconds ([Math]::Max(60, $mins * 60))
    }
    if ($proc) { Get-Process -Name $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
    Set-ActionProgress $A "Uninstalling $name $([string]$A.version) ($($cmd.how))"
    $p = Start-Process -FilePath $cmd.file -ArgumentList $cmd.args -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(1800000)) { try { $p.Kill() } catch { }; return @{ state = 'failed'; detail = "The uninstaller didn't finish within half an hour" } }
    $code = $p.ExitCode
    # NSIS copies its uninstaller elsewhere and returns at once: done once the entry has gone (up to 3 minutes)
    for ($i = 0; $i -lt 90 -and (Test-Path -LiteralPath $path); $i++) { Start-Sleep -Seconds 2 }
    if (-not (Test-Path -LiteralPath $path)) {
        $more = $(if ($code -eq 3010 -or $code -eq 1641) { '; it needs a restart to finish' } else { '' })
        return @{ state = 'done'; detail = "Uninstalled $name $([string]$A.version)$more" }
    }
    return @{ state = 'failed'; detail = "$name is still listed after its uninstaller finished (code $code)" }
}

# Updating a WordPress plugin, theme or WordPress itself (2.1.13; owner 26 Dec). Rollcall checked the release against
# wordpress.org's checksums and signed the zip's SHA-256; the agent checks the download against it, unpacks it beside
# the old folder (so the new files get the site's own permissions), puts the site into maintenance mode for the swap,
# then loads the site's home page here: if it now errors, the old files go back. wp-config.php and the database are
# never opened (WordPress asks the next admin to update its database if a new version needs it). The old files are
# kept in the agent's own folder for a day, never left in the site's folders where the web could reach them.
function Get-WpItemVersion([string]$Dir, [string]$Kind, [string]$Slug) {
    if ($Kind -eq 'core') {
        $t = Read-FileHead (Join-Path $Dir 'wp-includes\version.php') 16384
        if ($t -match "\`$wp_version\s*=\s*'([^']+)'") { return $Matches[1] }
        return ''
    }
    if ($Kind -eq 'theme') { return Get-WpHeader (Read-FileHead (Join-Path $Dir "wp-content\themes\$Slug\style.css")) 'Version' }
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $Dir "wp-content\plugins\$Slug") -Filter '*.php' -File -ErrorAction SilentlyContinue | Select-Object -First 40)) {
        $h = Read-FileHead $f.FullName
        if (Get-WpHeader $h 'Plugin Name') { return Get-WpHeader $h 'Version' }
    }
    return ''
}

function Get-WpKnownSites {
    # The WordPress sites the agent last found, read from its saved state (the actions run in their own process)
    try {
        $raw = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
        return @(([string]$raw.wp_cache | ConvertFrom-Json) | Where-Object { $_ })
    } catch { return @() }
}

function Get-WpSiteUrl([string]$Dir) {
    # The site's address on this server, from IIS: its first http binding (else https), asked on 127.0.0.1 with the
    # binding's host name
    $site = $null; $path = '/'
    foreach ($w in @(Get-WpKnownSites)) {
        if ([string]$w.dir -eq $Dir) { $site = [string]$w.site; $path = [string]$w.path }
    }
    if (-not $site) { return $null }
    $xml = Invoke-AppCmd @('list', 'site', $site, '/xml')
    if (-not $xml) { return $null }
    $b = [string](([xml]$xml).appcmd.SITE | Select-Object -First 1).bindings
    $all = @($b -split ',' | ForEach-Object { if ($_ -match '^(https?)/([^:]*):(\d+):(.*)$') { [pscustomobject]@{ proto = $Matches[1]; port = $Matches[3]; host = $Matches[4] } } })
    $pick = @($all | Where-Object { $_.proto -eq 'http' }) + @($all | Where-Object { $_.proto -eq 'https' }) | Select-Object -First 1
    if (-not $pick) { return $null }
    return @{ url = "$($pick.proto)://127.0.0.1:$($pick.port)$($path.TrimEnd('/'))/"; host = $(if ($pick.host) { $pick.host } else { 'localhost' }) }
}

function Test-WpSite($Site) {
    # '' when the home page loads (any answer below 500, without WordPress's "critical error" page), else why not
    if (-not $Site) { return 'unknown' }
    $old = [Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }   # this server's own site, by its address
        $rq = [Net.HttpWebRequest]::Create($Site.url)
        $rq.Host = $Site.host; $rq.Timeout = 30000; $rq.AllowAutoRedirect = $false; $rq.UserAgent = 'Rollcall agent (WordPress update check)'
        try { $rs = $rq.GetResponse() } catch [Net.WebException] { $rs = $_.Exception.Response; if (-not $rs) { return "it didn't answer ($($_.Exception.Message))" } }
        $code = [int]$rs.StatusCode
        $body = ''
        try { $sr = New-Object IO.StreamReader($rs.GetResponseStream()); $body = $sr.ReadToEnd(); $sr.Dispose() } catch { }
        $rs.Close()
        if ($code -ge 500) { return "it answered HTTP $code" }
        if ($body -match 'There has been a critical error on this website|<b>Fatal error</b>|PHP Fatal error') { return "it shows WordPress's critical error page" }
        return ''
    } catch { return "it couldn't be loaded ($($_.Exception.Message))" } finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $old }
}

function Invoke-ActWpUpdate($A) {
    $dir = [string]$A.dir; $kind = [string]$A.kind; $slug = [string]$A.slug
    $what = $(if ($kind -eq 'core') { 'WordPress' } else { Limit-Text ([string]$A.name) 60 })
    if (@('plugin', 'theme', 'core') -notcontains $kind) { return @{ state = 'failed'; detail = 'Not a plugin, theme or WordPress' } }
    if ($kind -ne 'core' -and $slug -notmatch '^[a-z0-9][a-z0-9_.-]{0,99}$') { return @{ state = 'failed'; detail = 'Not a wordpress.org name' } }
    if ([string]$A.url -notmatch '^https://(downloads\.)?wordpress\.org/[^\s"]+\.zip$') { return @{ state = 'failed'; detail = 'Not a wordpress.org download' } }
    if ([string]$A.sha256 -notmatch '^[0-9a-fA-F]{64}$') { return @{ state = 'failed'; detail = 'No SHA-256 to check it against' } }
    if (-not $dir -or -not (Test-Path -LiteralPath (Join-Path $dir 'wp-includes\version.php'))) { return @{ state = 'failed'; detail = "That WordPress site isn't there any more" } }
    $known = $false
    foreach ($w in @(Get-WpKnownSites)) { if ([string]$w.dir -eq $dir) { $known = $true } }
    if (-not $known) { return @{ state = 'failed'; detail = "That folder isn't one of the WordPress sites this agent found" } }
    $parent = $(if ($kind -eq 'plugin') { Join-Path $dir 'wp-content\plugins' } elseif ($kind -eq 'theme') { Join-Path $dir 'wp-content\themes' } else { $dir })
    if ($kind -ne 'core' -and -not (Test-Path -LiteralPath (Join-Path $parent $slug) -PathType Container)) { return @{ state = 'failed'; detail = "$what isn't in its own folder there (a single-file plugin): update it in WordPress" } }
    $now = Get-WpItemVersion $dir $kind $slug
    if ($now -eq [string]$A.to) { return @{ state = 'done'; detail = "$what is already $now" } }
    if ($now -ne [string]$A.from) { return @{ state = 'failed'; detail = "$what is now $now, not $([string]$A.from): nothing was changed. Refresh and try again" } }
    $site = Get-WpSiteUrl $dir
    $before = Test-WpSite $site
    $tmp = New-AgentTempDir
    $zip = Join-Path $tmp 'update.zip'
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $stage = Join-Path $parent ".rollcall-new-$(if ($kind -eq 'core') { 'core' } else { $slug })"
    $oldSide = Join-Path $parent ".rollcall-old-$(if ($kind -eq 'core') { 'core' } else { $slug })-$stamp"
    $maint = Join-Path $dir '.maintenance'
    $hadMaint = Test-Path -LiteralPath $maint
    $moved = New-Object System.Collections.ArrayList   # (new place, old place) pairs, to undo
    try {
        Set-ActionProgress $A "Downloading $what $([string]$A.to)"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        (New-Object Net.WebClient).DownloadFile([string]$A.url, $zip)
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne ([string]$A.sha256).ToUpper()) { return @{ state = 'failed'; detail = "The download didn't match the SHA-256 Rollcall checked, so nothing was changed" } }
        try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
        Remove-TreeSafe $stage
        $null = New-Item -ItemType Directory -Path $stage
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $stage)
        $top = Join-Path $stage $(if ($kind -eq 'core') { 'wordpress' } else { $slug })
        if (-not (Test-Path -LiteralPath $top -PathType Container)) { return @{ state = 'failed'; detail = 'The zip isn''t laid out as expected, so nothing was changed' } }
        $null = New-Item -ItemType Directory -Path $oldSide
        if (-not $hadMaint) { [IO.File]::WriteAllText($maint, '<?php $upgrading = ' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + '; ?>') }
        Set-ActionProgress $A "Updating $what from $([string]$A.from) to $([string]$A.to)"
        if ($kind -ne 'core') {
            Move-Item -LiteralPath (Join-Path $parent $slug) -Destination (Join-Path $oldSide $slug) -ErrorAction Stop
            [void]$moved.Add(@((Join-Path $parent $slug), (Join-Path $oldSide $slug)))
            Move-Item -LiteralPath $top -Destination (Join-Path $parent $slug) -ErrorAction Stop
        } else {
            # wp-admin and wp-includes swapped whole; the files at the top replaced one by one. Never wp-config.php or wp-content.
            foreach ($d in 'wp-admin', 'wp-includes') {
                Move-Item -LiteralPath (Join-Path $dir $d) -Destination (Join-Path $oldSide $d) -ErrorAction Stop
                [void]$moved.Add(@((Join-Path $dir $d), (Join-Path $oldSide $d)))
                Move-Item -LiteralPath (Join-Path $top $d) -Destination (Join-Path $dir $d) -ErrorAction Stop
            }
            foreach ($f in @(Get-ChildItem -LiteralPath $top -File)) {
                if ($f.Name -eq 'wp-config.php') { continue }
                $dest = Join-Path $dir $f.Name
                if (Test-Path -LiteralPath $dest) {
                    Copy-Item -LiteralPath $dest -Destination (Join-Path $oldSide $f.Name) -ErrorAction Stop
                    [void]$moved.Add(@($dest, (Join-Path $oldSide $f.Name), 'file'))
                }
                [IO.File]::Copy($f.FullName, $dest, $true)
            }
        }
        if (-not $hadMaint) { Remove-Item -LiteralPath $maint -Force -ErrorAction SilentlyContinue }
        $after = Test-WpSite $site
        if ($after -and $after -ne 'unknown' -and -not $before) {
            # It loaded before and doesn't now: put the old files back
            if (-not $hadMaint) { [IO.File]::WriteAllText($maint, '<?php $upgrading = ' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + '; ?>') }
            for ($i = $moved.Count - 1; $i -ge 0; $i--) {
                $m = $moved[$i]
                if ($m.Count -gt 2) { [IO.File]::Copy($m[1], $m[0], $true) }
                else { Remove-TreeSafe $m[0]; Move-Item -LiteralPath $m[1] -Destination $m[0] -ErrorAction Stop }
            }
            if (-not $hadMaint) { Remove-Item -LiteralPath $maint -Force -ErrorAction SilentlyContinue }
            $again = Test-WpSite $site
            return @{ state = 'failed'; detail = "After the update $after, so $what $([string]$A.from) was put back$(if ($again) { " (but the site still doesn't load: $again)" } else { '' })" }
        }
        # Keep the old files for a day in the agent's own folder (out of the web's reach), then they go
        $keep = Join-Path $DataPath "wp-backup\$stamp-$(if ($kind -eq 'core') { 'wordpress' } else { $slug })"
        $kept = $true
        try { $null = New-Item -ItemType Directory -Path $keep -Force; Copy-Item -Path (Join-Path $oldSide '*') -Destination $keep -Recurse -Force -ErrorAction Stop } catch { $kept = $false }
        try { [IO.File]::WriteAllText((Join-Path $DataPath 'wp-rescan'), 'x') } catch { }   # look again at the next report, so Rollcall sees the new version
        $note = $(if ($after -eq 'unknown') { "; its home page couldn't be found to check (no IIS binding)" } elseif ($after) { "; the site didn't load before the update either ($after)" } else { '; its home page loads' })
        $db = $(if ($kind -eq 'core') { '. If WordPress needs a database update, it asks the next admin who signs in' } else { '' })
        return @{ state = 'done'; detail = "Updated $what from $([string]$A.from) to $([string]$A.to)$note$db$(if (-not $kept) { '. The old files couldn''t be kept' } else { '' })" }
    } catch {
        # Something failed part way: undo what was moved
        $why = $_.Exception.Message
        for ($i = $moved.Count - 1; $i -ge 0; $i--) {
            $m = $moved[$i]
            try { if ($m.Count -gt 2) { [IO.File]::Copy($m[1], $m[0], $true) } else { if (Test-Path -LiteralPath $m[0]) { Remove-TreeSafe $m[0] }; Move-Item -LiteralPath $m[1] -Destination $m[0] -ErrorAction Stop } } catch { }
        }
        return @{ state = 'failed'; detail = "The update failed part way, and what had changed was put back: $(Limit-Text $why 160)" }
    } finally {
        if (-not $hadMaint) { Remove-Item -LiteralPath $maint -Force -ErrorAction SilentlyContinue }
        Remove-TreeSafe $stage
        Remove-TreeSafe $oldSide
        Remove-TreeSafe $tmp
        $bk = Join-Path $DataPath 'wp-backup'
        foreach ($o in @(Get-ChildItem -LiteralPath $bk -Directory -ErrorAction SilentlyContinue | Where-Object { $_.CreationTimeUtc -lt (Get-Date).ToUniversalTime().AddDays(-1) })) { Remove-TreeSafe $o.FullName }
    }
}

# Turning on a fix that needs a setting as well as its update (1.0.101, owner 17 Dec). Rollcall sends only the fix's
# name; what each one writes is this fixed list, here in the agent. null removes a value left over that turned the fix
# off, so Windows goes back to its enforced default. The values there before are kept in fix-undo.json for Undo.
# A fix with one value is written @(, @(...)): without the comma PowerShell would flatten it into the value's parts.
$FixTable = @{
    cert_padding    = @{ applies = 'all'; restart = $false; set = @(
            @('HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 'String', '1'),
            @('HKLM:\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 'String', '1')) }
    spectre         = @{ applies = 'server'; restart = $true; set = @(
            @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'FeatureSettingsOverride', 'DWord', 0),
            @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'FeatureSettingsOverrideMask', 'DWord', 3)) }
    secure_boot     = @{ applies = 'all'; restart = $true; undo = $false; set = @(
            , @('HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot', 'AvailableUpdates', 'DWord', 0x5944)) }
    spooler_privacy = @{ applies = 'all'; restart = $true; set = @(, @('HKLM:\SYSTEM\CurrentControlSet\Control\Print', 'RpcAuthnLevelPrivacyEnabled', 'DWord', $null)) }
    netlogon        = @{ applies = 'dc'; restart = $false; set = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'FullSecureChannelProtection', 'DWord', $null)) }
    cert_binding    = @{ applies = 'dc'; restart = $false; set = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\Kdc', 'StrongCertificateBindingEnforcement', 'DWord', $null)) }
    pac_signature   = @{ applies = 'dc'; restart = $false; set = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\Kdc', 'KrbtgtFullPacSignature', 'DWord', $null)) }
    ldap_signing    = @{ applies = 'dc'; restart = $false; set = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters', 'LDAPServerIntegrity', 'DWord', 2)) }
    ldap_binding    = @{ applies = 'dc'; restart = $false; set = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters', 'LdapEnforceChannelBinding', 'DWord', 1)) }
}
$FixUndoPath = Join-Path $DataPath 'fix-undo.json'

function Get-FixUndo {
    $o = @{}
    try { if (Test-Path -LiteralPath $FixUndoPath) { $j = Get-Content -LiteralPath $FixUndoPath -Raw | ConvertFrom-Json; foreach ($p in $j.PSObject.Properties) { $o[$p.Name] = @($p.Value) } } } catch { }
    return $o
}

function Set-FixValue([string]$Path, [string]$Name, [string]$Kind, $Value) {
    if ($null -eq $Value) { Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue; return }
    if (-not (Test-Path -LiteralPath $Path)) { $null = New-Item -Path $Path -Force -ErrorAction Stop }
    $null = New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Kind -Value $Value -Force -ErrorAction Stop
}

function Invoke-ActFixOn($A) {
    $key = [string]$A.fix
    if (-not $FixTable.ContainsKey($key)) { return @{ state = 'failed'; detail = "This agent doesn't know the fix '$(Limit-Text $key 40)'" } }
    $f = $FixTable[$key]
    $pt = 1; try { $pt = [int](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).ProductType } catch { }
    if ($f.applies -eq 'server' -and $pt -eq 1) { return @{ state = 'failed'; detail = 'Not done: this fix is for servers' } }
    if ($f.applies -eq 'dc' -and $pt -ne 2) { return @{ state = 'failed'; detail = 'Not done: this fix is for domain controllers' } }
    $was = @()
    foreach ($v in $f.set) {
        if ($key -eq 'cert_padding' -and $v[0] -like '*Wow6432Node*' -and -not [Environment]::Is64BitOperatingSystem) { continue }
        $old = Get-BrowserRegValue $v[0] $v[1]
        $kind = ''
        if ($null -ne $old) { try { $kind = [string](Get-Item -LiteralPath $v[0]).GetValueKind($v[1]) } catch { } }
        $was += , @{ path = $v[0]; name = $v[1]; had = ($null -ne $old); value = $old; kind = $kind }
    }
    $undo = Get-FixUndo
    if (-not $undo.ContainsKey($key)) { $undo[$key] = $was }   # keep the values from before the first time
    $undo | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $FixUndoPath -Encoding UTF8
    foreach ($v in $f.set) {
        if ($key -eq 'cert_padding' -and $v[0] -like '*Wow6432Node*' -and -not [Environment]::Is64BitOperatingSystem) { continue }
        Set-FixValue $v[0] $v[1] $v[2] $v[3]
    }
    $more = ''
    if ($key -eq 'secure_boot') {
        $ErrorActionPreference = 'Continue'
        $null = & schtasks.exe /Run /TN '\Microsoft\Windows\PI\Secure-Boot-Update' 2>&1
        $more = '; Windows will finish it over the next restarts'
    }
    $done = ($f.set | ForEach-Object { $n = Get-FixValueName $_[0] $_[1]; if ($null -eq $_[3]) { "removed $n" } else { "$n = $($_[3])" } }) -join ', '
    return @{ state = 'done'; detail = "Turned on: $done$more$(if ($f.restart) { '. It needs a restart to take effect' })" }
}

# A value's name for the results, saying which copy when a fix sets the same name in two places (owner 18 Dec:
# "EnableCertPaddingCheck = 1, EnableCertPaddingCheck = 1")
function Get-FixValueName([string]$Path, [string]$Name) {
    if ($Path -like '*\Wow6432Node\*') { return "$Name (Wow6432Node)" }
    return $Name
}

function Invoke-ActFixUndo($A) {
    $key = [string]$A.fix
    if (-not $FixTable.ContainsKey($key)) { return @{ state = 'failed'; detail = "This agent doesn't know the fix '$(Limit-Text $key 40)'" } }
    if ($FixTable[$key].undo -eq $false) { return @{ state = 'failed'; detail = "This one can't be undone from Rollcall" } }
    $undo = Get-FixUndo
    if (-not $undo.ContainsKey($key)) { return @{ state = 'failed'; detail = 'Nothing to undo: it wasn''t turned on from Rollcall here' } }
    $back = @()
    foreach ($v in $undo[$key]) {
        $path = [string]$v.path; $name = [string]$v.name
        if (-not ($FixTable[$key].set | Where-Object { $_[0] -eq $path -and $_[1] -eq $name })) { continue }   # only values this fix changes
        if ($v.had) {
            $kind = $(if ([string]$v.kind) { [string]$v.kind } else { 'DWord' })
            Set-FixValue $path $name $kind $v.value
            $back += "$(Get-FixValueName $path $name) = $($v.value)"
        } else {
            Set-FixValue $path $name 'DWord' $null
            $back += "removed $(Get-FixValueName $path $name)"
        }
    }
    $undo.Remove($key)
    $undo | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $FixUndoPath -Encoding UTF8
    return @{ state = 'done'; detail = "Put back: $($back -join ', ')$(if ($FixTable[$key].restart) { '. It needs a restart to take effect' })" }
}

# Turn off old TLS and weak ciphers (2.1.21, owner 28 Dec: "I used IISCrypto ... the best practice options"): the
# SCHANNEL and .NET values IIS Crypto's Best Practices template sets. SSL 2.0/3.0, TLS 1.0/1.1, PCT and Unified Hello
# off (server and client), TLS 1.2 on; NULL, DES, 3DES, RC2 and RC4 ciphers and MD5 off; Diffie-Hellman at least 2048
# bits; .NET uses the system's TLS. The cipher suite order is left alone: with those ciphers off, the suites that use
# them can't be chosen. The old values are kept for Undo. Written with .NET: key names like "RC4 128/128" have a "/".
$TlsSchannel = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
$TlsUndoPath = Join-Path $DataPath 'tls-undo.json'

function Get-TlsHardenSet {
    $set = @()
    foreach ($p in 'Multi-Protocol Unified Hello', 'PCT 1.0', 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        foreach ($side in 'Server', 'Client') {
            $set += , @("$TlsSchannel\Protocols\$p\$side", 'Enabled', 'DWord', 0)
            $set += , @("$TlsSchannel\Protocols\$p\$side", 'DisabledByDefault', 'DWord', 1)
        }
    }
    foreach ($side in 'Server', 'Client') {
        $set += , @("$TlsSchannel\Protocols\TLS 1.2\$side", 'Enabled', 'DWord', 1)
        $set += , @("$TlsSchannel\Protocols\TLS 1.2\$side", 'DisabledByDefault', 'DWord', 0)
    }
    foreach ($c in 'NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168') {
        $set += , @("$TlsSchannel\Ciphers\$c", 'Enabled', 'DWord', 0)
    }
    foreach ($c in 'AES 128/128', 'AES 256/256') { $set += , @("$TlsSchannel\Ciphers\$c", 'Enabled', 'DWord', -1) }   # 0xFFFFFFFF
    $set += , @("$TlsSchannel\Hashes\MD5", 'Enabled', 'DWord', 0)
    $set += , @("$TlsSchannel\KeyExchangeAlgorithms\Diffie-Hellman", 'ServerMinKeyBitLength', 'DWord', 2048)
    $nets = @('SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'SOFTWARE\Microsoft\.NETFramework\v2.0.50727')
    if ([Environment]::Is64BitOperatingSystem) { $nets += 'SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319', 'SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727' }
    foreach ($n in $nets) {
        if (-not (Get-TlsRegKeyExists $n)) { continue }   # only a .NET that's installed
        $set += , @($n, 'SchUseStrongCrypto', 'DWord', 1)
        $set += , @($n, 'SystemDefaultTlsVersions', 'DWord', 1)
    }
    return $set
}

function Open-TlsRegBase { return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64) }

function Get-TlsRegKeyExists([string]$Sub) {
    $b = Open-TlsRegBase
    try { $k = $b.OpenSubKey($Sub); if ($k) { $k.Close(); return $true }; return $false } finally { $b.Close() }
}

function Get-TlsRegValue([string]$Sub, [string]$Name) {
    $b = Open-TlsRegBase
    try {
        $k = $b.OpenSubKey($Sub)
        if (-not $k) { return @{ had = $false; value = $null; kind = '' } }
        try {
            if ($k.GetValueNames() -notcontains $Name) { return @{ had = $false; value = $null; kind = '' } }
            return @{ had = $true; value = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); kind = [string]$k.GetValueKind($Name) }
        } finally { $k.Close() }
    } finally { $b.Close() }
}

function Set-TlsRegValue([string]$Sub, [string]$Name, [string]$Kind, $Value) {
    $b = Open-TlsRegBase
    try {
        if ($null -eq $Value) {
            $k = $b.OpenSubKey($Sub, $true)
            if ($k) { try { $k.DeleteValue($Name, $false) } finally { $k.Close() } }
            return
        }
        $k = $b.CreateSubKey($Sub)
        try {
            $v = switch ($Kind) { 'DWord' { [int]$Value } 'QWord' { [int64]$Value } 'MultiString' { [string[]]@($Value) } 'Binary' { [byte[]]@($Value) } default { [string]$Value } }
            $k.SetValue($Name, $v, [Microsoft.Win32.RegistryValueKind]$Kind)
        } finally { $k.Close() }
    } finally { $b.Close() }
}

function Get-TlsUndo {
    try { if (Test-Path -LiteralPath $TlsUndoPath) { return (Get-Content -LiteralPath $TlsUndoPath -Raw | ConvertFrom-Json) } } catch { }
    return $null
}

function Invoke-ActTlsHarden($A) {
    $set = Get-TlsHardenSet
    $u = Get-TlsUndo
    if (-not $u) {
        # The values from before, the first time only: a second run mustn't overwrite them with its own
        $was = @(foreach ($v in $set) { $o = Get-TlsRegValue $v[0] $v[1]; [ordered]@{ key = $v[0]; name = $v[1]; had = $o.had; value = $o.value; kind = $o.kind } })
        $u = [ordered]@{ at = (Get-Date).ToUniversalTime().ToString('o'); values = $was }
    } else {
        $u.at = (Get-Date).ToUniversalTime().ToString('o')
    }
    $u | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $TlsUndoPath -Encoding UTF8
    $n = 0
    foreach ($v in $set) { Set-TlsRegValue $v[0] $v[1] $v[2] $v[3]; $n++ }
    $net = @($set | Where-Object { $_[1] -eq 'SchUseStrongCrypto' }).Count
    return @{ state = 'done'; detail = "Turned off SSL 2.0 and 3.0, TLS 1.0 and 1.1 (server and client), and the NULL, DES, 3DES, RC2, RC4 and MD5 ciphers; TLS 1.2 on$(if ($net) { "; .NET set to use Windows' TLS" }) ($n values). It needs a restart to take effect" }
}

function Invoke-ActTlsUndo($A) {
    $u = Get-TlsUndo
    if (-not $u) { return @{ state = 'failed'; detail = 'Nothing to undo: old TLS wasn''t turned off from Rollcall here' } }
    $ok = @{}; foreach ($v in Get-TlsHardenSet) { $ok["$($v[0])|$($v[1])"] = $true }
    $n = 0
    foreach ($v in @($u.values)) {
        $key = [string]$v.key; $name = [string]$v.name
        # Only the values this sets: nothing else, whatever the file says (under .NETFramework, an installed .NET's two)
        $net = ($key -match '^SOFTWARE\\(WOW6432Node\\)?Microsoft\\\.NETFramework\\v(4\.0\.30319|2\.0\.50727)$' -and $name -in 'SchUseStrongCrypto', 'SystemDefaultTlsVersions')
        if (-not $ok["$key|$name"] -and -not $net) { continue }
        if ($v.had) { Set-TlsRegValue $key $name $(if ([string]$v.kind) { [string]$v.kind } else { 'DWord' }) $v.value }
        else { Set-TlsRegValue $key $name 'DWord' $null }
        $n++
    }
    Remove-Item -LiteralPath $TlsUndoPath -Force -ErrorAction SilentlyContinue
    return @{ state = 'done'; detail = "Put back $n values as they were before. It needs a restart to take effect" }
}

function Invoke-ActDefenderUpdate($A) {
    $before = ''; try { $before = [string](Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion } catch { }
    Update-MpSignature -ErrorAction Stop
    $after = ''; try { $after = [string](Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion } catch { }
    return @{ state = 'done'; detail = $(if ($after -and $after -ne $before) { "Definitions updated from $before to $after" } else { "Definitions are $after (already the newest)" }) }
}

function Invoke-ActDefenderScan($A) {
    $start = Get-Date
    Start-MpScan -ScanType QuickScan -ErrorAction Stop
    $found = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $start }).Count
    return @{ state = 'done'; detail = "Quick scan finished in $([int]((Get-Date) - $start).TotalMinutes) min: " + $(if ($found) { "$found detection(s); see Security" } else { 'nothing found' }) }
}

# Force AD replication (1.137, owner 18 Dec): push every partition from this DC to all its partners, across
# sites, and say which partners failed. Domain controllers only.
function Invoke-ActAdSync($A) {
    $pt = 0
    try { $pt = [int](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType } catch { }
    if ($pt -ne 2) { return @{ state = 'failed'; detail = 'Only on a domain controller' } }
    $out = Invoke-RepAdmin @('/syncall', '/AdeP')
    if ($null -eq $out) { return @{ state = 'failed'; detail = "repadmin isn't on this computer" } }
    return (Get-AdSyncResult @($out))
}

function Get-AdSyncResult([object[]]$Lines) {
    # repadmin /syncall /AdeP output: "Syncing partition: <DN>", then for each failed partner an error line and
    # "From: CN=NTDS Settings,CN=<DC>,..." / "To: ..."; "SyncAll terminated with no errors." when all went.
    $lines = @($Lines | ForEach-Object { [string]$_ })
    $parts = @($lines | Where-Object { $_ -match '^\s*Syncing partition:' }).Count
    $errs = [ordered]@{}   # one per partner: the fullest message (repadmin can say it twice)
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $l = $lines[$i].Trim()
        if ($l -match '(?i)error' -and $l -notmatch '(?i)no errors') {
            $from = ''
            for ($j = $i + 1; $j -lt [Math]::Min($i + 4, $lines.Count); $j++) {
                if ($lines[$j] -match '(?i)^\s*From:.*?NTDS Settings,CN=([^,]+)') { $from = $Matches[1]; break }
            }
            $what = ($l -replace '(?i)^.*?error[^:]*:\s*', '').Trim()
            if (-not $what) { $what = $l }
            $k = $(if ($from) { $from } else { $what })
            if (-not $errs.Contains($k) -or $what.Length -gt ([string]$errs[$k]).Length) { $errs[$k] = $what }
        }
    }
    $errs = @($errs.Keys | ForEach-Object { if ($_ -ne $errs[$_]) { "${_}: $($errs[$_])" } else { $errs[$_] } })
    if (-not $errs.Count) {
        if (@($lines | Where-Object { $_ -match '(?i)terminated with no errors' }).Count -or $parts) {
            return @{ state = 'done'; detail = "Replication pushed to every partner ($parts partition(s)): no errors" }
        }
        return @{ state = 'failed'; detail = Limit-Text (($lines | Where-Object { $_ -match '\S' } | Select-Object -Last 3) -join ' ') 400 }
    }
    return @{ state = 'failed'; detail = Limit-Text ("$($errs.Count) error(s): " + ($errs -join '; ')) 900 }
}

# DC health checks (1.0.107, owner 19-20 Dec): the checks Rollcall asked for, from this fixed list (each a tool and
# its arguments; "<domain>" is this DC's own domain). Rollcall only names checks: the commands are here. The output
# goes to Rollcall with the next report (once), and Rollcall works out each outcome. Domain controllers only.
$DcHealthTests = [ordered]@{
    dcdiag      = @('dcdiag.exe', @('/q'))
    replsummary = @('repadmin.exe', @('/replsummary'))
    showrepl    = @('repadmin.exe', @('/showrepl', '/errorsonly'))
    queue       = @('repadmin.exe', @('/queue'))
    fsmo        = @('netdom.exe', @('query', 'fsmo'))
    time        = @('w32tm.exe', @('/monitor'))
    dsgetdc     = @('nltest.exe', @('/dsgetdc:<domain>'))
    dns         = @('dcdiag.exe', @('/test:dns', '/e', '/q'))
    dcdiag_full = @('dcdiag.exe', @('/v'))
}
$DcHealthPath = Join-Path $DataPath 'dc-health.json'
$DcHealthMaxChars = 2000000   # per check
$DcHealthSeconds = 600        # per check

function Invoke-ToolCapture([string]$Exe, [string[]]$Arguments, [int]$Seconds) {
    # Run a Windows tool and keep everything it printed, stopping it after $Seconds
    $path = Join-Path $env:windir "system32\$Exe"
    if (-not $env:windir -or -not (Test-Path -LiteralPath $path)) { return @{ missing = $true; out = ''; code = $null; ms = 0; timedout = $false } }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $path
    $psi.Arguments = (@($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    try { $enc = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage); $psi.StandardOutputEncoding = $enc; $psi.StandardErrorEncoding = $enc } catch { }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = [Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    $done = $p.WaitForExit($Seconds * 1000)
    if (-not $done) { try { $p.Kill() } catch { } ; $null = $p.WaitForExit(5000) }
    $text = ''
    try { if ($o.Wait(5000)) { $text = [string]$o.Result } } catch { }
    try { if ($e.Wait(2000) -and $e.Result) { $text += "`n" + [string]$e.Result } } catch { }
    $code = $null; if ($done) { try { $code = $p.ExitCode } catch { } }
    $p.Dispose()
    return @{ missing = $false; out = $text; code = $code; ms = [int]$sw.ElapsedMilliseconds; timedout = (-not $done) }
}

function Invoke-ActDcHealth($A) {
    $pt = 0
    try { $pt = [int](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType } catch { }
    if ($pt -ne 2) { return @{ state = 'failed'; detail = 'Only on a domain controller' } }
    $asked = @($A.tests | ForEach-Object { [string]$_ })
    $tests = @($DcHealthTests.Keys | Where-Object { $asked -contains $_ })
    if (-not $tests.Count) { return @{ state = 'failed'; detail = 'No checks this agent knows were asked for' } }
    $domain = ''
    try { $domain = [string](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Domain } catch { }
    $results = New-Object Collections.ArrayList
    $n = 0
    foreach ($k in $tests) {
        $n++
        Set-ActionProgress $A "Running $k ($n of $($tests.Count))"
        $t = $DcHealthTests[$k]
        $targs = @($t[1] | ForEach-Object { ([string]$_).Replace('<domain>', $domain) })
        $r = Invoke-ToolCapture ([string]$t[0]) $targs $DcHealthSeconds
        $out = [string]$r.out
        if ($out.Length -gt $DcHealthMaxChars) { $out = $out.Substring(0, $DcHealthMaxChars) + "`n(cut: over $DcHealthMaxChars characters)" }
        [void]$results.Add([ordered]@{ key = $k; out = $out; code = $r.code; ms = $r.ms; missing = [bool]$r.missing; timedout = [bool]$r.timedout })
    }
    $save = [ordered]@{ id = [string]$A.id; at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); results = @($results) }
    [IO.File]::WriteAllText($DcHealthPath, (ConvertTo-Json -InputObject $save -Depth 5 -Compress), (New-Object Text.UTF8Encoding($false)))
    return @{ state = 'done'; detail = "Ran $($tests.Count) check(s); Rollcall shows how each went" }
}

$RdWebSeconds = 900   # downloading and publishing the web client

function Invoke-ActRdWeb($A, [string]$Type) {
    # The RD web client (1.140, owner 21 Dec), with Microsoft's own RDWebClientManagement commands, in a separate
    # PowerShell with a time limit. Test: install the newest from Microsoft and publish it on the test page
    # (RDWeb/webclient-test). Production: publish to users (RDWeb/webclient) the version that's on the test page.
    $before = Get-RdWebClient
    if (-not $before) { return @{ state = 'failed'; detail = "The RD web client isn't installed here" } }
    if (-not $before.module) { return @{ state = 'failed'; detail = "The RDWebClientManagement module isn't installed for all users (Install-Module RDWebClientManagement -Scope AllUsers)" } }
    $tls = '[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12'
    if ($Type -eq 'Test') {
        Set-ActionProgress $A 'Downloading the newest RD web client from Microsoft'
        $cmd = "`$ErrorActionPreference = 'Stop'; `$ProgressPreference = 'SilentlyContinue'; $tls; Import-Module RDWebClientManagement; " +
               "Install-RDWebClientPackage; Publish-RDWebClientPackage -Type Test -Latest; Get-RDWebClientPackage | Format-Table -AutoSize | Out-String -Width 200"
    } else {
        $v = @($before.packages | Where-Object { @($_.published) -contains 'Test' } | ForEach-Object { [string]$_.version }) | Select-Object -First 1
        if (-not $v -or $v -notmatch '^\d+(\.\d+){1,3}$') { return @{ state = 'failed'; detail = 'Nothing is on the test page to publish' } }
        Set-ActionProgress $A "Publishing $v to users"
        $cmd = "`$ErrorActionPreference = 'Stop'; Import-Module RDWebClientManagement; Publish-RDWebClientPackage -Type Production -Version $v; " +
               "Get-RDWebClientPackage | Format-Table -AutoSize | Out-String -Width 200"
    }
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $r = Invoke-ToolCapture 'WindowsPowerShell\v1.0\powershell.exe' @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc) $RdWebSeconds
    Write-AgentLog ("RD web client ($Type): " + (Limit-Text ([string]$r.out) 2000))
    if ($r.timedout) { return @{ state = 'failed'; detail = "Stopped after $([int]($RdWebSeconds / 60)) minutes without finishing" } }
    $after = Get-RdWebClient
    $got = @($after.packages | Where-Object { @($_.published) -contains $(if ($Type -eq 'Test') { 'Test' } else { 'Production' }) } | ForEach-Object { [string]$_.version }) | Select-Object -First 1
    if ($r.code -ne 0) {
        $line = @(([string]$r.out) -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
        return @{ state = 'failed'; detail = Limit-Text ("It didn't finish: " + $(if ($line) { $line[0].Trim() } else { "exit code $($r.code)" })) 250 }
    }
    Request-Report
    if ($Type -eq 'Test') { return @{ state = 'done'; detail = "$got is on the test page (/RDWeb/webclient-test). Try it, then publish it to users" } }
    return @{ state = 'done'; detail = "Users now get $got" }
}

function Get-DcHealthReport($State, $Report) {
    # For the report: the last run's id always (so Rollcall can ask for it), its output only until Rollcall has it
    if (-not (Test-Path -LiteralPath $DcHealthPath)) { return }
    $d = (Get-Content -LiteralPath $DcHealthPath -Raw) | ConvertFrom-Json
    if (-not $d -or -not $d.id) { return }
    $Report.dc_health_id = [string]$d.id
    if ([string]$State.dch_sent -eq [string]$d.id) { return }
    $json = ConvertTo-Json -InputObject @($d.results) -Depth 4 -Compress
    $ms = New-Object IO.MemoryStream
    $gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress, $true)
    $b = [Text.Encoding]::UTF8.GetBytes($json)
    $gz.Write($b, 0, $b.Length); $gz.Dispose()
    $Report.dc_health = [ordered]@{ id = [string]$d.id; at = [long]$d.at; gz = [Convert]::ToBase64String($ms.ToArray()) }
    $ms.Dispose()
}

function Set-ActionProgress($A, [string]$Detail) {
    $id = [string]$A.id
    $null = Use-ActionsFile { param($list) foreach ($x in @($list | Where-Object { $_.id -eq $id })) { $x.state = 'running'; $x.detail = $Detail } }
    Request-Report
}

function Request-Report {
    # Ask for a report now, so Rollcall hears how it's going (the report task does nothing if one is running)
    $ErrorActionPreference = 'Continue'
    try { $null = & schtasks.exe /Run /TN $TaskName 2>&1 } catch { }
}

function Invoke-RollcallActions {
    # The actions task: everything queued (and anything waiting for its moment), one at a time
    $mx = New-Object Threading.Mutex($false, 'Global\RollcallActionsRun')
    $got = $false
    try { $got = $mx.WaitOne(0) } catch [Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { return }
    $state = Read-State
    try {
        # Holding the run lock: anything still marked running was left by a run that stopped part way
        $null = Use-ActionsFile { param($list) foreach ($x in @($list | Where-Object { $_.state -eq 'running' })) {
            $x.state = 'failed'; $x.detail = "Stopped before it finished (the computer restarted, or it ran for over 4 hours). Last: $($x.detail)" } }
        $tried = @{}
        while ($true) {
            $next = @((Use-ActionsFile $null) | Where-Object { ($_.state -eq 'queued' -or $_.state -eq 'waiting') -and -not $tried.ContainsKey([string]$_.id) }) | Select-Object -First 1
            if (-not $next) { break }
            $id = [string]$next.id; $tried[$id] = $true
            $why = Test-ActionGood $next ([string]$state.token)
            $res = $null
            if ($why) { $res = @{ state = 'failed'; detail = "Not run: $why" } }
            else {
                if ($next.state -eq 'queued') { $null = Use-ActionsFile { param($list) foreach ($x in @($list | Where-Object { $_.id -eq $id })) { $x.state = 'running'; $x.detail = 'Started' } } }
                Write-AgentLog $(if ($next.source -eq 'self') { "Self Service: $($next.by_user) asked for $($next.action)" } else { "Action from Rollcall: $($next.action) ($($next.mode))" })
                try {
                    $res = @(switch ([string]$next.action) {
                        'updates_scan' { Invoke-ActUpdatesScan $next }
                        'updates_install' { Invoke-ActUpdatesInstall $next }
                        'restart' { Invoke-ActRestart $next }
                        'shutdown' { Invoke-ActRestart $next -Shutdown }
                        'fu_disc' { Invoke-ActFeatureDisc $next }
                        'vm_start' { Invoke-ActVmStart $next }
                        'av_scan' { Invoke-ActAvScan $next }
                        'chrome_update' { Invoke-ActBrowserUpdate $next 'Google Chrome' }
                        'edge_update' { Invoke-ActBrowserUpdate $next 'Microsoft Edge' }
                        'defender_update' { Invoke-ActDefenderUpdate $next }
                        'defender_scan' { Invoke-ActDefenderScan $next }
                        'app_update' { Invoke-ActAppUpdate $next }
                        'fix_on' { Invoke-ActFixOn $next }
                        'fix_undo' { Invoke-ActFixUndo $next }
                        'ad_sync' { Invoke-ActAdSync $next }
                        'dc_health' { Invoke-ActDcHealth $next }
                        'rdweb_test' { Invoke-ActRdWeb $next 'Test' }
                        'rdweb_publish' { Invoke-ActRdWeb $next 'Production' }
                        'gp_refresh' { Invoke-ActGpRefresh $next }
                        'net_fix' { Invoke-ActNetFix $next }
                        'sfc_scan' { Invoke-ActSfcScan $next }
                        'sc_install' { Invoke-ActScInstall $next }
                        'laps_rotate' { Invoke-ActLapsRotate $next }
                        'app_uninstall' { Invoke-ActAppUninstall $next }
                        'app_install' { Invoke-ActAppUpdate $next }   # the same: one signed installer, checked and run silently
                        'pkg_install' { Invoke-ActAppUpdate $next }   # 2.1.15: the same, fetched from Rollcall itself
                        'wol_on' { Invoke-ActWolOn $next }
                        'bl_backup' { Invoke-ActBitLockerBackup $next }
                        'tls_harden' { Invoke-ActTlsHarden $next }
                        'tls_undo' { Invoke-ActTlsUndo $next }
                        'fu_install' { Invoke-ActFeatureUpdate $next }
                        'fu_iso' { Invoke-ActFeatureIso $next }
                        'wp_update' { Invoke-ActWpUpdate $next }
                    }) | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
                    if (-not $res) { $res = @{ state = 'failed'; detail = 'It gave no result' } }
                } catch { $res = @{ state = 'failed'; detail = Limit-Text $_.Exception.Message 250 } }
            }
            $r = $res
            $null = Use-ActionsFile { param($list) foreach ($x in @($list | Where-Object { $_.id -eq $id })) { $x.state = [string]$r.state; $x.detail = Limit-Text ([string]$r.detail) 300
                if ($r.state -ne 'waiting' -and $x.props) { $x.props = '' } } }   # install options aren't kept once it's done (2.1.15)
            Write-AgentLog "Action $($next.action): $($r.state) - $($r.detail)"
            if ($r.state -ne 'waiting') { Request-Report }
        }
    } finally { $mx.ReleaseMutex(); $mx.Dispose() }
}

# ---------------------------------------------------------------------------
# Self Service (agent 2.1.0, Rollcall 1.141): the Rollcall icon by the clock on Windows workstations an admin has
# chosen. Rollcall decides everything: with each report reply it sends whether this computer has Self Service (signed
# with its own key when on), what the user can fix, the tools and software, and one signed, single-use offer per
# thing they may do. The agent
# - builds the tray program (RollcallTray.exe) from the source below and starts it for each user at sign-in;
# - writes each user's status.json in a folder only they (and SYSTEM and Administrators) can read: files holding
#   passwords are listed only to the user whose profile they're in, by where they are, never what's in them;
# - takes requests only from each user's own requests folder (only they can write there). A request names an offer;
#   the agent checks it was offered to this computer, isn't used, is signed for this device, and the hourly limit,
#   then queues it as it would an action from Rollcall, for the actions task (which checks the signature again).
# The tray program writes an event (source "Rollcall Self Service") that starts the self-service task at once, so a
# press is picked up in seconds; each report run picks up any left too. Every press goes to Rollcall in the report.
# Not on servers, and gone again (program, task, folders) as soon as Rollcall says it's off here.
# ---------------------------------------------------------------------------
$TrayVersion = '1.0.5'
$SsKinds = @{
    updates = 'updates_install'; chrome = 'chrome_update'; edge = 'edge_update'
    defender_update = 'defender_update'; defender_scan = 'defender_scan'; updates_check = 'updates_scan'
    gp_refresh = 'gp_refresh'; net_fix = 'net_fix'; sfc_scan = 'sfc_scan'; sc_install = 'sc_install'; app_update = 'app_update'
}
$SsLocalKinds = @('show_files', 'open_sc', 'refresh', 'keep_files')   # done by the tray program itself: only recorded
# (keep_files: the user chose to keep the files holding passwords in their own profile; Rollcall tells IT. Restart was
# taken out of Self Service in agent 2.1.4.)
$SsTaskName = "$TaskName (self-service)"
$SsTrayTaskName = "$TaskName (self-service icon)"
$SsEventSource = 'Rollcall Self Service'
$SsEventId = 1001
$SsPolicyPath = Join-Path $DataPath 'selfservice.json'
$SsPressPath = Join-Path $DataPath 'selfservice-presses.json'

# The users' folders have their own folder beside the agent's (agent 2.1.2; review S1/S3): nothing users can change
# is ever inside the agent's folder, which the agent locks down after every run
function Get-SsRoot { return (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Rollcall Self Service') }
function Get-SsOldRoot { return (Join-Path $DataPath 'SelfService') }
$SsHandledPath = Join-Path $DataPath 'selfservice-handled.json'
$SsRequestName = '^[0-9a-f]{32}\.json$'

function Test-IsLink($Item) { return [bool]($Item -and ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) }

# Delete a folder and what's in it without ever following a link (a junction or symbolic link is removed itself, never
# what it points at). Windows PowerShell 5.1's Remove-Item -Recurse follows junctions (review S1).
function Remove-TreeSafe([string]$Path) {
    $ErrorActionPreference = 'Continue'
    $it = $null; try { $it = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return }
    try {
        if (Test-IsLink $it) {
            if ($it.PSIsContainer) { [IO.Directory]::Delete($it.FullName, $false) } else { [IO.File]::Delete($it.FullName) }
            return
        }
        if ($it.PSIsContainer) {
            foreach ($c in @((New-Object IO.DirectoryInfo $it.FullName).GetFileSystemInfos())) { Remove-TreeSafe $c.FullName }
            [IO.Directory]::Delete($it.FullName, $false)
        } else { [IO.File]::Delete($it.FullName) }
    } catch { Write-AgentLog "WARN couldn't remove $($it.FullName): $($_.Exception.Message)" }
}

# The Self Service folder: made by the agent, owned by Administrators, SYSTEM and Administrators only (users reach
# their own folder inside it without needing to open this one). Anyone else's folder of that name is replaced.
function Initialize-SsRoot {
    $root = Get-SsRoot
    if (Test-Path -LiteralPath $root) {
        $it = Get-Item -LiteralPath $root -Force
        $owner = ''; try { $owner = $it.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { }
        if ((Test-IsLink $it) -or -not $it.PSIsContainer -or @('S-1-5-18', 'S-1-5-32-544') -notcontains $owner) {
            Write-AgentLog "WARN Self Service: $root wasn't made by the agent (owner $owner); replaced it"
            Remove-TreeSafe $root
        }
    }
    if (-not (Test-Path -LiteralPath $root)) {
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                        (New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        }
        $di = New-Object IO.DirectoryInfo $root
        try { $di.Create($sec) } catch { [System.IO.FileSystemAclExtensions]::Create($di, $sec) }   # PowerShell 7 has it here
    }
    # Only the users' own folders, made by the agent, belong in it
    foreach ($c in @((New-Object IO.DirectoryInfo $root).GetFileSystemInfos())) {
        if ($c.Name -notmatch '^S-1-5-21-[0-9-]+$' -or (Test-IsLink $c) -or -not ($c.Attributes -band [IO.FileAttributes]::Directory)) { Remove-TreeSafe $c.FullName }
    }
    $old = Get-SsOldRoot
    if (Test-Path -LiteralPath $old) { Remove-TreeSafe $old; Write-AgentLog 'Self Service: moved the users'' folders out of the agent''s folder' }
}

# A user's folder and their requests folder: they can read their folder, and only add files to requests (no folders,
# no changing the folder itself). A requests folder that has become a link is removed (the link only) and made again.
function Initialize-SsUser([string]$Root, [string]$Sid) {
    $dir = Join-Path $Root $Sid; $req = Join-Path $dir 'requests'
    $ri = $null; try { $ri = Get-Item -LiteralPath $req -Force -ErrorAction Stop } catch { }
    if ($ri -and ((Test-IsLink $ri) -or -not $ri.PSIsContainer)) {
        Write-AgentLog "WARN Self Service: the requests folder for $Sid had been turned into a link; removed it"
        Remove-TreeSafe $req; $ri = $null
    }
    if ((Test-Path -LiteralPath $dir) -and $ri) { return }
    if (-not (Test-Path -LiteralPath $dir)) {
        $null = New-Item -ItemType Directory -Path $dir -Force
        Set-SsAcl $dir @("*$($Sid):(OI)(CI)(RX)")
    }
    $null = New-Item -ItemType Directory -Path $req -Force
    $ErrorActionPreference = 'Continue'
    # Read and open it (from the folder above), add files (WD), and change or delete only the files inside (OI)(IO)
    $null = & icacls.exe $req /grant "*$($Sid):(WD)" "*$($Sid):(OI)(IO)M" 2>&1
    $ErrorActionPreference = 'Stop'
}

# Request files waiting in a user's requests folder, oldest first: only ordinary files with the tray's names, never
# through a link. The agent only reads them; the tray deletes its own once they're listed as handled.
function Get-SsRequestFiles([string]$Req) {
    $ri = $null; try { $ri = Get-Item -LiteralPath $Req -Force -ErrorAction Stop } catch { return @() }
    if ((Test-IsLink $ri) -or -not $ri.PSIsContainer) { Write-AgentLog "WARN Self Service: $Req is a link; its requests weren't read"; return @() }
    $files = @((New-Object IO.DirectoryInfo $ri.FullName).GetFiles('*.json'))
    if ($files.Count -gt 500) { Write-AgentLog "WARN Self Service: over 500 files in $Req; none were read"; return @() }
    return @($files | Where-Object { $_.Name -match $SsRequestName -and -not (Test-IsLink $_) } | Sort-Object LastWriteTimeUtc)
}

function Use-SsHandled([scriptblock]$Change) {
    # Request files already handled, by user: name -> when (kept two days), in the agent's own folder
    $h = @{}
    if (Test-Path -LiteralPath $SsHandledPath) {
        try { $raw = [IO.File]::ReadAllText($SsHandledPath) | ConvertFrom-Json; foreach ($p in $raw.PSObject.Properties) { $m = @{}; foreach ($q in $p.Value.PSObject.Properties) { $m[$q.Name] = [double]$q.Value }; $h[$p.Name] = $m } } catch { }
    }
    if ($Change) {
        & $Change $h
        $cut = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 2 * 86400
        foreach ($sid in @($h.Keys)) { foreach ($n in @($h[$sid].Keys)) { if ($h[$sid][$n] -lt $cut) { $h[$sid].Remove($n) } } }
        [IO.File]::WriteAllText($SsHandledPath, (ConvertTo-Json -InputObject $h -Depth 4 -Compress))
    }
    return $h
}
function Get-SsExe { return (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Rollcall\RollcallTray.exe') }

function Get-SsPolicyText([string]$Device, [int]$Limit, [long]$Expires) {
    # What Rollcall signs for this computer's Self Service (selfservice.policy_text in the add-on)
    return [Text.Encoding]::UTF8.GetBytes("rollcall-selfservice/1`ndevice=$Device`non=1`nlimit=$Limit`nexpires=$Expires`n")
}

function Test-SsPolicy($P, [string]$Token) {
    # '' when the policy is Rollcall's, for this computer, and not expired; else why not
    if (-not $P -or -not $P.on) { return 'off' }
    if ([long]$P.expires -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { return 'it had expired' }
    if (-not $Token) { return 'this agent has no token' }
    if (-not (Test-RollcallSignature (Get-SsPolicyText (Get-DeviceTag $Token) ([int]$P.limit) ([long]$P.expires)) ([string]$P.sig))) { return "it didn't have a good signature for this device" }
    return ''
}

function Test-Workstation {
    try { return ([int](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType -eq 1) } catch { return $false }
}

function Receive-SelfService($State, $SS) {
    # From the reply to a report. Nothing there (an older Rollcall): leave things as they are.
    if ($null -eq $SS) { return }
    if (-not $SS.on) { if ($State.ss_on -or (Test-Path -LiteralPath $SsPolicyPath)) { Remove-SelfService $State 'Rollcall says Self Service is off here' }; return }
    $why = Test-SsPolicy $SS ([string]$State.token)
    if (-not $why -and -not (Test-Workstation)) { $why = 'this is not a workstation' }
    if ($why) { Write-AgentLog "WARN Self Service from Rollcall wasn't accepted: $why"; if ($State.ss_on) { Remove-SelfService $State $why }; return }
    [IO.File]::WriteAllText($SsPolicyPath, (ConvertTo-Json -InputObject $SS -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
    Install-SelfService $State
    Write-SelfServiceStatus $State $SS
}

function Build-TrayExe([string]$Exe) {
    if ($PSVersionTable.PSVersion.Major -ge 6) { throw 'the tray program is built with Windows PowerShell 5.1 (powershell.exe), which runs the scheduled task' }
    $tmp = "$Exe.new"
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    $provider = New-Object Microsoft.CSharp.CSharpCodeProvider
    $cp = New-Object System.CodeDom.Compiler.CompilerParameters
    $cp.GenerateExecutable = $true; $cp.GenerateInMemory = $false; $cp.OutputAssembly = $tmp; $cp.CompilerOptions = '/optimize /target:winexe'
    $buildDir = New-AgentTempDir
    $cp.TempFiles = New-Object System.CodeDom.Compiler.TempFileCollection($buildDir, $false)   # not the shared Windows Temp
    foreach ($r in 'System.dll', 'System.Core.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll', 'System.Web.Extensions.dll') { [void]$cp.ReferencedAssemblies.Add($r) }
    $res = $provider.CompileAssemblyFromSource($cp, (Get-TraySource))
    $errs = @($res.Errors | Where-Object { -not $_.IsWarning })
    if ($errs.Count) { throw ("couldn't build the tray program: " + (($errs | Select-Object -First 3 | ForEach-Object { "line $($_.Line): $($_.ErrorText)" }) -join '; ')) }
    if (-not (Test-Path -LiteralPath $tmp)) { throw "couldn't build the tray program: nothing was written (antivirus?)" }
    Get-Process -Name RollcallTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    Move-Item -LiteralPath $tmp -Destination $Exe -Force
    Remove-TreeSafe $buildDir
}

function Set-SsAcl([string]$Path, [string[]]$Grants) {
    # Only these, nothing inherited: SYSTEM and Administrators always, and whatever's asked for
    $ErrorActionPreference = 'Continue'
    $null = & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' @Grants 2>&1
    if ($LASTEXITCODE -ne 0) { throw "couldn't set who can open $Path (icacls exit code $LASTEXITCODE)" }
}

function Install-SelfService($State) {
    $exe = Get-SsExe; $dir = Split-Path $exe -Parent; $ver = Join-Path $dir 'tray.version'
    if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force }
    $have = ''; if (Test-Path -LiteralPath $ver) { $have = ([IO.File]::ReadAllText($ver)).Trim() }
    $fresh = $false
    if (-not (Test-Path -LiteralPath $exe) -or $have -ne $TrayVersion) {
        Get-Process -Name RollcallTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        Build-TrayExe $exe
        [IO.File]::WriteAllText($ver, $TrayVersion)
        Write-AgentLog "Self Service: built the tray program $TrayVersion"
        $fresh = $true
    }
    $run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    if ((Get-ItemProperty -Path $run -Name 'Rollcall Self Service' -ErrorAction SilentlyContinue).'Rollcall Self Service' -ne "`"$exe`"") {
        Set-ItemProperty -Path $run -Name 'Rollcall Self Service' -Value "`"$exe`""
    }
    if (-not [Diagnostics.EventLog]::SourceExists($SsEventSource)) { [Diagnostics.EventLog]::CreateEventSource($SsEventSource, 'Application') }
    Initialize-SsRoot
    Register-SelfServiceTask
    Register-TrayTask $exe
    if (-not $State.ss_on -or $fresh) { Start-TrayForSignedIn }
    if (-not $State.ss_on) { $State.ss_on = $true; Save-State $State; Write-AgentLog 'Self Service is on here: the Rollcall icon is started for anyone signed in, and for each user as they sign in' }
}

# The agent runs as SYSTEM and can't open a program on someone's desktop itself. A task whose principal is the
# Users group (S-1-5-32-545), run only when they're signed in, starts the tray in the session of each signed-in user
# when it's run. The tray allows one copy per session (Local\RollcallTray), so running it again is harmless.
function Register-TrayTask([string]$Exe) {
    $ErrorActionPreference = 'Continue'
    $null = & schtasks.exe /Query /TN $SsTrayTaskName 2>&1
    if ($LASTEXITCODE -eq 0) { return }
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Users"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
  <Actions Context="Users"><Exec><Command>$Exe</Command></Exec></Actions>
</Task>
"@
    $f = Join-Path $DataPath 'selfservice-tray-task.xml'
    [IO.File]::WriteAllText($f, $xml, [Text.Encoding]::Unicode)
    $null = & schtasks.exe /Create /TN $SsTrayTaskName /XML $f /F 2>&1
    $code = $LASTEXITCODE
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    if ($code -ne 0) { Write-AgentLog "Self Service: couldn't create the task that starts the icon for signed-in users (schtasks exit code $code); it starts at their next sign-in" }
}

function Start-TrayForSignedIn {
    $ErrorActionPreference = 'Continue'
    $null = & schtasks.exe /Run /TN $SsTrayTaskName 2>&1
    if ($LASTEXITCODE -eq 0) { Write-AgentLog 'Self Service: started the Rollcall icon for anyone signed in' }
}

function Register-SelfServiceTask {
    $ErrorActionPreference = 'Continue'
    $null = & schtasks.exe /Query /TN $SsTaskName 2>&1
    if ($LASTEXITCODE -eq 0) { return }
    $dest = Join-Path $DataPath $ScriptName
    if (-not (Test-Path -LiteralPath $dest)) { $dest = $PSCommandPath }
    $targs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &quot;$dest&quot; -Action SelfService" + $(if ($IgnoreCertificate) { ' -IgnoreCertificate' } else { '' })
    $q = "&lt;QueryList&gt;&lt;Query Id='0' Path='Application'&gt;&lt;Select Path='Application'&gt;*[System[Provider[@Name='$SsEventSource'] and EventID=$SsEventId]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;"
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><EventTrigger><Enabled>true</Enabled><Subscription>$q</Subscription></EventTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT10M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>$targs</Arguments></Exec></Actions>
</Task>
"@
    $f = Join-Path $DataPath 'selfservice-task.xml'
    [IO.File]::WriteAllText($f, $xml, [Text.Encoding]::Unicode)
    $null = & schtasks.exe /Create /TN $SsTaskName /XML $f /F 2>&1
    $code = $LASTEXITCODE
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    if ($code -ne 0) { throw "couldn't create the self-service task (schtasks exit code $code)" }
}

function Remove-SelfService($State, [string]$Why) {
    $ErrorActionPreference = 'Continue'
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Rollcall Self Service' -ErrorAction SilentlyContinue
    Get-Process -Name RollcallTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $null = & schtasks.exe /Delete /TN $SsTaskName /F 2>&1
    $null = & schtasks.exe /Delete /TN $SsTrayTaskName /F 2>&1
    $exe = Get-SsExe
    foreach ($p in @($exe, (Join-Path (Split-Path $exe -Parent) 'tray.version'))) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    $dir = Split-Path $exe -Parent
    if ((Test-Path -LiteralPath $dir) -and -not @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue).Count) { Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue }
    foreach ($r in @((Get-SsRoot), (Get-SsOldRoot))) { if (Test-Path -LiteralPath $r) { Remove-TreeSafe $r } }   # never through a link
    foreach ($f in @($SsPolicyPath, $SsHandledPath)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    if ($State) { $State.ss_on = $false; try { Save-State $State } catch { } }
    Write-AgentLog "Self Service taken off this computer ($Why)"
}

function Get-SsProfiles {
    # Signed-in-able users of this computer: SID -> profile folder name (domain and local accounts, not system ones)
    $out = @{}
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        $sid = Split-Path $k.Name -Leaf
        if ($sid -notmatch '^S-1-5-21-[0-9-]+$') { continue }
        $p = [string](Get-ItemProperty -LiteralPath $k.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($p -and (Test-Path -LiteralPath $p)) { $out[$sid] = Split-Path $p -Leaf }
    }
    return $out
}

function Use-SsPresses([scriptblock]$Change) {
    # The presses file (newest last, 100 kept), one at a time between the report run and the self-service task
    $mx = New-Object Threading.Mutex($false, 'Global\RollcallSelfServicePresses')
    $got = $false
    try { $got = $mx.WaitOne(30000) } catch [Threading.AbandonedMutexException] { $got = $true }
    try {
        $list = New-Object Collections.ArrayList
        if (Test-Path -LiteralPath $SsPressPath) {
            try { $raw = [IO.File]::ReadAllText($SsPressPath) | ConvertFrom-Json; foreach ($p in @($raw)) { if ($p) { $h = @{}; foreach ($n in $p.PSObject.Properties) { $h[$n.Name] = $n.Value }; [void]$list.Add($h) } } } catch { }
        }
        if ($Change) {
            & $Change $list
            while ($list.Count -gt 100) { $list.RemoveAt(0) }
            [IO.File]::WriteAllText($SsPressPath, (ConvertTo-Json -InputObject @($list) -Depth 4 -Compress), (New-Object Text.UTF8Encoding $false))
        }
        return , $list
    } finally { if ($got) { $mx.ReleaseMutex() }; $mx.Dispose() }
}

function Update-SsPressStates {
    # How each press's action got on, from the actions file
    if (-not (Test-Path -LiteralPath $ActionsPath)) { return }
    $acts = @{}; foreach ($a in @((Use-ActionsFile $null) | ForEach-Object { $_ })) { if ($a.source -eq 'self') { $acts[[string]$a.id] = $a } }
    if (-not $acts.Count) { return }
    $null = Use-SsPresses { param($list) foreach ($p in $list) {
        $a = $acts[[string]$p.id]
        if ($a -and ($p.state -ne [string]$a.state -or $p.detail -ne [string]$a.detail)) { $p.state = $(if ($a.state -eq 'queued') { 'queued' } else { [string]$a.state }); $p.detail = Limit-Text ([string]$a.detail) 200 }
    } }
}

function Get-SelfServiceReport {
    # For the report: the tray program's version (if it's here) and the last presses (Rollcall keeps each once, by id)
    $tray = ''; if (Test-Path -LiteralPath (Get-SsExe)) { $tray = $TrayVersion }
    if (-not $tray -and -not (Test-Path -LiteralPath $SsPressPath)) { return $null }
    Update-SsPressStates
    $ps = @((Use-SsPresses $null) | Select-Object -Last 20 | ForEach-Object { [ordered]@{ id = [string]$_.id; kind = [string]$_.kind; at = [double]$_.at; user = [string]$_.user
        state = [string]$_.state; detail = [string]$_.detail; what = [string]$_.what } })
    return [ordered]@{ tray = $tray; presses = $ps }
}

function Write-SelfServiceStatus($State, $P) {
    # Each user's own status.json, in a folder only they can read (and their requests folder, only they can write)
    if (-not $P) { if (Test-Path -LiteralPath $SsPolicyPath) { try { $P = [IO.File]::ReadAllText($SsPolicyPath) | ConvertFrom-Json } catch { } } }
    if (-not $P -or -not $P.on) { return }
    $root = Get-SsRoot
    if (-not (Test-Path -LiteralPath $root)) { return }
    Update-SsPressStates
    $presses = @((Use-SsPresses $null) | ForEach-Object { $_ })
    $used = @{}; foreach ($x in $presses) { $used[[string]$x.id] = $true }
    $offerKind = @{}; foreach ($o in @($P.offers)) { if ($o) { $offerKind[[string]$o.id] = [string]$o.kind } }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $handled = Use-SsHandled $null
    $hour = @($presses | Where-Object { $_.id -and ([double]$_.at) -gt ($now - 3600) } | ForEach-Object { [double]$_.at })
    foreach ($e in (Get-SsProfiles).GetEnumerator()) {
        $sid = [string]$e.Key; $prof = [string]$e.Value
        $dir = Join-Path $root $sid
        Initialize-SsUser $root $sid
        $mine = @($presses | Where-Object { $_.sid -eq $sid -and ([double]$_.at) -gt ($now - 86400) } | Select-Object -Last 10)
        $issues = @(foreach ($i in @($P.issues)) {
            if (-not $i) { continue }
            if ($i.profile -and ([string]$i.profile) -ne $prof) { continue }   # someone else's files: never shown here
            $h = [ordered]@{ id = [string]$i.id; kind = [string]$i.kind; title = [string]$i.title; text = [string]$i.text; level = [string]$i.level; it_told = [bool]$i.it_told
                kept = [bool]$i.kept; waiting = [string]$i.waiting }
            if ($i.offer -and -not $used.ContainsKey([string]$i.offer)) { $h.offer = [string]$i.offer }
            if ($i.files) { $h.files = @($i.files | ForEach-Object { [string]$_ }) }
            $h })
        $level = 'green'
        foreach ($i in $issues) { $act = $i.offer -or ($i.files -and -not $i.kept); if ($i.level -eq 'red' -and $act) { $level = 'red' } elseif ($level -ne 'red' -and $act) { $level = 'amber' } }
        $st = [ordered]@{ v = 1; computer = $env:COMPUTERNAME; checked = (Get-Date).ToUniversalTime().ToString('o'); level = $level; issues = $issues
            tools = @(foreach ($t in @($P.tools)) { if ($t) { [ordered]@{ kind = [string]$t.kind; title = [string]$t.title; text = [string]$t.text; offer = $(if ($used.ContainsKey([string]$t.offer)) { '' } else { [string]$t.offer }) } } })
            software = @(foreach ($s in @($P.software)) { if ($s) { [ordered]@{ name = [string]$s.name; from = [string]$s.from; to = [string]$s.to; how = [string]$s.how; offer = $(if ($s.offer -and -not $used.ContainsKey([string]$s.offer)) { [string]$s.offer } else { '' }) } } })
            presses = @($mine | ForEach-Object { [ordered]@{ offer = [string]$_.id; offer_kind = $(if ($offerKind.ContainsKey([string]$_.id)) { $offerKind[[string]$_.id] } else { [string]$_.kind }); what = [string]$_.what; state = [string]$_.state; detail = [string]$_.detail; at = [double]$_.at } } | Sort-Object { [double]$_.at } -Descending)
            # The hourly limit, so the window can say when it's reached (owner, 24 Dec), counted as the agent counts it
            limit = [int]$P.limit; used = $hour.Count; free_at = $(if ($hour.Count) { [double](($hour | Measure-Object -Minimum).Minimum + 3600) } else { 0 })
            handled = @($(if ($handled.ContainsKey($sid)) { @($handled[$sid].Keys) } else { @() })) }
        $path = Join-Path $dir 'status.json'
        [IO.File]::WriteAllText("$path.new", (ConvertTo-Json -InputObject $st -Depth 6 -Compress), (New-Object Text.UTF8Encoding $false))
        Move-Item -LiteralPath "$path.new" -Destination $path -Force
    }
}

function Invoke-SelfServiceRequests {
    # Each user's requests: checked, then queued for the actions task as an action from Rollcall would be
    if (-not (Test-Path -LiteralPath $SsPolicyPath)) { return }
    $state = Read-State
    $P = $null; try { $P = [IO.File]::ReadAllText($SsPolicyPath) | ConvertFrom-Json } catch { }
    $why = Test-SsPolicy $P ([string]$state.token)
    $root = Get-SsRoot
    if (-not (Test-Path -LiteralPath $root)) { return }
    $offers = @{}; foreach ($o in @($P.offers)) { if ($o -and $o.id) { $offers[[string]$o.id] = $o } }
    $profiles = Get-SsProfiles
    $queued = 0; $any = $false
    foreach ($sid in @($profiles.Keys)) {
        $req = Join-Path (Join-Path $root $sid) 'requests'
        if (-not (Test-Path -LiteralPath $req)) { continue }
        $seen = Use-SsHandled $null
        $done = if ($seen.ContainsKey($sid)) { $seen[$sid] } else { @{} }
        $files = @(Get-SsRequestFiles $req | Where-Object { -not $done.ContainsKey($_.Name) })
        $user = ''
        try { $user = ((New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value -split '\\')[-1] } catch { $user = [string]$profiles[$sid] }
        $n = 0
        foreach ($f in $files) {
            $any = $true
            $r = $null
            if ($f.Length -le 2048 -and $n -lt 3) { try { $r = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json } catch { } }
            $fname = $f.Name
            $null = Use-SsHandled { param($h) if (-not $h.ContainsKey($sid)) { $h[$sid] = @{} }; $h[$sid][$fname] = [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }   # read once; the tray deletes it
            $n++
            if (-not $r) { continue }
            $kind = [string]$r.kind
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            if ($SsLocalKinds -contains $kind) {
                $what = if ($kind -eq 'keep_files') { [string]$profiles[$sid] } else { '' }   # their own profile only, from here
                $null = Use-SsPresses { param($list) [void]$list.Add(@{ id = ''; kind = $kind; at = [double]$now; user = $user; sid = $sid; state = 'done'; detail = ''; what = $what }) }
                if ($kind -eq 'refresh') { Request-Report }
                continue
            }
            $o = $offers[[string]$r.offer]
            $no = ''
            if ($why) { $no = "Self Service isn't on here ($why)" }
            elseif (-not $o) { $no = 'That is no longer offered. Check again.' }
            elseif (-not $SsKinds.ContainsKey([string]$o.kind) -or $SsKinds[[string]$o.kind] -ne [string]$o.action) { $no = 'This agent does not do that' }
            if (-not $no) {
                $presses = @((Use-SsPresses $null) | ForEach-Object { $_ })
                if (@($presses | Where-Object { $_.id -eq [string]$o.id }).Count) { $no = 'Already asked for' }
                elseif (@($presses | Where-Object { $_.id -and ([double]$_.at) -gt ($now - 3600) }).Count -ge [int]$P.limit) { $no = "Asked too many times in the last hour (up to $([int]$P.limit)): try again later" }
                else { $g = Test-ActionGood $o ([string]$state.token); if ($g) { $no = $g } }
            }
            $what = ''; foreach ($s in @($P.software)) { if ($s -and [string]$s.offer -eq [string]$r.offer) { $what = [string]$s.name } }
            $rec = @{ id = $(if ($o) { [string]$o.id } else { '' }); kind = $(if ($o) { [string]$o.kind } else { Limit-Text $kind 20 }); at = [double]$now; user = $user; sid = $sid
                state = $(if ($no) { 'refused' } else { 'queued' }); detail = $no; what = $what }
            if (-not $no) {
                $item = @{ id = [string]$o.id; action = [string]$o.action; mode = [string]$o.mode; warn = [int]$o.warn; expires = [long]$o.expires
                    sig = [string]$o.sig; state = 'queued'; detail = ''; source = 'self'; by_user = $user }
                if ([string]$o.action -eq 'app_update') { foreach ($k in 'app', 'version', 'url', 'sha256', 'itype', 'args', 'proc') { $item[$k] = [string]$o.$k } }
                if ([string]$o.action -eq 'sc_install') { $item.sc = [string]$o.sc }
                $null = Use-ActionsFile { param($list) [void]$list.Add($item) }
                $queued++
                Write-AgentLog "Self Service: $user asked for $($o.kind)"
            } else { Write-AgentLog "Self Service: $user asked for $kind, not done: $no" }
            $null = Use-SsPresses { param($list) [void]$list.Add($rec) }
        }
    }
    if ($queued) { try { Start-ActionTask } catch { Write-AgentLog "WARN Actions: $($_.Exception.Message)" } }
    if ($any) { try { Write-SelfServiceStatus $state $P; Request-Report } catch { Write-AgentLog "WARN Self Service: $($_.Exception.Message)" } }
}

function Invoke-ActGpRefresh($A) {
    $r = Invoke-ToolCapture 'gpupdate.exe' @('/target:computer', '/force', '/wait:300') 360
    if ($r.missing) { return @{ state = 'failed'; detail = 'gpupdate.exe is not on this computer' } }
    if ($r.timedout) { return @{ state = 'failed'; detail = 'Stopped after 6 minutes without finishing' } }
    if ($r.code -ne 0) { return @{ state = 'failed'; detail = "gpupdate exit code $($r.code)" } }
    # User settings too, for each signed-in user (agent 2.1.8; owner, 25 Dec: gpupdate from Actions): run as SYSTEM,
    # gpupdate only reaches the computer's settings, so a one-off task runs it in each user's own session, as the
    # Group Policy console's "Group Policy Update" does (a console window may show for a moment).
    $users = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
        try { (Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop).User } catch { $null } } | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $users.Count) { return @{ state = 'done'; detail = 'Got the latest computer settings (nobody signed in for user settings)' } }
    $task = 'Rollcall Agent (gpupdate users)'
    $gp = Join-Path $env:SystemRoot 'System32\gpupdate.exe'
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Users"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT10M</ExecutionTimeLimit><Hidden>true</Hidden><Enabled>true</Enabled></Settings>
  <Actions Context="Users"><Exec><Command>$gp</Command><Arguments>/target:user /force /wait:120</Arguments></Exec></Actions>
</Task>
"@
    $f = Join-Path (New-AgentTempDir) 'gpupdate-users.xml'
    $ErrorActionPreference = 'Continue'
    try {
        [IO.File]::WriteAllText($f, $xml, [Text.Encoding]::Unicode)
        $null = & schtasks.exe /Create /TN $task /XML $f /F 2>&1
        if ($LASTEXITCODE -ne 0) { return @{ state = 'done'; detail = "Got the latest computer settings; couldn't start the user settings update (schtasks exit code $LASTEXITCODE)" } }
        $null = & schtasks.exe /Run /TN $task 2>&1
        Start-Sleep -Seconds 90   # long enough for gpupdate to start in each session (it carries on after the task goes)
    } finally {
        $null = & schtasks.exe /Delete /TN $task /F 2>&1
        Remove-TreeSafe (Split-Path $f)
    }
    $n = $users.Count
    return @{ state = 'done'; detail = "Got the latest computer settings, and user settings for $n signed-in user$(if ($n -ne 1) { 's' })" }
}

# --- Download and request apps listening on localhost only (agent 2.1.9; owner, 25 Dec: SABnzbd on localhost) -------
# Rollcall's reply names the apps to read here, with their keys, signed with its key and this reply's serial. Each is
# read at once, only with the fixed requests below and only on this computer (127.0.0.1, or ::1); the answers (never a
# key) are kept for the next report. Nothing is changed in the apps.
$MediaApps = @{
    sonarr   = @{ api = '/api/v3'; header = 'X-Api-Key'; family = 'arr' }
    radarr   = @{ api = '/api/v3'; header = 'X-Api-Key'; family = 'arr' }
    lidarr   = @{ api = '/api/v1'; header = 'X-Api-Key'; family = 'arr' }
    readarr  = @{ api = '/api/v1'; header = 'X-Api-Key'; family = 'arr' }
    prowlarr = @{ api = '/api/v1'; header = 'X-Api-Key'; family = 'arr'; skip = @('queue', 'disks') }
    bazarr   = @{ api = '/api'; header = 'X-API-KEY'; family = 'bazarr' }
    sabnzbd  = @{ api = '/api'; header = ''; family = 'sab' }
    ombi     = @{ api = '/api/v1'; header = 'ApiKey'; family = 'ombi' }
    overseerr = @{ api = '/api/v1'; header = 'X-Api-Key'; family = 'seerr' }
}
$MediaRequests = @{
    arr    = @(@('status', '/system/status'), @('health', '/health'), @('queue', '/queue/status'), @('disks', '/diskspace'), @('update', '/update'))
    bazarr = @(@('status', '/system/status'), @('health', '/system/health'))
    sab    = @(@('version', '?mode=version&output=json'), @('queue', '?mode=queue&output=json&limit=0'), @('history', '?mode=history&output=json&limit=10&failed_only=1'))
    ombi   = @(@('count', '/Request/count'), @('about', '/Settings/about'))
    seerr  = @(@('status', '/status'), @('count', '/request/count'))
}
$MediaAnswersPath = Join-Path $DataPath 'media-answers.json'

function Get-MediaAnswers {
    # The answers read after the last report, for this one; $null when there are none
    if (-not (Test-Path -LiteralPath $MediaAnswersPath)) { return $null }
    $raw = [IO.File]::ReadAllText($MediaAnswersPath, [Text.Encoding]::UTF8)
    # Assigned first: Windows PowerShell 5.1 passes a JSON list on as one object, so piping it straight on gave one
    # item holding them all, which Rollcall couldn't read (2.1.10; "waiting for the agent to read it" for ever)
    $parsed = ConvertFrom-Json $raw
    $out = @()
    foreach ($x in $parsed) { $out += [ordered]@{ app = [string]$x.app; at = $x.at; ms = $x.ms; answers = $x.answers } }
    return ,$out
}

function Get-LocalAnswer([int]$Port, [string]$PathQuery, [string]$Header, [string]$Key) {
    # One GET on this computer: @{ code; body } or @{ error }. Never through a proxy. A redirect is followed only while
    # it stays on this computer (2.1.11: an app redirecting to its https port or URL base); one elsewhere comes back
    # with where it pointed (location, without its query), and the key never goes there.
    $scheme = 'http'; $hosts = @('127.0.0.1', '[::1]'); $hops = 0
    while ($true) {
        $got = $null
        foreach ($hostPart in $hosts) {
            $resp = $null
            try {
                $req = [Net.HttpWebRequest]::Create("$scheme`://$hostPart`:$Port$PathQuery")
                $req.AllowAutoRedirect = $false; $req.Timeout = 10000; $req.ReadWriteTimeout = 10000; $req.Proxy = $null
                $req.Accept = 'application/json'; $req.UserAgent = 'Rollcall'
                if ($scheme -eq 'https') { $req.ServerCertificateValidationCallback = { $true } }   # this computer's own app
                if ($Header) { $req.Headers.Add($Header, $Key) }
                try { $resp = $req.GetResponse() }
                catch [Net.WebException] {
                    if ($_.Exception.Response) { $resp = $_.Exception.Response }
                    elseif ($hostPart -ne $hosts[-1] -and $_.Exception.Status -eq [Net.WebExceptionStatus]::ConnectFailure) { continue }
                    elseif ($_.Exception.Status -eq [Net.WebExceptionStatus]::Timeout) { return @{ error = 'no answer (timed out)' } }
                    else { return @{ error = ("can't connect (" + $_.Exception.Status + ")") } }
                }
                $code = [int]$resp.StatusCode
                $loc = [string]$resp.Headers['Location']
                $st = $resp.GetResponseStream(); $ms = New-Object IO.MemoryStream; $buf = New-Object byte[] 65536
                while (($n = $st.Read($buf, 0, $buf.Length)) -gt 0) {
                    $ms.Write($buf, 0, $n)
                    if ($ms.Length -gt 2MB) { return @{ error = 'answer too large' } }
                }
                $got = @{ code = $code; body = [Text.Encoding]::UTF8.GetString($ms.ToArray()); loc = $loc; from = "$scheme`://$hostPart`:$Port$PathQuery" }
                break
            } catch { return @{ error = ("can't connect (" + $_.Exception.Message + ")") } }
            finally { if ($resp) { $resp.Close() } }
        }
        if (-not $got) { return @{ error = "can't connect (nothing listening on port $Port here)" } }
        if (-not ($got.code -ge 300 -and $got.code -lt 400 -and $got.loc)) { return @{ code = $got.code; body = $got.body } }
        $next = $null
        try { $next = New-Object Uri((New-Object Uri($got.from)), $got.loc) } catch { }
        $shown = if ($next) { $next.GetLeftPart([UriPartial]::Path) } else { $got.loc -replace '\?.*$', '' }
        $nh = if ($next) { $next.Host.Trim('[', ']').ToLowerInvariant() } else { '' }
        if ($hops -ge 3 -or -not $next -or $nh -notin @('127.0.0.1', 'localhost', '::1') -or $next.Scheme -notin @('http', 'https')) {
            return @{ code = $got.code; body = ''; location = ($shown.Substring(0, [Math]::Min(200, $shown.Length))) }
        }
        $hops++; $scheme = $next.Scheme; $Port = $next.Port; $PathQuery = $next.PathAndQuery
        $hosts = if ($nh -eq '::1') { @('[::1]') } else { @('127.0.0.1', '[::1]') }
    }
}

function Invoke-MediaJobs($MJ, $Serial, [string]$Tail) {
    # A report went: its answers are with Rollcall
    if (Test-Path -LiteralPath $MediaAnswersPath) { Remove-Item -LiteralPath $MediaAnswersPath -Force -ErrorAction SilentlyContinue }
    if (-not $MJ -or $null -eq $Serial) { return }
    $jobs = @($MJ.jobs | Where-Object { $_ })
    $text = "rollcall-media/1`n"
    foreach ($j in @($jobs | Sort-Object { [string]$_.app } -Culture '')) { $text += "app=$($j.app);port=$($j.port);base=$($j.base);key=$($j.key)`n" }
    if (-not (Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes($text + $Tail)) ([string]$MJ.sig))) {
        Write-AgentLog "WARN Rollcall's list of apps to read here didn't have a good signature; not read"
        return
    }
    $prev = @{}
    $oldPath = "$MediaAnswersPath.update"
    if (Test-Path -LiteralPath $oldPath) { try { $ul = ConvertFrom-Json ([IO.File]::ReadAllText($oldPath)); foreach ($u in $ul) { $prev[[string]$u.app] = [double]$u.at } } catch { } }
    $out = @(); $upd = @()
    foreach ($j in $jobs) {
        $app = [string]$j.app; $def = $MediaApps[$app]
        $port = 0; [void][int]::TryParse([string]$j.port, [ref]$port)
        $base = [string]$j.base; $key = [string]$j.key
        if (-not $def -or $port -lt 1 -or $port -gt 65535 -or $base -notmatch '^(/[A-Za-z0-9_~\-][A-Za-z0-9._~\-]*)*$' -or $key -notmatch '^[A-Za-z0-9_=+/\-]{16,128}$') {
            Write-AgentLog "WARN Rollcall asked to read an app this agent doesn't know how to ($app); skipped"; continue
        }
        $now = [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $answers = [ordered]@{}; $t0 = Get-Date; $first = $null
        foreach ($r in $MediaRequests[$def.family]) {
            $name = $r[0]
            if ($def.skip -and $def.skip -contains $name) { continue }
            if ($name -eq 'update' -and $prev.ContainsKey($app) -and ($now - $prev[$app]) -lt 3600) { continue }   # hourly is plenty
            $pq = $base + $def.api + $r[1]
            if (-not $def.header) { $pq += '&apikey=' + [Uri]::EscapeDataString($key) }
            $a = Get-LocalAnswer $port $pq $def.header $key
            if ($null -eq $first) { $first = [math]::Round(((Get-Date) - $t0).TotalMilliseconds, 1) }
            $answers[$name] = $a
            if ($name -eq 'update' -and $a.code) { $upd += @{ app = $app; at = $now } }
            if ($a.error -and $answers.Count -eq 1) { break }   # not there at all: no point asking the rest
        }
        if (-not ($upd | Where-Object { $_.app -eq $app }) -and $prev.ContainsKey($app)) { $upd += @{ app = $app; at = $prev[$app] } }
        $out += [ordered]@{ app = $app; at = $now; ms = $first; answers = $answers }
    }
    $enc = New-Object Text.UTF8Encoding $false
    [IO.File]::WriteAllText($MediaAnswersPath, (ConvertTo-Json -InputObject @($out) -Depth 6 -Compress), $enc)
    [IO.File]::WriteAllText($oldPath, (ConvertTo-Json -InputObject @($upd) -Depth 3 -Compress), $enc)
}

# Rotate the LAPS password now (agent 2.1.3; owner, 24 Dec): Windows LAPS's own Reset-LapsPassword, run as SYSTEM. LAPS
# makes the new password and backs it up where its policy says; the agent never sees it. Legacy LAPS can't be asked.
function Invoke-ActLapsRotate($A) {
    if (-not (Get-Command Reset-LapsPassword -ErrorAction SilentlyContinue)) {
        return @{ state = 'failed'; detail = "Windows LAPS isn't on this computer (legacy LAPS rotates only when its expiry passes)" }
    }
    try { Reset-LapsPassword -ErrorAction Stop | Out-Null }
    catch { return @{ state = 'failed'; detail = 'Windows LAPS could not rotate the password: ' + (Limit-Text $_.Exception.Message 200) } }
    return @{ state = 'done'; detail = 'Windows LAPS made a new password and backed it up as its policy says' }
}

function Invoke-ActWolOn($A) {
    # Wake-on-LAN (2.1.16): on each connected-or-not wired, physical card, "wake on magic packet" in the driver (and its
    # "wake from shut down" and PME settings where the driver has them), Windows allowed to let the card wake the
    # computer, and Fast Startup off (with it on, a shut-down computer is hibernated and most cards won't wake it).
    # The BIOS or UEFI has a setting of its own, which Windows can't change: it's said in the result.
    try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop; $kind = Get-VirtualKind ([string]$cs.Manufacturer) ([string]$cs.Model) } catch { $kind = '' }
    if ($kind) { return @{ state = 'failed'; detail = "This is a virtual machine ($kind): its host starts it, not Wake-on-LAN" } }
    $cards = @()
    try { $cards = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { [string]$_.MediaType -eq '802.3' -and [string]$_.Status -ne 'Disabled' }) } catch { }
    if (-not $cards.Count) { return @{ state = 'failed'; detail = 'No wired network card found' } }
    $done = New-Object Collections.ArrayList
    $fail = New-Object Collections.ArrayList
    foreach ($c in $cards) {
        $n = [string]$c.Name
        try {
            foreach ($kw in '*WakeOnMagicPacket', 'S5WakeOnLan', 'EnablePME') {
                $p = Get-NetAdapterAdvancedProperty -Name $n -RegistryKeyword $kw -ErrorAction SilentlyContinue
                if ($p -and [string]$p.RegistryValue -ne '1' -and @($p.ValidRegistryValues) -contains '1') { Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword $kw -RegistryValue '1' -NoRestart -ErrorAction Stop }
            }
            $pmx = Get-NetAdapterPowerManagement -Name $n -ErrorAction SilentlyContinue
            if ($pmx -and [string]$pmx.WakeOnMagicPacket -eq 'Disabled') { Set-NetAdapterPowerManagement -Name $n -WakeOnMagicPacket Enabled -NoRestart -ErrorAction Stop }
            $r = Invoke-ToolCapture 'powercfg.exe' @('/deviceenablewake', [string]$c.InterfaceDescription) 30
            if ($r.code -ne 0) { throw "powercfg couldn't let it wake the computer" }
            [void]$done.Add((Limit-Text ([string]$c.InterfaceDescription) 60))
        } catch { [void]$fail.Add("$(Limit-Text ([string]$c.InterfaceDescription) 60): $(Limit-Text $_.Exception.Message 80)") }
    }
    $fsNote = ''
    try {
        $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
        if ((Get-ItemProperty -LiteralPath $k -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled -eq 1) {
            Set-ItemProperty -LiteralPath $k -Name HiberbootEnabled -Value 0 -Type DWord -ErrorAction Stop; $fsNote = '; Fast Startup turned off'
        }
    } catch { $fsNote = '; Fast Startup couldn''t be turned off' }
    if (-not $done.Count) { return @{ state = 'failed'; detail = "Couldn't turn it on: $($fail -join '; ')" } }
    $msg = "Turned on for $($done -join ', ')$fsNote; the card's settings take effect when the computer next restarts. The BIOS must allow waking from the network too (Windows can't change that)"
    if ($fail.Count) { $msg += ". Not on $($fail -join '; ')" }
    return @{ state = 'done'; detail = $msg }
}

function Invoke-ActVmStart($A) {
    # 2.1.31: start one of this Hyper-V host's virtual machines, by its exact name (signed by Rollcall). Only a VM
    # Hyper-V lists here, matched exactly (never a wildcard), and only when it's off, saved or paused.
    $name = [string]$A.vm
    if (-not $name -or $name.Length -gt 100 -or $name -match '[\x00-\x1f\x7f]') { return @{ state = 'failed'; detail = 'No virtual machine was named' } }
    if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) { return @{ state = 'failed'; detail = 'Hyper-V''s PowerShell module isn''t on this computer' } }
    $vm = @(Get-VM -ErrorAction Stop | Where-Object { [string]$_.Name -ceq $name })
    if ($vm.Count -eq 0) { return @{ state = 'failed'; detail = "Hyper-V here has no virtual machine called $(Limit-Text $name 100)" } }
    if ($vm.Count -gt 1) { return @{ state = 'failed'; detail = "More than one virtual machine here is called $(Limit-Text $name 100), so none was started" } }
    $v = $vm[0]; $was = [string]$v.State
    if ($was -eq 'Running') { return @{ state = 'done'; detail = "$name was already running" } }
    if ($was -notin @('Off', 'Saved', 'Paused')) { return @{ state = 'failed'; detail = "$name is $was, so it wasn't started" } }
    if ($was -eq 'Paused') { Resume-VM -VM $v -ErrorAction Stop } else { Start-VM -VM $v -ErrorAction Stop }
    $end = (Get-Date).AddSeconds(60)
    do { Start-Sleep -Seconds 2; $st = [string](Get-VM -Id $v.Id -ErrorAction SilentlyContinue).State } while ($st -ne 'Running' -and (Get-Date) -lt $end)
    if ($st -ne 'Running') { return @{ state = 'failed'; detail = "Asked Hyper-V to start $name, but after a minute it's $st" } }
    return @{ state = 'done'; detail = "Started $name$(if ($was -eq 'Saved') { ' (from its saved state)' } elseif ($was -eq 'Paused') { ' (resumed)' })" }
}

function Invoke-ActAvScan($A) {
    # 2.1.38 (owner, 29 Dec: Defender quarantined agent 2.1.28 on the first device; "1 sounds good"): before a new
    # Windows agent goes to anyone, Rollcall has one chosen device scan it with its own Microsoft Defender. The new
    # agent is fetched from Rollcall (never run), written to Windows' Temp folder, given a few seconds for real-time
    # protection, then scanned with MpCmdRun without anything being removed. "Threat: ..." stops the rollout;
    # "Can't scan: ..." has Rollcall try the other device.
    $mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (-not (Test-Path -LiteralPath $mp)) { return @{ state = 'failed'; detail = "Can't scan: Microsoft Defender isn't on this computer" } }
    $st = $null; try { $st = Get-MpComputerStatus -ErrorAction Stop } catch { }
    if ($st -and (-not $st.AntivirusEnabled -or ($st.AMRunningMode -and [string]$st.AMRunningMode -ne 'Normal'))) {
        return @{ state = 'failed'; detail = "Can't scan: Microsoft Defender isn't the active antivirus here ($([string]$st.AMRunningMode))" }
    }
    $f = Join-Path $env:windir ("Temp\RollcallAgent-candidate-{0}.ps1" -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
    $start = Get-Date
    try {
        $why = Get-RollcallIso $f '/agent/av-candidate'
        if ($why -match 'virus|potentially unwanted') { return @{ state = 'failed'; detail = "Threat: Microsoft Defender stopped the new agent being saved ($why)" } }
        if ($why) { return @{ state = 'failed'; detail = "Can't scan: couldn't fetch the new agent ($why)" } }
        Start-Sleep -Seconds 5
        $gone = -not (Test-Path -LiteralPath $f)
        $code = -1
        if (-not $gone) {
            & $mp -Scan -ScanType 3 -File $f -DisableRemediation | Out-Null
            $code = $LASTEXITCODE
        }
        $hit = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $start.AddSeconds(-5) -and (@($_.Resources) -join ' ') -match 'RollcallAgent-candidate' })
        $names = @($hit | ForEach-Object { try { (Get-MpThreat -ThreatID $_.ThreatID -ErrorAction Stop).ThreatName } catch { "threat $($_.ThreatID)" } }) | Select-Object -Unique
        if ($gone -or $code -eq 2 -or $hit.Count) {
            $n = $(if ($names) { $names -join ', ' } else { 'a threat' })
            return @{ state = 'failed'; detail = "Threat: Microsoft Defender found $n in the new agent$(if ($gone) { ' (real-time protection removed it)' })" }
        }
        if ($code -ne 0) { return @{ state = 'failed'; detail = "Can't scan: MpCmdRun ended with code $code" } }
        $defs = $(if ($st) { " (definitions $([string]$st.AntivirusSignatureVersion))" } else { '' })
        return @{ state = 'done'; detail = "Clean: Microsoft Defender found nothing in the new agent$defs" }
    } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}

function Invoke-ActBitLockerBackup($A) {
    # 2.1.18: each BitLocker-protected drive's recovery password backed up to AD (domain-joined) or Entra ID (Entra-joined),
    # as manage-bde -protectors -adbackup does. A drive with no recovery password gets one first, so there's something to
    # back up. The passwords never leave this computer except to AD or Entra ID themselves, and aren't logged or reported.
    $domain = $false; $entra = $false
    try { $domain = [bool](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { }
    if (-not $domain) { try { $entra = [bool]((Invoke-ToolCapture 'dsregcmd.exe' @('/status') 60).out -match 'AzureAdJoined\s*:\s*YES') } catch { } }
    if (-not $domain -and -not $entra) { return @{ state = 'failed'; detail = 'This computer is in neither a domain nor Entra ID, so there is nowhere to back the keys up to' } }
    $vols = @()
    try { $vols = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop |
        Where-Object { $_.DriveLetter -and [int]$_.VolumeType -ne 2 -and [int]$_.ConversionStatus -ne 0 }) } catch { return @{ state = 'failed'; detail = 'BitLocker isn''t on this computer' } }
    if (-not $vols.Count) { return @{ state = 'failed'; detail = 'No drive here is encrypted with BitLocker' } }
    $ok = New-Object Collections.ArrayList; $bad = New-Object Collections.ArrayList; $added = New-Object Collections.ArrayList
    foreach ($v in $vols) {
        $d = ([string]$v.DriveLetter).ToUpper()
        try {
            $ids = @((Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]3 } -ErrorAction Stop).VolumeKeyProtectorID | Where-Object { $_ })
            if (-not $ids.Count) {
                $r = Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithNumericalPassword -ErrorAction Stop   # a new recovery password, never shown
                if ([int]$r.ReturnValue -ne 0) { throw "couldn't add a recovery password (0x$('{0:X8}' -f [int]$r.ReturnValue))" }
                $ids = @([string]$r.VolumeKeyProtectorID); [void]$added.Add($d)
            }
            foreach ($id in $ids) {
                if ($domain) {
                    $r = Invoke-CimMethod -InputObject $v -MethodName BackupRecoveryInformationToActiveDirectory -Arguments @{ VolumeKeyProtectorID = [string]$id } -ErrorAction Stop
                } else {
                    $r = Invoke-CimMethod -InputObject $v -MethodName BackupRecoveryInformationToCloudDomain -Arguments @{ VolumeKeyProtectorID = [string]$id } -ErrorAction Stop
                }
                if ([int]$r.ReturnValue -ne 0) {
                    # (2.1.19) 1 (S_FALSE): Group Policy doesn't allow it for this kind of drive; named, so the right policy is changed
                    $kind = $(if ([int]$v.VolumeType -eq 0) { 'operating system' } else { 'fixed' })
                    $why = switch ([int]$r.ReturnValue) {
                        1 { "Group Policy doesn't allow it: tick 'Save BitLocker recovery information to AD DS' in 'Choose how BitLocker-protected $kind drives can be recovered'" }
                        -2147024891 { 'access denied' } -2147023541 { 'no domain controller reached' }
                        default { "error 0x{0:X8} (is 'Save BitLocker recovery information to AD DS' on in the $kind drives' recovery policy?)" -f [int]$r.ReturnValue } }
                    throw $why
                }
            }
            [void]$ok.Add($d)
        } catch { [void]$bad.Add("$d ($(Limit-Text $_.Exception.Message 200))") }
    }
    $where = $(if ($domain) { 'AD' } else { 'Entra ID' })
    if (-not $ok.Count) { return @{ state = 'failed'; detail = "Couldn't back up to ${where}: $($bad -join '; ')" } }
    $msg = "Backed up the recovery keys of $($ok -join ', ') to $where"
    if ($added.Count) { $msg += " ($($added -join ', ') had no recovery password, so one was added first)" }
    if ($bad.Count) { $msg += ". Not $($bad -join '; ')" }
    return @{ state = 'done'; detail = $msg }
}

function Invoke-ActNetFix($A) {
    $a = Invoke-ToolCapture 'ipconfig.exe' @('/flushdns') 60
    $b = Invoke-ToolCapture 'ipconfig.exe' @('/renew') 120
    if ($a.missing) { return @{ state = 'failed'; detail = 'ipconfig.exe is not on this computer' } }
    if ($b.code -ne 0) { return @{ state = 'failed'; detail = "Cleared saved names, but couldn't get a new network address (ipconfig exit code $($b.code))" } }
    return @{ state = 'done'; detail = 'Got a new network address and cleared saved names' }
}

function Invoke-ActSfcScan($A) {
    # A check only (/verifyonly): any repair is left to IT, who see the result in Rollcall
    $r = Invoke-ToolCapture 'sfc.exe' @('/verifyonly') 1800
    if ($r.missing) { return @{ state = 'failed'; detail = 'sfc.exe is not on this computer' } }
    if ($r.timedout) { return @{ state = 'failed'; detail = 'Stopped after 30 minutes without finishing' } }
    $out = ([string]$r.out) -replace "`0", ''
    if ($out -match 'did not find any integrity violations') { return @{ state = 'done'; detail = 'No problems found' } }
    if ($out -match 'found integrity violations') { return @{ state = 'done'; detail = 'Found problems with system files: IT has been told' } }
    return @{ state = $(if ($r.code -eq 0) { 'done' } else { 'failed' }); detail = "Checked (sfc exit code $($r.code))" }
}

function Invoke-ActScInstall($A) {
    # One update Software Center offers, by its name (signed), installed through Configuration Manager
    if (-not (Get-MecmClient)) { return @{ state = 'failed'; detail = 'Software Center is not on this computer' } }
    $name = [string]$A.sc
    $u = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdate -ErrorAction Stop | Where-Object { [string]$_.Name -eq $name })
    if (-not $u.Count) { return @{ state = 'done'; detail = 'Software Center no longer offers it (already installed?)' } }
    $null = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdatesManager -MethodName InstallUpdates -Arguments @{ CCMUpdates = [ciminstance[]]$u } -ErrorAction Stop
    Set-ActionProgress $A "Installing through Software Center"
    $end = (Get-Date).AddHours(2)
    do {
        Start-Sleep -Seconds 30
        $now = @(Get-CimInstance -Namespace 'root\ccm\ClientSDK' -ClassName CCM_SoftwareUpdate -ErrorAction SilentlyContinue | Where-Object { [string]$_.Name -eq $name })
        $busy = @($now | Where-Object { @(2, 3, 4, 5, 6, 7, 11) -contains [int]$_.EvaluationState })
    } while ($busy.Count -and (Get-Date) -lt $end)
    if (-not $now.Count) { return @{ state = 'done'; detail = 'Installed' } }
    $s = [int]$now[0].EvaluationState
    if (@(8, 9, 10) -contains $s) { return @{ state = 'done'; detail = 'Installed: a restart finishes it' } }
    if ($s -eq 14) { return @{ state = 'waiting'; detail = 'Waiting for a maintenance window' } }
    if ($s -eq 13) { return @{ state = 'failed'; detail = 'Software Center could not install it: IT has been told' } }
    return @{ state = $(if ($busy.Count) { 'failed' } else { 'done' }); detail = $(if ($busy.Count) { 'Still going after 2 hours' } else { 'Installed' }) }
}

function Get-TraySource { return @'
// The Rollcall Self Service tray program (Rollcall 1.141; 1.0.3 in 1.142). The agent builds it from this source on this computer, with
// the C# compiler that comes with Windows, and starts it for each user when they sign in, on computers where an admin
// has turned Self Service on. It only shows what the agent has written for this user (status.json in their own folder,
// which only they and the system can read), and asks for things by writing a small request file to their own requests
// folder: the agent checks each one against what Rollcall signed for this computer before anything runs. It runs as
// the user, with no special rights, and holds no secrets.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace RollcallTray
{
    static class Paths
    {
        public static string Sid() { return WindowsIdentity.GetCurrent().User.Value; }
        public static string Root(string sid)
        {
            // Its own folder beside the agent's (tray 1.0.2): users never get access inside the agent's folder
            return Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Rollcall Self Service"), sid);
        }
    }

    class Model
    {
        public string Computer = "";
        public string Level = "green";
        public string Checked = "";
        public List<Dictionary<string, object>> Issues = new List<Dictionary<string, object>>();
        public List<Dictionary<string, object>> Tools = new List<Dictionary<string, object>>();
        public List<Dictionary<string, object>> Software = new List<Dictionary<string, object>>();
        public Dictionary<string, Dictionary<string, object>> Busy = new Dictionary<string, Dictionary<string, object>>();
        public Dictionary<string, Dictionary<string, object>> ByOffer = new Dictionary<string, Dictionary<string, object>>();
        public List<string> Handled = new List<string>();
        public int Limit, Used;
        public double FreeAt;
        public bool Ok;

        static string S(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToString(v) : ""; }

        static List<Dictionary<string, object>> L(Dictionary<string, object> d, string k)
        {
            var o = new List<Dictionary<string, object>>();
            object v;
            if (d.TryGetValue(k, out v) && v is System.Collections.ArrayList)
                foreach (object x in (System.Collections.ArrayList)v) { var y = x as Dictionary<string, object>; if (y != null) o.Add(y); }
            return o;
        }

        public static Model Load(string path)
        {
            var m = new Model();
            try
            {
                var fi = new FileInfo(path);
                if (!fi.Exists || fi.Length > 512 * 1024) return m;
                var d = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                m.Computer = S(d, "computer"); m.Level = S(d, "level"); m.Checked = S(d, "checked");
                m.Issues = L(d, "issues"); m.Tools = L(d, "tools"); m.Software = L(d, "software");
                foreach (var p in L(d, "presses"))
                {
                    string key = S(p, "offer_kind") + "|" + S(p, "what");   // one per app, not one for every app update
                    if (S(p, "offer_kind").Length > 0 && !m.Busy.ContainsKey(key)) m.Busy[key] = p;
                    if (S(p, "offer").Length > 0 && !m.ByOffer.ContainsKey(S(p, "offer"))) m.ByOffer[S(p, "offer")] = p;
                }
                int num; double f;
                if (int.TryParse(S(d, "limit"), out num)) m.Limit = num;
                if (int.TryParse(S(d, "used"), out num)) m.Used = num;
                if (double.TryParse(S(d, "free_at"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out f)) m.FreeAt = f;
                object h;
                if (d.TryGetValue("handled", out h) && h is System.Collections.ArrayList)
                    foreach (object x in (System.Collections.ArrayList)h) { string n = Convert.ToString(x); if (n != null) m.Handled.Add(n); }
                m.Ok = true;
            }
            catch (Exception) { }
            return m;
        }

        public static string Get(Dictionary<string, object> d, string k) { return S(d, k); }

        public static List<string> Strings(Dictionary<string, object> d, string k)
        {
            var o = new List<string>();
            object v;
            if (d != null && d.TryGetValue(k, out v) && v is System.Collections.ArrayList)
                foreach (object x in (System.Collections.ArrayList)v) { string t = Convert.ToString(x); if (!string.IsNullOrEmpty(t)) o.Add(t); }
            return o;
        }

        public static bool Flag(Dictionary<string, object> d, string k) { return Get(d, k).Equals("True", StringComparison.OrdinalIgnoreCase); }

        public static bool HasFiles(Dictionary<string, object> i) { return Strings(i, "files").Count > 0; }

        public int Fixable()
        {
            int n = 0;
            foreach (var i in Issues) if (Get(i, "offer").Length > 0 || (HasFiles(i) && !Flag(i, "kept"))) n++;
            return n;
        }

        // The hourly limit reached: when asking is possible again (local time), else ""
        public string LimitUntil(int askedHere)
        {
            if (Limit <= 0 || Used + askedHere < Limit) return "";
            var t = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(FreeAt > 0 ? FreeAt : (DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds + 3600).ToLocalTime();
            return t <= DateTime.Now ? "" : t.ToString("HH:mm");
        }
    }

    static class Requests
    {
        public const string Source = "Rollcall Self Service";
        public static string Send(string sid, string offer, string kind)
        {
            try
            {
                string dir = Path.Combine(Paths.Root(sid), "requests");
                if (!Directory.Exists(dir)) return "Self Service isn't ready on this computer yet.";
                string body = "{\"offer\":\"" + Clean(offer) + "\",\"kind\":\"" + Clean(kind) + "\",\"at\":" + ((long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds) + "}";
                File.WriteAllText(Path.Combine(dir, Guid.NewGuid().ToString("N") + ".json"), body, new UTF8Encoding(false));
                try { EventLog.WriteEntry(Source, "Self Service request", EventLogEntryType.Information, 1001); } catch (Exception) { }
                return "";
            }
            catch (Exception) { return "Couldn't ask for that. Try again in a minute."; }
        }
        // The agent only reads requests (it never deletes in a folder users can change): this program deletes its
        // own once the agent says it has handled them, and any left over after a day
        public static void Tidy(string sid, List<string> handled)
        {
            try
            {
                string dir = Path.Combine(Paths.Root(sid), "requests");
                if (!Directory.Exists(dir)) return;
                var done = new HashSet<string>(handled ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
                foreach (string f in Directory.GetFiles(dir, "*.json"))
                {
                    try
                    {
                        string n = Path.GetFileName(f);
                        if (done.Contains(n) || File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-1)) File.Delete(f);
                    }
                    catch (Exception) { }
                }
            }
            catch (Exception) { }
        }
        static string Clean(string s)
        {
            var b = new StringBuilder();
            foreach (char c in s ?? "") if (char.IsLetterOrDigit(c) || c == '_') b.Append(c);
            return b.Length > 40 ? b.ToString().Substring(0, 40) : b.ToString();
        }
    }

    static class Look
    {
        public static readonly Color Blue = Color.FromArgb(43, 108, 176), Text = Color.FromArgb(27, 35, 44), Muted = Color.FromArgb(74, 86, 100),
            Line = Color.FromArgb(226, 230, 235), Amber = Color.FromArgb(217, 154, 0), Green = Color.FromArgb(31, 157, 85), Red = Color.FromArgb(214, 69, 69),
            Soft = Color.FromArgb(243, 245, 247), Warm = Color.FromArgb(255, 247, 224);

        public static Icon TrayIcon(string level) { return Icon.FromHandle(Draw(level).GetHicon()); }

        // The same picture, larger and without the status dot, for the top of the window
        public static Bitmap Logo(int size)
        {
            var big = new Bitmap(size, size);
            using (var g = Graphics.FromImage(big)) { g.InterpolationMode = InterpolationMode.HighQualityBicubic; g.DrawImage(Draw(""), 0, 0, size, size); }
            return big;
        }

        static Bitmap Draw(string level)
        {
            var bmp = new Bitmap(32, 32);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var p = Rounded(new Rectangle(1, 1, 30, 30), 7)) using (var b = new SolidBrush(Color.FromArgb(26, 31, 37))) g.FillPath(b, p);
                Color[] dots = { Green, Amber, Red };
                for (int i = 0; i < 3; i++)
                {
                    using (var b = new SolidBrush(dots[i])) g.FillEllipse(b, 6, 6 + i * 7, 6, 6);
                    using (var b = new SolidBrush(Color.FromArgb(230, 237, 245))) g.FillRectangle(b, 15, 8 + i * 7, i == 1 ? 9 : 12, 2);
                }
                Color ring = level == "red" ? Red : level == "amber" ? Amber : Color.Empty;
                if (ring != Color.Empty)
                {
                    using (var b = new SolidBrush(ring)) g.FillEllipse(b, 19, 19, 12, 12);
                    using (var pen = new Pen(Color.White, 2)) g.DrawEllipse(pen, 19, 19, 12, 12);
                }
            }
            return bmp;
        }

        public static GraphicsPath Rounded(Rectangle r, int rad)
        {
            var p = new GraphicsPath();
            p.AddArc(r.X, r.Y, rad * 2, rad * 2, 180, 90);
            p.AddArc(r.Right - rad * 2, r.Y, rad * 2, rad * 2, 270, 90);
            p.AddArc(r.Right - rad * 2, r.Bottom - rad * 2, rad * 2, rad * 2, 0, 90);
            p.AddArc(r.X, r.Bottom - rad * 2, rad * 2, rad * 2, 90, 90);
            p.CloseFigure();
            return p;
        }
    }

    // Every file in this user's own profile that holds a password, each with a button to show it in its folder
    // (owner, 24 Dec: Show files opened only the first one). Paths are inside the profile only; nothing is read.
    class FilesWindow : Form
    {
        public FilesWindow(List<string> files)
        {
            // An ordinary window (owner, 24 Dec: staying on top was annoying): goes behind others, on the taskbar, resizable
            Text = "Rollcall: files holding passwords"; FormBorderStyle = FormBorderStyle.Sizable; TopMost = false; ShowInTaskbar = true;
            MaximizeBox = true; MinimizeBox = true; Icon = Look.TrayIcon("");
            StartPosition = FormStartPosition.CenterScreen; BackColor = Color.White; Font = new Font("Segoe UI", 9.75f);
            // As wide as the longest location needs, so each stays on one line, up to the screen's width (owner, 24 Dec)
            int widest = 0;
            foreach (string f in files) widest = Math.Max(widest, TextRenderer.MeasureText(f, Font).Width);
            int most = Screen.PrimaryScreen.WorkingArea.Width - 40;
            int width = Math.Max(520, Math.Min(most, widest + 110));
            int pathWidth = width - 110;
            ClientSize = new Size(width, Math.Min(Screen.PrimaryScreen.WorkingArea.Height - 80, Math.Max(240, 90 + files.Count * 34)));
            var top = new Label { Dock = DockStyle.Top, Height = 54, Padding = new Padding(14, 10, 14, 0), ForeColor = Look.Text,
                Text = files.Count + (files.Count == 1 ? " file" : " files") + " in your folders hold passwords. Move each password to a password manager, then delete the file." };
            var list = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(8, 0, 8, 8) };
            string home = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)).TrimEnd('\\') + "\\";
            foreach (string f in files)
            {
                string full;
                try { full = Path.GetFullPath(Path.Combine(home, f)); } catch (Exception) { continue; }
                if (!full.StartsWith(home, StringComparison.OrdinalIgnoreCase)) continue;   // never outside their own profile
                var row = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, WrapContents = false, AutoSize = true, Margin = new Padding(0, 2, 0, 2) };
                var open = new Button { Text = "Show", AutoSize = true, Height = 26, FlatStyle = FlatStyle.Flat, ForeColor = Look.Blue, Cursor = Cursors.Hand };
                open.FlatAppearance.BorderColor = Look.Blue;
                string target = full;
                open.Click += delegate { try { Process.Start("explorer.exe", "/select,\"" + target + "\""); } catch (Exception) { } };
                row.Controls.Add(open);
                row.Controls.Add(new Label { Text = f, AutoSize = true, MaximumSize = new Size(pathWidth, 0), ForeColor = Look.Text, Margin = new Padding(6, 6, 3, 0) });
                list.Controls.Add(row);
            }
            Controls.Add(list); Controls.Add(top);
            KeyPreview = true;
            KeyDown += delegate (object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) Close(); };
        }
    }

    class Window : Form
    {
        readonly string sid;
        Model model = new Model();
        string tab = "fix";
        readonly FlowLayoutPanel list = new FlowLayoutPanel();
        readonly Label sub = new Label(), banner = new Label(), foot = new Label();
        readonly Button tFix = new Button(), tSoft = new Button(), tTools = new Button();
        readonly Dictionary<string, string> asked = new Dictionary<string, string>();
        int askedSince;   // asked for since the agent last wrote status.json (it counts them from then)

        public Window(string sid)
        {
            this.sid = sid;
            Text = "Rollcall"; FormBorderStyle = FormBorderStyle.FixedToolWindow; ShowInTaskbar = false; TopMost = true;
            StartPosition = FormStartPosition.Manual; BackColor = Color.FromArgb(249, 250, 251);
            Font = new Font("Segoe UI", 9.75f); ClientSize = new Size(420, 560); KeyPreview = true;
            var head = new Panel { Dock = DockStyle.Top, Height = 96, BackColor = Color.White };
            // The Rollcall icon at the top of the window (owner, 24 Dec), as it is by the clock
            var logo = new PictureBox { Location = new Point(14, 12), Size = new Size(36, 36), SizeMode = PictureBoxSizeMode.Zoom, Image = Look.Logo(36) };
            var title = new Label { Text = "Rollcall", Font = new Font("Segoe UI Semibold", 12f), Location = new Point(58, 10), AutoSize = true, ForeColor = Look.Text };
            sub.Location = new Point(59, 34); sub.AutoSize = true; sub.ForeColor = Look.Muted;
            head.Controls.Add(logo); head.Controls.Add(title); head.Controls.Add(sub);
            int x = 12;
            foreach (var b in new[] { tFix, tSoft, tTools })
            {
                b.FlatStyle = FlatStyle.Flat; b.FlatAppearance.BorderSize = 0; b.Location = new Point(x, 60); b.Height = 34; b.AutoSize = true;
                b.BackColor = Color.White; b.ForeColor = Look.Muted; b.Cursor = Cursors.Hand; head.Controls.Add(b); x += 110;
            }
            tFix.Click += delegate { tab = "fix"; Draw(); };
            tSoft.Click += delegate { tab = "soft"; Draw(); };
            tTools.Click += delegate { tab = "tools"; Draw(); };
            banner.Dock = DockStyle.Top; banner.Height = 34; banner.Padding = new Padding(16, 0, 16, 0); banner.TextAlign = ContentAlignment.MiddleLeft;
            foot.Dock = DockStyle.Fill; foot.Padding = new Padding(16, 0, 8, 0); foot.TextAlign = ContentAlignment.MiddleLeft;
            foot.ForeColor = Look.Muted; foot.Font = new Font("Segoe UI", 8.5f);
            // A Check again button (owner, 24 Dec), in place of only F5 (which still works)
            var footBar = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            var again = new Button { Text = "Check again", AutoSize = true, Height = 28, FlatStyle = FlatStyle.Flat, ForeColor = Look.Blue, BackColor = Color.White, Cursor = Cursors.Hand };
            again.FlatAppearance.BorderColor = Look.Blue;
            var right = new Panel { Dock = DockStyle.Right, Width = 120, Padding = new Padding(0, 8, 14, 8) };
            again.Dock = DockStyle.Fill; right.Controls.Add(again);
            again.Click += delegate { CheckAgain(); };
            footBar.Controls.Add(foot); footBar.Controls.Add(right);
            list.Dock = DockStyle.Fill; list.FlowDirection = FlowDirection.TopDown; list.WrapContents = false; list.AutoScroll = true; list.Padding = new Padding(0);
            Controls.Add(list); Controls.Add(banner); Controls.Add(footBar); Controls.Add(head);
            Deactivate += delegate { Hide(); };
            KeyDown += delegate (object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) Hide(); };
        }

        public void Show(Model m)
        {
            model = m;
            var wa = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(wa.Right - Width - 8, wa.Bottom - Height - 8);
            Draw(); Show(); Activate();
        }

        public void Update(Model m) { model = m; askedSince = 0; if (Visible) Draw(); }

        void Draw()
        {
            list.SuspendLayout(); list.Controls.Clear();
            sub.Text = "This computer: " + (model.Computer.Length > 0 ? model.Computer : Environment.MachineName);
            tFix.Text = "To fix (" + model.Issues.Count + ")"; tSoft.Text = "Software (" + model.Software.Count + ")"; tTools.Text = "Tools";
            foreach (var b in new[] { tFix, tSoft, tTools }) { b.ForeColor = Look.Muted; b.Font = new Font("Segoe UI", 9.75f); }
            var on = tab == "soft" ? tSoft : tab == "tools" ? tTools : tFix; on.ForeColor = Look.Text; on.Font = new Font("Segoe UI Semibold", 9.75f);
            string until = model.LimitUntil(askedSince);
            if (!model.Ok) { Banner("Self Service is getting ready. Check back in a few minutes.", Look.Soft); }
            else if (until.Length > 0) Banner("You've asked for " + model.Limit + " things in the last hour, the most IT allows. Try again after " + until + ".", Look.Warm);
            if (!model.Ok) { }
            else if (tab == "fix")
            {
                int n = model.Fixable(), told = model.Issues.Count - n;
                if (until.Length > 0) { }
                else if (n == 0 && told == 0) Banner("Everything's up to date.", Color.FromArgb(227, 244, 234));
                else Banner((n > 0 ? n + (n == 1 ? " thing you can fix." : " things you can fix.") : "Nothing for you to fix.") + (told > 0 ? " " + told + " more that IT is sorting out." : ""), Look.Warm);
                foreach (var i in model.Issues) AddIssue(i);
            }
            else if (tab == "soft")
            {
                if (until.Length == 0) Banner(model.Software.Count > 0 ? "Only updates IT has approved are shown here." : "All your apps are up to date.", Look.Soft);
                foreach (var a in model.Software) AddSoftware(a);
            }
            else
            {
                if (until.Length == 0) Banner("Windows' own tools. IT can see what you run here.", Look.Soft);
                foreach (var t in model.Tools) AddRow(Model.Get(t, "title"), Model.Get(t, "text"), Model.Get(t, "offer"), Model.Get(t, "kind"), Button(Model.Get(t, "kind")));
            }
            foot.Text = "Checked " + Ago(model.Checked) + ".";
            list.ResumeLayout();
        }

        static string Button(string kind)
        {
            switch (kind) { case "defender_scan": return "Scan"; case "defender_update": return "Update"; case "gp_refresh": return "Refresh"; case "net_fix": return "Fix"; default: return "Check"; }
        }

        void Banner(string text, Color back) { banner.Text = text; banner.BackColor = back; banner.ForeColor = Look.Text; }

        void AddIssue(Dictionary<string, object> i)
        {
            var files = Model.Strings(i, "files");
            var kind = Model.Get(i, "kind");
            string label = kind == "updates" ? "Install" : kind.Length > 0 ? "Update" : "";
            string waiting = Model.Get(i, "waiting"), id = Model.Get(i, "id");
            string text = waiting == "busy" ? "Working on it. You can close this window." : waiting == "done" ? "Done. This goes once the next check confirms it." : Model.Get(i, "text");
            var row = AddRow(Model.Get(i, "title"), text, waiting.Length > 0 ? "" : Model.Get(i, "offer"), waiting.Length > 0 ? "" : kind, label);
            if (files.Count > 0)
            {
                var show = Action(row, "Show files", false);
                show.Click += delegate { Hide(); new FilesWindow(files).Show(); Requests.Send(sid, "", "show_files"); };
                bool kept = Model.Flag(i, "kept") || asked.ContainsKey("keep:" + id);
                if (!kept)
                {
                    var keep = Action(row, "Ignore", false);
                    keep.Click += delegate {
                        if (MessageBox.Show(this, "Keep these files as they are?\n\nIT will be told that these files hold passwords and that you chose to keep them.", "Rollcall", MessageBoxButtons.OKCancel) != DialogResult.OK) return;
                        string err = Requests.Send(sid, "", "keep_files");
                        asked["keep:" + id] = err.Length > 0 ? err : "Ignored. IT has been told.";
                        Draw();
                    };
                }
                string note;
                Note(row, asked.TryGetValue("keep:" + id, out note) ? note : "Your folders only. What's in them is never read out.");
            }
        }

        void AddSoftware(Dictionary<string, object> a)
        {
            string how = Model.Get(a, "how"), title = Model.Get(a, "name") + " " + Model.Get(a, "from") + " to " + Model.Get(a, "to");
            // Apps IT delivers through Software Center get no button here (owner, 24 Dec)
            if (how == "sc") AddRow(title, "IT delivers this update through Software Center. Nothing for you to do here.", "", "", "");
            else if (how == "checking") AddRow(title, "Updated. This goes once the next software check confirms it.", "", "", "");
            else if (how == "busy") AddRow(title, "Updating now. You can close this window.", "", "", "");
            else if (how == "app") AddRow(title, "Close it first, or it closes for you.", Model.Get(a, "offer"), "app_update", "Update", Model.Get(a, "name"));
            else if (how == "soon") AddRow(title, "Getting the update ready. Check back in a few minutes.", "", "", "");
            else if (how == "cant") AddRow(title, "This can't be updated from here at the moment. IT has been told.", "", "", "");
            else if (how == "dup") AddRow(title, "A newer " + Model.Get(a, "other") + " copy is installed as well. This older copy is IT's to remove.", "", "", "");
            else if (how == "wait") AddRow(title, "An update is on its way from IT. Nothing for you to do.", "", "", "");
            else AddRow(title, "IT has been told.", "", "", "");
        }

        static readonly string[] Again = { "defender_scan", "defender_update", "updates_check", "gp_refresh", "net_fix", "sfc_scan" };

        FlowLayoutPanel AddRow(string title, string text, string offer, string kind, string label) { return AddRow(title, text, offer, kind, label, ""); }

        // A button's last press: by its offer first (so a refusal shows), else that kind's (for that app) newest
        FlowLayoutPanel AddRow(string title, string text, string offer, string kind, string label, string what)
        {
            var row = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Width = 396, Padding = new Padding(16, 10, 12, 10), Margin = new Padding(0) };
            row.Controls.Add(new Label { Text = title, Font = new Font("Segoe UI Semibold", 10f), AutoSize = true, MaximumSize = new Size(360, 0), ForeColor = Look.Text });
            row.Controls.Add(new Label { Text = text, AutoSize = true, MaximumSize = new Size(360, 0), ForeColor = Look.Muted, Margin = new Padding(3, 2, 3, 4) });
            string state; Dictionary<string, object> press = null;
            if (!string.IsNullOrEmpty(offer)) model.ByOffer.TryGetValue(offer, out press);
            if (press == null && kind.Length > 0) model.Busy.TryGetValue(kind + "|" + what, out press);
            string st = press != null ? Model.Get(press, "state") : "";
            if (st.Length > 0)
            {
                Note(row, st == "done" ? "Done. " + Model.Get(press, "detail") : st == "refused" ? "Not done: " + Model.Get(press, "detail")
                    : st == "failed" ? "That didn't work: " + Model.Get(press, "detail") : "Working on it. You can close this window.");
                // after an update, no button until Rollcall offers it again; tools can be run again
                if (st == "failed" || st == "refused" || (st == "done" && Array.IndexOf(Again, kind) >= 0)) AddButton(row, offer, kind, label);
            }
            else if (asked.TryGetValue(offer ?? "", out state)) Note(row, state);
            else AddButton(row, offer, kind, label);
            list.Controls.Add(row);
            list.Controls.Add(new Panel { Height = 1, Width = 420, BackColor = Look.Line, Margin = new Padding(0) });
            return row;
        }

        void AddButton(FlowLayoutPanel row, string offer, string kind, string label)
        {
            if (string.IsNullOrEmpty(offer) || label.Length == 0 || asked.ContainsKey(offer)) return;
            string until = model.LimitUntil(askedSince);
            if (until.Length > 0) { Note(row, "You can ask again after " + until + " (IT allows " + model.Limit + " an hour)."); return; }
            var b = Action(row, label, true);
            b.Click += delegate {
                string err = Requests.Send(sid, offer, kind);
                if (err.Length == 0) askedSince++;
                if (kind == "gp_refresh") { try { var p = new ProcessStartInfo("gpupdate.exe", "/target:user /force") { CreateNoWindow = true, UseShellExecute = false }; Process.Start(p); } catch (Exception) { } }
                asked[offer] = err.Length > 0 ? err : "Asked for. Working on it: you can close this window.";
                Draw();
            };
        }

        Button Action(FlowLayoutPanel row, string text, bool primary)
        {
            var b = new Button { Text = text, AutoSize = true, Height = 30, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand, Margin = new Padding(3, 4, 3, 0) };
            b.BackColor = primary ? Look.Blue : Color.White; b.ForeColor = primary ? Color.White : Look.Blue; b.FlatAppearance.BorderColor = Look.Blue;
            row.Controls.Add(b);
            return b;
        }

        void Note(FlowLayoutPanel row, string text)
        {
            row.Controls.Add(new Label { Text = text, AutoSize = true, MaximumSize = new Size(360, 0), ForeColor = Look.Muted, Font = new Font("Segoe UI", 8.5f), Margin = new Padding(3, 4, 3, 0) });
        }

        static string Ago(string iso)
        {
            DateTime t;
            if (!DateTime.TryParse(iso, null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out t)) return "a while ago";
            double m = (DateTime.UtcNow - t).TotalMinutes;
            return m < 2 ? "just now" : m < 90 ? (int)m + " minutes ago" : (int)(m / 60) + " hours ago";
        }

        void CheckAgain() { Requests.Send(sid, "", "refresh"); foot.Text = "Checking again. This takes a minute or two."; }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.F5) { CheckAgain(); return true; }
            return base.ProcessCmdKey(ref msg, keyData);
        }
    }

    class Tray : ApplicationContext
    {
        readonly NotifyIcon icon = new NotifyIcon();
        readonly string sid = Paths.Sid();
        readonly Window window;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        Model model = new Model();
        DateTime stamp = DateTime.MinValue;
        string level = "";

        public Tray()
        {
            window = new Window(sid);
            icon.Visible = true;
            icon.MouseClick += delegate (object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) { if (window.Visible) window.Hide(); else window.Show(model); } };
            var menu = new ContextMenuStrip();
            menu.Items.Add("Open Rollcall", null, delegate { window.Show(model); });
            menu.Items.Add("Check again", null, delegate { Requests.Send(sid, "", "refresh"); });
            icon.ContextMenuStrip = menu;
            Load();
            timer.Interval = 15000; timer.Tick += delegate { Load(); }; timer.Start();
        }

        void Load()
        {
            string path = Path.Combine(Paths.Root(sid), "status.json");
            DateTime t = DateTime.MinValue;
            try { t = File.GetLastWriteTimeUtc(path); } catch (Exception) { }
            if (t == stamp && model.Ok) return;
            stamp = t; model = Model.Load(path);
            if (model.Ok) Requests.Tidy(sid, model.Handled);
            string lv = model.Ok ? model.Level : "green";
            if (lv != level)
            {
                level = lv;
                var old = icon.Icon; icon.Icon = Look.TrayIcon(lv); if (old != null) old.Dispose();
            }
            int n = model.Fixable();
            icon.Text = n == 0 ? "Rollcall: everything's up to date" : "Rollcall: " + n + (n == 1 ? " thing" : " things") + " you can fix";
            window.Update(model);
        }

        protected override void Dispose(bool disposing) { if (disposing) { icon.Visible = false; icon.Dispose(); timer.Dispose(); } base.Dispose(disposing); }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length == 2 && args[0] == "--check")
            {
                // For tests: read a status file as the window would, and say what it would show
                var m = Model.Load(args[1]);
                Console.WriteLine(new JavaScriptSerializer().Serialize(new Dictionary<string, object> {
                    { "ok", m.Ok }, { "level", m.Level }, { "fixable", m.Fixable() }, { "issues", m.Issues.Count }, { "tools", m.Tools.Count }, { "software", m.Software.Count } }));
                return 0;
            }
            bool fresh;
            using (var mx = new Mutex(true, "Local\\RollcallTray", out fresh))
            {
                if (!fresh) return 0;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new Tray());
            }
            return 0;
        }
    }
}
'@ }

function Invoke-AgentUpdate($State, $Offer) {
    # The add-on offers a newer agent only when an admin has turned updates on. The download is checked before
    # anything changes: it must be signed with Rollcall's own key (the public half is built into this script, so
    # a reply changed on the way can't sign one), be the newer version offered, and parse as PowerShell. Before
    # 1.0.53 it was signed with this agent's token, which crosses the network with every report.
    # The old copy is kept as RollcallAgent.ps1.old (PingMonitorAgent.ps1.old before the move). The new one runs
    # from the next report.
    if (-not $Offer -or -not $Offer.version -or -not (Test-NewerVersion ([string]$Offer.version) $AgentVersion)) { return }
    if (-not $UpdateKey -or $UpdateKey -like '__PM_*') { throw "This copy has no update key built in (download it again from Rollcall), so it can't check updates" }
    $dest = Join-Path $DataPath $ScriptName
    # An agent installed with -DataPath somewhere else runs under the name it was installed with (the old one, if it
    # was installed before 1.0.60): update that, or it would never update again
    if ($PSCommandPath -and (Split-Path $PSCommandPath -Parent) -eq $DataPath -and (Split-Path $PSCommandPath -Leaf) -in $OldScriptName, $NewScriptName) { $dest = $PSCommandPath }
    if (-not (Test-Path $dest)) { Write-AgentLog "WARN An update is waiting, but $dest isn't here to update (run the agent from its installed copy)"; return }  # only an installed agent updates itself
    if (@(Get-AgentProcess).Count) { Write-AgentLog 'An update is waiting; another run of the agent is busy (an action, say), so it goes in at the next report'; return }
    $active = if ($script:ActiveServer) { $script:ActiveServer } else { @(Get-ServerList)[0] }
    $uri = $active + '/agent/update?os=windows&sig=rsa&server=' + [uri]::EscapeDataString((@($Server -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object { $_.Trim().TrimEnd('/') }) -join ','))
    if ($IgnoreCertificate) { $uri += '&ignore_cert=1' }
    $params = @{ Uri = $uri; Method = 'Get'; TimeoutSec = 60; UseBasicParsing = $true; Headers = @{ Authorization = "Bearer $($State.token)" } }
    if ($uri -like 'https:*' -and $IgnoreCertificate) {
        if ($PSVersionTable.PSVersion.Major -ge 6) { $params.SkipCertificateCheck = $true }
        else { $prevCb = [Net.ServicePointManager]::ServerCertificateValidationCallback; [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }; $cbSet = $true }
    }
    # -IgnoreCertificate in Windows PowerShell can only be set for the whole process: put it back straight after
    # this one request to Rollcall, so nothing else the agent fetches skips the check (review F14)
    try {
        $raw = if (Test-PinnedUrl $uri) { $p = Invoke-PinnedRequest $uri 'GET' $null $State.token 60; if ($p.status -ne 200) { throw "HTTP $($p.status)" }; $p.bytes }
               else { (Invoke-WebRequest @params).RawContentStream.ToArray() }
    } finally { if ($cbSet) { [Net.ServicePointManager]::ServerCertificateValidationCallback = $prevCb } }
    $got = $null
    try { $got = [Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json } catch { }
    if (-not $got -or -not $got.script -or -not $got.signature) { throw 'The update came without a signature, so it was not installed' }
    $bytes = [Convert]::FromBase64String([string]$got.script)
    if (-not (Test-RollcallSignature $bytes ([string]$got.signature))) { throw 'The update failed its signature check, so it was not installed' }
    $text = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
    if ($text -notmatch "\`$AgentVersion = '([^']+)'" -or $Matches[1] -ne [string]$Offer.version) { throw 'The update is not the version offered, so it was not installed' }
    $errs = $null
    [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errs)
    if ($errs -and $errs.Count) { throw "The update doesn't parse ($($errs[0].Message)), so it was not installed" }
    $new = "$dest.new"
    [IO.File]::WriteAllText($new, $text, (New-Object Text.UTF8Encoding $true))
    # Swapped in with Windows' own ReplaceFile, which keeps the old copy as .old and never leaves the agent's script
    # missing (2.1.10; owner, 25 Dec: "Cannot create a file when that file already exists", then the agent stopped:
    # Move-Item deleted the old copy while another run still had it open, and couldn't put the new one in its place).
    # A file that's briefly busy is tried again; if it still can't be swapped, the old copy stays and it's tried at
    # the next report.
    $done = $false; $why = ''
    for ($try = 1; $try -le 5 -and -not $done; $try++) {
        try { [IO.File]::Replace($new, $dest, "$dest.old", $true); $done = $true }
        catch { $why = $_.Exception.Message; Start-Sleep -Seconds 2 }
    }
    if (-not (Test-Path -LiteralPath $dest)) {   # never leave it without a script to run
        if (Test-Path -LiteralPath $new) { Copy-Item -LiteralPath $new -Destination $dest -Force }
        elseif (Test-Path -LiteralPath "$dest.old") { Copy-Item -LiteralPath "$dest.old" -Destination $dest -Force }
    }
    if (-not $done) { throw "couldn't swap in the new version ($why); still on $AgentVersion, tried again at the next report" }
    Write-AgentLog "Updated the agent from $AgentVersion to $($Offer.version); the new version runs from the next report"
}

function Get-RunLock([string]$Name = 'Global\RollcallAgentRun') {
    # $true once this run holds the one-run-at-a-time lock; $false if another run has it.
    # The scheduled task runs as SYSTEM, and a lock made with Windows' defaults would be SYSTEM's alone, so
    # running the script by hand meanwhile failed with "Access to the path 'Global\RollcallAgentRun' is
    # denied". So it's made for any signed-in user to wait on; one left by an older agent that still can't
    # be opened means a run as SYSTEM is going.
    $m = $null
    try {
        $sec = New-Object Security.AccessControl.MutexSecurity
        foreach ($r in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-11', 'Synchronize, Modify'))) {
            $sec.AddAccessRule((New-Object Security.AccessControl.MutexAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]), [Security.AccessControl.MutexRights]$r[1], 'Allow')))
        }
        $created = $false
        $m = [Threading.Mutex]::new($false, $Name, [ref]$created, $sec)  # Windows PowerShell 5.1
    } catch { $m = $null }
    if (-not $m) { try { $m = [Threading.Mutex]::OpenExisting($Name, [Security.AccessControl.MutexRights]'Synchronize, Modify') } catch { $m = $null } }
    if (-not $m) { try { $m = New-Object Threading.Mutex($false, $Name) } catch { return $false } }  # PowerShell 7: none yet
    $got = $true
    try { $got = $m.WaitOne(0) } catch { $got = $true }  # abandoned by an earlier run that ended without letting go: ours now
    if (-not $got) { $m.Dispose(); return $false }
    $script:RunLock = $m
    return $true
}

$StuckMinutes = 20  # a run going longer than this is stuck (they normally take seconds, at most a few minutes)

function Get-AgentProcess {
    # Other PowerShell processes running this agent (the installed copy, or one run by hand from a console)
    try {
        @(Get-CimInstance -ClassName Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction Stop |
            Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match '(PingMonitorAgent|RollcallAgent)\.ps1' })
    } catch { @() }
}

function Stop-AgentProcess($Processes) {
    foreach ($p in @($Processes)) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop } catch { } }
    if (@($Processes).Count) { Start-Sleep -Milliseconds 500 }
}

function Stop-StuckRun([int]$Minutes = $StuckMinutes) {
    # A run that hangs (a check that never answers) would hold the lock, and Windows lets a scheduled
    # task run for 72 hours, so every later run would skip and the device would stop reporting. Stop it,
    # say which step it was stuck on, and carry on. $true if one was stopped.
    $old = @(Get-AgentProcess | Where-Object { $_.CreationDate -and $_.CreationDate -lt (Get-Date).AddMinutes(-$Minutes) })
    if (-not $old.Count) { return $false }
    $since = ($old | Sort-Object CreationDate | Select-Object -First 1).CreationDate
    $at = ''
    try {
        $step = (Get-Content -LiteralPath (Join-Path $DataPath 'run-step.txt') -Raw -ErrorAction Stop).Trim() -split "`t"
        if ($step[0]) { $at = " at step '$($step[0])'" }
    } catch { }
    Stop-AgentProcess $old
    $msg = "agent: stopped a run stuck$at since {0} ({1} min)" -f $since.ToString('yyyy-MM-dd HH:mm'), [int]((Get-Date) - $since).TotalMinutes
    [void]$script:Errors.Add($msg)
    Write-AgentLog "WARN $msg"
    return $true
}

# ---------------------------------------------------------------------------
# The agent service (1.0.72; agentlive.py in the add-on). Where it's turned on in Rollcall, this agent builds a small
# Windows service from the source below, with the C# compiler that comes with Windows (nothing is downloaded, and
# the source is part of this signed script), installs it, and looks after it after every report: started if it has
# stopped, rebuilt when this script brings a new version, removed when it's turned off. The service keeps a
# connection open to Rollcall, so Rollcall knows within a minute or two when this computer has gone, and that a
# restart Windows announced is a restart. The only thing it accepts from Rollcall is "run the checks now", which
# starts this agent's own scheduled task. It also listens to the event logs for what Rollcall alerts on (1.0.73),
# and starts that task straight away when one of those events is written, so the alert comes within a minute or so.
# The checks, and the reading of the events, stay here, in this script.
# ---------------------------------------------------------------------------
$ServiceName = 'RollcallAgent'
$ServiceExe = 'RollcallService.exe'
$ServiceVersion = '1.9.14'

function Get-ServiceSource { return @'
// The Rollcall agent service (agentlive.py in the add-on). The agent builds it from this source on this computer,
// with the C# compiler that comes with Windows, and installs it when it's turned on in Rollcall. It keeps a
// connection open to Rollcall and sends a small status every 30 seconds, and a goodbye when Windows shuts down or
// restarts, goes to sleep, or the service is stopped. It also listens to the event logs for what Rollcall alerts on
// (the list comes from Rollcall, in service.json) and, when one of those events is written, starts the agent's own
// scheduled task straight away, which reads and reports it as usual. The only thing it accepts from Rollcall is "run
// the checks now", which starts that task too; and, where Rollcall has made this computer a relay for devices on its
// network, checks of those devices (ping, a TCP port, a web page's status, and SNMP: Rollcall's request packets sent on
// to the device's SNMP port, and its replies passed back) and their syslog, passed on to Rollcall. It reads its settings (Rollcall's addresses and this agent's
// token) from service.json beside it, which the agent writes; the folder is open to SYSTEM and Administrators only.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Rollcall
{
    class WatchLog
    {
        public string Log = "";
        public List<int> Ids = new List<int>();
        public bool Critical;
    }

    class LiveConfig
    {
        public List<WatchLog> Watch = new List<WatchLog>();
        public List<string> Services = new List<string>();
        public bool Relay, RelaySyslog;
        public int SyslogPort = 514;
        public List<int> UdpPorts = new List<int>();
        public List<int> TcpPorts = new List<int>();
        public int Logons;
        public string WatchKey = "";
        public string Token = "";
        public List<string> Servers = new List<string>();
        public string Pin = "";
        public int PinPort;
        public bool IgnoreCert;
        public string Task = "";
        public string Agent = "";
        public string SignKey = "";   // Rollcall's public key (1.7.0): each check asked of this relay must be signed with it
        public DateTime Stamp;
        public string Key() { return Token + "|" + string.Join(",", Servers.ToArray()) + "|" + Pin + "|" + PinPort + "|" + IgnoreCert; }
    }

    class RemoteSession
    {
        public string Sid = "", Kind = "", By = "";
        public volatile Process Proc;
        public NamedPipeServerStream Pipe;
        public StreamWriter PipeOut;
        public int HelperPid;
        public volatile bool Closed;
        public readonly object Lock = new object();
        public readonly StringBuilder Buf = new StringBuilder();
    }

    static class RcNative
    {
        [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);
        [StructLayout(LayoutKind.Sequential)] struct WTS_SESSION_INFO { public int SessionId; public IntPtr WinStationName; public int State; }

        [DllImport("sas.dll")] static extern void SendSAS(bool asUser);

        // Ctrl+Alt+Del (1.9.3, owner 29 Dec: "at the login screen, the inability to press CTRL/ALT/DEL makes it impossible
        // to do anything"): Windows' own SendSAS, which a service running as SYSTEM may call when the policy "Allow services
        // to generate software Ctrl+Alt+Del" lets it. That policy is set for the moment it's sent, and what was there before
        // is put back straight after. Returns null when sent, otherwise why not.
        public static string SendCtrlAltDel()
        {
            const string key = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            object before = null; bool had = false;
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64).CreateSubKey(key))
                {
                    before = k.GetValue("SoftwareSASGeneration"); had = before != null;
                    int now = before is int ? (int)before : 0;
                    if (now != 1 && now != 3) k.SetValue("SoftwareSASGeneration", 1, Microsoft.Win32.RegistryValueKind.DWord);
                }
                SendSAS(false);
                return null;
            }
            catch (Exception e) { return e.Message; }
            finally
            {
                try
                {
                    using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64).CreateSubKey(key))
                    {
                        if (had) k.SetValue("SoftwareSASGeneration", before, Microsoft.Win32.RegistryValueKind.DWord);
                        else k.DeleteValue("SoftwareSASGeneration", false);
                    }
                }
                catch { }
            }
        }

        // The console session if someone's using it (WTSActive), else the first active Remote Desktop session, else the console
        public static uint ActiveSession(out bool rdp)
        {
            rdp = false;
            uint console = WTSGetActiveConsoleSessionId();
            IntPtr info; int n;
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out info, out n)) return console;
            try
            {
                int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                bool consoleActive = false; uint other = 0xFFFFFFFF;
                for (int i = 0; i < n; i++)
                {
                    WTS_SESSION_INFO si = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + (long)i * size), typeof(WTS_SESSION_INFO));
                    if (si.State != 0 || si.SessionId == 0) continue;   // 0: WTSActive; session 0 is services'
                    if ((uint)si.SessionId == console) consoleActive = true;
                    else if (other == 0xFFFFFFFF) other = (uint)si.SessionId;
                }
                if (consoleActive || other == 0xFFFFFFFF) return console;
                rdp = true;
                return other;
            }
            finally { WTSFreeMemory(info); }
        }
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attrs, int level, int type, out IntPtr dup);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr token, int cls, ref uint value, int length);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct STARTUPINFO
        {
            public int cb; public string lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }
        [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessAsUser(IntPtr token, string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        // This program again, as SYSTEM, in the session at the computer's screen: the service's own token, moved to that
        // session (SYSTEM may), so it can see the sign-in and UAC screens too
        public static int LaunchInSession(uint session, string cmd)
        {
            IntPtr tok, dup;
            if (!OpenProcessToken(Process.GetCurrentProcess().Handle, 0x0002 | 0x0008 | 0x0001 | 0x0080 | 0x0100, out tok)) throw new Exception("OpenProcessToken failed (" + Marshal.GetLastWin32Error() + ")");
            try
            {
                if (!DuplicateTokenEx(tok, 0x02000000, IntPtr.Zero, 2, 1, out dup)) throw new Exception("DuplicateTokenEx failed (" + Marshal.GetLastWin32Error() + ")");
                try
                {
                    uint sess = session;
                    if (!SetTokenInformation(dup, 12, ref sess, 4)) throw new Exception("couldn't move to the screen's session (" + Marshal.GetLastWin32Error() + ")");
                    STARTUPINFO si = new STARTUPINFO();
                    si.cb = Marshal.SizeOf(typeof(STARTUPINFO)); si.lpDesktop = "winsta0\\default";
                    PROCESS_INFORMATION pi;
                    if (!CreateProcessAsUser(dup, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x08000000, IntPtr.Zero, null, ref si, out pi))
                        throw new Exception("CreateProcessAsUser failed (" + Marshal.GetLastWin32Error() + ")");
                    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                    return pi.dwProcessId;
                }
                finally { CloseHandle(dup); }
            }
            finally { CloseHandle(tok); }
        }
    }

    // The screen helper: the picture of the screen out, the mouse and keyboard in, and the red bar on the screen
    static class ScreenHelper
    {
        [DllImport("user32.dll", SetLastError = true)] static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
        [DllImport("user32.dll", SetLastError = true)] static extern bool SetThreadDesktop(IntPtr desk);
        [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desk);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int i);
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr ctx);
        [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
        [DllImport("kernel32.dll")] static extern uint SetThreadExecutionState(uint flags);
        [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
        [DllImport("user32.dll")] static extern bool GetCursorInfo(ref CURSORINFO ci);
        [DllImport("user32.dll")] static extern bool DrawIcon(IntPtr hdc, int x, int y, IntPtr icon);
        [StructLayout(LayoutKind.Sequential)] struct POINT { public int x, y; }
        [StructLayout(LayoutKind.Sequential)] struct CURSORINFO { public int cbSize, flags; public IntPtr hCursor; public POINT pt; }
        [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }
        [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo; }
        [StructLayout(LayoutKind.Explicit)] struct InputUnion { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
        [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public InputUnion u; }

        static volatile bool stop, full = true;
        static readonly Queue<Dictionary<string, object>> inq = new Queue<Dictionary<string, object>>();
        static readonly AutoResetEvent inputs = new AutoResetEvent(false);
        static IntPtr desk = IntPtr.Zero;
        static System.Windows.Forms.Form bar;
        static StreamWriter w0;   // to the service, for the sound thread

        public static void Run(string name, string by)
        {
            // In real pixels (1.9.11, owner 30 Dec: on a laptop the sign-in screen was off centre, its right side cut
            // off): unaware of display scaling (125% on many laptops), Windows gives the screen's size shrunk by it, so
            // only the top left of the screen was captured. Before any screen or window call.
            try { if (!SetProcessDpiAwarenessContext(new IntPtr(-4))) SetProcessDPIAware(); }   // per monitor (v2), else system
            catch (EntryPointNotFoundException) { try { SetProcessDPIAware(); } catch { } }    // before Windows 10 1703
            // Asynchronous (1.9.9, owner 29 Dec: "if I don't keep moving the mouse, nothing refreshes"): on a plain
            // handle Windows does one thing at a time, so a picture waited behind the read for the next mouse or key
            NamedPipeClientStream pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            pipe.Connect(15000);
            StreamWriter w = new StreamWriter(pipe, Encoding.ASCII, 1 << 16);
            Thread t = new Thread(delegate() { Banner(by); });
            t.SetApartmentState(ApartmentState.STA); t.IsBackground = true; t.Start();
            w0 = w;
            Thread r = new Thread(delegate() { ReadInput(pipe); });
            r.IsBackground = true; r.Start();
            // The display on (1.9.3, owner 29 Dec: black until a key was pressed: it had gone to sleep), and kept on while connected
            SetThreadExecutionState(0x80000000 | 0x00000002);   // ES_CONTINUOUS | ES_DISPLAY_REQUIRED
            try { INPUT nudge = new INPUT(); nudge.type = 0; nudge.u.mi.dwFlags = 0x0001; SendInput(1, new INPUT[] { nudge }, Marshal.SizeOf(typeof(INPUT))); } catch { }
            System.Drawing.Imaging.ImageCodecInfo jpg = null;
            foreach (System.Drawing.Imaging.ImageCodecInfo c in System.Drawing.Imaging.ImageCodecInfo.GetImageEncoders()) if (c.MimeType == "image/jpeg") jpg = c;
            System.Drawing.Imaging.EncoderParameters ep = new System.Drawing.Imaging.EncoderParameters(1);
            ep.Param[0] = new System.Drawing.Imaging.EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 55L);
            // (1.9.5, owner 29 Dec: "Couldn't capture the screen: The handle is invalid") the picture and the input come
            // from a thread of their own on the desktop that has the keyboard (the user's, or the sign-in and lock
            // screen's). A thread can only move to another desktop while it has nothing on it, so when the desktop
            // changes, a new thread takes over rather than the old one trying to move.
            Worker cur = null;
            while (!stop)
            {
                string dn = InputDesktopName();
                if (cur == null || !cur.alive || (dn != null && dn != cur.name))
                {
                    if (cur != null) cur.quit = true;
                    Worker nw = new Worker(); nw.name = dn; nw.w = w; nw.jpg = jpg; nw.ep = ep;
                    Thread wt = new Thread(delegate() { nw.Run(); }); wt.IsBackground = true; wt.Start();
                    if (cur != null && !cur.alive && cur.failed) Thread.Sleep(2000);   // couldn't attach: not in a tight loop
                    cur = nw;
                }
                Thread.Sleep(400);
            }
            try { if (bar != null) bar.Invoke(new System.Windows.Forms.MethodInvoker(delegate { bar.Close(); })); } catch { }
        }

        static string lastNote = "";
        static void Send(StreamWriter w, string line)
        {
            lock (w)
            {
                if (line.StartsWith("N ")) { if (line == lastNote) return; lastNote = line; }
                try { w.Write(line + "\n"); w.Flush(); } catch (IOException) { stop = true; } catch (ObjectDisposedException) { stop = true; }
            }
        }

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr h, int index, StringBuilder buf, int len, out int need);
        static string InputDesktopName()
        {
            IntPtr d = OpenInputDesktop(0, false, 0x0001);   // DESKTOP_READOBJECTS: just its name
            if (d == IntPtr.Zero) return null;
            try { StringBuilder b = new StringBuilder(256); int need; return GetUserObjectInformation(d, 2, b, 512, out need) ? b.ToString() : null; }
            finally { CloseDesktop(d); }
        }

        class Worker
        {
            int stalls, ticks, good;
            DateTime judge = DateTime.UtcNow.AddSeconds(2);
            // Auto: every 2 seconds, a step down when updates were held back more than a quarter of the time or took
            // over 600 ms to be drawn; a step up after 10 seconds that kept up easily (under 200 ms, nothing held)
            void Judge()
            {
                judge = DateTime.UtcNow.AddSeconds(2);
                long rtt; lock (flow) { rtt = rttN > 0 ? rttSum / rttN : 0; rttSum = 0; rttN = 0; }
                bool slow = ticks > 0 && stalls * 4 > ticks || rtt > 600;
                bool easy = stalls == 0 && rtt > 0 && rtt < 200;
                stalls = 0; ticks = 0;
                if (slow && level < LW.Length - 1) { level++; good = 0; full = true; }
                else if (easy && level > 0 && ++good >= 5) { level--; good = 0; full = true; }
                else if (!easy) good = 0;
            }
            public volatile bool quit, alive = true, failed;
            public string name;
            public StreamWriter w;
            public System.Drawing.Imaging.ImageCodecInfo jpg;
            public System.Drawing.Imaging.EncoderParameters ep;

            public void Run()
            {
                IntPtr d = OpenInputDesktop(0, false, 0x10000000);
                if (d == IntPtr.Zero || !SetThreadDesktop(d))
                {
                    int e = Marshal.GetLastWin32Error();
                    if (d != IntPtr.Zero) CloseDesktop(d);
                    failed = true; alive = false;
                    Send(w, "N Couldn't open the screen's desktop (" + (name ?? "?") + ", Windows error " + e + ")");
                    return;
                }
                int blanks = 0, fails = 0;
                bool told = false;
                DateTime next = DateTime.UtcNow, key = DateTime.UtcNow;
                int[] prev = null; int pw = 0, ph = 0;
                long epQ = 0;
                try
                {
                    while (!stop && !quit)
                    {
                        DoInputs();
                        if (DateTime.UtcNow >= next)
                        {
                            // (1.9.6, owner 29 Dec: "can it go higher than 1fps?") up to about 15 pictures a second; after the
                            // first, only the parts of the screen that changed are sent (64-pixel squares, run together
                            // along each row), compared pixel for pixel with what was last sent. The whole screen again
                            // when most of it changed, when the page asks, and every 30 seconds in case anything was missed.
                            next = DateTime.UtcNow.AddMilliseconds(66);
                            System.Drawing.Bitmap frame; int vw, vh; bool blank;
                            string err;
                            if (Grab(out frame, out vw, out vh, out blank, out err))
                            {
                                using (frame)
                                {
                                    if (fails >= 10 || !told) { Send(w, "N "); told = true; }   // the picture's back: any old note goes
                                    fails = 0;

                                    string sl = ScreensLine();
                                    if (sl != lastScreens) { lastScreens = sl; Send(w, sl); }
                                    string ql = "Q " + qMode + " " + level;
                                    if (ql != lastQ) { lastQ = ql; Send(w, ql); }
                                    bool held = Congested();
                                    if (held) stalls++;
                                    ticks++;
                                    if (qMode < 0 && DateTime.UtcNow >= judge) Judge();
                                    if (ep == null || epQ != LQ[level])
                                    {
                                        epQ = LQ[level];
                                        ep = new System.Drawing.Imaging.EncoderParameters(1);
                                        ep.Param[0] = new System.Drawing.Imaging.EncoderParameter(System.Drawing.Imaging.Encoder.Quality, epQ);
                                    }
                                    int fw = frame.Width, fh = frame.Height;
                                    if (!held)   // held back: the changes wait, compared with what was last sent, so nothing is lost
                                    {
                                        int[] px = Pixels(frame);
                                        // All black: a session with no display, or one locked with its display off. Every
                                        // 5th pixel is looked at (1.9.9, owner 29 Dec: a black wallpaper with icons on it was
                                        // called blank when 49 points were), and said once, as a note
                                        if (Blank(px)) { blanks++; if (blanks == 30) Send(w, "N The picture is blank: this session may be locked with its display off, or disconnected"); }
                                        else if (blanks >= 30) { blanks = 0; Send(w, "N "); }
                                        else blanks = 0;
                                        bool whole = full || prev == null || fw != pw || fh != ph || DateTime.UtcNow >= key;
                                        string line = whole ? null : Changes(frame, px, prev, fw, fh, jpg, ep, vw, vh);
                                        if (line == "") { }                       // nothing changed
                                        else if (line != null) Send(w, "U " + Sent(line.Length) + line.Substring(1));
                                        else
                                        {
                                            full = false; key = DateTime.UtcNow.AddSeconds(30);
                                            string j64 = Jpeg(frame, new System.Drawing.Rectangle(0, 0, fw, fh), jpg, ep);
                                            Send(w, "F " + Sent(j64.Length) + " " + vw + " " + vh + " " + j64);
                                        }
                                        prev = px; pw = fw; ph = fh;
                                    }
                                }
                            }
                            else if (++fails == 10) Send(w, "N Couldn't capture the screen (" + (name ?? "?") + " desktop): " + err.Replace("\n", " "));
                        }
                        int wait = (int)(next - DateTime.UtcNow).TotalMilliseconds;
                        inputs.WaitOne(Math.Max(1, Math.Min(30, wait)));
                    }
                }
                finally { alive = false; CloseDesktop(d); }
            }
        }

        const int Tile = 64;

        static bool Blank(int[] px)
        {
            for (int i = 0; i < px.Length; i += 5)   // every 5th pixel (rows shift, so every column is seen)
            {
                int c = px[i];
                if (((c >> 16) & 0xFF) > 8 || ((c >> 8) & 0xFF) > 8 || (c & 0xFF) > 8) return false;
            }
            return true;
        }

        static int[] Pixels(System.Drawing.Bitmap b)
        {
            System.Drawing.Rectangle r = new System.Drawing.Rectangle(0, 0, b.Width, b.Height);
            System.Drawing.Imaging.BitmapData bd = b.LockBits(r, System.Drawing.Imaging.ImageLockMode.ReadOnly, System.Drawing.Imaging.PixelFormat.Format32bppRgb);
            try
            {
                int[] px = new int[b.Width * b.Height];
                for (int y = 0; y < b.Height; y++)
                    Marshal.Copy(new IntPtr(bd.Scan0.ToInt64() + (long)y * bd.Stride), px, y * b.Width, b.Width);
                return px;
            }
            finally { b.UnlockBits(bd); }
        }

        static string Jpeg(System.Drawing.Bitmap b, System.Drawing.Rectangle r, System.Drawing.Imaging.ImageCodecInfo jpg, System.Drawing.Imaging.EncoderParameters ep)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                if (r.X == 0 && r.Y == 0 && r.Width == b.Width && r.Height == b.Height) b.Save(ms, jpg, ep);
                else using (System.Drawing.Bitmap part = b.Clone(r, System.Drawing.Imaging.PixelFormat.Format24bppRgb)) part.Save(ms, jpg, ep);
                return Convert.ToBase64String(ms.ToArray());
            }
        }

        // The changed parts as one line: "U <screen w> <screen h> <picture w> <picture h> <x> <y> <w> <h> <jpeg> ...";
        // "" if nothing changed, null if so much changed that the whole picture is better
        static string Changes(System.Drawing.Bitmap b, int[] px, int[] prev, int fw, int fh,
                              System.Drawing.Imaging.ImageCodecInfo jpg, System.Drawing.Imaging.EncoderParameters ep, int vw, int vh)
        {
            int tx = (fw + Tile - 1) / Tile, ty = (fh + Tile - 1) / Tile, n = 0;
            bool[] ch = new bool[tx * ty];
            for (int j = 0; j < ty; j++)
                for (int i = 0; i < tx; i++)
                {
                    int x0 = i * Tile, y0 = j * Tile, x1 = Math.Min(fw, x0 + Tile), y1 = Math.Min(fh, y0 + Tile);
                    bool c = false;
                    for (int y = y0; y < y1 && !c; y++)
                    {
                        int o = y * fw;
                        for (int x = x0; x < x1; x++) if (px[o + x] != prev[o + x]) { c = true; break; }
                    }
                    if (c) { ch[j * tx + i] = true; n++; }
                }
            if (n == 0) return "";
            if (n * 2 > tx * ty) return null;
            StringBuilder sb = new StringBuilder("U " + vw + " " + vh + " " + fw + " " + fh);
            for (int j = 0; j < ty; j++)
                for (int i = 0; i < tx; i++)
                {
                    if (!ch[j * tx + i]) continue;
                    int k = i;
                    while (k + 1 < tx && ch[j * tx + k + 1]) k++;
                    int x0 = i * Tile, y0 = j * Tile;
                    System.Drawing.Rectangle r = new System.Drawing.Rectangle(x0, y0, Math.Min(fw, (k + 1) * Tile) - x0, Math.Min(fh, y0 + Tile) - y0);
                    sb.Append(' ').Append(r.X).Append(' ').Append(r.Y).Append(' ').Append(r.Width).Append(' ').Append(r.Height).Append(' ').Append(Jpeg(b, r, jpg, ep));
                    i = k;
                }
            return sb.ToString();
        }

        static System.Drawing.Bitmap cap;   // reused from one picture to the next while the screen's size stays the same
        static volatile int pick = -1;      // the screen shown: -1 for all of them
        // Picture quality (1.9.8, owner 29 Dec: "try high and bring it down until it's stable but also possibly have an
        // option to select quality manually"): widest picture and JPEG quality, Sharp (full size) to Fast
        static readonly int[] LW = { 16384, 1920, 1600, 1280, 1024 };
        static readonly long[] LQ = { 80, 70, 60, 50, 40 };
        static volatile int qMode = -1, level = 0;   // qMode -1: Auto, starting Sharp and stepping down while the link can't keep up
        static string lastQ = "";
        // What's been sent and not yet drawn by the page (it says, a few times a second): sequence, when, size
        static readonly object flow = new object();
        static readonly Queue<long[]> unacked = new Queue<long[]>();
        static long seqSent, acksSeen, rttSum, rttN;
        static void Acked(long n)
        {
            lock (flow)
            {
                acksSeen++;
                long now = DateTime.UtcNow.Ticks, t = 0;
                while (unacked.Count > 0 && unacked.Peek()[0] <= n) t = unacked.Dequeue()[1];
                if (t > 0) { rttSum += (now - t) / TimeSpan.TicksPerMillisecond; rttN++; }
            }
        }
        // Whether to hold back an update: too much is on its way already (a page that has never answered isn't waited for)
        static bool Congested()
        {
            lock (flow)
            {
                if (acksSeen == 0 || unacked.Count == 0) return false;
                long bytes = 0; foreach (long[] u in unacked) bytes += u[2];
                long age = (DateTime.UtcNow.Ticks - unacked.Peek()[1]) / TimeSpan.TicksPerMillisecond;
                return bytes > 600 * 1024 || age > 1000;
            }
        }
        static long Sent(int bytes) { lock (flow) { seqSent++; unacked.Enqueue(new long[] { seqSent, DateTime.UtcNow.Ticks, bytes }); if (unacked.Count > 500) unacked.Dequeue(); return seqSent; } }
        static System.Drawing.Rectangle shown, virt;
        static string lastScreens = "";
        static System.Drawing.Rectangle[] Screens()
        {
            try
            {
                System.Windows.Forms.Screen[] sc = System.Windows.Forms.Screen.AllScreens;
                Array.Sort(sc, (p, q) => p.Bounds.X != q.Bounds.X ? p.Bounds.X.CompareTo(q.Bounds.X) : p.Bounds.Y.CompareTo(q.Bounds.Y));   // left to right
                System.Drawing.Rectangle[] r = new System.Drawing.Rectangle[sc.Length];
                for (int i = 0; i < sc.Length; i++) r[i] = sc[i].Bounds;
                return r;
            }
            catch { return new System.Drawing.Rectangle[0]; }
        }
        // The screens, when they change: "S <picked> w,h;w,h;..." (left to right), for the page's screen buttons
        static string ScreensLine()
        {
            System.Drawing.Rectangle[] all = Screens();
            StringBuilder b = new StringBuilder("S " + pick);
            for (int i = 0; i < all.Length; i++) b.Append(i == 0 ? " " : ";").Append(all[i].Width).Append(',').Append(all[i].Height);
            return b.ToString();
        }
        static bool Grab(out System.Drawing.Bitmap frame, out int vw, out int vh, out bool blank, out string err)
        {
            frame = null; blank = false; err = "";
            int vx = GetSystemMetrics(76), vy = GetSystemMetrics(77);
            vw = GetSystemMetrics(78); vh = GetSystemMetrics(79);
            if (vw <= 0 || vh <= 0) return false;
            virt = new System.Drawing.Rectangle(vx, vy, vw, vh);
            // One screen of several (1.9.7, owner 29 Dec: "an option to select which screen"): its own part of the desktop
            System.Drawing.Rectangle[] all = Screens();
            if (pick >= 0 && pick < all.Length) { vx = all[pick].X; vy = all[pick].Y; vw = all[pick].Width; vh = all[pick].Height; }
            shown = new System.Drawing.Rectangle(vx, vy, vw, vh);
            try
            {
                if (cap == null || cap.Width != vw || cap.Height != vh) { if (cap != null) cap.Dispose(); cap = new System.Drawing.Bitmap(vw, vh, System.Drawing.Imaging.PixelFormat.Format32bppRgb); }
                System.Drawing.Bitmap bmp = cap;
                {
                    using (System.Drawing.Graphics g = System.Drawing.Graphics.FromImage(bmp))
                    {
                        g.CopyFromScreen(vx, vy, 0, 0, new System.Drawing.Size(vw, vh), System.Drawing.CopyPixelOperation.SourceCopy);
                        CURSORINFO ci = new CURSORINFO(); ci.cbSize = Marshal.SizeOf(typeof(CURSORINFO));
                        if (GetCursorInfo(ref ci) && ci.flags == 1)
                        {
                            IntPtr hdc = g.GetHdc();
                            try { DrawIcon(hdc, ci.pt.x - vx, ci.pt.y - vy, ci.hCursor); } finally { g.ReleaseHdc(hdc); }
                        }
                    }
                    // The caller's own copy, at most 1600 wide (bilinear, not high quality: it's done up to 15 times a second)
                    int cap0 = LW[level], sw = Math.Min(cap0, vw), sh = sw == vw ? vh : (int)((long)vh * cap0 / vw);
                    frame = new System.Drawing.Bitmap(sw, sh, System.Drawing.Imaging.PixelFormat.Format32bppRgb);
                    using (System.Drawing.Graphics g2 = System.Drawing.Graphics.FromImage(frame))
                    {
                        if (sw == vw) g2.DrawImageUnscaled(bmp, 0, 0);
                        else { g2.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.Bilinear; g2.DrawImage(bmp, 0, 0, sw, sh); }
                    }
                }
                return true;
            }
            catch (Exception e) { err = e.Message; return false; }   // e.g. between desktops: the next try picks the new one
        }

        static void ReadInput(NamedPipeClientStream pipe)
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            StreamReader rd = new StreamReader(pipe, Encoding.UTF8);
            try
            {
                string line;
                while (!stop && (line = rd.ReadLine()) != null)
                {
                    Dictionary<string, object> ev;
                    try { ev = js.Deserialize<Dictionary<string, object>>(line); } catch { continue; }
                    if (ev == null) continue;
                    if (Str(ev, "t") == "stop") break;
                    if (Str(ev, "t") == "full") { full = true; lastScreens = ""; continue; }
                    if (Str(ev, "t") == "scr") { pick = (int)Num(ev, "n"); full = true; continue; }   // which screen (1.9.7): -1 all
                    if (Str(ev, "t") == "ack") { Acked((long)Num(ev, "n")); continue; }              // drawn by the page (1.9.8)
                    if (Str(ev, "t") == "snd")   // sound on or off (1.9.12)
                    {
                        bool want = Str(ev, "on") == "True";
                        if (want && !sndOn) { sndOn = true; Thread st = new Thread(delegate() { Sound(w0); }); st.IsBackground = true; st.Start(); }
                        else if (!want) sndOn = false;
                        continue;
                    }
                    if (Str(ev, "t") == "q") { int v = (int)Num(ev, "v"); if (v >= -1 && v < LW.Length) { qMode = v; if (v >= 0) level = v; full = true; lastQ = ""; } continue; }
                    lock (inq) { if (inq.Count < 1000) inq.Enqueue(ev); }
                    inputs.Set();
                }
            }
            catch { }
            stop = true;
            inputs.Set();
        }

        static string Str(Dictionary<string, object> m, string k) { object v; return m.TryGetValue(k, out v) && v != null ? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) : ""; }
        static double Num(Dictionary<string, object> m, string k) { double d; return double.TryParse(Str(m, k), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out d) ? d : 0; }

        static void DoInputs()
        {
            while (true)
            {
                Dictionary<string, object> ev;
                lock (inq) { if (inq.Count == 0) return; ev = inq.Dequeue(); }
                string t = Str(ev, "t");
                List<INPUT> list = new List<INPUT>();
                if (t == "m")
                {
                    INPUT i = new INPUT(); i.type = 0;
                    // x and y are across the picture: the screen being shown (1.9.7), placed on the whole desktop
                    System.Drawing.Rectangle a = shown, v = virt;
                    double px = a.X + Math.Max(0, Math.Min(1, Num(ev, "x"))) * (a.Width - 1), py = a.Y + Math.Max(0, Math.Min(1, Num(ev, "y"))) * (a.Height - 1);
                    i.u.mi.dx = v.Width > 1 ? (int)((px - v.X) * 65535 / (v.Width - 1)) : 0; i.u.mi.dy = v.Height > 1 ? (int)((py - v.Y) * 65535 / (v.Height - 1)) : 0;
                    i.u.mi.dwFlags = 0x0001 | 0x8000 | 0x4000;
                    list.Add(i);
                    if (ev.ContainsKey("b"))
                    {
                        int b = (int)Num(ev, "b"); bool down = Str(ev, "d") == "True" || Str(ev, "d") == "true";
                        INPUT c = new INPUT(); c.type = 0;
                        c.u.mi.dwFlags = b == 1 ? (down ? 0x0008u : 0x0010u) : b == 2 ? (down ? 0x0020u : 0x0040u) : (down ? 0x0002u : 0x0004u);
                        list.Add(c);
                    }
                }
                else if (t == "w")
                {
                    INPUT i = new INPUT(); i.type = 0; i.u.mi.dwFlags = 0x0800; i.u.mi.mouseData = unchecked((uint)((int)Num(ev, "dy") * 120));
                    list.Add(i);
                }
                else if (t == "k")
                {
                    int vk = (int)Num(ev, "vk"); bool down = Str(ev, "d") == "True" || Str(ev, "d") == "true";
                    if (vk < 1 || vk > 254) continue;
                    INPUT i = new INPUT(); i.type = 1;
                    i.u.ki.wVk = (ushort)vk;   // the virtual key alone (1.9.1): Windows works out the rest
                    bool ext = (vk >= 33 && vk <= 40) || vk == 45 || vk == 46 || vk == 91 || vk == 92 || vk == 93 || vk == 111 || vk == 144;
                    i.u.ki.dwFlags = (ext ? 0x0001u : 0u) | (down ? 0u : 0x0002u);
                    list.Add(i);
                }
                else if (t == "text")
                {
                    foreach (char ch in Str(ev, "s"))
                    {
                        for (int up = 0; up < 2; up++)
                        {
                            INPUT i = new INPUT(); i.type = 1; i.u.ki.wScan = ch; i.u.ki.dwFlags = 0x0004u | (up == 1 ? 0x0002u : 0u);
                            list.Add(i);
                        }
                    }
                }
                if (list.Count > 0) SendInput((uint)list.Count, list.ToArray(), Marshal.SizeOf(typeof(INPUT)));
            }
        }

        // Sound (1.9.12, owner 30 Dec: "How difficult would it be to get Audio passing through the remote session?"):
        // what's playing on the computer's speakers (Windows' own loopback recording of the default output, never a
        // microphone), only while the page asks for it. 16 kHz mono, 16-bit, sent a tenth of a second at a time.
        [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] class MMDeviceEnumeratorCo { }
        [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IMMDeviceEnumerator
        {
            [PreserveSig] int EnumAudioEndpoints(int flow, int mask, out IntPtr devices);
            [PreserveSig] int GetDefaultAudioEndpoint(int flow, int role, out IMMDevice dev);
        }
        [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IMMDevice
        {
            [PreserveSig] int Activate(ref Guid iid, int ctx, IntPtr prm, [MarshalAs(UnmanagedType.IUnknown)] out object o);
        }
        [ComImport, Guid("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IAudioClient
        {
            [PreserveSig] int Initialize(int share, int flags, long buffer, long period, IntPtr format, IntPtr session);
            [PreserveSig] int GetBufferSize(out uint frames);
            [PreserveSig] int GetStreamLatency(out long lat);
            [PreserveSig] int GetCurrentPadding(out uint pad);
            [PreserveSig] int IsFormatSupported(int share, IntPtr format, out IntPtr closest);
            [PreserveSig] int GetMixFormat(out IntPtr format);
            [PreserveSig] int GetDevicePeriod(out long def, out long min);
            [PreserveSig] int Start();
            [PreserveSig] int Stop();
            [PreserveSig] int Reset();
            [PreserveSig] int SetEventHandle(IntPtr ev);
            [PreserveSig] int GetService(ref Guid iid, [MarshalAs(UnmanagedType.IUnknown)] out object o);
        }
        [ComImport, Guid("C8ADBD64-E71E-48a0-A4DE-185C395CD317"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IAudioCaptureClient
        {
            [PreserveSig] int GetBuffer(out IntPtr data, out uint frames, out uint flags, out ulong pos, out ulong qpc);
            [PreserveSig] int ReleaseBuffer(uint frames);
            [PreserveSig] int GetNextPacketSize(out uint frames);
        }
        static volatile bool sndOn;
        const int SND_RATE = 16000, SND_CHUNK = 1600;   // a tenth of a second
        static void HR(int hr, string what) { if (hr < 0) throw new Exception(what + " (0x" + hr.ToString("X8") + ")"); }
        static void Sound(StreamWriter w)
        {
            IAudioClient ac = null; IntPtr fmt = IntPtr.Zero;
            try
            {
                IMMDeviceEnumerator en = (IMMDeviceEnumerator)new MMDeviceEnumeratorCo();
                IMMDevice dev;
                if (en.GetDefaultAudioEndpoint(0, 0, out dev) != 0 || dev == null) throw new Exception("it has no speakers or other sound output turned on");
                Guid iac = new Guid("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2"); object o;
                HR(dev.Activate(ref iac, 23, IntPtr.Zero, out o), "couldn't open its sound output");
                ac = (IAudioClient)o;
                HR(ac.GetMixFormat(out fmt), "couldn't read its sound format");
                int tag = (ushort)Marshal.ReadInt16(fmt, 0), ch = Marshal.ReadInt16(fmt, 2), rate = Marshal.ReadInt32(fmt, 4), bits = Marshal.ReadInt16(fmt, 14);
                bool flt = tag == 3 || (tag == 0xFFFE && Marshal.ReadInt32(fmt, 24) == 3);
                bool pcm = tag == 1 || (tag == 0xFFFE && Marshal.ReadInt32(fmt, 24) == 1);
                if (ch < 1 || rate < 8000 || !((flt && bits == 32) || (pcm && (bits == 16 || bits == 32)))) throw new Exception("its sound format isn't one Rollcall reads");
                HR(ac.Initialize(0, 0x00020000, 10000000, 0, fmt, IntPtr.Zero), "couldn't listen to its sound output");   // shared, loopback, a second's buffer
                Guid icc = new Guid("C8ADBD64-E71E-48a0-A4DE-185C395CD317");
                HR(ac.GetService(ref icc, out o), "couldn't listen to its sound output");
                IAudioCaptureClient cc = (IAudioCaptureClient)o;
                HR(ac.Start(), "couldn't start listening");
                double step = (double)rate / SND_RATE, next = 0, idx = 0;
                int win = Math.Max(1, (int)Math.Round(step));
                float[] hist = new float[win]; float sum = 0, prev = 0; int hi = 0;
                short[] outb = new short[SND_CHUNK]; int on = 0;
                float[] fb = new float[0]; short[] sb = new short[0]; int[] ib = new int[0];
                while (sndOn && !stop)
                {
                    Thread.Sleep(20);
                    uint pk;
                    while (sndOn && cc.GetNextPacketSize(out pk) == 0 && pk > 0)
                    {
                        IntPtr data; uint frames, flags; ulong p1, p2;
                        if (cc.GetBuffer(out data, out frames, out flags, out p1, out p2) != 0) break;
                        int n = (int)frames * ch;
                        bool silent = (flags & 2) != 0;
                        if (!silent)
                        {
                            if (flt) { if (fb.Length < n) fb = new float[n]; Marshal.Copy(data, fb, 0, n); }
                            else if (bits == 16) { if (sb.Length < n) sb = new short[n]; Marshal.Copy(data, sb, 0, n); }
                            else { if (ib.Length < n) ib = new int[n]; Marshal.Copy(data, ib, 0, n); }
                        }
                        for (int f = 0; f < frames; f++)
                        {
                            float x = 0;
                            if (!silent)
                            {
                                for (int c = 0; c < ch; c++) { int k = f * ch + c; x += flt ? fb[k] : bits == 16 ? sb[k] / 32768f : ib[k] / 2147483648f; }
                                x /= ch;
                            }
                            // An average over the last few samples before taking every third or so: no whistle from what's too high to send
                            sum += x - hist[hi]; hist[hi] = x; hi = (hi + 1) % win;
                            float y = sum / win;
                            while (next <= idx)
                            {
                                float v = prev + (y - prev) * (float)(1 - (idx - next));
                                int iv = (int)(Math.Max(-1f, Math.Min(1f, v)) * 32767);
                                outb[on++] = (short)iv;
                                if (on == SND_CHUNK)
                                {
                                    byte[] bytes = new byte[SND_CHUNK * 2];
                                    Buffer.BlockCopy(outb, 0, bytes, 0, bytes.Length);
                                    Send(w, "A " + Convert.ToBase64String(bytes));
                                    on = 0;
                                }
                                next += step;
                            }
                            prev = y; idx += 1;
                        }
                        cc.ReleaseBuffer(frames);
                        if (idx > 1e9) { idx -= 1e9; next -= 1e9; }
                    }
                }
            }
            catch (Exception e) { Send(w, "N No sound: " + e.Message); }
            finally
            {
                sndOn = false;
                try { if (ac != null) ac.Stop(); } catch { }
                if (fmt != IntPtr.Zero) Marshal.FreeCoTaskMem(fmt);
            }
        }

        static void Banner(string by)
        {
            try
            {
                BannerForm f = new BannerForm(by + " (IT) is connected to this screen through Rollcall");   // "and can hear its sound" while sound is on
                bar = f;
                System.Windows.Forms.Application.Run(f);
            }
            catch { }
        }

        class BannerForm : System.Windows.Forms.Form
        {
            public BannerForm(string text)
            {
                FormBorderStyle = System.Windows.Forms.FormBorderStyle.None;
                ShowInTaskbar = false; TopMost = true; Opacity = 0.92;
                BackColor = System.Drawing.Color.FromArgb(185, 28, 28);
                System.Windows.Forms.Label l = new System.Windows.Forms.Label();
                string plain = text; bool heard = false;
                l.Text = text; l.AutoSize = true; l.ForeColor = System.Drawing.Color.White;
                l.Font = new System.Drawing.Font("Segoe UI", 10f, System.Drawing.FontStyle.Bold);
                l.Padding = new System.Windows.Forms.Padding(14, 6, 14, 6);
                Controls.Add(l);
                AutoSize = true; AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
                StartPosition = System.Windows.Forms.FormStartPosition.Manual;
                Load += delegate
                {
                    System.Drawing.Rectangle wa = System.Windows.Forms.Screen.PrimaryScreen.WorkingArea;
                    Location = new System.Drawing.Point(wa.Left + (wa.Width - Width) / 2, wa.Top);
                };
                System.Windows.Forms.Timer keep = new System.Windows.Forms.Timer();
                keep.Interval = 2000; keep.Tick += delegate
                {
                    TopMost = false; TopMost = true; if (stop) Close();
                    if (heard != sndOn)   // whoever is signed in can see when they're being heard as well as seen
                    {
                        heard = sndOn; l.Text = heard ? plain + ", and can hear its sound" : plain;
                        System.Drawing.Rectangle wa = System.Windows.Forms.Screen.PrimaryScreen.WorkingArea;
                        Location = new System.Drawing.Point(wa.Left + (wa.Width - Width) / 2, wa.Top);
                    }
                };
                keep.Start();
            }
            protected override bool ShowWithoutActivation { get { return true; } }
            protected override System.Windows.Forms.CreateParams CreateParams
            {
                get
                {
                    System.Windows.Forms.CreateParams cp = base.CreateParams;
                    cp.ExStyle |= 0x08000000 | 0x00000080 | 0x00000020 | 0x00080000 | 0x00000008;   // no activate, tool window, click-through, layered, topmost
                    return cp;
                }
            }
        }
    }

    public class AgentService : ServiceBase
    {
        public const string Version = "1.9.14";
        const int StatusEvery = 30, PostEvery = 60;

        readonly string cfgPath, logPath;
        readonly object logLock = new object(), sendLock = new object(), byeLock = new object();
        readonly ManualResetEvent wake = new ManualResetEvent(false);
        readonly Random rnd = new Random();
        readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };   // 1.8.3: was 2 MB
        volatile LiveConfig cfg;
        volatile bool stopping, sleeping;
        volatile ClientWebSocket ws;
        bool console;
        Thread worker;
        DateTime lastRun = DateTime.MinValue;
        string lastProblem = "";
        // Event log watching, and starting the agent's run early
        readonly object runLock = new object();
        readonly List<EventLogWatcher> watchers = new List<EventLogWatcher>();
        readonly Queue<DateTime> logonFails = new Queue<DateTime>(), earlyRuns = new Queue<DateTime>();
        string watchKey = null, runWhy = "", lastWhy = "";
        int logonThreshold;
        DateTime runDue = DateTime.MinValue, logonTold = DateTime.MinValue, lastWhyAt = DateTime.MinValue;
        Timer runTimer;
        const int RunGap = 60, EarlyPerHour = 12, LogonWindow = 300;
        // Relay: checks Rollcall asks for, a few at a time; syslog received here, passed on every 2 seconds
        readonly SemaphoreSlim probeSlots = new SemaphoreSlim(16);
        readonly object syslogLock = new object();
        readonly List<Dictionary<string, object>> syslogLines = new List<Dictionary<string, object>>();
        UdpClient syslogSock;
        long syslogIn;
        readonly HashSet<string> syslogFrom = new HashSet<string>();
        Thread syslogThread;
        ulong lastIdle, lastKernel, lastUser;

        public AgentService(string dir)
        {
            ServiceName = "RollcallAgent";
            CanStop = true; CanShutdown = true; CanHandlePowerEvent = true; AutoLog = false;
            cfgPath = Path.Combine(dir, "service.json");
            logPath = Path.Combine(dir, "service.log");
        }

        public static void Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--version") { Console.WriteLine(Version); return; }
            // The screen helper (1.9.0): started by the service, as the computer's account, in the session at the
            // computer's screen, for one remote session; it talks only to the service, over a pipe only SYSTEM can open
            if (args.Length > 2 && args[0] == "--screen" && args[1].StartsWith("RollcallScreen-"))
            {
                string by = "IT";
                try { by = Encoding.UTF8.GetString(Convert.FromBase64String(args[2])); } catch { }
                ScreenHelper.Run(args[1], by);
                return;
            }
            string dir = Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location);
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            ServicePointManager.Expect100Continue = false;
            if (args.Length > 0 && args[0] == "--console")
            {
                // For troubleshooting, as an administrator: the same as the service, in this window, until "stop"
                AgentService con = new AgentService(args.Length > 1 ? args[1] : dir);
                con.console = true;
                ServicePointManager.ServerCertificateValidationCallback = con.CheckCertificate;
                con.OnStart(args);
                Console.WriteLine("Running. Type stop (or shutdown, sleep, wake) and Enter.");
                string line;
                while ((line = Console.ReadLine()) != null)
                {
                    line = line.Trim();
                    if (line == "stop") { con.Goodbye("stopped", true); return; }
                    if (line == "shutdown") { con.Goodbye("shutdown", true); return; }
                    if (line == "sleep") con.Goodbye("sleep", false);
                    if (line == "wake") con.OnPowerEvent(PowerBroadcastStatus.ResumeSuspend);
                }
                con.Goodbye("stopped", true);
                return;
            }
            AgentService svc = new AgentService(dir);
            ServicePointManager.ServerCertificateValidationCallback = svc.CheckCertificate;
            ServiceBase.Run(svc);
        }

        protected override void OnStart(string[] args)
        {
            Log("Started (version " + Version + ")");
            runTimer = new Timer(RunTick, null, 2000, 2000);
            worker = new Thread(Loop);
            worker.IsBackground = true;
            worker.Start();
        }

        protected override void OnStop() { StopWithin("stopped"); }
        protected override void OnShutdown() { StopWithin("shutdown"); }

        // Telling Rollcall and closing the event log watchers, but never holding up Windows' stop for more than
        // 10 seconds (1.7.1, owner 14 Dec: one sat in Stop Pending; a watcher's close waits for an event being handled)
        void StopWithin(string reason)
        {
            Thread t = new Thread(delegate () { try { Goodbye(reason, true); } catch { } try { StopWatchers(); } catch { } });
            t.IsBackground = true;
            t.Start();
            if (!t.Join(10000)) Log("Stopping took over 10 seconds: stopped without waiting any longer");
        }

        protected override bool OnPowerEvent(PowerBroadcastStatus status)
        {
            if (status == PowerBroadcastStatus.Suspend) Goodbye("sleep", false);
            else if (status == PowerBroadcastStatus.ResumeSuspend || status == PowerBroadcastStatus.ResumeAutomatic)
            {
                if (sleeping) Log("Woke up: connecting again");
                sleeping = false;
                wake.Set();
            }
            return true;
        }

        // ---- the connection ---------------------------------------------------------------------------------------
        void Loop()
        {
            // Not every computer at the same moment (after Rollcall restarts, or a power cut)
            Pause(rnd.Next(1000, 8000));
            int fails = 0;
            DateTime wsAgain = DateTime.MinValue;
            while (!stopping)
            {
                if (sleeping) { Pause(60000); continue; }
                LiveConfig c = LoadConfig();
                if (c == null) { Pause(30000); continue; }
                bool wsTried = false, wsDone = false;
                if (DateTime.UtcNow >= wsAgain)
                {
                    foreach (string srv in c.Servers)
                    {
                        if (stopping || sleeping) break;
                        wsTried = true;
                        try { RunWebSocket(c, srv); wsDone = true; break; }
                        catch (Exception e) { Problem("Couldn't keep a connection to " + srv + ": " + Why(e)); }
                    }
                }
                if (wsDone) { fails = 0; Pause(rnd.Next(2000, 6000)); continue; }
                if (stopping || sleeping) continue;
                // No WebSocket: post the status instead (something in between may not carry WebSockets)
                bool posted = false;
                foreach (string srv in c.Servers)
                {
                    try { Post(c, srv, Status(c, "status"), 15000); posted = true; Problem(""); break; }
                    catch (Exception e) { Problem("Couldn't reach " + srv + ": " + Why(e)); }
                }
                if (posted)
                {
                    fails = 0;
                    // Rollcall answers posts but not WebSockets: try a WebSocket again in 10 minutes
                    if (wsTried) { wsAgain = DateTime.UtcNow.AddMinutes(10); Log("Posting the status every minute instead of keeping a connection open"); }
                    Pause(PostEvery * 1000);
                    continue;
                }
                wsAgain = DateTime.MinValue;  // Rollcall itself isn't there: try everything again next time
                fails++;
                Pause((Math.Min(300, 5 << Math.Min(fails, 6)) + rnd.Next(0, 10)) * 1000);
            }
        }

        volatile bool liveTls;   // this connection is over HTTPS (1.9.13): remote sessions open only then

        void RunWebSocket(LiveConfig c, string srv)
        {
            Uri u = new Uri(srv.TrimEnd('/') + "/agent/live");
            liveTls = u.Scheme == "https";
            Uri wsUri = new Uri((u.Scheme == "https" ? "wss" : "ws") + "://" + u.Authority + u.PathAndQuery);
            ClientWebSocket sock = new ClientWebSocket();
            try
            {
                sock.Options.SetRequestHeader("Authorization", "Bearer " + c.Token);
                sock.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
                using (CancellationTokenSource cts = new CancellationTokenSource(15000))
                    sock.ConnectAsync(wsUri, cts.Token).Wait();
                ws = sock;
                Log("Connected to " + srv);
                lastProblem = "";
                Send(sock, Status(c, "hello"));
                Task recv = Task.Factory.StartNew(delegate { Receive(sock); }, TaskCreationOptions.LongRunning);
                DateTime next = DateTime.UtcNow.AddSeconds(StatusEvery);
                while (!stopping && !sleeping && sock.State == WebSocketState.Open && !recv.IsCompleted)
                {
                    LiveConfig now = LoadConfig();
                    if (now == null || now.Key() != c.Key()) { Log("Settings changed: connecting again"); break; }
                    c = now;
                    if (DateTime.UtcNow >= next) { Send(sock, Status(c, "status")); next = DateTime.UtcNow.AddSeconds(StatusEvery); }
                    Pause(1000);
                }
                RemoteEndAll();   // a remote session doesn't outlive the connection it came on (1.9.0)
                if (!stopping && !sleeping)
                {
                    if (sock.State == WebSocketState.Open) Close(sock);
                    else Log("Connection to " + srv + " ended" + (sock.CloseStatusDescription != null ? " (" + sock.CloseStatusDescription + ")" : ""));
                }
            }
            finally
            {
                lock (byeLock) { if (ws == sock) ws = null; }
                try { sock.Dispose(); } catch { }
            }
        }

        void Receive(ClientWebSocket sock)
        {
            byte[] buf = new byte[8192];
            try
            {
                while (sock.State == WebSocketState.Open)
                {
                    MemoryStream ms = new MemoryStream();
                    WebSocketReceiveResult r;
                    do
                    {
                        r = sock.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None).Result;
                        if (r.MessageType == WebSocketMessageType.Close)
                        {
                            try { sock.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None).Wait(2000); } catch { }
                            return;
                        }
                        ms.Write(buf, 0, r.Count);
                        if (ms.Length > 65536) return;
                    } while (!r.EndOfMessage);
                    if (r.MessageType == WebSocketMessageType.Text) Handle(Encoding.UTF8.GetString(ms.ToArray()));
                }
            }
            catch (Exception) { }
            wake.Set();
        }

        void Handle(string text)
        {
            Dictionary<string, object> m;
            try { m = json.Deserialize<Dictionary<string, object>>(text); } catch { return; }
            object kind = null;
            if (m != null && m.TryGetValue("type", out kind) && (kind as string) == "run") RequestRun("Rollcall asked for the checks now", false);
            if (m != null && (kind as string) == "remote_open") { LiveConfig rc = cfg; if (rc != null) RemoteOpen(rc, m); return; }
            if (m != null && (kind as string) == "remote_in") { RemoteIn(m); return; }
            if (m != null && (kind as string) == "remote_close") { RemoteSession rs; lock (remote) { remote.TryGetValue(Text(m, "sid"), out rs); } if (rs != null) RemoteEnd(rs, null); return; }
            if (m != null && (kind as string) == "probe")
            {
                LiveConfig c = cfg;
                if (c == null) return;
                // Signed by Rollcall for this computer, with an expiry (1.7.0, security review R2): before, anyone who
                // could change the connection on the way could ask a relay to check any address and port
                string why;
                Dictionary<string, object> pm = SignedProbe(c, m, out why);
                if (pm == null)
                {
                    Dictionary<string, object> r = new Dictionary<string, object>();
                    r["type"] = "probe_result"; r["id"] = m.ContainsKey("id") ? m["id"] : 0; r["ok"] = false; r["detail"] = why;
                    Problem("A check asked of this relay wasn't done: " + why);
                    Reply(r);
                    return;
                }
                // Only a computer Rollcall has made a relay does checks for it; its own logs, any computer (1.8.2)
                if (Text(pm, "kind") != "logs" && !c.Relay) return;
                ThreadPool.QueueUserWorkItem(delegate { Probe(pm); });
            }
        }

        Dictionary<string, object> SignedProbe(LiveConfig c, Dictionary<string, object> m, out string why)
        {
            return SignedFor(c, m, out why, "rollcall-probe/1\n");
        }

        // What it's signed for (1.9.0): a relay's check, or a remote session ("rollcall-remote/1")
        Dictionary<string, object> SignedFor(LiveConfig c, Dictionary<string, object> m, out string why, string prefix)
        {
            why = "it wasn't signed by Rollcall";
            object p, sg;
            if (!m.TryGetValue("p", out p) || !(p is string) || !m.TryGetValue("sig", out sg) || !(sg is string)) return null;
            if (!Signed(c.SignKey, Encoding.UTF8.GetBytes(prefix + (string)p), (string)sg)) { why = "its signature isn't Rollcall's"; return null; }
            Dictionary<string, object> pm;
            try { pm = json.Deserialize<Dictionary<string, object>>((string)p); } catch { pm = null; }
            if (pm == null) { why = "not a check"; return null; }
            string tag;
            using (SHA256 h = SHA256.Create())
                tag = BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(c.Token))).Replace("-", "").ToLowerInvariant().Substring(0, 16);
            if (Text(pm, "device") != tag) { why = "it was for another computer"; return null; }
            object e;
            long expires = 0;
            if (pm.TryGetValue("expires", out e) && (e is int || e is long)) expires = Convert.ToInt64(e);
            if (expires < (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds) { why = "it had expired"; return null; }
            return pm;
        }

        // RSASSA-PKCS1-v1_5 with SHA-256 (as the agent's Test-RollcallSignature): the whole expected block is built and
        // compared byte for byte, so nothing in the signature is parsed
        static bool Signed(string keyB64, byte[] data, string sigB64)
        {
            try
            {
                if (string.IsNullOrEmpty(keyB64) || keyB64.StartsWith("__PM_") || string.IsNullOrEmpty(sigB64)) return false;
                byte[] nb = Convert.FromBase64String(keyB64), sb = Convert.FromBase64String(sigB64);
                int k = nb.Length;
                if (k < 256 || sb.Length != k) return false;
                System.Numerics.BigInteger n = Big(nb), s = Big(sb);
                if (s >= n) return false;
                byte[] le = System.Numerics.BigInteger.ModPow(s, 65537, n).ToByteArray();
                byte[] got = new byte[k];
                for (int i = 0; i < le.Length; i++)
                {
                    if (i < k) got[k - 1 - i] = le[i];
                    else if (le[i] != 0) return false;
                }
                byte[] hash;
                using (SHA256 h = SHA256.Create()) hash = h.ComputeHash(data);
                byte[] t = new byte[] { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
                byte[] want = new byte[k];
                want[0] = 0; want[1] = 1;
                int ps = k - 3 - t.Length - hash.Length;
                if (ps < 8) return false;
                for (int i = 0; i < ps; i++) want[2 + i] = 0xff;
                want[2 + ps] = 0;
                Buffer.BlockCopy(t, 0, want, 3 + ps, t.Length);
                Buffer.BlockCopy(hash, 0, want, 3 + ps + t.Length, hash.Length);
                int diff = 0;
                for (int i = 0; i < k; i++) diff |= got[i] ^ want[i];
                return diff == 0;
            }
            catch { return false; }
        }

        static System.Numerics.BigInteger Big(byte[] b)
        {
            byte[] le = new byte[b.Length + 1];
            for (int i = 0; i < b.Length; i++) le[i] = b[b.Length - 1 - i];
            return new System.Numerics.BigInteger(le);
        }

        // ---- starting the agent's run -----------------------------------------------------------------------------
        // At most once a minute: a request inside the minute waits for the end of it (so nothing is missed), and a
        // run already going is waited for. Runs started by events: at most EarlyPerHour an hour, so a log that
        // fills with a watched event can't keep the agent running.
        void RequestRun(string why, bool early)
        {
            lock (runLock)
            {
                if (runDue != DateTime.MinValue) return;  // one is coming already, and will read this too
                DateTime now = DateTime.UtcNow;
                if (early)
                {
                    while (earlyRuns.Count > 0 && (now - earlyRuns.Peek()).TotalHours >= 1) earlyRuns.Dequeue();
                    if (earlyRuns.Count >= EarlyPerHour)
                    {
                        Problem("More than " + EarlyPerHour + " early runs in an hour: leaving the rest to the agent's usual runs");
                        return;
                    }
                    earlyRuns.Enqueue(now);
                }
                DateTime at = lastRun.AddSeconds(RunGap);
                runDue = at > now ? at : now;
                runWhy = why;
            }
        }

        void RunTick(object state)
        {
            try { FlushSyslog(); } catch { }
            string why = null;
            lock (runLock)
            {
                if (runDue != DateTime.MinValue && DateTime.UtcNow >= runDue) { why = runWhy; runDue = DateTime.MinValue; }
            }
            if (why == null) return;
            if (StartTask(why) == "running")
                lock (runLock) { if (runDue == DateTime.MinValue) { runDue = DateTime.UtcNow.AddSeconds(15); runWhy = why; } }
        }

        string StartTask(string why)
        {
            LiveConfig c = cfg;
            if (c == null || string.IsNullOrEmpty(c.Task)) return "none";
            try
            {
                // Through the Task Scheduler itself: it says whether the task is already running (a run started
                // now would be dropped) in any language, as schtasks.exe's text doesn't
                dynamic sched = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
                sched.Connect();
                dynamic task = sched.GetFolder("\\").GetTask(c.Task);
                if ((int)task.State == 4) return "running";
                task.Run(null);
                lastRun = DateTime.UtcNow;
                lastWhy = why; lastWhyAt = lastRun;
                Log(why + ": started the task '" + c.Task + "'");
                return "started";
            }
            catch (Exception e) { Log("Couldn't start the task '" + c.Task + "': " + Why(e)); lastRun = DateTime.UtcNow; return "failed"; }
        }

        // ---- relay: checks of devices on this network --------------------------------------------------------------
        void Probe(Dictionary<string, object> m)
        {
            Dictionary<string, object> r = new Dictionary<string, object>();
            r["type"] = "probe_result"; r["id"] = m.ContainsKey("id") ? m["id"] : 0; r["ok"] = false;
            if (!probeSlots.Wait(30000)) { r["detail"] = "the relay is busy"; Reply(r); return; }
            try
            {
                string kind = m.ContainsKey("kind") ? m["kind"] as string : null;
                int timeout = Math.Max(1000, Math.Min(60000, m.ContainsKey("timeout_ms") && m["timeout_ms"] is int ? (int)m["timeout_ms"] : 5000));
                string host = m.ContainsKey("host") ? m["host"] as string : null;
                if (kind == "http")
                {
                    string url = m.ContainsKey("url") ? m["url"] as string : null;
                    if (url == null || url.Length > 2000 || !(url.StartsWith("http://") || url.StartsWith("https://"))) { r["detail"] = "not a web address"; return; }
                    ProbeHttp(url, timeout, r);
                    return;
                }
                if (kind == "logs")
                {
                    // 1.8.2: this agent's own logs, for Rollcall's Agent tab (owner, 17 Dec): the end of each
                    string dir = Path.GetDirectoryName(logPath);
                    List<object> files = new List<object>();
                    foreach (string n in new string[] { "agent.log", "agent.log.old", "service.log", "service.log.old" })
                    {
                        string fp = Path.Combine(dir, n);
                        if (!File.Exists(fp)) continue;
                        Dictionary<string, object> f = new Dictionary<string, object>();
                        f["name"] = n;
                        try
                        {
                            using (FileStream fs = new FileStream(fp, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                            {
                                long take = Math.Min(fs.Length, 393216);
                                fs.Seek(fs.Length - take, SeekOrigin.Begin);
                                byte[] b = new byte[take];
                                int got = 0;
                                while (got < take) { int n2 = fs.Read(b, got, (int)take - got); if (n2 <= 0) break; got += n2; }
                                f["size"] = fs.Length;
                                f["cut"] = fs.Length > take;
                                // 1.8.3: gzipped, as four files' text could be over 2 MB as JSON and too slow to send
                                // from a laptop over the internet (owner, 19 Dec)
                                using (MemoryStream ms = new MemoryStream())
                                {
                                    using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true)) gz.Write(b, 0, got);
                                    f["gz"] = Convert.ToBase64String(ms.ToArray());
                                }
                            }
                            f["modified"] = (long)(File.GetLastWriteTimeUtc(fp) - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
                        }
                        catch (Exception e) { f["error"] = e.Message; }
                        files.Add(f);
                    }
                    r["ok"] = true; r["files"] = files; r["detail"] = files.Count + " log file(s)";
                    return;
                }
                if (kind == "web")
                {
                    // 1.8.0: a device's own web page, for Rollcall to show (owner, 15 Dec). Only the address Rollcall
                    // signed for this one computer; the page comes back as it is, for Rollcall to rewrite
                    string url = m.ContainsKey("url") ? m["url"] as string : null;
                    if (url == null || url.Length > 4000 || !(url.StartsWith("http://") || url.StartsWith("https://"))) { r["detail"] = "not a web address"; return; }
                    ProbeWeb(url, m, Math.Max(timeout, 20000), r);
                    return;
                }
                if (kind == "wol")
                {
                    // 1.6.0: Wake-on-LAN for a device on this network (magic packets don't cross routers): the
                    // fixed 102-byte packet, to UDP 9 at the subnet's broadcast address and the local one
                    byte[] mb = MacBytes(m.ContainsKey("mac") ? m["mac"] as string : null);
                    string to = m.ContainsKey("to") ? m["to"] as string : null;
                    IPAddress bc;
                    if (mb == null) { r["detail"] = "not a MAC address"; return; }
                    if (to == null || !IPAddress.TryParse(to, out bc) || bc.AddressFamily != AddressFamily.InterNetwork) { r["detail"] = "not a broadcast address"; return; }
                    byte[] pkt = new byte[102];
                    for (int i = 0; i < 6; i++) pkt[i] = 0xFF;
                    for (int i = 1; i <= 16; i++) Buffer.BlockCopy(mb, 0, pkt, i * 6, 6);
                    using (UdpClient uc = new UdpClient(AddressFamily.InterNetwork))
                    {
                        uc.EnableBroadcast = true;
                        uc.Send(pkt, pkt.Length, new IPEndPoint(bc, 9));
                        if (!bc.Equals(IPAddress.Broadcast)) { try { uc.Send(pkt, pkt.Length, new IPEndPoint(IPAddress.Broadcast, 9)); } catch { } }
                    }
                    r["ok"] = true; r["detail"] = "sent through " + bc;
                    return;
                }
                if (host == null || host.Length == 0 || host.Length > 255 || !IsHostName(host)) { r["detail"] = "not a host name or address"; return; }
                IPAddress ip = Resolve(host);
                if (ip == null) { r["detail"] = "can't resolve " + host; return; }
                r["ip"] = ip.ToString();
                if (kind == "ping")
                {
                    int count = Math.Max(1, Math.Min(5, m.ContainsKey("count") && m["count"] is int ? (int)m["count"] : 2));
                    int each = Math.Max(500, Math.Min(5000, timeout / count));
                    long total = 0; int got = 0;
                    using (Ping p = new Ping())
                        for (int i = 0; i < count; i++)
                        {
                            try { PingReply pr = p.Send(ip, each); if (pr.Status == IPStatus.Success) { got++; total += pr.RoundtripTime; } } catch { }
                        }
                    r["ok"] = got > 0;
                    if (got > 0) r["ms"] = Math.Round((double)total / got, 1);
                    r["detail"] = got > 0 ? ip + " replied" : "no reply from " + ip;
                }
                else if (kind == "tcp")
                {
                    int port = m.ContainsKey("port") && m["port"] is int ? (int)m["port"] : 0;
                    if (port < 1 || port > 65535) { r["detail"] = "not a port"; return; }
                    Stopwatch sw = Stopwatch.StartNew();
                    using (TcpClient tc = new TcpClient(ip.AddressFamily))
                    {
                        try
                        {
                            Task t = tc.ConnectAsync(ip, port);
                            if (!t.Wait(timeout)) r["detail"] = "timed out";
                            else { r["ok"] = true; r["ms"] = Math.Round(sw.Elapsed.TotalMilliseconds, 1); r["detail"] = "port " + port + " answered"; }
                        }
                        catch (Exception e) { r["detail"] = Why(e).ToLowerInvariant(); }
                    }
                }
                else if (kind == "udp")
                {
                    // One request (SNMP), sent from here, and the first reply. Only to a port Rollcall has said
                    // this relay may use for its devices (SNMP's)
                    int port = m.ContainsKey("port") && m["port"] is int ? (int)m["port"] : 0;
                    LiveConfig c = cfg;
                    if (c == null || !c.UdpPorts.Contains(port)) { r["detail"] = "not a port this relay sends to"; return; }
                    string b64 = m.ContainsKey("data") ? m["data"] as string : null;
                    byte[] data;
                    try { data = Convert.FromBase64String(b64 ?? ""); } catch { r["detail"] = "not a packet"; return; }
                    if (data.Length == 0 || data.Length > 65000) { r["detail"] = "not a packet"; return; }
                    using (UdpClient uc = new UdpClient(ip.AddressFamily))
                    {
                        uc.Client.ReceiveTimeout = timeout;
                        uc.Connect(ip, port);
                        Stopwatch sw = Stopwatch.StartNew();
                        uc.Send(data, data.Length);
                        try
                        {
                            IPEndPoint from = null;
                            byte[] got = uc.Receive(ref from);
                            r["ok"] = true; r["data"] = Convert.ToBase64String(got); r["ms"] = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                        }
                        catch (SocketException e) { r["detail"] = e.SocketErrorCode == SocketError.TimedOut ? "no reply" : Why(e).ToLowerInvariant(); }
                    }
                }
                else if (kind == "trace")
                {
                    // 1.6.0: the route to it, hop by hop (pings with a growing time-to-live, as tracert does)
                    int max = Math.Max(1, Math.Min(30, m.ContainsKey("hops") && m["hops"] is int ? (int)m["hops"] : 30));
                    int each = Math.Max(500, Math.Min(2000, timeout / max));
                    List<object> hops = new List<object>();
                    byte[] buf = new byte[32];
                    bool reached = false;
                    using (Ping p = new Ping())
                        for (int ttl = 1; ttl <= max; ttl++)
                        {
                            Dictionary<string, object> hop = new Dictionary<string, object>();
                            hop["n"] = ttl;
                            Stopwatch sw = Stopwatch.StartNew();
                            try
                            {
                                PingReply pr = p.Send(ip, each, buf, new PingOptions(ttl, true));
                                if (pr.Status == IPStatus.TtlExpired || pr.Status == IPStatus.Success)
                                {
                                    hop["ip"] = pr.Address.ToString();
                                    hop["ms"] = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                                }
                                reached = pr.Status == IPStatus.Success;
                            }
                            catch { }
                            hops.Add(hop);
                            if (reached) break;
                        }
                    r["hops"] = hops; r["ok"] = reached;
                    r["detail"] = reached ? "reached " + ip + " in " + hops.Count + " hops" : "didn't reach " + ip;
                }
                else if (kind == "tcpx" || kind == "tlsx") ProbeStream(m, kind, ip, timeout, r);
                else r["detail"] = "not a check the relay does";
            }
            catch (Exception e) { r["detail"] = Why(e); }
            finally { probeSlots.Release(); Reply(r); }
        }

        // 1.5.0: a TCP exchange (tcpx: a TLS hello, to see what a service accepts) or a TLS one (tlsx: the certificate a
        // service presents, and an iLO's answer), only to ports Rollcall has said this relay may open
        void ProbeStream(Dictionary<string, object> m, string kind, IPAddress ip, int timeout, Dictionary<string, object> r)
        {
            int port = m.ContainsKey("port") && m["port"] is int ? (int)m["port"] : 0;
            LiveConfig c = cfg;
            if (c == null || !c.TcpPorts.Contains(port)) { r["detail"] = "not a port this relay connects to"; return; }
            string b64 = m.ContainsKey("data") ? m["data"] as string : null;
            byte[] data;
            try { data = Convert.FromBase64String(b64 ?? ""); } catch { r["detail"] = "not data"; return; }
            if (data.Length > 65000) { r["detail"] = "too much to send"; return; }
            int limit = kind == "tlsx" ? 4 * 1024 * 1024 : 65536;
            Stopwatch sw = Stopwatch.StartNew();
            using (TcpClient tc = new TcpClient(ip.AddressFamily))
            {
                Task t = tc.ConnectAsync(ip, port);
                try { if (!t.Wait(timeout)) { r["detail"] = "timed out"; return; } }
                catch (Exception e) { r["detail"] = Why(e).ToLowerInvariant(); return; }
                Stream s = tc.GetStream();
                s.ReadTimeout = timeout; s.WriteTimeout = timeout;
                SslStream tls = null;
                try
                {
                    if (kind == "tlsx")
                    {
                        X509Certificate peer = null;
                        tls = new SslStream(s, true, delegate(object o, X509Certificate crt, X509Chain ch, SslPolicyErrors pe) { peer = crt; return true; });
                        tls.ReadTimeout = timeout; tls.WriteTimeout = timeout;
                        string sni = m.ContainsKey("sni") ? m["sni"] as string : null;
                        string target = !string.IsNullOrEmpty(sni) && IsHostName(sni) ? sni : ip.ToString();
                        try { tls.AuthenticateAsClient(target, null, SslProtocols.None, false); }
                        catch (ArgumentException) { tls.AuthenticateAsClient(target, null, SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12, false); }
                        if (peer != null) r["cert"] = Convert.ToBase64String(peer.GetRawCertData());
                        s = tls;
                    }
                    MemoryStream got = new MemoryStream();
                    if (data.Length > 0)
                    {
                        s.Write(data, 0, data.Length);
                        s.Flush();
                        if (kind == "tcpx") s.ReadTimeout = 1500;
                        byte[] buf = new byte[65536];
                        while (got.Length < limit)
                        {
                            int n;
                            try { n = s.Read(buf, 0, buf.Length); } catch (IOException) { break; }
                            if (n <= 0) break;
                            got.Write(buf, 0, n);
                            if (kind == "tcpx" && got.Length >= 5 && got.GetBuffer()[0] == 0x15) break;   // an alert: refused
                        }
                    }
                    byte[] all = got.ToArray();
                    if (all.Length > limit) Array.Resize(ref all, limit);
                    r["ok"] = true; r["data"] = Convert.ToBase64String(all); r["ms"] = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                }
                catch (Exception e) { r["detail"] = Why(e); }
                finally { if (tls != null) tls.Dispose(); }
            }
        }

        static void ProbeHttp(string url, int timeout, Dictionary<string, object> r)
        {
            // A GET, reading only the status, as Rollcall's own web check does: below 500 is up (a login page, a
            // redirect or 401 included). Any certificate: this checks the site answers, not who it is.
            Stopwatch sw = Stopwatch.StartNew();
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET"; req.Timeout = timeout; req.ReadWriteTimeout = timeout; req.AllowAutoRedirect = false;
            req.UserAgent = "Rollcall relay";
            req.ServerCertificateValidationCallback = delegate { return true; };
            HttpWebResponse resp = null;
            try { resp = (HttpWebResponse)req.GetResponse(); }
            catch (WebException e)
            {
                resp = e.Response as HttpWebResponse;
                if (resp == null) { r["detail"] = e.Status == WebExceptionStatus.Timeout ? "timed out" : Why(e).ToLowerInvariant(); return; }
            }
            using (resp)
            {
                int code = (int)resp.StatusCode;
                r["ok"] = code < 500;
                if (code < 500) r["ms"] = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                r["detail"] = "HTTP " + code;
            }
        }

        static void ProbeWeb(string url, Dictionary<string, object> m, int timeout, Dictionary<string, object> r)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            string method = Text(m, "method");
            if (method != "POST" && method != "PUT" && method != "PATCH" && method != "DELETE") method = "GET";
            req.Method = method; req.Timeout = timeout; req.ReadWriteTimeout = timeout; req.AllowAutoRedirect = false;
            req.UserAgent = "Mozilla/5.0 (Rollcall relay)";
            string thumb = null;
            req.ServerCertificateValidationCallback = delegate (object s, X509Certificate cert, X509Chain ch, System.Net.Security.SslPolicyErrors e)
            {
                try { thumb = new X509Certificate2(cert).Thumbprint; } catch { }
                return true;   // device pages usually have their own certificate: Rollcall remembers it and warns if it changes
            };
            string v = Text(m, "cookie"); if (v.Length > 0 && v.Length < 8000) req.Headers["Cookie"] = v;
            v = Text(m, "accept"); if (v.Length > 0 && v.Length < 500) req.Accept = v;
            // 1.8.1: the page's own headers (its CSRF token, X-Requested-With, Referer and Origin pointed at the
            // device), as Rollcall passed them on; never its Host, cookies or anything of Rollcall's
            object ho;
            Dictionary<string, object> hd = m.TryGetValue("headers", out ho) ? ho as Dictionary<string, object> : null;
            if (hd != null)
            {
                int count = 0;
                foreach (KeyValuePair<string, object> kv in hd)
                {
                    string hv = kv.Value as string;
                    if (hv == null || ++count > 30 || hv.IndexOf('\r') >= 0 || hv.IndexOf('\n') >= 0) continue;
                    string hk = kv.Key.ToLowerInvariant();
                    try
                    {
                        if (hk == "user-agent") req.UserAgent = hv;
                        else if (hk == "referer") req.Referer = hv;
                        else if (hk == "host" || hk == "cookie" || hk == "content-length" || hk == "connection" || hk == "content-type" || hk == "accept" || hk == "transfer-encoding" || hk == "expect" || hk == "range" || hk == "date" || hk == "if-modified-since") continue;
                        else req.Headers[kv.Key] = hv;
                    }
                    catch { }
                }
            }
            byte[] body = null;
            string b64 = Text(m, "body");
            if (method != "GET")
            {
                body = b64.Length > 0 ? Convert.FromBase64String(b64) : new byte[0];
                if (body.Length > 4 * 1024 * 1024) { r["detail"] = "too much to send"; return; }
                v = Text(m, "ctype"); if (v.Length > 0 && v.Length < 300) req.ContentType = v;
                req.ContentLength = body.Length;
                using (Stream o = req.GetRequestStream()) o.Write(body, 0, body.Length);
            }
            HttpWebResponse resp = null;
            try { resp = (HttpWebResponse)req.GetResponse(); }
            catch (WebException e)
            {
                resp = e.Response as HttpWebResponse;
                if (resp == null) { r["detail"] = e.Status == WebExceptionStatus.Timeout ? "timed out" : Why(e).ToLowerInvariant(); return; }
            }
            using (resp)
            using (Stream st = resp.GetResponseStream())
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[65536];
                int n;
                while ((n = st.Read(buf, 0, buf.Length)) > 0)
                {
                    ms.Write(buf, 0, n);
                    if (ms.Length > 5 * 1024 * 1024) { r["detail"] = "the page is over 5 MB"; return; }
                }
                r["ok"] = true;
                r["status"] = (int)resp.StatusCode;
                r["ctype"] = resp.ContentType ?? "";
                r["location"] = resp.Headers["Location"] ?? "";
                string sc = resp.Headers["Set-Cookie"];
                r["setcookie"] = sc ?? "";
                if (thumb != null) r["thumb"] = thumb;
                r["data"] = Convert.ToBase64String(ms.ToArray());
                r["detail"] = "HTTP " + (int)resp.StatusCode;
            }
        }

        static byte[] MacBytes(string v)
        {
            if (v == null) return null;
            StringBuilder hex = new StringBuilder();
            foreach (char ch in v) { if (Uri.IsHexDigit(ch)) hex.Append(ch); else if (ch != ':' && ch != '-' && ch != '.') return null; }
            if (hex.Length != 12) return null;
            byte[] b = new byte[6];
            for (int i = 0; i < 6; i++) b[i] = Convert.ToByte(hex.ToString(i * 2, 2), 16);
            return b;
        }

        static bool IsHostName(string h)
        {
            foreach (char ch in h) if (!(char.IsLetterOrDigit(ch) || ch == '.' || ch == '-' || ch == ':' || ch == '_')) return false;
            return true;
        }

        static IPAddress Resolve(string host)
        {
            IPAddress ip;
            if (IPAddress.TryParse(host, out ip)) return ip;
            try
            {
                IPAddress[] all = Dns.GetHostAddresses(host);
                foreach (IPAddress a in all) if (a.AddressFamily == AddressFamily.InterNetwork) return a;
                return all.Length > 0 ? all[0] : null;
            }
            catch { return null; }
        }

        // -- Remote control (1.9.0, Rollcall 1.147) ------------------------------------------------------------------
        // An admin's command line (PowerShell, as SYSTEM) or the screen with the mouse and keyboard, through this
        // connection: nothing listens on the network for it. A session is opened only by a message Rollcall signed for
        // this computer, with an expiry. Whoever is signed in is told when it starts and ends, and sees a banner on
        // the screen for as long as a screen session is on.
        readonly Dictionary<string, RemoteSession> remote = new Dictionary<string, RemoteSession>();
        readonly HashSet<string> remoteSeen = new HashSet<string>();

        void RemoteSend(string sid, string type, string k, object v)
        {
            Dictionary<string, object> r = new Dictionary<string, object>();
            r["type"] = type; r["sid"] = sid;
            if (k != null) r[k] = v;
            Reply(r);
        }

        void RemoteOpen(LiveConfig c, Dictionary<string, object> m)
        {
            string why;
            Dictionary<string, object> pm = SignedFor(c, m, out why, "rollcall-remote/1\n");
            // Only over HTTPS (1.9.13, review S1): on plain HTTP what's typed and shown could be read, or a session taken over,
            // by anyone on the way
            if (pm != null && !liveTls) { pm = null; why = "the agent service is connected over plain HTTP; remote control needs Rollcall's HTTPS"; }
            string sid = pm != null ? Text(pm, "sid") : "", kind = pm != null ? Text(pm, "kind") : "";
            bool okSid = sid.Length == 32;
            foreach (char ch in sid) if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) okSid = false;
            if (pm == null || !okSid || (kind != "shell" && kind != "desktop"))
            {
                string raw = "";
                try { raw = Text(json.Deserialize<Dictionary<string, object>>((string)m["p"]), "sid"); } catch { }
                Problem("A remote session wasn't opened: " + (pm == null ? why : "not a session"));
                RemoteSend(raw, "remote_end", "why", "Not opened: " + (pm == null ? why : "not a session"));
                return;
            }
            RemoteSession rs = new RemoteSession();
            rs.Sid = sid; rs.Kind = kind; rs.By = Text(pm, "by");
            if (rs.By.Length > 80) rs.By = rs.By.Substring(0, 80);
            if (rs.By.Length == 0) rs.By = "IT";
            lock (remote)
            {
                // Each signed session opens once: one captured on the way can't be sent again
                if (remoteSeen.Count > 200) remoteSeen.Clear();
                if (!remoteSeen.Add(sid)) { Problem("A remote session wasn't opened: it had been opened before"); return; }
                if (remote.Count >= 3 || remote.ContainsKey(sid)) { RemoteSend(sid, "remote_end", "why", "This computer already has 3 sessions open"); return; }
                remote[sid] = rs;
            }
            Log("Remote " + (kind == "shell" ? "command line" : "screen session") + " opened by " + rs.By);
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { if (kind == "shell") StartShell(rs, true); else StartScreen(rs); }
                catch (Exception e) { RemoteEnd(rs, "Couldn't start it: " + e.Message); }
            });
        }

        static void TellUsers(string text)
        {
            // msg.exe to every session, as the restart warning does (Windows Home has none: the banner still shows)
            try
            {
                string win = Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows";
                string exe = Path.Combine(win, "Sysnative\\msg.exe");
                if (!File.Exists(exe)) exe = Path.Combine(win, "System32\\msg.exe");
                if (!File.Exists(exe)) return;
                ProcessStartInfo si = new ProcessStartInfo(exe, "* /TIME:120 \"" + text.Replace("\"", "'") + "\"");
                si.UseShellExecute = false; si.CreateNoWindow = true;
                Process p = Process.Start(si);
                if (p != null) p.WaitForExit(10000);
            }
            catch { }
        }

        void StartShell(RemoteSession rs, bool first)
        {
            string win = Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows";
            string ps = Path.Combine(win, "Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe");
            if (!File.Exists(ps)) ps = Path.Combine(win, "System32\\WindowsPowerShell\\v1.0\\powershell.exe");
            ProcessStartInfo si = new ProcessStartInfo(ps, "-NoLogo -NoProfile -ExecutionPolicy Bypass -Command -");
            si.UseShellExecute = false; si.CreateNoWindow = true;
            si.RedirectStandardInput = true; si.RedirectStandardOutput = true; si.RedirectStandardError = true;
            si.StandardOutputEncoding = Encoding.UTF8; si.StandardErrorEncoding = Encoding.UTF8;
            si.WorkingDirectory = win;
            Process p = new Process();
            p.StartInfo = si; p.EnableRaisingEvents = true;
            DataReceivedEventHandler got = delegate(object o, DataReceivedEventArgs e) { if (e.Data != null) lock (rs.Lock) { if (rs.Buf.Length < 1048576) rs.Buf.Append(e.Data).Append("\n"); } };
            p.OutputDataReceived += got; p.ErrorDataReceived += got;
            p.Exited += delegate { if (!rs.Closed && rs.Proc == p) RemoteEnd(rs, "PowerShell ended"); };
            p.Start();
            p.BeginOutputReadLine(); p.BeginErrorReadLine();
            p.StandardInput.AutoFlush = true;
            try { p.StandardInput.WriteLine("[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'"); } catch { }
            rs.Proc = p;
            if (!first) return;
            RemoteSend(rs.Sid, "remote_ready", "note", "PowerShell, as the computer's own account (SYSTEM)");
            Thread t = new Thread(delegate()
            {
                while (!rs.Closed)
                {
                    Thread.Sleep(150);
                    string text = null;
                    lock (rs.Lock) { if (rs.Buf.Length > 0) { text = rs.Buf.ToString(); rs.Buf.Length = 0; } }
                    if (text != null) RemoteSend(rs.Sid, "remote_out", "text", text);
                }
            });
            t.IsBackground = true; t.Start();
        }

        static void KillTree(Process p)
        {
            try
            {
                if (p == null || p.HasExited) return;
                ProcessStartInfo si = new ProcessStartInfo("taskkill.exe", "/T /F /PID " + p.Id);
                si.UseShellExecute = false; si.CreateNoWindow = true;
                Process k = Process.Start(si);
                if (k != null) k.WaitForExit(10000);
            }
            catch { }
        }

        void StartScreen(RemoteSession rs)
        {
            // The session someone is using (1.9.2, owner 29 Dec: the picture was black): the console's if it's active, else a
            // Remote Desktop session's. A session nobody's connected to has no display, so it's all black.
            bool rdp;
            uint session = RcNative.ActiveSession(out rdp);
            if (session == 0xFFFFFFFF) { RemoteEnd(rs, "Nobody is at this computer's screen just now (no console session)"); return; }
            string pipe = "RollcallScreen-" + rs.Sid;
            PipeSecurity sec = new PipeSecurity();
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            NamedPipeServerStream srv = new NamedPipeServerStream(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 1 << 20, 1 << 16, sec);
            rs.Pipe = srv;
            string exe = System.Reflection.Assembly.GetExecutingAssembly().Location;
            rs.HelperPid = RcNative.LaunchInSession(session, "\"" + exe + "\" --screen " + pipe + " " + Convert.ToBase64String(Encoding.UTF8.GetBytes(rs.By)));
            IAsyncResult ar = srv.BeginWaitForConnection(null, null);
            if (!ar.AsyncWaitHandle.WaitOne(20000)) { RemoteEnd(rs, "The screen helper didn't start"); return; }
            srv.EndWaitForConnection(ar);
            rs.PipeOut = new StreamWriter(srv, new UTF8Encoding(false));
            rs.PipeOut.AutoFlush = true;
            // No message box (owner, 30 Dec: "the popup box is rather annoying"): the red bar at the top says who's connected, for as long as they are
            RemoteSend(rs.Sid, "remote_ready", "note", rdp ? "the Remote Desktop session (" + session + ") someone is signed in to" : "the computer's own screen (console session " + session + ")");
            StreamReader rd = new StreamReader(srv, Encoding.ASCII, false, 1 << 16);
            string line;
            while (!rs.Closed && (line = rd.ReadLine()) != null)
            {
                if (line.StartsWith("F "))   // "F <n> <w> <h> <jpeg>" (n since 1.9.8: the page says when it has drawn it)
                {
                    string[] f = line.Split(new char[] { ' ' }, 5);
                    int w, h; long n;
                    if (f.Length == 5 && long.TryParse(f[1], out n) && int.TryParse(f[2], out w) && int.TryParse(f[3], out h))
                    {
                        Dictionary<string, object> r = new Dictionary<string, object>();
                        r["type"] = "remote_frame"; r["sid"] = rs.Sid; r["n"] = n; r["w"] = w; r["h"] = h; r["jpg"] = f[4];
                        Reply(r);
                    }
                }
                else if (line.StartsWith("Q ")) RemoteSend(rs.Sid, "remote_quality", "quality", line.Substring(2));   // (1.9.8)
                else if (line.StartsWith("U "))   // only what changed (1.9.6): n (1.9.8), screen size, picture size, then x y w h jpeg each
                {
                    string[] f = line.Split(' ');
                    int sw, sh, pw, ph; long n;
                    if (f.Length >= 11 && (f.Length - 6) % 5 == 0 && long.TryParse(f[1], out n) && int.TryParse(f[2], out sw) && int.TryParse(f[3], out sh) && int.TryParse(f[4], out pw) && int.TryParse(f[5], out ph))
                    {
                        List<object> parts = new List<object>();
                        for (int i = 6; i + 4 < f.Length; i += 5)
                        {
                            int x, y, w, h;
                            if (!int.TryParse(f[i], out x) || !int.TryParse(f[i + 1], out y) || !int.TryParse(f[i + 2], out w) || !int.TryParse(f[i + 3], out h)) { parts = null; break; }
                            parts.Add(new object[] { x, y, w, h, f[i + 4] });
                        }
                        if (parts != null)
                        {
                            Dictionary<string, object> r = new Dictionary<string, object>();
                            r["type"] = "remote_patch"; r["sid"] = rs.Sid; r["n"] = n; r["w"] = sw; r["h"] = sh; r["pw"] = pw; r["ph"] = ph; r["p"] = parts;
                            Reply(r);
                        }
                    }
                }
                else if (line.StartsWith("E ")) { RemoteEnd(rs, line.Substring(2)); return; }
                else if (line.StartsWith("N ")) RemoteSend(rs.Sid, "remote_note", "note", line.Substring(2));   // what the helper sees
                else if (line.StartsWith("S ")) RemoteSend(rs.Sid, "remote_screens", "screens", line.Substring(2));   // its screens (1.9.7)
                else if (line.StartsWith("A ")) { Dictionary<string, object> r = new Dictionary<string, object>(); r["type"] = "remote_audio"; r["sid"] = rs.Sid; r["pcm"] = line.Substring(2); r["rate"] = 16000; Reply(r); }   // sound (1.9.12)
            }
            if (!rs.Closed) RemoteEnd(rs, "The screen helper stopped");
        }

        void RemoteIn(Dictionary<string, object> m)
        {
            RemoteSession rs;
            lock (remote) { remote.TryGetValue(Text(m, "sid"), out rs); }
            if (rs == null || rs.Closed) return;
            try
            {
                if (rs.Kind == "shell")
                {
                    if (Text(m, "ctrl") == "c")
                    {
                        // A redirected PowerShell can't be sent Ctrl+C: what's running is stopped, and a new one started
                        Process old = rs.Proc;
                        StartShell(rs, false);
                        KillTree(old);
                        RemoteSend(rs.Sid, "remote_out", "text", "^C (stopped: a new PowerShell has started)\n");
                    }
                    else if (m.ContainsKey("text") && m["text"] is string && rs.Proc != null) rs.Proc.StandardInput.Write((string)m["text"]);
                }
                else if (m.ContainsKey("ev") && m["ev"] is Dictionary<string, object> && Text((Dictionary<string, object>)m["ev"], "t") == "cad")
                {
                    string why = RcNative.SendCtrlAltDel();
                    Log("Remote session by " + rs.By + ": Ctrl+Alt+Del " + (why == null ? "sent" : "not sent: " + why));
                    if (why != null) RemoteSend(rs.Sid, "remote_note", "note", "Ctrl+Alt+Del wasn't sent: " + why);
                }
                else if (rs.PipeOut != null && m.ContainsKey("ev") && m["ev"] is Dictionary<string, object>)
                {
                    lock (rs.Lock) rs.PipeOut.WriteLine(json.Serialize(m["ev"]));
                }
            }
            catch { }
        }

        void RemoteEnd(RemoteSession rs, string why)
        {
            lock (remote)
            {
                if (rs.Closed) return;
                rs.Closed = true;
                remote.Remove(rs.Sid);
            }
            if (why != null) RemoteSend(rs.Sid, "remote_end", "why", why);
            Log("Remote session by " + rs.By + " ended" + (why != null ? ": " + why : ""));
            if (rs.Kind == "shell") KillTree(rs.Proc);
            else
            {
                try { if (rs.PipeOut != null) lock (rs.Lock) rs.PipeOut.WriteLine("{\"t\":\"stop\"}"); } catch { }
                try { if (rs.Pipe != null) rs.Pipe.Dispose(); } catch { }
                if (rs.HelperPid > 0)
                {
                    try { Process h = Process.GetProcessById(rs.HelperPid); if (!h.WaitForExit(3000)) h.Kill(); } catch { }
                }
            }
            // Only a screen session is told about (1.9.4, owner 29 Dec: "if connecting via Powershell etc, don't notify users,
            // only if their visible session is seen"); a command line is in Rollcall's log and the device's list
            // and it goes when they disconnect: no message box for that either
        }

        void RemoteEndAll()
        {
            List<RemoteSession> all;
            lock (remote) all = new List<RemoteSession>(remote.Values);
            foreach (RemoteSession rs in all) RemoteEnd(rs, null);
        }

        void Reply(Dictionary<string, object> r)
        {
            ClientWebSocket sock = ws;
            if (sock == null || sock.State != WebSocketState.Open) return;
            try { Send(sock, r); } catch { }
        }

        void SyncSyslog(LiveConfig c)
        {
            bool want = c.Relay && c.RelaySyslog;
            if (want && syslogSock == null)
            {
                try
                {
                    syslogSock = new UdpClient(new IPEndPoint(IPAddress.Any, c.SyslogPort));
                    syslogThread = new Thread(SyslogLoop); syslogThread.IsBackground = true; syslogThread.Start();
                    Log("Receiving syslog (UDP " + c.SyslogPort + ") for Rollcall, as a relay");
                }
                catch (Exception e) { Problem("Couldn't receive syslog on UDP 514 (something else using it?): " + Why(e)); syslogSock = null; }
            }
            else if (!want && syslogSock != null)
            {
                try { syslogSock.Close(); } catch { }
                syslogSock = null;
                Log("Stopped receiving syslog");
            }
        }

        void SyslogLoop()
        {
            UdpClient sock = syslogSock;
            while (sock != null && sock == syslogSock && !stopping)
            {
                try
                {
                    IPEndPoint from = new IPEndPoint(IPAddress.Any, 0);
                    byte[] data = sock.Receive(ref from);
                    Dictionary<string, object> ln = new Dictionary<string, object>();
                    ln["from"] = from.Address.ToString();
                    ln["text"] = Encoding.UTF8.GetString(data, 0, Math.Min(data.Length, 8192));
                    bool first;
                    lock (syslogLock)
                    {
                        if (syslogLines.Count < 2000) syslogLines.Add(ln);
                        syslogIn++;
                        first = syslogFrom.Count < 200 && syslogFrom.Add(from.Address.ToString());
                    }
                    if (first) Log("Syslog: the first message from " + from.Address + ", passed on to Rollcall");
                }
                catch (Exception) { if (sock != syslogSock) return; Thread.Sleep(200); }
            }
        }

        void FlushSyslog()
        {
            List<Dictionary<string, object>> batch;
            lock (syslogLock)
            {
                if (syslogLines.Count == 0) return;
                ClientWebSocket sock = ws;
                if (sock == null || sock.State != WebSocketState.Open) { if (syslogLines.Count > 1500) syslogLines.RemoveRange(0, syslogLines.Count - 1500); return; }
                batch = new List<Dictionary<string, object>>(syslogLines.GetRange(0, Math.Min(500, syslogLines.Count)));
                syslogLines.RemoveRange(0, batch.Count);
            }
            Dictionary<string, object> msg = new Dictionary<string, object>();
            msg["type"] = "syslog"; msg["lines"] = batch;
            Reply(msg);
        }

        // ---- watching the event logs ------------------------------------------------------------------------------
        void SyncWatchers(LiveConfig c)
        {
            if (c.WatchKey == watchKey) return;
            StopWatchers();
            watchKey = c.WatchKey;
            logonThreshold = c.Logons;
            List<string> names = new List<string>();
            foreach (WatchLog w in c.Watch)
            {
                List<string> parts = new List<string>();
                for (int i = 0; i < w.Ids.Count; i += 20)  // a query holds only so many conditions
                {
                    List<string> one = new List<string>();
                    foreach (int id in w.Ids.GetRange(i, Math.Min(20, w.Ids.Count - i))) one.Add("EventID=" + id);
                    parts.Add("(" + string.Join(" or ", one.ToArray()) + ")");
                }
                if (w.Critical) parts.Add("(Level=1)");
                bool any = false;
                foreach (string p in parts) any |= Watch(w.Log, "*[System[" + p + "]]");
                if (any) names.Add(w.Log);
            }
            if (logonThreshold > 0 && Watch("Security", "*[System[(EventID=4625)]]") && !names.Contains("Security")) names.Add("Security");
            // Windows services: any one crashing, and the watched ones changing state (logged by their display name)
            const string Scm = "Provider[@Name='Service Control Manager']";
            bool svc = Watch("System", "*[System[" + Scm + " and (EventID=7031 or EventID=7034)]]");
            for (int i = 0; i < c.Services.Count; i += 15)
            {
                List<string> one = new List<string>();
                foreach (string n in c.Services.GetRange(i, Math.Min(15, c.Services.Count - i))) one.Add("Data[@Name='param1']='" + n + "'");
                svc |= Watch("System", "*[System[" + Scm + " and (EventID=7036)] and EventData[" + string.Join(" or ", one.ToArray()) + "]]");
            }
            if (svc && !names.Contains("System")) names.Add("System");
            if (names.Count > 0) Log("Watching for what Rollcall alerts on in: " + string.Join(", ", names.ToArray())
                + (logonThreshold > 0 ? " (and " + logonThreshold + " failed logons in 5 minutes)" : "")
                + (c.Services.Count > 0 ? " (and " + c.Services.Count + " watched service" + (c.Services.Count == 1 ? "" : "s") + ")" : ""));
        }

        bool Watch(string log, string query)
        {
            try
            {
                EventLogWatcher w = new EventLogWatcher(new EventLogQuery(log, PathType.LogName, query));
                w.EventRecordWritten += OnEvent;
                w.Enabled = true;
                watchers.Add(w);
                return true;
            }
            catch (EventLogNotFoundException) { return false; }  // not every computer has every log
            catch (Exception e) { Log("Couldn't watch the " + log + " log: " + Why(e)); return false; }
        }

        void StopWatchers()
        {
            foreach (EventLogWatcher w in watchers) { try { w.Enabled = false; w.Dispose(); } catch { } }
            watchers.Clear();
        }

        void OnEvent(object sender, EventRecordWrittenEventArgs a)
        {
            EventRecord r = a.EventRecord;
            if (r == null) return;
            try
            {
                int id = r.Id;
                string log = r.LogName ?? "";
                if (id == 4625 && log == "Security")
                {
                    // Failed logons: counted, and a run once there are as many in 5 minutes as Rollcall's threshold
                    lock (runLock)
                    {
                        DateTime now = DateTime.UtcNow;
                        logonFails.Enqueue(now);
                        while (logonFails.Count > 0 && (now - logonFails.Peek()).TotalSeconds > LogonWindow) logonFails.Dequeue();
                        if (logonThreshold <= 0 || logonFails.Count < logonThreshold || (now - logonTold).TotalSeconds < LogonWindow) return;
                        logonTold = now;
                    }
                    RequestRun(logonFails.Count + " failed logons in 5 minutes", true);
                    return;
                }
                if (log == "System" && (id == 7036 || id == 7031 || id == 7034))
                {
                    string svcName = "";
                    try { if (r.Properties.Count > 0 && r.Properties[0].Value != null) svcName = r.Properties[0].Value.ToString(); } catch { }
                    RequestRun("The service '" + (svcName.Length > 80 ? svcName.Substring(0, 80) : svcName) + "' "
                        + (id == 7036 ? "changed state" : "stopped unexpectedly"), true);
                    return;
                }
                RequestRun(Short(log) + " event " + id, true);
            }
            catch { }
            finally { r.Dispose(); }
        }

        static string Short(string log)
        {
            if (log.StartsWith("Microsoft-Windows-")) log = log.Substring(18);
            return log.EndsWith("/Operational") ? log.Substring(0, log.Length - 12) : log;
        }

        void Goodbye(string reason, bool final)
        {
            lock (byeLock)
            {
                if (final) stopping = true; else sleeping = true;
                LiveConfig c = cfg;
                ClientWebSocket sock = ws;
                bool told = false;
                if (c != null && sock != null && sock.State == WebSocketState.Open)
                {
                    try { Send(sock, Bye(reason)); told = true; } catch { }
                    Close(sock);
                }
                else if (c != null)
                {
                    foreach (string srv in c.Servers)
                    {
                        try { Post(c, srv, Bye(reason), 3000); told = true; break; } catch { }
                    }
                }
                Log((reason == "shutdown" ? "Windows is shutting down or restarting" : reason == "sleep" ? "Windows is going to sleep" : "Stopping")
                    + (told ? ": told Rollcall" : ": couldn't tell Rollcall"));
                wake.Set();
            }
            if (final && worker != null) worker.Join(5000);
        }

        void Send(ClientWebSocket sock, Dictionary<string, object> msg)
        {
            byte[] data = Encoding.UTF8.GetBytes(json.Serialize(msg));
            lock (sendLock)
            {
                // 5 seconds, plus time for a big answer over a slow link (1.8.3)
                using (CancellationTokenSource cts = new CancellationTokenSource(5000 + Math.Min(115000, data.Length / 20)))
                    sock.SendAsync(new ArraySegment<byte>(data), WebSocketMessageType.Text, true, cts.Token).Wait();
            }
        }

        static void Close(ClientWebSocket sock)
        {
            try
            {
                using (CancellationTokenSource cts = new CancellationTokenSource(2000))
                    sock.CloseAsync(WebSocketCloseStatus.NormalClosure, "", cts.Token).Wait();
            }
            catch { }
        }

        void Post(LiveConfig c, string srv, Dictionary<string, object> msg, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(srv.TrimEnd('/') + "/agent/live");
            req.Method = "POST"; req.Timeout = timeoutMs; req.ReadWriteTimeout = timeoutMs;
            req.ContentType = "application/json; charset=utf-8";
            req.Headers["Authorization"] = "Bearer " + c.Token;
            req.ServerCertificateValidationCallback = CheckCertificate;
            byte[] data = Encoding.UTF8.GetBytes(json.Serialize(msg));
            req.ContentLength = data.Length;
            using (Stream s = req.GetRequestStream()) s.Write(data, 0, data.Length);
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (StreamReader rd = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
            {
                Dictionary<string, object> r = null;
                try { r = json.Deserialize<Dictionary<string, object>>(rd.ReadToEnd()); } catch { }
                object run;
                if (r != null && r.TryGetValue("run", out run) && run is bool && (bool)run) RequestRun("Rollcall asked for the checks now", false);
            }
        }

        // ---- what it sends --------------------------------------------------------------------------------------
        Dictionary<string, object> Status(LiveConfig c, string kind)
        {
            Dictionary<string, object> m = new Dictionary<string, object>();
            m["type"] = kind; m["service"] = Version; m["agent"] = c.Agent;
            try { m["up_s"] = (long)(GetTickCount64() / 1000); } catch { }
            m["watching"] = watchers.Count;
            if (c.Relay && c.RelaySyslog)
            {
                Dictionary<string, object> sl = new Dictionary<string, object>();
                sl["listening"] = syslogSock != null; sl["in"] = syslogIn;
                m["syslog"] = sl;
            }
            if (lastWhy != "")
            {
                Dictionary<string, object> lr = new Dictionary<string, object>();
                lr["why"] = lastWhy; lr["ago_s"] = (long)(DateTime.UtcNow - lastWhyAt).TotalSeconds;
                m["last_run"] = lr;
            }
            try { double cpu = Cpu(); if (cpu >= 0) m["cpu"] = Math.Round(cpu, 1); } catch { }
            // Windows working on updates with nobody able to sign in yet ("Configuring updates" after a restart): the
            // agent's runs don't happen then, so Rollcall holds its report alert (1.9.14, owner 31 Dec)
            try { if (InstallingUpdates()) m["updating"] = true; } catch { }
            try
            {
                MemoryStatus ms = new MemoryStatus(); ms.Length = (uint)Marshal.SizeOf(typeof(MemoryStatus));
                if (GlobalMemoryStatusEx(ref ms)) m["mem"] = (int)ms.MemoryLoad;
            }
            catch { }
            return m;
        }

        static bool InstallingUpdates()
        {
            // Windows' update installer at work, and no desktop (Explorer) for anyone: the updating screen, not a PC in use
            System.Diagnostics.Process[] ti = System.Diagnostics.Process.GetProcessesByName("TiWorker");
            if (ti.Length == 0) return false;
            System.Diagnostics.Process[] ex = System.Diagnostics.Process.GetProcessesByName("explorer");
            return ex.Length == 0;
        }

        static Dictionary<string, object> Bye(string reason)
        {
            Dictionary<string, object> m = new Dictionary<string, object>();
            m["type"] = "bye"; m["reason"] = reason;
            return m;
        }

        double Cpu()
        {
            // Busy share of all processors since the last status, from GetSystemTimes (no performance counters,
            // whose names change with Windows' language)
            ulong idle, kernel, user;
            if (!GetSystemTimes(out idle, out kernel, out user)) return -1;
            double result = -1;
            if (lastKernel != 0)
            {
                double total = (kernel - lastKernel) + (user - lastUser), busy = total - (idle - lastIdle);
                if (total > 0) result = Math.Max(0, Math.Min(100, 100.0 * busy / total));
            }
            lastIdle = idle; lastKernel = kernel; lastUser = user;
            return result;
        }

        // ---- settings, certificates, log ------------------------------------------------------------------------
        LiveConfig LoadConfig()
        {
            try
            {
                DateTime stamp = File.GetLastWriteTimeUtc(cfgPath);
                LiveConfig had = cfg;
                if (had != null && had.Stamp == stamp) return had;
                if (!File.Exists(cfgPath)) { Problem("No settings yet (" + cfgPath + "): the agent writes them at its next run"); cfg = null; return null; }
                Dictionary<string, object> m = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(cfgPath));
                LiveConfig c = new LiveConfig();
                c.Stamp = stamp;
                c.Token = Text(m, "token");
                c.Pin = Text(m, "pin");
                c.Task = Text(m, "task");
                c.Agent = Text(m, "agent");
                c.SignKey = Text(m, "key");
                object v;
                if (m.TryGetValue("pin_port", out v) && v is int) c.PinPort = (int)v;
                if (m.TryGetValue("ignore_cert", out v) && v is bool) c.IgnoreCert = (bool)v;
                if (m.TryGetValue("servers", out v) && v is System.Collections.ArrayList)
                {
                    foreach (object o in (System.Collections.ArrayList)v)
                    {
                        string s = o as string;
                        if (s != null && (s.StartsWith("http://") || s.StartsWith("https://")) && c.Servers.Count < 8 && !c.Servers.Contains(s)) c.Servers.Add(s);
                    }
                }
                if (m.TryGetValue("watch", out v) && v is Dictionary<string, object>)
                {
                    Dictionary<string, object> wd = (Dictionary<string, object>)v;
                    c.WatchKey = json.Serialize(wd);
                    object lv;
                    if (wd.TryGetValue("logons", out lv) && lv is int) c.Logons = Math.Max(0, (int)lv);
                    if (wd.TryGetValue("services", out lv) && lv is System.Collections.ArrayList)
                        foreach (object o in (System.Collections.ArrayList)lv)
                        {
                            string n = o as string;
                            if (n != null && n.Length > 0 && n.Length <= 160 && n.IndexOfAny(new char[] { '<', '>', '"', '\'', '&' }) < 0 && c.Services.Count < 60) c.Services.Add(n);
                        }
                    if (wd.TryGetValue("logs", out lv) && lv is System.Collections.ArrayList)
                    {
                        foreach (object o in (System.Collections.ArrayList)lv)
                        {
                            Dictionary<string, object> d = o as Dictionary<string, object>;
                            if (d == null || c.Watch.Count >= 30) continue;
                            WatchLog w = new WatchLog();
                            w.Log = Text(d, "log");
                            object x;
                            if (d.TryGetValue("critical", out x) && x is bool) w.Critical = (bool)x;
                            if (d.TryGetValue("ids", out x) && x is System.Collections.ArrayList)
                                foreach (object i in (System.Collections.ArrayList)x)
                                    if (i is int && (int)i > 0 && (int)i < 65536 && w.Ids.Count < 60 && !w.Ids.Contains((int)i)) w.Ids.Add((int)i);
                            if (w.Log.Length > 0 && w.Log.IndexOfAny(new char[] { '<', '>', '"', '\'' }) < 0 && (w.Ids.Count > 0 || w.Critical)) c.Watch.Add(w);
                        }
                    }
                }
                if (c.Token.Length < 32 || c.Servers.Count == 0) { Problem("The settings in " + cfgPath + " have no token or address"); cfg = null; return null; }
                if (m.TryGetValue("relay", out v) && v is Dictionary<string, object>)
                {
                    Dictionary<string, object> rd = (Dictionary<string, object>)v;
                    object rv;
                    c.Relay = rd.TryGetValue("on", out rv) && rv is bool && (bool)rv;
                    c.RelaySyslog = rd.TryGetValue("syslog", out rv) && rv is bool && (bool)rv;
                    if (rd.TryGetValue("port", out rv) && rv is int && (int)rv > 0 && (int)rv < 65536) c.SyslogPort = (int)rv;  // tests
                    if (rd.TryGetValue("udp_ports", out rv) && rv is System.Collections.ArrayList)
                        foreach (object o in (System.Collections.ArrayList)rv) if (o is int && (int)o > 0 && (int)o < 65536 && c.UdpPorts.Count < 8) c.UdpPorts.Add((int)o);
                    if (rd.TryGetValue("tcp_ports", out rv) && rv is System.Collections.ArrayList)
                        foreach (object o in (System.Collections.ArrayList)rv) if (o is int && (int)o > 0 && (int)o < 65536 && c.TcpPorts.Count < 16) c.TcpPorts.Add((int)o);
                }
                cfg = c;
                SyncWatchers(c);
                SyncSyslog(c);
                return c;
            }
            catch (Exception e) { Problem("Couldn't read " + cfgPath + ": " + Why(e)); cfg = null; return null; }
        }

        static string Text(Dictionary<string, object> m, string k)
        {
            object v;
            return m.TryGetValue(k, out v) && v is string ? (string)v : "";
        }

        public bool CheckCertificate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
        {
            // Rollcall's own HTTPS: exactly its key, as the agent checks it. Anything else: a certificate Windows
            // trusts (or none checked, if the agent was installed with -IgnoreCertificate).
            LiveConfig c = cfg;
            HttpWebRequest req = sender as HttpWebRequest;
            int port = req != null ? req.RequestUri.Port : -1;
            if (c != null && c.Pin.Length > 0 && port == c.PinPort) return cert != null && PinOf(cert) == c.Pin;
            if (errors == SslPolicyErrors.None) return true;
            return c != null && c.IgnoreCert;
        }

        // A P-256 key's SubjectPublicKeyInfo: this header, then the 65-byte point (as Rollcall hashes it)
        static readonly byte[] SpkiHeader = { 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00 };
        static readonly byte[] P256 = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };

        static string PinOf(X509Certificate cert)
        {
            X509Certificate2 c = new X509Certificate2(cert);
            byte[] key = c.PublicKey.EncodedKeyValue.RawData, prm = c.PublicKey.EncodedParameters.RawData;
            if (c.PublicKey.Oid.Value != "1.2.840.10045.2.1" || key.Length != 65 || prm.Length != P256.Length) return "";
            for (int i = 0; i < P256.Length; i++) if (prm[i] != P256[i]) return "";
            byte[] all = new byte[SpkiHeader.Length + key.Length];
            Buffer.BlockCopy(SpkiHeader, 0, all, 0, SpkiHeader.Length);
            Buffer.BlockCopy(key, 0, all, SpkiHeader.Length, key.Length);
            using (SHA256 sha = SHA256.Create()) return Convert.ToBase64String(sha.ComputeHash(all));
        }

        void Pause(int ms)
        {
            wake.WaitOne(ms);
            wake.Reset();
        }

        void Problem(string text)
        {
            // Logged when it changes, not every time it's retried
            if (text == lastProblem) return;
            lastProblem = text;
            if (text != "") Log(text);
        }

        static string Why(Exception e)
        {
            while ((e is AggregateException || e is System.Reflection.TargetInvocationException) && e.InnerException != null) e = e.InnerException;
            string s = e.Message;
            if (e.InnerException != null && e.InnerException.Message != s) s += " (" + e.InnerException.Message + ")";
            return s;
        }

        void Log(string text)
        {
            lock (logLock)
            {
                try
                {
                    FileInfo f = new FileInfo(logPath);
                    if (f.Exists && f.Length > 262144) { File.Copy(logPath, logPath + ".old", true); File.Delete(logPath); }
                    File.AppendAllText(logPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + text + "\r\n");
                    if (console) Console.WriteLine(text);
                }
                catch { }
            }
        }

        // ---- Windows ---------------------------------------------------------------------------------------------
        [StructLayout(LayoutKind.Sequential)]
        struct MemoryStatus
        {
            public uint Length, MemoryLoad;
            public ulong TotalPhys, AvailPhys, TotalPageFile, AvailPageFile, TotalVirtual, AvailVirtual, AvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetSystemTimes(out ulong idle, out ulong kernel, out ulong user);

        [DllImport("kernel32.dll")]
        static extern ulong GetTickCount64();
    }
}
'@ }

function Build-AgentService([string]$Source, [string]$Exe) {
    # Built beside the old one, then swapped in, so a failed build leaves the old one
    if ($PSVersionTable.PSVersion.Major -ge 6) { throw 'the agent service is built with Windows PowerShell 5.1 (powershell.exe), which runs the scheduled task' }
    $tmp = "$Exe.new"
    Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
    $provider = New-Object Microsoft.CSharp.CSharpCodeProvider
    $cp = New-Object System.CodeDom.Compiler.CompilerParameters
    $cp.GenerateExecutable = $true; $cp.GenerateInMemory = $false; $cp.OutputAssembly = $tmp; $cp.CompilerOptions = '/optimize'
    foreach ($r in 'System.dll', 'System.Core.dll', 'System.Numerics.dll', 'System.ServiceProcess.dll', 'System.Web.Extensions.dll', 'Microsoft.CSharp.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll') { [void]$cp.ReferencedAssemblies.Add($r) }
    $res = $provider.CompileAssemblyFromSource($cp, $Source)
    $errs = @($res.Errors | Where-Object { -not $_.IsWarning })
    if ($errs.Count) { throw ("couldn't build the agent service: " + (($errs | Select-Object -First 3 | ForEach-Object { "line $($_.Line): $($_.ErrorText)" }) -join '; ')) }
    if (-not (Test-Path $tmp)) { throw "couldn't build the agent service: nothing was written (antivirus?)" }
    Move-Item -Path $tmp -Destination $Exe -Force
}

function Get-RelayText($Relay) {
    # What Rollcall signs when it makes this computer a relay (agentlive.relay_text in the add-on)
    $on = 0; if ($Relay.on) { $on = 1 }
    $sl = 0; if ($Relay.syslog) { $sl = 1 }
    $udp = (@($Relay.udp_ports) | Where-Object { $null -ne $_ } | ForEach-Object { [string][int]$_ }) -join ','
    $tcp = (@($Relay.tcp_ports) | Where-Object { $null -ne $_ } | ForEach-Object { [string][int]$_ }) -join ','
    return "rollcall-relay/1`non=$on`nsyslog=$sl`nudp=$udp`ntcp=$tcp`n"
}

function Write-ServiceConfig($State, $Watch, $Relay) {
    # Rollcall's addresses (the one that worked first), Rollcall's HTTPS key, this agent's token, its task's name, and
    # what to listen for in the event logs (from Rollcall: what it alerts on). Written only when something changes, so
    # the service doesn't reconnect for nothing.
    $path = Join-Path $DataPath 'service.json'
    $servers = @(@($script:ActiveServer) + @(Get-ServerList) | Where-Object { $_ } | Select-Object -Unique)
    $text = [ordered]@{ token = [string]$State.token; servers = $servers; pin = [string]$script:TlsPinNow; pin_port = [int]$script:TlsPortNow
        ignore_cert = [bool]$IgnoreCertificate; task = $TaskName; agent = $AgentVersion; watch = $Watch; key = [string]$UpdateKey
        relay = [ordered]@{ on = [bool]($Relay -and $Relay.on); syslog = [bool]($Relay -and $Relay.syslog); udp_ports = @($(if ($Relay) { @($Relay.udp_ports) | Where-Object { $_ } }) | ForEach-Object { [int]$_ }); tcp_ports = @($(if ($Relay) { @($Relay.tcp_ports) | Where-Object { $_ } }) | ForEach-Object { [int]$_ }) } } | ConvertTo-Json -Compress -Depth 6
    $had = $null; if (Test-Path $path) { try { $had = [IO.File]::ReadAllText($path) } catch { } }
    if ($had -ne $text) { [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false)) }
}

function Wait-ServiceStatus([string]$Status, [int]$Seconds = 20) {
    for ($i = 0; $i -lt $Seconds * 2; $i++) {
        $s = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $s -or [string]$s.Status -eq $Status) { return }
        Start-Sleep -Milliseconds 500
    }
}

function Set-RelayFirewall([bool]$On, [string]$Exe) {
    # A relay receiving its network's syslog: Windows' firewall lets the service have UDP 514 (and only it)
    $name = 'Rollcall relay (syslog)'
    $have = $null; try { $have = Get-NetFirewallRule -DisplayName $name -ErrorAction Stop } catch { }
    if ($On -and -not $have) {
        try { $null = New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol UDP -LocalPort 514 -Program $Exe -Action Allow -Profile Any -ErrorAction Stop
              Write-AgentLog 'Let the agent service receive syslog (UDP 514) as a relay' } catch { Write-AgentLog "WARN Couldn't open UDP 514 for the relay: $($_.Exception.Message)" }
    } elseif (-not $On -and $have) {
        try { Remove-NetFirewallRule -DisplayName $name -ErrorAction Stop } catch { }
    }
}

function Stop-AgentService([string]$Why) {
    # Stops the service and waits for it. One stuck stopping (Stop Pending: owner, 14 Dec, the run then failed with
    # "cannot be stopped" every time) has its own process ended, so the agent can carry on. Only ever this agent's own
    # service program. Returns what it had to do, or $null; throws if even that didn't stop it.
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc -or [string]$svc.Status -eq 'Stopped') { return $null }
    if ([string]$svc.Status -ne 'StopPending') { try { Stop-Service -Name $ServiceName -Force -ErrorAction Stop } catch { } }
    Wait-ServiceStatus 'Stopped' 20
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc -or [string]$svc.Status -eq 'Stopped') { return $null }
    $procId = 0
    try { $procId = [int](Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop).ProcessId } catch { }
    $p = $null; if ($procId -gt 0) { $p = Get-Process -Id $procId -ErrorAction SilentlyContinue }
    $mine = $false
    if ($p) {
        $exePath = ''; try { $exePath = [string]$p.Path } catch { }
        $mine = ($exePath -and $exePath -eq (Join-Path $DataPath $ServiceExe)) -or (-not $exePath -and $p.ProcessName -eq [IO.Path]::GetFileNameWithoutExtension($ServiceExe))
    }
    if ($mine) {
        try { Stop-Process -Id $procId -Force -ErrorAction Stop } catch { }
        Wait-ServiceStatus 'Stopped' 15
    }
    $now = [string](Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Status
    if ($now -and $now -ne 'Stopped') { throw "the agent service is stuck stopping ($now) and ending its process didn't stop it; restart the computer" }
    $note = "It didn't stop within 20 seconds$(if ($Why) { " ($Why)" }), so the agent ended its process"
    Write-AgentLog "WARN Agent service: $note"
    return $note
}

function Remove-AgentService {
    $ErrorActionPreference = 'Continue'
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        try { $null = Stop-AgentService 'removing it' } catch { Write-AgentLog "WARN $($_.Exception.Message)" }
        $null = & sc.exe delete $ServiceName 2>&1
    }
    foreach ($f in $ServiceExe, "$ServiceExe.new", 'service.json') { Remove-Item -Path (Join-Path $DataPath $f) -Force -ErrorAction SilentlyContinue }
    Set-RelayFirewall $false
}

function Sync-AgentService($State, $Conf) {
    # After each report: what Rollcall says (on or off) put into effect. Never fails a run; what happened goes in the
    # next report.
    if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) { return }
    if ($script:LegacyLayout) { return }  # not until it has moved to the new name
    $on = [bool]($Conf -and $Conf.on)
    $exe = Join-Path $DataPath $ServiceExe
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $on) {
        if ($svc -or (Test-Path $exe)) { Remove-AgentService; Write-AgentLog 'The agent service was turned off in Rollcall: removed it' }
        $State.service = $null; $State.svc_hash = $null
        return
    }
    $st = [ordered]@{ on = $true; running = $false; version = $ServiceVersion }
    try {
        $src = Get-ServiceSource
        $hash = Get-TextHash $src
        $rebuilt = $false
        if (-not (Test-Path $exe) -or $State.svc_hash -ne $hash) {
            $new = -not (Test-Path $exe)
            $rebuilt = $true
            # Stopped by the agent itself to update it: not a restart that counts (1.0.103, owner 17 Dec)
            $State.svc_own = @(@($State.svc_own) + @([DateTime]::UtcNow.ToString('o')))
            $note = Stop-AgentService 'to update it'
            if ($note) { $State.svc_stuck = [ordered]@{ at = [DateTime]::UtcNow.ToString('o'); note = $note } }
            Build-AgentService $src $exe
            $State.svc_hash = $hash
            Write-AgentLog $(if ($new) { "Built the agent service $ServiceVersion" } else { "Rebuilt the agent service ($ServiceVersion)" })
        }
        Write-ServiceConfig $State $Conf.watch $Conf.relay
        Set-RelayFirewall ([bool]($Conf.relay -and $Conf.relay.syslog)) (Join-Path $DataPath $ServiceExe)
        $bin = '"' + $exe + '"'
        $installed = $false
        if (-not $svc) {
            $null = New-Service -Name $ServiceName -BinaryPathName $bin -DisplayName 'Rollcall Agent service' -StartupType Automatic -Description 'Keeps a connection open to Rollcall, so it knows straight away when this computer restarts or goes. The Rollcall Agent scheduled task still does the checks.' -ErrorAction Stop
            $null = & sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/300000 2>&1
            Write-AgentLog 'Installed the agent service'
            $installed = $true
        } else {
            $path = $null; try { $path = [string](Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop).PathName } catch { }
            if ($path -and $path -ne $bin) { $null = & sc.exe config $ServiceName binPath= $bin 2>&1; Write-AgentLog "The agent service now runs from $exe" }
        }
        Set-ServiceRecovery
        $svc = Get-Service -Name $ServiceName -ErrorAction Stop
        if ([string]$svc.Status -eq 'StopPending') {
            # Found stuck stopping: ended, then started again below
            $note = Stop-AgentService 'found stuck stopping'
            if ($note) { $State.svc_stuck = [ordered]@{ at = [DateTime]::UtcNow.ToString('o'); note = $note } }
            $svc = Get-Service -Name $ServiceName -ErrorAction Stop
        }
        if ([string]$svc.Status -ne 'Running') {
            if (-not $installed -and -not $rebuilt) { $State.svc_starts = @(@($State.svc_starts) + @([DateTime]::UtcNow.ToString('o'))) }
            Start-Service -Name $ServiceName -ErrorAction Stop
            Wait-ServiceStatus 'Running' 15
            if (-not $installed -and -not $rebuilt) { Write-AgentLog "The agent service wasn't running: started it" }
        }
        $st.running = ([string](Get-Service -Name $ServiceName).Status -eq 'Running')
        if (-not $st.running) { $st.error = 'it was started but stopped again; see service.log in the agent folder' }
    } catch {
        $st.error = Limit-Text ([string]$_.Exception.Message) 300
        Write-AgentLog "WARN Agent service: $($st.error)"
    }
    try { $st.restarts_24h = Get-ServiceRestarts $State } catch { }
    try { $asr = Get-AsrBlock; if ($asr) { $st.asr = $asr } } catch { }
    try { $st.state = [string](Get-Service -Name $ServiceName -ErrorAction Stop).Status } catch { }
    # The last time it was stuck stopping and had to be ended, for a day (Rollcall shows it)
    if ($State.svc_stuck -and $State.svc_stuck.at) {
        $t = [DateTime]::MinValue
        if ([DateTime]::TryParse([string]$State.svc_stuck.at, [ref]$t) -and $t.ToUniversalTime() -gt [DateTime]::UtcNow.AddDays(-1)) { $st.stuck = $State.svc_stuck }
        else { $State.svc_stuck = $null }
    }
    $State.service = $st
}

function Set-ServiceRecovery {
    # Windows restarts the service if it stops: after 1 minute, 1 minute, then 5. Set when it's installed; put back
    # here if it's gone (an older install, or someone changed it), and for stops with an error too, not just crashes.
    $ErrorActionPreference = 'Continue'
    $q = (& sc.exe qfailure $ServiceName 2>&1) -join ' '
    if ($q -notmatch 'RESTART') {
        $null = & sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/300000 2>&1
        Write-AgentLog "Put back the agent service's restart settings"
    }
    $f = (& sc.exe qfailureflag $ServiceName 2>&1) -join ' '
    if ($f -notmatch 'TRUE') { $null = & sc.exe failureflag $ServiceName 1 2>&1 }
}

function Get-ServiceRestarts($State) {
    # Times in the last day the service stopped when it shouldn't have: Windows' own records of it ending
    # unexpectedly (7031, 7034), plus the times this agent found it stopped and started it
    # Not the agent's own stops to update it (1.0.103, owner 17 Dec: three updates in a day turned it amber), and
    # nothing from before this agent version, which counted those too
    $since = [DateTime]::UtcNow.AddDays(-1)
    if ([string]$State.svc_starts_ver -ne $AgentVersion) {
        $State.svc_starts = @(); $State.svc_starts_ver = $AgentVersion; $State.svc_count_from = [DateTime]::UtcNow.ToString('o')
    }
    if ($State.svc_count_from) { try { $f = [DateTime]::Parse([string]$State.svc_count_from).ToUniversalTime(); if ($f -gt $since) { $since = $f } } catch { } }
    $State.svc_starts = @(@($State.svc_starts) | Where-Object { $_ -and [DateTime]::Parse($_).ToUniversalTime() -gt $since })
    $State.svc_own = @(@($State.svc_own) | Where-Object { $_ -and [DateTime]::Parse($_).ToUniversalTime() -gt [DateTime]::UtcNow.AddDays(-1) })
    $own = @($State.svc_own | ForEach-Object { [DateTime]::Parse($_).ToUniversalTime() })
    $n = @($State.svc_starts).Count
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7031, 7034; StartTime = $since.ToLocalTime() } -ErrorAction Stop
        foreach ($e in @($ev | Where-Object { [string]$_.Properties[0].Value -eq 'Rollcall Agent service' })) {
            $t = $e.TimeCreated.ToUniversalTime()
            if (@($own | Where-Object { $t -ge $_.AddMinutes(-1) -and $t -le $_.AddMinutes(3) }).Count) { continue }   # ended by the agent to update it
            $n++
        }
    } catch { }
    return $n
}

function Get-AsrBlock {
    # Microsoft Defender's attack surface reduction blocking the service (owner's report, 10 Dec): the agent builds it
    # here, so to the "prevalence, age, or trusted list" rule it's always a brand-new, unknown program. Rollcall
    # says so; changing Defender is left to the admin.
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1121; StartTime = (Get-Date).AddDays(-1) } -MaxEvents 50 -ErrorAction SilentlyContinue
    foreach ($e in @($ev)) {
        if (-not $e) { continue }
        $x = [xml]$e.ToXml(); $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' }
        if ([string]$d['Path'] -match '(?i)\\RollcallService\.exe') {
            return [ordered]@{ at = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); rule = Limit-Text ([string]$d['ID']) 60; path = Limit-Text ([string]$d['Path']) 200 }
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# The move to Rollcall's own names (1.0.60): C:\ProgramData\PingMonitor\PingMonitorAgent.ps1 and the task
# "Ping Monitor Agent" become C:\ProgramData\Rollcall\RollcallAgent.ps1 and "Rollcall Agent". An agent that
# updated itself in the old place copies itself, its token and its state across and starts the new task; the old
# one stays as the fallback until the new one has reported, and only then does the new one remove it. If the
# move fails, the old one carries on and the next report says why.
# ---------------------------------------------------------------------------
function Get-NewLayoutState {
    # The new place's state, if a move has been made and the new one has reported from it with this token
    $p = Join-Path $NewDataPath 'state.json'
    if (-not (Test-Path $p)) { return $null }
    try { return (Get-Content $p -Raw | ConvertFrom-Json) } catch { return $null }
}

function New-AgentTask([string]$Name, [string]$Script) {
    $cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`""
    if ($IgnoreCertificate) { $cmd += ' -IgnoreCertificate' }
    $ErrorActionPreference = 'Continue'
    $null = & schtasks.exe /Create /TN $Name /TR $cmd /SC MINUTE /MO $IntervalMinutes /RU SYSTEM /RL HIGHEST /F 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Couldn't create the scheduled task '$Name' (schtasks exit code $LASTEXITCODE)" }
}

function Move-ToNewName($State) {
    if (-not $script:LegacyLayout) { return }
    $now = (Get-Date).ToUniversalTime()
    if ($State.rename_failed_at) {
        try { if (($now - [DateTime]::Parse([string]$State.rename_failed_at, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')).TotalHours -lt 24) { return } } catch { }
    }
    if ($State.rename_started_at) {
        try { if (($now - [DateTime]::Parse([string]$State.rename_started_at, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')).TotalMinutes -lt 60) { return } } catch { }
    }
    try {
        New-Item -ItemType Directory -Path $NewDataPath -Force | Out-Null
        Protect-DataFolder $NewDataPath
        $open = @(Get-DataFolderWriters $NewDataPath)
        if ($open.Count) { throw "couldn't lock down $NewDataPath ($($open -join ', ') can change it)" }
        $have = Get-NewLayoutState
        if (-not ($have -and $have.token -eq $State.token)) {
            # Its token and state (event cursors, caches), but not "last reported": that's for the new one to set
            foreach ($f in @(Get-ChildItem -Path $DataPath -File -ErrorAction Stop)) {
                if ($f.Name -match '\.(ps1|old|new|tmp|lock)$|^agent\.log$|^run-step\.txt$') { continue }
                Copy-Item -Path $f.FullName -Destination (Join-Path $NewDataPath $f.Name) -Force
            }
            $raw = Get-Content (Join-Path $NewDataPath 'state.json') -Raw | ConvertFrom-Json
            $raw.PSObject.Properties.Remove('last_run'); $raw.PSObject.Properties.Remove('rename_started_at'); $raw.PSObject.Properties.Remove('rename_failed_at')
            $raw | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $NewDataPath 'state.json') -Encoding UTF8
        }
        $dest = Join-Path $NewDataPath $NewScriptName
        Copy-Item -Path $PSCommandPath -Destination $dest -Force
        New-AgentTask $NewTaskName $dest
        Set-TaskTimeLimit @($NewTaskName)
        $State.rename_started_at = ConvertTo-UtcString (Get-Date); $State.rename_failed_at = $null; $State.rename_error = $null
        $null = & schtasks.exe /Run /TN $NewTaskName 2>&1
        Write-AgentLog "Moving to the new name: $dest, task '$NewTaskName'. This one stays as the fallback until that one has reported"
    } catch {
        $State.rename_failed_at = ConvertTo-UtcString (Get-Date); $State.rename_error = [string]$_.Exception.Message
        Write-AgentLog "WARN Couldn't move to the new name (carrying on as before; tried again in a day): $($_.Exception.Message)"
    }
}

function Remove-OldName($State) {
    # Run by the agent in its new place, after a report has gone: the old task and folder are no longer needed
    if ($script:LegacyLayout -or $DataPath -ne $NewDataPath) { return }
    $ErrorActionPreference = 'Continue'
    $have = Get-TaskNames
    $tasks = @($OldTaskName, "$OldTaskName (start-up)", "$OldTaskName (system file check)") | Where-Object {
        if ($null -ne $have) { $have -contains $_ } else { $null = & schtasks.exe /Query /TN $_ 2>&1; $LASTEXITCODE -eq 0 } }
    $oldScript = Join-Path $OldDataPath $OldScriptName
    $oldState = Join-Path $OldDataPath 'state.json'
    if (-not @($tasks).Count -and -not (Test-Path $oldState)) { return }
    if (Test-Path $oldState) {
        try { $o = Get-Content $oldState -Raw | ConvertFrom-Json } catch { $o = $null }
        if ($o -and $o.token -and $o.token -ne $State.token) { return }  # another install's: not this agent's to remove
    }
    foreach ($t in @($tasks)) { $null = & schtasks.exe /Delete /TN $t /F 2>&1 }
    Stop-AgentProcess @(Get-AgentProcess | Where-Object { $_.CommandLine -match [regex]::Escape($oldScript) })
    try {
        Get-ChildItem -Path $OldDataPath -Force -ErrorAction Stop | Remove-Item -Recurse -Force -ErrorAction Stop
        # A small stand-in at the old name: a startup script that still runs the old version with -Install would
        # otherwise put the old name back. The old installer keeps it (its version is higher), and when its task
        # runs it, it removes that task again and does nothing else.
        Set-Content -Path $oldScript -Encoding ASCII -Value @"
# The Rollcall agent moved to $NewDataPath\$NewScriptName (task '$NewTaskName').
# This stand-in only removes the old scheduled tasks if an old startup script puts them back.
# Point any startup script or Group Policy at $NewScriptName, then this folder can be deleted.
`$AgentVersion = '99.0.0'
& schtasks.exe /Delete /TN '$OldTaskName' /F 2>`$null | Out-Null
& schtasks.exe /Delete /TN '$OldTaskName (start-up)' /F 2>`$null | Out-Null
"@
        Write-AgentLog "Moved from '$OldTaskName' ($OldDataPath) to '$NewTaskName' ($NewDataPath); removed the old task(s) and files"
    } catch { Write-AgentLog "WARN Removed the old task(s), but not all of $OldDataPath`: $($_.Exception.Message)" }
}

function Invoke-AgentRun([switch]$ReportOnly) {
    if ($Server -like '__PM_*' -or $EnrolKey -like '__PM_*') {
        throw 'This copy of the script has no add-on address or enrolment key. Download it from the Rollcall dashboard (Agents), or pass -Server and -EnrolKey.'
    }
    if (-not (Test-Path $DataPath)) { New-Item -ItemType Directory -Path $DataPath -Force | Out-Null; Protect-DataFolder }
    $opened = @(Get-DataFolderWriters)
    $pre = @{ perm_checked = $true; integrity = $null }
    if ($opened.Count) {
        # Opened up since: say exactly what was found (as the check after the report does), put it back, and only
        # carry on if that worked (review F9)
        Test-AgentFolderSecurity $pre
        Protect-DataFolder
        $open = @(Get-DataFolderWriters)
        if ($open.Count) { throw "Not running: $DataPath could be changed by $($open -join ', '), and its permissions couldn't be put back" }
        Write-AgentLog "WARN the agent's folder had been opened up; its permissions were put back before running"
    }
    if ($script:FolderCheckNote) { Write-AgentLog "WARN $script:FolderCheckNote"; $script:FolderCheckNote = $null }
    $state = Read-State
    if ($opened.Count) {
        # Put back before this run, so the check after the report finds nothing: Rollcall is still told, as before
        $state.integrity = if ($pre.integrity) { $pre.integrity } else {
            @{ at = ConvertTo-UtcString (Get-Date); first = $false
               what = @($opened | Select-Object -First 9 | ForEach-Object { Limit-Text "$_ had access to the agent folder" 200 }) } }
        try { Save-State $state } catch { }
    }
    if (-not $state.token) { $state.token = New-Token; Save-State $state }
    if ($script:LegacyLayout -and -not ($ReportOnly -or $ShowReport)) {
        $ns = Get-NewLayoutState
        if ($ns -and $ns.last_run -and $ns.token -eq $state.token) {
            Write-AgentLog "This agent has moved to '$NewTaskName' ($NewDataPath), which is reporting: this old copy does nothing (the new one removes it)"
            return
        }
    }
    $script:PreferredServer = [string]$state.last_server
    $script:PushedServers = @($state.servers | Where-Object { $_ -match '^https?://[^\s,;]+$' })
    $script:TlsPinNow = $null; $script:TlsPortNow = 0
    if ($state.tls -and -not $state.tls.off -and $state.tls.pin -and $state.tls.port -gt 0) { $script:TlsPinNow = [string]$state.tls.pin; $script:TlsPortNow = [int]$state.tls.port }
    elseif (-not ($state.tls -and $state.tls.off) -and $TlsPin -notlike '__PM_*' -and $TlsPort -gt 0) { $script:TlsPinNow = $TlsPin; $script:TlsPortNow = $TlsPort }
    $script:TlsStrict = [bool]($script:TlsPinNow -and $state.tls -and [string]$state.tls.ok -eq $script:TlsPinNow)
    $script:Route = $null
    if ($state.route -and $state.route.inside -match '^https?://[^\s,;]+$' -and $state.route.outside -match '^https?://[^\s,;]+$' -and @($state.route.networks).Count) {
        $script:Route = $state.route
        $script:RouteSide = Get-RouteSide $state.route
        if ($script:RouteSide -ne $state.route_side) {
            Write-AgentLog ("{0}: trying the {1} address first" -f $(if ($script:RouteSide -eq 'inside') { 'On an internal network' } else { 'Not on an internal network' }), $script:RouteSide)
            $state.route_side = $script:RouteSide
        }
    }

    $extra = @($ExtraServices) + @($state.watch) | Where-Object { $_ } | Select-Object -Unique
    if (-not ($ReportOnly -or $ShowReport)) {
        # One run at a time (the start-up run and the regular one can meet just after a restart)
        if (-not (Get-RunLock) -and -not ((Stop-StuckRun) -and (Get-RunLock))) { Write-AgentLog 'Another run is still going; skipped this one'; return }
        $script:StepFile = Join-Path $DataPath 'run-step.txt'
        Wait-Network
        if ($script:Route) { $script:RouteSide = Get-RouteSide $script:Route }  # the network may have changed while waiting
    }
    $report = Get-Report $state $extra
    if ($state.service) { $report.service = $state.service }  # how the agent service was, after the last report
    if ($ReportOnly -or $ShowReport) { $report | ConvertTo-Json -Depth 10; return }

    $res = Send-Json '/agent/report' $report $state.token
    if ($res.status -eq 401) {
        Write-AgentLog 'Not enrolled yet: asking to join'
        $res = Send-Json '/agent/enrol' ([ordered]@{
                enrol_key = $EnrolKey; hostname = $report.hostname; fqdn = $report.fqdn
                ips = $report.ips; os = $report.os; agent_version = $AgentVersion; token = $state.token
            }) $null
        if ($res.status -eq 403) { throw 'The add-on rejected the enrolment key. Download a fresh copy of the script from the dashboard.' }
        if ($res.status -eq 410) {
            Write-AgentLog 'This server was rejected or revoked in the Rollcall dashboard. To ask again, run the script with -Uninstall and then -Install.'
            return
        }
        Write-AgentLog 'Waiting for an admin to approve this server in the Rollcall dashboard'
        return  # don't advance cursors: the events will be sent once approved
    }
    if ($res.status -eq 202) { Write-AgentLog 'Waiting for approval in the Rollcall dashboard'; return }
    if ($res.status -ne 200) { throw "Report rejected (HTTP $($res.status))" }
    if ($script:TlsWentOff) { $state.tls = @{ port = 0; pin = ''; off = $true }; $script:TlsWentOff = $false }
    if ($script:TlsMoved) { $state.tls = @{ port = [int]$script:TlsMoved.port; pin = [string]$script:TlsMoved.pin; off = $false; ok = '' }; $script:TlsMoved = $null }
    if ($script:TlsPinNow -and $script:ActiveServer -and (Test-PinnedUrl $script:ActiveServer) -and $state.tls -and [string]$state.tls.pin -eq $script:TlsPinNow -and [string]$state.tls.ok -ne $script:TlsPinNow) {
        Write-AgentLog "Reported over Rollcall's HTTPS: from now on this agent uses only that (plain HTTP only if Rollcall turns HTTPS off)"
        $state.tls = @{ port = [int]$state.tls.port; pin = [string]$state.tls.pin; off = $false; ok = [string]$state.tls.pin }
    }

    if ($res.body -and $res.body.watch_services) { $state.watch = @($res.body.watch_services) } else { $state.watch = @() }
    if ($report.Contains('apps')) { $state.apps_sent = $report.apps_hash }
    if ($report.Contains('ioc')) { $state.ioc_sent = $report.ioc_hash }
    if ($state.ps_next) { $state.ps_at = $state.ps_next; $state.ps_next = $null }
    if ($report.Contains('webfiles')) { Remove-Item -LiteralPath (Join-Path $DataPath 'web-pending.json') -Force -ErrorAction SilentlyContinue }
    $iocConf = if ($res.body) { $res.body.compromise } else { $null }
    $state.ioc_on = [bool]($iocConf -and $iocConf.on)
    if (-not $state.ioc_on) { $state.ioc_sent = $null }
    $ir = if ($res.body) { $res.body.ioc_rules } else { $null }
    if ($ir -and $ir.blob -and $ir.v) {
        if (Test-RollcallSignature ([Text.Encoding]::ASCII.GetBytes([string]$ir.blob)) ([string]$ir.sig)) {
            $state.ioc_rules = [string]$ir.blob; $state.ioc_rules_v = [string]$ir.v
        } else { Write-AgentLog "WARN Rollcall's compromise check rules didn't have a good signature; kept the ones this agent has" }
    }
    if ($res.body -and $res.body.send_ioc) { $state.ioc_sent = $null; $state.ioc_at = 0 }  # Rollcall hasn't got the list: next run
    if ($report.Contains('dc_health')) { $state.dch_sent = [string]$report.dc_health.id }
    if ($res.body -and $res.body.send_dc_health) { $state.dch_sent = $null }  # Rollcall hasn't got the last DC health checks
    if ($res.body -and $res.body.send_apps) { $state.apps_sent = $null }  # Rollcall hasn't got this list: send it next time
    if ($report.Contains('wordpress')) { $state.wp_sent = $report.wp_hash }
    if ($report.Contains('hardware')) { $state.hw_sent = $report.hw_hash }
    if ($report.Contains('svc_list')) { $state.svc_sent = $report.svc_hash }
    if ($res.body -and $res.body.send_services) { $state.svc_sent = $null }
    if ($res.body -and $res.body.send_hardware) { $state.hw_sent = $null }
    if ($res.body -and $res.body.send_wordpress) { $state.wp_sent = $null }
    if ($report.secrets -and $report.secrets.Contains('findings')) { $state.secrets_sent = $report.secrets.hash }
    if ($res.body -and $res.body.send_secrets) { $state.secrets_sent = $null }
    if ($report.Contains('event_logs') -and $report.event_logs.Contains('list')) { $state.elog_listed = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    if ($res.body -and $res.body.send_log_list) { $state.elog_listed = $null }
    # Microsoft's list of publicly disclosed ASP.NET machine keys (hash prefixes only), sent once to IIS servers
    # that have a fixed key; the next run compares against it (Get-MachineKeys)
    $mkl = if ($res.body) { $res.body.machine_key_list } else { $null }
    if ($mkl -and $mkl.v -and $mkl.h) {
        try {
            $hs = @(([string]$mkl.h) -split ',' | Where-Object { $_ -match '^[0-9A-F]{16}$' })
            if ($hs.Count) { Set-Content -LiteralPath (Join-Path $DataPath 'disclosed-keys.txt') -Value (@(([string]$mkl.v).Substring(0, [Math]::Min(40, ([string]$mkl.v).Length))) + $hs) -Encoding ASCII }
        } catch { Write-AgentLog "WARN Couldn't save the list of disclosed machine keys: $($_.Exception.Message)" }
    }
    $sc = if ($res.body) { $res.body.secret_scan } else { $null }
    if ($sc) {
        $state.secret_scan = @{ on = [bool]$sc.on; paths = @(@($sc.paths) | Where-Object { $_ } | ForEach-Object { ([string]$_).Substring(0, [Math]::Min(260, ([string]$_).Length)) } | Select-Object -First 20)
            hours = $(if ($sc.hours) { [int]$sc.hours } else { 24 }) }
    } else { $state.secret_scan = @{ on = $false } }
    $sf = if ($res.body) { $res.body.sfc } else { $null }
    $state.sfc_conf = $(if ($sf) { @{ on = [bool]$sf.on; day = [int]$sf.day; hour = [int]$sf.hour; dism = [bool]$sf.dism; run_now = [int64]$sf.run_now; repair = [int64]$sf.repair
        queued = [bool]$sf.queued; go = [int64]$sf.go } } else { $null })
    # A go, Run now or repair in this reply: start it now rather than at the next run (its result comes in the next report)
    if ($state.sfc_conf -and ($PSVersionTable.PSVersion.Major -lt 6 -or $IsWindows)) {
        $c = $state.sfc_conf; $j = $null
        if ($state.sfc_job) { try { $j = $state.sfc_job | ConvertFrom-Json } catch { } }
        $had = { param($k) if ($j -and $null -ne $j.$k) { [int64]$j.$k } else { [int64]0 } }
        $want = ([int64]$c.run_now -gt (& $had 'requested_now')) -or ([int64]$c.repair -gt (& $had 'requested_repair')) -or ($c.on -and $c.queued -and [int64]$c.go -gt (& $had 'requested_go'))
        if ($want -and -not ($j -and $j.state -eq 'running')) { try { $null = Get-SystemFileCheck $state $c } catch { Write-AgentLog "WARN System file check: $($_.Exception.Message)" } }
    }
    $state.last_run = ConvertTo-UtcString (Get-Date)
    if ($script:ActiveServer) { $state.last_server = $script:ActiveServer }
    # New addresses only with Rollcall's signature: a reply changed on the way can't send this agent elsewhere.
    # Without one, it carries on with the addresses it has.
    # With a serial (Rollcall 1.99 on): signed with a number that never goes down, so an older signed reply replayed
    # later is refused. Once this agent has had one, it needs one every time (review F7).
    $lastSerial = [int64]0; try { $lastSerial = [int64]$state.sig_serial } catch { }
    $serial = $null
    if ($res.body -and $null -ne $res.body.sig_serial -and $res.body.config_sig2 -and ([string]$res.body.sig_serial -match '^\d{1,15}$')) { $serial = [int64]$res.body.sig_serial }
    $tail = if ($null -ne $serial) { "serial=$serial`n" } else { '' }
    if ($null -ne $serial) {
        $signed = Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes(([Text.Encoding]::UTF8.GetString((Get-ConfigText $res.body))) + $tail)) ([string]$res.body.config_sig2)
        if ($signed -and $serial -lt $lastSerial) {
            Write-AgentLog "WARN Rollcall's reply was signed earlier than one this agent already had (an old reply sent again?); ignored"
            $signed = $false; $serial = $null
        } elseif ($signed) { $state.sig_serial = $serial }
    } elseif ($lastSerial -gt 0) {
        $signed = $false
        if ($res.body -and ($res.body.servers -or $res.body.route -or $res.body.tls -or $res.body.config_sig)) { Write-AgentLog "WARN Rollcall's reply had no serial, though earlier ones did; ignored its addresses and HTTPS details" }
    } else {
        $signed = $res.body -and $res.body.config_sig -and (Test-RollcallSignature (Get-ConfigText $res.body) ([string]$res.body.config_sig))
    }
    if ($res.body -and -not $signed -and ($res.body.servers -or $res.body.route)) { Write-AgentLog "WARN Rollcall's reply had addresses without a good signature; kept the ones this agent has" }
    # Rollcall's own HTTPS: the port and key, signed with the update key (so not changeable on the way)
    if ($res.body -and $res.body.tls -and ($null -ne $serial -or $lastSerial -eq 0)) {
        $tp = [int]$res.body.tls.port; $tk = [string]$res.body.tls.pin
        $ttext = "rollcall-agent-tls/1`nport=$tp`npin=$tk`n"
        $tlsOk = if ($null -ne $serial) { Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes($ttext + $tail)) ([string]$res.body.tls_sig2) } else { Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes($ttext)) ([string]$res.body.tls_sig) }
        if ($tp -gt 0 -and $tk -and $tlsOk) {
            if (-not $state.tls -or $state.tls.pin -ne $tk -or [int]$state.tls.port -ne $tp -or $state.tls.off) { Write-AgentLog "Rollcall's HTTPS is on: reports go to port $tp from the next run, to Rollcall's own key only" }
            $keepOk = ''; if ($state.tls -and [string]$state.tls.ok -eq $tk) { $keepOk = $tk }
            $state.tls = @{ port = $tp; pin = $tk; off = $false; ok = $keepOk }
        } else { Write-AgentLog "WARN Rollcall's HTTPS details didn't have a good signature; ignored" }
    } elseif ($signed -and $state.tls -and -not $state.tls.off) {
        # Only when Rollcall says so, signed (1.0.95, security review R4): a reply without its HTTPS details isn't enough
        if ($null -ne $serial -and $res.body.tls_off_sig -and (Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes("rollcall-agent-tls/1`noff`n" + $tail)) ([string]$res.body.tls_off_sig))) {
            Write-AgentLog "Rollcall's HTTPS was turned off; reports go over the address this agent has"
            $state.tls = @{ port = 0; pin = ''; off = $true }
        } else { Write-AgentLog "WARN Rollcall's reply had no HTTPS details and nothing signed saying it was turned off; kept using HTTPS" }
    } elseif ($signed -and -not $state.tls -and $TlsPin -notlike '__PM_*') { $state.tls = @{ port = 0; pin = ''; off = $true } }
    # The other event logs to read: only with Rollcall's signature and a serial, so a reply changed on the way can't
    # make this agent send logs nobody chose (1.0.65 on)
    if ($res.body -and $null -ne $res.body.event_logs -and $null -ne $serial) {
        $elc = @(ConvertTo-ElogConf @($res.body.event_logs))
        if (Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes((Get-ElogConfText @($res.body.event_logs)) + $tail)) ([string]$res.body.event_logs_sig)) {
            $newConf = $null; if ($elc.Count) { $newConf = ConvertTo-Json -InputObject @($elc) -Compress -Depth 4 }
            if ($newConf -ne $state.elog_conf) {
                Write-AgentLog ("Other event logs to read: " + $(if ($elc.Count) { ($elc | ForEach-Object { $_.log }) -join ', ' } else { 'none' }))
                foreach ($k in @($state.cursors.Keys | Where-Object { $_ -like 'elog:*' })) {
                    if (-not ($elc | Where-Object { "elog:$($_.log)" -eq $k })) { $state.cursors.Remove($k) }  # no longer read: start afresh if chosen again
                }
            }
            $state.elog_conf = $newConf
        } else { Write-AgentLog "WARN Rollcall's list of event logs to read didn't have a good signature; kept the one this agent has" }
    }
    if ($signed -and $res.body.servers) {
        $pushed = @($res.body.servers | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^https?://[^\s,;]+$' } | Select-Object -First 4)
        if ($pushed.Count -and (($pushed -join ',') -ne (@($state.servers) -join ','))) {
            Write-AgentLog ("Rollcall's addresses are now: " + ($pushed -join ', '))
        }
        if ($pushed.Count) { $state.servers = $pushed }
    }
    $rt = if ($signed) { $res.body.route } else { $null }
    if ($rt -and [string]$rt.inside -match '^https?://[^\s,;]+$' -and [string]$rt.outside -match '^https?://[^\s,;]+$') {
        $state.route = @{ inside = ([string]$rt.inside).TrimEnd('/'); outside = ([string]$rt.outside).TrimEnd('/')
            networks = @(@($rt.networks) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -First 50) }
    } elseif ($signed) {
        $state.route = $null; $state.route_side = $null  # not set under Agents (any more): the last address that worked goes first
    }
    Save-State $state
    $slow = $script:Timings.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
    $took = if ($report.run_ms) { '{0:N1} s' -f ($report.run_ms / 1000) } else { '?' }
    Write-AgentLog ("Report sent to {0}: {1} role(s), {2} error(s); run took {3}{4}" -f $script:ActiveServer, @($report.roles).Count, @($report.errors).Count, $took,
        $(if ($slow) { '; slowest: {0} {1:N1} s' -f $slow.Key, ($slow.Value / 1000) } else { '' }))
    if ($res.body -and $res.body.messages) {
        try { Show-RollcallMessages $state @($res.body.messages); Save-State $state } catch { Write-AgentLog "WARN Messages: $($_.Exception.Message)" }
    }
    if ($res.body -and ($res.body.actions -or $res.body.actions_cancel)) {
        try { Receive-RollcallActions $state @($res.body.actions) @($res.body.actions_cancel) } catch { Write-AgentLog "WARN Actions: $($_.Exception.Message)" }
    }
    if ($res.body) {
        try { Receive-SelfService $state $res.body.self_service } catch { Write-AgentLog "WARN Self Service: $($_.Exception.Message)" }
    }
    try { Invoke-SelfServiceRequests } catch { Write-AgentLog "WARN Self Service: $($_.Exception.Message)" }
    if ($res.body) {
        try { Invoke-MediaJobs $res.body.media_jobs $serial $tail } catch { Write-AgentLog "WARN Apps on this computer: $($_.Exception.Message)" }
    }
    # The update first: an action starts another PowerShell on this same script, which mustn't be swapped under it
    if ($res.body -and $res.body.agent_update) {
        # Why it didn't go goes to Rollcall with the next report (2.1.29; owner, 29 Dec: antivirus stopped one and only the
        # agent's own log said so), and Rollcall tells its admins; gone once an update goes in
        $ueFile = Join-Path $DataPath 'update-error.json'
        try {
            Invoke-AgentUpdate $state $res.body.agent_update
            Remove-Item -LiteralPath $ueFile -Force -ErrorAction SilentlyContinue
        } catch {
            Write-AgentLog "WARN Agent update: $($_.Exception.Message)"
            try { [IO.File]::WriteAllText($ueFile, (ConvertTo-Json -Compress -InputObject ([ordered]@{ version = [string]$res.body.agent_update.version; error = (Limit-Text ([string]$_.Exception.Message) 300); at = [DateTime]::UtcNow.ToString('o') }))) } catch { }
        }
    }
    if (Test-Path -LiteralPath $ActionsPath) { try { Start-ActionTask } catch { Write-AgentLog "WARN Actions: $($_.Exception.Message)" } }
    Register-StartupTask
    Set-TaskTimeLimit
    $svcConf = if ($res.body) { $res.body.service } else { $null }
    if ($svcConf -and $svcConf.relay -and $svcConf.relay.on) {
        # A relay only with Rollcall's signature (1.0.95, security review R2): a reply changed on the way can't make
        # this computer check addresses and ports for someone else, or open the firewall
        $rt = Get-RelayText $svcConf.relay
        if (-not ($null -ne $serial -and (Test-RollcallSignature ([Text.Encoding]::UTF8.GetBytes($rt + $tail)) ([string]$res.body.relay_sig)))) {
            Write-AgentLog "WARN Rollcall's reply made this computer a relay without a good signature; not relaying"
            $svcConf.relay = [pscustomobject]@{ on = $false; syslog = $false; udp_ports = @(); tcp_ports = @() }
        }
    }
    if ($svcConf -or $state.service -or $state.svc_hash) {
        try { Sync-AgentService $state $svcConf; Save-State $state } catch { Write-AgentLog "WARN Agent service: $($_.Exception.Message)" }
    }
    if ($script:LegacyLayout) { Move-ToNewName $state; try { Save-State $state } catch { } }
    else { Remove-OldName $state }
    $wasChecked = [bool]$state.perm_checked
    Test-AgentFolderSecurity $state
    if ($state.integrity -or $state.perm_checked -ne $wasChecked) { try { Save-State $state } catch { } }
    # After the report, so it never slows reports down; the findings go with the next one
    try {
        $st = Invoke-SecretScan $state
        if ($st -and $st.finished) {
            Write-AgentLog ("Password scan finished: {0} file(s) checked, {1} finding(s)" -f $st.files.Count, @($st.found).Count)
        }
    } catch { Write-AgentLog "WARN Password scan: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------
# Install / uninstall
# ---------------------------------------------------------------------------
function Install-Agent {
    if ($Server -like '__PM_*' -or $EnrolKey -like '__PM_*') {
        throw 'Download the script from the Rollcall dashboard (Agents) so it includes the add-on address and enrolment key.'
    }
    New-Item -ItemType Directory -Path $DataPath -Force | Out-Null
    Protect-DataFolder
    $open = @(Get-DataFolderWriters)
    if ($open.Count) {  # never create a SYSTEM task that runs from a folder others can change (review F9)
        throw "Couldn't lock down $DataPath (these can still change it: $($open -join ', ')). The agent wasn't installed; check the folder's permissions and run the install again."
    }
    # Installing over an agent still under the old name (Ping Monitor): its token and state come across, so it
    # stays approved; the new one removes the old task and folder once it has reported (Remove-OldName)
    if ($DataPath -eq $NewDataPath -and (Test-Path (Join-Path $OldDataPath 'state.json')) -and -not (Test-Path (Join-Path $NewDataPath 'state.json'))) {
        foreach ($f in @(Get-ChildItem -Path $OldDataPath -File)) {
            if ($f.Name -match '\.(ps1|old|new|tmp|lock)$|^agent\.log$|^run-step\.txt$') { continue }
            Copy-Item -Path $f.FullName -Destination (Join-Path $NewDataPath $f.Name) -Force
        }
        Write-AgentLog "Brought the token and state across from $OldDataPath (the old name); its task is removed after the first report"
    }
    $dest = Join-Path $DataPath $ScriptName
    # A startup script on the share can be older than a copy that has updated itself:
    # keep the newer one, so the two don't keep swapping versions.
    $installed = $null
    if (Test-Path $dest) { $m = Select-String -Path $dest -Pattern "\`$AgentVersion = '([^']+)'" | Select-Object -First 1; if ($m) { $installed = $m.Matches[0].Groups[1].Value } }
    if ($installed -and (Test-NewerVersion $installed $AgentVersion)) {
        Write-AgentLog "Kept the installed agent $installed (newer than this copy, $AgentVersion)"
    } elseif ($SelfPath -and (Test-Path $SelfPath)) {
        if ($SelfPath -ne $dest) { Copy-Item -Path $SelfPath -Destination $dest -Force }
    } elseif ($SelfText -and $SelfText -match '(Rollcall|Ping Monitor) agent') {
        # Run as a script block (no file): write the script text out, with a BOM
        # so Windows PowerShell reads it as UTF-8.
        [IO.File]::WriteAllText($dest, $SelfText, (New-Object Text.UTF8Encoding $true))
    }
    if (-not (Test-Path $dest)) { throw "Couldn't save the agent to $dest" }
    $null = Stop-StuckRun  # a stuck earlier run would keep the new one waiting (a healthy one is left to finish)
    $cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$dest`""
    if ($IgnoreCertificate) { $cmd += ' -IgnoreCertificate' }
    & schtasks.exe /Create /TN $TaskName /TR $cmd /SC MINUTE /MO $IntervalMinutes /RU SYSTEM /RL HIGHEST /F | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Couldn't create the scheduled task (schtasks exit code $LASTEXITCODE)" }
    Set-TaskTimeLimit
    & schtasks.exe /Run /TN $TaskName | Out-Null
    Write-AgentLog "Installed version $AgentVersion; reporting to $Server every $IntervalMinutes min"
    Write-Output "Rollcall agent $AgentVersion installed. It will appear in the dashboard's Agents list for approval within a minute."
}

# Also run once a minute after Windows starts, so Rollcall hears about a restart straight away
# (a paused computer's pause ends when it's back) instead of up to 5 minutes later.
# Called after the report is sent, and can never fail a run: in Windows PowerShell 5.1 with
# $ErrorActionPreference = 'Stop', anything a program writes to stderr would otherwise end the run.
$TaskTimeLimit = 'PT30M'
# The agent's scheduled tasks, put right after every report, so agents installed before a fix get it too
# (it can never fail a run):
# - Stop a run after 30 minutes. schtasks leaves Windows' default of 72 hours, and Windows doesn't start a task
#   again while it's still running, so one stuck run (a check that never answers) kept a device from reporting
#   for days. Runs take seconds, a few minutes at most.
# - Run on battery too (1.0.66). schtasks leaves Windows' default of mains power only, so a laptop off its
#   charger didn't report (or update) at all, and one unplugged mid-run was stopped. -Battery $false keeps the
#   default, for the system file check: heavy, and only run when asked.
# The scheduled tasks in the root folder, by name ($null if Task Scheduler can't be asked). Not schtasks /Query: for a
# task that isn't there it writes an error, and Windows PowerShell turns each line of that into an error record, which
# Windows logs as PowerShell event 4100 (Error Message = System error). Before 1.0.67 that was six warnings every run,
# on every computer, for the old Ping Monitor tasks, long since gone.
function Get-TaskNames {
    try {
        $s = New-Object -ComObject Schedule.Service
        $s.Connect()
        return @($s.GetFolder('\').GetTasks(1) | ForEach-Object { $_.Name })
    } catch { return $null }
}

function Set-TaskTimeLimit([string[]]$Names = @($TaskName, "$TaskName (start-up)"), [string]$Limit = $TaskTimeLimit, [bool]$Battery = $true) {
    $ErrorActionPreference = 'Continue'
    try {
        if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return }  # before Windows 8 / Server 2012
        foreach ($n in $Names) {
            $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
            if (-not $t) { continue }
            $did = @()
            if ([string]$t.Settings.ExecutionTimeLimit -ne $Limit) {
                $t.Settings.ExecutionTimeLimit = $Limit
                $did += "stops a run after $($Limit -replace '^PT', '' -replace 'M$', ' minutes' -replace 'H$', ' hours')"
            }
            if ($Battery -and ($t.Settings.DisallowStartIfOnBatteries -or $t.Settings.StopIfGoingOnBatteries)) {
                $t.Settings.DisallowStartIfOnBatteries = $false
                $t.Settings.StopIfGoingOnBatteries = $false
                $did += 'runs on battery too'
            }
            if (-not $did.Count) { continue }
            $null = Set-ScheduledTask -InputObject $t -ErrorAction Stop
            Write-AgentLog "The scheduled task '$n' now $($did -join ' and ')"
        }
    } catch { Write-AgentLog "WARN Couldn't set the scheduled task's settings: $($_.Exception.Message)" }
}

function Register-StartupTask {
    $ErrorActionPreference = 'Continue'
    try {
        $dest = Join-Path $DataPath $ScriptName
        if (-not $PSCommandPath -or $PSCommandPath -ne $dest -or -not (Get-Command schtasks.exe -ErrorAction SilentlyContinue)) { return }
        $name = "$TaskName (start-up)"
        $null = & schtasks.exe /Query /TN $name 2>&1
        if ($LASTEXITCODE -eq 0) { return }
        $cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$dest`""
        if ($IgnoreCertificate) { $cmd += ' -IgnoreCertificate' }
        $null = & schtasks.exe /Create /TN $name /TR $cmd /SC ONSTART /DELAY 0001:00 /RU SYSTEM /RL HIGHEST /F 2>&1
        if ($LASTEXITCODE -eq 0) { Write-AgentLog 'Added a start-up run, so restarts are reported straight away' }
        else { Write-AgentLog "WARN Couldn't add the start-up run (schtasks exit code $LASTEXITCODE)" }
    } catch { Write-AgentLog "WARN Couldn't add the start-up run: $($_.Exception.Message)" }
}

function Uninstall-Agent {
    if ($PSVersionTable.PSVersion.Major -lt 6 -or $IsWindows) { Remove-AgentService }  # running from the agent's folder: before it goes
    & schtasks.exe /Delete /TN $TaskName /F 2>$null | Out-Null
    Stop-AgentProcess (Get-AgentProcess)  # a run still going (or stuck) would otherwise carry on, holding the lock
    $ErrorActionPreference = 'Continue'
    $null = & schtasks.exe /Delete /TN "$TaskName (start-up)" /F 2>&1  # may not exist
    $null = & schtasks.exe /Delete /TN $SfcTaskName /F 2>&1  # the system file check's task, if it ever ran
    $null = & schtasks.exe /Delete /TN $ActionTaskName /F 2>&1  # the actions task, if one was ever asked for
    if ($PSVersionTable.PSVersion.Major -lt 6 -or $IsWindows) { try { Remove-SelfService $null 'the agent was removed' } catch { } }
    if (-not $script:LegacyLayout) {  # anything left under the old name (Ping Monitor) goes too
        foreach ($t in @($OldTaskName, "$OldTaskName (start-up)", "$OldTaskName (system file check)")) { $null = & schtasks.exe /Delete /TN $t /F 2>&1 }
        if ($DataPath -eq $NewDataPath -and (Test-Path $OldDataPath)) { Remove-Item -Path $OldDataPath -Recurse -Force -ErrorAction SilentlyContinue }
    }
    $ErrorActionPreference = 'Stop'
    if (Test-Path $DataPath) { Remove-Item -Path $DataPath -Recurse -Force }
    Write-Output 'Rollcall agent removed. Revoke it in the dashboard too if it was approved.'
}

function Main {
    try {
        $doInstall, $doUninstall, $doReport = [bool]$Install, [bool]$Uninstall, [bool]$ShowReport
        switch ($Action.Trim().ToLower()) {
            '' { }
            'install' { $doInstall = $true }
            'uninstall' { $doUninstall = $true }
            'report' { $doReport = $true }
            'runactions' { Invoke-RollcallActions; return }  # the actions task (started by the agent itself)
            'selfservice' { Invoke-SelfServiceRequests; return }  # the self-service task (a user's request, 2.1.0)
            default { throw "Unknown -Action '$Action'. Use Install, Uninstall or Report." }
        }
        if ($SecretTest) {
            $st = Invoke-SecretScan @{} 0 @((Resolve-Path -LiteralPath $SecretTest).Path)
            ConvertTo-Json -InputObject @($st.found | Sort-Object @{ e = { $_.path } }, @{ e = { [int]$_.line } }, @{ e = { $_.rule } }) -Depth 3
            return
        }
        if ($doUninstall) { Uninstall-Agent; return }
        if ($doInstall) { Install-Agent; return }
        Invoke-AgentRun -ReportOnly:$doReport
    } catch {
        Write-AgentLog "ERROR $($_.Exception.Message)"
        Write-Error $_.Exception.Message -ErrorAction Continue
        exit 1
    }
}

if ($MyInvocation.InvocationName -ne '.') { Main }
