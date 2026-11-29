# Installs the test MSI on a GitHub Windows machine: silently (as MECM does: no screens), then
# interactively (the "installed" screen must appear; a screenshot is kept). Run from the repo root.
param([string]$Msi = 'out\agent.msi', [string]$Out = 'out')
$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path $Msi).Path
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path
function Install([string]$Mode, [string]$Log) {
    $argList = @('/i', "`"$Msi`"", '/l*v', "`"$Log`"") + $(if ($Mode -eq 'silent') { @('/qn') } else { @() })
    return Start-Process msiexec.exe -ArgumentList $argList -PassThru
}
function Remove-Agent {
    $p = Get-CimInstance Win32_Product -Filter "Name = 'Rollcall agent'" -ErrorAction SilentlyContinue
    foreach ($x in @($p)) { Start-Process msiexec.exe -ArgumentList @('/x', $x.IdentifyingNumber, '/qn') -Wait }
}
function Fail([string]$Why) { Write-Host "FAILED: $Why"; exit 1 }

# 1. Silent install: must succeed, set up the scheduled task, and show no screen
$p = Install 'silent' "$Out\silent.log"; $p.WaitForExit()
if ($p.ExitCode -ne 0) { Fail "silent install exit code $($p.ExitCode)" }
if (-not (Get-ScheduledTask -TaskName 'Rollcall Agent' -ErrorAction SilentlyContinue)) { Fail 'no scheduled task after the silent install' }
if ((Get-Content "$Out\silent.log" -Raw) -match 'Dialog created|Action start .*: RcDone') { Fail 'a screen was shown in a silent install' }
Write-Host 'Silent install: OK, no screens'
Remove-Agent

# 2. Interactive install: the "installed" screen must appear
$p = Install 'full' "$Out\interactive.log"
$shown = $false
for ($i = 0; $i -lt 120 -and -not $shown; $i++) {
    Start-Sleep -Seconds 1
    if ((Test-Path "$Out\interactive.log") -and ((Get-Content "$Out\interactive.log" -Raw -ErrorAction SilentlyContinue) -match 'Dialog created.*RcDone|Action start .*: RcDone')) { $shown = $true }
}
Start-Sleep -Seconds 3
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    [System.Drawing.Graphics]::FromImage($bmp).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $bmp.Save("$Out\installed-screen.png", [System.Drawing.Imaging.ImageFormat]::Png)
} catch { Write-Host "Couldn't take a screenshot: $($_.Exception.Message)" }
# Also print just the installer window into the log (base64 PNG between markers), so the screen can be
# looked at without downloading attachments
try {
    Add-Type -Namespace W -Name U -MemberDefinition '[DllImport("user32.dll")] public static extern bool GetWindowRect(System.IntPtr h, out RECT r); public struct RECT { public int L, T, R, B; }'
    $w = Get-Process msiexec -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle } | Select-Object -First 1
    $r = New-Object W.U+RECT
    if ($w -and [W.U]::GetWindowRect($w.MainWindowHandle, [ref]$r) -and (Test-Path "$Out\installed-screen.png")) {
        $full = [System.Drawing.Image]::FromFile("$Out\installed-screen.png")
        $crop = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
        [System.Drawing.Graphics]::FromImage($crop).DrawImage($full, (New-Object System.Drawing.Rectangle 0, 0, $crop.Width, $crop.Height), $r.L, $r.T, $crop.Width, $crop.Height, [System.Drawing.GraphicsUnit]::Pixel)
        $ms = New-Object IO.MemoryStream; $crop.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $b64 = [Convert]::ToBase64String($ms.ToArray())
        Write-Host "WINDOW-PNG-BEGIN $($w.MainWindowTitle)"
        for ($i = 0; $i -lt $b64.Length; $i += 1000) { Write-Host ("WINDOW-PNG " + $b64.Substring($i, [Math]::Min(1000, $b64.Length - $i))) }
        Write-Host 'WINDOW-PNG-END'
    }
} catch { Write-Host "Couldn't capture the installer window: $($_.Exception.Message)" }
Get-Process msiexec -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle } | Stop-Process -Force
if (-not $shown) { Fail 'the "installed" screen was not shown in an interactive install' }
if (-not (Get-ScheduledTask -TaskName 'Rollcall Agent' -ErrorAction SilentlyContinue)) { Fail 'no scheduled task after the interactive install' }
Write-Host 'Interactive install: OK, "installed" screen shown'
Remove-Agent

# 3. Uninstalling must work, checked rather than assumed: silently (MECM), with the agent having changed the version
# Programs and Features shows (agent 1.0.64 on), and with the installer's screens (Programs and Features' Uninstall)
function Show-Failure([string]$Log, [string]$What) {
    $lines = @(Get-Content $Log -ErrorAction SilentlyContinue)
    $hits = @(0..($lines.Count - 1) | Where-Object { $lines[$_] -match '2762|Return value 3|Error \d{4}|CustomAction .* returned' })
    foreach ($i in ($hits | Select-Object -First 6)) { $lines[[Math]::Max(0, $i - 12)..[Math]::Min($lines.Count - 1, $i + 3)] | ForEach-Object { Write-Host "  | $_" }; Write-Host '  ----' }
    Fail $What
}
function Get-Code { @(Get-CimInstance Win32_Product -Filter "Name = 'Rollcall agent'" -ErrorAction SilentlyContinue)[0].IdentifyingNumber }
function Install-Quietly { $p = Install 'silent' "$Out\reinstall.log"; $p.WaitForExit(); if ($p.ExitCode -ne 0) { Fail "reinstall exit code $($p.ExitCode)" } }
function Uninstall([string]$Name, [string[]]$Ui) {
    $code = Get-Code
    if (-not $code) { Fail "${Name}: not installed" }
    $log = "$Out\uninstall-$Name.log"
    $p = Start-Process msiexec.exe -ArgumentList (@('/x', $code, '/l*v', "`"$log`"") + $Ui) -PassThru
    if (-not $p.WaitForExit(180000)) {
        # a screen waiting for someone: the finished one is fine, anything else is a failure
        $text = Get-Content $log -Raw -ErrorAction SilentlyContinue
        Get-Process msiexec -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle } | Stop-Process -Force
        if ($text -notmatch 'Removal completed successfully') { Show-Failure $log "${Name}: stuck on a screen" }
    } elseif ($p.ExitCode -notin 0, 3010) { Show-Failure $log "${Name}: exit code $($p.ExitCode)" }
    if (Get-Code) { Show-Failure $log "${Name}: still installed afterwards" }
    if (Get-ScheduledTask -TaskName 'Rollcall Agent' -ErrorAction SilentlyContinue) { Fail "${Name}: the scheduled task was left behind" }
    Write-Host "Uninstall ($Name): OK"
}
Install-Quietly
Uninstall 'silent' @('/qn')
Install-Quietly
# what agent 1.0.64 on does: the version shown becomes the agent's own, in both places Windows keeps it
$code = Get-Code
$g = $code.Trim('{}').Split('-')
$rev = { param($x) -join ($x.ToCharArray()[($x.Length - 1)..0]) }
$pairs = { param($x) -join (0..($x.Length / 2 - 1) | ForEach-Object { $x.Substring($_ * 2 + 1, 1) + $x.Substring($_ * 2, 1) }) }
$packed = (& $rev $g[0]) + (& $rev $g[1]) + (& $rev $g[2]) + (& $pairs $g[3]) + (& $pairs $g[4])
Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$code" -Name DisplayVersion -Value '9.9.9'
$ip = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\$packed\InstallProperties"
if (Test-Path $ip) { Set-ItemProperty $ip -Name DisplayVersion -Value '9.9.9' } else { Write-Host "No InstallProperties at $ip" }
Uninstall 'version-shown-changed' @('/qn')
Install-Quietly
Uninstall 'with-screens' @('/qf')
if ((Get-Content "$Out\uninstall-with-screens.log" -Raw) -match 'Dialog created.*RcDone|Action start .*: RcDone') { Fail 'the "installed and running" screen was shown on uninstall' }

# 4. A machine installed from an installer before 1.106.1 (whose uninstall failed with 2762): Windows keeps that
# installer and uses it to uninstall. Both ways out must work: installing the new one over it, then uninstalling;
# or, to remove it there and then, the agent's own -Uninstall and msiexec told to skip the broken step.
$Before = Join-Path (Split-Path $Msi) 'agent-before.msi'
if (-not (Test-Path $Before)) { Fail "no $Before to check putting right an old install with" }
if (Test-Path $Before) {
    function Install-Before { $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$Before`"", '/qn', '/l*v', "`"$Out\before.log`"") -PassThru; $p.WaitForExit(); if ($p.ExitCode -ne 0) { Fail "installing the old installer: exit code $($p.ExitCode)" } }
    Install-Before
    $p = Start-Process msiexec.exe -ArgumentList @('/x', (Get-Code), '/qn', '/l*v', "`"$Out\before-x.log`"") -PassThru; $p.WaitForExit()
    Write-Host "Old installer's own uninstall: exit code $($p.ExitCode)$(if ((Get-Content "$Out\before-x.log" -Raw) -match '2762') { ' (error 2762, as reported)' })"
    if (Get-Code) {
        # way 1: the new installer over it (the old one's uninstall runs as an upgrade, which skips the broken step)
        Install-Quietly
        Uninstall 'after-installing-the-new-one-over-an-old-one' @('/qn')
        # way 2: there and then
        Install-Before
        $code = Get-Code
        $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\Rollcall\RollcallAgent.ps1" -Uninstall
        $p = Start-Process msiexec.exe -ArgumentList @('/x', $code, '/qn', 'UPGRADINGPRODUCTCODE=1', '/l*v', "`"$Out\before-skip.log`"") -PassThru; $p.WaitForExit()
        if ($p.ExitCode -notin 0, 3010 -or (Get-Code)) { Show-Failure "$Out\before-skip.log" "removing an old install there and then: exit code $($p.ExitCode)" }
        if (Get-ScheduledTask -TaskName 'Rollcall Agent' -ErrorAction SilentlyContinue) { Fail 'removing an old install there and then left the scheduled task' }
        Write-Host 'Old install removed there and then: OK'
    } else { Write-Host "(this build machine's wixl put the steps in the right place, so there's no broken install to put right)" }
}

