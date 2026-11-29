# The agent's other-event-log functions with stand-in event reads (run by tests/test_eventlogs_agent.py)
$ErrorActionPreference = 'Stop'
$src = Get-Content $args[0] -Raw
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Limit-Text', 'ConvertTo-UtcString', 'Get-ElogConfText', 'ConvertTo-ElogConf', 'Hide-Secrets', 'Get-SidName', 'Get-ChosenLogEvents') {
    $f = $ast.Find({ param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n }, $true)
    Invoke-Expression $f.Extent.Text
}
foreach ($v in 'ElogNever', 'ElogOwn', 'ElogPerRun', 'ElogScan', 'ScanLimit') {
    $a = $ast.Find({ param($x) $x -is [Management.Automation.Language.AssignmentStatementAst] -and $x.Left.Extent.Text -eq "`$$v" }, $false)
    Invoke-Expression $a.Extent.Text
}
$out = [ordered]@{}
$conf = '[{"log":"Microsoft-Windows-AppLocker/EXE and DLL","what":"ids","ids":[8003,8004]},{"log":"Microsoft-Windows-TaskScheduler/Operational","what":"problems","ids":[]},{"log":"Security","what":"all","ids":[]},{"log":"X","what":"ids","ids":[]},{"log":"Y","what":"bogus","ids":[]}]' | ConvertFrom-Json
$out.text = Get-ElogConfText $conf[0..1]
$out.empty = Get-ElogConfText @()
$out.cleaned = @(ConvertTo-ElogConf $conf | ForEach-Object { "$($_.log)|$($_.what)|$($_.ids -join ',')" })
$out.hidden = Hide-Secrets 'Invoke-Thing -Password Hunter2; password=Hunter2 token: abc. The password expired.'

# Stand-in event reads: AppLocker has 105 matching (one over the cap of 100 is 5 over), PowerShell has a script block,
# and one log doesn't exist on this computer
function New-Ev($id, $lvl, $msg) { [pscustomobject]@{ Id = $id; Level = $lvl; ProviderName = 'Test'; TimeCreated = (Get-Date); UserId = $null; Message = $msg } | Add-Member -MemberType ScriptMethod -Name Dispose -Value { } -PassThru }
# Windows' own "no such log" (its message is in the system's language, so the agent goes by the type's name)
class EventLogNotFoundException : System.Exception { EventLogNotFoundException([string]$m) : base($m) { } }
$script:asked = @()
function Get-NewEvents([string]$Log, [DateTime]$Since, [int[]]$Ids, [int[]]$Levels, [string]$CursorName, $State) {
    $script:asked += "$Log ids=$($Ids -join ',') levels=$($Levels -join ',') cursor=$CursorName scan=$ScanLimit"
    if ($Log -like '*Missing*') { throw [EventLogNotFoundException]::new('Der angegebene Kanal wurde nicht gefunden.') }
    if ($Log -like '*PowerShell*') { return @((New-Ev 4104 3 'Creating Scriptblock text'), (New-Ev 4100 3 'Error: -Password Hunter2 failed')) }
    return @(1..105 | ForEach-Object { New-Ev 8004 2 "C:\BAD$_.EXE was prevented from running." })
}
function Get-EventFields($e) { @{ FilePath = 'C:\BAD.EXE'; ClientSecret = 'xyz'; Fqbn = '-' } }
function Get-EventMessage($e) { [string]$e.Message }
function Add-CollectorError($what, $err) { $script:errs += "$what" }
$script:errs = @()
$state = @{ cursors = @{ 'elog:Microsoft-Windows-AppLocker/EXE and DLL' = 5 }; elog_conf = (ConvertTo-Json -Compress -Depth 4 -InputObject @(
    [ordered]@{ log = 'Microsoft-Windows-AppLocker/EXE and DLL'; what = 'ids'; ids = @(8003, 8004) },
    [ordered]@{ log = 'Microsoft-Windows-PowerShell/Operational'; what = 'problems'; ids = @() },
    [ordered]@{ log = 'Microsoft-Windows-Missing/Operational'; what = 'all'; ids = @() })) }
$r = Get-ChosenLogEvents $state (Get-Date).AddMinutes(-5)
$out.count = @($r.events).Count
$out.more = $r.more['Microsoft-Windows-AppLocker/EXE and DLL']
$out.ps_ids = @($r.events | Where-Object { $_.log -like '*PowerShell*' } | ForEach-Object { $_.id })
$out.ps_msg = @($r.events | Where-Object { $_.log -like '*PowerShell*' })[0].message
$out.fields = @($r.events)[0].fields
$out.asked = $script:asked
$out.errs = $script:errs
$out.scan_after = $ScanLimit
$out | ConvertTo-Json -Depth 5
