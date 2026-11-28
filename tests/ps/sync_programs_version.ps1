# Sync-ProgramsVersion against a stand-in registry (run by tests/test_agent_programs_version.py)
$ErrorActionPreference = 'Stop'
$src = Get-Content $args[0] -Raw
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Get-PackedGuid', 'Sync-ProgramsVersion') {
    $f = $ast.Find({ param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n }, $true)
    Invoke-Expression $f.Extent.Text
}
$AgentVersion = '9.9.9'
$code = '{11111111-2222-3333-4444-555555555555}'
$packed = Get-PackedGuid $code
$reg = @{
  "U\$code" = @{ DisplayName = 'Rollcall agent'; Publisher = 'Rollcall'; DisplayVersion = '1.0.60'; Version = 16777276 }
  'U\{AAAAAAAA-0000-0000-0000-000000000000}' = @{ DisplayName = 'Rollcall agent'; Publisher = 'Someone else'; DisplayVersion = '9' }
  'U\Other' = @{ DisplayName = 'Google Chrome'; Publisher = 'Google LLC'; DisplayVersion = '158.0' }
  "I\$packed\InstallProperties" = @{ DisplayVersion = '1.0.60'; Version = 16777276 }
}
$sets = [Collections.Generic.List[string]]::new()
function Get-ChildItem($Path, $ErrorAction) { $reg.Keys | Where-Object { $_ -like 'U\*' } | ForEach-Object { [pscustomobject]@{ PSPath = $_; PSChildName = $_.Substring(2) } } }
function Get-ItemProperty($Path, $ErrorAction) { if ($reg.ContainsKey($Path)) { [pscustomobject]$reg[$Path] } }
function Test-Path($p) { $reg.ContainsKey($p) }
function Set-ItemProperty($Path, $Name, $Value) { $reg[$Path][$Name] = $Value; $sets.Add("$Path $Name=$Value") }
function Join-Path($a, $b) { "$a\$b" }
$n = Sync-ProgramsVersion 'U' 'I'
"changed: $n"; $sets
"uninstall: $($reg["U\$code"].DisplayVersion) version dword: $($reg["U\$code"].Version)"
"installer: $($reg["I\$packed\InstallProperties"].DisplayVersion) dword: $($reg["I\$packed\InstallProperties"].Version)"
"others: $($reg['U\{AAAAAAAA-0000-0000-0000-000000000000}'].DisplayVersion) $($reg['U\Other'].DisplayVersion)"
$sets.Clear(); "second run changed: $(Sync-ProgramsVersion 'U' 'I')"
