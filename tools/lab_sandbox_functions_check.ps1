# Runs Add-ChurnRecord, Get-ChurnProblem and Wait-Marker from sandbox-capture.ps1 on made-up record lines.
# The functions are taken from the script's syntax tree, so its body (sandbox only) never runs.
# Called by tools/test_lab_sandbox.py.
param([Parameter(Mandatory = $true)][string]$Script)
$ErrorActionPreference = 'Stop'

$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$errors)
if ($errors) { throw "parse errors in $Script" }
foreach ($name in 'Add-ChurnRecord', 'Get-ChurnProblem', 'Wait-Marker') {
  $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
  if (-not $fn) { throw "function $name not found in $Script" }
  . ([scriptblock]::Create($fn.Extent.Text))
}

$fails = New-Object System.Collections.ArrayList
function Check($cond, [string]$msg) { if (-not $cond) { [void]$fails.Add($msg) } }

$sys = 'Microsoft-Windows-Sysmon/Operational'
$marker = 'FBLAB-G01'
$cmd = 'C:\\Windows\\System32\\cmd.exe'

function Start4688([string]$id, [string]$commandLine) {
  @('Security|4688', ('{"EventID":4688,"ProcessID":4,"Channel":"Security","EventData":{"NewProcessId":"' + $id + '","NewProcessName":"' + $cmd + '","ProcessId":"0x1708","CommandLine":"' + $commandLine + '"}}'))
}
function Exit4689([string]$id) {
  @('Security|4689', ('{"EventID":4689,"ProcessID":4,"Channel":"Security","EventData":{"Status":"0x0","ProcessId":"' + $id + '","ProcessName":"' + $cmd + '"}}'))
}
function Start1([string]$guid, [string]$commandLine) {
  @("$sys|1", ('{"EventID":1,"Channel":"' + $sys + '","EventData":{"ProcessGuid":"{' + $guid + '}","ProcessId":16,"Image":"' + $cmd + '","CommandLine":"' + $commandLine + '","ParentProcessGuid":"{0000-ffff}"}}'))
}
function Exit5([string]$guid) {
  @("$sys|5", ('{"EventID":5,"Channel":"' + $sys + '","EventData":{"ProcessGuid":"{' + $guid + '}","ProcessId":16,"Image":"' + $cmd + '"}}'))
}

function Count-Records($records) {
  $churn = [ordered]@{ spawned = 0; failed = 0; reused_pids = 1 }
  foreach ($k in 'records_security_4688', 'records_security_4689', 'records_sysmon_1', 'records_sysmon_5') { $churn[$k] = 0 }
  $open = @{}
  foreach ($r in $records) { Add-ChurnRecord $churn $open $r[0] $r[1] $marker }
  $churn
}
function Counts($c) { '{0} {1} {2} {3}' -f $c['records_security_4688'], $c['records_security_4689'], $c['records_sysmon_1'], $c['records_sysmon_5'] }

$own = '/d /c rem FBLAB-G01 n1'
$other = '/d /c echo FBLAB-G02'

# Two churn processes that share a process id, one after the other: both are complete.
$good = @(
  (Start4688 '0x10' $own), (Start1 'aaaa-0001' $own), (Exit4689 '0x10'), (Exit5 'aaaa-0001'),
  (Start4688 '0x10' $own), (Start1 'aaaa-0002' $own), (Exit4689 '0x10'), (Exit5 'aaaa-0002'))
$c = Count-Records $good
Check ((Counts $c) -eq '2 2 2 2') "two complete processes counted as $(Counts $c)"
$c['spawned'] = 2
$p = @(Get-ChurnProblem $c 2)
Check ($p.Count -eq 0) "a complete churn reported: $($p -join '; ')"

# A1 and A2: one churn process has no exit record; another cmd.exe of the script exits and must not stand in for it.
$padded = @(
  (Start4688 '0x20' $own), (Start1 'bbbb-0001' $own),
  (Start4688 '0x30' $other), (Start1 'bbbb-0002' $other), (Exit4689 '0x30'), (Exit5 'bbbb-0002'),
  (Exit4689 '0x40'), (Exit5 'bbbb-0003'))
$c = Count-Records $padded
Check ((Counts $c) -eq '1 0 1 0') "other cmd.exe exits were counted: $(Counts $c)"
$c['spawned'] = 1
$p = (@(Get-ChurnProblem $c 1)) -join '; '
Check ($p -like '*records_security_4689 = 0 for 1*') "a missing 4689 was not reported: $p"
Check ($p -like '*records_sysmon_5 = 0 for 1*') "a missing Sysmon 5 was not reported: $p"

# The exit is missing and another process gets the same process id: its exit is not the churn's.
$c = Count-Records @((Start4688 '0x50' $own), (Start4688 '0x50' $other), (Exit4689 '0x50'))
Check ((Counts $c) -eq '1 0 0 0') "an exit after the id was handed out again was counted: $(Counts $c)"

# The other three gate conditions.
$c = Count-Records $good
$c['spawned'] = 2; $c['failed'] = 1; $c['reused_pids'] = 0
$p = (@(Get-ChurnProblem $c 3)) -join '; '
Check ($p -like '*started only 2*' -and $p -like '*1 process(es) failed*' -and $p -like '*reused no process id*') "gate: $p"

# Wait-Marker: true only when every channel has the marker; reads a file another handle is still writing.
$file = Join-Path ([IO.Path]::GetTempPath()) ('fblab-wait-' + [guid]::NewGuid().ToString('N') + '.ndjson')
try {
  Check (-not (Wait-Marker $file 'FBLAB-G02' @('Security', $sys) 0)) 'a missing file was reported as drained'
  $out = [IO.File]::Open($file, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
  $writer = New-Object IO.StreamWriter($out)
  $writer.AutoFlush = $true
  try {
    $writer.WriteLine('{"Channel":"Security","CommandLine":"echo FBLAB-G02"}')
    Check (-not (Wait-Marker $file 'FBLAB-G02' @('Security', $sys) 0)) 'one of two channels was enough'
    $writer.WriteLine('{"Channel":"' + $sys + '","CommandLine":"echo FBLAB-G02"}')
    Check (Wait-Marker $file 'FBLAB-G02' @('Security', $sys) 0) 'the marker in both channels was not found'
  } finally { $writer.Dispose() }
} finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }

if ($fails.Count) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'functions ok'
exit 0
