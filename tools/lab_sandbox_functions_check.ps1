# Runs Wait-Marker from lab/windows/fblab-common.ps1 on made-up record lines. The function is taken from the file's
# syntax tree, so nothing else in it runs. The record counting and the RD1 checks of the same file run in
# lab/windows/test_capture_kit.py on simulated captures. Called by tools/test_lab_sandbox.py.
param([Parameter(Mandatory = $true)][string]$Script)
$ErrorActionPreference = 'Stop'

$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$errors)
if ($errors) { throw "parse errors in $Script" }
foreach ($name in @('Wait-Marker')) {
  $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
  if (-not $fn) { throw "function $name not found in $Script" }
  . ([scriptblock]::Create($fn.Extent.Text))
}

$fails = New-Object System.Collections.ArrayList
function Check($cond, [string]$msg) { if (-not $cond) { [void]$fails.Add($msg) } }

$sys = 'Microsoft-Windows-Sysmon/Operational'

# Wait-Marker: true only when every channel has the marker; reads a file another handle is still writing.
$file = Join-Path ([IO.Path]::GetTempPath()) ('fblab-wait-' + [guid]::NewGuid().ToString('N') + '.ndjson')
try {
  Check (-not (Wait-Marker $file 'FBLAB-Z01' @('Security', $sys) 0)) 'a missing file was reported as drained'
  $out = [IO.File]::Open($file, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
  $writer = New-Object IO.StreamWriter($out)
  $writer.AutoFlush = $true
  try {
    $writer.WriteLine('{"Channel":"Security","CommandLine":"echo FBLAB-Z01"}')
    Check (-not (Wait-Marker $file 'FBLAB-Z01' @('Security', $sys) 0)) 'one of two channels was enough'
    $writer.WriteLine('{"Channel":"' + $sys + '","CommandLine":"echo FBLAB-W01"}')
    Check (-not (Wait-Marker $file 'FBLAB-Z01' @('Security', $sys) 0)) 'another marker stood in for FBLAB-Z01'
    $writer.WriteLine('{"Channel":"' + $sys + '","CommandLine":"echo FBLAB-Z01"}')
    Check (Wait-Marker $file 'FBLAB-Z01' @('Security', $sys) 0) 'the marker in both channels was not found'
  } finally { $writer.Dispose() }
} finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }

if ($fails.Count) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'functions ok'
exit 0
