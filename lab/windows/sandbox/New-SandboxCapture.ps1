# FENGARDE Windows Sandbox capture, HOST side: stage the inputs, write the .wsb, start the sandbox.
# Normally started by double-clicking start-capture.cmd. Does not need administrator rights.
# It copies only this repo's lab files and the two vendor tool folders you placed under tools\ into staging\,
# and maps staging\ (read-only) plus one new empty output\run-<time>\ folder into the sandbox. It reads nothing else.
# -NoExitAudit: the sandbox switches Process Termination auditing OFF (no 4689), for the lifetime_untracked grade.
# -Storylines / -ChurnUnits: override the counts in ..\fblab-plan.json for this run (0 = the plan's value).
param([switch]$NoLaunch, [switch]$NoExitAudit, [ValidateRange(0, 20)][int]$Storylines = 0, [ValidateRange(0, 20000)][int]$ChurnUnits = 0)
$ErrorActionPreference = 'Stop'

$here   = Split-Path -Parent $MyInvocation.MyCommand.Path     # lab\windows\sandbox
$labDir = Split-Path -Parent $here                              # lab\windows
$wsbExe = Join-Path $env:windir 'System32\WindowsSandbox.exe'

if (-not (Test-Path -LiteralPath $wsbExe)) {
  throw 'Windows Sandbox is not enabled. One-time, in an elevated PowerShell: Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All   (then reboot). See README.md in this folder.'
}
$sysmon = Join-Path $here 'tools\Sysmon64.exe'
$fbDir  = Join-Path $here 'tools\fluent-bit'
$fbExe  = Join-Path $fbDir 'bin\fluent-bit.exe'
foreach ($f in @($sysmon, $fbExe)) {
  if (-not (Test-Path -LiteralPath $f)) { throw "Missing $f . Download Sysmon and the Fluent Bit Windows zip from the vendors and place them under tools\ as README.md describes." }
}

$sig = Get-AuthenticodeSignature -LiteralPath $sysmon
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
  throw "Sysmon64.exe does not carry a valid Microsoft signature (status $($sig.Status)). Download it again from the Sysinternals page."
}

# Staging: recreated every run so nothing stale is mapped.
$staging = Join-Path $here 'staging'
if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
New-Item -ItemType Directory -Path "$staging\tools" | Out-Null
Copy-Item -LiteralPath $sysmon -Destination "$staging\tools\Sysmon64.exe"
Copy-Item -LiteralPath $fbDir -Destination "$staging\tools\fluent-bit" -Recurse
Copy-Item -LiteralPath (Join-Path $here 'sandbox-capture.ps1') -Destination $staging
Copy-Item -LiteralPath (Join-Path $labDir 'sysmon-lab.xml') -Destination $staging
Copy-Item -LiteralPath (Join-Path $labDir 'fb-lab.conf') -Destination $staging
foreach ($f in @('fblab-common.ps1', 'fblab-workload.ps1', 'fblab-stoptree.ps1', 'fblab-plan.json')) { Copy-Item -LiteralPath (Join-Path $labDir $f) -Destination $staging }

$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$output = Join-Path $here "output\run-$stamp"
New-Item -ItemType Directory -Path $output | Out-Null

function XmlEsc([string]$s) { [Security.SecurityElement]::Escape($s) }
# Arguments for sandbox-capture.ps1: switches and integers only, so nothing from outside can reach the command line.
$capArgs = @()
if ($NoExitAudit) { $capArgs += '-NoExitAudit' }
if ($Storylines -gt 0) { $capArgs += "-Storylines $Storylines" }
if ($ChurnUnits -gt 0) { $capArgs += "-ChurnUnits $ChurnUnits" }
$wsb = (Get-Content -LiteralPath (Join-Path $here 'fengarde-capture.wsb.template') -Raw).Replace('__STAGING__', (XmlEsc $staging)).Replace('__OUTPUT__', (XmlEsc $output)).Replace('__ARGS__', (XmlEsc ($capArgs -join ' ')))
$wsbPath = Join-Path $here 'fengarde-capture.generated.wsb'
Set-Content -LiteralPath $wsbPath -Value $wsb -Encoding UTF8

'Hashes of the staged tool copies (compare with the vendor download pages; close the sandbox window if they differ):'
'  Sysmon64.exe    SHA256 {0}  (Microsoft Authenticode signature: valid)' -f (Get-FileHash -LiteralPath "$staging\tools\Sysmon64.exe" -Algorithm SHA256).Hash
'  fluent-bit.exe  SHA256 {0}' -f (Get-FileHash -LiteralPath "$staging\tools\fluent-bit\bin\fluent-bit.exe" -Algorithm SHA256).Hash
"Output folder for this run: $output"
"Exit auditing (4689) in the sandbox: $(if ($NoExitAudit) { 'OFF (lifetime_untracked host)' } else { 'on' })"
'The sandbox shuts itself down if every check passed, usually after 10 to 15 minutes. Do not close its window before DONE.txt exists in the output folder; INCOMPLETE.txt or ERROR.txt means it stays open on purpose.'

if ($NoLaunch) { "Not launching (-NoLaunch). Config: $wsbPath"; return }
Start-Process -FilePath $wsbExe -ArgumentList "`"$wsbPath`""
