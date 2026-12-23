# FENGARDE Windows lab: the RD1 capture on a lab VM or a second machine (the same capture the Windows Sandbox kit makes:
# fblab-common.ps1 + fblab-workload.ps1). Real Security and Sysmon records via Fluent Bit; output is a local folder only,
# nothing leaves the machine. Run from an ELEVATED Windows PowerShell on a DEDICATED LAB MACHINE, never on a working one:
# it changes the audit policy and the event log sizes, installs Sysmon, and creates and deletes local accounts,
# scheduled tasks and services. -Undo restores what it changed.
#   powershell -ExecutionPolicy Bypass -File .\run-lab.ps1 -ConfirmLabMachine -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe -FluentBitExe C:\fb-lab\fluent-bit\bin\fluent-bit.exe
#   ... add -NoExitAudit for a host without 4689 (the lifetime_untracked grade)
#   powershell -ExecutionPolicy Bypass -File .\run-lab.ps1 -Undo -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe
# Audit subcategories are addressed by GUID because their names are localized (German: "Anmelden", not "Logon").
param(
  [Parameter(Mandatory = $true)][string]$SysmonExe,
  [string]$FluentBitExe,
  [switch]$ConfirmLabMachine,     # required for a capture: this is a dedicated lab machine
  [switch]$NoExitAudit,           # Process Termination auditing OFF for this capture (no 4689)
  [string]$OutputRoot = 'C:\fb-lab\captures',
  [int]$WarmupSeconds = 0,        # 0 = the plan's warmup_seconds (75)
  [ValidateRange(0, 20)][int]$Storylines = 0,       # 0 = the plan's count; -Undo cleans FBLAB-S1..S20
  [ValidateRange(0, 20000)][int]$ChurnUnits = 0,    # 0 = the plan's units
  [int]$ChurnMaxSeconds = 0,      # 0 = the plan's max_seconds
  [int]$DrainMaxSeconds = 300,
  [int]$FlushSeconds = 25,
  [switch]$Undo
)
$ErrorActionPreference = 'Continue'   # native tools write to stderr; do not turn that into terminating errors on PS 5.1
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Not elevated: start PowerShell with "Run as administrator".'
}
if ($env:USERNAME -eq 'WDAGUtilityAccount') { throw 'This is Windows Sandbox: use sandbox\start-capture.cmd on the host instead.' }
if (-not (Test-Path -LiteralPath $SysmonExe)) { throw "SysmonExe not found: $SysmonExe" }
if (-not $Undo) {
  if (-not $ConfirmLabMachine) { throw 'Add -ConfirmLabMachine to confirm this is a dedicated lab machine (see the header of this script and README.md).' }
  if (-not $FluentBitExe) { throw '-FluentBitExe is required (except with -Undo).' }
  if (-not (Test-Path -LiteralPath $FluentBitExe)) { throw "FluentBitExe not found: $FluentBitExe" }
}
$here        = Split-Path -Parent $MyInvocation.MyCommand.Path
$lab         = 'C:\fb-lab'
$work        = "$lab\work"
$rec         = "$lab\out"           # fb-lab.conf writes here
$cfgDir      = $here
$labUser     = 'fblabuser'
$ExitAudit   = -not $NoExitAudit
$fbExe       = $FluentBitExe
$stateFile   = "$lab\lab-state.json"       # what the machine had before the FIRST run; read by -Undo
$auditBackup = "$lab\auditpol-backup.csv"  # full audit policy before the FIRST run; restored by -Undo
$guidLogon   = '{0CCE9215-69AE-11D9-BED3-505054503030}'
$guidProcess = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$guidProcEnd = '{0CCE922C-69AE-11D9-BED3-505054503030}'
$guidUserAcc = '{0CCE9235-69AE-11D9-BED3-505054503030}'
$guidGroup   = '{0CCE9237-69AE-11D9-BED3-505054503030}'
$polKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$cmdLineName = 'ProcessCreationIncludeCmdLine_Enabled'
$channels    = @('Security', 'Microsoft-Windows-Sysmon/Operational')

function Run($label, [scriptblock]$cmd) {
  $global:LASTEXITCODE = 0               # never report a stale exit code from an earlier command
  & $cmd 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning "$label failed (exit $LASTEXITCODE)" } else { "ok: $label" }
}

if ($Undo) {
  $state = $null
  if (Test-Path $stateFile) { $state = Get-Content $stateFile -Raw | ConvertFrom-Json }
  # log sizes first: once Sysmon is uninstalled its channel is gone and cannot be resized
  if ($state -and $state.logSizes) {
    foreach ($p in $state.logSizes.PSObject.Properties) { Run "restore size of $($p.Name)" { wevtutil sl $p.Name /ms:$($p.Value) } }
  }
  if ($state -and $state.sysmonPresent) {
    Write-Warning 'Sysmon was installed before the first run, so it stays installed (now with the lab config). Re-apply your own config with: Sysmon64.exe -c <your-config.xml>'
  } else {
    Run 'sysmon uninstall' { & $SysmonExe -u force }
  }
  $restoreOk = $true
  if (Test-Path $auditBackup) {
    Run 'audit policy restore' { auditpol /restore /file:$auditBackup }
    $restoreOk = ($LASTEXITCODE -eq 0)
  } else {
    Write-Warning "No audit backup at $auditBackup; setting the five lab subcategories to No Auditing instead."
    foreach ($g in @($guidLogon, $guidProcess, $guidProcEnd, $guidUserAcc, $guidGroup)) { Run "audit off $g" { auditpol /set /subcategory:$g /success:disable /failure:disable } }
  }
  if ($state -and $null -ne $state.cmdLinePrev) {
    Set-ItemProperty $polKey -Name $cmdLineName -Value ([int]$state.cmdLinePrev) -Type DWord
    "ok: restored $cmdLineName = $($state.cmdLinePrev)"
  } else {
    Remove-ItemProperty $polKey -Name $cmdLineName -ErrorAction SilentlyContinue
    "ok: removed $cmdLineName (it did not exist before the first run)"
  }
  # Leftovers of an interrupted capture (each is deleted by the capture itself when it runs to the end).
  net user $labUser /delete 2>&1 | Out-Null
  foreach ($n in 1..20) {
    net user "fblabs$n" /delete 2>&1 | Out-Null
    foreach ($k in '', '2', '3', '4') {
      schtasks /delete /tn "FBLAB-S$n-task$k" /f 2>&1 | Out-Null
      sc.exe delete "FBLAB-S$n-svc$k" 2>&1 | Out-Null
    }
  }
  schtasks /delete /tn FBLAB-F04 /f 2>&1 | Out-Null
  Set-Content -LiteralPath "$work\FBLAB-X-stop" -Value stop -ErrorAction SilentlyContinue   # a swap-shape holder left running
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*FBLAB-X-holder.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Remove-Item -LiteralPath "$work\FBLAB-app" -Recurse -Force -ErrorAction SilentlyContinue   # the document host copy
  'ok: lab accounts, tasks, services and program copies removed where present'
  if ($restoreOk) {
    Remove-Item $stateFile, $auditBackup -ErrorAction SilentlyContinue
  } else {
    Write-Warning "Audit policy restore failed; keeping $auditBackup and $stateFile so you can retry -Undo or run: auditpol /restore /file:$auditBackup"
  }
  "Undone. Captures in $OutputRoot and files in $lab are left in place. Verify with: auditpol /get /category:*"
  return
}

# 1. Record the state before the FIRST run (a re-run keeps the original record), so -Undo can restore it. The audit
# backup comes first: without it -Undo could only switch the lab subcategories off, which is less auditing than a
# default Windows has, so a failed backup stops the run before anything is changed.
New-Item -ItemType Directory -Force $lab | Out-Null
function Get-LogSizes { $sizes = [ordered]@{}; foreach ($c in $channels) { $l = Get-WinEvent -ListLog $c -ErrorAction SilentlyContinue; if ($l) { $sizes[$c] = $l.MaximumSizeInBytes } }; $sizes }
if (-not (Test-Path $stateFile)) {
  $global:LASTEXITCODE = 0
  auditpol /backup /file:$auditBackup 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $auditBackup)) { throw "auditpol /backup failed (exit $LASTEXITCODE); nothing was changed. Fix that first: -Undo needs the backup." }
  $prev = (Get-ItemProperty -Path $polKey -Name $cmdLineName -ErrorAction SilentlyContinue).$cmdLineName
  $sysmonPresent = [bool](Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue)
  @{ sysmonPresent = $sysmonPresent; cmdLinePrev = $prev; logSizes = (Get-LogSizes) } | ConvertTo-Json | Set-Content -Encoding UTF8 $stateFile
} else {
  # a state file from before this kit has no log sizes; this kit is the first to change them, so record them now
  $st = Get-Content $stateFile -Raw | ConvertFrom-Json
  if (-not $st.logSizes) {
    $st | Add-Member -NotePropertyName logSizes -NotePropertyValue (Get-LogSizes) -Force
    $st | ConvertTo-Json | Set-Content -Encoding UTF8 $stateFile
  }
  if (-not (Test-Path $auditBackup)) { Write-Warning "No audit backup at $auditBackup from the first run: -Undo will switch the five lab subcategories off instead of restoring." }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$outD = Join-Path $OutputRoot "run-$stamp"
New-Item -ItemType Directory -Force $outD | Out-Null
try {
  . "$here\fblab-common.ps1"
  if ($WarmupSeconds -le 0) { $WarmupSeconds = [int]$kitPlan.guard.warmup_seconds }
  Log "lab-VM capture start (exit audit: $ExitAudit) -> $outD" | Out-Null
  $adm = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]

  # 2. Changes (reverted by -Undo).
  if (-not (Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue)) {
    & $SysmonExe -accepteula -i "$here\sysmon-lab.xml" 2>&1 | Set-Content "$lab\sysmon-install.txt"
  } else {
    & $SysmonExe -c "$here\sysmon-lab.xml" 2>&1 | Set-Content "$lab\sysmon-install.txt"
  }
  if ($LASTEXITCODE -ne 0) { Problem "Sysmon install or config update failed (exit $LASTEXITCODE); see sysmon-install.txt" }
  Set-LabAuditPolicy $ExitAudit
  foreach ($c in $channels) {   # only ever raise a log's size: a larger log stays as it is
    $l = Get-WinEvent -ListLog $c -ErrorAction SilentlyContinue
    if (-not $l -or $l.MaximumSizeInBytes -lt 268435456) { Native "wevtutil set size $c" { wevtutil sl $c /ms:268435456 } }
  }

  # 3. Fluent Bit, the warm-up past the cold-host guard, the scripted phases, the workload, the checks.
  $fb = Start-LabFluentBit $fbExe
  Invoke-Warmup $WarmupSeconds
  $pw = 'Lb-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '!A1'   # 14 chars: net user asks an interactive question above 14
  Invoke-ScriptedPhases $adm $pw
  $wl = Invoke-Workload $Storylines $ChurnUnits $ChurnMaxSeconds
  $okRun = Complete-Capture $fb $pw $wl 'lab-machine' $DrainMaxSeconds $FlushSeconds $adm
  if ($okRun) { "DONE: $outD" } else { Write-Warning "Capture incomplete: $($problems.Count) problem(s), see $outD\INCOMPLETE.txt" }
}
catch {
  if (Get-Command Log -ErrorAction SilentlyContinue) { Log "FAILED: $($_.Exception.Message)" | Out-Null }
  Set-Content "$outD\ERROR.txt" ($_ | Out-String)
  Copy-Item "$lab\capture.log" $outD -ErrorAction SilentlyContinue
  Write-Warning "Capture failed: $($_.Exception.Message); see $outD\ERROR.txt"
  if ($fb -and -not $fb.HasExited) { Stop-Process -Id $fb.Id -Force }
  Set-Content -LiteralPath "$work\FBLAB-X-stop" -Value stop -ErrorAction SilentlyContinue   # let a swap-shape holder exit
}
"Grade it (on the dev machine, the folder copied over; never commit it): python eval/real/rd1_capture_grade.py --capture <folder>=machine-2"
"Then undo: .\run-lab.ps1 -Undo -SysmonExe $SysmonExe"
