# FENGARDE Windows lab: capture REAL Security, System and Sysmon records with Fluent Bit (output = a local file only, nothing leaves the machine).
# Run from an ELEVATED Windows PowerShell (Run as administrator) on a dedicated lab VM. Safe to re-run. Undo with -Undo.
#   .\run-lab.ps1 -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe -FluentBitExe C:\fb-lab\fluent-bit\bin\fluent-bit.exe
#   .\run-lab.ps1 -Undo -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe
# Audit subcategories are addressed by GUID because their names are localized (German: "Anmelden", not "Logon").
param(
  [Parameter(Mandatory = $true)][string]$SysmonExe,
  [string]$FluentBitExe,
  [int]$Seconds = 40,
  [switch]$Undo
)
$ErrorActionPreference = 'Continue'   # native tools write to stderr; do not turn that into terminating errors on PS 5.1
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Not elevated: start PowerShell with "Run as administrator".'
}
if (-not (Test-Path -LiteralPath $SysmonExe)) { throw "SysmonExe not found: $SysmonExe" }
if (-not $Undo) {
  if (-not $FluentBitExe) { throw '-FluentBitExe is required (except with -Undo).' }
  if (-not (Test-Path -LiteralPath $FluentBitExe)) { throw "FluentBitExe not found: $FluentBitExe" }
}
$here        = Split-Path -Parent $MyInvocation.MyCommand.Path
$lab         = 'C:\fb-lab'
$out         = "$lab\out"
$stateFile   = "$lab\lab-state.json"       # what the machine had before the FIRST run; read by -Undo
$auditBackup = "$lab\auditpol-backup.csv"  # full audit policy before the FIRST run; restored by -Undo
$guidLogon   = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # Logon
$guidProcess = '{0CCE922B-69AE-11D9-BED3-505054503030}'   # Process Creation
$guidProcEnd = '{0CCE922C-69AE-11D9-BED3-505054503030}'   # Process Termination (4689)
$polKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$cmdLineName = 'ProcessCreationIncludeCmdLine_Enabled'

function Run($label, [scriptblock]$cmd) {
  $global:LASTEXITCODE = 0               # never report a stale exit code from an earlier command
  & $cmd 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning "$label failed (exit $LASTEXITCODE)" } else { "ok: $label" }
}

if ($Undo) {
  $state = $null
  if (Test-Path $stateFile) { $state = Get-Content $stateFile -Raw | ConvertFrom-Json }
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
    Write-Warning "No audit backup at $auditBackup; setting Logon, Process Creation and Process Termination to No Auditing instead."
    Run 'logon audit off'   { auditpol /set /subcategory:$guidLogon /success:disable /failure:disable }
    Run 'process audit off' { auditpol /set /subcategory:$guidProcess /success:disable /failure:disable }
    Run 'process end audit off' { auditpol /set /subcategory:$guidProcEnd /success:disable /failure:disable }
  }
  if ($state -and $null -ne $state.cmdLinePrev) {
    Set-ItemProperty $polKey -Name $cmdLineName -Value ([int]$state.cmdLinePrev) -Type DWord
    "ok: restored $cmdLineName = $($state.cmdLinePrev)"
  } else {
    Remove-ItemProperty $polKey -Name $cmdLineName -ErrorAction SilentlyContinue
    "ok: removed $cmdLineName (it did not exist before the first run)"
  }
  Run 'delete fblabuser' { net user fblabuser /delete }
  if ($restoreOk) {
    Remove-Item $stateFile, $auditBackup -ErrorAction SilentlyContinue
  } else {
    Write-Warning "Audit policy restore failed; keeping $auditBackup and $stateFile so you can retry -Undo or run: auditpol /restore /file:$auditBackup"
  }
  "Undone. Output files in $lab are left in place. Verify with: auditpol /get /subcategory:$guidLogon,$guidProcess,$guidProcEnd"
  return
}

# 1. Record the state before the FIRST run (a re-run keeps the original record), so -Undo can restore it.
New-Item -ItemType Directory -Force $lab | Out-Null
if (-not (Test-Path $stateFile)) {
  $prev = (Get-ItemProperty -Path $polKey -Name $cmdLineName -ErrorAction SilentlyContinue).$cmdLineName
  $sysmonPresent = [bool](Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue)
  @{ sysmonPresent = $sysmonPresent; cmdLinePrev = $prev } | ConvertTo-Json | Set-Content -Encoding UTF8 $stateFile
  Run 'audit policy backup' { auditpol /backup /file:$auditBackup }
}
auditpol /get /subcategory:$guidLogon,$guidProcess,$guidProcEnd | Tee-Object "$lab\auditpol-before.txt"

# 2. Changes (reverted by -Undo).
if (-not (Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue)) {
  Run 'sysmon install' { & $SysmonExe -accepteula -i "$here\sysmon-lab.xml" }
} else {
  Run 'sysmon config update' { & $SysmonExe -c "$here\sysmon-lab.xml" }
}
Run 'logon audit on'   { auditpol /set /subcategory:$guidLogon /success:enable /failure:enable }
Run 'process audit on' { auditpol /set /subcategory:$guidProcess /success:enable }
Run 'process end audit on' { auditpol /set /subcategory:$guidProcEnd /success:enable }
if (-not (Test-Path $polKey)) { New-Item -Path $polKey | Out-Null }   # never -Force: it would wipe existing values under the key
Set-ItemProperty $polKey -Name $cmdLineName -Value 1 -Type DWord
$pw = 'Lb-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '!A1'   # 14 chars: net user asks an interactive J/N question above 14
net user fblabuser /delete 2>&1 | Out-Null
Run 'create fblabuser' { net user fblabuser $pw /add }

# 3. Start Fluent Bit FIRST (tail only: reading existing events starts at the oldest record and never reaches new ones in time),
#    then generate events while it runs. Output goes to a local file only.
New-Item -ItemType Directory -Force $out | Out-Null
Remove-Item "$out\*" -Force -ErrorAction SilentlyContinue
$p = Start-Process -FilePath $FluentBitExe -ArgumentList "-c `"$here\fb-lab.conf`"" -PassThru -NoNewWindow -RedirectStandardError "$lab\fluentbit.stderr.txt"
if (-not $p) { Write-Warning 'Fluent Bit did not start; nothing will be captured.'; return }
Start-Sleep 10
if ($p.HasExited) { Write-Warning "Fluent Bit exited early (exit $($p.ExitCode)); see $lab\fluentbit.stderr.txt"; return }

# 4. Generate events: 4625 x2, 4624, 4688 + Sysmon 1, 4689 + Sysmon 5, Sysmon 3, Sysmon 11.
#    The throwaway fblabuser password appears in the captured 4688 / Sysmon 1 command lines: scrub it before sharing a capture.
net use \\localhost\IPC$ /user:fblabuser wrong-password-1 2>&1 | Out-Null
net use \\localhost\IPC$ /user:fblabuser wrong-password-2 2>&1 | Out-Null
net use \\localhost\IPC$ /user:fblabuser $pw 2>&1 | Out-Null
net use \\localhost\IPC$ /delete 2>&1 | Out-Null
cmd.exe /c "whoami /groups & hostname" | Out-Null
powershell.exe -NoProfile -Command "try { Invoke-WebRequest http://example.com -UseBasicParsing | Out-Null } catch {}" | Out-Null
Set-Content "$lab\fb-lab-marker.txt" 'marker'
auditpol /get /subcategory:$guidLogon,$guidProcess,$guidProcEnd | Tee-Object "$lab\auditpol-during.txt"
Start-Sleep $Seconds   # let Fluent Bit pick the events up (Interval_Sec 1)
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force } else { Write-Warning "Fluent Bit exited early (exit $($p.ExitCode)); see $lab\fluentbit.stderr.txt" }
"Done. Records: $out ; Fluent Bit log: $lab\fluentbit.stderr.txt"
"Then undo: .\run-lab.ps1 -Undo -SysmonExe $SysmonExe"
