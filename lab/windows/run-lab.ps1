# FENGARDE Windows lab: capture REAL Security + Sysmon records with Fluent Bit (output = a local file only, nothing leaves the machine).
# Run from an ELEVATED Windows PowerShell (Run as administrator). Safe to re-run (idempotent). Undo with -Undo.
#   .\run-lab.ps1 -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe -FluentBitExe C:\fb-lab\fb428\fluent-bit-4.2.8-win64\bin\fluent-bit.exe
#   .\run-lab.ps1 -Undo -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe
# Audit subcategories are addressed by GUID because their names are localized (German: "Anmelden", not "Logon").
param(
  [string]$SysmonExe,
  [string]$FluentBitExe,
  [int]$Seconds = 40,
  [switch]$Undo
)
$ErrorActionPreference = 'Continue'   # native tools write to stderr; do not turn that into terminating errors on PS 5.1
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Not elevated: start PowerShell with "Run as administrator".'
}
$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$out    = 'C:\fb-lab\out'
$guidLogon   = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # Logon
$guidProcess = '{0CCE922B-69AE-11D9-BED3-505054503030}'   # Process Creation
$polKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'

function Run($label, [scriptblock]$cmd) {
  & $cmd 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning "$label failed (exit $LASTEXITCODE)" } else { "ok: $label" }
}

if ($Undo) {
  Run 'sysmon uninstall' { & $SysmonExe -u force }
  Run 'logon audit off' { auditpol /set /subcategory:$guidLogon /success:disable /failure:disable }
  Run 'process audit off' { auditpol /set /subcategory:$guidProcess /success:disable /failure:disable }
  Remove-ItemProperty $polKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
  Run 'delete fblabuser' { net user fblabuser /delete }
  'Undone. Verify with: auditpol /get /subcategory:' + $guidLogon + ',' + $guidProcess
  return
}

# 1. State before (kept so you can compare after -Undo).
auditpol /get /subcategory:$guidLogon,$guidProcess | Tee-Object C:\fb-lab\auditpol-before.txt

# 2. Changes (all reverted by -Undo).
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
  Run 'sysmon install' { & $SysmonExe -accepteula -i "$here\sysmon-lab.xml" }
} else {
  Run 'sysmon config update' { & $SysmonExe -c "$here\sysmon-lab.xml" }
}
Run 'logon audit on'   { auditpol /set /subcategory:$guidLogon /success:enable /failure:enable }
Run 'process audit on' { auditpol /set /subcategory:$guidProcess /success:enable }
New-Item -Path $polKey -Force | Out-Null
Set-ItemProperty $polKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
$pw = 'Lb-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '!A1'   # 13 chars: net user asks an interactive J/N question above 14
net user fblabuser /delete 2>&1 | Out-Null
Run 'create fblabuser' { net user fblabuser $pw /add }

# 3. Start Fluent Bit FIRST (tail only: reading existing events starts at the oldest record and never reaches new ones in time),
#    then generate events while it runs. Output goes to a local file only.
New-Item -ItemType Directory -Force $out | Out-Null
Remove-Item "$out\*" -Force -ErrorAction SilentlyContinue
$p = Start-Process -FilePath $FluentBitExe -ArgumentList "-c `"$here\fb-lab.conf`"" -PassThru -NoNewWindow -RedirectStandardError C:\fb-lab\fluentbit.stderr.txt
Start-Sleep 10
if ($p.HasExited) { Write-Warning "Fluent Bit exited early (exit $($p.ExitCode)); see C:\fb-lab\fluentbit.stderr.txt"; return }

# 4. Generate events: 4625 x2, 4624, 4688 + Sysmon 1, Sysmon 3, Sysmon 11.
net use \\localhost\IPC$ /user:fblabuser wrong-password-1 2>&1 | Out-Null
net use \\localhost\IPC$ /user:fblabuser wrong-password-2 2>&1 | Out-Null
net use \\localhost\IPC$ /user:fblabuser $pw 2>&1 | Out-Null
net use \\localhost\IPC$ /delete 2>&1 | Out-Null
cmd.exe /c "whoami /groups & hostname" | Out-Null
powershell.exe -NoProfile -Command "try { Invoke-WebRequest http://example.com -UseBasicParsing | Out-Null } catch {}" | Out-Null
Set-Content C:\fb-lab\fb-lab-marker.txt 'marker'
auditpol /get /subcategory:$guidLogon,$guidProcess | Tee-Object C:\fb-lab\auditpol-during.txt
Start-Sleep $Seconds   # let Fluent Bit pick the events up (Interval_Sec 1)
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force } else { Write-Warning "Fluent Bit exited early (exit $($p.ExitCode)); see C:\fb-lab\fluentbit.stderr.txt" }
"Done. Records: $out ; Fluent Bit log: C:\fb-lab\fluentbit.stderr.txt"
"Tell Claude it finished. Then undo: .\run-lab.ps1 -Undo -SysmonExe $SysmonExe"
