# FENGARDE Windows Sandbox capture: runs INSIDE Windows Sandbox only (started by the .wsb LogonCommand).
# Installs Sysmon, starts Fluent Bit, waits out the cold-host guard, plays the scripted phases and the workload
# (..\fblab-common.ps1 and ..\fblab-workload.ps1, staged into C:\fb-in), checks that the records it promised are really
# there, copies them to the mapped output folder and, only if every check passed, shuts the sandbox down (everything
# else is wiped). On any problem it writes INCOMPLETE.txt or ERROR.txt instead of DONE.txt and leaves the sandbox open
# so the owner can read C:\fb-lab\capture.log.
# Nothing here reaches the network (the sandbox has networking disabled) and nothing from the host machine is read.
param(
  [int]$FlushSeconds = 25,
  [int]$WarmupSeconds = 0,        # 0 = the plan's warmup_seconds (75): the wait after FBLAB-W01, past the 60 s guard
  [ValidateRange(0, 20)][int]$Storylines = 0,       # 0 = the plan's count
  [ValidateRange(0, 20000)][int]$ChurnUnits = 0,    # 0 = the plan's units
  [int]$ChurnMaxSeconds = 0,      # 0 = the plan's max_seconds
  [int]$DrainMaxSeconds = 300,    # longest wait for Fluent Bit to reach the record that follows the workload
  [switch]$NoExitAudit,           # no 4689 in this capture: a host for the lifetime_untracked grade
  [switch]$NoShutdown
)
$ErrorActionPreference = 'Continue'   # native tools write to stderr; do not turn that into terminating errors on PS 5.1

$in      = 'C:\fb-in'
$outD    = 'C:\fb-out'
$lab     = 'C:\fb-lab'
$work    = "$lab\work"
$rec     = "$lab\out"
$cfgDir  = $in
$labUser = 'fblabuser'
$ExitAudit = -not $NoExitAudit
$sysmonExe = "$in\tools\Sysmon64.exe"
$fbExe     = "$in\tools\fluent-bit\bin\fluent-bit.exe"

# Guard: this changes the audit policy and creates local users. It must never run on a real machine.
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or -not (Test-Path -LiteralPath $in) -or -not (Test-Path -LiteralPath $outD)) {
  throw 'Refusing to run: this script is for Windows Sandbox only (user WDAGUtilityAccount, folders C:\fb-in and C:\fb-out mapped). Use start-capture.cmd on the host.'
}

try {
  . "$in\fblab-common.ps1"
  if ($WarmupSeconds -le 0) { $WarmupSeconds = [int]$kitPlan.guard.warmup_seconds }
  Log "sandbox capture start (exit audit: $ExitAudit)" | Out-Null

  # 0. The audit policy, the Security channel and the Sysmon install all need an elevated token.
  if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Not elevated: the sandbox logon command is not running as administrator, so auditpol, Sysmon and the Security channel will not work.'
  }
  # The local Administrators group has a localized name (German: Administratoren); resolve it from its well-known SID.
  $adm = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
  Log "administrators group name: $adm" | Out-Null

  # 1. Audit policy (this sandbox only).
  Set-LabAuditPolicy $ExitAudit

  # 2. Sysmon with the lab config (EventIDs 1, 3, 5 for everything; 11 only for paths containing fb-lab).
  & $sysmonExe -accepteula -i "$in\sysmon-lab.xml" 2>&1 | Set-Content "$lab\sysmon-install.txt"
  $sysExit = $LASTEXITCODE
  Log "sysmon install exit=$sysExit" | Out-Null
  if ($sysExit -ne 0) { Problem "Sysmon install failed (exit $sysExit); see sysmon-install.txt" }
  # The churn logs thousands of records; the default log sizes could wrap before Fluent Bit has read them.
  foreach ($c in @($secCh, $sysCh)) { Native "wevtutil set size $c" { wevtutil sl $c /ms:268435456 } }

  # 3. Fluent Bit first, then the warm-up past the cold-host guard, then everything else while it runs.
  $fb = Start-LabFluentBit $fbExe
  Invoke-Warmup $WarmupSeconds

  $pw = 'Lb-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '!A1'   # 14 chars: net user asks an interactive question above 14
  Invoke-ScriptedPhases $adm $pw
  $wl = Invoke-Workload $Storylines $ChurnUnits $ChurnMaxSeconds
  if ($wl -and $wl.churn) { Log "churn: $($wl.churn.units) units, $($wl.churn.processes) processes in $($wl.churn.seconds) s" | Out-Null }

  $okRun = Complete-Capture $fb $pw $wl 'windows-sandbox' $DrainMaxSeconds $FlushSeconds $adm
  if ($okRun) {
    if (-not $NoShutdown) { shutdown /s /t 20 }
  } else {
    Write-Warning "Capture incomplete: $($problems.Count) problem(s), see $outD\INCOMPLETE.txt. The sandbox stays open."
  }
}
catch {
  if (Get-Command Log -ErrorAction SilentlyContinue) { Log "FAILED: $($_.Exception.Message)" | Out-Null }
  Set-Content "$outD\ERROR.txt" ($_ | Out-String)
  Copy-Item "$lab\capture.log" $outD -ErrorAction SilentlyContinue
  Set-Content -LiteralPath "$work\FBLAB-X-stop" -Value stop -ErrorAction SilentlyContinue   # let a swap-shape holder exit
  Write-Warning "Capture failed: $($_.Exception.Message). The sandbox stays open; the error is in $outD\ERROR.txt."
}
