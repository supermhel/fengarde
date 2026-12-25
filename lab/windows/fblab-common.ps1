# FENGARDE lab capture: the part shared by sandbox\sandbox-capture.ps1 (inside Windows Sandbox) and run-lab.ps1 (on a
# lab VM or a second machine), so both produce the same capture. Dot-source it; the caller sets these first:
#   $lab      C:\fb-lab (log, Fluent Bit output, workload result)      $work  scratch folder for the scripted steps
#   $rec      the Fluent Bit output folder (fb-lab.conf: C:\fb-lab\out) $outD  the folder the finished capture goes to
#   $cfgDir   the folder holding sysmon-lab.xml, fb-lab.conf, fblab-plan.json, fblab-stoptree.ps1 and fblab-workload.ps1
#   $labUser  the throwaway account of phase E                         $ExitAudit  $true unless -NoExitAudit
#
# Order of a capture (every step puts a marker FBLAB-<phase><nn> into a command line, a file name or the manifest):
#   W  warm-up: one marker process, wait until Fluent Bit has written it, then wait out the cold-host guard (60 s after
#      the first record; the plan's warmup_seconds, 75 by default). Nothing gradable may happen before this.
#   A-F  scripted phases (benign, process tree, loopback network, files, logons, attack simulation), run by the capture
#      script itself. Their direct children have a parent whose start is NOT in the stream (the capture script started
#      before Fluent Bit), so they serve the parsers and the rules, not the process-link grade.
#   S, X, K, G  fblab-workload.ps1 as a FRESH process: storylines, swap shapes, deep chains and churn whose parents'
#      starts are all in the stream.
#   then a marker after the workload, a drain wait, and the checks: DONE only if every promised record is there.
. "$cfgDir\fblab-stoptree.ps1"
$secCh = 'Security'; $sysCh = 'Microsoft-Windows-Sysmon/Operational'
$guidLogon   = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # Logon
$guidProcess = '{0CCE922B-69AE-11D9-BED3-505054503030}'   # Process Creation
$guidProcEnd = '{0CCE922C-69AE-11D9-BED3-505054503030}'   # Process Termination (4689)
$guidUserAcc = '{0CCE9235-69AE-11D9-BED3-505054503030}'   # User Account Management
$guidGroup   = '{0CCE9237-69AE-11D9-BED3-505054503030}'   # Security Group Management
$polKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$cmdLineName = 'ProcessCreationIncludeCmdLine_Enabled'
$redacted    = 'REDACTED-LAB-PASSWORD'

New-Item -ItemType Directory -Force $lab, $work, $rec | Out-Null
$logFile  = "$lab\capture.log"
Remove-Item -LiteralPath $logFile -ErrorAction SilentlyContinue   # one log per capture (run-lab.ps1 reuses C:\fb-lab)
$manifest = New-Object System.Collections.ArrayList
$edges    = New-Object System.Collections.ArrayList
$problems = New-Object System.Collections.ArrayList   # anything that makes the capture unusable or incomplete
$kitPlan  = Get-Content -LiteralPath "$cfgDir\fblab-plan.json" -Raw | ConvertFrom-Json

function Log($msg) { $line = '{0:o} {1}' -f (Get-Date).ToUniversalTime(), $msg; Add-Content -Path $logFile -Value $line; $line }
function Problem([string]$msg) { [void]$problems.Add($msg); Log "PROBLEM: $msg" | Out-Null }

function Step([string]$id, [string]$phase, [string]$what, [scriptblock]$act, [bool]$expectNonzero = $false) {
  $t0 = (Get-Date).ToUniversalTime()
  $global:LASTEXITCODE = 0
  $threw = $null
  try { & $act 2>&1 | Out-Null } catch { $threw = $_.Exception.Message }
  $code = $global:LASTEXITCODE
  if ($threw -and $code -eq 0) { $code = -1 }   # a step that threw never ran as scripted, whatever the last tool returned
  $t1 = (Get-Date).ToUniversalTime()
  [void]$manifest.Add([ordered]@{ id = $id; phase = $phase; what = $what; start_utc = $t0.ToString('o'); end_utc = $t1.ToString('o'); exit_code = $code; nonzero_exit_expected = $expectNonzero; error = $threw })
  Log "step $id ($phase) $what exit=$code" | Out-Null
  if ($threw) { Problem "step $id threw: $threw" } elseif ($code -ne 0 -and -not $expectNonzero) { Problem "step $id failed (exit $code)" }
  Start-Sleep -Milliseconds 700   # keep the steps apart in event time
}

function Edge([string]$parent, [string]$child, [string]$note) {
  [void]$edges.Add([ordered]@{ parent = $parent; child = $child; note = $note })
}

function Native([string]$label, [scriptblock]$cmd) {   # run a native tool, keep its exit code as a problem if non-zero
  $global:LASTEXITCODE = 0
  & $cmd 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { Problem "$label failed (exit $LASTEXITCODE)" }
}

if (-not ('FbLab.Native' -as [type])) {
  Add-Type -Namespace FbLab -Name Native -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out System.IntPtr token);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(System.IntPtr handle);
'@
}

# Network logon (type 3) of the throwaway account against this machine's own account database; no SMB and no network.
# The Win32 error becomes the step's exit code (1326: wrong password).
function Invoke-Logon([string]$user, [string]$password) {
  $token = [IntPtr]::Zero
  if ([FbLab.Native]::LogonUser($user, '.', $password, 3, 0, [ref]$token)) { [void][FbLab.Native]::CloseHandle($token); $global:LASTEXITCODE = 0 }
  else { $global:LASTEXITCODE = [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
}

# Audit policy for the capture. Subcategories by GUID because their names are localized. Without exit auditing (a host
# with no 4689, for the lifetime_untracked grade) Process Termination is switched OFF explicitly, whatever it was.
function Set-LabAuditPolicy([bool]$exitAudit) {
  foreach ($g in @($guidLogon, $guidUserAcc, $guidGroup)) { Native "auditpol set $g" { auditpol /set /subcategory:$g /success:enable /failure:enable } }
  Native "auditpol set $guidProcess" { auditpol /set /subcategory:$guidProcess /success:enable }
  if ($exitAudit) { Native "auditpol set $guidProcEnd" { auditpol /set /subcategory:$guidProcEnd /success:enable } }
  else { Native "auditpol unset $guidProcEnd" { auditpol /set /subcategory:$guidProcEnd /success:disable /failure:disable } }
  if (-not (Test-Path $polKey)) { New-Item -Path $polKey | Out-Null }   # never -Force: it would wipe existing values under the key
  Set-ItemProperty $polKey -Name $cmdLineName -Value 1 -Type DWord
  Remove-Item "$lab\auditpol.txt" -ErrorAction SilentlyContinue
  foreach ($g in @($guidLogon, $guidProcess, $guidProcEnd, $guidUserAcc, $guidGroup)) { auditpol /get /subcategory:$g 2>&1 | Add-Content "$lab\auditpol.txt" }
}

# Fluent Bit first (tail only: Read_Existing_Events false), then everything else while it runs.
function Start-LabFluentBit([string]$fbExe) {
  Remove-Item "$rec\*" -Force -ErrorAction SilentlyContinue
  $fb = Start-Process -FilePath $fbExe -ArgumentList "-c `"$cfgDir\fb-lab.conf`"" -PassThru -NoNewWindow -RedirectStandardError "$lab\fluentbit.stderr.txt"
  Start-Sleep 10
  if (-not $fb -or $fb.HasExited) { throw "Fluent Bit did not start; see $lab\fluentbit.stderr.txt" }
  Log 'fluent bit running' | Out-Null
  $fb
}

# Waits until Fluent Bit has written the marker's record from every listed channel. Each channel is read in order, so
# what was logged before the marker process has then been read too. The file is opened shared: it is still written.
function Wait-Marker([string]$path, [string]$marker, [string[]]$channels, [int]$maxSeconds) {
  $clock = [Diagnostics.Stopwatch]::StartNew()
  while ($true) {
    $found = @{}
    if (Test-Path -LiteralPath $path) {
      $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
      try {
        $sr = New-Object IO.StreamReader($fs)
        while ($null -ne ($ln = $sr.ReadLine())) {
          if ($ln.Contains($marker)) { $m = [regex]::Match($ln, '"Channel"\s*:\s*"([^"]+)"'); if ($m.Success) { $found[$m.Groups[1].Value] = $true } }
        }
      } finally { $fs.Dispose() }
    }
    if (@($channels | Where-Object { -not $found.ContainsKey($_) }).Count -eq 0) { return $true }
    if ($clock.Elapsed.TotalSeconds -ge $maxSeconds) { return $false }
    Start-Sleep 3
  }
}

# Phase W. The grader's cold-host guard runs from the FIRST record of the host; Fluent Bit only writes records made after
# it subscribed, and FBLAB-W01 is one of them, so once W01 is in the file the first record is no later than W01 and a
# wait of $seconds (> 60) after seeing it puts everything that follows outside the guard.
function Invoke-Warmup([int]$seconds) {
  $min = [int]$kitPlan.guard.warmup_minimum_seconds
  if ($seconds -lt $min) { throw "warm-up of $seconds s is shorter than the plan's minimum of $min s (the grader's guard is $($kitPlan.guard.lag_guard_seconds) s)" }
  Step 'FBLAB-W01' 'W-warmup' 'one marker process; Fluent Bit must write it before the guard wait starts' { cmd.exe /d /c 'echo FBLAB-W01>nul' }
  if (-not (Wait-Marker "$rec\records.ndjson" 'FBLAB-W01' @($secCh, $sysCh) 120)) { Problem 'Fluent Bit did not write FBLAB-W01 in both channels within 120 s' }
  Log "FBLAB-W01 is in the records; waiting $seconds s so the cold-host guard has passed" | Out-Null
  Start-Sleep $seconds
}

# Phases A-F: the scripted sequence of the first sandbox runs, unchanged in content.
function Invoke-ScriptedPhases([string]$adm, [string]$pw) {
  # ---- Phase A: benign background ----
  Step 'FBLAB-A01' 'A-benign' 'whoami, hostname, ipconfig via cmd' { cmd.exe /c 'echo FBLAB-A01 & whoami & hostname & ipconfig /all' }
  Step 'FBLAB-A02' 'A-benign' 'start a long-running process and kill it' { $p = Start-Process ping.exe -ArgumentList '-n', '60', '127.0.0.1' -WindowStyle Hidden -PassThru; Start-Sleep 2; Stop-Process -Id $p.Id -Force }
  Step 'FBLAB-A03' 'A-benign' 'powershell date' { powershell.exe -NoProfile -Command '# FBLAB-A03 ; Get-Date' }

  # ---- Phase B: three-level process tree (parent/child via script files so the markers sit in the command lines) ----
  Set-Content -Path "$work\FBLAB-B01-parent.cmd" -Value "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$work\FBLAB-B02-child.ps1`"`r`n"
  Set-Content -Path "$work\FBLAB-B02-child.ps1" -Value "cmd.exe /c `"echo FBLAB-B03 & whoami & ping -n 2 127.0.0.1 >nul`"`r`n"
  Step 'FBLAB-B01' 'B-process-tree' 'cmd -> powershell -> cmd (whoami, ping)' { cmd.exe /c "$work\FBLAB-B01-parent.cmd" }
  Edge 'FBLAB-B01-parent.cmd (cmd.exe)' 'FBLAB-B02-child.ps1 (powershell.exe)' 'ParentProcessGuid of the powershell Sysmon 1 equals the cmd ProcessGuid'
  Edge 'FBLAB-B02-child.ps1 (powershell.exe)' 'FBLAB-B03 (cmd.exe)' 'cmd started by the powershell child'

  # ---- Phase C: loopback network connection between two separate processes (Sysmon 3 on both sides) ----
  Set-Content -Path "$work\FBLAB-C01-listener.ps1" -Value @'
$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 49321)
$l.Start()
$t = $l.AcceptTcpClientAsync()
if ($t.Wait(30000)) { $c = $t.Result; $s = $c.GetStream(); $b = New-Object byte[] 64; [void]$s.Read($b, 0, 64); $r = [Text.Encoding]::ASCII.GetBytes('FBLAB-C01 reply'); $s.Write($r, 0, $r.Length); $c.Close() }
$l.Stop()
'@
  Set-Content -Path "$work\FBLAB-C02-client.ps1" -Value @'
$c = New-Object System.Net.Sockets.TcpClient('127.0.0.1', 49321)
$s = $c.GetStream(); $m = [Text.Encoding]::ASCII.GetBytes('FBLAB-C02 hello'); $s.Write($m, 0, $m.Length)
$b = New-Object byte[] 64; [void]$s.Read($b, 0, 64); $c.Close()
'@
  Step 'FBLAB-C01' 'C-network' 'start loopback listener process' { Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\FBLAB-C01-listener.ps1" }
  Start-Sleep 4
  Step 'FBLAB-C02' 'C-network' 'client process connects to 127.0.0.1:49321' { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$work\FBLAB-C02-client.ps1" }
  Edge 'FBLAB-C02-client.ps1 (powershell.exe, Sysmon 3 source)' 'FBLAB-C01-listener.ps1 (powershell.exe, Sysmon 3 destination)' 'same TCP connection seen from both ends: 127.0.0.1 port 49321'

  # ---- Phase D: file writes under C:\fb-lab (the only path Sysmon 11 logs) ----
  Step 'FBLAB-D01' 'D-files' 'write a text file' { Set-Content -Path "$work\FBLAB-D01-notes.txt" -Value 'FBLAB-D01 benign note' }
  Step 'FBLAB-D02' 'D-files' 'copy whoami.exe to a work path and run it from there' { Copy-Item "$env:windir\System32\whoami.exe" "$work\FBLAB-D02-copy.exe"; & "$work\FBLAB-D02-copy.exe" }
  Step 'FBLAB-D03' 'D-files' 'delete the text file' { Remove-Item "$work\FBLAB-D01-notes.txt" -Force }
  Edge 'powershell.exe (capture script)' 'FBLAB-D02-copy.exe' 'process started from a work path rather than System32'

  # ---- Phase E: local account and Security logons (4720, 4625, 4624, 4648) ----
  # No SMB here: in the first sandbox run every `net use` against localhost failed with networking disabled.
  net user $labUser /delete 2>&1 | Out-Null   # a leftover from an interrupted run on a lab VM
  Step 'FBLAB-E01' 'E-logon' "create local user $labUser (4720)" { net user $labUser $pw /add }
  Step 'FBLAB-E02' 'E-logon' 'two failed network logons (4625 x2)' { Invoke-Logon $labUser 'wrong-password-1'; Invoke-Logon $labUser 'wrong-password-2' } $true
  Step 'FBLAB-E03' 'E-logon' 'successful network logon (4624)' { Invoke-Logon $labUser $pw }
  Step 'FBLAB-E04' 'E-logon' 'six rapid failed logons (4625 x6, brute-force shape)' { 1..6 | ForEach-Object { Invoke-Logon $labUser "wrong-burst-$_" } } $true
  Step 'FBLAB-E05' 'E-logon' 'success after the burst: a process started as that user (4648, 4624)' {
    $cred = New-Object System.Management.Automation.PSCredential($labUser, (ConvertTo-SecureString $pw -AsPlainText -Force))
    Start-Process -FilePath "$env:windir\System32\cmd.exe" -ArgumentList '/d /c rem FBLAB-E05' -Credential $cred -WorkingDirectory "$env:windir\System32" -PassThru | Wait-Process -Timeout 20
  }

  # ---- Phase F: attack simulation, local and reversible (ATT&CK ids are labels, not claims) ----
  Step 'FBLAB-F01' 'F-attack' 'T1087 account and privilege discovery' { cmd.exe /c "echo FBLAB-F01 & net user & net localgroup $adm & whoami /priv" }
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('# FBLAB-F02 encoded command ; Get-Date'))
  Step 'FBLAB-F02' 'F-attack' 'T1059.001 encoded PowerShell command (marker is inside the base64 payload)' { powershell.exe -NoProfile -EncodedCommand $enc }
  Step 'FBLAB-F03' 'F-attack' "T1098 add $labUser to the local Administrators group (4732)" { net localgroup $adm $labUser /add }
  Step 'FBLAB-F04' 'F-attack' 'T1053.005 scheduled task create and delete' {
    schtasks /create /tn FBLAB-F04 /tr 'cmd.exe /c echo FBLAB-F04' /sc once /st 23:59 /ru SYSTEM /f
    schtasks /delete /tn FBLAB-F04 /f
  }
  Step 'FBLAB-F05' 'F-attack' "T1531 remove $labUser again (4726): rapid account lifecycle" { net localgroup $adm $labUser /delete; net user $labUser /delete }
}

# Phases S, X, K and G in a fresh process (fblab-workload.ps1). Returns its result object, or $null.
function Invoke-Workload([int]$storylines, [int]$churnUnits, [int]$churnMaxSeconds) {
  $res = "$lab\workload.json"
  Remove-Item $res -ErrorAction SilentlyContinue
  $wlArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$cfgDir\fblab-workload.ps1`"", '-PlanPath', "`"$cfgDir\fblab-plan.json`"",
    '-WorkDir', "`"$work`"", '-ResultPath', "`"$res`"", '-Storylines', $storylines, '-ChurnUnits', $churnUnits, '-ChurnMaxSeconds', $churnMaxSeconds,
    '-ConfirmLabRun')
  $t0 = (Get-Date).ToUniversalTime()
  $p = Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $wlArgs -PassThru -NoNewWindow
  $null = $p.Handle   # PS 5.1: without an open handle ExitCode stays empty after the wait
  $nStories = if ($storylines -gt 0) { $storylines } else { @($kitPlan.storylines.runs).Count }
  $limit = 120 + $nStories * 90 + 150 + [int]$kitPlan.deep_chains.count * 30 + [Math]::Max($churnMaxSeconds, [int]$kitPlan.churn.max_seconds) + 120
  if (-not $p.WaitForExit($limit * 1000)) { Stop-Tree $p; Problem "workload did not finish within $limit s" }
  $wl = $null
  if (Test-Path $res) { $wl = Get-Content $res -Raw | ConvertFrom-Json } else { Problem "workload wrote no result ($res)" }
  [void]$manifest.Add([ordered]@{ id = 'FBLAB-WL'; phase = 'S+X+K+G-workload'; what = 'fblab-workload.ps1 as a fresh powershell.exe (parent of every S, X, K and G process)'
      start_utc = $t0.ToString('o'); end_utc = (Get-Date).ToUniversalTime().ToString('o'); exit_code = $p.ExitCode; nonzero_exit_expected = $false; error = $null })
  if ($wl) {
    foreach ($e in @($wl.errors)) { if ($e) { Problem "workload: $e" } }
    foreach ($s in @($wl.storylines)) {
      # wevtutil, vssadmin and Clear-EventLog fail on purpose (names that do not exist) and the exit code travels up the
      # tree, so it says nothing; completeness is checked on the records (Get-CaptureFindings).
      [void]$manifest.Add([ordered]@{ id = $s.marker; phase = 'S-storyline'; what = 'attack-shaped process tree from fblab-plan.json'
          start_utc = $s.start_utc; end_utc = $s.end_utc; exit_code = $s.exit_code; nonzero_exit_expected = $true; error = $(if ($s.finished) { $null } else { 'did not finish' }) })
      if (-not $s.finished) { Problem "storyline $($s.marker) did not finish" }
      $ids = @{}; foreach ($nd in @($s.nodes)) { $ids[$nd.id] = $nd }
      foreach ($nd in @($s.nodes)) {
        if ($null -ne $nd.parent) {
          $both = if ($nd.rule -and $ids[$nd.parent].rule) { "both alerted ($($ids[$nd.parent].rule) -> $($nd.rule)): a gradable process_tree link" } else { 'not both alerted' }
          Edge "$($s.marker)/$($nd.parent) ($(Split-Path -Leaf $ids[$nd.parent].exe))" "$($s.marker)/$($nd.id) ($(Split-Path -Leaf $nd.exe))" $both
        }
      }
    }
    foreach ($x in @($wl.swap_shapes)) {
      if (-not $x) { continue }
      [void]$manifest.Add([ordered]@{ id = $x.marker; phase = 'X-swap-shape'; what = 'unalerted powershell.exe under the holder; its only child whoami.exe starts after child_delay_ms'
          start_utc = $x.start_utc; end_utc = $x.end_utc; exit_code = $null; nonzero_exit_expected = $false; error = $(if ($x.finished) { $null } else { 'did not finish' }) })
      if (-not $x.finished) { Problem "swap shape $($x.marker) did not finish" }
      if (-not $x.holder_running) { Problem "swap shape $($x.marker): the holder exited during the capture" }
      Edge 'FBLAB-X-holder.ps1 (powershell.exe, runs until Fluent Bit stops)' "$($x.marker) (powershell.exe) -> whoami.exe" 'one leaf child, started child_delay_ms after its parent'
    }
    foreach ($d in @($wl.deep_chains)) {
      if (-not $d) { continue }
      [void]$manifest.Add([ordered]@{ id = $d.marker; phase = 'K-deep-chain'; what = "encoded powershell.exe -> cmd.exe x $($d.depth - 2) -> wevtutil.exe cl $($d.marker)-nolog (fails on purpose)"
          start_utc = $d.start_utc; end_utc = $d.end_utc; exit_code = $d.exit_code; nonzero_exit_expected = $true; error = $(if ($d.finished) { $null } else { 'did not finish' }) })
      if (-not $d.finished) { Problem "deep chain $($d.marker) did not finish" }
      Edge 'fblab-workload.ps1 (powershell.exe)' "$($d.marker) ($($d.depth) levels, alerted at both ends only)" 'each level starts the next; every start is in the stream'
    }
    if ($wl.churn) {
      $c = $wl.churn
      [void]$manifest.Add([ordered]@{ id = 'FBLAB-G01'; phase = 'G-churn'; what = "$($c.units) chains of depth 1-3 under the workload, $($c.processes) processes from renamed copies fblab-g-*"
          start_utc = $wl.started_utc; end_utc = $wl.ended_utc; exit_code = 0; nonzero_exit_expected = $false; error = $null })
      Edge 'fblab-workload.ps1 (powershell.exe)' 'fblab-g-c<nn>.exe / fblab-g-w<nn>.exe' 'churn chains; a copy restarts only after min_image_gap_ms, so every start pairs one to one'
    }
  }
  $wl
}

# ---------------------------------------------------------------------------- checks
function ConvertTo-Utc([string]$timeCreated) {   # Fluent Bit prints "2026-12-10 17:34:15 +0100"
  $s = $timeCreated -replace '([+-]\d\d)(\d\d)$', '$1:$2'
  try { [DateTimeOffset]::ParseExact($s, 'yyyy-MM-dd HH:mm:ss zzz', [Globalization.CultureInfo]::InvariantCulture) } catch { $null }
}
# Fluent Bit writes a Sysmon number (ProcessId, SourcePort) without quotes and a Security one ("0xdf8") as a string.
function Get-Field([string]$line, [string]$name) {
  $m = [regex]::Match($line, '"' + $name + '"\s*:\s*(?:"(?<s>(?:[^"\\]|\\.)*)"|(?<n>-?\d+))')
  if (-not $m.Success) { return $null }
  if ($m.Groups['n'].Success) { return $m.Groups['n'].Value }
  $m.Groups['s'].Value.Replace('\\', '\')
}
function ConvertFrom-Pid([string]$v) {
  if (-not $v) { return $null }
  if ($v -match '^0x([0-9a-fA-F]+)$') { return [Convert]::ToInt64($Matches[1], 16) }
  [long]$v
}

# One pass over the Fluent Bit file: counts per channel|EventID, the lab account's logons, the churn's own records (its
# images are the renamed copies fblab-g-*, so a start or an exit is recognised by its image), the Sysmon process tree
# and the Security starts (for the storyline check), the first Security record time and the workload's own start time.
function Read-CaptureRecords([string]$recFile, [string]$pw) {
  $f = [ordered]@{ text = $null; lines = 0; redactions = 0; counts = [ordered]@{}
    logons = @{ 'Security|4625' = 0; 'Security|4624' = 0; 'Security|4648' = 0 }
    churn = [ordered]@{ security_4688 = 0; security_4689 = 0; sysmon_1 = 0; sysmon_5 = 0 }
    sys1 = @{}; starts = @{}; exited = @{}; first_security = $null; workload_start = $null }
  if (-not (Test-Path -LiteralPath $recFile)) { return $f }
  $f.text = [IO.File]::ReadAllText($recFile, (New-Object System.Text.UTF8Encoding($false)))
  if ($pw) { $f.redactions = ([regex]::Matches($f.text, [regex]::Escape($pw))).Count }
  foreach ($ln in $f.text.Split("`n")) {
    if (-not $ln.Trim()) { continue }
    $f.lines++
    $cm = [regex]::Match($ln, '"Channel"\s*:\s*"([^"]+)"'); $im = [regex]::Match($ln, '"EventID"\s*:\s*(\d+)')
    if (-not ($cm.Success -and $im.Success)) { continue }
    $k = '{0}|{1}' -f $cm.Groups[1].Value, $im.Groups[1].Value
    $f.counts[$k] = 1 + [int]$f.counts[$k]
    if ($f.logons.ContainsKey($k) -and $ln.Contains("`"$labUser`"")) { $f.logons[$k]++ }
    if ($k.StartsWith('Security|') -and -not $f.first_security) { $f.first_security = ConvertTo-Utc (Get-Field $ln 'TimeCreated') }
    switch ($k) {
      'Security|4688' {
        $img = "$(Get-Field $ln 'NewProcessName')".ToLower()
        if ($img.Contains('\fblab-g-')) { $f.churn.security_4688++ }
        $key = '{0}|{1}' -f (ConvertFrom-Pid (Get-Field $ln 'NewProcessId')), $img
        if (-not $f.starts.ContainsKey($key)) { $f.starts[$key] = New-Object System.Collections.ArrayList }
        [void]$f.starts[$key].Add((ConvertTo-Utc (Get-Field $ln 'TimeCreated')))
        if (-not $f.workload_start -and "$(Get-Field $ln 'CommandLine')".Contains('fblab-workload.ps1')) { $f.workload_start = ConvertTo-Utc (Get-Field $ln 'TimeCreated') }
      }
      'Security|4689' { if ("$(Get-Field $ln 'ProcessName')".ToLower().Contains('\fblab-g-')) { $f.churn.security_4689++ } }
      'Microsoft-Windows-Sysmon/Operational|1' {
        $img = "$(Get-Field $ln 'Image')".ToLower()
        if ($img.Contains('\fblab-g-')) { $f.churn.sysmon_1++ }
        $g = Get-Field $ln 'ProcessGuid'
        $utc = $null
        try { $utc = [DateTime]::ParseExact("$(Get-Field $ln 'UtcTime')", 'yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) } catch { }
        if ($g) { $f.sys1[$g.ToUpper()] = @{ parent = "$(Get-Field $ln 'ParentProcessGuid')".ToUpper(); image = $img; pid = (ConvertFrom-Pid (Get-Field $ln 'ProcessId')); cmd = "$(Get-Field $ln 'CommandLine')"; utc = $utc } }
      }
      'Microsoft-Windows-Sysmon/Operational|5' {
        if ("$(Get-Field $ln 'Image')".ToLower().Contains('\fblab-g-')) { $f.churn.sysmon_5++ }
        $g = Get-Field $ln 'ProcessGuid'
        if ($g) { $f.exited[$g.ToUpper()] = $true }
      }
    }
  }
  $f
}

# True when a Security 4688 has the Sysmon start's process number, program and time. Windows reuses process numbers, so
# number and program alone can name another start. 4688 prints whole seconds: the same 1 s window as the grader's pairing.
function Test-SecurityStart($f, $p) {
  if (-not $p.utc) { return $false }
  $u = $p.utc.AddTicks(-($p.utc.Ticks % [TimeSpan]::TicksPerSecond))
  foreach ($t in $f.starts[('{0}|{1}' -f $p.pid, $p.image)]) {
    if ($t -and [math]::Abs(($t.UtcDateTime - $u).TotalSeconds) -le 1) { return $true }
  }
  $false
}

# The checks on what Read-CaptureRecords found; every failure is a Problem. Returns the findings for environment.json.
function Get-CaptureFindings($f, $wl) {
  if ($f.lines -eq 0) { Problem 'records.ndjson is missing or empty' }
  $required = @(@($secCh, 4624), @($secCh, 4625), @($secCh, 4648), @($secCh, 4688), @($secCh, 4720), @($secCh, 4726), @($secCh, 4732),
    @($sysCh, 1), @($sysCh, 3), @($sysCh, 5), @($sysCh, 11))
  if ($ExitAudit) { $required += , @($secCh, 4689) }
  $missing = @()
  foreach ($r in $required) { if (-not $f.counts.Contains(('{0}|{1}' -f $r[0], $r[1]))) { $missing += ('{0} {1}' -f $r[0], $r[1]) } }
  foreach ($m in $missing) { Problem "no record for $m" }
  if (-not $ExitAudit -and [int]$f.counts['Security|4689'] -gt 0) { Problem "-NoExitAudit, yet $($f.counts['Security|4689']) Security 4689 record(s) were captured: the host would not grade as lifetime_untracked" }
  # The machine writes logon records of its own, so an EventID being present says nothing about phase E.
  $wanted = [ordered]@{ 'Security|4625' = 8; 'Security|4624' = 2; 'Security|4648' = 1 }
  foreach ($k in $wanted.Keys) { if ($f.logons[$k] -lt $wanted[$k]) { Problem "logon records for $labUser are missing: $k = $($f.logons[$k]), needs $($wanted[$k])" } }

  # The workload's own start must be in the stream, after the guard: else no S or G process is gradable.
  $guardS = [int]$kitPlan.guard.lag_guard_seconds
  $offset = $null
  if (-not $f.workload_start) { Problem 'the workload''s own 4688 is not in the records: none of its children can be graded' }
  elseif ($f.first_security) {
    $offset = [math]::Round(($f.workload_start - $f.first_security).TotalSeconds, 1)
    if ($offset -lt $guardS + 5) { Problem "the workload started $offset s after the first Security record (the cold-host guard is $guardS s)" }
  }

  # Churn: every process needs its start in both channels and its exit (4689 only with exit auditing).
  $churn = [ordered]@{}
  if ($wl -and $wl.churn) {
    foreach ($p in $wl.churn.PSObject.Properties) { $churn[$p.Name] = $p.Value }
    $need = [int]$wl.churn.processes
    if ([int]$wl.churn.units -lt [int]$kitPlan.churn.units_minimum) { Problem "churn ran only $($wl.churn.units) units (needs $($kitPlan.churn.units_minimum))" }
    if ([int]$wl.churn.failed -gt 0) { Problem "churn: $($wl.churn.failed) unit(s) failed to start, to exit or exited non-zero" }
    $keys = @('security_4688', 'sysmon_1', 'sysmon_5'); if ($ExitAudit) { $keys += 'security_4689' }
    foreach ($k in $keys) { if ($f.churn[$k] -lt $need) { Problem "churn records are missing: $k = $($f.churn[$k]) for $need processes" } }
    $mg = $wl.churn.min_observed_same_image_gap_ms
    if ($null -ne $mg -and [int]$mg -lt [int]$kitPlan.churn.min_image_gap_ms) { Problem "churn restarted an image after $mg ms (plan: at least $($kitPlan.churn.min_image_gap_ms))" }
  } else { Problem 'the workload reported no churn' }
  $churn['records'] = $f.churn

  # Storylines: every planned process under the storyline's root, in Sysmon (ProcessGuid tree) and in Security (4688).
  $children = @{}
  foreach ($g in $f.sys1.Keys) { $p = $f.sys1[$g].parent; if (-not $children.ContainsKey($p)) { $children[$p] = New-Object System.Collections.ArrayList }; [void]$children[$p].Add($g) }
  $stories = New-Object System.Collections.ArrayList
  $runs = @($kitPlan.storylines.runs)
  $okAttacks = @{}
  foreach ($s in @($(if ($wl) { $wl.storylines } else { @() }))) {
    $root = @($f.sys1.Keys | Where-Object { $f.sys1[$_].cmd.Contains("echo $($s.marker) storyline root") }) | Select-Object -First 1
    $attack = [string]$runs[([int]($s.marker -replace '^FBLAB-S', '') - 1) % $runs.Count]
    $planned = @($kitPlan.storylines.attacks.$attack.template).Count
    $tree = New-Object System.Collections.ArrayList
    if ($root) {
      $queue = New-Object System.Collections.Queue; $queue.Enqueue($root)
      while ($queue.Count) {
        $g = $queue.Dequeue(); [void]$tree.Add($g)
        if ($children.ContainsKey($g)) { foreach ($c in $children[$g]) { $queue.Enqueue($c) } }
      }
    }
    $sec = @($tree | Where-Object { Test-SecurityStart $f $f.sys1[$_] }).Count
    $ok = ($tree.Count -ge $planned -and $sec -ge $planned)
    if ($ok) { $okAttacks[$attack] = $true } else { Problem "storyline $($s.marker): $($tree.Count) Sysmon and $sec Security starts under its root, plan has $planned" }
    [void]$stories.Add([ordered]@{ marker = $s.marker; attack = $attack; planned = $planned; sysmon_tree = $tree.Count; security_starts = $sec; ok = $ok })
  }
  if ($okAttacks.Count -lt [int]$kitPlan.storylines.attacks_minimum) { Problem "only $($okAttacks.Count) attack(s) with a complete storyline (needs $($kitPlan.storylines.attacks_minimum))" }

  # Swap shapes: the parent's only child is a leaf started >= 2 s after it, and the holder above it never exits here.
  $swaps = New-Object System.Collections.ArrayList
  foreach ($x in @($(if ($wl) { $wl.swap_shapes } else { @() }))) {
    if (-not $x) { continue }
    $par = @($f.sys1.Keys | Where-Object { $f.sys1[$_].cmd.Contains("'$($x.marker)'") }) | Select-Object -First 1
    $why = $null
    if (-not $par) { $why = 'its parent has no Sysmon 1' }
    else {
      $kids = @($(if ($children.ContainsKey($par)) { $children[$par] } else { @() }))
      $hold = $f.sys1[$par].parent
      if ($kids.Count -ne 1) { $why = "$($kids.Count) children, needs exactly 1" }
      elseif ($children.ContainsKey($kids[0])) { $why = 'the child is not a leaf' }
      elseif (-not ($f.sys1[$par].utc -and $f.sys1[$kids[0]].utc) -or ($f.sys1[$kids[0]].utc - $f.sys1[$par].utc).TotalMilliseconds -lt 2000) { $why = 'the child started less than 2 s after its parent' }
      elseif (-not $f.sys1.ContainsKey($hold) -or -not $f.sys1[$hold].cmd.Contains('FBLAB-X-holder.ps1')) { $why = 'the holder''s start is not in the records' }
      elseif ($f.exited.ContainsKey($hold)) { $why = 'the holder exited during the capture' }
    }
    if ($why) { Problem "swap shape $($x.marker): $why" }
    [void]$swaps.Add([ordered]@{ marker = $x.marker; ok = (-not $why); reason = $why })
  }
  if ($swaps.Count -lt [int]$kitPlan.swap_shapes.count) { Problem "the workload reported $($swaps.Count) swap shape(s), plan has $($kitPlan.swap_shapes.count)" }

  # Deep chains: from the wevtutil leaf up to the workload, every level in Sysmon and in Security.
  $deep = New-Object System.Collections.ArrayList
  $wantDepth = [int]$kitPlan.deep_chains.depth
  foreach ($d in @($(if ($wl) { $wl.deep_chains } else { @() }))) {
    if (-not $d) { continue }
    $leaf = @($f.sys1.Keys | Where-Object { $f.sys1[$_].image.EndsWith('\wevtutil.exe') -and $f.sys1[$_].cmd.Contains("$($d.marker)-nolog") }) | Select-Object -First 1
    $levels = 0; $sec = 0; $g = $leaf
    while ($g -and $f.sys1.ContainsKey($g) -and -not $f.sys1[$g].cmd.Contains('fblab-workload.ps1') -and $levels -lt 100) {
      $levels++
      if (Test-SecurityStart $f $f.sys1[$g]) { $sec++ }
      $g = $f.sys1[$g].parent
    }
    $ok = ($levels -ge $wantDepth -and $sec -ge $wantDepth)
    if (-not $ok) { Problem "deep chain $($d.marker): $levels Sysmon and $sec Security levels under the workload, plan has $wantDepth" }
    [void]$deep.Add([ordered]@{ marker = $d.marker; planned = $wantDepth; sysmon_levels = $levels; security_levels = $sec; ok = $ok })
  }
  if ($deep.Count -lt [int]$kitPlan.deep_chains.count) { Problem "the workload reported $($deep.Count) deep chain(s), plan has $($kitPlan.deep_chains.count)" }
  [ordered]@{ required_missing = $missing; workload_start_after_first_security_record_s = $offset; churn = $churn; storylines = $stories; swap_shapes = $swaps; deep_chains = $deep }
}

# Everything a capture promises, checked against the records Fluent Bit wrote. Writes the redacted records, the
# manifest, environment.json and SHA256SUMS.txt to $outD and DONE.txt or INCOMPLETE.txt. Returns $true when DONE.
function Complete-Capture($fb, [string]$pw, $wl, [string]$kind, [int]$drainMaxSeconds, [int]$flushSeconds, [string]$adm) {
  Step 'FBLAB-Z01' 'Z-end' 'one marker process after the workload (the drain wait looks for it)' { cmd.exe /d /c 'echo FBLAB-Z01>nul' }
  Log "waiting up to $drainMaxSeconds s for Fluent Bit to reach FBLAB-Z01" | Out-Null
  if (-not (Wait-Marker "$rec\records.ndjson" 'FBLAB-Z01' @($secCh, $sysCh) $drainMaxSeconds)) { Problem "Fluent Bit did not reach FBLAB-Z01 in both channels within $drainMaxSeconds s" }
  Log "waiting $flushSeconds s for Fluent Bit" | Out-Null
  Start-Sleep $flushSeconds
  if (-not $fb.HasExited) { Stop-Process -Id $fb.Id -Force }
  Set-Content -LiteralPath "$work\FBLAB-X-stop" -Value stop   # the swap-shape holder exits now, after the capture

  $f = Read-CaptureRecords "$rec\records.ndjson" $pw
  if ($null -ne $f.text) {
    # only the redacted copy leaves the machine: the throwaway password is replaced wherever it appears
    [IO.File]::WriteAllText("$outD\records.ndjson", $f.text.Replace($pw, $redacted), (New-Object System.Text.UTF8Encoding($false)))
  }
  Log "records: $($f.lines) lines, $($f.redactions) password occurrence(s) redacted in the copy" | Out-Null
  $found = Get-CaptureFindings $f $wl

  $os = Get-CimInstance Win32_OperatingSystem
  [ordered]@{
    captured_utc = (Get-Date).ToUniversalTime().ToString('o')
    capture_kind = $kind
    os_caption = $os.Caption; os_build = $os.BuildNumber; os_locale = (Get-WinSystemLocale).Name
    administrators_group_name = $adm
    exit_audit = [bool]$ExitAudit
    sysmon_file_version = (Get-Item $sysmonExe).VersionInfo.FileVersion; fluent_bit_version = "$(& $fbExe --version 2>&1 | Select-Object -First 1)"
    sysmon_config_sha256 = (Get-FileHash "$cfgDir\sysmon-lab.xml" -Algorithm SHA256).Hash
    fluent_bit_config_sha256 = (Get-FileHash "$cfgDir\fb-lab.conf" -Algorithm SHA256).Hash
    kit_plan_sha256 = (Get-FileHash "$cfgDir\fblab-plan.json" -Algorithm SHA256).Hash
    workload_sha256 = (Get-FileHash "$cfgDir\fblab-workload.ps1" -Algorithm SHA256).Hash
    workload_start_after_first_security_record_s = $found.workload_start_after_first_security_record_s
    record_lines = $f.lines
    event_counts = $f.counts
    churn = $found.churn
    storylines = $found.storylines
    swap_shapes = $found.swap_shapes
    deep_chains = $found.deep_chains
    lab_user_logon_records = $f.logons
    required_missing = $found.required_missing
    password_redactions_in_output = $f.redactions
    problems = $problems
    note = 'Records still get scrubbed and owner-reviewed before any commit. The records.ndjson here is Fluent Bit out_file text, not JSON lines. Grade with eval/real/rd1_capture_grade.py --capture <this folder>=<machine label>.'
  } | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 "$outD\environment.json"

  [ordered]@{ sequence = $manifest; expected_edges = $edges; password = "the throwaway $labUser password was replaced by $redacted in records.ndjson; the scripted wrong-password strings are not secrets" } |
    ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 "$outD\sequence-manifest.json"

  $okRun = ($problems.Count -eq 0)
  Log ($(if ($okRun) { 'checks passed' } else { "checks FAILED: $($problems.Count) problem(s)" })) | Out-Null
  Copy-Item $logFile, "$lab\fluentbit.stderr.txt", "$lab\auditpol.txt", "$lab\workload.json" $outD -ErrorAction SilentlyContinue
  if (Test-Path "$lab\sysmon-install.txt") { Copy-Item "$lab\sysmon-install.txt" $outD -ErrorAction SilentlyContinue }
  Get-ChildItem $outD -File | Where-Object { $_.Name -notin @('SHA256SUMS.txt', 'DONE.txt', 'INCOMPLETE.txt') } |
    ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name } | Set-Content -Encoding ASCII "$outD\SHA256SUMS.txt"
  if ($okRun) {
    Set-Content "$outD\DONE.txt" 'capture complete: every promised EventID is present, the workload started after the guard, and the churn, storyline, swap shape and deep chain checks passed (counts in environment.json); SHA256SUMS.txt covers the other files in this folder'
  } else {
    Set-Content "$outD\INCOMPLETE.txt" (@("capture NOT complete; read $logFile :") + $problems)
  }
  $okRun
}
