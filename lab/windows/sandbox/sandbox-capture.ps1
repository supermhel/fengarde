# FENGARDE Windows Sandbox capture: runs INSIDE Windows Sandbox only (started by the .wsb LogonCommand).
# Installs Sysmon, starts Fluent Bit, plays a scripted benign + attack-simulation sequence on this throwaway
# machine, checks that the records it promised are really there, copies them to the mapped output folder and, only
# if every check passed, shuts the sandbox down (everything else is wiped). On any problem it writes INCOMPLETE.txt or
# ERROR.txt instead of DONE.txt and leaves the sandbox open so the owner can read C:\fb-lab\capture.log.
# Nothing here reaches the network (the sandbox has networking disabled) and nothing from the host machine is read.
# Every step puts a marker FBLAB-<phase><nn> into a command line, a file name or the manifest, so a grader can
# find it again in the records: phase A benign, B process tree, C network, D files, E logons, F attack simulation,
# G PID churn (thousands of short-lived processes, so Windows reuses process ids inside the capture).
param(
  [int]$FlushSeconds = 25,
  [int]$ChurnCount = 4000,        # phase G stops at this many processes or at ChurnMaxSeconds, whichever comes first
  [int]$ChurnMaxSeconds = 240,
  [int]$ChurnMinimum = 2000,      # fewer than this and the capture is INCOMPLETE
  [int]$DrainMaxSeconds = 300,    # longest wait for Fluent Bit to reach the record that follows the churn
  [switch]$NoShutdown
)
$ErrorActionPreference = 'Continue'   # native tools write to stderr; do not turn that into terminating errors on PS 5.1

$in    = 'C:\fb-in'
$outD  = 'C:\fb-out'
$lab   = 'C:\fb-lab'
$work  = "$lab\work"
$rec   = "$lab\out"
$sysmonExe = "$in\tools\Sysmon64.exe"
$fbExe     = "$in\tools\fluent-bit\bin\fluent-bit.exe"
$guidLogon   = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # Logon
$guidProcess = '{0CCE922B-69AE-11D9-BED3-505054503030}'   # Process Creation
$guidProcEnd = '{0CCE922C-69AE-11D9-BED3-505054503030}'   # Process Termination (4689)
$guidUserAcc = '{0CCE9235-69AE-11D9-BED3-505054503030}'   # User Account Management
$guidGroup   = '{0CCE9237-69AE-11D9-BED3-505054503030}'   # Security Group Management
$polKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$redacted    = 'REDACTED-LAB-PASSWORD'
$labUser     = 'fblabuser'

# Guard: this changes the audit policy and creates a local user. It must never run on a real machine.
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or -not (Test-Path -LiteralPath $in) -or -not (Test-Path -LiteralPath $outD)) {
  throw 'Refusing to run: this script is for Windows Sandbox only (user WDAGUtilityAccount, folders C:\fb-in and C:\fb-out mapped). Use start-capture.cmd on the host.'
}

New-Item -ItemType Directory -Force $lab, $work, $rec | Out-Null
$logFile  = "$lab\capture.log"
$manifest = New-Object System.Collections.ArrayList
$edges    = New-Object System.Collections.ArrayList
$problems = New-Object System.Collections.ArrayList   # anything that makes the capture unusable or incomplete

# The records this capture promises (README table). Channel, EventID. A missing one is reported, never ignored.
$secCh = 'Security'; $sysCh = 'Microsoft-Windows-Sysmon/Operational'
$required = @(
  @($secCh, 4624), @($secCh, 4625), @($secCh, 4648), @($secCh, 4688), @($secCh, 4689), @($secCh, 4720), @($secCh, 4726), @($secCh, 4732),
  @($sysCh, 1), @($sysCh, 3), @($sysCh, 5), @($sysCh, 11)
)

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

# Network logon (type 3) of the throwaway account against this machine's own account database; no SMB and no network.
# The Win32 error becomes the step's exit code (1326: wrong password).
function Invoke-Logon([string]$user, [string]$password) {
  $token = [IntPtr]::Zero
  if ([FbLab.Native]::LogonUser($user, '.', $password, 3, 0, [ref]$token)) { [void][FbLab.Native]::CloseHandle($token); $global:LASTEXITCODE = 0 }
  else { $global:LASTEXITCODE = [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
}

# Starts short-lived cmd.exe processes one after another so that Windows hands out process ids again inside the
# capture. Bounded by count and by time. The child shares this console, so no extra conhost.exe starts per process,
# and each handle is released at once (an open handle keeps the process id from being reused).
function Invoke-PidChurn([string]$marker, [int]$count, [int]$maxSeconds) {
  $seen = New-Object 'System.Collections.Generic.HashSet[int]'
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = "$env:windir\System32\cmd.exe"
  $psi.UseShellExecute = $false
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $spawned = 0; $failed = 0
  for ($i = 1; $i -le $count -and $clock.Elapsed.TotalSeconds -lt $maxSeconds; $i++) {
    $psi.Arguments = "/d /c rem $marker n$i"
    try { $p = [Diagnostics.Process]::Start($psi) } catch { $failed++; continue }
    [void]$seen.Add($p.Id); $spawned++
    if (-not $p.WaitForExit(10000)) { try { $p.Kill() } catch { }; $failed++ }   # it may exit just before Kill
    $p.Dispose()
  }
  [ordered]@{ marker = $marker; requested = $count; max_seconds = $maxSeconds; spawned = $spawned; failed = $failed
    seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1); distinct_pids = $seen.Count; reused_pids = $spawned - $seen.Count }
}

# Waits until Fluent Bit has written the marker's record from every listed channel. Each channel is read in order, so
# what the churn logged before the marker process has then been read too. The file is opened shared: it is still written.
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

# Counts the churn's own records. A start is recognised by its command line. An exit carries none, so it is paired with
# a start that is still open: 4689 by process id with the churn's 4688 NewProcessId, Sysmon 5 by ProcessGuid. The
# records file keeps each channel's order, so a process id that is handed out again shows up as a new 4688 first.
function Add-ChurnRecord($churn, [hashtable]$open, [string]$key, [string]$line, [string]$marker) {
  $own = $line.Contains("rem $marker n")
  if ($key -eq 'Security|4688' -and $line -cmatch '"NewProcessId"\s*:\s*"(0x[0-9a-fA-F]+)"') {
    if ($own) { $churn['records_security_4688']++; $open[$Matches[1]] = $true } else { $open.Remove($Matches[1]) }
  }
  elseif ($key -eq 'Security|4689' -and $line -cmatch '"ProcessId"\s*:\s*"(0x[0-9a-fA-F]+)"' -and $open.ContainsKey($Matches[1])) {
    $churn['records_security_4689']++; $open.Remove($Matches[1])
  }
  elseif ($key -eq 'Microsoft-Windows-Sysmon/Operational|1' -and $own -and $line -cmatch '"ProcessGuid"\s*:\s*"(\{[0-9a-fA-F-]+\})"') {
    $churn['records_sysmon_1']++; $open[$Matches[1]] = $true
  }
  elseif ($key -eq 'Microsoft-Windows-Sysmon/Operational|5' -and $line -cmatch '"ProcessGuid"\s*:\s*"(\{[0-9a-fA-F-]+\})"' -and $open.ContainsKey($Matches[1])) {
    $churn['records_sysmon_5']++; $open.Remove($Matches[1])
  }
}

# What makes phase G unusable, one line each. Every churn process needs its start and its exit in both channels.
function Get-ChurnProblem($churn, [int]$minimum) {
  if ($churn['spawned'] -lt $minimum) { "PID churn started only $([int]$churn['spawned']) processes (needs $minimum)" }
  if ($churn['failed'] -gt 0) { "PID churn: $($churn['failed']) process(es) failed to start or to exit" }
  if ($churn['reused_pids'] -lt 1) { 'PID churn reused no process id' }
  foreach ($k in @('records_security_4688', 'records_security_4689', 'records_sysmon_1', 'records_sysmon_5')) {
    if ($churn[$k] -lt $churn['spawned']) { "PID churn records are missing: $k = $([int]$churn[$k]) for $($churn['spawned']) processes" }
  }
}

try {
  Log 'sandbox capture start'

  # 0. The audit policy, the Security channel and the Sysmon install all need an elevated token.
  if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Not elevated: the sandbox logon command is not running as administrator, so auditpol, Sysmon and the Security channel will not work.'
  }
  # The local Administrators group has a localized name (German: Administratoren); resolve it from its well-known SID.
  $adm = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
  Log "administrators group name: $adm"

  # 1. Audit policy (this sandbox only). Subcategories by GUID because their names are localized.
  foreach ($g in @($guidLogon, $guidUserAcc, $guidGroup)) { Native "auditpol set $g" { auditpol /set /subcategory:$g /success:enable /failure:enable } }
  foreach ($g in @($guidProcess, $guidProcEnd)) { Native "auditpol set $g" { auditpol /set /subcategory:$g /success:enable } }
  if (-not (Test-Path $polKey)) { New-Item -Path $polKey | Out-Null }
  Set-ItemProperty $polKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord
  Remove-Item "$lab\auditpol.txt" -ErrorAction SilentlyContinue
  foreach ($g in @($guidLogon, $guidProcess, $guidProcEnd, $guidUserAcc, $guidGroup)) { auditpol /get /subcategory:$g 2>&1 | Add-Content "$lab\auditpol.txt" }

  # 2. Sysmon with the lab config (EventIDs 1, 3, 5 for everything; 11 only for paths containing fb-lab).
  & $sysmonExe -accepteula -i "$in\sysmon-lab.xml" 2>&1 | Set-Content "$lab\sysmon-install.txt"
  $sysExit = $LASTEXITCODE
  Log "sysmon install exit=$sysExit"
  if ($sysExit -ne 0) { Problem "Sysmon install failed (exit $sysExit); see sysmon-install.txt" }
  # Phase G logs thousands of records; the default log sizes could wrap before Fluent Bit has read them.
  foreach ($c in @($secCh, $sysCh)) { Native "wevtutil set size $c" { wevtutil sl $c /ms:268435456 } }

  # 3. Fluent Bit first (tail only), then generate events while it runs.
  $fb = Start-Process -FilePath $fbExe -ArgumentList "-c `"$in\fb-lab.conf`"" -PassThru -NoNewWindow -RedirectStandardError "$lab\fluentbit.stderr.txt"
  Start-Sleep 10
  if (-not $fb -or $fb.HasExited) { throw 'Fluent Bit did not start; see C:\fb-lab\fluentbit.stderr.txt' }
  Log 'fluent bit running'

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
  Add-Type -Namespace FbLab -Name Native -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out System.IntPtr token);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(System.IntPtr handle);
'@
  $pw = 'Lb-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '!A1'   # 14 chars: net user asks an interactive question above 14
  Step 'FBLAB-E01' 'E-logon' 'create local user fblabuser (4720)' { net user $labUser $pw /add }
  Step 'FBLAB-E02' 'E-logon' 'two failed network logons (4625 x2)' { Invoke-Logon $labUser 'wrong-password-1'; Invoke-Logon $labUser 'wrong-password-2' } $true
  Step 'FBLAB-E03' 'E-logon' 'successful network logon (4624)' { Invoke-Logon $labUser $pw }
  Step 'FBLAB-E04' 'E-logon' 'six rapid failed logons (4625 x6, brute-force shape)' { 1..6 | ForEach-Object { Invoke-Logon $labUser "wrong-burst-$_" } } $true
  Step 'FBLAB-E05' 'E-logon' 'success after the burst: a process started as that user (4648, 4624)' {
    $cred = New-Object System.Management.Automation.PSCredential($labUser, (ConvertTo-SecureString $pw -AsPlainText -Force))
    Start-Process -FilePath "$env:windir\System32\cmd.exe" -ArgumentList '/d /c rem FBLAB-E05' -Credential $cred -WorkingDirectory "$env:windir\System32" -PassThru | Wait-Process -Timeout 20
  }

  # ---- Phase F: attack simulation, local and reversible in this sandbox (ATT&CK ids are labels, not claims) ----
  Step 'FBLAB-F01' 'F-attack' 'T1087 account and privilege discovery' { cmd.exe /c "echo FBLAB-F01 & net user & net localgroup $adm & whoami /priv" }
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('# FBLAB-F02 encoded command ; Get-Date'))
  Step 'FBLAB-F02' 'F-attack' 'T1059.001 encoded PowerShell command (marker is inside the base64 payload)' { powershell.exe -NoProfile -EncodedCommand $enc }
  Step 'FBLAB-F03' 'F-attack' 'T1098 add fblabuser to the local Administrators group (4732)' { net localgroup $adm fblabuser /add }
  Step 'FBLAB-F04' 'F-attack' 'T1053.005 scheduled task create and delete' {
    schtasks /create /tn FBLAB-F04 /tr 'cmd.exe /c echo FBLAB-F04' /sc once /st 23:59 /ru SYSTEM /f
    schtasks /delete /tn FBLAB-F04 /f
  }
  Step 'FBLAB-F05' 'F-attack' 'T1531 remove fblabuser again (4726): rapid account lifecycle' { net localgroup $adm fblabuser /delete; net user fblabuser /delete }

  # ---- Phase G: PID churn, last, so that process ids of the earlier phases are free to be handed out again ----
  $churnMarker = 'FBLAB-G01'
  $churn = [ordered]@{}
  Step 'FBLAB-G01' 'G-pid-churn' 'short-lived cmd.exe processes one after another (4688, 4689, Sysmon 1 and 5)' {
    $r = Invoke-PidChurn $churnMarker $ChurnCount $ChurnMaxSeconds
    foreach ($k in $r.Keys) { $churn[$k] = $r[$k] }
  }
  Log "churn: $($churn['spawned']) processes in $($churn['seconds']) s, $($churn['reused_pids']) reused process ids"
  Edge 'powershell.exe (capture script)' 'FBLAB-G01 cmd.exe processes' 'some share a ProcessId with an earlier one; only ProcessGuid or the start time tells them apart'
  Step 'FBLAB-G02' 'G-pid-churn' 'one marker process after the churn (the drain wait looks for it)' { cmd.exe /c 'echo FBLAB-G02' }

  # ---- finish: let Fluent Bit pick everything up, then check what was captured ----
  Log "waiting up to $DrainMaxSeconds s for Fluent Bit to reach FBLAB-G02"
  if (-not (Wait-Marker "$rec\records.ndjson" 'FBLAB-G02' @($secCh, $sysCh) $DrainMaxSeconds)) { Problem "Fluent Bit did not reach FBLAB-G02 in both channels within $DrainMaxSeconds s" }
  Log "waiting $FlushSeconds s for Fluent Bit"
  Start-Sleep $FlushSeconds
  if (-not $fb.HasExited) { Stop-Process -Id $fb.Id -Force }

  $utf8 = New-Object System.Text.UTF8Encoding($false)
  $recFile = "$rec\records.ndjson"
  $counts = [ordered]@{}
  $lineCount = 0
  $redactions = 0
  $logons = @{ 'Security|4625' = 0; 'Security|4624' = 0; 'Security|4648' = 0 }   # records that name the lab account
  foreach ($k in @('records_security_4688', 'records_security_4689', 'records_sysmon_1', 'records_sysmon_5')) { $churn[$k] = 0 }
  $open = @{}   # churn processes whose exit record has not been read yet
  if (Test-Path $recFile) {
    $text = [IO.File]::ReadAllText($recFile, $utf8)
    $redactions = ([regex]::Matches($text, [regex]::Escape($pw))).Count
    foreach ($ln in $text.Split("`n")) {
      if (-not $ln.Trim()) { continue }
      $lineCount++
      $cm = [regex]::Match($ln, '"Channel"\s*:\s*"([^"]+)"'); $im = [regex]::Match($ln, '"EventID"\s*:\s*(\d+)')
      if ($cm.Success -and $im.Success) { $k = '{0}|{1}' -f $cm.Groups[1].Value, $im.Groups[1].Value; $counts[$k] = 1 + [int]$counts[$k]; Add-ChurnRecord $churn $open $k $ln $churnMarker
        if ($logons.ContainsKey($k) -and $ln.Contains("`"$labUser`"")) { $logons[$k]++ } }
    }
    # only the redacted copy leaves the sandbox: the throwaway password is replaced wherever it appears
    [IO.File]::WriteAllText("$outD\records.ndjson", $text.Replace($pw, $redacted), $utf8)
  } else {
    Problem "no records file at $recFile"
  }
  Log "records: $lineCount lines, $redactions password occurrence(s) redacted in the copy"
  if ($lineCount -eq 0) { Problem 'records.ndjson is empty' }
  $missing = @()
  foreach ($r in $required) { if (-not $counts.Contains(('{0}|{1}' -f $r[0], $r[1]))) { $missing += ('{0} {1}' -f $r[0], $r[1]) } }
  foreach ($m in $missing) { Problem "no record for $m" }
  # The sandbox writes logon records of its own, so an EventID being present says nothing about phase E.
  $wanted = [ordered]@{ 'Security|4625' = 8; 'Security|4624' = 2; 'Security|4648' = 1 }
  foreach ($k in $wanted.Keys) { if ($logons[$k] -lt $wanted[$k]) { Problem "logon records for $labUser are missing: $k = $($logons[$k]), needs $($wanted[$k])" } }
  Get-ChurnProblem $churn $ChurnMinimum | ForEach-Object { Problem $_ }

  $sysVer = (Get-Item $sysmonExe).VersionInfo.FileVersion
  $fbVer = (& $fbExe --version 2>&1 | Select-Object -First 1)
  $os = Get-CimInstance Win32_OperatingSystem
  [ordered]@{
    captured_utc = (Get-Date).ToUniversalTime().ToString('o')
    os_caption = $os.Caption; os_build = $os.BuildNumber; os_locale = (Get-WinSystemLocale).Name
    administrators_group_name = $adm
    sysmon_file_version = $sysVer; fluent_bit_version = "$fbVer"
    sysmon_config_sha256 = (Get-FileHash "$in\sysmon-lab.xml" -Algorithm SHA256).Hash
    fluent_bit_config_sha256 = (Get-FileHash "$in\fb-lab.conf" -Algorithm SHA256).Hash
    record_lines = $lineCount
    event_counts = $counts
    pid_churn = $churn
    lab_user_logon_records = $logons
    required_missing = $missing
    password_redactions_in_output = $redactions
    problems = $problems
    note = 'Captured inside Windows Sandbox: computer name and WDAGUtilityAccount are throwaway, but records still get scrubbed and owner-reviewed before any commit. The records.ndjson here is Fluent Bit out_file text, not JSON lines.'
  } | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 "$outD\environment.json"

  [ordered]@{ sequence = $manifest; expected_edges = $edges; password = "the throwaway fblabuser password was replaced by $redacted in records.ndjson; the scripted wrong-password strings are not secrets" } |
    ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 "$outD\sequence-manifest.json"

  $okRun = ($problems.Count -eq 0)
  Log ($(if ($okRun) { 'checks passed' } else { "checks FAILED: $($problems.Count) problem(s)" }))
  Copy-Item $logFile, "$lab\fluentbit.stderr.txt", "$lab\auditpol.txt", "$lab\sysmon-install.txt" $outD -ErrorAction SilentlyContinue
  Get-ChildItem $outD -File | Where-Object { $_.Name -notin @('SHA256SUMS.txt', 'DONE.txt', 'INCOMPLETE.txt') } |
    ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name } | Set-Content -Encoding ASCII "$outD\SHA256SUMS.txt"
  if ($okRun) {
    Set-Content "$outD\DONE.txt" 'capture complete: every promised EventID is present and the PID churn checks passed (counts in environment.json); SHA256SUMS.txt covers the other files in this folder'
    if (-not $NoShutdown) { shutdown /s /t 20 }
  } else {
    Set-Content "$outD\INCOMPLETE.txt" (@('capture NOT complete; the sandbox stays open, read C:\fb-lab\capture.log inside it:') + $problems)
    Write-Warning "Capture incomplete: $($problems.Count) problem(s), see $outD\INCOMPLETE.txt. The sandbox stays open."
  }
}
catch {
  Log "FAILED: $($_.Exception.Message)"
  Set-Content "$outD\ERROR.txt" ($_ | Out-String)
  Copy-Item $logFile $outD -ErrorAction SilentlyContinue
  Write-Warning "Capture failed: $($_.Exception.Message). The sandbox stays open; the error is in $outD\ERROR.txt."
}
