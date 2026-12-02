# FENGARDE Windows Sandbox capture: runs INSIDE Windows Sandbox only (started by the .wsb LogonCommand).
# Installs Sysmon, starts Fluent Bit, plays a scripted benign + attack-simulation sequence on this throwaway
# machine, copies the records to the mapped output folder, then shuts the sandbox down (everything else is wiped).
# Nothing here reaches the network (the sandbox has networking disabled) and nothing from the host machine is read.
# Every step puts a marker FBLAB-<phase><nn> into a command line, a file name or the manifest, so a grader can
# find it again in the records: phase A benign, B process tree, C network, D files, E logons, F attack simulation.
param(
  [int]$FlushSeconds = 25,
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
$guidUserAcc = '{0CCE9235-69AE-11D9-BED3-505054503030}'   # User Account Management
$guidGroup   = '{0CCE9237-69AE-11D9-BED3-505054503030}'   # Security Group Management
$polKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'

# Guard: this changes the audit policy and creates a local user. It must never run on a real machine.
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or -not (Test-Path -LiteralPath $in) -or -not (Test-Path -LiteralPath $outD)) {
  throw 'Refusing to run: this script is for Windows Sandbox only (user WDAGUtilityAccount, folders C:\fb-in and C:\fb-out mapped). Use start-capture.cmd on the host.'
}

New-Item -ItemType Directory -Force $lab, $work, $rec | Out-Null
$logFile = "$lab\capture.log"
$manifest = New-Object System.Collections.ArrayList
$edges    = New-Object System.Collections.ArrayList

function Log($msg) { $line = '{0:o} {1}' -f (Get-Date).ToUniversalTime(), $msg; Add-Content -Path $logFile -Value $line; $line }

function Step([string]$id, [string]$phase, [string]$what, [scriptblock]$act) {
  $t0 = (Get-Date).ToUniversalTime()
  $global:LASTEXITCODE = 0
  try { & $act 2>&1 | Out-Null } catch { Log "step $id threw: $($_.Exception.Message)" }
  $code = $global:LASTEXITCODE
  $t1 = (Get-Date).ToUniversalTime()
  [void]$manifest.Add([ordered]@{ id = $id; phase = $phase; what = $what; start_utc = $t0.ToString('o'); end_utc = $t1.ToString('o'); exit_code = $code })
  Log "step $id ($phase) $what exit=$code"
  Start-Sleep -Milliseconds 700   # keep the steps apart in event time
}

function Edge([string]$parent, [string]$child, [string]$note) {
  [void]$edges.Add([ordered]@{ parent = $parent; child = $child; note = $note })
}

try {
  Log 'sandbox capture start'

  # 1. Audit policy (this sandbox only). Subcategories by GUID because their names are localized.
  foreach ($g in @($guidLogon, $guidUserAcc, $guidGroup)) { auditpol /set /subcategory:$g /success:enable /failure:enable | Out-Null }
  auditpol /set /subcategory:$guidProcess /success:enable | Out-Null
  if (-not (Test-Path $polKey)) { New-Item -Path $polKey | Out-Null }
  Set-ItemProperty $polKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord
  auditpol /get /subcategory:$guidLogon, $guidProcess, $guidUserAcc, $guidGroup | Set-Content "$lab\auditpol.txt"

  # 2. Sysmon with the lab config (EventIDs 1, 3, 5 for everything; 11 only for paths containing fb-lab).
  & $sysmonExe -accepteula -i "$in\sysmon-lab.xml" 2>&1 | Set-Content "$lab\sysmon-install.txt"
  Log "sysmon install exit=$LASTEXITCODE"

  # 3. Fluent Bit first (tail only), then generate events while it runs.
  $fb = Start-Process -FilePath $fbExe -ArgumentList "-c `"$in\fb-lab.conf`"" -PassThru -NoNewWindow -RedirectStandardError "$lab\fluentbit.stderr.txt"
  Start-Sleep 10
  if (-not $fb -or $fb.HasExited) { throw 'Fluent Bit did not start; see C:\fb-lab\fluentbit.stderr.txt' }
  Log 'fluent bit running'

  # ---- Phase A: benign background ----
  Step 'FBLAB-A01' 'A-benign' 'whoami, hostname, ipconfig via cmd' { cmd.exe /c 'echo FBLAB-A01 & whoami & hostname & ipconfig /all' }
  Step 'FBLAB-A02' 'A-benign' 'start and stop notepad' { $p = Start-Process notepad.exe -PassThru; Start-Sleep 2; Stop-Process -Id $p.Id -Force }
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
  $pw = 'Lb-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '!A1'   # 14 chars: net user asks an interactive question above 14
  Step 'FBLAB-E01' 'E-logon' 'create local user fblabuser (4720)' { net user fblabuser $pw /add }
  Step 'FBLAB-E02' 'E-logon' 'two failed network logons (4625 x2)' {
    net use \\localhost\IPC$ /user:fblabuser wrong-password-1
    net use \\localhost\IPC$ /user:fblabuser wrong-password-2
  }
  Step 'FBLAB-E03' 'E-logon' 'successful network logon (4624, 4648)' { net use \\localhost\IPC$ /user:fblabuser $pw; net use \\localhost\IPC$ /delete }
  Step 'FBLAB-E04' 'E-logon' 'six rapid failed logons (4625 x6, brute-force shape)' {
    1..6 | ForEach-Object { net use \\localhost\IPC$ /user:fblabuser "wrong-burst-$_" }
  }
  Step 'FBLAB-E05' 'E-logon' 'success after the burst (4624)' { net use \\localhost\IPC$ /user:fblabuser $pw; net use \\localhost\IPC$ /delete }

  # ---- Phase F: attack simulation, local and reversible in this sandbox (ATT&CK ids are labels, not claims) ----
  Step 'FBLAB-F01' 'F-attack' 'T1087 account and privilege discovery' { cmd.exe /c 'echo FBLAB-F01 & net user & net localgroup administrators & whoami /priv' }
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('# FBLAB-F02 encoded command ; Get-Date'))
  Step 'FBLAB-F02' 'F-attack' 'T1059.001 encoded PowerShell command (marker is inside the base64 payload)' { powershell.exe -NoProfile -EncodedCommand $enc }
  Step 'FBLAB-F03' 'F-attack' 'T1098 add fblabuser to local Administrators (4732)' { net localgroup administrators fblabuser /add }
  Step 'FBLAB-F04' 'F-attack' 'T1053.005 scheduled task create and delete' {
    schtasks /create /tn FBLAB-F04 /tr 'cmd.exe /c echo FBLAB-F04' /sc once /st 23:59 /ru SYSTEM /f
    schtasks /delete /tn FBLAB-F04 /f
  }
  Step 'FBLAB-F05' 'F-attack' 'T1531 remove fblabuser again (4726): rapid account lifecycle' { net localgroup administrators fblabuser /delete; net user fblabuser /delete }

  # ---- finish: let Fluent Bit pick everything up, then export ----
  Log "waiting $FlushSeconds s for Fluent Bit"
  Start-Sleep $FlushSeconds
  if (-not $fb.HasExited) { Stop-Process -Id $fb.Id -Force }

  $lines = 0
  if (Test-Path "$rec\records.ndjson") { $lines = (Get-Content "$rec\records.ndjson" | Measure-Object -Line).Lines }
  Log "records: $lines lines"

  $sysVer = (Get-Item $sysmonExe).VersionInfo.FileVersion
  $fbVer = (& $fbExe --version 2>&1 | Select-Object -First 1)
  $os = Get-CimInstance Win32_OperatingSystem
  [ordered]@{
    captured_utc = (Get-Date).ToUniversalTime().ToString('o')
    os_caption = $os.Caption; os_build = $os.BuildNumber; os_locale = (Get-WinSystemLocale).Name
    sysmon_file_version = $sysVer; fluent_bit_version = "$fbVer"
    sysmon_config_sha256 = (Get-FileHash "$in\sysmon-lab.xml" -Algorithm SHA256).Hash
    fluent_bit_config_sha256 = (Get-FileHash "$in\fb-lab.conf" -Algorithm SHA256).Hash
    record_lines = $lines
    note = 'Captured inside Windows Sandbox: computer name and WDAGUtilityAccount are throwaway, but records still get scrubbed and owner-reviewed before any commit.'
  } | ConvertTo-Json | Set-Content -Encoding UTF8 "$outD\environment.json"

  [ordered]@{ sequence = $manifest; expected_edges = $edges; password_in_command_lines = 'the throwaway fblabuser password appears in 4688 / Sysmon 1 command lines of net.exe: scrub it' } |
    ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 "$outD\sequence-manifest.json"

  Copy-Item "$rec\records.ndjson" "$outD\records.ndjson" -ErrorAction SilentlyContinue
  Copy-Item $logFile, "$lab\fluentbit.stderr.txt", "$lab\auditpol.txt", "$lab\sysmon-install.txt" $outD -ErrorAction SilentlyContinue
  Get-ChildItem $outD -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } |
    ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name } | Set-Content -Encoding ASCII "$outD\SHA256SUMS.txt"
  Set-Content "$outD\DONE.txt" 'capture finished'
  Log 'done'
  if (-not $NoShutdown) { Log 'shutting down in 20 s (shutdown /a cancels)'; shutdown /s /t 20 }
}
catch {
  Log "FAILED: $($_.Exception.Message)"
  Set-Content "$outD\ERROR.txt" ($_ | Out-String)
  Copy-Item $logFile $outD -ErrorAction SilentlyContinue
  Write-Warning "Capture failed: $($_.Exception.Message). The sandbox stays open; the error is in $outD\ERROR.txt."
}
