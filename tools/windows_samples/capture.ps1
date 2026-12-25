# Runs on a GitHub-hosted Windows machine only (.github/workflows/windows-samples.yml). It creates a local user, changes the
# audit policy, the optional features, the time zone and the clock of that throw-away machine. Never run it on a machine you
# keep.
param([Parameter(Mandatory)][string]$Tools, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'refusing: not a GitHub-hosted runner' }
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$receive = "$PSScriptRoot\receive.py"
$work = "$env:RUNNER_TEMP\work"
New-Item -ItemType Directory -Force $Out, $work | Out-Null
function Write-Ascii($path, $text) { [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false)) }
function Get-Utc { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }

$info = [ordered]@{ os = [Environment]::OSVersion.VersionString; time_zone = (Get-TimeZone).Id; started = Get-Utc
                    sysmon_channel = $false; sysmon_feature = 'absent'; sysmon_note = '' }

$fb = (Get-ChildItem "$Tools\fluentbit" -Recurse -Filter fluent-bit.exe | Select-Object -First 1).FullName
$wlb = (Get-ChildItem "$Tools\winlogbeat" -Recurse -Filter winlogbeat.exe | Select-Object -First 1).FullName
$info.fluent_bit = (& $fb --version | Select-Object -First 1)
$info.winlogbeat = (& $wlb version | Select-Object -First 1)

# The committed config sends to 192.0.2.10:8554; give this machine that address so the file runs unchanged.
netsh interface ipv4 add address "Loopback Pseudo-Interface 1" 192.0.2.10 255.255.255.255 | Out-Null
$env:FENGARDE_INGEST_TOKEN = [guid]::NewGuid().ToString('N')
Write-Output "::add-mask::$env:FENGARDE_INGEST_TOKEN"
$server = Start-Process python -ArgumentList "`"$receive`" serve `"$Out\ws1-received.ndjson`" `"$work\stop`"" -PassThru -NoNewWindow `
    -RedirectStandardOutput "$Out\ws1.log" -RedirectStandardError "$Out\ws1.err.log"
Start-Sleep 5
if ($server.HasExited) { Get-Content "$Out\ws1.err.log"; throw 'ws1 did not start' }

auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Security System Extension" /success:enable | Out-Null

# Sysmon, only if this Windows brings it as an optional feature. -LimitAccess keeps DISM from fetching it from Windows Update:
# nothing is downloaded. Without it the run goes on and says so.
try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
    if ($feature) {
        $info.sysmon_feature = "$($feature.State)"
        if ("$($feature.State)" -ne 'Enabled') {
            $enabled = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart -LimitAccess
            $info.sysmon_feature = "enabled by this run, restart needed: $($enabled.RestartNeeded)"
        }
        # The default configuration leaves out network connections (3) and file creation (11).
        Write-Ascii "$work\sysmon.xml" ('<Sysmon schemaversion="4.50"><EventFiltering><NetworkConnect onmatch="exclude" />' +
                                        '<FileCreate onmatch="exclude" /></EventFiltering></Sysmon>')
        $sysmon = "$env:WINDIR\System32\Sysmon.exe"
        $ErrorActionPreference = 'Continue'
        $said = (& $sysmon -accepteula -i "$work\sysmon.xml" 2>&1 | Out-String)
        $info.sysmon_note = "exit $LASTEXITCODE; $($said.Trim())"
        $ErrorActionPreference = 'Stop'
        Start-Sleep 5
    }
} catch {
    $ErrorActionPreference = 'Stop'
    $info.sysmon_note = "$_"
}
$info.sysmon_channel = [bool](Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)

# 1) Fluent Bit: the committed config as it is (Security, System, Sysmon) and a copy that reads Application only.
$config = "$repo\docs\guides\shipping\configs\fluent-bit-windows.conf"
$application = "$work\fluent-bit-application.conf"
$text = [IO.File]::ReadAllText($config)
$changed = $text -replace '(?m)^(\s*Channels\s+).*$', '${1}Application'
if ($changed -eq $text) { throw 'no Channels line replaced' }
Write-Ascii $application $changed
$shippers = @(
    (Start-Process $fb -ArgumentList "-c `"$config`"" -PassThru -NoNewWindow -RedirectStandardOutput "$Out\fluentbit.log" -RedirectStandardError "$Out\fluentbit.err.log"),
    (Start-Process $fb -ArgumentList "-c `"$application`"" -PassThru -NoNewWindow -RedirectStandardOutput "$Out\fluentbit-app.log" -RedirectStandardError "$Out\fluentbit-app.err.log"))
Start-Sleep 8
if ($shippers | Where-Object HasExited) { Get-Content "$Out\fluentbit*.log"; throw 'Fluent Bit did not stay up' }

# Harmless events. The account exists only for this job.
$from = [DateTime]::UtcNow
$password = 'Fg1!' + [guid]::NewGuid().ToString('N').Substring(0, 10)
Write-Output "::add-mask::$password"
New-LocalUser -Name fgtest -Password (ConvertTo-SecureString $password -AsPlainText -Force) -Description 'fengarde sample account' | Out-Null
Add-LocalGroupMember -Group Users -Member fgtest
$ErrorActionPreference = 'Continue'
foreach ($i in 1..3) { cmd /c "net use \\127.0.0.1\IPC`$ /user:$env:COMPUTERNAME\fgtest Wrong-Password-$i 2>nul" | Out-Null }
foreach ($i in 1..2) {
    cmd /c "net use \\127.0.0.1\IPC`$ /user:$env:COMPUTERNAME\fgtest $password" | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Output "successful logon failed: $LASTEXITCODE" }
    cmd /c "net use \\127.0.0.1\IPC`$ /delete /y" | Out-Null
}
net user fgtest | Out-Null
sc.exe create fgsample binPath= "C:\Windows\System32\cmd.exe /c exit" start= demand | Out-Null
Set-Service Spooler -StartupType Manual
Start-Service Spooler; Start-Sleep 2; Stop-Service Spooler -Force; Start-Sleep 2; Start-Service Spooler
eventcreate /L APPLICATION /T INFORMATION /ID 100 /SO fengarde-sample /D "fengarde sample application entry" | Out-Null
sc.exe delete fgsample | Out-Null
Set-Content "$env:WINDIR\Temp\fengarde-sample.txt" 'fengarde sample file'  # Sysmon 11
$ErrorActionPreference = 'Stop'
Remove-LocalUser fgtest
Start-Sleep 20
$shippers | Stop-Process -Force
# What Windows itself holds for the window, to compare with what arrived (the Lua 4798 filter).
Get-WinEvent -FilterHashtable @{ LogName = 'Security', 'System', 'Application'; StartTime = $from.ToLocalTime() } |
    Group-Object LogName, Id | ForEach-Object { [pscustomobject]@{ channel_event = $_.Name; count = $_.Count } } |
    Export-Csv "$Out\windows-own-counts.csv" -NoTypeInformation

# 2) Winlogbeat. The project ships no config for it, so this one is the smallest that reads three channels into a file.
$wlbOut = "$work\winlogbeat-out"
Write-Ascii "$work\winlogbeat.yml" @"
winlogbeat.event_logs:
  - name: Application
    ignore_older: 10m
  - name: System
    ignore_older: 10m
  - name: Security
    ignore_older: 10m
output.file:
  path: '$wlbOut'
  filename: winlogbeat
"@
$beat = Start-Process $wlb -ArgumentList "-c `"$work\winlogbeat.yml`" -e --path.data `"$work\wlb-data`" --path.logs `"$work\wlb-logs`"" `
    -PassThru -NoNewWindow -RedirectStandardOutput "$Out\winlogbeat.log" -RedirectStandardError "$Out\winlogbeat.err.log"
Start-Sleep 40
if ($beat.HasExited) { Get-Content "$Out\winlogbeat.err.log" -Tail 30; throw 'Winlogbeat did not stay up' }
$beat | Stop-Process -Force
Get-ChildItem $wlbOut -File | Sort-Object Name | ForEach-Object { Get-Content $_.FullName -Encoding UTF8 } | Set-Variable lines
Write-Ascii "$Out\winlogbeat.ndjson" (($lines -join "`n") + "`n")
python $receive post "$Out\winlogbeat.ndjson" winlogbeat
if ($LASTEXITCODE -ne 0) { throw 'ws1 refused the Winlogbeat lines' }

# 3) Clock change. Europe/Berlin, four events with the clock set before, twice inside the repeated hour and after the switch
#    of 2026-10-25 01:00Z. SetSystemTime takes UTC, so the repeated local hour is not ambiguous while setting.
Set-TimeZone -Id 'W. Europe Standard Time'
Add-Type -Namespace Fg -Name Clock -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)] public struct SYSTEMTIME { public ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Ms; }
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetSystemTime(ref SYSTEMTIME t);
public static bool Set(System.DateTime u) {
    SYSTEMTIME t = new SYSTEMTIME { Year = (ushort)u.Year, Month = (ushort)u.Month, Day = (ushort)u.Day,
        Hour = (ushort)u.Hour, Minute = (ushort)u.Minute, Second = (ushort)u.Second };
    return SetSystemTime(ref t); }
'@
$sync = 'w32time', 'vmictimesync' | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -eq 'Running' }
$info.time_services_stopped = @($sync)
$sync | ForEach-Object { Stop-Service $_ -Force }
$tail = @"
[SERVICE]
    Flush        1
[INPUT]
    Name                 winevtlog
    Channels             Application
    Interval_Sec         1
    Event_Data_As_Map    true
    Event_Query          *[System[Provider[@Name='fengarde-dst']]]
    READ_EXISTING
[OUTPUT]
    Name             file
    Match            *
    Path             $work
    File             OUTFILE
    Format           plain
"@
Write-Ascii "$work\dst-live.conf" ($tail -replace 'READ_EXISTING', 'Read_Existing_Events false' -replace 'OUTFILE', 'dst-live.ndjson')
Write-Ascii "$work\dst-after.conf" ($tail -replace 'READ_EXISTING', 'Read_Existing_Events true' -replace 'OUTFILE', 'dst-after.ndjson')
# eventcreate registers its source on first use; do that before the clock moves.
eventcreate /L APPLICATION /T INFORMATION /ID 101 /SO fengarde-dst /D "real-clock before the test" | Out-Null
$live = Start-Process $fb -ArgumentList "-c `"$work\dst-live.conf`"" -PassThru -NoNewWindow -RedirectStandardOutput "$Out\dst-live.log" -RedirectStandardError "$Out\dst-live.err.log"
Start-Sleep 5
$real = [DateTime]::UtcNow
$watch = [Diagnostics.Stopwatch]::StartNew()
$set = @()
try {
    foreach ($step in @(('before-summer-time', '2026-10-24T12:00:00'), ('repeated-hour-first', '2026-10-25T00:30:00'),
                        ('repeated-hour-second', '2026-10-25T01:30:00'), ('after-winter-time', '2026-10-25T12:00:00'))) {
        $target = [DateTime]::ParseExact($step[1], 'yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        if (-not [Fg.Clock]::Set($target)) { throw "SetSystemTime refused $($step[1])" }
        $seen = [DateTime]::UtcNow
        eventcreate /L APPLICATION /T INFORMATION /ID 101 /SO fengarde-dst /D $step[0] | Out-Null
        Start-Sleep 3
        $set += [pscustomobject]@{ step = $step[0]; clock_set_to_utc = $step[1] + 'Z'; clock_read_back_utc = $seen.ToString('o')
                                   local_offset = [TimeZoneInfo]::Local.GetUtcOffset($seen).ToString() }
    }
} finally {
    [void][Fg.Clock]::Set($real + $watch.Elapsed)
    $sync | ForEach-Object { Start-Service $_ -ErrorAction SilentlyContinue }
}
Start-Sleep 5
$live | Stop-Process -Force
$set | Export-Csv "$Out\dst-clock-steps.csv" -NoTypeInformation
$info.clock_restored = Get-Utc
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'fengarde-dst' } | Sort-Object RecordId | ForEach-Object {
    [pscustomobject]@{ record_id = $_.RecordId; true_utc = $_.TimeCreated.ToUniversalTime().ToString('o'); text = $_.Properties[0].Value }
} | Export-Csv "$Out\dst-true-utc.csv" -NoTypeInformation
$after = Start-Process $fb -ArgumentList "-c `"$work\dst-after.conf`"" -PassThru -NoNewWindow -RedirectStandardOutput "$Out\dst-after.log" -RedirectStandardError "$Out\dst-after.err.log"
Start-Sleep 12
$after | Stop-Process -Force
Copy-Item "$work\dst-*.ndjson" $Out

New-Item -ItemType File -Force "$work\stop" | Out-Null
$server.WaitForExit(30000) | Out-Null
# Sysmon 1 records the command lines above, one of them with the test account's password.
$received = [IO.File]::ReadAllText("$Out\ws1-received.ndjson")
Write-Ascii "$Out\ws1-received.ndjson" ($received.Replace($password, 'removed'))
python $receive map "$Out\ws1-received.ndjson" "$Out\aggregate.csv"
if ($LASTEXITCODE -ne 0) { throw 'mapping failed' }
$info.finished = Get-Utc
Write-Ascii "$Out\info.json" ($info | ConvertTo-Json)
python $receive samples "$Out\ws1-received.ndjson" "$Out"
if ($LASTEXITCODE -ne 0) { throw 'picking the samples failed' }
Get-Content "$Out\info.json", "$Out\aggregate.csv", "$Out\windows-own-counts.csv", "$Out\dst-true-utc.csv", "$Out\dst-clock-steps.csv"
exit 0
