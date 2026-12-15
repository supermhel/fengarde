# FENGARDE lab capture WORKLOAD: the gradable part of an RD1 capture (storylines S, then PID churn G).
# Started as a FRESH powershell.exe by fblab-common.ps1 (sandbox-capture.ps1 or run-lab.ps1) only after Fluent Bit is
# reading and the 60 s cold-host guard has passed. That is the point of running it as its own process: its own start
# (4688 + Sysmon 1) is in the captured stream, so every process below it has a parent whose start the grader can see.
# In the 2026-12-10 capture the churn parent was the capture script itself, started before reading began, so 3495 of
# 4060 children could not be graded, and 20 of the 22 that could fell inside the guard.
#
#   S  storylines: attack-shaped process trees from fblab-plan.json, one per marker FBLAB-S1..S<n>. Most processes in a
#      tree match a ws4 process rule, so a parent and its child are both alerted (a gradable process_tree link). The
#      acts are harmless or undone at once: a disabled account without a password (deleted), a task and a service that
#      are created and deleted, a log clear and a shadow delete that name nothing that exists, and an "-ma lsass" that
#      is only text in an echo. Nothing is downloaded and nothing is dumped.
#   K  deep chains: cmd.exe nested <depth> levels deep (default 12), the leaf echoes FBLAB-K<n>. The real-record
#      ancestor_chain control needs a chain of 9 or more levels whose starts are all in the stream.
#   G  churn: short-lived chains under THIS process, depth 1 to 3 (workload -> [cmd copy -> [cmd copy ->]] whoami
#      copy), from <copies> renamed copies of cmd.exe and whoami.exe in the work folder. A copy is started again only
#      after min_image_gap_ms, so a 4688 and its Sysmon 1 always pair one to one (the grader pairs on pid + image within
#      about 2 s; in the 2026-12-10 capture 524 starts were ambiguous because cmd.exe restarted on the same pid 1 s
#      later). Process ids are still reused across images, which is what the lineage tracker has to get right.
#
# -PlanOnly writes the planned command lines as JSON and starts nothing (no administrator rights needed); the kit test
# (lab/windows/test_capture_kit.py) uses it to grade the exact command lines this script would run.
param(
  [string]$PlanPath = (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'fblab-plan.json'),
  [string]$WorkDir = 'C:\fb-lab\work',
  [string]$ResultPath = 'C:\fb-lab\workload.json',
  [int]$Storylines = 0,          # 0 = the plan's count
  [int]$ChurnUnits = 0,          # 0 = the plan's units
  [int]$ChurnMaxSeconds = 0,     # 0 = the plan's max_seconds
  [string]$WindowsDir = $env:windir,
  [switch]$PlanOnly
)
$ErrorActionPreference = 'Stop'
if (-not $WindowsDir) { $WindowsDir = 'C:\Windows' }   # -PlanOnly off Windows (the kit test on a Linux runner)

$plan = Get-Content -LiteralPath $PlanPath -Raw | ConvertFrom-Json
if ($Storylines -le 0) { $Storylines = [int]$plan.storylines.count }
if ($ChurnUnits -le 0) { $ChurnUnits = [int]$plan.churn.units }
if ($ChurnMaxSeconds -le 0) { $ChurnMaxSeconds = [int]$plan.churn.max_seconds }
$sep = '\'

function Resolve-Exe([string]$rel) { $WindowsDir.TrimEnd('\', '/') + $sep + $rel }

function Expand-Text([string]$s, [int]$n) {
  $s.Replace('@MARKER@', "FBLAB-S$n").Replace('@USER@', "fblabs$n").Replace('@WORK@', $WorkDir)
}

# The command line a node runs, children included. A ps node's -EncodedCommand payload only runs its own script file
# (written next to the work files): nesting whole payloads would grow ~2.7x per level and pass cmd.exe's 8191-character
# limit. The script starts one child per line, each through the stop-parsing token so its arguments reach the program
# exactly as written. It waits first_child_delay_ms before its first child (so p3 -> ps_clear is a parent with exactly
# one leaf child started over 2 s after it, which the real-record swap control needs) and gap_ms between children (so
# no image restarts on a reused pid within the pairing window). A cmd node chains its one child with &.
function Get-NodeLine($node, [int]$n, $byParent) {
  $exe = Resolve-Exe $node.exe
  $kids = @($byParent[$node.id] | Where-Object { $_.kind -ne 'implicit' })
  switch ($node.kind) {
    'ps' {
      $lines = New-Object System.Collections.ArrayList
      [void]$lines.Add("`$ErrorActionPreference = 'Continue'")
      $first = $true
      foreach ($k in $kids) {
        $pause = if ($first) { [int]$plan.storylines.first_child_delay_ms } else { [int]$plan.storylines.gap_ms }
        [void]$lines.Add("Start-Sleep -Milliseconds $pause")
        $first = $false
        $kl = Get-NodeLine $k $n $byParent
        [void]$lines.Add('& ' + $kl.exe + ' --% ' + $kl.args)
      }
      $path = '{0}{1}FBLAB-S{2}-{3}.ps1' -f $WorkDir, $sep, $n, $node.id
      $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("& '$path'"))
      return @{ exe = $exe; args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $b64"
        script_path = $path; script = (($lines -join "`r`n") + "`r`n") }
    }
    'cmd' {
      if ($kids.Count -gt 1) { throw "plan: cmd node $($node.id) has $($kids.Count) children; a cmd node chains at most one" }
      $a = Expand-Text $node.args $n
      foreach ($k in $kids) { $kl = Get-NodeLine $k $n $byParent; $a += ' & ' + $kl.exe + ' ' + $kl.args }
      return @{ exe = $exe; args = $a }
    }
    default { return @{ exe = $exe; args = (Expand-Text $node.args $n) } }
  }
}

function Get-StorylinePlan([int]$n) {
  $byParent = @{}
  foreach ($node in $plan.storylines.template) {
    $p = if ($null -eq $node.parent) { '' } else { [string]$node.parent }
    if (-not $byParent.ContainsKey($p)) { $byParent[$p] = New-Object System.Collections.ArrayList }
    [void]$byParent[$p].Add($node)
  }
  $nodes = New-Object System.Collections.ArrayList
  foreach ($node in $plan.storylines.template) {
    $l = Get-NodeLine $node $n $byParent
    [void]$nodes.Add([ordered]@{ id = $node.id; parent = $node.parent; kind = $node.kind; rule = $node.rule
        exe = $l.exe; args = $l.args; script_path = $l.script_path; script = $l.script })
  }
  $root = $plan.storylines.template | Where-Object { $null -eq $_.parent } | Select-Object -First 1
  $rl = Get-NodeLine $root $n $byParent
  [ordered]@{ marker = "FBLAB-S$n"; root_exe = $rl.exe; root_args = $rl.args; nodes = $nodes }
}

# Deep chain k: cmd.exe /d /c cmd.exe /d /c ... /d /c echo FBLAB-K<k> deep chain leaf (depth cmd.exe processes).
function Get-DeepChain([int]$k) {
  $depth = [int]$plan.deep_chains.depth
  $cmd = Resolve-Exe 'System32\cmd.exe'
  $tail = @()
  for ($d = 1; $d -lt $depth; $d++) { $tail += @('/d', '/c', $cmd) }
  $tail += @('/d', '/c', 'echo', "FBLAB-K$k", 'deep', 'chain', 'leaf')
  [ordered]@{ marker = "FBLAB-K$k"; depth = $depth; exe = $cmd; args = ($tail -join ' ') }
}

# Churn unit i: depth from depth_cycle; image copies chosen round robin ($cursor is a hashtable, changed in place).
function Get-ChurnUnit([int]$i, [int]$copies, $cycle, [hashtable]$cursor) {
  $depth = [int]$cycle[$i % $cycle.Count]
  $imgs = New-Object System.Collections.ArrayList
  for ($d = 1; $d -lt $depth; $d++) {
    $c = $cursor['cmd'] % $copies + 1; $cursor['cmd'] = $cursor['cmd'] + 1
    [void]$imgs.Add(('{0}{1}fblab-g-c{2:d2}.exe' -f $WorkDir, $sep, $c))
  }
  $w = $cursor['who'] % $copies + 1; $cursor['who'] = $cursor['who'] + 1
  [void]$imgs.Add(('{0}{1}fblab-g-w{2:d2}.exe' -f $WorkDir, $sep, $w))
  # chain: imgs[0] /d /c imgs[1] /d /c ... imgs[last]
  $exe = $imgs[0]
  $tail = @()
  for ($k = 1; $k -lt $imgs.Count; $k++) { $tail += @('/d', '/c', $imgs[$k]) }
  [ordered]@{ depth = $depth; images = @($imgs); exe = $exe; args = ($tail -join ' ') }
}

$storyPlans = @(1..$Storylines | ForEach-Object { Get-StorylinePlan $_ })
$deepPlans = @()
if ([int]$plan.deep_chains.count -gt 0) { $deepPlans = @(1..([int]$plan.deep_chains.count) | ForEach-Object { Get-DeepChain $_ }) }
$copies = [int]$plan.churn.copies
$cycle = @($plan.churn.depth_cycle)

if ($PlanOnly) {
  $cursor = @{ cmd = 0; who = 0 }
  $units = @(0..([Math]::Min($ChurnUnits, 3 * $copies) - 1) | ForEach-Object { Get-ChurnUnit $_ $copies $cycle $cursor })
  [ordered]@{ schema = 'fengarde.rd1-kit-planonly/1'; windows_dir = $WindowsDir; work_dir = $WorkDir
    storylines = $storyPlans; deep_chains = $deepPlans; churn_units_sample = $units; churn_units = $ChurnUnits } | ConvertTo-Json -Depth 8
  return
}

# ---------------------------------------------------------------------------- real run
$result = [ordered]@{ started_utc = (Get-Date).ToUniversalTime().ToString('o'); pid = $PID; storylines = @(); deep_chains = @(); churn = $null; errors = @() }
function Save-Result { $result | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 -LiteralPath $ResultPath }
try {
  New-Item -ItemType Directory -Force $WorkDir | Out-Null
  Start-Sleep -Milliseconds ([int]$plan.storylines.between_storylines_ms)   # apart from the scripted phases before us

  # ---- S: storylines ----
  $stories = New-Object System.Collections.ArrayList
  foreach ($sp in $storyPlans) {
    foreach ($nd in $sp.nodes) { if ($nd.script_path) { Set-Content -LiteralPath $nd.script_path -Value $nd.script -Encoding ASCII -NoNewline } }
    $t0 = (Get-Date).ToUniversalTime()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $sp.root_exe; $psi.Arguments = $sp.root_args; $psi.UseShellExecute = $false
    $p = [Diagnostics.Process]::Start($psi)
    $done = $p.WaitForExit(180000)
    if (-not $done) { try { $p.Kill() } catch { } }
    [void]$stories.Add([ordered]@{ marker = $sp.marker; root_pid = $p.Id; start_utc = $t0.ToString('o')
        end_utc = (Get-Date).ToUniversalTime().ToString('o'); finished = $done; exit_code = $(if ($done) { $p.ExitCode } else { $null })
        nodes = @($sp.nodes | ForEach-Object { [ordered]@{ id = $_.id; parent = $_.parent; rule = $_.rule; exe = $_.exe } }) })
    $p.Dispose()
    Start-Sleep -Milliseconds ([int]$plan.storylines.between_storylines_ms)
  }
  $result.storylines = @($stories)
  Save-Result

  # ---- K: deep chains ----
  $deep = New-Object System.Collections.ArrayList
  foreach ($dc in $deepPlans) {
    $t0 = (Get-Date).ToUniversalTime()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $dc.exe; $psi.Arguments = $dc.args; $psi.UseShellExecute = $false
    $p = [Diagnostics.Process]::Start($psi)
    $done = $p.WaitForExit([int]$plan.deep_chains.timeout_ms)
    if (-not $done) { try { $p.Kill() } catch { } }
    [void]$deep.Add([ordered]@{ marker = $dc.marker; depth = $dc.depth; root_pid = $p.Id; start_utc = $t0.ToString('o')
        end_utc = (Get-Date).ToUniversalTime().ToString('o'); finished = $done; exit_code = $(if ($done) { $p.ExitCode } else { $null }) })
    $p.Dispose()
    Start-Sleep -Milliseconds ([int]$plan.deep_chains.between_ms)
  }
  $result.deep_chains = @($deep)
  Save-Result

  # ---- G: churn ----
  # Renamed copies, each with its language resource (a renamed binary looks for <name>.mui next to itself).
  foreach ($pair in @(@('cmd.exe', 'c'), @('whoami.exe', 'w'))) {
    $src = Resolve-Exe ('System32\' + $pair[0])
    for ($c = 1; $c -le $copies; $c++) {
      $name = 'fblab-g-{0}{1:d2}.exe' -f $pair[1], $c
      Copy-Item -LiteralPath $src -Destination (Join-Path $WorkDir $name) -Force
      Get-ChildItem -LiteralPath (Resolve-Exe 'System32') -Directory -Filter '*-*' -ErrorAction SilentlyContinue | ForEach-Object {
        $mui = Join-Path $_.FullName ($pair[0] + '.mui')
        if (Test-Path -LiteralPath $mui) {
          $dst = Join-Path $WorkDir $_.Name
          New-Item -ItemType Directory -Force $dst | Out-Null
          Copy-Item -LiteralPath $mui -Destination (Join-Path $dst ($name + '.mui')) -Force
        }
      }
    }
  }
  $gap = [int]$plan.churn.min_image_gap_ms
  $timeout = [int]$plan.churn.unit_timeout_ms
  $last = @{}            # image -> stopwatch ms of its latest start
  $seen = New-Object 'System.Collections.Generic.HashSet[int]'
  $byDepth = @{}
  $cursor = @{ cmd = 0; who = 0 }
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $units = 0; $procs = 0; $failed = 0; $minGap = [int]::MaxValue
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.UseShellExecute = $false
  for ($i = 0; $i -lt $ChurnUnits -and $clock.Elapsed.TotalSeconds -lt $ChurnMaxSeconds; $i++) {
    $u = Get-ChurnUnit $i $copies $cycle $cursor
    $wait = 0
    foreach ($img in $u.images) { if ($last.ContainsKey($img)) { $wait = [Math]::Max($wait, $gap - ($clock.ElapsedMilliseconds - $last[$img])) } }
    if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]$wait + 1) }
    $now = $clock.ElapsedMilliseconds
    foreach ($img in $u.images) { if ($last.ContainsKey($img)) { $minGap = [Math]::Min($minGap, $now - $last[$img]) }; $last[$img] = $now }
    $psi.FileName = $u.exe; $psi.Arguments = $u.args
    try { $p = [Diagnostics.Process]::Start($psi) } catch { $failed++; continue }
    [void]$seen.Add($p.Id); $units++; $procs += $u.depth
    $byDepth["$($u.depth)"] = 1 + [int]$byDepth["$($u.depth)"]
    if (-not $p.WaitForExit($timeout)) { try { $p.Kill() } catch { }; $failed++ }
    elseif ($p.ExitCode -ne 0) { $failed++ }
    $p.Dispose()
  }
  $result.churn = [ordered]@{ requested_units = $ChurnUnits; max_seconds = $ChurnMaxSeconds; units = $units
    processes = $procs; units_by_depth = $byDepth; failed = $failed; seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
    distinct_top_pids = $seen.Count; reused_top_pids = $units - $seen.Count; copies = $copies
    min_image_gap_ms = $gap; min_observed_same_image_gap_ms = $(if ($minGap -eq [int]::MaxValue) { $null } else { $minGap })
    image_prefix = 'fblab-g-' }
}
catch {
  $result.errors += $_.Exception.Message
}
$result.ended_utc = (Get-Date).ToUniversalTime().ToString('o')
Save-Result
