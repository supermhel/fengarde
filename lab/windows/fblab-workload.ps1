# FENGARDE lab capture WORKLOAD: the gradable part of an RD1 capture (storylines S, then PID churn G).
# Started as a FRESH powershell.exe by fblab-common.ps1 (sandbox-capture.ps1 or run-lab.ps1) only after Fluent Bit is
# reading and the 60 s cold-host guard has passed. That is the point of running it as its own process: its own start
# (4688 + Sysmon 1) is in the captured stream, so every process below it has a parent whose start the grader can see.
# In the 2026-12-10 capture the churn parent was the capture script itself, started before reading began, so 3495 of
# 4060 children could not be graded, and 20 of the 22 that could fell inside the guard.
#
#   S  storylines: attack-shaped process trees from fblab-plan.json, one per marker FBLAB-S1..S<n>. The plan has several
#      attacks (one template each) and says which one each marker runs. Most processes in a tree match a ws4 process
#      rule, so a parent and its child are both alerted (a gradable process_tree link). The acts are harmless or undone
#      at once: a disabled account without a password (deleted), tasks and services that are created and deleted, log
#      clears and shadow deletes that name nothing that exists, an "-ma lsass" that is only text in an echo, a copy of
#      cmd.exe named winword.exe in the work folder (removed), and certutil asked for a URL on a closed loopback port,
#      so with no network adapter or proxy no packet leaves the machine (a configured proxy could be contacted: not
#      verified). Nothing is downloaded and nothing is dumped.
#   X  swap shapes: a holder powershell.exe that outlives the capture, and under it per shape FBLAB-X<n> one unalerted
#      parent whose only child (a leaf) starts child_delay_ms later: what the real-record swap control picks.
#   K  deep chains: an encoded powershell.exe, cmd.exe nested below it, a wevtutil.exe cl leaf (default 12 levels in
#      all, alerted only at both ends): what the real-record ancestor_chain control (c) needs.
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
  [switch]$PlanOnly,
  [switch]$ConfirmLabRun          # set by fblab-common.ps1 only: a real run changes the machine (accounts, tasks, services)
)
$ErrorActionPreference = 'Stop'
if (-not $PlanOnly -and -not $ConfirmLabRun) {
  throw 'Refusing to run: fblab-workload.ps1 creates accounts, scheduled tasks and services. It is started by sandbox-capture.ps1 or run-lab.ps1 (-ConfirmLabMachine); use -PlanOnly to print the plan.'
}
if ($Storylines -lt 0 -or $Storylines -gt 20) { throw "-Storylines must be 0 to 20 (-Undo cleans FBLAB-S1..S20), got $Storylines" }
if (-not $WindowsDir) { $WindowsDir = 'C:\Windows' }   # -PlanOnly off Windows (the kit test on a Linux runner)

$plan = Get-Content -LiteralPath $PlanPath -Raw | ConvertFrom-Json
$runs = @($plan.storylines.runs)
if ($Storylines -le 0) { $Storylines = $runs.Count }
if ($ChurnUnits -le 0) { $ChurnUnits = [int]$plan.churn.units }
if ($ChurnMaxSeconds -le 0) { $ChurnMaxSeconds = [int]$plan.churn.max_seconds }
$sep = '\'

function Resolve-Exe([string]$rel) {
  if ($rel.StartsWith('@WORK@')) { return $rel.Replace('@WORK@', $WorkDir) }
  $WindowsDir.TrimEnd('\', '/') + $sep + $rel
}
$appDir = $WorkDir + $sep + 'FBLAB-app'   # the only folder a copy_of node may name

# A copy of a Windows program under another name, with its language resource (a renamed binary looks for <name>.mui
# next to itself).
function Copy-Program([string]$exeName, [string]$dir, [string]$name) {
  New-Item -ItemType Directory -Force $dir | Out-Null
  Copy-Item -LiteralPath (Resolve-Exe ('System32\' + $exeName)) -Destination (Join-Path $dir $name) -Force
  Get-ChildItem -LiteralPath (Resolve-Exe 'System32') -Directory -Filter '*-*' -ErrorAction SilentlyContinue | ForEach-Object {
    $mui = Join-Path $_.FullName ($exeName + '.mui')
    if (Test-Path -LiteralPath $mui) {
      $dst = Join-Path $dir $_.Name
      New-Item -ItemType Directory -Force $dst | Out-Null
      Copy-Item -LiteralPath $mui -Destination (Join-Path $dst ($name + '.mui')) -Force
    }
  }
}

# A step that ran out of time: stop its whole process tree, by the id of the root this script started, not only the root.
function Stop-Tree($proc) {
  try { & "$env:windir\System32\taskkill.exe" /T /F /PID $proc.Id 2>&1 | Out-Null } catch { }
  try { if (-not $proc.HasExited) { $proc.Kill() } } catch { }
}

function Expand-Text([string]$s, [int]$n) {
  $s.Replace('@MARKER@', "FBLAB-S$n").Replace('@USER@', "fblabs$n").Replace('@WORK@', $WorkDir)
}

# The command line a node runs, children included. A ps node's -EncodedCommand payload only runs its own script file
# (written next to the work files): nesting whole payloads would grow ~2.7x per level and pass cmd.exe's 8191-character
# limit. The script starts one child per line, each through the stop-parsing token so its arguments reach the program
# exactly as written, with a pause of gap_ms between children so no image restarts on a reused pid within the pairing
# window. A cmd node chains its one child with &.
function Get-NodeLine($node, [int]$n, $byParent) {
  $exe = Resolve-Exe $node.exe
  $kids = @($byParent[$node.id] | Where-Object { $_.kind -ne 'implicit' })
  switch ($node.kind) {
    'ps' {
      $lines = New-Object System.Collections.ArrayList
      [void]$lines.Add("`$ErrorActionPreference = 'Continue'")
      $first = $true
      foreach ($k in $kids) {
        if (-not $first) { [void]$lines.Add("Start-Sleep -Milliseconds $([int]$plan.storylines.gap_ms)") }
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
  $attack = [string]$runs[($n - 1) % $runs.Count]
  $template = @($plan.storylines.attacks.$attack.template)
  if (-not $template.Count) { throw "plan: run FBLAB-S$n names no attack template: '$attack'" }
  $byParent = @{}
  foreach ($node in $template) {
    $p = if ($null -eq $node.parent) { '' } else { [string]$node.parent }
    if (-not $byParent.ContainsKey($p)) { $byParent[$p] = New-Object System.Collections.ArrayList }
    [void]$byParent[$p].Add($node)
  }
  $nodes = New-Object System.Collections.ArrayList
  foreach ($node in $template) {
    $l = Get-NodeLine $node $n $byParent
    [void]$nodes.Add([ordered]@{ id = $node.id; parent = $node.parent; kind = $node.kind; rule = $node.rule
        exe = $l.exe; args = $l.args; copy_of = $node.copy_of; script_path = $l.script_path; script = $l.script })
  }
  $root = $template | Where-Object { $null -eq $_.parent } | Select-Object -First 1
  $rl = Get-NodeLine $root $n $byParent
  [ordered]@{ marker = "FBLAB-S$n"; attack = $attack; root_exe = $rl.exe; root_args = $rl.args; nodes = $nodes }
}

$psExe = Resolve-Exe 'System32\WindowsPowerShell\v1.0\powershell.exe'

# Deep chain k: powershell.exe -EncodedCommand (runs its script) -> cmd.exe /d /c cmd.exe ... /d /c wevtutil.exe cl
# FBLAB-K<k>-nolog. depth processes in all: the encoded root and the wevtutil leaf raise a rule, the depth-2 cmd.exe
# between them none (every cmd.exe line holds the rest of the chain, but both rules also need their own image).
function Get-DeepChain([int]$k) {
  $depth = [int]$plan.deep_chains.depth
  $cmd = Resolve-Exe 'System32\cmd.exe'
  $tail = @()
  for ($d = 2; $d -lt $depth - 1; $d++) { $tail += @('/d', '/c', $cmd) }
  $tail += @('/d', '/c', (Resolve-Exe 'System32\wevtutil.exe'), 'cl', "FBLAB-K$k-nolog")
  $path = '{0}{1}FBLAB-K{2}.ps1' -f $WorkDir, $sep, $k
  $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("& '$path'"))
  [ordered]@{ marker = "FBLAB-K$k"; depth = $depth; exe = $psExe; args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $b64"
    script_path = $path; script = ("`$ErrorActionPreference = 'Continue'`r`n& " + $cmd + ' --% ' + ($tail -join ' ') + "`r`n") }
}

# Swap shapes: the holder script starts each parent (an unalerted powershell.exe -Command that waits child_delay_ms,
# then runs whoami.exe), writes the done file, then waits for the stop file the capture writes once Fluent Bit has
# stopped, so the holder's exit is not in the capture.
function Get-SwapPlan() {
  $holder = '{0}{1}FBLAB-X-holder.ps1' -f $WorkDir, $sep
  $done = '{0}{1}FBLAB-X-done' -f $WorkDir, $sep
  $stop = '{0}{1}FBLAB-X-stop' -f $WorkDir, $sep
  $who = Resolve-Exe 'System32\whoami.exe'
  $parents = @()
  $lines = New-Object System.Collections.ArrayList
  [void]$lines.Add("`$ErrorActionPreference = 'Continue'")
  for ($k = 1; $k -le [int]$plan.swap_shapes.count; $k++) {
    $a = "-NoProfile -NonInteractive -Command `$null='FBLAB-X$k'; Start-Sleep -Milliseconds $([int]$plan.swap_shapes.child_delay_ms); & $who"
    $parents += [ordered]@{ marker = "FBLAB-X$k"; exe = $psExe; args = $a }
    if ($k -gt 1) { [void]$lines.Add("Start-Sleep -Milliseconds $([int]$plan.swap_shapes.between_ms)") }
    [void]$lines.Add('& ' + $psExe + ' --% ' + $a)
  }
  [void]$lines.Add("Set-Content -LiteralPath '$done' -Value done")
  [void]$lines.Add("`$t = [Diagnostics.Stopwatch]::StartNew(); while (-not (Test-Path -LiteralPath '$stop') -and `$t.Elapsed.TotalSeconds -lt $([int]$plan.swap_shapes.holder_max_seconds)) { Start-Sleep 2 }")
  [ordered]@{ holder_path = $holder; done_path = $done; stop_path = $stop; exe = $psExe
    args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $holder"; parents = $parents; script = (($lines -join "`r`n") + "`r`n") }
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
$swapPlan = $null
if ([int]$plan.swap_shapes.count -gt 0) { $swapPlan = Get-SwapPlan }
$deepPlans = @()
if ([int]$plan.deep_chains.count -gt 0) { $deepPlans = @(1..([int]$plan.deep_chains.count) | ForEach-Object { Get-DeepChain $_ }) }
$copies = [int]$plan.churn.copies
$cycle = @($plan.churn.depth_cycle)

if ($PlanOnly) {
  $cursor = @{ cmd = 0; who = 0 }
  $units = @(0..([Math]::Min($ChurnUnits, 3 * $copies) - 1) | ForEach-Object { Get-ChurnUnit $_ $copies $cycle $cursor })
  [ordered]@{ schema = 'fengarde.rd1-kit-planonly/1'; windows_dir = $WindowsDir; work_dir = $WorkDir
    storylines = $storyPlans; swap = $swapPlan; deep_chains = $deepPlans; churn_units_sample = $units; churn_units = $ChurnUnits } | ConvertTo-Json -Depth 8
  return
}

# ---------------------------------------------------------------------------- real run
$result = [ordered]@{ started_utc = (Get-Date).ToUniversalTime().ToString('o'); pid = $PID; storylines = @(); swap_shapes = @(); deep_chains = @(); churn = $null; errors = @() }
function Save-Result { $result | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 -LiteralPath $ResultPath }
try {
  New-Item -ItemType Directory -Force $WorkDir | Out-Null
  Start-Sleep -Milliseconds ([int]$plan.storylines.between_storylines_ms)   # apart from the scripted phases before us

  # ---- S: storylines ----
  $stories = New-Object System.Collections.ArrayList
  foreach ($sp in $storyPlans) {
    foreach ($nd in $sp.nodes) { if ($nd.copy_of) { Copy-Program (Split-Path -Leaf $nd.copy_of) $appDir (Split-Path -Leaf $nd.exe) } }
    foreach ($nd in $sp.nodes) { if ($nd.script_path) { Set-Content -LiteralPath $nd.script_path -Value $nd.script -Encoding ASCII -NoNewline } }
    $t0 = (Get-Date).ToUniversalTime()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $sp.root_exe; $psi.Arguments = $sp.root_args; $psi.UseShellExecute = $false
    $p = [Diagnostics.Process]::Start($psi)
    $done = $p.WaitForExit(180000)
    if (-not $done) { Stop-Tree $p }
    [void]$stories.Add([ordered]@{ marker = $sp.marker; attack = $sp.attack; root_pid = $p.Id; start_utc = $t0.ToString('o')
        end_utc = (Get-Date).ToUniversalTime().ToString('o'); finished = $done; exit_code = $(if ($done) { $p.ExitCode } else { $null })
        nodes = @($sp.nodes | ForEach-Object { [ordered]@{ id = $_.id; parent = $_.parent; rule = $_.rule; exe = $_.exe } }) })
    $p.Dispose()
    Start-Sleep -Milliseconds ([int]$plan.storylines.between_storylines_ms)
  }
  $result.storylines = @($stories)
  Save-Result

  # ---- X: swap shapes (the holder keeps running; the workload waits only for its done file) ----
  if ($swapPlan) {
    Remove-Item -LiteralPath $swapPlan.done_path, $swapPlan.stop_path -ErrorAction SilentlyContinue
    Set-Content -LiteralPath $swapPlan.holder_path -Value $swapPlan.script -Encoding ASCII -NoNewline
    $t0 = (Get-Date).ToUniversalTime()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $swapPlan.exe; $psi.Arguments = $swapPlan.args; $psi.UseShellExecute = $false
    $h = [Diagnostics.Process]::Start($psi)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $swapPlan.done_path) -and -not $h.HasExited -and $clock.Elapsed.TotalSeconds -lt 120) { Start-Sleep -Milliseconds 500 }
    $ok = Test-Path -LiteralPath $swapPlan.done_path
    $result.swap_shapes = @($swapPlan.parents | ForEach-Object { [ordered]@{ marker = $_.marker; holder_pid = $h.Id; start_utc = $t0.ToString('o')
          end_utc = (Get-Date).ToUniversalTime().ToString('o'); finished = $ok; holder_running = (-not $h.HasExited) } })
    $h.Dispose()
    Start-Sleep -Milliseconds ([int]$plan.swap_shapes.between_ms)
    Save-Result
  }

  # ---- K: deep chains ----
  $deep = New-Object System.Collections.ArrayList
  foreach ($dc in $deepPlans) {
    Set-Content -LiteralPath $dc.script_path -Value $dc.script -Encoding ASCII -NoNewline
    $t0 = (Get-Date).ToUniversalTime()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $dc.exe; $psi.Arguments = $dc.args; $psi.UseShellExecute = $false
    $p = [Diagnostics.Process]::Start($psi)
    $done = $p.WaitForExit([int]$plan.deep_chains.timeout_ms)
    if (-not $done) { Stop-Tree $p }
    [void]$deep.Add([ordered]@{ marker = $dc.marker; depth = $dc.depth; root_pid = $p.Id; start_utc = $t0.ToString('o')
        end_utc = (Get-Date).ToUniversalTime().ToString('o'); finished = $done; exit_code = $(if ($done) { $p.ExitCode } else { $null }) })
    $p.Dispose()
    Start-Sleep -Milliseconds ([int]$plan.deep_chains.between_ms)
  }
  $result.deep_chains = @($deep)
  Save-Result

  # ---- G: churn ----
  # Renamed copies, each with its language resource.
  foreach ($pair in @(@('cmd.exe', 'c'), @('whoami.exe', 'w'))) {
    for ($c = 1; $c -le $copies; $c++) { Copy-Program $pair[0] $WorkDir ('fblab-g-{0}{1:d2}.exe' -f $pair[1], $c) }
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
    if (-not $p.WaitForExit($timeout)) { Stop-Tree $p; $failed++ }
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
finally {
  Remove-Item -LiteralPath $appDir -Recurse -Force -ErrorAction SilentlyContinue
}
$result.ended_utc = (Get-Date).ToUniversalTime().ToString('o')
Save-Result
