# Stop-Tree, shared by fblab-workload.ps1 (a step that ran out of time) and fblab-common.ps1 (a workload that did).
# Dot-source it; it only defines the function.
#
# Windows reuses process ids, so a parent id alone can name a process that has nothing to do with this root (what
# taskkill /T follows). A process is a descendant only if it was created no earlier than its parent, and, when that
# parent has already been stopped here, no later than that moment. The tree is read again until none is left or the
# limit is reached.
function Stop-Tree($proc, [int]$limitSeconds = 10) {
  try {
    $rootId = [int]$proc.Id
    $born = @{ $rootId = $proc.StartTime.AddMilliseconds(-1) }   # CIM times are cut to microseconds
    $stopped = @{}
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
      $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, CreationDate)
      do {
        $grew = $false
        foreach ($p in $all) {
          $id = [int]$p.ProcessId; $up = [int]$p.ParentProcessId
          if ($born.ContainsKey($id) -or -not $born.ContainsKey($up) -or $null -eq $p.CreationDate) { continue }
          if ($p.CreationDate -lt $born[$up] -or ($stopped.ContainsKey($up) -and $p.CreationDate -gt $stopped[$up])) { continue }
          $born[$id] = $p.CreationDate; $grew = $true
        }
      } while ($grew)
      $alive = @($all | Where-Object { $born.ContainsKey([int]$_.ProcessId) -and $null -ne $_.CreationDate -and
          [Math]::Abs(($_.CreationDate - $born[[int]$_.ProcessId]).TotalMilliseconds) -le 1 })
      foreach ($p in $alive) {
        Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction SilentlyContinue
        $stopped[[int]$p.ProcessId] = Get-Date
      }
      if ($alive.Count) { Start-Sleep -Milliseconds 200 }
    } while ($alive.Count -and $clock.Elapsed.TotalSeconds -lt $limitSeconds)
  } catch { }
  try { if (-not $proc.HasExited) { $proc.Kill() } } catch { }
}
