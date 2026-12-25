# Windows lab capture (Security, System and Sysmon via Fluent Bit)

Scripts to capture **real** Windows Security, System and Sysmon records for
FENGARDE's parsers and the RD1 / ADR-012 lineage evaluation
(`eval/real/rd1_capture_grade.py`). Output is a local folder only; nothing leaves
the machine.

Two ways to run the same capture (both use `fblab-common.ps1`,
`fblab-workload.ps1` and `fblab-plan.json` from this folder):

- **[`sandbox/`](sandbox/README.md)**: inside a disposable Windows Sandbox, from one
  double-click. Nothing is installed on your machine and its audit policy is untouched.
- **`run-lab.ps1`** (this page): on a dedicated lab VM or a second machine.

**Run `run-lab.ps1` on a dedicated lab machine, never on a working one.** A capture
records everything the machine does while it runs: command lines, user names,
host names and LAN addresses. The owner decided on 2026-12-01 that captures
from a personal machine are measured locally only and never published; public
fixtures come from a clean lab VM. The script refuses to capture without
`-ConfirmLabMachine`.

## Status (honest)

The kit was redesigned on 2026-12-15 so that a capture yields **gradable** links
(see "Why the kit is shaped this way"). The redesigned kit ran three times in Windows
Sandbox on 2026-12-25: the first run was incomplete, the second and the third (without
exit records) complete
([report](../../docs/reports/windows-recording-2026-12-25.md)). It has not run on a
VM or a second machine. CI checks it on simulated captures only
(`test_capture_kit.py`, below).

## Why the kit is shaped this way

RD1's first real capture (2026-12-10) graded `insufficient_n`. 3495 of its 4060 child
processes descended from the capture script's own `powershell.exe`, which started
before Fluent Bit read anything, so their parent start record was never in the
stream. 20 of the 22 gradable children fell inside the tracker's 60 s cold-host
guard. The redesigned capture:

1. **Warm-up past the guard.** After Fluent Bit starts, the script writes a marker
   process (`FBLAB-W01`), waits until it shows in both the Security and the Sysmon
   channel, then waits `warmup_seconds` (75 s; never below 65 s) before anything
   that should be graded starts.
2. **A fresh workload parent.** All graded processes descend from a new
   `powershell.exe` (`fblab-workload.ps1`) started after the warm-up, so its own
   4688 is in the stream.
3. **Attack-like storylines** (8 runs of 4 attacks, `FBLAB-S1` to `S8`). The plan
   names the attack of each marker, and all runs of one attack count as ONE storyline
   for the causal gate (ADR-012):

   | Attack | What the tree does | Runs | Links per run | Parents |
   |---|---|---|---|---|
   | takeover | `cmd.exe` → encoded `powershell.exe` → `schtasks /create`, `net user /add` (→ `net1.exe`), nested shells → `wevtutil cl`, `vssadmin delete shadows`, `sc create`, a `-ma lsass` string, `Clear-EventLog` | 2 | 10 | 5 |
   | document | a copy of `cmd.exe` named `winword.exe` → encoded `powershell.exe`, which fans out into download shells running `certutil -urlcache` | 2 | 10 | 4 |
   | destruction | `certutil` fetches a tool, then four encoded shells in a chain delete shadow copies and clear logs | 2 | 11 | 4 |
   | persistence | one encoded shell per mechanism: `schtasks /create`, `sc create`, and both | 2 | 10 | 4 |

   A link is a parent/child pair where both ends raise a FENGARDE rule. With the 36
   links of the planned network capture that is 118 links and 5 storylines, the largest
   37.5 % at most even with any one Windows attack lost. Each tree has at least 4
   different parents, because the gate's `key_shuffle` control permutes keys inside one
   marker: where many children share one parent, most permutations change nothing.
   `destruction` differs from `takeover` in purpose and shape, and raises the
   `certutil` download rule, which `takeover` does not.

   Everything is local and harmless. Tasks, user and services are deleted again. The
   event log and shadow copy names do not exist, so `wevtutil` and `vssadmin` fail on
   purpose. `certutil` asks `http://127.0.0.1:1/`, a closed port on the machine itself,
   so with no network adapter or proxy, nothing leaves it. Nothing is downloaded. No Office is installed: the
   "document host" is the copy of `cmd.exe` in `work\FBLAB-app`, removed after the
   storylines and by `-Undo`.
4. **Swap shapes** (2), for the real-record swap control, shaped the way the twin's
   `pick_swap_pairs` picks its pair: a holder `powershell.exe` that keeps running
   until Fluent Bit has stopped (so its exit is not in the capture), and under it,
   per shape `FBLAB-X<n>`, an unalerted `powershell.exe` whose only child, `whoami.exe`
   (an unalerted leaf), starts 2.5 s after it.
5. **Deep chains** (3), for the real-record `ancestor_chain` control (c): an encoded
   `powershell.exe`, 10 nested `cmd.exe` and a `wevtutil.exe cl FBLAB-K<n>-nolog`
   leaf, 12 levels alerted at both ends and nowhere between (both rules are tied to
   their image, so the `cmd.exe` levels raise none).
6. **Nested churn under the workload**: 600 units of a `cmd.exe` chain 1, 2 or 3
   deep, run from 12 renamed copies of `cmd.exe` and `whoami.exe`
   (`fblab-g-c<nn>.exe`, `fblab-g-w<nn>.exe`) so one image name is never restarted
   within 3.2 s. That keeps each 4688 paired with exactly one Sysmon 1 (the grader
   pairs on process id and image within about 2 s). It does **not** stop Windows from
   handing a process id to a different image within the same second; the tracker
   reads a start with the same process id and whole-second time as one it already
   holds as a redelivery, whatever the image. The 2026-12-10 capture had no such
   reuse; a real run will show whether the kit's churn does.
7. **A host without 4689.** `-NoExitAudit` turns Process Termination auditing
   **off** for the capture, so the host grades as `lifetime_untracked`. The
   reconstructed gate needs both cells (`lifetime_tracked`, `lifetime_untracked`),
   each from 2 or more machines.

The capture ends with `DONE.txt` only if its own checks pass, among them: the
workload's 4688 is in the records and started at least 65 s after the first
Security record; every planned storyline node has its Sysmon 1 and Security 4688
under the storyline root; each swap shape's parent has exactly one leaf child
started at least 2 s later and the holder has no exit record; every deep chain
level is in both channels; the churn reached at least 300 units and each churn
process has its start (and, with exit audit, exit) records; under `-NoExitAudit`
no 4689 was captured. Otherwise it writes `INCOMPLETE.txt` with the reason.

## Owner run steps

The gate counts **machines**, not runs: several sandbox runs on one PC are one
machine. You need four captures, two per machine:

| Capture | Where | Command | Grade label |
|---|---|---|---|
| 1 | this PC, Windows Sandbox | `sandbox\start-capture.cmd` (or `New-SandboxCapture.ps1`) | `machine-1` |
| 2 | this PC, Windows Sandbox | `New-SandboxCapture.ps1 -NoExitAudit` | `machine-1` |
| 3 | a lab VM or second machine | `run-lab.ps1 -ConfirmLabMachine ...` | `machine-2` |
| 4 | the same VM | `run-lab.ps1 -ConfirmLabMachine -NoExitAudit ...` | `machine-2` |

Each run takes about 15 to 20 minutes, estimated (75 s warm-up, the scripted phases, 8
storylines, up to 200 s of churn, then the wait for Fluent Bit to catch up).

On the lab VM, from an **elevated** Windows PowerShell in this folder, with Sysmon
and Fluent Bit downloaded from the vendors:

```powershell
powershell -ExecutionPolicy Bypass -File .\run-lab.ps1 -ConfirmLabMachine -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe -FluentBitExe C:\fb-lab\fluent-bit\bin\fluent-bit.exe
powershell -ExecutionPolicy Bypass -File .\run-lab.ps1 -ConfirmLabMachine -NoExitAudit -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe -FluentBitExe C:\fb-lab\fluent-bit\bin\fluent-bit.exe
powershell -ExecutionPolicy Bypass -File .\run-lab.ps1 -Undo -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe
```

Each capture lands in a new `C:\fb-lab\captures\run-<time>\` folder. Copy the four
folders to the dev machine (outside the repo) and grade them together:

```powershell
python eval/real/rd1_capture_grade.py --capture <sandbox-run>=machine-1 --capture <sandbox-noexit-run>=machine-1 --capture <vm-run>=machine-2 --capture <vm-noexit-run>=machine-2 --out <outside-the-repo>\rd1-grade.json
```

That command grades every capture as one storyline. `eval/real/storyline_gate.py`
splits a capture by its `FBLAB-S<n>` markers and runs the causal gate per attack;
it can add a network capture as the second basis. For that gate only the first
complete capture of each basis counts, and nothing is pooled with it: hand the tool
every attempt, the failed ones too. Captures made
before 2026-12-23 do not count (owner decision 2026-12-23). The network capture was made
on 2026-12-24 ([report](../../docs/reports/network-recording-2026-12.md)).

Optional parameters (default 0 = the plan's value): `-WarmupSeconds`,
`-Storylines`, `-ChurnUnits`, `-ChurnMaxSeconds`. A warm-up below 65 s is refused.
If Defender or another endpoint tool blocks the renamed `cmd.exe` copies or kills
a storyline step, the run ends with `INCOMPLETE.txt` naming it; on a lab VM, add an
exclusion for `C:\fb-lab` and run again. Defender may treat the `certutil` or
`vssadmin` command lines as hostile; that has not been tried on a real host.

## What `run-lab.ps1` changes

- Installs Sysmon with `sysmon-lab.xml` (or updates its config if Sysmon is
  already installed): EventIDs 1, 3 and 5 for everything, EventID 11 only for
  paths containing `fb-lab`. Lab only, not a production config.
- Enables the Logon, User Account Management, Security Group Management and
  Process Creation audit subcategories (by GUID, because their names are
  localized) and command-line logging for 4688. Process Termination is turned
  on, or explicitly off with `-NoExitAudit`.
- Raises the Security and Sysmon log sizes to 256 MB.
- Plays the scripted phases A to F of the sandbox capture (see
  [`sandbox/README.md`](sandbox/README.md)) with a local user `fblabuser` and a
  random password, then the workload above.
- Runs Fluent Bit with `fb-lab.conf` (channels Security, System and Sysmon).

## What `-Undo` restores

On the first run the script records the machine's prior state in
`C:\fb-lab\lab-state.json`: whether Sysmon was installed, the previous value of
`ProcessCreationIncludeCmdLine_Enabled` and the previous log sizes, plus a full
audit-policy backup (`auditpol /backup`). `-Undo` restores the audit policy from
that backup, restores or removes the registry value, restores the log sizes,
uninstalls Sysmon only if the script installed it, and deletes what a run may have
left: `fblabuser`, `fblabs1` to `fblabs20`, the `FBLAB-S<n>-task` and `FBLAB-F04`
scheduled tasks (also `-task2`, `-task3`, `-task4`), the `FBLAB-S<n>-svc` services (also
`-svc2`, `-svc3`), the `work\FBLAB-app` folder and a swap-shape holder still running.
`-Storylines` is limited to 20 so that list covers every run. A log that was larger
than 256 MB is never shrunk. If `auditpol /backup` fails on the first run, the
script stops before it changes anything. Capture folders in `C:\fb-lab`
are left in place.

## Checking the kit without Windows Sandbox

```powershell
python lab/windows/test_capture_kit.py
```

It runs in the fast gate tier. It parses every kit script with PowerShell, checks
that `fblab-workload.ps1 -PlanOnly` plans exactly what the Python model expects,
builds simulated captures from the plan (Fluent Bit lines for 4688, 4689, Sysmon 1
and 5) and grades them with the real grader: both reconstructed cells reach
n >= 300 from 2 machines with no cold-host children; the per-storyline causal
grade per attack clears the n, storyline and share bars, leaving only the second basis; every
planned storyline node raises its planned rule, the deep chains raise one at each
end only and the swap shapes none; after the guard the capture holds a 12-level
chain alerted only at its ends, children with two alerted ancestors, and the swap
pairs the twin's picker would take. It compares every script the workload writes
with the model's. It also runs the kit's own `DONE`/`INCOMPLETE` checks on good and
broken captures (short chain, swap child too soon, holder exiting, missing churn
records, 4689 present or missing), and shows that the 2026-12-10 design and a 10 s
warm-up both fail.

What the simulation cannot show: Windows' own pid allocation (the simulation never
reuses a process id within a second, by construction), timing under load,
Defender, or whether a step behaves as planned on a real host. The real-record
controls that will use these shapes are not written yet (a separate work item).

## Before sharing a capture

The throwaway `fblabuser` password appears in the captured command lines; the
script replaces it with `REDACTED-LAB-PASSWORD` in the copy it writes out.
Everything else identifying (computer name, account names, SIDs, LAN addresses) is
still there. **Never commit a capture.** Scrub `records.ndjson` with
`tools/scrub_capture.py` (see
[`sandbox/README.md`](sandbox/README.md#before-anything-is-committed)); any record
entering the repository is scrubbed with it and reviewed by the owner first: the
scrubber lists every word it does not know, and even an empty list is not proof that
nothing is left. The owner's rule that a personal machine's
captures are never published still holds.
