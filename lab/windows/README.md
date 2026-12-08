# Windows lab capture (Security, System and Sysmon via Fluent Bit)

Scripts to capture **real** Windows Security, System and Sysmon records for
FENGARDE's parsers and the ADR-012 causal-key evaluation. Output is a local file
only; nothing leaves the machine.

**Alternative, not yet run: [`sandbox/`](sandbox/README.md)** runs the same capture
inside a disposable Windows Sandbox from one double-click (nothing is installed in
your system and its audit policy is untouched; needs the one-time Windows Sandbox
feature and no data from your machine goes in). The rest of this page is the manual
path for a lab VM, which has been run.

**Run this on a dedicated lab VM, never on a working machine.** A capture
records everything the machine does while it runs: command lines, user names,
host names and LAN addresses. The owner decided on 2026-12-01 that captures
from a personal machine are measured locally only and never published; public
fixtures come from a clean lab VM.

## What the script changes

- Installs Sysmon with `sysmon-lab.xml`: EventIDs 1, 3 and 5 for everything,
  EventID 11 only for paths containing `fb-lab`. Lab only, not a production config.
- Enables the Logon, Process Creation and Process Termination audit
  subcategories (addressed by GUID, because their names are localized) and
  command-line logging for 4688.
- Creates a local user `fblabuser` with a random password, then generates two
  failed logons (4625), one successful logon (4624), a process start
  (4688 + Sysmon 1) with its exit (4689 + Sysmon 5), a network connection
  (Sysmon 3) and a file write (Sysmon 11).
- Runs Fluent Bit with `fb-lab.conf` (channels Security, System and Sysmon),
  writing `C:\fb-lab\out\records.ndjson`.

## What `-Undo` restores

On the first run the script records the machine's prior state in `C:\fb-lab`:
a full audit-policy backup (`auditpol /backup`), the previous value of
`ProcessCreationIncludeCmdLine_Enabled`, and whether Sysmon was already
installed. `-Undo` restores the audit policy from that backup, restores or
removes the registry value, deletes `fblabuser`, and uninstalls Sysmon only if
the script installed it. If Sysmon was there before, it stays installed with
the lab config and you re-apply your own. Output files in `C:\fb-lab` are left
in place.

## Before sharing a capture

The throwaway `fblabuser` password appears in the captured 4688 and Sysmon 1
command lines (the script logs on with it). It is random per run and the user
is deleted by `-Undo`, but scrub it, and everything else identifying, before a
record leaves the machine. Any record entering the repository is scrubbed and
reviewed by the owner first.

## Use

From an elevated Windows PowerShell:

```powershell
.\run-lab.ps1 -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe -FluentBitExe C:\fb-lab\fluent-bit\bin\fluent-bit.exe
.\run-lab.ps1 -Undo -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe
```

The capture runs of 2026-11-13 used Fluent Bit 4.2.8 and 5.1.5 on Windows 11
(de-DE); the `-Undo` restore logic above and the Process Termination auditing
were added after those runs and have not been run on a VM yet.
