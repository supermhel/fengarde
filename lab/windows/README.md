# Windows lab capture (Security + Sysmon via Fluent Bit)

Scripts to capture **real** Windows Security and Sysmon records for FENGARDE's
parsers and the ADR-012 causal-key evaluation. Output is a local file only;
nothing leaves the machine.

**Run this on a dedicated lab VM, never on a working machine.** A capture
records everything the machine does while it runs: command lines, user names,
host names and LAN addresses. The owner decided on 2026-12-01 that captures
from a personal machine are measured locally only and never published; public
fixtures come from a clean lab VM.

## What the script changes (all reverted by `-Undo`)

- Installs Sysmon with `sysmon-lab.xml` (logs EventIDs 1, 3, 5 and 11; lab only,
  not a production config).
- Enables the Logon and Process Creation audit subcategories (addressed by GUID,
  because their names are localized) and command-line logging for 4688.
- Creates a local user `fblabuser` with a random password, then generates two
  failed logons (4625), one successful logon (4624), a process start
  (4688 + Sysmon 1), a network connection (Sysmon 3) and a file write (Sysmon 11).
- Runs Fluent Bit with `fb-lab.conf`, writing `C:\fb-lab\out\records.ndjson`.

## Use

From an elevated Windows PowerShell:

```powershell
.\run-lab.ps1 -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe -FluentBitExe C:\fb-lab\fluent-bit\bin\fluent-bit.exe
.\run-lab.ps1 -Undo -SysmonExe C:\fb-lab\sysmon\Sysmon64.exe
```

Tested with Fluent Bit 4.2.8 and 5.1.5 on Windows 11 (de-DE). Before any
captured record enters the repository, scrub it and have the owner review it.
