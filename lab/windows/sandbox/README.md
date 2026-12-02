# Windows Sandbox capture (clean-machine Security, System and Sysmon records)

A one-double-click way to get **real Windows records from a clean machine** for
FENGARDE's parsers and the ADR-012 causal-key evaluation (roadmap RD1). It runs
the same Sysmon and Fluent Bit lab setup as [`../run-lab.ps1`](../README.md), but
inside [Windows Sandbox](https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-overview):
a disposable, isolated Windows that is discarded when it closes. Nothing is
installed on your machine, the audit policy of your machine is never touched, and
no personal machine's commands, user names or LAN addresses end up in the capture.

> **The owner runs this. Claude does not.** This folder was written and checked
> statically (XML, PowerShell syntax, a lint test); it has not been run yet. The
> first run is the test: expect to fix something.

## What goes in and what comes out

**In (nothing from the host except these):**

- the lab files of this repo: `sandbox-capture.ps1`, `../sysmon-lab.xml`, `../fb-lab.conf`;
- two vendor tools you download yourself and place under `tools\` (below).

They are copied into `staging\` and mapped into the sandbox **read-only** as
`C:\fb-in`. The sandbox has **no network, no clipboard, no audio, video, printer or GPU**
([`fengarde-capture.wsb.template`](fengarde-capture.wsb.template)).

**Out:** one new empty `output\run-<time>\` folder, mapped read-write as `C:\fb-out`.
It is the only host path the sandbox can write to. After the run it holds
`records.ndjson` (Fluent Bit output), `sequence-manifest.json` (the scripted steps
with start and end times and the expected parent/child and connection pairs),
`environment.json` (Windows build, locale, Sysmon and Fluent Bit versions, config
hashes), `capture.log`, `fluentbit.stderr.txt`, `auditpol.txt`, `sysmon-install.txt`,
`SHA256SUMS.txt` and `DONE.txt`. On failure you get `ERROR.txt` instead of `DONE.txt`
and the sandbox stays open.

## One-time setup

1. **Enable Windows Sandbox** (Windows 10/11 **Pro, Enterprise or Education**; not Home;
   virtualization on in the BIOS/UEFI; at least 4 GB RAM free). In an **elevated**
   PowerShell, once:

   ```powershell
   Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All
   ```

   Reboot when asked. (Or: Start, "Turn Windows features on or off", tick **Windows Sandbox**.)

2. **Download two tools** from the vendors and place them here. Compare the SHA256
   hashes that `start-capture.cmd` prints against the vendor's page; this folder
   does not download anything for you.

   - Sysinternals **Sysmon**: extract `Sysmon64.exe` to `tools\Sysmon64.exe`.
   - **Fluent Bit** Windows zip (64-bit, the 4.2.x and 5.1.x lines were used before):
     extract so that `tools\fluent-bit\bin\fluent-bit.exe` exists.

   `tools\`, `staging\`, `output\` and the generated `.wsb` are git-ignored.

## Run it

Double-click **`start-capture.cmd`**. It stages the inputs, writes
`fengarde-capture.generated.wsb` with the absolute paths of this folder, prints the
tool hashes and starts Windows Sandbox. Only one sandbox can run at a time. The
capture takes about 3 to 5 minutes (Fluent Bit start, about 20 scripted steps,
a flush wait) and the sandbox then shuts itself down (`shutdown /a` inside it
cancels that). Do not close the window before `DONE.txt` appears in the output
folder. Closing the sandbox wipes everything that is not in the output folder.

## What the script plays

All inside the sandbox, local and reversible, marker `FBLAB-<phase><nn>` in a
command line, file name or manifest entry:

| Phase | Steps | Records it should yield |
|---|---|---|
| A benign | `whoami`/`hostname`/`ipconfig`, notepad start and stop, a PowerShell date | Security 4688, Sysmon 1 and 5 |
| B process tree | `cmd.exe` runs a `powershell.exe` script that runs `cmd.exe` (whoami, ping) | Sysmon 1 with `ProcessGuid` and `ParentProcessGuid` across three levels |
| C network | one PowerShell process listens on `127.0.0.1:49321`, another connects | Sysmon 3 on both ends (loopback) |
| D files | write a file, copy `whoami.exe` to a work path and run it, delete the file | Sysmon 11 (paths containing `fb-lab` only), Sysmon 1 from an unusual path |
| E logons | create `fblabuser`, 2 failed then 1 successful network logon, a burst of 6 failures, a success | Security 4720, 4625, 4624, 4648 |
| F attack simulation | account discovery (T1087), encoded PowerShell (T1059.001), add to Administrators (T1098), scheduled task create and delete (T1053.005), remove the user (T1531) | Security 4732 and 4726, Sysmon 1 for `net.exe`, `schtasks.exe` and an `-EncodedCommand` |

The ATT&CK ids are labels for the simulated action, not a claim that the sandbox was
attacked. Sysmon 3 is loopback only because the sandbox has no network by design;
real cross-host flows need a different capture.

## Before anything is committed

A capture is **not** safe to publish as it is. Even from a sandbox it contains a
random computer name, the account `WDAGUtilityAccount`, the throwaway `fblabuser`
password in the command lines of `net.exe`, and SIDs. Scrub every record with the
repo's scrubber (`tools/alert_labeller.py`, see the B7 notes in
[`../README.md`](../README.md)), and the owner reviews the scrubbed output before it
goes into a branch. Keep the raw `output\` folder out of git (it is ignored).

## Limits

- Windows locale and build are the host's; they are recorded in `environment.json`.
- One machine, one run: no ground truth beyond the manifest's own markers. It is a
  capture for parser and key-extraction checks, not a detection-quality dataset.
- If a step fails inside the sandbox it is logged (`exit_code` in the manifest) and the
  run continues; read `capture.log` before using a capture.
