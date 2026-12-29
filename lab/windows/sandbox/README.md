# Windows Sandbox capture (clean-machine Security, System and Sysmon records)

A one-double-click way to get **real Windows records from a clean machine** for
FENGARDE's parsers and the ADR-012 causal-key evaluation (roadmap RD1). It runs
the same Sysmon and Fluent Bit lab setup as [`../run-lab.ps1`](../README.md), but
inside [Windows Sandbox](https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-overview):
a disposable, isolated Windows that is discarded when it closes. The capture
installs nothing on your machine and never touches its audit policy, and no
personal machine's commands, user names or LAN addresses end up in it. (The one
change to your machine is the one-time Windows Sandbox feature below, which needs
an administrator and a reboot.)

> **Who runs it.** The owner switches Windows Sandbox on once (below). The capture
> itself is started by the owner, or by a Claude session when the owner asks for
> it. First run 2026-12-08 (sandbox build 26100, German locale): the logon command
> ran elevated and Sysmon logged the loopback connection, but notepad did not start,
> every `net use` against localhost failed, and the run still said `DONE.txt`
> because the sandbox writes 4624, 4625 and 4648 of its own. After the fixes a
> second run the same day passed with the lab account's own logon records. The
> pairing of exit records came after that run. A run on 2026-12-10 with the pairing
> in place passed: each of the 4000 churn processes had its own start and exit
> record in both channels, also when counted again on the host by a separate
> script that is not in this repository. The 4000 processes used 575 distinct
> process ids (3425 starts took an id used before), which is why each one has to be
> paired with its own exit. The capture stays on the owner's machine; the counts
> are in its `environment.json` (`pid_churn`).
> CI cannot run a sandbox: it checks this folder statically and runs the counting
> and waiting functions on made-up lines.
>
> **Redesigned 2026-12-15, run on 2026-12-25.** The 2026-12-10 run graded
> `insufficient_n` for RD1: almost all churn descended from the capture script,
> which started before Fluent Bit read anything. The capture now waits out the
> tracker's cold-host guard, then starts a fresh workload process that plays 8
> runs of four attack-like storylines and nested churn (why and how:
> [`../README.md`](../README.md#why-the-kit-is-shaped-this-way)). It is checked on
> simulated captures by `../test_capture_kit.py`. Of three real runs on 2026-12-25 the
> second and third were complete ([report](../../../docs/reports/windows-recording-2026-12-25.md)).

## What goes in and what comes out

**In (nothing from the host except these):**

- the lab files of this repo: `sandbox-capture.ps1`, `../fblab-common.ps1`,
  `../fblab-workload.ps1`, `../fblab-stoptree.ps1`, `../fblab-plan.json`, `../sysmon-lab.xml`, `../fb-lab.conf`;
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
`SHA256SUMS.txt` and one marker file:

- `DONE.txt`: every check passed (audit policy, log size and Sysmon install exit
  codes, no scripted step threw or failed unexpectedly, a non-empty
  `records.ndjson`, at least one record for each of Security
  4624, 4625, 4648, 4688, 4720, 4726, 4732 (and 4689 unless `-NoExitAudit`) and
  Sysmon 1, 3, 5, 11, records that name `fblabuser` (8 of 4625, 2 of 4624, 1 of
  4648), and the RD1 checks: the workload's own 4688 is in the records and started
  at least 65 s after the first Security record; every planned node of the
  storylines of at least 3 attacks has its Sysmon 1 and Security 4688 under the storyline root; every
  level of the deep chains is in both channels; each swap shape has one leaf child
  2 s or more after its parent and the holder has no exit record; at least
  300 churn units ran and each churn process has its start records and, with exit
  audit, its exit records; under `-NoExitAudit` no 4689 was captured; the counts
  are in `environment.json`). The sandbox then shuts down.
- `INCOMPLETE.txt`: a check failed; it lists what is missing. The sandbox stays
  open so you can read `C:\fb-lab\capture.log` inside it before closing.
- `ERROR.txt`: the script stopped (for example Fluent Bit did not start or the
  logon command is not elevated); the sandbox stays open.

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

Double-click **`start-capture.cmd`**. It stages the inputs (refusing a Sysmon that
is not Microsoft-signed), writes `fengarde-capture.generated.wsb` with the absolute
paths of this folder, prints the hashes of the staged tools and starts Windows Sandbox. Only one sandbox can run at a time. The
capture runs Fluent Bit, a 75 s warm-up, 21 scripted steps (phases W, A to F and Z), the workload (8
storyline runs, two swap shapes, three deep chains, then up to 200 s of churn) and the wait for Fluent Bit to catch up
(up to 5 minutes), so allow about 20 minutes (estimated). For the host without 4689 that RD1
also needs, run from PowerShell in this folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\New-SandboxCapture.ps1 -NoExitAudit
```

`-Storylines <n>` and `-ChurnUnits <n>` override the plan (`../fblab-plan.json`).
The four captures RD1 needs and the grading command are in
[`../README.md`](../README.md#owner-run-steps). The sandbox
then shuts itself down if every check passed
(`shutdown /a` inside it cancels that). Do not close the window before `DONE.txt`
appears in the output folder. Closing the sandbox wipes everything that is not in the output folder.

## What the script plays

All inside the sandbox, local and reversible, marker `FBLAB-<phase><nn>` in a
command line, file name or manifest entry:

| Phase | Steps | Records it should yield |
|---|---|---|
| A benign | `whoami`/`hostname`/`ipconfig`, a `ping` started and killed, a PowerShell date | Security 4688, Sysmon 1 and 5 |
| B process tree | `cmd.exe` runs a `powershell.exe` script that runs `cmd.exe` (whoami, ping) | Sysmon 1 with `ProcessGuid` and `ParentProcessGuid` across three levels |
| C network | one PowerShell process listens on `127.0.0.1:49321`, another connects | Sysmon 3 on both ends (loopback) |
| D files | write a file, copy `whoami.exe` to a work path and run it, delete the file | Sysmon 11 (paths containing `fb-lab` only), Sysmon 1 from an unusual path |
| E logons | create `fblabuser`, 2 failed then 1 successful network logon (`LogonUser`, no SMB), a burst of 6 failures, then a process started as that user | Security 4720, 4625 and 4624 with logon type 3, then 4648 and 4624 with logon type 2 |
| F attack simulation | account discovery (T1087), encoded PowerShell (T1059.001), add to the local Administrators group (T1098; the group name is resolved from its SID, so it also works on a German Windows), scheduled task create and delete (T1053.005), remove the user (T1531) | Security 4732 and 4726, Sysmon 1 for `net.exe`, `schtasks.exe` and an `-EncodedCommand` |
| W warm-up | before phase A: marker `FBLAB-W01`, then 75 s so nothing graded falls in the tracker's 60 s cold-host guard | Security 4688 and Sysmon 1 for the marker |
| WL workload | a fresh `powershell.exe` runs `FBLAB-S1` to `FBLAB-S8`: four attacks (takeover, document host with download attempts to a closed loopback port, destruction of shadows and logs, persistence by tasks and services; see [`../README.md`](../README.md#why-the-kit-is-shaped-this-way)), all on names that are removed again or do not exist | Security 4688 and Sysmon 1 trees, 10 or 11 parent/child pairs per run where both ends raise a rule |
| X swap shapes | a holder `powershell.exe` that runs until Fluent Bit stops; under it two unalerted `powershell.exe` (`FBLAB-X1`, `FBLAB-X2`), each with one `whoami.exe` child 2.5 s later | Security 4688 and Sysmon 1; no exit record for the holder |
| K deep chains | three chains under the workload: encoded `powershell.exe` → 10 nested `cmd.exe` → `wevtutil.exe cl FBLAB-K<n>-nolog` (fails on purpose) | Security 4688 and Sysmon 1 for every level, a rule at both ends only |
| G PID churn | under the workload: 600 units of a `cmd.exe` chain 1 to 3 deep from 12 renamed copies, for at most 200 s, then one marker process | Security 4688 (and 4689), Sysmon 1 and 5, in bulk, with process ids handed out again |

The ATT&CK ids are labels for the simulated action, not a claim that the sandbox was
attacked. Sysmon 3 is loopback only because the sandbox has no network by design;
real cross-host flows need a different capture.

Process exits (4689) need the Process Termination audit subcategory, which the
script enables next to Process Creation; it also raises the Security and Sysmon
log sizes to 256 MB so the churn cannot wrap them. Both happen only inside the
sandbox and are discarded with it.

## Before anything is committed

A capture is **not** safe to publish as it is. Even from a sandbox it contains a
random computer name, the account `WDAGUtilityAccount`, SIDs, and your host's locale
and time zone. The script replaces the throwaway `fblabuser` password with
`REDACTED-LAB-PASSWORD` in the copy it writes out (the count is in
`environment.json`); everything else is still there.

Scrub `records.ndjson` with `tools/scrub_capture.py`, from the repository root, into
a folder outside the repository:

```powershell
python tools/scrub_capture.py --in lab\windows\sandbox\output\<run>\records.ndjson --out C:\fb-lab\scrubbed-<run>
```

In that folder it writes the scrubbed `records.ndjson` and `SCRUB-REPORT.md` (counts only).
In a second folder beside it, `<out>-PRIVATE`, it writes `REVIEW-LIST.txt`. **That file can hold
names and passwords: never share it or its folder.**

It replaces computer, domain and account names (also 8.3 and slug forms), SIDs that are not
Windows constants, profile paths, IP and MAC addresses, e-mail addresses, Windows Live device
ids, the Sysmon GUID machine prefix, and passwords, tokens and keys in known places on a command
line, also inside encoded PowerShell commands. The scrubbing machine's own user and computer name
count as identifiers too.

Then it looks at every word that is left. A word passes when it is on a list of public words
(Windows messages, commands, cmdlets and program names, Sysmon, the committed files of this lab kit:
[`scrub_public_words.txt`](../../../tools/scrub_public_words.txt)) or a pseudonym of this run. All
others stand at the top of `REVIEW-LIST.txt`, as they are written, with a count and the field.

| Exit code | Meaning |
|---|---|
| 0 | written, no word to review |
| 1 | refused, nothing written: a line, field, event type or structure it does not know, or a known identifier left |
| 2 | wrong usage or an unexpected error |
| 3 | written, but **not cleared for publication**: there are words to review |

**The owner reviews the output before any of it goes into a branch**: read all of
`REVIEW-LIST.txt`. If a word there is a name, a company, a place or a password, run the scrubber
again with `--user` or `--host` for it, into a new folder. If all of them are harmless, run the command at the
end of the list. It is tied to the SHA-256 of exactly this output and writes `CLEARED.txt` beside
it:

```powershell
python tools/scrub_capture.py --clear C:\fb-lab\scrubbed-<run> --sha256 <digest at the end of the list>
```

Running that command is the owner's statement that the list was read; the tool cannot check it. If
the output changes afterwards, `--clear` refuses it and removes the old `CLEARED.txt`. A folder that
still holds a `CLEARED.txt` is refused for a new run.

Even then it is **not** proof that nothing is left. What can still be in the output:

- A value made only of public words (`service-admin`), or of single letters and numbers of one
  or two digits with fewer than four of these in a row (`a-7`), or of both: neither the scrubber
  nor the list shows it.
- A name that is also a Windows word: many common names are taken off the list of public words,
  but not every name.
- A number or an id in a field that holds only numbers or ids.
- Signs that are neither letters nor digits (emoji), and forms that are the same on every
  machine: loopback addresses, `0.0.0.0`, netmasks, constant SIDs, the names of Windows' own
  accounts, and the numbered markers of the lab kit.
- A word on the review list that the reader takes for harmless.
- Times, process and logon ids, file hashes, versions, port numbers, the message language and
  the names of installed software: they stay as they are.

Only `records.ndjson` is scrubbed: the other files in the capture's output folder are not, so never
share them as they are. Keep the raw `output\` folder out of git.

The scrubber fits this kit, not a normal machine's full System log: it knows the events the kit
collects and refuses all others (service starts, boots, DNS, registry and many more). It names all
refused event types at once, so you can filter them out of the capture first.

## Limits

- Windows locale and build are the host's; they are recorded in `environment.json`.
  Command names that Windows localizes (the Administrators group) are resolved
  from well-known SIDs, not typed in English.
- Needs a recent Sysmon: the lab config uses schema 4.90 (Sysmon 15 or newer).
- One machine, one run: no ground truth beyond the manifest's own markers. It is a
  capture for parser and key-extraction checks, not a detection-quality dataset.
- If a step fails inside the sandbox it is logged (`exit_code` and `error` in the
  manifest), the run continues and ends with `INCOMPLETE.txt`. The two steps that fail
  on purpose (wrong passwords, E02 and E04) carry `nonzero_exit_expected: true`.
- The wrong and right logons come from one process on one machine: no remote source
  address, and no SMB records.
- `SHA256SUMS.txt` covers the other files in the output folder, not the marker file
  (`DONE.txt`, `INCOMPLETE.txt` or `ERROR.txt`) that is written after it.
