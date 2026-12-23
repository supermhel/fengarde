"""RD1: checks for the Windows Sandbox capture kit (lab/windows/sandbox/ and the shared lab/windows/fblab-*.ps1).

CI cannot run a sandbox. This pins what can be checked without one. The capture is split since 2026-12-15:
sandbox/sandbox-capture.ps1 (sandbox guard, elevation, Sysmon, the order of a capture) dot-sources
../fblab-common.ps1 (steps, phases A-F, checks, DONE/INCOMPLETE) and starts ../fblab-workload.ps1 (storylines and churn);
../run-lab.ps1 uses the same two files on a lab VM. Where PowerShell is installed, lab_sandbox_functions_check.ps1 runs
the shared Wait-Marker on made-up lines (the record counting and the RD1 checks run in lab/windows/test_capture_kit.py).
Property checks (real structure): the .wsb template parsed as XML keeps its isolation (no network or clipboard, exactly
two mapped folders, the input one read-only, no host path baked in); the step ids are derived from the scripts and must
be unique and match the count the README states; every script parses as PowerShell where one is installed. Code-line
checks (comments ignored, so a comment cannot satisfy them): the in-sandbox script's guard throws before it loads the
shared code or changes anything, nothing is locale-bound (the Administrators group comes from its SID), the kit makes no
network access beyond loopback, DONE.txt and the shutdown exist only on the all-checks-passed path, and the output copy
of the records goes through the password redaction; the host script is free of every state-changing command and passes
only switches and integers into the sandbox.

Run: python tools/test_lab_sandbox.py
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "lab" / "windows"
SB = LAB / "sandbox"
FAILS: list[str] = []
NOTES: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def text(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def code_lines(s: str) -> list[str]:
    """Script lines with whole-line comments removed (a comment must not satisfy a check)."""
    return [ln for ln in s.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def code(p: Path) -> str:
    return "\n".join(code_lines(text(p)))


def first_index(lines: list[str], pattern: str) -> int:
    for i, ln in enumerate(lines):
        if re.search(pattern, ln):
            return i
    return -1


def test_wsb_template():
    raw = text(SB / "fengarde-capture.wsb.template")
    root = ET.fromstring(raw)  # repo-controlled file, not untrusted input
    check(root.tag == "Configuration", "root must be <Configuration>")
    val = {c.tag: (c.text or "").strip() for c in root}
    for tag in ("Networking", "ClipboardRedirection", "AudioInput", "VideoInput", "PrinterRedirection", "vGPU"):
        check(val.get(tag) == "Disable", f"{tag} must be Disable, got {val.get(tag)!r}")
    check(val.get("ProtectedClient") == "Enable", "ProtectedClient must be Enable")
    folders = root.findall("./MappedFolders/MappedFolder")
    check(len(folders) == 2, f"exactly two mapped folders expected, got {len(folders)}")
    by_sb = {f.findtext("SandboxFolder"): f for f in folders}
    check(set(by_sb) == {r"C:\fb-in", r"C:\fb-out"}, f"sandbox folders {sorted(by_sb)}")
    if r"C:\fb-in" in by_sb:
        check(by_sb[r"C:\fb-in"].findtext("ReadOnly") == "true", "input folder must be read-only")
        check(by_sb[r"C:\fb-in"].findtext("HostFolder") == "__STAGING__", "input must map the staging placeholder")
    if r"C:\fb-out" in by_sb:
        check(by_sb[r"C:\fb-out"].findtext("ReadOnly") == "false", "output folder must be writable")
        check(by_sb[r"C:\fb-out"].findtext("HostFolder") == "__OUTPUT__", "output must map the per-run placeholder")
    cmd = root.findtext("./LogonCommand/Command") or ""
    check(cmd.endswith(r"C:\fb-in\sandbox-capture.ps1 __ARGS__"), f"logon command must run the staged script: {cmd!r}")
    check(not re.search(r"[A-Za-z]:\\Users\\", raw), "no host user path may be baked into the template")
    check(raw.count("__STAGING__") == 1 and raw.count("__OUTPUT__") == 1 and raw.count("__ARGS__") == 1,
          "each placeholder exactly once")


def test_inside_script():
    s = text(SB / "sandbox-capture.ps1")
    code_s = code_lines(s)
    common = code(LAB / "fblab-common.ps1")
    workload = code(LAB / "fblab-workload.ps1")

    # guard: a code line that tests the sandbox user, immediately followed by a throw, before the shared code is
    # loaded and before any state change in the sandbox script
    g = first_index(code_s, r"^if \(\$env:USERNAME -ne 'WDAGUtilityAccount'")
    check(g >= 0, "sandbox-user guard missing")
    if g >= 0:
        check("throw" in code_s[g + 1], "the guard must throw on the next line")
        for change in (r"fblab-common\.ps1", r"Set-LabAuditPolicy", r"-accepteula", r"Start-LabFluentBit", r"wevtutil sl",
                       r"Invoke-ScriptedPhases", r"Invoke-Workload"):
            i = first_index(code_s, change)
            check(i > g, f"/{change}/ at code line {i} must come after the guard at {g}")
    # the shared code changes nothing when it is loaded: state changes live inside its functions only
    top = [ln for ln in text(LAB / "fblab-common.ps1").splitlines() if ln and not ln[0].isspace() and not ln.startswith("#")]
    for ln in top:
        check(not re.search(r"auditpol|net user|schtasks|Set-ItemProperty|wevtutil|Start-Process|-accepteula", ln),
              f"fblab-common.ps1 must change nothing at load time: {ln.strip()[:80]}")

    # elevation is checked before the first audit change (the logon command's token is unverified)
    e = first_index(code_s, r"IsInRole\(\[Security\.Principal\.WindowsBuiltInRole\]::Administrator\)")
    a = first_index(code_s, r"Set-LabAuditPolicy")
    check(0 <= e < a, "an elevation check must come before the first audit policy change")

    # locale: the Administrators group is resolved from its SID, never typed
    check("S-1-5-32-544" in "\n".join(code_s) and "$adm" in common, "the Administrators group must be resolved from S-1-5-32-544")
    for body in (common, workload):
        check(not re.search(r"net localgroup administrators", body, re.I),
              "a hard-coded English group name would fail on German Windows")
    check(len(re.findall(r"net localgroup \$adm", common)) >= 3, "F01, F03 and F05 must use the resolved group name")

    # no network, no host access, in every file the sandbox runs
    for name, body in (("sandbox-capture.ps1", "\n".join(code_s)), ("fblab-common.ps1", common), ("fblab-workload.ps1", workload),
                       ("run-lab.ps1", code(LAB / "run-lab.ps1"))):
        for bad in (r"Invoke-WebRequest", r"Invoke-RestMethod", r"Start-BitsTransfer", r"\bcurl\b", r"\bwget\b", r"https?://",
                    r"Test-NetConnection", r"Resolve-DnsName", r"\bnslookup\b", r"System\.Net\.WebClient", r"\bssh\b",
                    r"\$env:USERPROFILE", r"\$env:HOMEPATH", r"[A-Za-z]:\\Users\\"):
            check(not re.search(bad, body, re.I), f"{name} must not contain {bad!r}")
        ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", body))
        check(ips <= {"127.0.0.1"}, f"only loopback addresses are allowed in {name}, found {sorted(ips)}")

    # steps: derived, unique, phases W, A-F, Z, count matches what the README states
    steps = re.findall(r"^\s*Step '(FBLAB-[A-Z]\d\d)'", text(LAB / "fblab-common.ps1"), re.M)
    check(len(steps) == len(set(steps)), f"duplicate step ids: {steps}")
    check({x[6] for x in steps} == set("ABCDEFWZ"), f"phases present: {sorted({x[6] for x in steps})}")
    readme = text(SB / "README.md")
    m = re.search(r"(\d+) scripted steps", readme)
    stated = m.group(1) if m else None
    check(m is not None and int(stated) == len(steps), f"README states {stated} scripted steps, the scripts have {len(steps)}")
    for needle in ("sequence-manifest.json", "environment.json", "SHA256SUMS.txt", "expected_edges", "nonzero_exit_expected"):
        check(needle in common, f"{needle} missing from the capture")

    # the promised records are checked: 12 (channel, id) pairs, each named in the README; 4689 only with exit auditing
    req = re.findall(r"@\(\$(?:secCh|sysCh), (\d+)\)", common)
    check(len(req) == 12, f"expected 12 required (channel, EventID) pairs, got {len(req)}")
    check("if ($ExitAudit) { $required += , @($secCh, 4689) }" in common, "Security 4689 must be promised with exit auditing")
    for eid in set(req):
        check(eid in readme, f"README does not mention required EventID {eid}")

    # DONE.txt only on the all-checks-passed path (shared code), the shutdown likewise (sandbox script)
    mo = re.search(r"^\s*if \(\$okRun\) \{", common, re.M)
    ok = mo.start() if mo else -1
    els = common.find("} else {", ok) if ok >= 0 else -1
    done = common.find("DONE.txt", ok) if ok >= 0 else -1
    inc = common.find("INCOMPLETE.txt", els) if els >= 0 else -1
    check(ok >= 0 and els > ok and ok < done < els, "DONE.txt must be written only inside the all-checks-passed branch")
    check(inc > els >= 0, "INCOMPLETE.txt must be written in the failure branch")
    sj = "\n".join(code_s)
    mo = re.search(r"^\s*if \(\$okRun\) \{", sj, re.M)
    ok2 = mo.start() if mo else -1
    els2 = sj.find("} else {", ok2) if ok2 >= 0 else -1
    shut = sj.find("shutdown /s")
    check(ok2 >= 0 and els2 > ok2 and ok2 < shut < els2, "the shutdown must be inside the all-checks-passed branch")
    check("ERROR.txt" in sj, "ERROR.txt missing")
    # the password is redacted in the copy that leaves the machine, and the raw file is not copied out directly
    check(re.search(r"WriteAllText\(\"\$outD\\records\.ndjson\", \$f\.text\.Replace\(\$pw, \$redacted\)", common) is not None,
          "records.ndjson must leave the machine through the password redaction")
    for name, body in (("sandbox-capture.ps1", sj), ("fblab-common.ps1", common)):
        check(not re.search(r"Copy-Item[^\n]*records\.ndjson", body), f"{name}: the raw records file must not be copied out directly")


def test_first_run_fixes():
    """The first sandbox run wrote DONE.txt although notepad never started and every logon step had failed."""
    s = code(LAB / "fblab-common.ps1")
    check('if ($threw) { Problem "step $id threw: $threw" } elseif ($code -ne 0 -and -not $expectNonzero) '
          '{ Problem "step $id failed (exit $code)" }' in s, "a thrown or unexpectedly failed step must make the capture INCOMPLETE")
    check("if ($threw -and $code -eq 0) { $code = -1 }" in s, "a step that threw must not be recorded with exit_code 0")
    check(not re.search(r"net use(?!r)", s) and "notepad" not in s, "net use and notepad do not work in the sandbox")
    for step in ("E02", "E03", "E04"):
        line = next((ln for ln in s.splitlines() if ln.strip().startswith(f"Step 'FBLAB-{step}'")), "")
        check("Invoke-Logon $labUser" in line, f"{step} must log on with Invoke-Logon")
    check("-Credential $cred" in s, "E05 must start a process with explicit credentials (4648)")
    check("$wanted = [ordered]@{ 'Security|4625' = 8; 'Security|4624' = 2; 'Security|4648' = 1 }" in s
          and 'Problem "logon records for $labUser are missing' in s,
          "the DONE gate must count logon records that name the lab account")
    check('$ln.Contains("`"$labUser`"")' in s, "logon records must be matched on the lab account")


def test_process_exit_auditing_and_workload():
    s = code(LAB / "fblab-common.ps1")
    end_guid = "{0CCE922C-69AE-11D9-BED3-505054503030}"  # Process Termination
    check(f"$guidProcEnd = '{end_guid}'" in s, "fblab-common.ps1 must name the Process Termination subcategory by GUID")
    check("if ($exitAudit) { Native \"auditpol set $guidProcEnd\" { auditpol /set /subcategory:$guidProcEnd /success:enable } }" in s,
          "process termination auditing must be enabled with exit audit")
    check("else { Native \"auditpol unset $guidProcEnd\" { auditpol /set /subcategory:$guidProcEnd "
          "/success:disable /failure:disable } }" in s,
          "-NoExitAudit must switch process termination auditing off explicitly")
    # the churn runs in the workload, bounded by count and by time, releases each handle and shares the console
    w = code(LAB / "fblab-workload.ps1")
    check(re.search(r"for \(\$i = 0; \$i -lt \$ChurnUnits -and \$clock\.Elapsed\.TotalSeconds -lt \$ChurnMaxSeconds; \$i\+\+\)", w)
          is not None, "the churn loop must be bounded by count and by time")
    for need in ("$p.Dispose()", "$psi.UseShellExecute = $false", "WaitForExit($timeout)"):
        check(need in w, f"churn: {need!r} missing")
    # the DONE gate covers the workload, and the drain wait comes before Fluent Bit is stopped
    for need in (r"Problem \"churn records are missing", r"Problem \"the workload started \$offset s after the first Security record",
                 r"Problem \"storyline \$\(\$s\.marker\)",
                 r"Problem \"only \$\(\$okAttacks\.Count\) attack\(s\) with a complete storyline",
                 r"Problem \"Fluent Bit did not reach FBLAB-Z01", r"Problem \"-NoExitAudit, yet"):
        check(re.search(need, s) is not None, f"workload check missing: {need}")
    wait, stop = s.find("(Wait-Marker \"$rec\\records.ndjson\" 'FBLAB-Z01'"), s.find("Stop-Process -Id $fb.Id")
    check(0 <= wait < stop, "the wait for the end marker must come before Fluent Bit is stopped")
    # the order of a capture: Fluent Bit, warm-up past the guard, phases A-F, the workload, the checks
    for script in (SB / "sandbox-capture.ps1", LAB / "run-lab.ps1"):
        c = code(script)
        order = [c.find(x) for x in ("Start-LabFluentBit $fbExe", "Invoke-Warmup $WarmupSeconds", "Invoke-ScriptedPhases $adm $pw",
                                     "Invoke-Workload $Storylines", "Complete-Capture $fb")]
        check(all(i >= 0 for i in order) and order == sorted(order),
              f"{script.name}: Fluent Bit, warm-up, phases, workload, checks must run in that order ({order})")

    lab = code(LAB / "run-lab.ps1")
    check(f"$guidProcEnd = '{end_guid}'" in lab, "run-lab.ps1 must name the Process Termination subcategory by GUID")
    check("auditpol /set /subcategory:$g /success:disable /failure:disable" in lab and "$guidProcEnd" in lab,
          "run-lab.ps1 -Undo without a backup must switch process termination auditing off")
    lab_lines = code_lines(text(LAB / "run-lab.ps1"))
    confirm = first_index(lab_lines, r"throw 'Add -ConfirmLabMachine")
    check(confirm >= 0, "run-lab.ps1 must refuse a capture without -ConfirmLabMachine")
    for change in (r"auditpol /(set|backup|restore)", r"Set-ItemProperty", r"New-Item", r"wevtutil sl", r"\bnet user\b",
                   r"-accepteula", r"Set-LabAuditPolicy", r"Start-LabFluentBit", r"fblab-common\.ps1"):
        i = first_index(lab_lines, change)
        check(i < 0 or i > confirm, f"run-lab.ps1: /{change}/ at code line {i} must come after the -ConfirmLabMachine refusal")
    # the workload changes the machine too: it refuses unless the capture scripts confirm, and they do
    w = code_lines(text(LAB / "fblab-workload.ps1"))
    guard = first_index(w, r"^if \(-not \$PlanOnly -and -not \$ConfirmLabRun\) \{")
    check(guard >= 0 and "throw" in w[guard + 1], "fblab-workload.ps1 must refuse a real run without -ConfirmLabRun")
    for change in (r"New-Item", r"Set-Content", r"Copy-Item", r"Process\]::Start"):
        i = first_index(w, change)
        check(i < 0 or i > guard, f"fblab-workload.ps1: /{change}/ at code line {i} must come after its guard at {guard}")
    check("'-ConfirmLabRun')" in s, "fblab-common.ps1 must start the workload with -ConfirmLabRun")
    undo, backup = lab.find("if ($Undo) {"), lab.find("auditpol /backup")
    enable = lab.find("Set-LabAuditPolicy $ExitAudit")
    check(0 <= undo < backup < enable, "run-lab.ps1 must back up the audit policy before it enables anything")


def test_host_script_and_files():
    h = text(SB / "New-SandboxCapture.ps1")
    hc = "\n".join(code_lines(h))
    # host safety: the host-side script changes nothing but its own staging and output folders
    for bad in (r"auditpol", r"Set-ItemProperty", r"New-ItemProperty", r"\bnet user\b", r"\bnet localgroup\b", r"Start-Service",
                r"Stop-Service", r"-Verb RunAs", r"\breg add\b", r"Add-LocalGroupMember", r"\bsc\.exe\b", r"Invoke-WebRequest",
                r"Start-BitsTransfer", r"\bcurl\b", r"https?://"):
        check(not re.search(bad, hc, re.I), f"host script must not contain {bad!r}")
    for ln in hc.splitlines():
        if "Enable-WindowsOptionalFeature" in ln:
            check(ln.strip().startswith("throw"), "Enable-WindowsOptionalFeature may appear only inside the error message")
    check("WindowsSandbox.exe" in hc and "Containers-DisposableClientVM" in hc, "host script must name the feature and exe")
    for src in ("sandbox-capture.ps1", "sysmon-lab.xml", "fb-lab.conf", "Sysmon64.exe", "fluent-bit", "fblab-common.ps1",
                "fblab-workload.ps1", "fblab-stoptree.ps1", "fblab-plan.json"):
        check(src in hc, f"staging must copy {src}")
    # only switches and integers reach the sandbox command line
    arg_lines = [ln.strip() for ln in hc.splitlines() if "$capArgs +=" in ln]
    allowed = {"if ($NoExitAudit) { $capArgs += '-NoExitAudit' }",
               'if ($Storylines -gt 0) { $capArgs += "-Storylines $Storylines" }',
               'if ($ChurnUnits -gt 0) { $capArgs += "-ChurnUnits $ChurnUnits" }'}
    check(set(arg_lines) == allowed, f"the sandbox arguments must be the switch and the two integers only: {arg_lines}")
    check("param([switch]$NoLaunch, [switch]$NoExitAudit, [ValidateRange(0, 20)][int]$Storylines = 0, "
          "[ValidateRange(0, 20000)][int]$ChurnUnits = 0)" in hc,
          "the host script's parameters must be switches and integers")
    check(".Replace('__ARGS__', (XmlEsc ($capArgs -join ' ')))" in hc, "the arguments must be XML-escaped into the .wsb")
    check("Remove-Item -LiteralPath $staging" in hc, "staging must be recreated every run")
    check(re.search(r"output\\run-\$stamp", hc) is not None, "each run needs its own output folder")
    check("Get-FileHash" in hc and "Get-AuthenticodeSignature" in hc,
          "host script must print staged hashes and check the Sysmon signature")
    cmdf = text(SB / "start-capture.cmd")
    check("New-SandboxCapture.ps1" in cmdf and "%~dp0" in cmdf, "start-capture.cmd must call the host script by its own path")
    gi = text(SB / ".gitignore").split()
    for g in ("tools/", "staging/", "output/", "*.generated.wsb"):
        check(g in gi, f".gitignore must list {g}")
    check((ROOT / "lab" / "windows" / "sysmon-lab.xml").exists() and (ROOT / "lab" / "windows" / "fb-lab.conf").exists(),
          "the shared lab configs the sandbox stages must exist")


def test_readme():
    r = text(SB / "README.md").lower()
    for need in ("enable-windowsoptionalfeature", "containers-disposablevm", "start-capture.cmd", "double-click",
                 "scrub", "owner", "who runs it", "tools\\sysmon64.exe", "tools\\fluent-bit\\bin\\fluent-bit.exe",
                 "no network", "incomplete.txt", "done.txt", "error.txt", "first run 2026-12-08", "tools/scrub_capture.py"):
        if need == "containers-disposablevm":
            need = "containers-disposableclientvm"
        check(need in r, f"README must mention {need!r}")
    # a scrubbed capture is not proven clean: the owner's review and what can still get through must stay in
    flat = " ".join(r.replace("*", "").split())
    for need in ("the owner reviews the output before any of it goes into a branch", "read all of `review-list.txt`",
                 "not proof that nothing is left", "a value made only of public words",
                 "never share it or its folder", "not cleared for publication", "not a normal machine's full system log"):
        check(need in flat, f"README must say {need!r}")
    # the scrub instruction must not point at the dangling B7 notes or claim the labeller accepts this file
    check("b7 notes" not in r, "README must not point at B7 notes that do not exist")


def test_powershell_parses() -> bool:
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        NOTES.append("no PowerShell on this machine, .ps1 parse check SKIPPED")
        return False
    for f in ("sandbox-capture.ps1", "New-SandboxCapture.ps1", "../run-lab.ps1", "../fblab-common.ps1", "../fblab-workload.ps1"):
        path = str(SB / f).replace("'", "''")
        cmd = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('" + path +
               "',[ref]$null,[ref]$e); if($e){ $e | ForEach-Object { $_.ToString() }; exit 1 } else { exit 0 }")
        r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True, timeout=60)
        check(r.returncode == 0, f"{f} does not parse: {r.stdout.strip()[:300]} {r.stderr.strip()[:200]}")
    return True


def test_functions_run() -> bool:
    """Execute the shared Wait-Marker (loaded from the syntax tree of fblab-common.ps1, so nothing else in it runs)."""
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        NOTES.append("no PowerShell on this machine, function execution check SKIPPED")
        return False
    r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                        str(ROOT / "tools" / "lab_sandbox_functions_check.ps1"), str(LAB / "fblab-common.ps1")],
                       capture_output=True, text=True, timeout=120)
    check(r.returncode == 0 and "functions ok" in r.stdout,
          f"the capture functions failed (exit {r.returncode}): {r.stdout.strip()[:600]} {r.stderr.strip()[:600]}")
    return True


def main() -> int:
    for t in (test_wsb_template, test_inside_script, test_first_run_fixes, test_process_exit_auditing_and_workload,
              test_host_script_and_files, test_readme):
        t()
    parsed = test_powershell_parses()
    ran = test_functions_run()
    for n in NOTES:
        print("note:", n)
    if FAILS:
        print(f"[FAIL] lab sandbox kit: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("[OK] lab sandbox kit: wsb isolation, sandbox-only guard before any change, elevation check, SID-resolved group, "
          "no network or host access, derived step ids match the README, DONE/shutdown only after checks, password redaction, "
          "exit auditing on or explicitly off, capture order (guard warm-up before phases and workload), bounded churn, "
          "host script free of state changes and passing only switches and integers, gitignore, README"
          + (", ps1 parse" if parsed else " (ps1 parse skipped)")
          + (", functions executed" if ran else " (functions not executed)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
