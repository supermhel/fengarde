"""RD1: checks for the Windows Sandbox capture kit (lab/windows/sandbox/).

CI cannot run a sandbox. This pins what can be checked without one. Where PowerShell
is installed, lab_sandbox_functions_check.ps1 runs the script's record counting,
churn gate and drain wait on made-up lines. Property checks (real structure): the .wsb template
parsed as XML keeps its isolation (no network or clipboard, exactly two mapped
folders, the input one read-only, no host path baked in); the step ids are derived
from the script and must be unique and match the count the README states; both
scripts parse as PowerShell where one is installed. Code-line checks (comments
ignored, so a comment cannot satisfy them): the in-sandbox script's guard throws
before its first state change, nothing in it is locale-bound (the Administrators
group comes from its SID), it makes no network access beyond loopback, DONE.txt and
the shutdown exist only on the all-checks-passed path, and the output copy of the
records goes through the password redaction; the host script is free of every
state-changing command.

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
SB = ROOT / "lab" / "windows" / "sandbox"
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
    check(cmd.endswith(r"C:\fb-in\sandbox-capture.ps1"), f"logon command must run the staged script: {cmd!r}")
    check(not re.search(r"[A-Za-z]:\\Users\\", raw), "no host user path may be baked into the template")
    check(raw.count("__STAGING__") == 1 and raw.count("__OUTPUT__") == 1, "each placeholder exactly once")


def test_inside_script():
    s = text(SB / "sandbox-capture.ps1")
    code = code_lines(s)
    joined = "\n".join(code)

    # guard: a code line that tests the sandbox user, immediately followed by a throw, before the first state change
    g = first_index(code, r"^if \(\$env:USERNAME -ne 'WDAGUtilityAccount'")
    check(g >= 0, "sandbox-user guard missing")
    if g >= 0:
        check("throw" in code[g + 1], "the guard must throw on the next line")
        for change in (r"auditpol /set", r"\bnet user\b", r"-accepteula", r"Set-ItemProperty", r"schtasks /create",
                       r"Start-Process -FilePath \$fbExe", r"wevtutil sl"):
            i = first_index(code, change)
            check(i < 0 or i > g, f"state change /{change}/ at code line {i} must come after the guard at {g}")

    # elevation is checked before the first audit change (the logon command's token is unverified)
    e = first_index(code, r"IsInRole\(\[Security\.Principal\.WindowsBuiltInRole\]::Administrator\)")
    a = first_index(code, r"auditpol /set")
    check(0 <= e < a, "an elevation check must come before the first auditpol change")

    # locale: the Administrators group is resolved from its SID, never typed
    check("S-1-5-32-544" in joined and "$adm" in joined, "the Administrators group must be resolved from S-1-5-32-544")
    check(not re.search(r"net localgroup administrators", joined, re.I),
          "a hard-coded English group name would fail on German Windows")
    check(len(re.findall(r"net localgroup \$adm", joined)) >= 3, "F01, F03 and F05 must use the resolved group name")

    # no network, no host access
    for bad in (r"Invoke-WebRequest", r"Invoke-RestMethod", r"Start-BitsTransfer", r"\bcurl\b", r"\bwget\b", r"https?://",
                r"Test-NetConnection", r"Resolve-DnsName", r"\bnslookup\b", r"System\.Net\.WebClient", r"\bssh\b",
                r"\$env:USERPROFILE", r"\$env:HOMEPATH", r"[A-Za-z]:\\Users\\"):
        check(not re.search(bad, joined, re.I), f"in-sandbox script must not contain {bad!r}")
    ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", joined))
    check(ips <= {"127.0.0.1"}, f"only loopback addresses are allowed in the script, found {sorted(ips)}")

    # steps: derived, unique, phases A-G, count matches what the README states
    steps = re.findall(r"^\s*Step '(FBLAB-[A-G]\d\d)'", s, re.M)
    check(len(steps) == len(set(steps)), f"duplicate step ids: {steps}")
    check({x[6] for x in steps} == set("ABCDEFG"), f"phases present: {sorted({x[6] for x in steps})}")
    readme = text(SB / "README.md")
    m = re.search(r"(\d+) scripted steps", readme)
    stated = m.group(1) if m else None
    check(m is not None and int(stated) == len(steps), f"README states {stated} scripted steps, script has {len(steps)}")
    for needle in ("sequence-manifest.json", "environment.json", "SHA256SUMS.txt", "expected_edges", "nonzero_exit_expected"):
        check(needle in joined, f"{needle} missing from the in-sandbox script")

    # the promised records are checked: 12 (channel, id) pairs, each named in the README
    req = re.findall(r"@\(\$(?:secCh|sysCh), (\d+)\)", joined)
    check(len(req) == 12, f"expected 12 required (channel, EventID) pairs, got {len(req)}")
    check("@($secCh, 4689)" in joined, "Security 4689 must be one of the promised records")
    for eid in set(req):
        check(eid in readme, f"README does not mention required EventID {eid}")

    # DONE.txt and the shutdown only on the all-checks-passed path; INCOMPLETE.txt on the other
    mo = re.search(r"^\s*if \(\$okRun\) \{", joined, re.M)
    ok = mo.start() if mo else -1
    els = joined.find("} else {", ok) if ok >= 0 else -1
    done = joined.find("DONE.txt", ok) if ok >= 0 else -1
    shut = joined.find("shutdown /s")
    inc = joined.find("INCOMPLETE.txt", els) if els >= 0 else -1
    check(ok >= 0 and els > ok and ok < done < els, "DONE.txt must be written only inside the all-checks-passed branch")
    check(ok >= 0 and els > ok and ok < shut < els, "the shutdown must be inside the all-checks-passed branch")
    check(inc > els >= 0, "INCOMPLETE.txt must be written in the failure branch")
    check("ERROR.txt" in joined, "ERROR.txt missing")
    # the password is redacted in the copy that leaves the sandbox, and the raw file is not copied out directly
    check(re.search(r"WriteAllText\(\"\$outD\\records\.ndjson\", \$text\.Replace\(\$pw, \$redacted\)", joined) is not None,
          "records.ndjson must leave the sandbox through the password redaction")
    check(not re.search(r"Copy-Item[^\n]*records\.ndjson", joined), "the raw records file must not be copied out directly")


def test_first_run_fixes():
    """The first sandbox run wrote DONE.txt although notepad never started and every logon step had failed."""
    s = "\n".join(code_lines(text(SB / "sandbox-capture.ps1")))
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


def test_process_exit_auditing_and_churn():
    s = "\n".join(code_lines(text(SB / "sandbox-capture.ps1")))
    end_guid = "{0CCE922C-69AE-11D9-BED3-505054503030}"  # Process Termination
    check(f"$guidProcEnd = '{end_guid}'" in s, "sandbox script must name the Process Termination subcategory by GUID")
    check(re.search(r"foreach \(\$g in @\(\$guidProcess, \$guidProcEnd\)\) \{[^\n]*auditpol /set /subcategory:\$g /success:enable", s)
          is not None, "sandbox script must enable process creation and termination auditing")
    # the churn is bounded by count and by time, releases each handle and shares the console
    check(re.search(r"for \(\$i = 1; \$i -le \$count -and \$clock\.Elapsed\.TotalSeconds -lt \$maxSeconds; \$i\+\+\)", s)
          is not None, "the churn loop must be bounded by count and by time")
    for need in ("$p.Dispose()", "$psi.UseShellExecute = $false", "reused_pids", "rem $marker n$i"):
        check(need in s, f"churn: {need!r} missing")
    # the DONE gate covers the churn: every churn check reports a problem, and the drain wait comes before Fluent Bit stops
    for need in (r"Get-ChurnProblem \$churn \$ChurnMinimum \| ForEach-Object \{ Problem \$_ \}",
                 r"Add-ChurnRecord \$churn \$open \$k \$ln \$churnMarker", r"Problem \"Fluent Bit did not reach FBLAB-G02"):
        check(re.search(need, s) is not None, f"churn check missing: {need}")
    wait, stop = s.find("(Wait-Marker "), s.find("Stop-Process -Id $fb.Id")
    check(0 <= wait < stop, "the wait for the post-churn marker must come before Fluent Bit is stopped")
    order = [s.find(f"Step 'FBLAB-{x}'") for x in ("F05", "G01", "G02")]
    check(0 <= order[0] < order[1] < order[2] < wait, "the churn runs after phase F, then the marker, then the wait")

    lab = "\n".join(code_lines(text(SB.parent / "run-lab.ps1")))
    check(f"$guidProcEnd = '{end_guid}'" in lab, "run-lab.ps1 must name the Process Termination subcategory by GUID")
    check("auditpol /set /subcategory:$guidProcEnd /success:enable }" in lab, "run-lab.ps1 must enable process termination auditing")
    check("auditpol /set /subcategory:$guidProcEnd /success:disable /failure:disable" in lab,
          "run-lab.ps1 -Undo without a backup must switch process termination auditing off")
    undo, backup = lab.find("if ($Undo) {"), lab.find("auditpol /backup")
    enable = lab.find("/subcategory:$guidProcEnd /success:enable }")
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
    for src in ("sandbox-capture.ps1", "sysmon-lab.xml", "fb-lab.conf", "Sysmon64.exe", "fluent-bit"):
        check(src in hc, f"staging must copy {src}")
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
                 "no network", "incomplete.txt", "done.txt", "error.txt", "first run 2026-12-08", "no committed scrubber"):
        if need == "containers-disposablevm":
            need = "containers-disposableclientvm"
        check(need in r, f"README must mention {need!r}")
    # the scrub instruction must not point at the dangling B7 notes or claim the labeller accepts this file
    check("b7 notes" not in r, "README must not point at B7 notes that do not exist")


def test_powershell_parses() -> bool:
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        NOTES.append("no PowerShell on this machine, .ps1 parse check SKIPPED")
        return False
    for f in ("sandbox-capture.ps1", "New-SandboxCapture.ps1", "../run-lab.ps1"):
        path = str(SB / f).replace("'", "''")
        cmd = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('" + path +
               "',[ref]$null,[ref]$e); if($e){ $e | ForEach-Object { $_.ToString() }; exit 1 } else { exit 0 }")
        r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True, timeout=60)
        check(r.returncode == 0, f"{f} does not parse: {r.stdout.strip()[:300]} {r.stderr.strip()[:200]}")
    return True


def test_functions_run() -> bool:
    """Execute the script's own functions (loaded from its syntax tree, so the sandbox-only body never runs)."""
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        NOTES.append("no PowerShell on this machine, function execution check SKIPPED")
        return False
    r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                        str(ROOT / "tools" / "lab_sandbox_functions_check.ps1"), str(SB / "sandbox-capture.ps1")],
                       capture_output=True, text=True, timeout=120)
    check(r.returncode == 0 and "functions ok" in r.stdout,
          f"the capture functions failed (exit {r.returncode}): {r.stdout.strip()[:600]} {r.stderr.strip()[:600]}")
    return True


def main() -> int:
    for t in (test_wsb_template, test_inside_script, test_first_run_fixes, test_process_exit_auditing_and_churn,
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
          "process-exit auditing and bounded PID churn, "
          "host script free of state changes, gitignore, README" + (", ps1 parse" if parsed else " (ps1 parse skipped)")
          + (", functions executed" if ran else " (functions not executed)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
