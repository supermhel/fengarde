"""RD1: static checks for the Windows Sandbox capture kit (lab/windows/sandbox/).

The kit is run by the owner on Windows; CI cannot run it. This pins what can be
checked without a sandbox: the .wsb template is well-formed XML and keeps its
isolation (no network, no clipboard, exactly two mapped folders, the input one
read-only, no host path baked in), the in-sandbox script refuses to run outside
Windows Sandbox and makes no network or host-path access, every step marker the
README promises exists in the script, the staging script copies only the lab
files, the .gitignore keeps tools, captures and the generated config out of git,
and (where a PowerShell is installed) every .ps1 parses.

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


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def text(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_wsb_template():
    raw = text(SB / "fengarde-capture.wsb.template")
    root = ET.fromstring(raw)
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
    check("WDAGUtilityAccount" in s and "Refusing to run" in s, "script must refuse to run outside Windows Sandbox")
    # the guard comes before the first state change
    guard = s.index("Refusing to run")
    for change in ("auditpol /set", "net user", "-accepteula", "Set-ItemProperty"):
        check(s.index(change) > guard, f"'{change}' must come after the sandbox guard")
    # no network and no host access
    for bad in (r"Invoke-WebRequest", r"Invoke-RestMethod", r"Start-BitsTransfer", r"curl\b", r"wget\b",
                r"https?://", r"\$env:USERPROFILE", r"\$env:HOMEPATH", r"[A-Za-z]:\\Users\\"):
        check(not re.search(bad, s, re.I), f"in-sandbox script must not contain {bad!r}")
    # every documented phase and marker exists, plus the manifest and the shutdown
    for marker in ("FBLAB-A01", "FBLAB-B01", "FBLAB-B02", "FBLAB-B03", "FBLAB-C01", "FBLAB-C02", "FBLAB-D01",
                   "FBLAB-D02", "FBLAB-E01", "FBLAB-E02", "FBLAB-E03", "FBLAB-E04", "FBLAB-E05", "FBLAB-F01",
                   "FBLAB-F02", "FBLAB-F03", "FBLAB-F04", "FBLAB-F05"):
        check(marker in s, f"step marker {marker} missing")
    for needle in ("sequence-manifest.json", "environment.json", "SHA256SUMS.txt", "DONE.txt", "ERROR.txt",
                   "expected_edges", "shutdown /s"):
        check(needle in s, f"{needle} missing from the in-sandbox script")
    # the sandbox only ever reads C:\fb-in and writes C:\fb-out
    check(len(re.findall(r"Copy-Item[^\n]*\$outD", s)) >= 2, "outputs must be copied to $outD")
    # Sysmon loopback-only connection, nothing external
    check("127.0.0.1" in s and "49321" in s, "network phase must stay on loopback")


def test_host_script_and_files():
    h = text(SB / "New-SandboxCapture.ps1")
    check("WindowsSandbox.exe" in h and "Containers-DisposableClientVM" in h, "host script must name the feature and exe")
    for src in ("sandbox-capture.ps1", "sysmon-lab.xml", "fb-lab.conf", "Sysmon64.exe", "fluent-bit"):
        check(src in h, f"staging must copy {src}")
    check("Remove-Item -LiteralPath $staging" in h, "staging must be recreated every run")
    check(re.search(r"output\\run-\$stamp", h) is not None, "each run needs its own output folder")
    check(not re.search(r"Invoke-WebRequest|Start-BitsTransfer|curl\b|https?://", h), "host script must not download anything")
    check("Get-FileHash" in h, "host script must print the tool hashes")
    cmdf = text(SB / "start-capture.cmd")
    check("New-SandboxCapture.ps1" in cmdf and "%~dp0" in cmdf, "start-capture.cmd must call the host script by its own path")
    gi = text(SB / ".gitignore").split()
    for g in ("tools/", "staging/", "output/", "*.generated.wsb"):
        check(g in gi, f".gitignore must list {g}")
    check((ROOT / "lab" / "windows" / "sysmon-lab.xml").exists() and (ROOT / "lab" / "windows" / "fb-lab.conf").exists(),
          "the shared lab configs the sandbox stages must exist")


def test_readme():
    r = text(SB / "README.md")
    for need in ("Enable-WindowsOptionalFeature", "Containers-DisposableClientVM", "start-capture.cmd", "double-click",
                 "scrub", "owner", "Does not run", "tools\\Sysmon64.exe", r"tools\fluent-bit\bin\fluent-bit.exe",
                 "no network"):
        if need == "Does not run":
            check("Claude does not" in r, "README must say the owner runs it, not Claude")
        else:
            check(need.lower() in r.lower(), f"README must mention {need!r}")


def test_powershell_parses():
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        print("note: no PowerShell on this machine; skipping the .ps1 parse check")
        return
    for f in ("sandbox-capture.ps1", "New-SandboxCapture.ps1"):
        path = str(SB / f).replace("'", "''")
        cmd = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('" + path +
               "',[ref]$null,[ref]$e); if($e){ $e | ForEach-Object { $_.ToString() }; exit 1 } else { exit 0 }")
        r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True, timeout=60)
        check(r.returncode == 0, f"{f} does not parse: {r.stdout.strip()[:300]} {r.stderr.strip()[:200]}")


def main() -> int:
    for t in (test_wsb_template, test_inside_script, test_host_script_and_files, test_readme, test_powershell_parses):
        t()
    if FAILS:
        print(f"[FAIL] lab sandbox kit: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("[OK] lab sandbox kit: wsb isolation, sandbox-only guard, no network or host access, 18 step markers, "
          "host staging, gitignore, README, ps1 parse")
    return 0


if __name__ == "__main__":
    sys.exit(main())
