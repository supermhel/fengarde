#!/usr/bin/env python3
"""Rebuild ``tools/scrub_public_words.txt``, the words ``scrub_capture.py`` may pass without a person seeing them.

    python tools/build_public_words.py --sysmon <folder>\\Sysmon64.exe      (Windows only)

Every word comes from text that Microsoft ships (message tables, version strings and file
names of Windows, the help of its commands, its cmdlets, and Sysmon's messages) or from the
committed scripts of the lab kit, named one by one in KIT. No capture is read, and none may
be: a word that is on the list because a capture holds it would hide exactly what the list is
for. Files whose version string does not name Microsoft are skipped, so that installed software
does not show. The help comes from System32: its programs are started by full path, and a command
that has no file there (one built into cmd) by its name, with a PATH of System32 and the
PowerShell folder only. ``git``, which reads the kit, is the one program from your own PATH.
Run it again when the lab kit changes; until then its new words are listed for review, which is safe.
"""
from __future__ import annotations

import argparse
import ctypes as C
import os
import re
import struct
import subprocess
import sys
from ctypes import wintypes as W
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

TARGET = Path(__file__).resolve().parent / "scrub_public_words.txt"
SYSTEM32 = Path(r"C:\Windows\System32")
LANGUAGES = ("de-DE", "en-US")
RT_MESSAGETABLE, RT_VERSION = 11, 16
# the events the scrubber accepts
SECURITY = frozenset((4624, 4625, 4634, 4648, 4672, 4688, 4689, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4729, 4732, 4733, 4738,
                      4798, 4799, 5379))
KIT = tuple(f"lab/windows/{name}" for name in (
    "fb-lab.conf", "fblab-common.ps1", "fblab-plan.json", "fblab-workload.ps1", "run-lab.ps1", "sysmon-lab.xml",
    "sandbox/New-SandboxCapture.ps1", "sandbox/fengarde-capture.wsb.template", "sandbox/sandbox-capture.ps1",
    "sandbox/start-capture.cmd"))
HELP = """
$32 = "$env:SystemRoot\\System32"
$names = @(& "$32\\cmd.exe" /c "$32\\help.exe" | ForEach-Object { $_; if ($_ -cmatch '^([A-Z]{2,12})\\s') { $Matches[1] } })
$run = @($names | Where-Object { $_ -cmatch '^[A-Z]{2,12}$' -and $_ -notin 'EXIT', 'GRAFTABL', 'DISKPART', 'WMIC', 'SC' })
$names
foreach ($n in $run + 'reg', 'net', 'whoami', 'wevtutil', 'certutil', 'netstat', 'ipconfig', 'timeout', 'where') {
  $file = "$32\\$n.exe", "$32\\$n.com" | Where-Object { Test-Path $_ } | Select-Object -First 1   # none: built into cmd
  if (-not $file) { $file = $n }
  & "$32\\cmd.exe" /c "$file /? < nul 2>&1" | Select-Object -First 400
}"""
CMDLETS = """
$m = 'Core', 'Management', 'Utility', 'Security', 'LocalAccounts', 'Diagnostics' | ForEach-Object { "Microsoft.PowerShell.$_" }
Get-Command -CommandType Cmdlet -Module $m | ForEach-Object { $_.Name; $_.Parameters.Keys }
& "$PSHOME\\powershell.exe" -? | Out-String"""


def _resources(path: Path, kind: int) -> Iterator[bytes]:
    k: Any = getattr(C, "WinDLL")("kernel32")
    proc: Any = getattr(C, "WINFUNCTYPE")
    for name, result, args in (("LoadLibraryExW", W.HMODULE, [W.LPCWSTR, W.HANDLE, W.DWORD]),
                               ("FindResourceExW", W.HANDLE, [W.HMODULE, C.c_void_p, C.c_void_p, W.WORD]),
                               ("LoadResource", W.HANDLE, [W.HMODULE, W.HANDLE]), ("LockResource", C.c_void_p, [W.HANDLE]),
                               ("SizeofResource", W.DWORD, [W.HMODULE, W.HANDLE]), ("FreeLibrary", W.BOOL, [W.HMODULE])):
        getattr(k, name).restype, getattr(k, name).argtypes = result, args
    names = proc(W.BOOL, W.HMODULE, C.c_void_p, C.c_void_p, C.c_void_p)
    languages = proc(W.BOOL, W.HMODULE, C.c_void_p, C.c_void_p, W.WORD, C.c_void_p)
    k.EnumResourceNamesW.argtypes = [W.HMODULE, C.c_void_p, names, C.c_void_p]
    k.EnumResourceLanguagesW.argtypes = [W.HMODULE, C.c_void_p, C.c_void_p, languages, C.c_void_p]
    module = k.LoadLibraryExW(str(path), None, 0x2 | 0x20)   # as data only: no code of the file runs
    if not module:
        return
    found: list[tuple[int, int]] = []

    def on_name(mod: int, res_type: int, name: int, _: object) -> bool:
        def on_language(_mod: int, _type: int, which: int, language: int, __: object) -> bool:
            found.append((which, language))
            return True
        k.EnumResourceLanguagesW(mod, res_type, name, languages(on_language), None)
        return True

    k.EnumResourceNamesW(module, kind, names(on_name), None)
    for which, language in found:
        handle = k.FindResourceExW(module, kind, which, language)
        if handle:
            yield C.string_at(k.LockResource(k.LoadResource(module, handle)), k.SizeofResource(module, handle))
    k.FreeLibrary(module)


def messages(path: Path, wanted: Optional[Callable[[int], bool]] = None) -> Iterator[str]:
    for table in _resources(path, RT_MESSAGETABLE):
        for block in range(struct.unpack_from("<I", table)[0]):
            low, high, offset = struct.unpack_from("<III", table, 4 + 12 * block)
            for number in range(low, high + 1):
                size, wide = struct.unpack_from("<HH", table, offset)
                raw, offset = table[offset + 4:offset + size], offset + size
                if wanted is None or wanted(number & 0xFFFF):
                    text = raw.decode("utf-16-le" if wide & 1 else "latin-1", "ignore")
                    yield re.sub(r"%(?:[ntrb]|\d+(?:![^!]*!)?)", " ", text)   # %n and %t are a line break and a tab, not letters


def version_strings(path: Path) -> dict[str, str]:
    text = "".join(raw.decode("utf-16-le", "ignore") for raw in _resources(path, RT_VERSION))
    keys = ("CompanyName", "FileDescription", "ProductName", "OriginalFilename", "InternalName")
    return {key: m[1] for key in keys for m in [re.search(key + r"\0+([^\0]+)", text)] if m}


def file_strings() -> Iterator[str]:
    for path in sorted(SYSTEM32.glob("*.exe")):
        own = version_strings(path)
        if not own.get("CompanyName", "").startswith("Microsoft"):
            continue
        yield path.name
        yield from own.values()
        for language in LANGUAGES:
            mui = SYSTEM32 / language / (path.name + ".mui")
            if mui.exists():
                yield from version_strings(mui).values()


def powershell(script: str) -> str:
    prefix = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
    home = SYSTEM32 / "WindowsPowerShell" / "v1.0"
    # a command that is started by its name is looked for in System32 only, whatever the caller's PATH;
    # PowerShell itself adds its module folder in Program Files
    env = {**os.environ, "PATH": f"{SYSTEM32};{home}", "PATHEXT": ".COM;.EXE", "PSModulePath": str(home / "Modules")}
    done = subprocess.run([str(home / "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", prefix + script],
                          capture_output=True, stdin=subprocess.DEVNULL, check=False, cwd=SYSTEM32, env=env)
    return done.stdout.decode("utf-8", "replace")


def kit_texts() -> Iterator[str]:
    """The kit as it is committed: a local change, or a file that lies beside it, adds nothing."""
    for name in KIT:
        yield subprocess.run(["git", "-C", str(TARGET.parent.parent), "show", f"HEAD:{name}"],
                             capture_output=True, check=True).stdout.decode("utf-8-sig")


def words(texts: Iterable[str], shortest: int) -> set[str]:
    """Letters and digits only. Numbers and long hex runs stay out: a person has to see those. So do the pieces of a
    word that lost a letter ("J\ufffdger"): they would hide the same pieces of a name."""
    found = {w.casefold() for text in texts for w in re.findall(r"(?<![^\W_])(?<!\ufffd)[^\W_]+(?![^\W_])(?!\ufffd)", text)}
    return {w for w in found if len(w) >= shortest and not w.isdigit()
            and not (re.fullmatch(r"[0-9a-f]{6,}", w) and re.search(r"\d", w))}


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--sysmon", required=True, type=Path, help="Sysmon64.exe from the Sysinternals page")
    args = ap.parse_args()
    if sys.platform != "win32":
        print("this script reads files of Windows; run it there", file=sys.stderr)
        return 2
    events: list[str] = []
    for language in LANGUAGES:
        folder = SYSTEM32 / language
        events += messages(folder / "adtschema.dll.mui", SECURITY.__contains__)
        events += messages(folder / "msobjs.dll.mui")
        events += messages(folder / "netevent.dll.mui", {7023, 10016}.__contains__)
        events += messages(folder / "services.exe.mui", {7023}.__contains__)
    sections = (
        ("message tables of adtschema.dll (the events the scrubber accepts), msobjs.dll, netevent.dll and services.exe,"
         " German and English", words(events, 3)),
        ("message table of Sysmon64.exe (Sysinternals)", words(messages(args.sysmon), 3)),
        ("file names and version strings of the .exe files in C:\\Windows\\System32 whose company is Microsoft,"
         " German and English", words(file_strings(), 3)),
        ("output of `help` and of `<command> /?` for the commands it lists, and for reg, net, whoami, wevtutil, certutil,"
         " netstat, ipconfig, timeout and where", words([powershell(HELP)], 2)),
        ("names and parameters of the cmdlets in the Microsoft.PowerShell.* modules of Windows PowerShell 5.1,"
         " and `powershell -?`", words([powershell(CMDLETS)], 2)),
        ("the committed files of the lab kit in lab/windows that KIT in tools/build_public_words.py names",
         words(kit_texts(), 3)),
    )
    lines = ["# Words that are the same on every Windows machine. Written by tools/build_public_words.py; do not edit by hand.",
             "# No word is here because a capture holds it. A section starts with [the source of its words]; a word that",
             "# several sources share stands in the first one. The scrubber takes public words from this file only."]
    seen: set[str] = set()
    for source, found in sections:
        lines += ["", f"[{source}]"]
        row = ""
        for word in sorted(found - seen):
            if len(row) + len(word) > 140:
                lines.append(row)
                row = ""
            row += (" " if row else "") + word
        lines.append(row)
        print(f"{len(found - seen):6} new words from {source[:70]}")
        seen |= found
    TARGET.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
