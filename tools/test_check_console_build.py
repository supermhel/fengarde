#!/usr/bin/env python3
"""tools/check_console_build.py: docs/console must match its recorded build of the console source.

Covers: the repository itself passes; a changed, added or removed source file fails with the rebuild command; a
changed docs/console file with unchanged source fails; a rebuild that rewrote the stamp passes; the stamp
round-trips; a malformed stamp line is refused; CRLF in a working-tree text file does not change its blob id
(the stamp is the same on Windows and Linux).
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_console_build as ccb  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


# --- the repository itself -------------------------------------------------------------------------------------
check(ccb.main([]) == 0, "the repository's docs/console matches its recorded build")
actual = ccb.current()
check(len(actual["input"]) > 10 and any(p.endswith("/package-lock.json") for p in actual["input"]),
      "the inputs are the tracked console source, including the lock file")
check("docs/console/index.html" in actual["output"], "the outputs are the files under docs/console")

# --- compare ---------------------------------------------------------------------------------------------------
rec = {"input": {"app/src/a.ts": "1" * 40, "app/src/demo/f.json": "2" * 40},
       "output": {"docs/console/index.html": "3" * 40, "docs/console/assets/index-x.js": "4" * 40}}


def variant(**changes):
    v = {k: dict(d) for k, d in rec.items()}
    for kind, edits in changes.items():
        for path, blob in edits.items():
            if blob is None:
                v[kind].pop(path)
            else:
                v[kind][path] = blob
    return v


check(ccb.compare(rec, variant()) == [], "an unchanged listing passes")
probs = ccb.compare(rec, variant(input={"app/src/demo/f.json": "9" * 40}))
check(len(probs) == 1 and "app/src/demo/f.json" in probs[0] and "build:demo" in probs[0] and "--write" in probs[0],
      f"a changed demo fixture with the old bundle fails and names the fix ({probs})")
probs = ccb.compare(rec, variant(input={"app/src/new.ts": "5" * 40}))
check(len(probs) == 1 and "app/src/new.ts" in probs[0], f"an added source file fails ({probs})")
probs = ccb.compare(rec, variant(input={"app/src/a.ts": None}))
check(len(probs) == 1 and "app/src/a.ts" in probs[0], f"a removed source file fails ({probs})")
probs = ccb.compare(rec, variant(output={"docs/console/assets/index-x.js": "6" * 40}))
check(len(probs) == 1 and "although the source did not change" in probs[0],
      f"a hand-edited docs/console with unchanged source fails ({probs})")
probs = ccb.compare(rec, variant(input={"app/src/a.ts": "7" * 40}, output={"docs/console/index.html": "8" * 40}))
check(len(probs) == 1 and "source changed" in probs[0], f"a rebuild without --write fails once, on the source ({probs})")
rebuilt = variant(input={"app/src/a.ts": "7" * 40}, output={"docs/console/index.html": "8" * 40})
check(ccb.compare(ccb.parse(ccb.render(rebuilt)), rebuilt) == [], "a rebuild that rewrote the stamp passes")

# --- the stamp format ------------------------------------------------------------------------------------------
check(ccb.parse(ccb.render(rec)) == rec, "the stamp round-trips")
check(ccb.parse(ccb.render(rec) + "\n# a comment\n") == rec, "blank and comment lines are ignored")
try:
    ccb.parse("input 1111\n")
    bad = "accepted"
except ValueError as exc:
    bad = str(exc)
check("line 1" in bad, f"a malformed stamp line is refused ({bad})")

# --- line endings: the blob id is what git would store ---------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / ".gitattributes").write_bytes(b"* text=auto eol=lf\n")
    app = root / ccb.APP
    app.mkdir(parents=True)
    (root / ccb.OUT).mkdir(parents=True)
    (app / "a.ts").write_bytes(b"export const a = 1;\n")
    (root / ccb.OUT / "index.html").write_bytes(b"<html></html>\n")
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    lf = ccb.current(root)
    (app / "a.ts").write_bytes(b"export const a = 1;\r\n")
    crlf = ccb.current(root)
    check(lf == crlf and len(lf["input"]) == 1 and len(lf["output"]) == 1,
          f"CRLF in a working-tree text file gives the same blob ids ({lf} vs {crlf})")
    (app / "a.ts").write_bytes(b"export const a = 2;\n")
    check(ccb.compare(lf, ccb.current(root)) != [], "a real content change is still seen")

if FAILS:
    print(f"[FAIL] console build check: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] console build check: docs/console matches its recorded build; changed, added or removed source, a "
      "hand-edited bundle and a rebuild without --write all fail; stamp round-trips; line endings do not matter")
