#!/usr/bin/env python3
"""The normal console build, the one in the Docker image, contains nothing of the demo; the demo build does.

Runs three real builds: the normal one is clean, the demo one shows that the detector knows every file of src/demo, and
one of a copy whose imports are written the old way (behind the DEMO constant) is red. Needs Node and npm.
"""
from __future__ import annotations

import contextlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_console_build as ccb  # noqa: E402

APP = ccb.ROOT / ccb.APP
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def vite(app: Path, out: Path, *mode: str) -> None:
    npx = shutil.which("npx")
    assert npx, "npx not found: Node 22 with npm is needed"
    subprocess.run([npx, "vite", "build", *mode, "--outDir", str(out), "--emptyOutDir", "--logLevel", "warn"],
                   cwd=app, check=True)


def red(build, says: str) -> bool:
    """``--normal`` is red and says so when ``build`` stands in for the real build."""
    real, ccb.build_normal = ccb.build_normal, build
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            return ccb.main(["--normal"]) == 1 and says in out.getvalue()
    finally:
        ccb.build_normal = real


def fails(out: Path) -> None:
    raise subprocess.CalledProcessError(1, "npm run build")


check(ccb.main(["--normal"]) == 0, "the normal build contains nothing of the demo")
docker = (ccb.ROOT / "services/ws7-dashboard/Dockerfile").read_text(encoding="utf-8")
check(re.findall(r"^RUN npm run (.*)$", docker, re.M) == ["build"], "the image is made by the command this check runs")

files = {p.name for p in (APP / "src/demo").iterdir()} - {"flag.ts"}
texts = ccb.demo_texts()
check(files == {name for name, only in texts.items() if only}, f"every file of src/demo has texts of its own ({files})")
with tempfile.TemporaryDirectory() as td:
    demo = Path(td) / "demo"
    vite(APP, demo, "--mode", "demo")
    built = "".join(p.read_text(encoding="utf-8") for p in (demo / "assets").glob("*.js"))
    for name in sorted(files):
        check(any(t in built for t in texts[name]), f"the demo build shows the texts of {name}, so a build can be judged")
    check(len(ccb.demo_parts(demo)) == 2, f"the demo's two files are found ({ccb.demo_parts(demo)})")

    # the old way: the branch is removed, the file behind it is still emitted
    app = Path(td) / "app"
    shutil.copytree(APP, app, ignore=shutil.ignore_patterns("node_modules", "dist*"))
    # the junction or link may need rights on Windows, so the copy finds the packages by a real folder there
    try:
        (app / "node_modules").symlink_to(APP / "node_modules", target_is_directory=True)
    except OSError:
        shutil.copytree(APP / "node_modules", app / "node_modules")
    direct = 'import.meta.env.VITE_DEMO === "1"'
    for name in ("src/App.tsx", "src/data/api.ts"):
        text = (app / name).read_text(encoding="utf-8")
        check(text.count(direct) == 1, f"{name} tests the constant itself where it imports the demo")
        text = text.replace(direct, "DEMO")
        if name.endswith("api.ts"):
            text = 'import { DEMO } from "../demo/flag";\n' + text
        (app / name).write_text(text, encoding="utf-8")
    check(red(lambda out: vite(app, out), "carries src/demo/"), "imports behind DEMO are red")
check(red(fails, "does not build"), "a failing build is red")
check(red(lambda out: None, "no index.html"), "a build without a page is red")

if FAILS:
    print(f"[FAIL] console without the demo: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] console without the demo: the normal build has none of it, and a build that has some is red")
