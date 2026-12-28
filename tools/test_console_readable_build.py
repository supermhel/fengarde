#!/usr/bin/env python3
"""The console's readable build (`make console-readable`) works, and no source map gets into what ships.

Runs three real builds of the console into scratch folders: the normal one (what the Docker image serves) and the demo
one (what the project site serves) carry no source map; the readable one keeps the names of functions, and its maps lead
back to the source files. tools/check_console_build.py finds every form of a source map. Needs Node and npm.
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_console_build as ccb  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "services/ws7-dashboard/app"
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def run(tool: str, *args: str) -> str:
    exe = shutil.which(tool)  # npm.cmd / npx.cmd on Windows, which subprocess does not find by the bare name
    if exe is None:
        sys.exit(f"[FAIL] {tool} not found: the console cannot be built")
    p = subprocess.run([exe, *args], cwd=APP, capture_output=True, text=True, encoding="utf-8")
    if p.returncode:
        sys.exit(f"[FAIL] {tool} {' '.join(args)}: exit {p.returncode}\n{p.stdout}{p.stderr}")
    return p.stdout


def scripts(folder: Path) -> str:
    return "".join(p.read_text(encoding="utf-8") for p in sorted((folder / "assets").glob("*.js")))


# --- the detector ----------------------------------------------------------------------------------------------
for name, text in (("assets/a.js.map", "{}"), ("assets/a.js", "x()\n//# sourceMappingURL=a.js.map"),
                   ("assets/a.css", "a{}/*# sourceMappingURL=data:application/json;base64,e30= */"),
                   ("assets/a.mjs", "//@ sourceMappingURL=a.map"), ("assets/a.cjs", "//# sourceMappingURL=a.map"),
                   ("assets/A.JS", "//# sourceMappingURL=a.map"), ("a.htm", "<script>//# sourceMappingURL=a.map</script>"),
                   ("assets/a.js.MAP", "{}"), ("assets/a.js.map.gz", "x"), ("assets/a.js.map.br", "x"), ("assets/a.js.gz", "x"),
                   ("assets/a.js", "function App() {}\nfunction Overview() {}\nfunction Alarms() {}")):
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "assets").mkdir()
        (Path(td) / "assets/clean.js").write_text("x()", encoding="utf-8")
        (Path(td) / "assets/own.js").write_text("function App() {}\nfunction Overview() {}", encoding="utf-8")
        check(ccb.source_maps(Path(td)) == [], "a folder without a source map passes")
        (Path(td) / name).write_text(text, encoding="utf-8")
        found = ccb.source_maps(Path(td))
        check(len(found) == 1 and name in found[0], f"{name} is found ({found})")
check(ccb.source_maps(ROOT / "docs") == [], "no source map under docs/, the published site")
real = ccb.source_maps
ccb.source_maps = lambda folder: ["planted.js.map"]
with contextlib.redirect_stdout(io.StringIO()) as said:
    code = ccb.main([])
ccb.source_maps = real
check(code == 1 and "planted.js.map" in said.getvalue(), "a source map makes tools/check_console_build.py red")

# --- one command, the same in the Makefile and in the guide ------------------------------------------------------
command = re.search(r"^\tcd services/ws7-dashboard/app && npx (vite build .*)$",
                    (ROOT / "Makefile").read_text(encoding="utf-8"), re.M)
guide = (ROOT / "docs/guides/console-debugging.md").read_text(encoding="utf-8")
check(command and command[1].split().count("dist-readable") == 1, "the Makefile's command names its output folder once")
check(command and f"npx {command[1]}" in guide, "the guide gives the Makefile's command for machines without make")

# --- the image takes the normal build and nothing else -----------------------------------------------------------


def image(dockerfile: str) -> list[list[str]]:
    """Per stage, every instruction that puts files into it."""
    stages: list[list[str]] = []
    for line in re.sub(r"\\\n", " ", re.sub(r"^\s*#.*\n", "", dockerfile, flags=re.M)).splitlines():
        word, _, rest = line.strip().partition(" ")
        if word.upper() == "FROM":
            stages.append([])
        elif word.upper() in ("COPY", "ADD", "RUN"):
            stages[-1].append(f"{word.upper()} {' '.join(rest.split())}")
    return stages


SHIPS = ["COPY --from=console /build/dist/ /usr/share/nginx/html/",
         "COPY services/ws7-dashboard/templates/default.conf.template /etc/nginx/templates/default.conf.template",
         "RUN touch /etc/nginx/dashboard.htpasswd", "COPY LICENSE /usr/share/licenses/fengarde/LICENSE"]
docker = (ROOT / "services/ws7-dashboard/Dockerfile").read_text(encoding="utf-8")
stages = image(docker)
check(len(stages) == 2 and [i for i in stages[0] if i.startswith("RUN")] == ["RUN npm ci --no-audit --no-fund", "RUN npm run build"]
      and stages[1] == SHIPS, "the image is made by `npm run build` and takes its output folder and nothing else of the console")
for more in ("COPY services/ws7-dashboard/app/dist-readable /usr/share/nginx/html/debug", "copy --from=console /build/src /x",
             "ADD services/ws7-dashboard/app/dist-readable /x", "COPY \\\n  services/ws7-dashboard/app/dist-readable /x",
             "RUN --mount=from=console,target=/b cp -r /b/build /x"):
    check(image(docker + more + "\n")[1] != SHIPS, f"one more instruction in the image is seen ({more})")

# --- three real builds -------------------------------------------------------------------------------------------
if not (APP / "node_modules").is_dir():
    run("npm", "ci", "--no-audit", "--no-fund")
with tempfile.TemporaryDirectory() as td:
    normal, demo, readable = (Path(td) / n for n in ("normal", "demo", "readable"))
    package = json.loads((APP / "package.json").read_text(encoding="utf-8"))["scripts"]
    for script, out in (("build", normal), ("build:demo", demo)):
        vite = package[script].rpartition(" && ")[2].split()  # the options that ship, into a scratch folder
        check(vite[:2] == ["vite", "build"], f"`npm run {script}` ends in a vite build ({package[script]})")
        # a second --outDir would make a list of the two, so the script's own one goes
        if "--outDir" in vite:
            del vite[vite.index("--outDir"):vite.index("--outDir") + 2]
        run("npx", *(a for a in vite if a != "--emptyOutDir"), "--outDir", str(out), "--emptyOutDir")
        check(ccb.source_maps(out) == [], f"`npm run {script}` makes no source map")
        check("function App(" not in scripts(out), f"`npm run {script}` is minified")
    if command:
        run("npx", *(str(readable) if a == "dist-readable" else a for a in command[1].split()))  # a path may have a space
        check("function App(" in scripts(readable), "the readable build keeps the names of functions")
        maps = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in (readable / "assets").glob("*.js.map")}
        check({p.name + ".map" for p in (readable / "assets").glob("*.js")} == set(maps) and maps,
              f"each script has its map ({sorted(maps)})")
        sources = {re.sub(r"^.*/src/", "src/", s): text for m in maps.values()
                   for s, text in zip(m["sources"], m["sourcesContent"], strict=True)}
        check(sources.get("src/App.tsx") == (APP / "src/App.tsx").read_text(encoding="utf-8"),
              "the maps carry the source text, App.tsx word for word")
        built = next((p for p in (readable / "assets").glob("*.js") if "function App(" in p.read_text(encoding="utf-8")))
        line = built.read_text(encoding="utf-8").split("function App(")[0].count("\n")
        origin = run("node", "-e", "const {SourceMap}=require('module');const fs=require('fs');"
                     "const e=new SourceMap(JSON.parse(fs.readFileSync(process.argv[1],'utf8'))).findEntry(+process.argv[2],0);"
                     "console.log(e.originalSource+':'+(e.originalLine+1))", str(built) + ".map", str(line)).strip()
        where = origin.rpartition(":")
        app_lines = (APP / "src/App.tsx").read_text(encoding="utf-8").splitlines()
        check(where[0].endswith("src/App.tsx") and "function App(" in app_lines[int(where[2]) - 1],
              f"a line of the built script leads to its line in the source ({origin})")
        check(len(ccb.source_maps(readable)) >= 2 * len(maps), "the readable build would be refused as a published one")

if FAILS:
    print(f"[FAIL] console readable build: {len(FAILS)} check(s) failed")
    sys.exit(1)
print("[OK] console readable build: names and source maps lead back to the source; the normal and the demo build have none; "
      "a source map in what is published is red")
