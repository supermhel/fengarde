"""Every shipped service image carries the licence (OpenSSF Baseline OSPS-LE-03.02). No Docker needed.

The final stage of each Dockerfile must set org.opencontainers.image.licenses=Apache-2.0 and copy the root LICENSE
to /usr/share/licenses/fengarde/LICENSE. Every Dockerfile in the repository is checked unless EXEMPT names it with
a reason, so a new service cannot skip it.

This reads the Dockerfiles only; it builds nothing. That the build finds LICENSE in its context, and that the label
and file are in the image, only a real build shows.

Run: python tools/test_image_licence.py
"""
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LABEL_KEY = "org.opencontainers.image.licenses"
SPDX = "Apache-2.0"
DEST = "/usr/share/licenses/fengarde/LICENSE"
# Dockerfiles that are not shipped images, each with the reason.
EXEMPT = {
    "tools/fuzz/oss-fuzz/Dockerfile": "build environment for Google's OSS-Fuzz: this project publishes and releases no "
                                      "image from it, and it clones the whole repository, LICENSE included",
}


def is_dockerfile(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    if name.endswith(".dockerignore"):
        return False
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def find_dockerfiles(root: Path) -> list[str]:
    """Tracked and new-but-not-ignored files (git), or every file when there is no checkout (a source tarball)."""
    try:
        out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root,
                             capture_output=True, encoding="utf-8", check=True).stdout
        files = [f for f in out.split("\0") if f]
    except (OSError, subprocess.CalledProcessError):
        files = []
    if not files:
        skip = {".git", ".claude", "node_modules"}
        files = [p.relative_to(root).as_posix() for p in root.rglob("*") if not skip & set(p.relative_to(root).parts)]
    return sorted(f for f in set(files) if is_dockerfile(f) and (root / f).is_file())


def instructions(text: str) -> list[tuple[str, str]]:
    """(KEYWORD, arguments) pairs, with continuation lines joined and comment lines dropped, as Docker does."""
    found: list[tuple[str, str]] = []
    pending = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        parts = (pending + stripped).split(None, 1)
        pending = ""
        found.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return found


def problems(text: str) -> list[str]:
    """What the shipped (final) stage of one Dockerfile lacks."""
    steps = instructions(text)
    starts = [i for i, (key, _) in enumerate(steps) if key == "FROM"]
    if not starts:
        return ["no FROM line"]
    label, copied = None, False
    for key, args in steps[starts[-1]:]:
        if key == "LABEL":
            tokens = shlex.split(args)
            if tokens and "=" not in tokens[0]:  # the old form: LABEL key value
                tokens = [f"{tokens[0]}={' '.join(tokens[1:])}"]
            for token in tokens:
                name, _, value = token.partition("=")
                if name == LABEL_KEY:
                    label = value  # the last one wins
        elif key == "COPY":
            words = args.split()
            paths = [w for w in words if not w.startswith("--")]
            if paths == ["LICENSE", DEST] and not any(w.startswith("--from") for w in words):
                copied = True
    out = []
    if label != SPDX:
        out.append(f'final stage needs LABEL {LABEL_KEY}="{SPDX}" (found: {label!r})')
    if not copied:
        out.append(f"final stage needs COPY LICENSE {DEST}")
    return out


def check_tree(root: Path, exempt: dict[str, str]) -> tuple[list[str], list[str]]:
    """(Dockerfiles checked, failures) for one source tree."""
    found = find_dockerfiles(root)
    checked = [name for name in found if name not in exempt]
    fails = [f"{name}: {p}" for name in checked for p in problems((root / name).read_text(encoding="utf-8"))]
    fails += [f"exempt Dockerfile {name} no longer exists: drop it from EXEMPT" for name in exempt if name not in found]
    if not checked:
        fails.append("no shipped Dockerfile found, so nothing was checked")
    return checked, fails


def controls() -> list[str]:
    """The check itself: it must reject each broken form and accept each good one."""
    label = f'LABEL {LABEL_KEY}="{SPDX}"\n'
    copy = f"COPY LICENSE {DEST}\n"
    bad = {
        "no label": "FROM a\n" + copy,
        "no copy": "FROM a\n" + label,
        "another licence": "FROM a\n" + label.replace(SPDX, "MIT") + copy,
        "a later label overrides": "FROM a\n" + label + copy + label.replace(SPDX, "MIT"),
        "commented out": "FROM a\n# " + label + "# " + copy,
        "only in the build stage": "FROM a AS build\n" + label + copy + "FROM b\n",
        "copied from another stage": "FROM a AS build\nFROM b\n" + label + copy.replace("COPY ", "COPY --from=build "),
        "another destination": "FROM a\n" + label + copy.replace(DEST, "/tmp/LICENSE"),
    }
    good = {
        "plain": "FROM a\n" + label + copy,
        "continued lines and flags": f"FROM a\nLABEL x=y \\\n  # note\n  {LABEL_KEY}={SPDX}\nCOPY --chmod=0444 LICENSE {DEST}\n",
        "old label form": f"FROM a\nLABEL {LABEL_KEY} {SPDX}\n" + copy,
    }
    fails = [f"control '{name}' was accepted" for name, text in bad.items() if not problems(text)]
    fails += [f"control '{name}' was rejected: {problems(text)}" for name, text in good.items() if problems(text)]
    with tempfile.TemporaryDirectory() as tmp:  # a new service with a bare Dockerfile is found and rejected
        service = Path(tmp) / "services" / "ws99-new"
        service.mkdir(parents=True)
        (service / "Dockerfile").write_text("FROM a\n", encoding="utf-8")
        checked, found = check_tree(Path(tmp), {})
        if checked != ["services/ws99-new/Dockerfile"] or len(found) != 2:
            fails.append(f"control 'new service' gave checked={checked} failures={found}")
    return fails


def main() -> int:
    checked, fails = check_tree(ROOT, EXEMPT)
    head = (ROOT / "LICENSE").read_text(encoding="utf-8")[:300]
    if "Apache License" not in head or "Version 2.0" not in head:
        fails.append(f"LICENSE is not the Apache 2.0 text that the label {SPDX} names")
    fails += controls()
    for fail in fails:
        print(f"[FAIL] {fail}")
    if fails:
        return 1
    print(f"[OK] image licence: {len(checked)} Dockerfiles set {LABEL_KEY}={SPDX} and copy LICENSE to {DEST} "
          f"(read, not built); exempt: {', '.join(EXEMPT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
