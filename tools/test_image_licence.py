"""Every shipped service image carries the licence (OpenSSF Baseline OSPS-LE-03.02). No Docker needed.

The final stage of each Dockerfile must set org.opencontainers.image.licenses=Apache-2.0 and copy the root LICENSE
to /usr/share/licenses/fengarde/LICENSE. Every Dockerfile in the repository is checked unless EXEMPT names it with
a reason, so a new service cannot skip it. The COPY needs LICENSE in the build context, so it also fails when the
.dockerignore that applies leaves LICENSE out, or a compose file or workflow builds from anywhere but the
repository root.

This reads files only; it builds nothing. That the label and the file are in the image only a real build shows.

Run: python tools/test_image_licence.py
"""
import fnmatch
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LABEL_KEY = "org.opencontainers.image.licenses"
SPDX = "Apache-2.0"
DEST = "/usr/share/licenses/fengarde/LICENSE"
# Dockerfiles that are not shipped images, each with the reason.
EXEMPT = {
    "tools/fuzz/oss-fuzz/Dockerfile": "build environment for Google's OSS-Fuzz: this project publishes and releases no "
                                      "image from it, and it clones the whole repository, LICENSE included",
}
# (workflow, build context) of images that are not FENGARDE's, each with the reason. Other builds there are still checked.
EXEMPT_BUILDS = {
    (".github/workflows/ocsf-server-crosscheck.yml", "ocsf-server"): "the official OCSF validator, built from its own "
                                                                     "repository for that job only and never published",
}


def tree_files(root: Path) -> list[str]:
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
    return sorted(f for f in set(files) if (root / f).is_file())


def is_dockerfile(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    if name.endswith(".dockerignore"):
        return False
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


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
            if (len(paths) == 2 and posixpath.normpath(paths[0]).lstrip("/") == "LICENSE" and paths[1] == DEST
                    and not any(w.startswith("--from") for w in words)):
                copied = True
    out = []
    if label != SPDX:
        out.append(f'final stage needs LABEL {LABEL_KEY}="{SPDX}" (found: {label!r})')
    if not copied:
        out.append(f"final stage needs COPY LICENSE {DEST}")
    return out


def ignores_licence(text: str) -> bool:
    """Whether a .dockerignore leaves the root LICENSE out of the build context (the last matching line wins)."""
    ignored = False
    for line in text.splitlines():
        pattern = line.strip()
        if not pattern or line.startswith("#"):
            continue
        keep = pattern.startswith("!")
        pattern = posixpath.normpath(pattern.lstrip("!").strip()).lstrip("/")
        while pattern.startswith("**/"):
            pattern = pattern[3:]
        if "/" not in pattern and fnmatch.fnmatchcase("LICENSE", pattern):
            ignored = not keep
    return ignored


def check_tree(root: Path, exempt: dict[str, str]) -> tuple[list[str], list[str]]:
    """(Dockerfiles checked, failures) for one source tree."""
    found = [name for name in tree_files(root) if is_dockerfile(name)]
    checked = [name for name in found if name not in exempt]
    fails = []
    for name in checked:
        fails += [f"{name}: {p}" for p in problems((root / name).read_text(encoding="utf-8"))]
        own = root / f"{name}.dockerignore"  # Docker reads this one instead of the root file when it exists
        ignore = own if own.is_file() else root / ".dockerignore"
        if ignore.is_file() and ignores_licence(ignore.read_text(encoding="utf-8")):
            fails.append(f"{name}: {ignore.relative_to(root).as_posix()} leaves LICENSE out of the build context")
    fails += [f"exempt Dockerfile {name} no longer exists: drop it from EXEMPT" for name in exempt if name not in found]
    if not checked:
        fails.append("no shipped Dockerfile found, so nothing was checked")
    return checked, fails


class _ComposeLoader(yaml.SafeLoader):
    """SafeLoader, so plain data only, plus Compose's own tags."""


def _tagged(loader: _ComposeLoader, suffix: str, node: yaml.Node):
    """Compose's !override keeps its value and !reset removes it."""
    if suffix == "reset":
        return None
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)  # type: ignore[arg-type]


_ComposeLoader.add_multi_constructor("!", _tagged)


def compose_contexts(text: str) -> list[tuple[str, str]]:
    """(service, context) of every build one compose file defines, with ${VAR:-default} at its default."""
    found = []
    for service, spec in ((yaml.load(text, Loader=_ComposeLoader) or {}).get("services") or {}).items():
        build = (spec or {}).get("build")
        if isinstance(build, str):
            context = build
        elif isinstance(build, dict) and ("context" in build or "dockerfile" in build):
            context = str(build.get("context", "."))  # an override with neither keeps the base file's context
        else:
            continue
        found.append((service, re.sub(r"\$\{\w+:?-([^}]*)\}", r"\1", context)))
    return found


def workflow_builds(text: str) -> list[tuple[str, bool]]:
    """(what, whether it builds from the repository root) for every image build one workflow runs itself."""
    data = yaml.safe_load(text) or {}
    found = []
    for job in (data.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            elsewhere = any(((level.get("defaults") or {}).get("run") or {}).get("working-directory") for level in (data, job))
            elsewhere = bool(elsewhere or step.get("working-directory"))
            if str(step.get("uses", "")).startswith("docker/build-push-action"):
                context = str((step.get("with") or {}).get("context", "."))
                found.append((f"build-push-action with context {context}", context == "."))
            script = re.sub(r"\\\n\s*", " ", str(step.get("run", "")))
            for command in re.split(r"\n|&&|\|\||;|\|", script):
                command = command.split(" #")[0].strip()
                if command.startswith("#"):
                    continue
                if re.match(r"(cd|pushd)\s", command):
                    elsewhere = True
                if re.search(r"\bdocker\s+(buildx\s+|image\s+)?build\s", command):
                    found.append((command, command.split()[-1] == "." and not elsewhere))
    return found


def check_contexts(root: Path) -> tuple[int, int, list[str]]:
    """(compose builds read, workflow builds read, failures): every build must start at the repository root."""
    composed, direct, fails = 0, 0, []
    for name in tree_files(root):
        path = root / name
        if re.fullmatch(r"(docker-)?compose.*\.ya?ml", path.name):
            for service, context in compose_contexts(path.read_text(encoding="utf-8")):
                composed += 1
                if (path.parent / context).resolve() != root.resolve():
                    fails.append(f"{name}: service {service} builds with context {context!r}, not the repository root, "
                                 "so COPY LICENSE would not find the file")
        elif name.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            for what, at_root in workflow_builds(path.read_text(encoding="utf-8")):
                if (name, what.split()[-1]) in EXEMPT_BUILDS:
                    continue
                direct += 1
                if not at_root:
                    fails.append(f"{name}: keep the build context the repository root (`.` as the last word, no cd): {what}")
    return composed, direct, fails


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
        "./LICENSE": "FROM a\n" + label + copy.replace("COPY ", "COPY ./"),
        "continued lines and flags": f"FROM a\nLABEL x=y \\\n  # note\n  {LABEL_KEY}={SPDX}\nCOPY --chmod=0444 LICENSE {DEST}\n",
        "old label form": f"FROM a\nLABEL {LABEL_KEY} {SPDX}\n" + copy,
    }
    fails = [f"control '{name}' was accepted" for name, text in bad.items() if not problems(text)]
    fails += [f"control '{name}' was rejected: {problems(text)}" for name, text in good.items() if problems(text)]

    for text in ("LICENSE", "*", "**", "**/LICENSE", "/LIC*", "./LICENSE", "!LICENSE\nLICENSE"):
        if not ignores_licence(text):
            fails.append(f"control .dockerignore {text!r} was read as keeping LICENSE")
    for text in ("*.md", "# LICENSE", "docs/LICENSE", "*\n!LICENSE", "**\n!**/LIC*"):
        if ignores_licence(text):
            fails.append(f"control .dockerignore {text!r} was read as leaving LICENSE out")

    compose = ("x-a: &a\n  build: {context: ../services/ws3, dockerfile: Dockerfile}\nservices:\n  anchored: {<<: *a}\n"
               "  short: {build: ../services/ws3}\n  no-context: {build: {dockerfile: Dockerfile}}\n"
               "  default: {build: {context: '${CTX:-..}'}}\n  args-only: {build: {args: [A=1]}}\n  image: {image: x}\n")
    want = [("anchored", "../services/ws3"), ("short", "../services/ws3"), ("no-context", "."), ("default", "..")]
    if sorted(compose_contexts(compose)) != sorted(want):
        fails.append(f"control compose read {compose_contexts(compose)}")

    def step(body: str) -> list[bool]:
        return [at_root for _, at_root in workflow_builds("jobs:\n  j:\n    steps:\n      - " + body)]

    workflows = {
        "run: docker build -f services/x/Dockerfile .": [True],
        "run: |\n          docker buildx build \\\n            --push .": [True],
        "run: docker build -f services/x/Dockerfile services/x": [False],
        "run: cd services/x && docker build .": [False],
        "run: docker build .\n        working-directory: services/x": [False],
        "uses: docker/build-push-action@v6\n        with: {context: services/x}": [False],
        "run: docker compose build": [],
    }
    fails += [f"control workflow {body!r} gave {step(body)}" for body, expected in workflows.items() if step(body) != expected]

    with tempfile.TemporaryDirectory() as tmp:  # an exemption covers one context in one workflow, nothing next to it
        for (workflow, context), _reason in EXEMPT_BUILDS.items():
            for name, folder, count in ((workflow, context, 0), (workflow, "services/x", 1), (".github/workflows/x.yml", context, 1)):
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"jobs:\n  j:\n    steps:\n      - run: docker build -t x {folder}\n", encoding="utf-8")
                if len(found := check_contexts(Path(tmp))[2]) != count:
                    fails.append(f"control 'exempt build' {name} {folder} gave {found}")
                path.unlink()

    with tempfile.TemporaryDirectory() as tmp:  # a new service with a bare Dockerfile, then an ignore file of its own
        service = Path(tmp) / "services" / "ws99-new"
        service.mkdir(parents=True)
        (service / "Dockerfile").write_text("FROM a\n", encoding="utf-8")
        checked, found = check_tree(Path(tmp), {})
        if checked != ["services/ws99-new/Dockerfile"] or len(found) != 2:
            fails.append(f"control 'new service' gave checked={checked} failures={found}")
        (service / "Dockerfile").write_text("FROM a\n" + label + copy, encoding="utf-8")
        (Path(tmp) / ".dockerignore").write_text("LICENSE\n", encoding="utf-8")
        root_ignore = check_tree(Path(tmp), {})[1]
        (service / "Dockerfile.dockerignore").write_text("*.md\n", encoding="utf-8")
        own_ignore = check_tree(Path(tmp), {})[1]
        if len(root_ignore) != 1 or own_ignore:
            fails.append(f"control 'ignore files' gave root={root_ignore} own={own_ignore}")
    return fails


def main() -> int:
    checked, fails = check_tree(ROOT, EXEMPT)
    composed, direct, context_fails = check_contexts(ROOT)
    fails += context_fails
    if not composed or not direct:
        fails.append(f"read {composed} compose builds and {direct} workflow builds: the context check saw nothing")
    head = (ROOT / "LICENSE").read_text(encoding="utf-8")[:300]
    if "Apache License" not in head or "Version 2.0" not in head:
        fails.append(f"LICENSE is not the Apache 2.0 text that the label {SPDX} names")
    fails += controls()
    for fail in fails:
        print(f"[FAIL] {fail}")
    if fails:
        return 1
    print(f"[OK] image licence: {len(checked)} Dockerfiles set {LABEL_KEY}={SPDX} and copy LICENSE to {DEST} "
          f"(read, not built); {composed} compose and {direct} workflow builds start at the repository root; "
          f"exempt: {', '.join([*EXEMPT, *(f'{context} in {workflow}' for workflow, context in EXEMPT_BUILDS)])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
