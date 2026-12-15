"""Gate: every service docker-compose.ha.yml runs or overrides has a restart policy (review-327 R3-2).

Scope: services the HA file defines. Base-only services it never mentions (today the one-shot init jobs) are not
checked here.

Without one, a Docker daemon or host restart brings the app services back (they carry `unless-stopped`) but not the
Redis nodes, Sentinels or OpenSearch nodes, so every bus service crash-loops. `depends_on` ordering does not apply to
restart-policy restarts, so it cannot cover this.

Reads infra/docker-compose.ha.yml as text (its `!override` tags need no YAML loader). For each service it defines that is
not switched off under HA (`profiles: [standard]`), the restart policy is the HA block's own `restart:`, else the same
service's `restart:` in infra/docker-compose.yml. Long-running services need `unless-stopped`; the one-shot jobs in
ONE_SHOTS need `"no"`. `docker kill` (what ha-live and the chaos tools do) counts as a manual stop, so `unless-stopped`
does not undo their kills. `--self-test` proves the check fails on a missing, a wrong and an unexpected "no" policy.
"""
from __future__ import annotations

import pathlib
import re
import sys

ONE_SHOTS = {"provision-ha"}
SERVICE = re.compile(r"^  ([A-Za-z0-9_.-]+):\s*(?:#.*)?$")
RESTART = re.compile(r"^    restart:\s*(.+?)\s*(?:#.*)?$")
PROFILES = re.compile(r"^    profiles:\s*\[([^\]]*)\]")


def blocks(text: str) -> dict[str, list[str]]:
    """Service name -> the lines of its block, for the top-level `services:` map."""
    out: dict[str, list[str]] = {}
    inside = False
    name = None
    for ln in text.splitlines():
        if re.match(r"^\S", ln):
            inside = ln.startswith("services:")
            name = None
            continue
        if not inside:
            continue
        m = SERVICE.match(ln)
        if m:
            name = m.group(1)
            out[name] = []
        elif name is not None:
            out[name].append(ln)
    return out


def field(lines: list[str], rx: re.Pattern[str]) -> str | None:
    for ln in lines:
        m = rx.match(ln)
        if m:
            return m.group(1).strip().strip("'\"")
    return None


def problems(ha_text: str, base_text: str) -> list[str]:
    ha, base = blocks(ha_text), blocks(base_text)
    bad = []
    for name, lines in ha.items():
        profiles = [p.strip() for p in (field(lines, PROFILES) or "").split(",") if p.strip()]
        if profiles and "ha" not in profiles:
            continue  # switched off under HA (the single-instance redis/opensearch/...)
        policy = field(lines, RESTART) or field(base.get(name, []), RESTART)
        want = "no" if name in ONE_SHOTS else "unless-stopped"
        if policy != want:
            bad.append(f"{name}: restart is {policy!r}, needs {want!r}")
    return bad


def self_test() -> None:
    base = "services:\n  ws1:\n    image: x\n    restart: unless-stopped\n  redis:\n    image: r\n"
    ha_ok = ("services:\n  redis:\n    profiles: [standard]\n  redis-1:\n    profiles: [ha]\n    restart: unless-stopped\n"
             "  provision-ha:\n    profiles: [ha]\n    restart: \"no\"\n  ws1:\n    environment: []\nnetworks:\n  ha: {}\n")
    assert problems(ha_ok, base) == [], problems(ha_ok, base)
    assert problems(ha_ok.replace("    restart: unless-stopped\n", ""), base) != []      # missing on an HA node
    assert problems(ha_ok.replace("restart: unless-stopped", "restart: on-failure"), base) != []
    assert problems(ha_ok, base.replace("    restart: unless-stopped\n", "")) != []     # app service lost it in base
    assert problems(ha_ok.replace('restart: "no"', "restart: unless-stopped"), base) != []  # one-shot must not loop
    assert problems(ha_ok + "services:\n  late:\n    profiles: [ha]\n", base) != []
    print("check_ha_restart self-test OK")


def main() -> int:
    if "--self-test" in sys.argv:
        self_test()
        return 0
    infra = pathlib.Path(__file__).resolve().parent.parent / "infra"
    ha_text = (infra / "docker-compose.ha.yml").read_text(encoding="utf-8")
    base_text = (infra / "docker-compose.yml").read_text(encoding="utf-8")
    bad = problems(ha_text, base_text)
    if bad:
        print("FAIL docker-compose.ha.yml restart policies: " + "; ".join(bad))
        return 1
    n = sum(1 for lines in blocks(ha_text).values() if "standard" not in (field(lines, PROFILES) or ""))
    print(f"OK docker-compose.ha.yml: all {n} services the HA profile runs or overrides have a restart policy")
    return 0


if __name__ == "__main__":
    sys.exit(main())
