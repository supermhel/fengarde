"""Which host ports the base stack and the homelab profile publish, and on which address (register rows stack-ports and
homelab-ports). The compose files are rendered with tools/check_open_surfaces.py, no Docker needed, and compared with the
port tables of docs/guides/running-the-stack.md and docs/guides/homelab.md in both directions.

Run: python tools/test_published_ports.py
"""
import copy
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_open_surfaces as cos  # noqa: E402
import md_tables  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BASE, HOMELAB = ["docker-compose.yml"], ["docker-compose.yml", "docker-compose.homelab.yml"]
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def render(files, env=None, profiles=("observability",)):
    return cos.render_yaml([cos.INFRA / f for f in files], env or {}, set(profiles))


def published(cfg) -> dict[str, tuple[str, str]]:
    """'5514/udp' -> (service, host address); a port without an address is on every interface."""
    return {f"{p['published']}/{p['protocol']}": (name, p["host_ip"] or "0.0.0.0")
            for name, svc in cfg["services"].items() for p in cos._ports(svc)}


def not_loopback(cfg) -> list[str]:
    return sorted(port for port, (_, ip) in published(cfg).items() if ip not in cos.LOOPBACK)


def rows(page: str, first: str) -> list[list[str]]:
    text = (ROOT / "docs" / "guides" / page).read_text(encoding="utf-8")
    return next(t.rows for t in md_tables.tables(text) if t.header[0] == first and len(t.header) in (3, 4))


# 1. the base file: only syslog over UDP is on every interface
base = render(BASE)
check(not_loopback(base) == ["5514/udp"], f"base file: ports not on loopback: {not_loopback(base)}, only 5514/udp may be")
# control: each port moved to every interface is noticed, whichever service it belongs to
for name, svc in base["services"].items():
    for i, spec in enumerate(svc.get("ports") or []):
        moved = copy.deepcopy(base)
        moved["services"][name]["ports"][i] = str(spec).removeprefix("127.0.0.1:")
        check(len(not_loopback(moved)) == 1 + str(spec).startswith("127.0.0.1:"), f"control: {name} {spec} opened, not noticed")

# 2. the table of running-the-stack.md: the same ports and services; 8013 is there because it is NOT published
want = {port: name for port, (name, _) in published(base).items()}
table = {}
for port, service, what in rows("running-the-stack.md", "Port"):
    port = port if "/" in port else port + "/tcp"
    name = re.match(r"`([\w-]+)`", service)
    table[port] = name[1] if name else service
    if port == "8013/tcp":
        check("not published" in what, "running-the-stack.md: 8013 must say that it is not published")
        check(any("TRIAGE" in k or "8013" in v for k, v in cos._env(base, "ws3-indexer").items()) or
              "8013" in (ROOT / "services" / "ws3-indexer" / "main.py").read_text(encoding="utf-8"), "WS-3 no longer uses 8013")
    opt_in = bool(base["services"].get(table[port], {}).get("profiles"))
    check(opt_in == ("opt-in" in what), f"running-the-stack.md, {port}: opt-in is {opt_in} in the compose file")
check(table.pop("8013/tcp", "") == "ws3-indexer" and "8013/tcp" not in want, "the triage API is published, or its row is gone")
check(table == want, f"running-the-stack.md lists {sorted(table.items())}, the compose file publishes {sorted(want.items())}")

# 3. homelab: everything on loopback, and the table's ports are the published ones
home = render(HOMELAB, profiles=())
check(not_loopback(home) == [], f"homelab: ports not on loopback by default: {not_loopback(home)}")
listed = {}
for ports, _, default, opt in rows("homelab.md", "Port"):
    check(default == "`127.0.0.1`", f"homelab.md, {ports}: default {default}")
    for p in ports.split(", "):
        listed[p if "/" in p else p + "/tcp"] = opt
check(listed.keys() == published(home).keys(), f"homelab.md lists {sorted(listed)}, published are {sorted(published(home))}")
# 4. each opt-in variable moves the ports of its row and no other
for var in ("FENGARDE_SYSLOG_BIND", "FENGARDE_HTTP_INGEST_BIND"):
    moved_ports = not_loopback(render(HOMELAB, {var: "192.0.2.10"}, ()))
    named = sorted(p for p, opt in listed.items() if var in opt)
    check(moved_ports == named and named, f"{var} moves {moved_ports}, homelab.md says {named}")

if FAILS:
    print("[FAIL] published ports:", *FAILS, sep="\n  - ")
    sys.exit(1)
print(f"[OK] published ports: {len(want)} in the base file, all on loopback but 5514/udp; {len(listed)} on homelab, all on "
      "loopback; both guides list the same ports")
