"""Config checks for infra/docker-compose.homelab.yml (WP-2.1). No Docker needed: the two compose files are parsed as
YAML and the `${VAR:-default}` defaults are resolved by hand.

Run: python tools/test_homelab_compose.py
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class _Loader(yaml.SafeLoader):
    pass


def _tagged(loader, tag_suffix, node):
    # Compose's `!override` / `!reset` only matter to Compose; for these checks keep the value.
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_Loader.add_multi_constructor("!", _tagged)


def load(name):
    return yaml.load((ROOT / "infra" / name).read_text(encoding="utf-8"), Loader=_Loader)


def resolve(text):
    """Replace ${VAR:-default} with default."""
    return re.sub(r"\$\{[A-Z0-9_]+:-([^}]*)\}", r"\1", str(text))


def to_mib(s):
    m = re.fullmatch(r"(\d+)([gGmM])", str(s).strip())
    assert m, f"unparseable size {s!r}"
    return int(m.group(1)) * (1024 if m.group(2) in "gG" else 1)


base, home = load("docker-compose.yml"), load("docker-compose.homelab.yml")
hs, bs = home["services"], base["services"]

# 1. OpenSearch heap must be at most half the container limit (JVM guidance; the rest is off-heap + page cache).
opts = next(e for e in hs["opensearch"]["environment"] if e.startswith("OPENSEARCH_JAVA_OPTS="))
heap = resolve(opts)
xms, xmx = re.findall(r"-X(?:ms|mx)(\w+)", heap)
limit = to_mib(resolve(hs["opensearch"]["mem_limit"]))
check(xms == xmx, f"Xms {xms} != Xmx {xmx}")
check(to_mib(xmx) * 2 <= limit, f"default heap {xmx} is more than half of the {limit}m OpenSearch limit")

# 2. Redis: base flags kept, maxmemory below the container limit, noeviction.
redis_cmd = hs["redis"]["command"][2]
base_cmd = bs["redis"]["command"]
base_flags = set(re.findall(r"--[a-z-]+", base_cmd))
check({"--appendonly", "--aclfile"} <= base_flags, "base redis command changed: update the homelab override and this test")
branches = [b for b in re.findall(r"exec redis-server[^;]*;", redis_cmd)]
check(len(branches) == 2, f"expected two redis-server branches (auth / no auth), got {len(branches)}")
for b in branches:
    check("--maxmemory-policy noeviction" in b, f"redis branch lacks noeviction: {b}")
    mm = re.search(r"--maxmemory (\d+)([a-z]+)", b)
    check(mm is not None and to_mib(mm.group(1) + mm.group(2)[0]) < to_mib(hs["redis"]["mem_limit"]),
          f"redis --maxmemory missing or not below mem_limit: {b}")
    for flag in base_flags - {"--aclfile"}:
        check(flag in b, f"redis override dropped base flag {flag}")
check(sum("--aclfile" in b for b in branches) == 1, "exactly the auth branch must carry --aclfile")
check("sh /redis-users.sh /redis-users.acl /tmp/redis-users.acl &&" in redis_cmd, "the auth branch must build the Redis users first")

# 3. ISM policies attach at index creation: ws3-indexer (the only index creator) waits for the one-shot provision. The
#    base file says so; tools/test_indexer_waits_for_setup.py checks it in the merged homelab stack.
check(str(bs["provision"].get("restart")) == "no", "provision must be one-shot (restart: no) or the dependency never resolves")

# 4. Every published port in the override is loopback by default.
for p in hs["ws1-collectors"]["ports"]:
    check(resolve(p).startswith("127.0.0.1:"), f"ws1 port {p} is not loopback by default")

# 5. Named volumes: only volumes the base declares, all carrying the prefix variable.
for v, spec in home["volumes"].items():
    check(v in base["volumes"], f"homelab volume {v} is not declared in the base file")
    check("${FENGARDE_HOMELAB_VOL_PREFIX:-fengarde-homelab}-" in spec["name"], f"volume {v} ignores the prefix variable")

# 6. docs/guides/homelab.md quotes the real sum of the default memory limits.
total = sum(to_mib(resolve(s["mem_limit"])) for s in hs.values() if "mem_limit" in s and "profiles" not in s)
doc = (ROOT / "docs" / "guides" / "homelab.md").read_text(encoding="utf-8")
check(f"{total / 1024:.1f} GiB" in doc, f"docs/guides/homelab.md does not state the limit sum {total / 1024:.1f} GiB ({total} MiB)")

# 7. The guide's volume table and its move, backup and restore loops name every volume the override renames. seal-log and
#    seal-key were once missing there: an operator who followed the guide lost the sealing log without an error.
suffix = {v: resolve(spec["name"]).removeprefix("fengarde-homelab-") for v, spec in home["volumes"].items()}


def loop_words(text, marker):
    """The word list of the `for ... in ...; do` loop in the one shell block that contains `marker`."""
    blocks = [b for b in re.findall(r"```sh\n(.*?)```", text, re.S) if marker in b]
    m = re.search(r"\bfor \w+ in (.*?); do", blocks[0].replace("\\\n", " "), re.S) if len(blocks) == 1 else None
    return set(m.group(1).split()) if m else set()


def guide_gaps(text):
    want = {"move": ("for pair in", {f"{v}:{n}" for v, n in suffix.items()}),
            "backup": ("tar czf", set(suffix.values())), "restore": ("tar xzf", set(suffix.values()))}
    gaps = [f"the {k} loop lacks {sorted(names - loop_words(text, marker))}"
            for k, (marker, names) in want.items() if names - loop_words(text, marker)]
    return gaps + [f"the volume table lacks {n}" for n in suffix.values() if f"\n| `{n}` |" not in text]


check(not guide_gaps(doc), f"docs/guides/homelab.md: {guide_gaps(doc)}")
for gone, count in ((" seal-log:seal-log", 1), (" ws1-spool seal-log seal-key;", 2), ("\n| `seal-key` |", 1)):
    check(len(guide_gaps(doc.replace(gone, " ;" if gone.endswith(";") else ""))) == count,
          f"control: the guide check does not notice that {gone.strip()!r} is gone")

# 8. the ws1-spool row says how much the spools hold; both are capped at the code's default unless the override sets a cap.
sys.path[:0] = [str(ROOT / "services"), str(ROOT / "services" / "ws1-collectors")]
from collectors.spool import DEFAULT_MAX_BYTES  # noqa: E402
spool_row = next((ln for ln in doc.splitlines() if ln.startswith("| `ws1-spool` |")), "")
ws1_env = dict(str(e).partition("=")[::2] for e in hs["ws1-collectors"]["environment"] + bs["ws1-collectors"]["environment"])
check({"SYSLOG_SPOOL_PATH", "INGEST_HTTP_SPOOL_PATH"} <= ws1_env.keys(), "the override no longer switches both spools on")
for var in ("SYSLOG_SPOOL_MAX_BYTES", "INGEST_HTTP_SPOOL_MAX_BYTES"):
    check(resolve(ws1_env.get(var, "")) in ("", str(DEFAULT_MAX_BYTES)), f"{var} is not the default cap docs/guides/homelab.md states")
check(f"{DEFAULT_MAX_BYTES // 2**20} MiB each" in spool_row and "is lost and counted" in spool_row,
      f"docs/guides/homelab.md does not state the spools' cap of {DEFAULT_MAX_BYTES // 2**20} MiB: {spool_row!r}")
# A capped spool can lose lines, so no guide and no compose file may promise that it does not.
for page in [ROOT / "SECURITY.md", *(ROOT / "docs" / "guides").rglob("*.md"), *(ROOT / "infra").glob("*.yml")]:
    check(not re.search(r"zero[- ]loss", page.read_text(encoding="utf-8"), re.I),
          f"{page.relative_to(ROOT)} calls something zero-loss; the spool has a cap")

if FAILS:
    print("[FAIL] homelab compose:", *FAILS, sep="\n  - ")
    sys.exit(1)
print("[OK] homelab compose: heap<=limit/2, redis maxmemory+noeviction with base flags, ws3 waits for provision, "
      "loopback ports, volume prefix, doc limit sum, every volume in the guide's table and loops")
