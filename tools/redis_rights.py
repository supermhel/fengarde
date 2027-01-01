"""Who may do what on Redis: one user per service, with only the rights its code uses.

    python tools/redis_rights.py            # check that the generated files match this table
    python tools/redis_rights.py --write    # write infra/redis-users.acl, infra/redis-sentinel-users.acl, infra/redis-scripts/
    python tools/redis_rights.py --table    # print the table (docs/guides/redis-users.md shows it)

This file is the source. The two ``.acl`` files are templates: ``@NAME@`` stands for the SHA-256 of the password in
the environment variable NAME, which ``infra/redis-users.sh`` fills in when a container starts. No password is ever in
a file of the repository or in an image.

``tools/test_redis_rights.py`` reads the service code and fails when a service uses a topic, a consumer group or a
Redis command that is not granted here, and when something is granted that no code uses.

Redis has no right for a consumer group: whoever may read a stream may do so in the name of any group on it. The
groups below say who uses which; Redis does not enforce them. See docs/guides/redis-users.md, "What this does not stop".
"""
from __future__ import annotations

import argparse
import importlib
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USERS_FILE = ROOT / "infra" / "redis-users.acl"
SENTINEL_FILE = ROOT / "infra" / "redis-sentinel-users.acl"
SCRIPTS_DIR = ROOT / "infra" / "redis-scripts"
#: the files whose Lua constants Redis has to know
SCRIPT_SOURCES = ("services/shared/sessions.py", "services/shared/window.py", "services/ws8-correlation/track_state.py")
DEADLETTER = ".deadletter"
#: the topics of shared/bus.py FILL_UP_TO; the test compares the two
CAPPED = frozenset({"raw.events", "normalized.events", "scored.events", "alerts", "seal.leaves", "seal.catchup"})

#: What each way of using a topic needs. ``METHODS`` names the methods of shared/bus.py behind it; the test derives
#: the commands from their code and compares.
ROLE_COMMANDS: dict[str, frozenset[str]] = {
    "produce": frozenset({"xadd"}),
    "consume": frozenset({"xgroup|create", "xreadgroup", "xack", "xautoclaim", "xclaim", "xpending"}),
    # every consumer moves what it cannot process to <topic>.deadletter and reports how much is there
    "deadletter": frozenset({"xadd", "xlen"}),
    # shared/record_versions.py: is there a newer version of this record on the topic, and is it processed? It also
    # looks through the topic's dead letters ("history").
    "history": frozenset({"xrange"}),
    "versions": frozenset({"xgroup|create", "xrange", "xinfo|groups", "xpending"}),
    # the backlog warning of a producer about its own topics
    "watch": frozenset({"xlen", "xinfo|groups", "xpending"}),
    # WS-3 deletes what every group has finished with
    "clean": frozenset({"xlen", "xinfo|groups", "xinfo|consumers", "xpending", "xrevrange", "xtrim"}),
}
METHODS: dict[str, tuple[str, ...]] = {
    "produce": ("produce",),
    "consume": ("consume", "ack", "ack_batch", "claim_pending", "give_back", "pending_count", "is_pending_up_to"),
    "deadletter": ("produce", "depth"),
    "history": ("history",),
    "versions": ("history", "unprocessed"),
    "watch": ("lag",),
    "clean": ("trim_blocked_by", "trim_stalled_by", "trim_acked"),
}

# EVALSHA, but neither EVAL nor SCRIPT LOAD: a script somebody else wrote can run for ever, and then Redis answers BUSY to
# every service. infra/redis-scripts.sh loads the known ones (SCRIPTS below) into Redis as the operator's user.
WINDOW_COMMANDS = frozenset({
    "zadd", "zremrangebyscore", "zrangebyscore", "zcard", "zscore", "zmscore", "zrange", "zrem", "expire",
    "hset", "hdel", "hmget", "evalsha"})
WINDOW_KEYLESS = frozenset({"info", "script|exists", "multi", "exec"})


@dataclass(frozen=True)
class Keys:
    """Keys of a service that are not streams, with the source file that uses them."""
    prefix: str
    source: str
    commands: frozenset[str]
    keyless: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Service:
    user: str                                   # also the Compose service name
    secret: str                                 # environment variable with its password
    consumes: dict[str, tuple[str, ...]] = field(default_factory=dict)      # topic -> groups
    produces: tuple[str, ...] = ()
    watches: tuple[str, ...] = ()
    versions: tuple[str, ...] = ()
    cleans: tuple[str, ...] = ()
    keys: tuple[Keys, ...] = ()
    keyless: frozenset[str] = frozenset({"ping", "client|setinfo"})
    sentinel: bool = True                       # asks the Sentinels for the master in the HA profile

    def topics(self) -> dict[str, set[str]]:
        """stream -> commands."""
        out: dict[str, set[str]] = {}

        def grant(names, role: str) -> None:
            for name in names:
                out.setdefault(name, set()).update(ROLE_COMMANDS[role])

        grant(self.produces, "produce")
        grant(self.consumes, "consume")
        grant([t + DEADLETTER for t in self.consumes], "deadletter")
        grant(self.watches, "watch")
        grant(self.versions, "versions")
        grant([t + DEADLETTER for t in self.versions], "history")
        grant(self.cleans, "clean")
        return out

    def patterns(self) -> dict[str, set[str]]:
        """key pattern -> commands, streams and other keys."""
        out = self.topics()
        for k in self.keys:
            out.setdefault(k.prefix + "*", set()).update(k.commands)
        return out

    def without_key(self) -> set[str]:
        # shared/bus.py asks how full Redis is before it writes to a capped topic; the plain senders do not use it
        info = {"info"} if self.consumes and CAPPED.intersection(self.produces) else set()
        return set(self.keyless).union(info, *(k.keyless for k in self.keys))


INDEXED = ("normalized.events", "scored.events", "ai.results", "alerts", "incidents", "entity.updates",
           "incident.graph", "incident.members", "seal.checkpoints", "seal.receipts")

SERVICES: tuple[Service, ...] = (
    Service("ws1-collectors", "REDIS_WS1_PASSWORD",
            consumes={"ws1.liveness": ("ws1-health",)},
            produces=("raw.events", "assets.updates", "ws1.liveness"),
            watches=("raw.events",)),
    Service("ws2-normalization", "REDIS_WS2_PASSWORD",
            consumes={"raw.events": ("cg-normalize",)},
            produces=("normalized.events",),
            watches=("normalized.events",)),
    Service("ws3-indexer", "REDIS_WS3_PASSWORD",
            consumes={**{t: ("cg-index",) for t in INDEXED}, "alerts": ("cg-index", "cg-webhook")},
            produces=("seal.leaves", "seal.catchup"),       # seal.catchup: the one-shot seal_catchup.py
            versions=("alerts", "incidents", "entity.updates", "incident.graph"),
            cleans=("raw.events", "normalized.events", "scored.events", "ai.requests", "ai.results", "alerts",
                    "assets.updates", "incidents", "entity.updates", "incident.graph", "incident.members", "seal.leaves",
                    "seal.checkpoints", "seal.receipts"),
            # only used with FENGARDE_SESSION_BACKEND=redis
            keys=(Keys("fengarde:session:", "services/shared/sessions.py",
                       frozenset({"hset", "hget", "hgetall", "expire", "del", "evalsha"}),
                       frozenset({"scan", "multi", "exec"})),)),
    Service("ws4-detection", "REDIS_WS4_PASSWORD",
            consumes={"normalized.events": ("cg-detect",)},
            produces=("scored.events", "alerts", "ai.requests"),
            watches=("scored.events", "alerts", "ai.requests"),
            keys=(Keys("ws4:win:", "services/shared/window.py", WINDOW_COMMANDS, WINDOW_KEYLESS),)),
    Service("ws5-ai", "REDIS_WS5_PASSWORD",
            consumes={"ai.requests": ("cg-ai",)},
            produces=("ai.results", "alerts")),
    Service("ws6-inventory", "REDIS_WS6_PASSWORD",
            consumes={"assets.updates": ("cg-inventory",)},
            produces=("raw.events",)),
    Service("ws8-correlation", "REDIS_WS8_PASSWORD",
            consumes={"alerts": ("cg-correlate",)},
            produces=("incidents", "incident.graph", "incident.members"),
            keys=(Keys("ws8:corr:", "services/shared/window.py", WINDOW_COMMANDS, WINDOW_KEYLESS),
                  Keys("ws8:state:", "services/ws8-correlation/track_state.py",
                       frozenset({"evalsha", "hset", "hget", "hgetall", "hdel", "hlen", "hincrby", "sadd", "smembers",
                                  "set", "get", "expire"}),
                       frozenset({"multi", "exec"})))),
    Service("ws9-resolver", "REDIS_WS9_PASSWORD",
            consumes={"alerts": ("cg-entity",), "entity.updates": ("cg-entity-self",)},
            produces=("entity.updates",)),
    Service("ws10-sealer", "REDIS_WS10_PASSWORD",
            consumes={"seal.leaves": ("cg-seal",), "seal.catchup": ("cg-seal-catchup",)},
            produces=("seal.checkpoints", "seal.receipts")),
    Service("devkit-feeder", "REDIS_FEEDER_PASSWORD", produces=("raw.events",), sentinel=False),
    # for tools/agent_log_shipper.py and other senders on the host; no container uses it
    Service("shipper", "REDIS_SHIPPER_PASSWORD", produces=("raw.events",)),
)

ADMIN = ("admin", "REDIS_PASSWORD")
HEALTH = ("health", "REDIS_HEALTH_PASSWORD")
REPLICA = ("replica", "REDIS_REPLICA_PASSWORD")
SENTINEL = ("sentinel", "REDIS_SENTINEL_PASSWORD")
#: every password besides the operator's REDIS_PASSWORD, which also switches the users on
USER_SECRETS: tuple[str, ...] = (*(s.secret for s in SERVICES), HEALTH[1], REPLICA[1], SENTINEL[1])
#: (user, environment variable with its password), the operator first
USERS: tuple[tuple[str, str], ...] = (ADMIN, *((s.user, s.secret) for s in SERVICES), HEALTH, REPLICA, SENTINEL)

ALL = "~* &* +@all"
#: redis.io, "ACL rules for Sentinel and Replicas"; the channel is the one the Sentinels talk on
REPLICA_RIGHTS = "+psync +replconf +ping"
SENTINEL_RIGHTS = ("&__sentinel__:hello +multi +slaveof +ping +exec +subscribe +config|rewrite +role +publish "
                   "+info +client|setname +client|kill +script|kill")
#: on a Sentinel: what the other Sentinels send, what a client asks, what the health check asks
SENTINEL_PEER = "&__sentinel__:hello +ping +publish +client|setname +sentinel|is-master-down-by-addr"
SENTINEL_CLIENT = "+ping +client|setinfo +sentinel|masters"
SENTINEL_HEALTH = "+ping +sentinel|get-master-addr-by-name"

HEADER = """\
# Generated by `python tools/redis_rights.py --write` from the table in that file. Do not edit.
# @NAME@ becomes the SHA-256 of the password in the variable NAME when the container starts (infra/redis-users.sh).
"""


def _line(user: str, secret: str, rights: str) -> str:
    return f"user {user} on #@{secret}@ resetkeys resetchannels -@all {rights}"


def service_rights(s: Service) -> str:
    """The commands without a key, then one (selector) per set of commands with the keys they may touch."""
    by_commands: dict[tuple[str, ...], list[str]] = {}
    for pattern, commands in s.patterns().items():
        by_commands.setdefault(tuple(sorted(commands)), []).append(pattern)
    selectors = [f"({' '.join('+' + c for c in commands)} {' '.join('~' + p for p in sorted(patterns))})"
                 for commands, patterns in sorted(by_commands.items(), key=lambda kv: sorted(kv[1]))]
    return " ".join(["+" + c for c in sorted(s.without_key())] + selectors)


# Switched off, so nobody can log in as it and a connection without a login may do nothing. It keeps its rights all the
# same: Redis replays its append-only file as `default`, and drops each transaction that user may not run. Without them
# every restart would lose the window counters, the sessions and the consumer groups' places (seen live 2026-12-25).
DEFAULT = "user default off resetpass ~* &* +@all"


def render_users() -> str:
    lines = [DEFAULT, _line(*ADMIN, ALL), _line(*HEALTH, "+ping")]
    lines += [_line(s.user, s.secret, service_rights(s)) for s in SERVICES]
    ha = [_line(*REPLICA, REPLICA_RIGHTS), _line(*SENTINEL, SENTINEL_RIGHTS)]
    return HEADER + "\n".join(lines) + "\n# only for infra/docker-compose.ha.yml\n" + "\n".join(
        "ha " + line for line in ha) + "\n"


def render_sentinel() -> str:
    lines = ["user default off resetpass resetkeys resetchannels -@all", _line(*ADMIN, ALL),
             _line(*HEALTH, SENTINEL_HEALTH), _line(*SENTINEL, SENTINEL_PEER)]
    lines += [_line(s.user, s.secret, SENTINEL_CLIENT) for s in SERVICES if s.sentinel]
    return HEADER + "\n".join(lines) + "\n"


def scripts() -> dict[str, str]:
    """file name -> text of every Lua script the services run, taken from the constants in their modules."""
    out = {}
    for path in (ROOT / "services", *((ROOT / source).parent for source in SCRIPT_SOURCES)):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    for source in SCRIPT_SOURCES:
        stem = Path(source).stem
        module = importlib.import_module(f"shared.{stem}" if "/shared/" in source else stem)
        for name, value in vars(module).items():
            if isinstance(value, str) and "redis.call(" in value:
                out[f"{stem}{name.lower().removesuffix('_lua')}.lua"] = value
    return out


def table() -> str:
    """Markdown for docs/guides/redis-users.md."""
    rows = ["| User | Reads (consumer group) | Writes | Also |", "|---|---|---|---|"]
    for s in SERVICES:
        reads = ", ".join(f"`{t}` (`{'`, `'.join(g)}`)" for t, g in s.consumes.items()) or "-"
        writes = ", ".join(f"`{t}`" for t in (*s.produces, *(t + DEADLETTER for t in s.consumes)))
        also = [f"keys `{k.prefix}*`" for k in s.keys]
        if s.cleans:
            also.append("clean-up: reads the newest entry of, and deletes from, " + ", ".join(f"`{t}`" for t in s.cleans))
        if s.watches:
            also.append("backlog of " + ", ".join(f"`{t}`" for t in s.watches))
        rows.append(f"| `{s.user}` | {reads} | {writes} | {'; '.join(also) or '-'} |")
    rows += [f"| `{HEALTH[0]}` | - | - | `PING` for the container health check, nothing else |",
             f"| `{ADMIN[0]}` | everything | everything | the operator's user; no service has its password |",
             f"| `{REPLICA[0]}` (HA) | the replication stream, so all data | - | the replicas log in to the master with it |",
             f"| `{SENTINEL[0]}` (HA) | - | - | the commands a Sentinel needs to watch the nodes and to change their role |"]
    return "\n".join(rows) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Redis users and their rights")
    ap.add_argument("--write", action="store_true", help="write the two .acl templates and the Lua files")
    ap.add_argument("--table", action="store_true", help="print the rights as a Markdown table")
    args = ap.parse_args(argv)
    if args.table:
        print(table(), end="")
        return 0
    stale = []
    files = {USERS_FILE: render_users(), SENTINEL_FILE: render_sentinel(),
             **{SCRIPTS_DIR / name: text for name, text in scripts().items()}}
    for old in set(SCRIPTS_DIR.glob("*")) - set(files):
        if args.write:
            old.unlink()
        else:
            stale.append(old.name)
    SCRIPTS_DIR.mkdir(exist_ok=True)
    for path, text in files.items():
        if args.write:
            path.write_text(text, encoding="utf-8", newline="\n")
        elif not path.is_file() or path.read_text(encoding="utf-8") != text:
            stale.append(path.name)
    if stale:
        print(f"[FAIL] out of date: {', '.join(stale)}. Run: python tools/redis_rights.py --write", file=sys.stderr)
        return 1
    print(f"[ok] {USERS_FILE.name}, {SENTINEL_FILE.name} and {SCRIPTS_DIR.name}/ {'written' if args.write else 'are current'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
