"""Every Redis right and every refusal, tried on a real Redis server (needs one: 7.0 or newer).

    python tools/test_redis_rights_live.py                    # starts its own redis-server; SKIPS without one
    python tools/test_redis_rights_live.py --compose SERVICE  # the running stack: runs inside that Redis container
    ... --matrix                                              # also print who may do what, as Redis answered

1. The template and infra/redis-users.sh give a file Redis accepts; a missing or shared password is refused, and the
   message holds no password.
2. Each user tries each command of the table on each stream and key prefix: refused exactly where the table has no
   right. So do the commands nobody but the operator has (FLUSHALL, CONFIG, ACL, KEYS, DEL on a stream ...).
   What each user may do without a key, and which users there are, comes from the list in test_redis_rights.py instead.
3. The real client code (shared/bus.py, window.py, sessions.py, track_state.py) does its work with each user.
4. A restart loses nothing: Redis replays its append-only file with the rights of the user `default`.
5. No service can run a script of its own. Redis gets the known ones back by itself after it lost them, a stream at its
   highest id makes messages wait, and the guide's repair (tools/redis_admin.py) loses none.
6. What the rights do not stop, on purpose here so that the guide stays true: whoever may write to a stream can also
   empty it with XADD ... MAXLEN, and whoever may read a stream may do so in the name of another group.

With --compose only (2) runs, and a look whether Redis knows the scripts. There the allowed commands are asked for with
ACL DRYRUN, so that nothing is written to the installation; the refused ones are really sent.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Iterator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "services"))
sys.path.insert(0, str(ROOT / "services" / "ws8-correlation"))
import redis_admin  # noqa: E402
import redis_rights as rr  # noqa: E402
from test_redis_rights import MAY_WITHOUT_KEY  # noqa: E402

INFRA = ROOT / "infra"
FAILS: list[str] = []
HA_USERS = ("replica", "sentinel")

# one harmless form of each command on a key
ARGS: dict[str, tuple[str, ...]] = {
    "xadd": ("XADD", "{k}", "*", "payload", "{}"), "xlen": ("XLEN", "{k}"),
    "xgroup|create": ("XGROUP", "CREATE", "{k}", "probe", "$", "MKSTREAM"),
    "xreadgroup": ("XREADGROUP", "GROUP", "probe", "me", "COUNT", "1", "STREAMS", "{k}", ">"),
    "xack": ("XACK", "{k}", "probe", "0-1"), "xautoclaim": ("XAUTOCLAIM", "{k}", "probe", "me", "3600000", "0"),
    "xclaim": ("XCLAIM", "{k}", "probe", "me", "3600000", "0-1"), "xpending": ("XPENDING", "{k}", "probe"),
    "xrange": ("XRANGE", "{k}", "-", "+", "COUNT", "1"), "xrevrange": ("XREVRANGE", "{k}", "+", "-", "COUNT", "1"),
    "xtrim": ("XTRIM", "{k}", "MINID", "0"), "xinfo|groups": ("XINFO", "GROUPS", "{k}"),
    "xinfo|consumers": ("XINFO", "CONSUMERS", "{k}", "probe"),
    "del": ("DEL", "{k}"), "expire": ("EXPIRE", "{k}", "60"), "eval": ("EVAL", "return 1", "1", "{k}"),
    "evalsha": ("EVALSHA", "0" * 40, "1", "{k}"), "get": ("GET", "{k}"), "set": ("SET", "{k}", "1"),
    "hset": ("HSET", "{k}", "f", "1"), "hget": ("HGET", "{k}", "f"), "hgetall": ("HGETALL", "{k}"),
    "hdel": ("HDEL", "{k}", "f"), "hmget": ("HMGET", "{k}", "f"), "sadd": ("SADD", "{k}", "m"),
    "smembers": ("SMEMBERS", "{k}"), "zadd": ("ZADD", "{k}", "1", "m"), "zcard": ("ZCARD", "{k}"),
    "zrange": ("ZRANGE", "{k}", "0", "-1"), "zrem": ("ZREM", "{k}", "m"), "zscore": ("ZSCORE", "{k}", "m"),
    "zmscore": ("ZMSCORE", "{k}", "m"), "zrangebyscore": ("ZRANGEBYSCORE", "{k}", "0", "1"),
    "zremrangebyscore": ("ZREMRANGEBYSCORE", "{k}", "0", "1"),
    "hlen": ("HLEN", "{k}"), "hincrby": ("HINCRBY", "{k}", "n", "1"),
}
WITHOUT_KEY: dict[str, tuple[str, ...]] = {
    "ping": ("PING",), "info": ("INFO", "server"), "scan": ("SCAN", "0", "MATCH", "none", "COUNT", "1"),
    "script|load": ("SCRIPT", "LOAD", "return 1"), "script|exists": ("SCRIPT", "EXISTS", "0" * 40),
}
SENTINEL_MAY = {("PUBLISH", "none"), ("SUBSCRIBE", "none"), ("REPLICAOF", "none"), ("SCRIPT", "KILL"), ("CLIENT", "KILL")}
# nobody but the operator; none of them would do harm if it were let through
OPERATOR_ONLY: tuple[tuple[str, ...], ...] = (
    ("CONFIG", "GET", "maxmemory"), ("CONFIG", "SET", "no-such-setting", "1"), ("CONFIG", "RESETSTAT"),
    ("FLUSHALL", "wrong-argument"), ("ACL", "SETUSER", "probe", "wrong-rule"), ("ACL", "DELUSER", "nobody"),
    ("ACL", "LOAD"), ("EVAL", "return 1", "0"), ("EVAL_RO", "return 1", "0"),
    ("FUNCTION", "LOAD", "wrong"), ("FCALL", "none", "0"), ("SCRIPT", "KILL"),
    ("XSETID", "{raw}", "wrong"), ("MIGRATE", "127.0.0.1", "1", "none", "0", "1"), ("RESTORE", "{none}", "wrong", "x"),
    ("MODULE", "LIST"), ("BGREWRITEAOF",), ("SAVE",), ("CLUSTER", "INFO"),
    ("SWAPDB", "wrong", "wrong"), ("CLIENT", "KILL", "wrong"), ("SLOWLOG", "LEN"), ("LATENCY", "RESET", "none"),
    ("ACL", "LIST"), ("ACL", "WHOAMI"), ("KEYS", "none"), ("CLIENT", "LIST"),
    ("DBSIZE",), ("SCRIPT", "FLUSH", "wrong-argument"), ("PUBLISH", "none", "x"), ("SUBSCRIBE", "none"), ("TIME",),
    ("REPLICAOF", "none", "none"), ("FLUSHDB", "wrong-argument"), ("SHUTDOWN", "wrong-argument"),
    ("XGROUP", "DESTROY", "{raw}", "none"), ("XGROUP", "SETID", "{raw}", "none", "0"),
    ("XDEL", "{raw}", "0-1"), ("DEL", "{none}"), ("COPY", "{none}", "{none}2"), ("RENAME", "{none}", "{none}2"),
)


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def passwords() -> dict[str, str]:
    return {name: f"test-only-{name.lower().replace('_', '-')}-0123456789" for _user, name in rr.USERS}


def render(folder: Path, env: dict[str, str], *mode: str) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", str(INFRA / "redis-users.sh"), str(rr.USERS_FILE), str(folder / "users.acl"), *mode],
                          capture_output=True, text=True, env={"PATH": os.environ["PATH"], **env})


def test_refusals() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        folder, env = Path(tmp), passwords()
        for change, named in (({"REDIS_WS4_PASSWORD": ""}, ["REDIS_WS4_PASSWORD"]),
                              ({"REDIS_WS5_PASSWORD": env["REDIS_WS8_PASSWORD"]}, ["REDIS_WS5_PASSWORD", "REDIS_WS8_PASSWORD"]),
                              ({name: "the-one-password-0123456789" for name in env}, ["REDIS_PASSWORD", *rr.USER_SECRETS[:11]])):
            r = render(folder, {**env, **change})
            check(r.returncode == 1 and all(n in r.stderr for n in named), f"{list(change)[:2]}: {r.returncode} {r.stderr}")
            check("--redis-users" in r.stderr, "the refusal must say what to run")
            check(not any(v and v in r.stderr + r.stdout for v in [*env.values(), *change.values()]), "a password was printed")
            check(not (folder / "users.acl").exists(), "a refused start must leave no user file")
        missing_ha = {k: v for k, v in env.items() if k != rr.REPLICA[1]}
        check(render(folder, missing_ha).returncode == 0, "without HA no replica password is needed")
        check(render(folder, missing_ha, "ha").returncode == 1, "with HA the replica password is needed")
        check(render(folder, env, "ha").returncode == 0, "all passwords set: accepted")
        text = (folder / "users.acl").read_text(encoding="utf-8")
        check(not any(v in text for v in env.values()) and "@" not in text.replace("-@all", "").replace("+@all", ""),
              "the user file holds a password or an unfilled name")
        check((folder / "users.acl").stat().st_mode & 0o077 == 0, "the user file is not owner-only")


@contextlib.contextmanager
def server(env: dict[str, str], data: Path | None = None) -> Iterator[int]:
    """A redis-server with the user file; with ``data`` it keeps an append-only file there, as the compose files do."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        r = render(folder, env, "ha")
        assert r.returncode == 0, r.stderr
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        ready = folder / "scripts.ready"
        loader = subprocess.Popen(["sh", str(INFRA / "redis-scripts.sh"), str(rr.SCRIPTS_DIR)], stdout=subprocess.DEVNULL,
                                  env={**os.environ, "REDIS_PASSWORD": env["REDIS_PASSWORD"], "REDIS_PORT": str(port),
                                       "REDIS_SCRIPTS_READY": str(ready)})
        proc = subprocess.Popen(["redis-server", "--port", str(port), "--bind", "127.0.0.1", "--dir", str(data or tmp), "--save", "",
                                 "--appendonly", "yes" if data else "no",
                                 "--aclfile", str(folder / "users.acl")], stdout=subprocess.PIPE, text=True)
        try:
            for _ in range(100):
                with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 0.2) as s:
                    s.settimeout(5)
                    s.sendall(b"PING\r\n")
                    if not s.recv(64).startswith(b"-LOADING"):
                        break
                if proc.poll() is not None:
                    raise AssertionError("redis-server refused the user file: " + (proc.stdout.read() if proc.stdout else ""))
                time.sleep(0.05)
            for _ in range(200):
                if ready.exists():
                    break
                time.sleep(0.05)
            check(ready.exists(), "infra/redis-scripts.sh did not load the scripts within 10 s")
            yield port
        finally:
            loader.kill()
            loader.wait(10)
            proc.terminate()
            proc.wait(10)


NO_LOGIN = ("WRONGPASS", "NOAUTH")
Send = Callable[[str, tuple[str, ...]], str]        # (user, command) -> "" or the error Redis answered


def try_everything(send: Send, dry_run: Send | None = None, ha: bool = True) -> dict[str, dict[str, set[str]]]:
    """Try each command on each key with each user (the two HA users only with ``ha``).
    Returns {user: {pattern: the commands Redis let through}}."""
    patterns = sorted({p for s in rr.SERVICES for p in s.patterns()})
    let_through: dict[str, dict[str, set[str]]] = {}
    tried = refused = 0
    users = [*MAY_WITHOUT_KEY, "health", *(HA_USERS if ha else ())]
    for user in users:
        if send(user, ("PING",)).startswith(NO_LOGIN):
            check(False, f"{user} cannot log in")
            continue
        service = next((s for s in rr.SERVICES if s.user == user), None)
        rights = service.patterns() if service else {}
        for pattern in [*patterns, "some.other.stream", "ws4:other"]:
            key = pattern.replace("*", "probe") if pattern.endswith("*") else pattern
            for command, args in ARGS.items():
                may = command in rights.get(pattern, set())
                words = tuple(w.replace("{k}", key) if w == "{k}" else w for w in args)
                error = dry_run(user, words) if may and dry_run else send(user, words)
                got = not error.startswith("NOPERM")
                tried, refused = tried + 1, refused + (not got)
                check(got == may, f"{user}: {' '.join(words[:3])} is {'let through' if got else 'refused'}, "
                                  f"the table says {'allowed' if may else 'forbidden'} ({error[:80]})")
                if got:
                    let_through.setdefault(user, {}).setdefault(pattern, set()).add(command)
        # from the test's own list, not from the table: a right added there by mistake must show up here
        keyless = MAY_WITHOUT_KEY.get(user, {"ping", "info"} if user == rr.SENTINEL[0] else {"ping"})
        for command, args in WITHOUT_KEY.items():
            got = not send(user, args).startswith("NOPERM")
            tried, refused = tried + 1, refused + (not got)
            check(got == (command in keyless), f"{user}: {command} is {'let through' if got else 'refused'}")
        for args in OPERATOR_ONLY:
            if user == rr.SENTINEL[0] and args[:2] in SENTINEL_MAY:
                continue
            words = tuple(w.replace("{raw}", "raw.events").replace("{none}", "none") for w in args)
            error = send(user, words)
            tried, refused = tried + 1, refused + error.startswith("NOPERM")
            check(error.startswith("NOPERM"), f"{user}: {' '.join(args[:2])} is let through ({error[:60]})")
    for user in ("default", "nobody", *(() if ha else HA_USERS)):
        check(send(user, ("PING",)).startswith(NO_LOGIN), f"{user} can log in")
    print(f"tried {tried} commands as {len(users)} users: {refused} refused, {tried - refused} let through"
          + (" (those asked for with ACL DRYRUN)" if dry_run else ""))
    return let_through


def print_matrix(got: dict[str, dict[str, set[str]]]) -> None:
    """W writes, R reads with a group, T trims, l looks at the length or the newest entry; '.' refused."""
    letters = (("W", {"xadd"}), ("R", {"xreadgroup"}), ("T", {"xtrim"}), ("l", {"xlen", "xinfo|groups", "xrange"}))
    streams = sorted({p for s in rr.SERVICES for p in s.patterns() if not p.endswith("*")})
    users = [s.user for s in rr.SERVICES]
    print("\n| Stream | " + " | ".join(users) + " |\n|---|" + "---|" * len(users))
    for stream in streams:
        cells = ["".join(x for x, any_of in letters if got.get(u, {}).get(stream, set()) & any_of) or "." for u in users]
        print(f"| `{stream}` | " + " | ".join(cells) + " |")
    for pattern in sorted({p for s in rr.SERVICES for p in s.patterns() if p.endswith("*")}):
        print(f"| `{pattern}` keys | " + " | ".join("RW" if got.get(u, {}).get(pattern) else "." for u in users) + " |")


def what_info_tells(client, env: dict[str, str], user: str) -> None:
    """INFO cannot be limited to its memory section. It must hold no password (nor its hash), user, key or group."""
    text = str(client.execute_command("INFO", "everything"))
    check("used_memory" in text, f"{user}: INFO without used_memory")
    secrets = [*env.values(), *(hashlib.sha256(v.encode()).hexdigest() for v in env.values())]
    names = [u for u, _ in rr.USERS if u not in ("replica", "admin", "health", "sentinel")]
    topics = [t for s in rr.SERVICES for t in (*s.consumes, *s.produces)]
    keys = [k.prefix for s in rr.SERVICES for k in s.keys]
    for what, found in (("a password", secrets), ("a user", names), ("a stream", topics), ("a key", keys)):
        check(not any(x in text for x in found), f"{user}: INFO tells {what}")


def real_clients(port: int, env: dict[str, str]) -> None:
    """The code the services run, each with its own user."""
    import redis
    from shared.bus import _RedisBus
    from shared.dependency import as_unavailable
    from shared.sessions import RedisSessionStore
    from shared.window import RedisWindowCounter
    from track_state import RedisTrackState

    def url(s: rr.Service) -> str:
        return f"redis://{s.user}:{env[s.secret]}@127.0.0.1:{port}/0"

    admin = redis.Redis(host="127.0.0.1", port=port, username="admin", password=env["REDIS_PASSWORD"], decode_responses=True)
    admin.config_set("maxmemory", "4gb")        # so that there is a share of it to ask for
    for s in rr.SERVICES:
        bus = _RedisBus(url(s))
        for topic in s.produces:
            bus.produce(topic, key="k", payload={"from": s.user})
        if s.consumes and rr.CAPPED.intersection(s.produces):
            check(not bus._no_info and bus._share > 0, f"{s.user}: the bus could not ask how full Redis is")
            what_info_tells(bus.r, env, s.user)
        for topic, groups in s.consumes.items():
            for group in groups:
                admin.xadd(topic, {"key": "k", "payload": "{}"})
                got = [m for m in bus.consume(topic, group=group, block_ms=1)]
                check(got, f"{s.user} read nothing from {topic} as {group}")
                bus.give_back(topic, group, got[:1], idle_ms=0)
                bus.pending_count(topic, group), bus.is_pending_up_to(topic, group, got[-1].id)
                list(bus.claim_pending(topic, group, 0, 5))
                bus.ack_batch(got, group)
                admin.xadd(topic, {"not": "a message"})
                list(bus.consume(topic, group=group, block_ms=1))       # unreadable: moved to the dead letters
                check(bus.depth(topic + rr.DEADLETTER) > 0, f"{s.user}: nothing arrived in {topic}{rr.DEADLETTER}")
        for topic in s.watches:
            bus.lag(topic)
        for topic in s.versions:
            for group in s.consumes[topic]:
                bus.unprocessed(topic, group, [m.id for m in bus.history(topic, "0")])
            list(bus.history(topic + rr.DEADLETTER, "0"))
        for topic in s.cleans:
            bus.trim_blocked_by(topic), bus.trim_stalled_by(topic, 0), bus.trim_acked(topic)
        for keys in s.keys:
            client = redis.Redis.from_url(url(s), decode_responses=True)
            if keys.source.endswith("window.py"):
                for variant in ({}, {"use_lua": False}, {"use_lua": False, "zadd_gt": False}):
                    w = RedisWindowCounter(client, namespace=keys.prefix.rstrip(":"), **variant)
                    now = int(time.time() * 1000)
                    w.hit("a", now, 60000, "m1"), w.hit_distinct("a", now, 60000, "v1"), w.hit_periodic("a", now, 60000, "m2")
                    w.record_keyed("a", now, 60000, "t", "m"), w.keyed_members("a"), w.keyed_members_capped("a", 5)
                    w.hit_many([("hit", "a", now, 60000, "x"), ("distinct", "a", now, 60000, "x"),
                                ("keyed", "a", now, 60000, ("t", "m"))])
                    w.members("a"), w.distinct_members("a"), w.members_capped("a", 5), w.absent_members("a", ["m1"])
                    w.drop_members("a", ["m1"])
            elif keys.source.endswith("track_state.py"):
                t = RedisTrackState(client, ttl_s=60)
                exercise_track_state(t)
            else:
                os.environ["FENGARDE_SESSION_SECRET"] = "test-only-session-secret-0123456789"
                os.environ["REDIS_URL"] = url(s)
                exercise_sessions(RedisSessionStore(ttl_s=60))
    # a missing right is a fault of the installation: the message must wait, not go to the dead letters
    ws5 = next(s for s in rr.SERVICES if s.user == "ws5-ai")
    try:
        _RedisBus(url(ws5)).produce("incidents", key="k", payload={})
        check(False, "ws5 could write to incidents")
    except redis.exceptions.NoPermissionError as exc:
        waits = as_unavailable(exc)
        check(waits is not None and waits.everything, "a missing right must make the message wait")


def shas() -> list[str]:
    return [hashlib.sha1(p.read_bytes()).hexdigest() for p in sorted(rr.SCRIPTS_DIR.iterdir())]     # noqa: S324 -- Redis's id


def scripts_come_back(port: int, env: dict[str, str]) -> None:
    """Redis has lost its scripts (a restart, a promoted replica, SCRIPT FLUSH): a service cannot load one itself, what it
    is refused makes its message wait, and within seconds it works again without anybody doing something."""
    import redis
    from shared.dependency import as_unavailable
    from shared.window import RedisWindowCounter
    admin = redis.Redis(host="127.0.0.1", port=port, username="admin", password=env["REDIS_PASSWORD"], decode_responses=True)
    ws4 = redis.Redis(host="127.0.0.1", port=port, username="ws4-detection", password=env["REDIS_WS4_PASSWORD"], decode_responses=True)
    window = RedisWindowCounter(ws4)
    window.hit("flushed", 1, 60000, "m1")
    admin.script_flush()
    start, waited = time.monotonic(), 0
    while time.monotonic() - start < 20:
        try:
            count = window.hit("flushed", 2, 60000, "m2")
            break
        except redis.exceptions.RedisError as exc:
            waits = as_unavailable(exc)
            check(waits is not None and waits.everything, f"without its script a message must wait: {exc!r}")
            waited += 1
            time.sleep(0.2)
    else:
        count = 0
    check(waited > 0 and count == 2, f"after SCRIPT FLUSH: refused {waited} times, then counted {count}")
    check(all(admin.script_exists(*shas())), "not every script came back")
    print(f"scripts gone: back after {time.monotonic() - start:.1f} s, {waited} refused calls in between")


def a_stream_at_its_last_id(port: int, env: dict[str, str]) -> None:
    """Whoever may write to a stream can also add an entry with the highest id there is; no right stops that. Then Redis
    takes no more entries for that stream: the others' messages must wait, and the guide's repair must lose none."""
    import redis
    from shared.bus import _RedisBus
    from shared.dependency import as_unavailable

    def bus(user: str) -> _RedisBus:
        return _RedisBus(f"redis://{user}:{env[dict(rr.USERS)[user]]}@127.0.0.1:{port}/0")

    admin = redis.Redis(host="127.0.0.1", port=port, username="admin", password=env["REDIS_PASSWORD"], decode_responses=True)
    ws5, ws4, ws8, ws9 = bus("ws5-ai"), bus("ws4-detection"), bus("ws8-correlation"), bus("ws9-resolver")
    for stream in ("alerts", "alerts.deadletter"):
        admin.delete(stream)
    list(ws8.consume("alerts", group="cg-correlate", block_ms=1)), list(ws9.consume("alerts", group="cg-entity", block_ms=1))
    ws4.produce("alerts", "k", {"n": 1})
    unread = ws8.pending_count("alerts", "cg-correlate")
    early = [m.payload["n"] for m in ws8.consume("alerts", group="cg-correlate", block_ms=1)]
    top = "18446744073709551615"
    ws5.r.xadd("alerts", {"key": "k", "payload": '{"n": 2}'}, id=f"{top}-0")            # one after which others still fit
    ws4.produce("alerts", "k", {"n": 3})
    ws5.r.xadd("alerts", {"key": "k", "payload": '{"n": 4}'}, id=f"{top}-{top}")
    early += [m.payload["n"] for m in ws8.consume("alerts", group="cg-correlate", block_ms=1)]
    try:
        ws4.produce("alerts", "k", {"n": 5})
        check(False, "the stream still takes entries: correct the guide")
    except redis.exceptions.RedisError as exc:
        waits = as_unavailable(exc)
        check(waits is not None and waits.everything, f"a stream at its last id must make messages wait: {exc!r}")
    said = admin.eval(redis_admin.REPAIR_LUA, 2, "alerts", redis_admin.REPAIR_COPY)
    check(str(said).startswith("repaired: 3 entries"), f"repair said {said!r}")
    ws4.produce("alerts", "k", {"n": 5})
    lags = {g["name"]: g["lag"] for g in admin.xinfo_groups("alerts")}
    check(lags == {"cg-correlate": 4, "cg-entity": 5}, f"after the repair Redis counts {lags} entries left to read")
    lag = bus("ws3-indexer").lag("alerts")
    check(lag == 4 + unread + 1, f"after the repair lag() says {lag}")
    check(ws8.pending_count("alerts", "cg-correlate") == unread + 1, "what a group has read and not acknowledged was lost")
    late8 = [m.payload["n"] for m in ws8.consume("alerts", group="cg-correlate", block_ms=1)]
    all9 = [m.payload["n"] for m in ws9.consume("alerts", group="cg-entity", block_ms=1)]
    check(set(early + late8) == {1, 2, 3, 4, 5} and early == [1, 2, 3, 4] and late8 == [2, 3, 4, 5],
          f"the group that had read the highest id got {early}, then {late8}")
    check(all9 == [1, 2, 3, 4, 5], f"the group that had read nothing got {all9}")
    again = str(admin.eval(redis_admin.REPAIR_LUA, 2, "alerts", redis_admin.REPAIR_COPY))
    check(again.startswith("nothing to repair"), "a second repair changes something")
    check(not admin.exists(redis_admin.REPAIR_COPY), "the repair leaves its copy behind")
    # an empty stream, and one whose blocking entry somebody has already deleted by hand
    admin.delete("alerts")
    admin.xadd("alerts", {"payload": "{}"}, id=f"{top}-{top}")
    admin.xdel("alerts", f"{top}-{top}")
    emptied = str(admin.eval(redis_admin.REPAIR_LUA, 2, "alerts", redis_admin.REPAIR_COPY))
    check(emptied.startswith("repaired: 0 entries"), f"a stream without the entry: {emptied}")
    ws4.produce("alerts", "k", {"n": 6})


def no_endless_script(port: int, env: dict[str, str]) -> None:
    import redis
    for s in rr.SERVICES:
        r = redis.Redis(host="127.0.0.1", port=port, username=s.user, password=env[s.secret])
        for words in (("EVAL", "while true do end", "0"), ("SCRIPT", "LOAD", "while true do end"),
                      ("FUNCTION", "LOAD", "#!lua name=x\nredis.register_function('x', function() while true do end end)")):
            try:
                r.execute_command(*words)
                check(False, f"{s.user} may run a script of its own ({words[0]})")
            except redis.exceptions.NoPermissionError:
                pass


def exercise_track_state(t) -> None:
    t.record("k", "a", {"tactic": "TA0001", "time": 1}, 1)
    t.snapshot("k"), t.prune("k", ["a"]), t.mark_truncated("k"), t.is_truncated("k")
    t.mark_left("k"), t.revision("k")
    t.claim_incident("inc-1"), t.bind_incident_id("k", "inc-1"), t.forget_track("k"), t.forget_incident("inc-1")


def exercise_sessions(store) -> None:
    token = store.create("u", "admin", "default")
    check(store.resolve(token) is not None and store.mark_mfa(token), "a session cannot be read back")
    store.count(), store.invalidate_user("u"), store.invalidate(token)


def survives_a_restart(env: dict[str, str]) -> None:
    """Redis replays its append-only file as the user `default` and checks that user's rights for every transaction. If
    `default` had no rights, a restart would silently drop them: the window counters, the sessions, the groups' places."""
    import redis

    def contents(port: int) -> dict[str, object]:
        r = redis.Redis(host="127.0.0.1", port=port, username="admin", password=env["REDIS_PASSWORD"], decode_responses=True)
        out: dict[str, object] = {}
        for key in r.scan_iter(count=1000):
            kind = r.type(key)
            out[key] = (r.xrange(key), [(g["name"], g["last-delivered-id"], g["pending"]) for g in r.xinfo_groups(key)]
                        ) if kind == "stream" else r.zrange(key, 0, -1, withscores=True) if kind == "zset" else \
                r.hgetall(key) if kind == "hash" else sorted(r.smembers(key)) if kind == "set" else r.get(key)
        return out

    from shared.bus import _RedisBus
    from shared.window import RedisWindowCounter
    from track_state import RedisTrackState
    with tempfile.TemporaryDirectory() as tmp:
        with server(env, Path(tmp)) as port:
            def url(user: str) -> str:
                return f"redis://{user}:{env[dict(rr.USERS)[user]]}@127.0.0.1:{port}/0"
            now = int(time.time() * 1000)
            for i in range(20):
                _RedisBus(url("ws2-normalization")).produce("normalized.events", key="k", payload={"n": i})
            bus = _RedisBus(url("ws4-detection"))
            got = list(bus.consume("normalized.events", group="cg-detect", block_ms=1))
            bus.ack_batch(got[:15], "cg-detect")
            RedisWindowCounter(redis.Redis.from_url(url("ws4-detection"), decode_responses=True)).hit("a", now, 600000, "m")
            track = RedisTrackState(redis.Redis.from_url(url("ws8-correlation"), decode_responses=True), ttl_s=600)
            track.record("k", "a", {"tactic": "TA0001", "time": 1}, 1)
            track.claim_incident("inc-1"), track.bind_incident_id("k", "inc-1")
            os.environ["REDIS_URL"] = url("ws3-indexer")
            from shared.sessions import RedisSessionStore
            RedisSessionStore(ttl_s=600).create("u", "admin", "default")
            before = contents(port)
        with server(env, Path(tmp)) as port:
            after = contents(port)
    kinds = {k.split(":")[0] for k in before}
    check(kinds == {"normalized.events", "ws4", "ws8", "fengarde"}, f"the test wrote only {sorted(kinds)}")
    check(before == after, "a restart lost or changed: "
          + ", ".join(sorted(k.split(":")[0] for k in before.keys() | after.keys() if before.get(k) != after.get(k))))


def what_stays_open(port: int, env: dict[str, str]) -> None:
    import redis
    print("\nWho can push older entries out of a stream by adding one with a length limit (not stopped by a right):")
    admin = redis.Redis(host="127.0.0.1", port=port, username="admin", password=env["REDIS_PASSWORD"], decode_responses=True)
    streams = sorted({t for s in rr.SERVICES for t, c in s.topics().items() if "xadd" in c})
    for stream in streams:
        can = []
        for s in rr.SERVICES:
            for _ in range(3):
                admin.xadd(stream, {"key": "", "payload": "{}"})
            r = redis.Redis(host="127.0.0.1", port=port, username=s.user, password=env[s.secret])
            try:
                r.xadd(stream, {"key": "", "payload": "{}"}, maxlen=1, approximate=False)
            except redis.exceptions.NoPermissionError:
                check(admin.xlen(stream) >= 3, f"{s.user} was refused and {stream} shrank")
                continue
            check(admin.xlen(stream) == 1, f"XADD MAXLEN by {s.user} left {admin.xlen(stream)} entries in {stream}")
            can.append(s.user)
        check(set(can) == {s.user for s in rr.SERVICES if "xadd" in s.topics().get(stream, set())}, f"{stream}: {can}")
        print(f"  {stream}: {', '.join(can)}")
    # any reader of a stream can read in the name of another group
    ws9 = next(s for s in rr.SERVICES if s.user == "ws9-resolver")
    admin.xadd("alerts", {"key": "", "payload": "{}"})
    admin.xgroup_create("alerts", "of-another-service", id="0")
    r = redis.Redis(host="127.0.0.1", port=port, username=ws9.user, password=env[ws9.secret])
    check(r.xreadgroup("of-another-service", "me", {"alerts": ">"}), "groups are separated now: correct the guide")


def local(matrix: bool) -> int:
    if os.name != "posix" or not shutil.which("redis-server"):
        print("[SKIP] redis rights live: no redis-server on this machine; nothing was tried")
        return 0
    import redis
    test_refusals()
    env = passwords()
    secret = dict(rr.USERS)
    with server(env) as port:
        clients: dict[str, redis.Redis] = {}

        def send(user: str, words: tuple[str, ...]) -> str:
            c = clients.setdefault(user, redis.Redis(host="127.0.0.1", port=port, username=user, decode_responses=True,
                                                     password=env.get(secret.get(user, ""), "wrong")))
            try:
                c.execute_command(*words)
                return ""
            except redis.exceptions.NoPermissionError as exc:
                return f"NOPERM {exc}"
            except redis.exceptions.AuthenticationError as exc:
                return f"WRONGPASS {exc}"
            except redis.exceptions.RedisError as exc:
                return str(exc) or "error"

        got = try_everything(send)
        if matrix:
            print_matrix(got)
    with server(env) as port:
        no_endless_script(port, env)
        real_clients(port, env)
        scripts_come_back(port, env)
        a_stream_at_its_last_id(port, env)
        what_stays_open(port, env)
    survives_a_restart(env)
    return report()


def compose(container: str, matrix: bool) -> int:
    """Against a running container, with the passwords it already holds: they never leave it."""
    script = r'''
S=$(printf '\037')
while IFS= read -r line; do
  IFS="$S"; set -- $line; unset IFS
  user=$1 name=$2; shift 2
  if [ "$user" = "DRYRUN" ]; then set -- ACL DRYRUN "$@"; user=admin; name=REDIS_PASSWORD; fi
  eval "export REDISCLI_AUTH=\${$name:-wrong}"
  printf '%s\n' "$(redis-cli --no-auth-warning --user "$user" -p ${PROBE_PORT:-6379} "$@" 2>&1 </dev/null | head -1)"
done'''
    env = redis_admin.container_env(container) if shutil.which("docker") else {}
    if not env.get("REDIS_HEALTH_PASSWORD"):
        print(f"[SKIP] redis rights live: no container {container} with Redis users; nothing was tried")
        return 1 if os.environ.get("FENGARDE_E2E_STRICT") == "1" else 0
    ha = bool(env.get("REDIS_REPLICA_PASSWORD"))
    secret = dict(rr.USERS)
    plan: list[str] = []

    def line(user: str, words: tuple[str, ...]) -> str:
        return "\037".join((user, secret.get(user, "NO_SUCH_PASSWORD"), *words))

    def dry(user: str, words: tuple[str, ...]) -> str:
        return "\037".join(("DRYRUN", "-", user, *words))

    answers: dict[str, str] = {}
    for phase in ("plan", "check"):
        def ask(text: str) -> str:
            if phase == "plan":
                plan.append(text)
                return ""
            answer = answers[text]
            return "NOPERM " + answer if "no permissions" in answer or "has no perm" in answer else (
                "WRONGPASS" if "WRONGPASS" in answer or "AUTH failed" in answer else answer)

        FAILS.clear()
        with contextlib.redirect_stdout(sys.stdout if phase == "check" else io.StringIO()):
            got = try_everything(lambda u, w: ask(line(u, w)), lambda u, w: ask(dry(u, w)), ha)
        if phase == "plan":
            r = subprocess.run(["docker", "exec", "-i", container, "sh", "-c", script], input="\n".join(plan) + "\n",
                               capture_output=True, text=True)
            replies = r.stdout.splitlines()
            assert len(replies) == len(plan), f"{len(replies)} answers to {len(plan)} commands: {r.stderr[-400:]}"
            answers = dict(zip(plan, replies))
    loaded = redis_admin.redis_cli(container, "script", "exists", *shas()).stdout.split()
    check(loaded == ["1"] * len(shas()), f"{container} does not know every script: {loaded}")
    if matrix:
        print_matrix(got)
    return report("")


def report(also: str = "; the services' own code works with their users, also after a restart") -> int:
    if FAILS:
        print(f"[FAIL] redis rights live: {len(FAILS)} problem(s)")
        for f in FAILS[:40]:
            print("  -", f)
        return 1
    print(f"[OK] redis rights live: refused exactly what the table does not grant{also}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="try the Redis rights on a real server")
    ap.add_argument("--compose", metavar="CONTAINER", help="a running Redis container, for example siem-bus")
    ap.add_argument("--matrix", action="store_true")
    args = ap.parse_args(argv)
    return compose(args.compose, args.matrix) if args.compose else local(args.matrix)


if __name__ == "__main__":
    sys.exit(main())
