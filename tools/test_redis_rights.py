"""The Redis rights of each service (tools/redis_rights.py) against the code that uses Redis. Zero infrastructure.

A service that starts to use another topic, consumer group or Redis command without a right for it makes this red here,
and not as a refused command in somebody's installation. So does a right that no code uses any more.

How it reads the code: every call that names a topic (produce, consume, a handler map, the backlog warning, the
clean-up) is found in the syntax tree and its topic resolved to constants; a call that cannot be resolved is a failure
too, unless ``BY_HAND`` says what it is. The commands come from the calls on the Redis client in shared/bus.py,
shared/window.py, shared/sessions.py and ws8's track_state.py, and from the ``redis.call`` of their Lua scripts.

``tools/test_redis_rights_live.py`` tries every right and every refusal on a real Redis server.

Run: python tools/test_redis_rights.py
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "services"))
import redis_rights as rr  # noqa: E402
from shared.bus_groups import EXPECTED_GROUPS, OPTIONAL_GROUPS  # noqa: E402

FAILS: list[str] = []

# redis-py method -> the commands it sends. A method that is not here is a failure: say what it needs, then grant it.
CLIENT = {
    "xadd": {"xadd"}, "xlen": {"xlen"}, "xack": {"xack"}, "xtrim": {"xtrim"}, "xrange": {"xrange"},
    "xrevrange": {"xrevrange"}, "xreadgroup": {"xreadgroup"}, "xautoclaim": {"xautoclaim"}, "xclaim": {"xclaim"},
    "xpending": {"xpending"}, "xpending_range": {"xpending"}, "xgroup_create": {"xgroup|create"},
    "xinfo_groups": {"xinfo|groups"}, "xinfo_consumers": {"xinfo|consumers"},
    "zadd": {"zadd"}, "zcard": {"zcard"}, "zrange": {"zrange"}, "zrem": {"zrem"}, "zscore": {"zscore"},
    "zmscore": {"zmscore"}, "zrangebyscore": {"zrangebyscore"}, "zremrangebyscore": {"zremrangebyscore"},
    "hset": {"hset"}, "hget": {"hget"}, "hgetall": {"hgetall"}, "hdel": {"hdel"}, "hmget": {"hmget"},
    "sadd": {"sadd"}, "smembers": {"smembers"}, "set": {"set"}, "get": {"get"}, "delete": {"del"},
    "expire": {"expire"}, "info": {"info"},
    # and SCRIPT LOAD when Redis does not know the script: not granted on purpose (services/shared/redis_scripts.py)
    "register_script": {"evalsha", "script|exists"},
    "ping": {"ping"}, "scan_iter": {"scan"}, "execute": set(),
}
PIPELINE = {"multi", "exec"}        # redis-py wraps a pipeline in a transaction unless told otherwise
KEYLESS = {"info", "script|exists", "multi", "exec", "scan", "ping"}

# ---- What the user files must say, written down a second time on purpose. The table is not asked: a right somebody adds
# there by mistake (FLUSHALL, CONFIG SET, ACL SETUSER ...) must not become its own proof. Changing one of these lines
# means: this user may now do more or less with the whole Redis server, not with one stream.
_BASIC = {"ping", "client|setinfo"}
_WINDOWS = _BASIC | {"info", "script|exists", "multi", "exec"}
MAY_WITHOUT_KEY: dict[str, set[str]] = {
    "ws1-collectors": _BASIC | {"info"}, "ws2-normalization": _BASIC | {"info"},
    "ws3-indexer": _BASIC | {"info", "scan", "multi", "exec"},
    "ws4-detection": _WINDOWS, "ws5-ai": _BASIC | {"info"}, "ws6-inventory": _BASIC | {"info"}, "ws8-correlation": _WINDOWS,
    "ws9-resolver": _BASIC, "ws10-sealer": _BASIC, "devkit-feeder": _BASIC, "shipper": _BASIC,
}
#: every command any service may use on a key; nothing here empties the server, changes its settings or runs foreign code
MAY_ON_KEYS = set("""xadd xlen xack xtrim xrange xrevrange xreadgroup xautoclaim xclaim xpending xgroup|create xinfo|groups
    xinfo|consumers zadd zcard zrange zrem zscore zmscore zrangebyscore zremrangebyscore hset hget hgetall hdel hmget hlen
    hincrby sadd smembers set get del expire evalsha""".split())
MAY_PREFIXES = {"ws3-indexer": {"fengarde:session:*"}, "ws4-detection": {"ws4:win:*"},
                "ws8-correlation": {"ws8:corr:*", "ws8:state:*"}}
_ON = "on #@{}@ resetkeys resetchannels -@all "
OTHER_USERS = {
    "user default": "off resetpass ~* &* +@all",
    "user admin": _ON.format("REDIS_PASSWORD") + "~* &* +@all",
    "user health": _ON.format("REDIS_HEALTH_PASSWORD") + "+ping",
    "ha user replica": _ON.format("REDIS_REPLICA_PASSWORD") + "+psync +replconf +ping",
    "ha user sentinel": _ON.format("REDIS_SENTINEL_PASSWORD") + (
        "&__sentinel__:hello +multi +slaveof +ping +exec +subscribe +config|rewrite +role +publish +info +client|setname "
        "+client|kill +script|kill"),
}
ON_A_SENTINEL = {
    "user default": "off resetpass resetkeys resetchannels -@all",
    "user admin": OTHER_USERS["user admin"],
    "user health": _ON.format("REDIS_HEALTH_PASSWORD") + "+ping +sentinel|get-master-addr-by-name",
    "user sentinel": _ON.format("REDIS_SENTINEL_PASSWORD") + (
        "&__sentinel__:hello +ping +publish +client|setname +sentinel|is-master-down-by-addr"),
}
ASKS_SENTINEL = set(MAY_WITHOUT_KEY) - {"devkit-feeder"}
CALLS_OF_A_CLIENT = re.compile(r"^(self\.)?(r|_r|pipe|look|write|client)$")

# (file, topic expression) that the reader below cannot follow -> what it is. None: not a use of the service's own.
BY_HAND: dict[tuple[str, str], tuple[str, ...] | None] = {
    # the batch path of the offline tools; its topics are TOPICS, which the daemon's handler map also covers
    ("ws3-indexer/main.py", "topic"): (),
}
SENDS_OR_READS = {"produce", "consume", "xadd", "xreadgroup"}
SKIP_FILES = {"demo_round_trip.py"}     # a demo on the memory bus


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


# ---------------------------------------------------------------- commands


def client_calls(tree: ast.AST, clients: re.Pattern = CALLS_OF_A_CLIENT) -> tuple[set[str], set[str]]:
    """(commands sent through a Redis client, client methods this test does not know) under ``tree``. A write to
    ``<topic>.deadletter`` is left out: that is another stream, with the role "deadletter"."""
    commands: set[str] = set()
    unknown: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "run_script":
            commands.add("evalsha")
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if not clients.match(ast.unparse(node.func.value)):
            continue
        name = node.func.attr
        if name == "xadd" and node.args and ast.unparse(node.args[0]) == "f'{topic}.deadletter'":
            continue
        if name == "pipeline":
            plain = any(k.arg == "transaction" and isinstance(k.value, ast.Constant) and k.value.value is False
                        for k in node.keywords)
            commands |= set() if plain else PIPELINE
        elif name in CLIENT:
            commands |= CLIENT[name]
        else:
            unknown.add(name)
    return commands, unknown


def lua_calls(text: str) -> set[str]:
    return {m.lower() for m in re.findall(r"redis\.p?call\(\s*['\"](\w+)", text)}


def test_bus_commands() -> None:
    tree = ast.parse((ROOT / "services/shared/bus.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "_RedisBus")
    methods = {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}

    def commands(name: str, seen: set[str]) -> set[str]:
        if name in seen or name not in methods:
            return set()
        seen.add(name)
        own, unknown = client_calls(methods[name])
        check(not unknown, f"bus.py {name}: Redis client method(s) without a known command: {sorted(unknown)}")
        for node in ast.walk(methods[name]):
            if isinstance(node, ast.Call) and ast.unparse(node.func).startswith("self."):
                own = own | commands(ast.unparse(node.func)[5:], seen)
        return own

    covered: set[str] = set()
    for role, names in rr.METHODS.items():
        need: set[str] = set()
        for name in names:
            check(name in methods, f"METHODS names {name}, which _RedisBus does not have")
            reached: set[str] = set()
            need |= commands(name, reached)
            covered |= reached
        if "produce" in names:
            check("info" in need, f"role {role}: no longer asks how full Redis is; take the right away")
            need.discard("info")            # without a key: MAY_WITHOUT_KEY
        check(need == set(rr.ROLE_COMMANDS[role]),
              f"role {role}: the code sends {sorted(need)}, the table grants {sorted(rr.ROLE_COMMANDS[role])}")
    using = {n for n, node in methods.items() if any(client_calls(node))}
    check(using <= covered, f"_RedisBus methods that use Redis and belong to no role: {sorted(using - covered)}")


def test_capped_topics() -> None:
    from shared.bus import FILL_UP_TO
    check(set(FILL_UP_TO) == rr.CAPPED, f"CAPPED is {sorted(rr.CAPPED)}, shared/bus.py caps {sorted(FILL_UP_TO)}")


def test_other_key_commands() -> None:
    by_source: dict[str, list[rr.Keys]] = {}
    for service in rr.SERVICES:
        for keys in service.keys:
            by_source.setdefault(keys.source, []).append(keys)
    for source, users in by_source.items():
        text = (ROOT / source).read_text(encoding="utf-8")
        sent, unknown = client_calls(ast.parse(text))
        check(not unknown, f"{source}: Redis client method(s) without a known command: {sorted(unknown)}")
        sent |= lua_calls(text) | {"ping"}
        for keys in users:
            check(sent - KEYLESS == set(keys.commands),
                  f"{source}: uses {sorted(sent - KEYLESS)} on keys, {keys.prefix}* is granted {sorted(keys.commands)}")
            check(sent & KEYLESS == keys.keyless | {"ping"},
                  f"{source}: uses {sorted(sent & KEYLESS)} without a key, granted {sorted(keys.keyless | {'ping'})}")
            check(f'"{keys.prefix.rstrip(":")}' in text or keys.source.endswith("window.py"),
                  f"{source}: the key prefix {keys.prefix} is not in it")
    # nobody else holds a Redis client
    holders = set()
    for path in sorted((ROOT / "services").rglob("*.py")):
        if path.name.startswith("test"):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and re.search(
                    r"(^|\.)(Redis|from_url|master_for|slave_for|redis_client_for_backend)$", ast.unparse(node.func)):
                holders.add(path.relative_to(ROOT).as_posix())
    want = {"services/shared/bus.py", "services/shared/window.py", "services/shared/sessions.py",
            "services/ws4-detection/main.py", "services/ws8-correlation/main.py", "services/devkit-feeder/feed.py"}
    check(holders == want, f"files that open a Redis connection changed: {sorted(holders ^ want)}. Work out what they "
                           "need, add it to tools/redis_rights.py, then to this list")
    for name in ("services/ws4-detection/main.py", "services/ws8-correlation/main.py"):
        sent, unknown = client_calls(ast.parse((ROOT / name).read_text(encoding="utf-8")), re.compile(r"client$"))
        check(sent <= {"ping"} and not unknown, f"{name} sends Redis commands of its own: {sorted(sent | unknown)}")
    sent, unknown = client_calls(ast.parse((ROOT / "services/devkit-feeder/feed.py").read_text(encoding="utf-8")))
    check(sent <= {"ping", "xadd"} and not unknown, f"devkit-feeder sends {sorted(sent | unknown)}")


# ---------------------------------------------------------------- topics


class Names:
    """What the names of one service can be: string constants, tuples and lists of them, parameter defaults, loops."""

    def __init__(self, trees: list[ast.AST]) -> None:
        self.values: dict[str, list[ast.expr]] = {}
        for tree in trees:
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        self._set(target, node.value)
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    self._set(node.target, node.value)
                elif isinstance(node, (ast.For, ast.comprehension)):
                    self._set(node.target, node.iter)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = node.args.posonlyargs + node.args.args
                    for arg, default in zip(args[len(args) - len(node.args.defaults):], node.args.defaults):
                        self.values.setdefault(arg.arg, []).append(default)
                    for arg, kw in zip(node.args.kwonlyargs, node.args.kw_defaults):
                        if kw is not None:
                            self.values.setdefault(arg.arg, []).append(kw)

    def _set(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, (ast.Name, ast.Attribute)):
            self.values.setdefault(ast.unparse(target).split(".")[-1], []).append(value)

    def strings(self, node: ast.expr, seen: frozenset[str] = frozenset()) -> set[str]:
        """Every string ``node`` can be; empty when that cannot be told."""
        if isinstance(node, ast.Constant):
            return {node.value} if isinstance(node.value, str) else set()
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return set().union(*(self.strings(e, seen) for e in node.elts))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.strings(node.left, seen), self.strings(node.right, seen)
            return {a + b for a in left for b in right}
        if isinstance(node, ast.JoinedStr):
            out = {""}
            for part in node.values:
                bits = self.strings(part.value if isinstance(part, ast.FormattedValue) else part, seen)
                out = {a + b for a in out for b in bits}
            return out
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ast.unparse(node).split(".")[-1]
            if name in seen:
                return set()
            return set().union(*(self.strings(v, seen | {name}) for v in self.values.get(name, [])))
        return set()


def uses(folder: str, files: list[Path] | None = None) -> dict[str, set]:
    """What the code of one service uses: produce, watch, clean (topics) and consume ((topic, group))."""
    paths = files or [p for p in sorted((ROOT / "services" / folder).rglob("*.py"))
                      if not p.name.startswith("test") and p.name not in SKIP_FILES]
    trees = {p: ast.parse(p.read_text(encoding="utf-8")) for p in paths}
    names = Names(list(trees.values()))
    found: dict[str, set] = {"produce": set(), "consume": set(), "watch": set(), "clean": set()}

    def resolve(path: Path, node: ast.expr) -> set[str]:
        by_hand = BY_HAND.get((f"{folder}/{path.name}", ast.unparse(node)))
        if by_hand is not None:
            return set(by_hand)
        got = names.strings(node)
        check(got, f"{folder}/{path.name}:{node.lineno}: cannot tell which topic or group `{ast.unparse(node)}` is. "
                   "Use a constant, or explain it in BY_HAND")
        return got

    for path, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                last = ast.unparse(node.func).split(".")[-1]
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                if last == "produce" and isinstance(node.func, ast.Attribute):
                    found["produce"] |= resolve(path, node.args[0] if node.args else kw["topic"])
                elif last == "consume" and isinstance(node.func, ast.Attribute):
                    groups = resolve(path, node.args[1] if len(node.args) > 1 else kw["group"])
                    found["consume"] |= {(t, g) for t in resolve(path, node.args[0]) for g in groups}
                elif last == "xadd":
                    found["produce"] |= resolve(path, node.args[0])
                elif last == "start_depth_watchdog" and len(node.args) > 3:
                    found["watch"] |= resolve(path, node.args[3])
                elif last == "start_stream_reaper":
                    found["clean"] |= resolve(path, node.args[3])
            # a handler map: {topic: (group, handler)} or map[topic] = (group, handler)
            pairs: list[tuple[ast.expr, ast.expr]] = []
            if isinstance(node, ast.Dict):
                pairs = [(k, v) for k, v in zip(node.keys, node.values) if k is not None]
            elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Subscript):
                pairs = [(node.targets[0].slice, node.value)]
            for key, value in pairs:
                if isinstance(value, ast.Tuple) and len(value.elts) == 2:
                    groups = {g for g in names.strings(value.elts[0]) if re.match(r"(cg|ws\d+)-", g)}
                    if groups:
                        found["consume"] |= {(t, g) for t in resolve(path, key) for g in groups}
    return found


# Code in services/shared/ runs inside every service, so `uses` above, which looks at one service, does not see what it
# sends. It may pass a topic on that the service gave it, in these places. (file, function, what it calls, topic)
SHARED_PASSES_ON = {
    ("bus.py", "produce", "xadd", "topic"), ("bus.py", "consume", "xreadgroup", "{topic: '>'}"),
    ("bus.py", "_decode_entry", "xadd", "f'{topic}.deadletter'"),
    ("fairness.py", "consume", "consume", "topic"),
    ("runner.py", "_topic_worker", "consume", "topic"), ("runner.py", "run_once", "consume", "topic"),
    ("runner.py", "_process_message", "produce", "f'{topic}.deadletter'"),
    ("runner.py", "_process_batch", "produce", "f'{topic}.deadletter'"),
    ("tenant_gate.py", "admit", "produce", "stream"),       # f"{topic}.deadletter"
}


def shared_uses(path: Path, text: str) -> set[tuple[str, str, str, str]]:
    """Every place in a shared file that sends to or reads from a stream, or hands such a method on. A name that can
    be a constant anywhere in the file stands for that constant."""
    tree = ast.parse(text)
    names = Names([tree])
    out: set[tuple[str, str, str, str]] = set()

    def visit(node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        called = node.func if isinstance(node, ast.Call) else None
        if isinstance(node, ast.Call) and isinstance(called, ast.Attribute) and called.attr in SENDS_OR_READS:
            at = 2 if called.attr == "xreadgroup" else 0        # xreadgroup(group, consumer, {stream: id})
            by_name = next((k.value for k in node.keywords if k.arg == "topic"), None)
            topic = node.args[at] if len(node.args) > at else by_name
            constants = names.strings(topic) if topic is not None else set()
            for what in map(repr, constants) if constants else [ast.unparse(topic) if topic is not None else "?"]:
                out.add((path.name, function, called.attr, what))
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Attribute) and child is not called and child.attr in SENDS_OR_READS:
                out.add((path.name, function, child.attr, "(handed on)"))
            visit(child, function)

    visit(tree, "")
    return out


def test_shared_code_names_no_topic() -> None:
    found: set[tuple[str, str, str, str]] = set()
    for path in sorted((ROOT / "services" / "shared").rglob("*.py")):
        if not path.name.startswith(("test", "sim_")):
            found |= shared_uses(path, path.read_text(encoding="utf-8"))
    for where in sorted(found - SHARED_PASSES_ON):
        check(False, f"services/shared/{where[0]}, {where[1]}: {where[2]} on {where[3]}. Every service that runs this needs "
                     "the right in tools/redis_rights.py; grant it there, then add the place to SHARED_PASSES_ON")
    check(SHARED_PASSES_ON <= found, f"SHARED_PASSES_ON names what is gone: {sorted(SHARED_PASSES_ON - found)}")
    # the reader itself: a constant, a name, and a method handed on
    probe = shared_uses(Path("x.py"), "def f(bus, t):\n bus.produce('a', 1)\n g(bus.produce)\n bus.consume(topic=t)\n")
    check(probe == {("x.py", "f", "produce", "'a'"), ("x.py", "f", "produce", "(handed on)"), ("x.py", "f", "consume", "t")},
          f"shared_uses reads {sorted(probe)}")


def compare(service: rr.Service, found: dict[str, set]) -> None:
    dead = {t + rr.DEADLETTER for t in service.consumes}
    table = {"produce": set(service.produces), "watch": set(service.watches), "clean": set(service.cleans),
             "consume": {(t, g) for t, groups in service.consumes.items() for g in groups}}
    found = {**found, "produce": {t for t in found["produce"] if t not in dead}}
    for role, granted in table.items():
        check(found[role] <= granted, f"{service.user}: the code uses {sorted(found[role] - granted)} ({role}) and has no "
                                      "right for it in tools/redis_rights.py")
        check(granted <= found[role], f"{service.user}: tools/redis_rights.py grants {sorted(granted - found[role])} "
                                      f"({role}), which no code uses")


def test_topics() -> None:
    folders = {p.name for p in (ROOT / "services").iterdir() if p.is_dir() and any(p.glob("*.py")) and p.name != "shared"}
    users = {s.user for s in rr.SERVICES}
    # ws7-dashboard is an nginx image: its Python files are tests and build helpers, none opens a Redis connection
    check(folders - {"ws7-dashboard"} <= users, f"service(s) without a Redis user: {sorted(folders - users)}")
    for service in rr.SERVICES:
        if service.user == "shipper":
            compare(service, uses("tools", [ROOT / "tools" / "agent_log_shipper.py"]))
        else:
            compare(service, uses(service.user))
    ws3 = next(s for s in rr.SERVICES if s.user == "ws3-indexer")
    tree = ast.parse((ROOT / "services/ws3-indexer/main.py").read_text(encoding="utf-8"))
    replacing = Names([tree]).strings(ast.Name("REPLACING_TOPICS"))
    check(replacing == set(ws3.versions), f"ws3 looks for newer versions on {sorted(replacing)}")
    # only WS-3's handlers have `record_of`, so only WS-3 needs the "versions" role
    users_of = {p.parent.name for p in (ROOT / "services").glob("ws*/**/*.py")
                if ".record_of =" in p.read_text(encoding="utf-8") and not p.name.startswith("test")}
    check(users_of == {"ws3-indexer"}, f"record_of is set in {sorted(users_of)}")


def test_groups_match_the_contract() -> None:
    """The clean-up waits for the groups of shared/bus_groups.py; the table must know the same readers."""
    table: dict[str, set[str]] = {}
    for service in rr.SERVICES:
        for topic, groups in service.consumes.items():
            table.setdefault(topic, set()).update(groups)
    for topic, groups in EXPECTED_GROUPS.items():
        check(set(groups) <= table.get(topic, set()) | set(OPTIONAL_GROUPS),
              f"{topic}: bus_groups.py expects {sorted(groups)}, the rights table has {sorted(table.get(topic, set()))}")


# What opens keys that are not streams: the call -> the file it leads to and the constant with the key prefix there.
# RedisWindowCounter takes its prefix as an argument (default "ws4:win").
KEY_STORES = {
    "make_session_store": ("services/shared/sessions.py", "_REDIS_KEY_PREFIX"),
    "RedisSessionStore": ("services/shared/sessions.py", "_REDIS_KEY_PREFIX"),
    "RedisWindowCounter": ("services/shared/window.py", "namespace"),
    "RedisTrackState": ("services/ws8-correlation/track_state.py", "NAMESPACE"),
}


def key_stores(paths: list[Path], shared: Path) -> set[tuple[str, str]]:
    """(file, key prefix) of every key store that code opens, itself or through a module of services/shared/ it
    imports. A name handed on without a call (``store = make_session_store``) counts too."""
    out: set[tuple[str, str]] = set()
    todo, seen = list(paths), set()
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = Names([tree])
        namespaces = {id(n.func): n for n in ast.walk(tree) if isinstance(n, ast.Call)}
        for node in (n for n in ast.walk(tree) if isinstance(n, (ast.ImportFrom, ast.Import, ast.Name, ast.Attribute))):
            modules: list[str] = []
            if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "shared":
                modules = [(node.module or "").removeprefix("shared").strip("."), *(a.name for a in node.names)]
            elif isinstance(node, ast.Import):
                modules = [a.name.removeprefix("shared.") for a in node.names if a.name.startswith("shared.")]
            todo += [f for f in (shared / f"{m}.py" for m in modules if m) if f.is_file()]
            name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
            if name not in KEY_STORES:
                continue
            source, constant = KEY_STORES[name]
            if path == ROOT / source or path.name == Path(source).name:
                continue        # the module itself
            call = namespaces.get(id(node))
            given = [k.value for k in call.keywords if k.arg == "namespace"] if call else []
            if given:
                prefixes = names.strings(given[0])
                check(prefixes, f"{path.name}:{node.lineno}: cannot tell which key prefix `{ast.unparse(given[0])}` is")
            else:
                prefixes = Names([ast.parse((ROOT / source).read_text(encoding="utf-8"))]).strings(ast.Name(constant))
            out |= {(source, p.rstrip(":") + ":") for p in prefixes}
    return out


def test_every_key_a_service_opens_is_granted() -> None:
    shared = ROOT / "services" / "shared"
    for service in rr.SERVICES:
        folder = ROOT / "services" / service.user
        paths = [ROOT / "tools" / "agent_log_shipper.py"] if service.user == "shipper" else [
            p for p in sorted(folder.rglob("*.py")) if not p.name.startswith("test") and p.name not in SKIP_FILES]
        opened, granted = key_stores(paths, shared), {(k.source, k.prefix) for k in service.keys}
        check(opened <= granted, f"{service.user}: the code opens the keys {sorted(opened - granted)} and has no right for them")
        check(granted <= opened, f"{service.user}: has a right for the keys {sorted(granted - opened)}, which no code opens")


def test_key_prefixes() -> None:
    """The namespaces the two window counters and the shared track state are opened with."""
    window = (ROOT / "services/shared/window.py").read_text(encoding="utf-8")
    check('namespace: str = "ws4:win"' in window, "ws4's window namespace is no longer the default ws4:win")
    ws4 = (ROOT / "services/ws4-detection/main.py").read_text(encoding="utf-8")
    check(re.search(r"RedisWindowCounter\(client\)", ws4), "ws4 opens its window counter with another namespace")
    ws8 = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "services/ws8-correlation").glob("*.py")
                  if not p.name.startswith("test"))
    check(set(re.findall(r"""['"](ws\d+:\w+)""", ws8)) == {"ws8:corr", "ws8:state"}, "ws8's key prefixes changed")
    for service in rr.SERVICES:
        for keys in service.keys:
            check(keys.prefix.endswith(":") and len(keys.prefix) > 4, f"{service.user}: prefix {keys.prefix!r}")


# ---------------------------------------------------------------- files


def _users(text: str) -> dict[str, str]:
    """"user NAME" or "ha user NAME" -> the rest of its line."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            m = re.fullmatch(r"((?:ha )?user \S+) (.+)", line)
            check(m and m[1] not in out, f"a line of the user file cannot be read, or a user is in it twice: {line[:60]}")
            if m:
                out[m[1]] = m[2]
    return out


def test_user_files_say_what_is_written_here() -> None:
    """The files Redis reads, against the lists at the top of this file and not against the table they come from."""
    nodes = _users(rr.USERS_FILE.read_text(encoding="utf-8"))
    sentinels = _users(rr.SENTINEL_FILE.read_text(encoding="utf-8"))
    check(set(nodes) == {*OTHER_USERS, *(f"user {u}" for u in MAY_WITHOUT_KEY)}, f"Redis users changed: {sorted(nodes)}")
    check(set(sentinels) == {*ON_A_SENTINEL, *(f"user {u}" for u in ASKS_SENTINEL)}, f"Sentinel users: {sorted(sentinels)}")
    for name, want in OTHER_USERS.items():
        check(nodes.get(name) == want, f"{name}: {nodes.get(name)!r}, expected {want!r}")
    for name, want in ON_A_SENTINEL.items():
        check(sentinels.get(name) == want, f"on a Sentinel, {name}: {sentinels.get(name)!r}, expected {want!r}")
    for user, keyless in MAY_WITHOUT_KEY.items():
        secret = next((s.secret for s in rr.SERVICES if s.user == user), "?")
        start = _ON.format(secret)
        if user in ASKS_SENTINEL:
            check(sentinels.get(f"user {user}") == start + "+ping +client|setinfo +sentinel|masters",
                  f"on a Sentinel, {user}: {sentinels.get(f'user {user}')!r}")
        line = nodes.get(f"user {user}", "")
        check(line.startswith(start), f"{user}: its line starts with {line[:80]!r}")
        selectors = re.findall(r"\(([^()]*)\)", line)
        rest = re.sub(r"\([^()]*\)", "", line.removeprefix(start)).split()
        check(set(rest) == {"+" + c for c in keyless}, f"{user}: without a key it may {sorted(rest)}, expected {sorted(keyless)}")
        for word in " ".join(selectors).split():
            if word.startswith("~"):
                check("*" not in word or word[1:] in MAY_PREFIXES.get(user, set()), f"{user}: too many keys: {word}")
            else:
                check(word[:1] == "+" and word[1:] in MAY_ON_KEYS, f"{user}: may {word} on keys")


def test_redis_loads_the_scripts() -> None:
    """No service may send Redis a script, so Redis must be given exactly the ones in the code."""
    files = {p.name: p.read_bytes() for p in rr.SCRIPTS_DIR.iterdir()}
    check(files == {name: text.encode() for name, text in rr.scripts().items()} and files,
          "infra/redis-scripts/ does not match the code: run tools/redis_rights.py --write")
    check("*.lua text eol=lf" in (ROOT / ".gitattributes").read_text(encoding="utf-8"),
          ".gitattributes: with other line ends in a checkout the scripts would have another SHA-1")
    for path in sorted((ROOT / "services").rglob("*.py")):
        name = path.relative_to(ROOT).as_posix()
        if path.name.startswith("test"):
            continue
        text = path.read_text(encoding="utf-8")
        check(not re.search(r"redis\.p?call\(", text) or name in rr.SCRIPT_SOURCES,
              f"{name} has a Lua script and is not in SCRIPT_SOURCES")
        if name != "services/shared/redis_scripts.py":
            check(not re.search(r"\b(r|client|pipe)\.(eval|script_load|execute_command)\(", text),
                  f"{name}: use shared.redis_scripts.run_script")
    for file, services in (("docker-compose.yml", ("redis",)), ("docker-compose.ha.yml", ("redis-1", "redis-2", "redis-3"))):
        for svc in services:
            body = _compose(file)[svc]
            check({"./redis-scripts.sh:/redis-scripts.sh:ro", "./redis-scripts:/redis-scripts:ro"} <= set(body["volumes"]),
                  f"{file}: {svc} does not get the scripts")
            check("[ -e /tmp/redis-scripts.ready ]" in str(body["healthcheck"]["test"]),
                  f"{file}: {svc} is healthy without the scripts")
    for file in ("docker-compose.yml", "docker-compose.homelab.yml", "docker-compose.ha.yml"):
        for svc, body in _compose(file).items():
            command = str(body.get("command", ""))
            if "redis-users.sh" in command:
                check("{ sh /redis-scripts.sh & } &&" in command, f"{file}: {svc} does not load the scripts")
                own = body if "init" in body or file != "docker-compose.homelab.yml" else _compose("docker-compose.yml")[svc]
                check(own.get("init") is True, f"{file}: {svc} needs init: true, or finished processes of redis-scripts.sh pile up")


def test_generated_files() -> None:
    check(rr.USERS_FILE.read_text(encoding="utf-8") == rr.render_users()
          and rr.SENTINEL_FILE.read_text(encoding="utf-8") == rr.render_sentinel(),
          "infra/*.acl do not match tools/redis_rights.py: run it with --write")
    check(rr.DEFAULT + "\n" in rr.render_users(), "default must keep its rights while off: see redis_rights.DEFAULT")
    guide = (ROOT / "docs/guides/redis-users.md").read_text(encoding="utf-8")
    check(rr.table() in guide, "docs/guides/redis-users.md: the table is out of date (python tools/redis_rights.py --table)")
    for text in (rr.render_users(), rr.render_sentinel()):
        check("user default off resetpass " in text and "nopass" not in text, "default must be off, nobody without password")
        for line in text.splitlines():
            if line.startswith(("user ", "ha user ")) and not line.startswith(("user admin ", "user default off ")):
                check("~*" not in line and "+@" not in line and "allkeys" not in line, f"too wide: {line[:60]}")


def test_documented_commands_name_a_user() -> None:
    """With a password the user `default` is off: `redis-cli -a "$REDIS_PASSWORD"` alone is refused."""
    for path in [ROOT / "README.md", *sorted(ROOT.glob("docs/guides/*.md")), *sorted(ROOT.glob("services/*/INTERFACE.md"))]:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"redis-cli\b", line) and re.search(r"-a \S*REDIS_PASSWORD|REDISCLI_AUTH=", line):
                check("--user" in line or line.lstrip().startswith("REDISCLI_AUTH="),    # ask() sets the user in the line before
                      f"{path.relative_to(ROOT)}:{n}: a Redis command with a password and without --user")


def _compose(name: str) -> dict:
    import yaml     # here, because the live test takes its lists from this file and runs where PyYAML may be missing
    loader = type("L", (yaml.SafeLoader,), {"yaml_multi_constructors": {"!": lambda ld, _s, n: (
        ld.construct_mapping(n, deep=True) if isinstance(n, yaml.MappingNode)
        else ld.construct_sequence(n, deep=True) if isinstance(n, yaml.SequenceNode) else ld.construct_scalar(n))}})
    return yaml.load((ROOT / "infra" / name).read_text(encoding="utf-8"), Loader=loader)["services"]


def _environment(service: dict) -> dict[str, str]:
    env = service.get("environment") or {}
    if isinstance(env, dict):
        return {k: "" if v is None else str(v) for k, v in env.items()}
    return dict(str(e).split("=", 1) for e in env)


def test_compose_gives_each_service_its_own_user() -> None:
    base = _compose("docker-compose.yml")
    for service in rr.SERVICES:
        if service.user == "shipper":
            continue
        check(service.user in base, f"docker-compose.yml has no service {service.user}")
        env = _environment(base.get(service.user, {}))
        user, pw = f"${{REDIS_PASSWORD:+{service.user}}}", f"${{REDIS_PASSWORD:+${{{service.secret}:-}}}}"
        check(env.get("REDIS_USERNAME") == user and env.get("REDIS_PASSWORD") == pw
              and env.get("REDIS_URL") == f"redis://{user}:{pw}@redis:6379/0", f"{service.user}: not its own Redis login")
    files = [p.name for p in sorted((ROOT / "infra").glob("docker-compose*.yml")) if "ws8-" not in p.name]
    brokers = re.compile(r"redis(-\d|-sentinel-\d)?$")
    for name in files:
        for svc, body in _compose(name).items():
            if brokers.match(svc):
                continue
            own = next((s.secret for s in rr.SERVICES if s.user == svc), None)
            for var, value in _environment(body).items():
                for secret in re.findall(r"\$\{(REDIS_\w*PASSWORD)(?!:\+)", value):
                    check(secret == own, f"{name}: {svc} gets {secret} in {var}")
    message = "tools/hardened_env.py --redis-users"
    broker = _environment(base["redis"])
    for name in rr.USER_SECRETS:
        if name in (rr.REPLICA[1], rr.SENTINEL[1]):
            continue
        check(broker.get(name, "").startswith(f"${{REDIS_PASSWORD:+${{{name}:?") and message in broker[name],
              f"docker-compose.yml: redis must refuse to start without {name} and say what to run")
    ha = _compose("docker-compose.ha.yml")
    for svc in ("redis-1", "redis-2", "redis-3"):
        env = _environment(ha[svc])
        check(set(rr.USER_SECRETS) <= set(env), f"{svc}: not every Redis user has its password")
        check(message in env[rr.REPLICA[1]] and message in env[rr.SENTINEL[1]], f"{svc}: no clear message")
    for svc in ("redis-sentinel-1", "redis-sentinel-2", "redis-sentinel-3"):
        needed = {m for m in re.findall(r"@(\w+)@", "\n".join(
            x for x in rr.render_sentinel().splitlines() if x.startswith("user")))}
        check(needed <= set(_environment(ha[svc])), f"{svc}: a Sentinel user has no password")
    for name in ("docker-compose.yml", "docker-compose.homelab.yml", "docker-compose.ha.yml"):
        text = (ROOT / "infra" / name).read_text(encoding="utf-8")
        check("--requirepass" not in text and "redis-cli -a" not in text, f"{name}: one password for everybody is back")


TESTS = (test_bus_commands, test_other_key_commands, test_topics, test_shared_code_names_no_topic,
         test_user_files_say_what_is_written_here, test_redis_loads_the_scripts, test_groups_match_the_contract,
         test_every_key_a_service_opens_is_granted, test_key_prefixes, test_documented_commands_name_a_user,
         test_generated_files, test_compose_gives_each_service_its_own_user)


def main() -> int:
    for test in TESTS:
        test()
    if FAILS:
        print(f"[FAIL] redis rights: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print(f"[OK] redis rights: {len(rr.SERVICES)} users, every topic, group and command in the code has a right and every "
          "right is used; the ACL files, the guide and the compose files agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
