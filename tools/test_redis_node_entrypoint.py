"""infra/redis-node-entrypoint.sh keeps a Redis node's role across a restart. No Docker: a fake redis-server on PATH
prints how it was called.

Plants what Sentinel writes (CONFIG REWRITE) between two starts, and checks the compose file really starts all three
HA data nodes through the script, with the script mounted. Without either, a full restart after a failover brings the
old master back with old data (docs/reports/ha-recovery-2026-12-24.md).
"""
from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import redis_rights  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "infra" / "redis-node-entrypoint.sh"
FLAGS = ["--appendonly", "yes", "--requirepass", "p w$1", "--min-replicas-to-write", "1"]


def start(folder: Path, *args: str, ok: bool = True, **more: str) -> tuple[list[str], str]:
    """(arguments redis-server got after the config path, content of the config file)."""
    fake = folder / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "redis-server").write_text('#!/bin/sh\nfor a in "$@"; do printf "ARG:%s\\n" "$a"; done\n')
    (fake / "redis-server").chmod(0o755)
    conf = folder / "node.conf"
    r = subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True, timeout=20,
                       env={**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "REDIS_NODE_CONF": str(conf), **more})
    assert (r.returncode == 0) == ok, (r.returncode, r.stderr)
    if not ok:
        return [], r.stderr
    got = [line[4:] for line in r.stdout.splitlines() if line.startswith("ARG:")]
    assert got[0] == str(conf), got
    return got[1:], conf.read_text()


def test_first_start_takes_the_role_from_the_command_line() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        args, conf = start(Path(tmp), "redis-server", *FLAGS[:2], "--replicaof", "172.28.0.11", "6379", *FLAGS[2:])
        assert conf.strip() == "replicaof 172.28.0.11 6379", conf
        assert args == FLAGS, "every other argument is passed on unchanged and unsplit"
    with tempfile.TemporaryDirectory() as tmp:
        args, conf = start(Path(tmp), "redis-server", *FLAGS)
        assert conf.strip() == "" and args == FLAGS, "no --replicaof: a master"
        if os.name == "posix":
            mode = stat.S_IMODE((Path(tmp) / "node.conf").stat().st_mode)
            assert mode == 0o600, oct(mode)
    print("[ok] first start: role from --replicaof, other flags untouched, file only for the owner")


def test_restart_keeps_the_role_sentinel_wrote() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        replica = ("redis-server", *FLAGS, "--replicaof", "172.28.0.11", "6379")
        start(folder, *replica)
        # Promoted: Redis drops the replicaof line when it rewrites the file.
        (folder / "node.conf").write_text('appendonly yes\nrequirepass "old"\nuser default on #abc ~* &* +@all\n')
        args, conf = start(folder, *replica)
        assert conf.strip() == "", f"the promoted replica must stay master, got {conf!r}"
        assert args == FLAGS, "settings come from the command line, not from the old file"
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        start(folder, "redis-server", *FLAGS)
        # The old master, turned into a replica of the promoted node.
        (folder / "node.conf").write_text('appendonly yes\nreplicaof 172.28.0.13 6379\nmasterauth "old"\n')
        _, conf = start(folder, "redis-server", *FLAGS)
        assert conf.strip() == "replicaof 172.28.0.13 6379", conf
    print("[ok] restart: a promoted replica stays master, the old master stays a replica of it")


def test_bad_calls_are_refused() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        for args in ((), ("sh",), ("redis-server", "--replicaof", "172.28.0.11")):
            start(Path(tmp), *args, ok=False)
    print("[ok] refused: another command, or --replicaof without a port")


def test_the_login_to_the_master_is_in_the_file_only() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for password in ("first-replica-pw", "second-replica-pw"):       # a new password counts at the next start
            args, conf = start(folder, "redis-server", *FLAGS, "--replicaof", "172.28.0.11", "6379",
                               REDIS_REPLICA_PASSWORD=password)
            assert conf.splitlines() == ["replicaof 172.28.0.11 6379", "masteruser replica", f"masterauth {password}"], conf
            assert args == FLAGS, "the password must not be on the command line"
    print("[ok] a node logs in to its master as the user replica, renewed at each start")


def test_sentinel_renews_its_logins_and_keeps_its_state() -> None:
    env = {n: f"{n.lower()}-0123456789" for n in ("REDIS_PASSWORD", *redis_rights.USER_SECRETS)}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        fake = folder / "bin"
        fake.mkdir()
        (fake / "redis-sentinel").write_text('#!/bin/sh\necho "STARTED $1"\n')
        (fake / "redis-sentinel").chmod(0o755)
        conf, users = folder / "sentinel.conf", folder / "users.acl"

        def run(**more: str) -> subprocess.CompletedProcess:
            return subprocess.run(["sh", str(ROOT / "infra" / "redis-sentinel-entrypoint.sh")], capture_output=True, text=True,
                                  timeout=20, env={"PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", **env,
                                                   "REDIS_SENTINEL_CONF": str(conf), "REDIS_SENTINEL_USERS_FILE": str(users),
                                                   "REDIS_USERS_SCRIPT": str(ROOT / "infra" / "redis-users.sh"),
                                                   "REDIS_SENTINEL_USERS_TEMPLATE": str(redis_rights.SENTINEL_FILE), **more})
        # the state an installation from before has: one password for everybody, and a master Sentinel has moved to
        state = ("port 26379\nsentinel monitor mymaster 172.28.0.13 6379 2\nsentinel auth-pass mymaster the-old-one\n"
                 "user default on nopass ~* +@all\nsentinel myid abc\nsentinel known-replica mymaster 172.28.0.11 6379\n")
        conf.write_text(state)
        for new in ("sentinel-pw-one-0123", "sentinel-pw-two-0123"):
            r = run(REDIS_SENTINEL_PASSWORD=new)
            text = conf.read_text()
            assert r.returncode == 0 and "STARTED" in r.stdout, r.stderr
            assert "monitor mymaster 172.28.0.13 6379 2" in text and "myid abc" in text and "known-replica" in text, text
            assert "the-old-one" not in text and "nopass" not in text, "old logins must go"
            assert text.count("auth-pass") == 1 and f"sentinel auth-pass mymaster {new}" in text, text
            assert "sentinel auth-user mymaster sentinel" in text and f"sentinel sentinel-pass {new}" in text, text
            assert new not in r.stdout + r.stderr + users.read_text(), "the password was printed or is in the user file"
        shared = run(REDIS_SENTINEL_PASSWORD=env["REDIS_HEALTH_PASSWORD"])
        assert shared.returncode == 1 and "STARTED" not in shared.stdout, "a shared password must be refused"
        conf.write_text(state)
        assert run(REDIS_SENTINEL_PASSWORD="").returncode == 0 and conf.read_text() == state, "without users: as before"
    print("[ok] Sentinel: its users and logins are renewed at every start, what it knows about the master stays")


def test_compose_starts_every_data_node_through_the_script() -> None:
    text = (ROOT / "infra" / "docker-compose.ha.yml").read_text(encoding="utf-8")
    services = yaml.load(text, Loader=type("L", (yaml.SafeLoader,), {
        "yaml_multi_constructors": {"!": lambda loader, suffix, node: loader.construct_mapping(node, deep=True)
                                    if isinstance(node, yaml.MappingNode) else None}}))["services"]
    for name in ("redis-1", "redis-2", "redis-3"):
        service = services[name]
        starts = [line.strip() for line in service["command"].splitlines() or [service["command"]]]
        assert "exec sh /redis-node-entrypoint.sh redis-server " in " ".join(starts), f"{name} bypasses the script"
        assert "./redis-node-entrypoint.sh:/redis-node-entrypoint.sh:ro" in service["volumes"], f"{name}: not mounted"
        assert any(v.endswith(":/data") for v in service["volumes"]), f"{name}: the role needs the /data volume"
    print("[ok] compose: redis-1..3 start through the script, which is mounted, with /data on a volume")


if __name__ == "__main__":
    if os.name != "posix":
        print("[SKIP] needs a POSIX shell")
        sys.exit(0)
    test_first_start_takes_the_role_from_the_command_line()
    test_restart_keeps_the_role_sentinel_wrote()
    test_bad_calls_are_refused()
    test_the_login_to_the_master_is_in_the_file_only()
    test_sentinel_renews_its_logins_and_keeps_its_state()
    test_compose_starts_every_data_node_through_the_script()
    print("PASS")
