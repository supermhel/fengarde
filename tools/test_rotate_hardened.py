"""Contract test for tools/rotate_hardened.py (roadmap S3b e).

A fake stack stands in for docker compose, OpenSearch's security API and Grafana's API, so the
test needs no Docker. What must hold:

- the default rotation changes the three OpenSearch users, Grafana's admin (when it runs) and
  Redis, in the services first, then in the env file, then recreates the containers;
- every new password is checked by logging in with it;
- no value, old or new, is ever on a command line or in the output;
- a failure rolls back what was already changed and leaves the env file as it was;
- refused secrets (pepper, first console admin) and unknown names change nothing;
- --dry-run, --no-restart, Grafana not running, a leftover .rotating file, OpenSearch down.

The live rotation is in docs/hardened-profile.md.

Run: python tools/test_rotate_hardened.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hardened_env  # noqa: E402
import rotate_hardened as rh  # noqa: E402

FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def _unquote(v: str) -> str:
    v = v.strip()
    if v.startswith('"') and v.endswith('"'):
        v = v[1:-1]
    out, i = [], 0
    while i < len(v):
        if v[i] == "\\" and i + 1 < len(v):
            out.append(v[i + 1])
            i += 2
            continue
        out.append(v[i])
        i += 1
    return "".join(out)


def _curl_cfg(text: str) -> dict[str, str]:
    cfg = {}
    for line in (text or "").splitlines():
        if " = " in line:
            k, v = line.split(" = ", 1)
            cfg[k.strip()] = _unquote(v)
    return cfg


class FakeStack:
    def __init__(self, env: dict[str, str], running: set[str]) -> None:
        self.os = {user: env[k] for k, user in rh.OS_USERS.items()}
        self.gf = env.get(rh.GRAFANA, "")
        self.running = running
        self.argv: list[list[str]] = []
        self.patches = 0
        self.logins: list[str] = []
        self.restarts: list[list[str]] = []
        self.fail_os = self.fail_gf = self.fail_up = False

    def run(self, args: list[str], stdin: str | None) -> tuple[int, str]:
        self.argv.append(list(args))
        if "ps" in args:
            return 0, "\n".join(json.dumps({"Service": s, "State": "running"}) for s in sorted(self.running))
        if "port" in args:
            return 0, "127.0.0.1:3000\n"
        if "up" in args:
            self.restarts.append(list(args))
            return (1 if self.fail_up else 0), ""
        if "exec" in args and "bash" in args:  # super-admin curl
            check(rh.ADMIN_CURL in args, "the admin call must run the fixed ADMIN_CURL script")
            cfg = _curl_cfg(stdin or "")
            if self.fail_os:
                return 0, '{"status":"INTERNAL_SERVER_ERROR"}\n500'
            if cfg.get("request") == "PATCH" and cfg.get("url", "").endswith("/api/internalusers"):
                self.patches += 1
                for op in json.loads(cfg["data"]):
                    self.os[op["path"].split("/")[1]] = op["value"]
                return 0, '{"status":"OK","message":"Resource updated."}\n200'
            return 0, "{}\n404"
        if "exec" in args and "sh" in args:  # login as a user
            user, _, pw = _curl_cfg(stdin or "").get("user", "").partition(":")
            self.logins.append(user)
            return 0, "200" if self.os.get(user) == pw else "401"
        return 1, ""

    def http(self, method: str, url: str, user: str, password: str, body: dict | None) -> int:
        if user != "admin" or password != self.gf:
            return 401
        if method == "PUT" and url.endswith("/api/user/password"):
            if self.fail_gf:
                return 500
            if body and body["oldPassword"] == self.gf and body["newPassword"] == body["confirmNew"]:
                self.gf = body["newPassword"]
                return 200
            return 400
        return 200 if method == "GET" and url.endswith("/api/user") else 404


def fake_env() -> dict[str, str]:
    return {n: f"Test-only-{n.lower().replace('_', '-')}-0123456789" for n in hardened_env.SECRETS}


def env_text(env: dict[str, str]) -> str:
    return "# FENGARDE test env\n" + "".join(f"# about {k}\n{k}={v}\n" for k, v in env.items()) + \
        "# FENGARDE_TLS_BIND=192.0.2.10\n"


def setup(tmp: Path, running: set[str] | None = None):
    env = fake_env()
    path = tmp / "hardened.env"
    path.write_text(env_text(env), encoding="utf-8")
    stack = FakeStack(env, running if running is not None else {"opensearch", "redis", "ws3-indexer", "grafana"})
    lines: list[str] = []
    rot = rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append)
    return env, path, stack, rot, lines


def no_leak(stack: FakeStack, lines: list[str], values: list[str], label: str) -> None:
    flat = " ".join(" ".join(a) for a in stack.argv)
    leaked = [v for v in values if v and (v in flat or any(v in ln for ln in lines))]
    check(not leaked, f"{label}: {len(leaked)} secret value(s) on a command line or in the output")


def test_default_rotation() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        check(rot.execute(None, dry_run=False, restart=True) == 0, f"default rotation must succeed: {lines}")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        for k, user in rh.OS_USERS.items():
            check(new[k] != env[k], f"{k} must change in the env file")
            check(stack.os[user] == new[k], f"OpenSearch user {user} must hold the env file's new value")
        check(new[rh.GRAFANA] != env[rh.GRAFANA] and stack.gf == new[rh.GRAFANA], "Grafana changed and matches")
        check(new["REDIS_PASSWORD"] != env["REDIS_PASSWORD"], "Redis password rotated by default")
        for k in ("FENGARDE_API_KEY", "FENGARDE_INGEST_TOKEN", "FENGARDE_API_KEY_PEPPER", "FENGARDE_ADMIN_PASSWORD"):
            check(new[k] == env[k], f"{k} must not change by default")
        check(stack.patches == 1, f"one PATCH for the three OpenSearch users, saw {stack.patches}")
        check(sorted(stack.logins) == sorted(rh.OS_USERS.values()), f"each new OpenSearch password is checked: {stack.logins}")
        check(len(stack.restarts) == 1 and stack.restarts[0][-6:] == ["up", "-d", *sorted(stack.running)],
              f"restart: up -d of exactly the running services, got {stack.restarts}")
        check(not rot.staged.exists(), "the .rotating file is gone after success")
        text = path.read_text(encoding="utf-8")
        check("# FENGARDE test env" in text and "# FENGARDE_TLS_BIND=192.0.2.10" in text, "comments kept")
        if os.name == "posix":
            check((path.stat().st_mode & 0o777) == 0o600, "env file stays mode 600")
        no_leak(stack, lines, list(env.values()) + list(new.values()), "default rotation")


def test_dry_run() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        before = path.read_text(encoding="utf-8")
        check(rot.execute(None, dry_run=True, restart=True) == 0, "dry run exits 0")
        check(path.read_text(encoding="utf-8") == before and stack.patches == 0 and not stack.restarts,
              "dry run changes nothing")
        check(any(ln.startswith("would rotate OPENSEARCH_ADMIN_PASSWORD") for ln in lines), f"dry run lists keys: {lines}")
        no_leak(stack, lines, list(env.values()), "dry run")


def test_grafana_not_running() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp), {"opensearch", "redis"})
        check(rot.execute(None, dry_run=False, restart=True) == 0, f"rotation without Grafana succeeds: {lines}")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        check(new[rh.GRAFANA] == env[rh.GRAFANA], "Grafana's value must stay when Grafana is not running")
        check(any("skip GF_SECURITY_ADMIN_PASSWORD" in ln for ln in lines), "the skip is reported")
        check(stack.restarts and "grafana" not in stack.restarts[0], "Grafana is not started by the restart")


def test_grafana_failure_rolls_back() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        stack.fail_gf = True
        before = path.read_text(encoding="utf-8")
        check(rot.execute(None, dry_run=False, restart=True) == 1, "a Grafana failure exits 1")
        check(path.read_text(encoding="utf-8") == before, "env file unchanged after a failure")
        for k, user in rh.OS_USERS.items():
            check(stack.os[user] == env[k], f"OpenSearch user {user} rolled back to the old value")
        check(stack.patches == 2, f"change + rollback = 2 PATCHes, saw {stack.patches}")
        check(not stack.restarts and not rot.staged.exists(), "no restart and no .rotating file after rollback")
        no_leak(stack, lines, list(env.values()), "rollback")


def test_opensearch_failure() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        stack.fail_os = True
        before = path.read_text(encoding="utf-8")
        check(rot.execute(None, dry_run=False, restart=True) == 1, "an OpenSearch failure exits 1")
        check(path.read_text(encoding="utf-8") == before and stack.gf == env[rh.GRAFANA] and not stack.restarts,
              "nothing changes when OpenSearch refuses")
        check(any("answered 500" in ln for ln in lines), f"the refusal is reported: {lines}")


def test_only_and_refusals() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        check(rot.execute(["FENGARDE_INGEST_TOKEN"], dry_run=False, restart=True) == 0, "--only an env-only key")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        changed = [k for k in env if new[k] != env[k]]
        check(changed == ["FENGARDE_INGEST_TOKEN"], f"--only changes exactly that key, changed {changed}")
        check(stack.patches == 0 and len(stack.restarts) == 1, "env-only: no API call, one restart")
        for bad in (["FENGARDE_API_KEY_PEPPER"], ["FENGARDE_ADMIN_PASSWORD"], ["NOT_A_SECRET"]):
            before = path.read_text(encoding="utf-8")
            check(rot.execute(bad, dry_run=False, restart=True) == 2, f"{bad} must be refused with exit 2")
            check(path.read_text(encoding="utf-8") == before, f"{bad}: nothing changes")


def test_preconditions() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp), {"redis"})
        before = path.read_text(encoding="utf-8")
        check(rot.execute(None, dry_run=False, restart=True) == 2, "OpenSearch down: exit 2")
        check(path.read_text(encoding="utf-8") == before, "OpenSearch down: nothing changes")
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        rot.staged.write_text("leftover", encoding="utf-8")
        check(rot.execute(None, dry_run=False, restart=True) == 2, "a leftover .rotating file: exit 2")
        check(rot.staged.read_text(encoding="utf-8") == "leftover" and stack.patches == 0, "leftover left alone")
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        check(rot.execute(None, dry_run=False, restart=False) == 0 and not stack.restarts, "--no-restart")
        check(any("up -d" in ln for ln in lines), "--no-restart prints the command to run")
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        stack.fail_up = True
        check(rot.execute(None, dry_run=False, restart=True) == 1, "a failed restart exits 1")
        check(any("services may be stopped" in ln and " up -d " in ln for ln in lines),
              f"a failed restart says services may be stopped and gives the command: {lines[-1:]}")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        check(stack.os["admin"] == new["OPENSEARCH_ADMIN_PASSWORD"], "after a failed restart the file still matches")


def test_admin_script() -> None:
    script = rh.ADMIN_CURL
    check('"$(cat "$T/tls.pass")"' in script and "| curl -s -K -" in script,
          "the keystore password is read inside the container and goes to curl through its config on stdin")
    check("--insecure" not in script and " -k " not in script, "the admin call verifies OpenSearch's certificate")
    check(rh._curl_quote('a"b\\c') == '"a\\"b\\\\c"', "curl config quoting")


if __name__ == "__main__":
    for fn in (test_default_rotation, test_dry_run, test_grafana_not_running, test_grafana_failure_rolls_back,
               test_opensearch_failure, test_only_and_refusals, test_preconditions, test_admin_script):
        fn()
    if FAILS:
        print("[FAIL] rotate_hardened:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] rotate_hardened: services first (OpenSearch via the admin certificate, Grafana API), each new "
          "password checked by login, then the env file and a restart; failures roll back; refused and unknown "
          "names change nothing; no value on a command line or in the output")
