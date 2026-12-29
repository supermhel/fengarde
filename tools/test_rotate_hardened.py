"""Contract test for tools/rotate_hardened.py (roadmap S3b e).

A fake stack stands in for docker compose, OpenSearch's security API and Grafana's API, so the
test needs no Docker. What must hold:

- the default rotation changes the three OpenSearch users, Grafana's admin (when it runs) and
  Redis, in the services first, then in the env file, then recreates the containers;
- every new password is checked by logging in with it;
- no value, old or new, is ever on a command line or in the output;
- a failure rolls back what was already changed and leaves the env file as it was; the undo of each
  change is registered before its request, so a failed check or a lost answer is undone too
  (review of #262, cases R1-R3); when an undo cannot be checked, the tool says STATE UNCERTAIN,
  keeps the .rotating file (the only copy of the new values) and exits 3;
- a fixed container_name that another compose project uses stops the tool before any change;
- --no-restart is refused while the OpenSearch admin password rotates;
- refused secrets (pepper, first console admin) and unknown names change nothing;
- --dry-run, --no-restart, Grafana not running, a leftover .rotating file, OpenSearch down;
- per-sender tokens (--rotate-sender, then --finish-sender): only that sender's tokens change in the env
  file (old kept, new added; then only the newest kept), followed by one `up -d` of the running services;
  ws1 not running, an unknown or invalid id, a rotation already in progress or a name clash change nothing
  (exit 2); a failed restart exits 4; no token on a command line or in the output.

The live rotation is in docs/guides/hardened-profile.md.

Run: python tools/test_rotate_hardened.py
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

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
        self.gf_puts = 0
        self.fail_os = self.fail_gf = self.fail_up = False
        # Review cases: counts of calls that go wrong, consumed one per call.
        self.login_503 = 0      # R1: the login check answers 503
        self.lost_patch = 0     # R2: the PATCH is applied, its answer is lost (docker exec fails)
        self.gf_check_500 = 0   # R3: the Grafana PUT is applied, the check GET answers 500
        self.gf_gone_after_put = False  # Grafana unreachable once a PUT went through
        # Re-review of #262: exceptions (not answers) raised by the transport, one per call.
        self.raise_after_patch: list[BaseException] = []  # docker exec after the PATCH was applied
        self.gf_raise_after_put: list[BaseException] = []  # Grafana HTTP calls once a PUT went through
        self.containers = {"siem-bus": "fgtest", "siem-store": "fgtest"}  # name -> compose project

    def run(self, args: list[str], stdin: str | None) -> tuple[int, str]:
        self.argv.append(list(args))
        if args[:2] == ["docker", "ps"]:
            return 0, "".join(f"{n}\t{o}\n" for n, o in self.containers.items())
        if "config" in args:
            if "--profiles" in args:
                return 0, "observability\n"
            check("--no-interpolate" in args, "compose config must not interpolate: its output would hold the secrets")
            check(args.count("--profile") == 1, "compose config must load every profile")
            return 0, json.dumps({"name": "fgtest", "services": CONFIG_SERVICES})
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
                if self.raise_after_patch:
                    raise self.raise_after_patch.pop(0)
                if self.lost_patch:
                    self.lost_patch -= 1
                    return 1, ""
                return 0, '{"status":"OK","message":"Resource updated."}\n200'
            return 0, "{}\n404"
        if "exec" in args and "sh" in args:  # login as a user
            user, _, pw = _curl_cfg(stdin or "").get("user", "").partition(":")
            self.logins.append(user)
            if self.login_503:
                self.login_503 -= 1
                return 0, "503"
            return 0, "200" if self.os.get(user) == pw else "401"
        return 1, ""

    def http(self, method: str, url: str, user: str, password: str, body: dict | None) -> int:
        if self.gf_gone_after_put and self.gf_puts:
            return 0
        if self.gf_raise_after_put and self.gf_puts:
            raise self.gf_raise_after_put.pop(0)
        if user != "admin" or password != self.gf:
            return 401
        if method == "PUT" and url.endswith("/api/user/password"):
            if self.fail_gf:
                return 500
            if body and body["oldPassword"] == self.gf and body["newPassword"] == body["confirmNew"]:
                self.gf = body["newPassword"]
                self.gf_puts += 1
                return 200
            return 400
        if self.gf_check_500:
            self.gf_check_500 -= 1
            return 500
        return 200 if method == "GET" and url.endswith("/api/user") else 404


# What `docker compose config --format json` gives for the parts the preflight reads.
CONFIG_SERVICES = {
    "redis": {"container_name": "siem-bus"},
    "opensearch": {"container_name": "siem-store"},
    "ws3-indexer-init": {"container_name": "siem-ws3-indexer-init"},
    "ws3-indexer": {"depends_on": {"opensearch": {}, "ws3-indexer-init": {}}},
    "grafana": {"container_name": "siem-grafana"},
    "prometheus": {"container_name": "siem-prometheus"},
}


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
        for k in rh.redis_rights.USER_SECRETS:
            check(new[k] != env[k] and len(new[k]) >= 32, f"{k} rotated by default")
        check(len({new[k] for _user, k in rh.redis_rights.USERS}) == len(rh.redis_rights.USERS), "one password per Redis user")
        for k in ("FENGARDE_API_KEY", "FENGARDE_INGEST_TOKEN", "FENGARDE_API_KEY_PEPPER", "FENGARDE_ADMIN_PASSWORD",
                  "FENGARDE_SENDER_AUTH_KEY"):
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
        # ADR-012 S2: the sender-auth key rotates only on request (queued signed events then read asserted)
        old = rh.read_env(path.read_text(encoding="utf-8"))
        check(rot.execute(["FENGARDE_SENDER_AUTH_KEY"], dry_run=False, restart=True) == 0, "--only the sender-auth key")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        changed = [k for k in old if new[k] != old[k]]
        sak = new["FENGARDE_SENDER_AUTH_KEY"]
        check(changed == ["FENGARDE_SENDER_AUTH_KEY"] and len(sak) == 48 and sak[0] in hardened_env.FIRST,
              f"--only FENGARDE_SENDER_AUTH_KEY changes exactly that key (48 characters, FIRST-class first), {changed}")
        for bad in (["FENGARDE_API_KEY_PEPPER"], ["FENGARDE_ADMIN_PASSWORD"], ["NOT_A_SECRET"]):
            before = path.read_text(encoding="utf-8")
            check(rot.execute(bad, dry_run=False, restart=True) == 2, f"{bad} must be refused with exit 2")
            check(path.read_text(encoding="utf-8") == before, f"{bad}: nothing changes")


def test_fixes_a_leading_dash_value() -> None:
    """Env files written before the generator fix may hold a Dashboards password starting with '-', which stops
    Dashboards (check_open_surfaces: dashboards-password-option). --only that key replaces it with a safe value."""
    key = "OPENSEARCH_DASHBOARDS_PASSWORD"
    with tempfile.TemporaryDirectory() as tmp:
        env = fake_env()
        env[key] = "-" + env[key]
        path = Path(tmp) / "hardened.env"
        path.write_text(env_text(env), encoding="utf-8")
        stack = FakeStack(env, {"opensearch", "redis", "ws3-indexer"})
        lines: list[str] = []
        rot = rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append)
        check(rot.execute([key], dry_run=False, restart=True) == 0, f"rotating a leading-dash value succeeds: {lines}")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        check(new[key] != env[key] and new[key][:1] in hardened_env.FIRST,
              "the new Dashboards password starts with a letter or digit")
        check(stack.os[rh.OS_USERS[key]] == new[key], "OpenSearch holds the new value")
        check([k for k in env if new[k] != env[k]] == [key], "only that key changes")
        no_leak(stack, lines, list(env.values()) + list(new.values()), "leading-dash rotation")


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
        check(any("do not delete it yet" in ln and "logs in" in ln for ln in lines) and
              not any("or delete it" in ln for ln in lines),
              f"the leftover message never advises deleting the only copy before finding what logs in: {lines}")
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        check(rot.execute(["OPENSEARCH_INDEXER_PASSWORD"], dry_run=False, restart=False) == 0
              and not stack.restarts, "--no-restart")
        check(any("up -d" in ln for ln in lines), "--no-restart prints the command to run")
    with tempfile.TemporaryDirectory() as tmp:  # SF4
        env, path, stack, rot, lines = setup(Path(tmp))
        before = path.read_text(encoding="utf-8")
        check(rot.execute(None, dry_run=False, restart=False) == 2, "--no-restart with the admin password: exit 2")
        check(path.read_text(encoding="utf-8") == before and stack.patches == 0 and not rot.staged.exists(),
              "--no-restart with the admin password changes nothing")
        check(any("healthcheck" in ln for ln in lines), f"the refusal says why: {lines}")
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        stack.fail_up = True
        check(rot.execute(None, dry_run=False, restart=True) == 4, "a failed restart exits 4 (not 1, the rollback)")
        check(any("services may be stopped" in ln and " up -d " in ln for ln in lines),
              f"a failed restart says services may be stopped and gives the command: {lines[-1:]}")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        check(stack.os["admin"] == new["OPENSEARCH_ADMIN_PASSWORD"], "after a failed restart the file still matches")


def _undo_case(label: str, rc: int, arrange, old_values_back: bool = True) -> tuple:
    """Run a default rotation with the stack arranged to fail; check what every failure must hold."""
    tmp = tempfile.mkdtemp()
    env, path, stack, rot, lines = setup(Path(tmp))
    arrange(stack)
    before = path.read_text(encoding="utf-8")
    got = rot.execute(None, dry_run=False, restart=True)
    check(got == rc, f"{label}: exit {rc} expected, got {got}: {lines}")
    check(path.read_text(encoding="utf-8") == before, f"{label}: env file unchanged")
    check(not stack.restarts, f"{label}: no restart")
    if old_values_back:
        for k, user in rh.OS_USERS.items():
            check(stack.os[user] == env[k], f"{label}: OpenSearch user {user} back on the old value")
        check(stack.gf == env[rh.GRAFANA], f"{label}: Grafana back on the old value")
    if rc == 1:
        check(not rot.staged.exists() and any("rolled back and checked" in ln for ln in lines),
              f"{label}: a checked rollback removes .rotating and says so: {lines}")
        check(not any("UNCERTAIN" in ln for ln in lines), f"{label}: no uncertainty claimed")
    else:
        check(rot.staged.exists() and any("STATE UNCERTAIN" in ln for ln in lines),
              f"{label}: an unchecked rollback keeps .rotating and says STATE UNCERTAIN: {lines}")
        check(not any("rolled back" in ln for ln in lines), f"{label}: never claims a rollback it did not check")
    staged = rh.read_env(rot.staged.read_text(encoding="utf-8")) if rot.staged.exists() else {}
    no_leak(stack, lines, list(env.values()) + list(staged.values()), label)
    return env, stack, rot, lines, staged


def test_review_r1_login_503() -> None:
    """R1: the PATCH is applied, the login check answers 503: the change is undone."""
    def arrange(s: FakeStack) -> None:
        s.login_503 = 1
    env, stack, *_ = _undo_case("R1", 1, arrange)
    check(stack.patches == 2, f"R1: the undo re-sends the old values, saw {stack.patches} PATCHes")

    def arrange_always(s: FakeStack) -> None:
        s.login_503 = 99
    env, stack, rot, lines, staged = _undo_case("R1 (OpenSearch keeps answering 503)", 3, arrange_always)
    check(any("OpenSearch users" in ln for ln in lines if "UNCERTAIN" in ln), "R1: the uncertain service is named")


def test_review_r2_lost_answer() -> None:
    """R2: the PATCH is applied but its answer is lost (docker exec fails): the change is undone."""
    def arrange(s: FakeStack) -> None:
        s.lost_patch = 1
    env, stack, *_ = _undo_case("R2", 1, arrange)
    check(stack.patches == 2, f"R2: the lost change is undone, saw {stack.patches} PATCHes")

    def arrange_always(s: FakeStack) -> None:
        s.lost_patch = 99
    env, stack, rot, lines, staged = _undo_case("R2 (every answer lost)", 3, arrange_always, old_values_back=False)
    for k, user in rh.OS_USERS.items():
        check(stack.os[user] in (env[k], staged.get(k)), f"R2: user {user} holds a value one of the two files has")


def test_review_r3_grafana_check() -> None:
    """R3: the Grafana PUT is applied, its check fails: Grafana and OpenSearch are undone."""
    def arrange(s: FakeStack) -> None:
        s.gf_check_500 = 1
    _undo_case("R3", 1, arrange)

    def arrange_gone(s: FakeStack) -> None:
        s.gf_gone_after_put = True
    env, stack, rot, lines, staged = _undo_case("R3 (Grafana gone after the PUT)", 3, arrange_gone,
                                                old_values_back=False)
    for k, user in rh.OS_USERS.items():
        check(stack.os[user] == env[k], f"R3: OpenSearch user {user} still rolled back")
    check(stack.gf == staged.get(rh.GRAFANA), "R3: the kept .rotating file holds Grafana's live value")
    check(any("Grafana admin" in ln for ln in lines if "UNCERTAIN" in ln), "R3: the uncertain service is named")


def test_rereview_exceptions() -> None:
    """Re-review of #262: Ctrl-C or an unexpected error after a change runs the undos too, and an
    error inside one undo does not skip the others."""
    for label, exc in (("OSError after the PATCH", OSError("docker gone")),
                       ("Ctrl-C after the PATCH", KeyboardInterrupt())):
        def arrange(s: FakeStack, exc: BaseException = exc) -> None:
            s.raise_after_patch = [exc]
        env, stack, rot, lines, staged = _undo_case(label, 1, arrange)
        check(stack.patches == 2, f"{label}: the change is undone, saw {stack.patches} PATCHes")
        check(any(type(exc).__name__ in ln for ln in lines), f"{label}: the interruption is named: {lines}")

    def arrange_gf(s: FakeStack) -> None:
        s.gf_raise_after_put = [ValueError("bad JSON")]
    _undo_case("ValueError in the Grafana check", 1, arrange_gf)

    def arrange_undo_error(s: FakeStack) -> None:  # the check and the Grafana undo both raise
        s.gf_raise_after_put = [OSError("reset"), OSError("reset")]
    env, stack, rot, lines, staged = _undo_case("an error inside the Grafana undo", 3, arrange_undo_error,
                                                old_values_back=False)
    for k, user in rh.OS_USERS.items():
        check(stack.os[user] == env[k], f"undo error: the OpenSearch undo still ran for {user}")
    check(stack.gf == staged.get(rh.GRAFANA), "undo error: the kept .rotating file holds Grafana's live value")
    check(any("Grafana admin (OSError" in ln for ln in lines if "UNCERTAIN" in ln), f"undo error named: {lines}")

    def arrange_second_ctrl_c(s: FakeStack) -> None:  # Ctrl-C again while undoing: stop, claim nothing
        s.gf_raise_after_put = [ValueError("bad JSON"), KeyboardInterrupt()]
    env, stack, rot, lines, staged = _undo_case("a second Ctrl-C during the undos", 3, arrange_second_ctrl_c,
                                                old_values_back=False)
    uncertain = " ".join(ln for ln in lines if "UNCERTAIN" in ln)
    check("Grafana admin" in uncertain and "OpenSearch users" in uncertain,
          f"second Ctrl-C: both services named as unchecked: {uncertain}")


def test_rereview3_e6_e7() -> None:
    """Third review of #262. E6: a second Ctrl-C while the failure line prints still ends in UNCERTAIN,
    and the final report cannot be cut short. E7: replacing the env file after every change was checked
    fails or is interrupted: the state is named (services on the NEW values), .rotating kept, exit 3."""
    import signal

    # E6
    tmp = tempfile.mkdtemp()
    env, path, stack, rot, lines = setup(Path(tmp))
    stack.gf_check_500 = 1
    seen: dict[str, object] = {}

    def out(line: str) -> None:
        if line.startswith("rotate_hardened: Grafana") and "interrupt" not in seen:
            seen["interrupt"] = True
            raise KeyboardInterrupt
        if "STATE UNCERTAIN" in line:
            seen["sigint"] = signal.getsignal(signal.SIGINT)
        lines.append(line)
    rot.out = out
    before_handler = signal.getsignal(signal.SIGINT)
    rc = rot.execute(None, dry_run=False, restart=True)
    uncertain = " ".join(ln for ln in lines if "STATE UNCERTAIN" in ln)
    check(rc == 3 and rot.staged.exists(), f"E6: Ctrl-C during the failure line: exit 3, .rotating kept (rc {rc})")
    check("Grafana admin" in uncertain and "OpenSearch users" in uncertain, f"E6: both services named: {lines}")
    check(seen.get("sigint") == signal.SIG_IGN, "E6: Ctrl-C is ignored while the final report prints")
    check(signal.getsignal(signal.SIGINT) == before_handler, "E6: the Ctrl-C handler is restored afterwards")

    # E7
    real_replace = os.replace

    def run_e7(label: str, replace, only: list[str] | None = None) -> tuple:
        tmp = tempfile.mkdtemp()
        env, path, stack, rot, lines = setup(Path(tmp))
        before = path.read_text(encoding="utf-8")
        os.replace = replace  # type: ignore[assignment]
        try:
            rc = rot.execute(only, dry_run=False, restart=True)
        finally:
            os.replace = real_replace  # type: ignore[assignment]
        staged = rh.read_env(rot.staged.read_text(encoding="utf-8")) if rot.staged.exists() else {}
        check(not stack.restarts, f"{label}: no restart")
        check(not any("rolled back" in ln or "UNCERTAIN" in ln for ln in lines), f"{label}: no rollback claimed")
        no_leak(stack, lines, list(env.values()) + list(staged.values()), label)
        return rc, env, path, stack, rot, lines, staged, before

    def denied(src, dst):
        raise PermissionError(13, "file in use")

    def interrupted(src, dst):
        raise KeyboardInterrupt

    for label, fn in (("E7 replace denied", denied), ("E7 Ctrl-C at the replace", interrupted)):
        rc, env, path, stack, rot, lines, staged, before = run_e7(label, fn)
        check(rc == 3 and rot.staged.exists(), f"{label}: exit 3, .rotating kept (rc {rc})")
        check(path.read_text(encoding="utf-8") == before, f"{label}: env file unchanged")
        check(stack.os["admin"] == staged.get("OPENSEARCH_ADMIN_PASSWORD") and stack.gf == staged.get(rh.GRAFANA),
              f"{label}: the kept .rotating file holds the values the services use")
        check(any("STATE: the services use the NEW values" in ln and "move it over" in ln for ln in lines),
              f"{label}: the state and the fix are named: {lines[-1:]}")

    def replaced_then_interrupted(src, dst):
        real_replace(src, dst)
        raise KeyboardInterrupt
    rc, env, path, stack, rot, lines, staged, before = run_e7("E7 Ctrl-C right after the replace",
                                                             replaced_then_interrupted)
    now = rh.read_env(path.read_text(encoding="utf-8"))
    check(rc == 4 and not rot.staged.exists() and stack.os["admin"] == now["OPENSEARCH_ADMIN_PASSWORD"],
          f"E7 after the replace: exit 4, env file and services agree (rc {rc})")
    check(any("not recreated" in ln for ln in lines), f"E7 after the replace: says the restart did not run: {lines}")

    rc, env, path, stack, rot, lines, staged, before = run_e7("E7 env-only keys, replace denied", denied,
                                                             ["FENGARDE_INGEST_TOKEN"])
    check(rc == 1 and not rot.staged.exists() and path.read_text(encoding="utf-8") == before,
          f"E7 env-only: nothing changed anywhere, .rotating removed, exit 1 (rc {rc})")


def test_rotating_file_ignored() -> None:
    """N1: the .rotating file holds live secrets, so git must ignore it."""
    import shutil
    import subprocess
    if not shutil.which("git") or not (ROOT / ".git").exists():
        print("  (skip: no git checkout)")
        return
    r = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", "infra/hardened.env.rotating"],
                       capture_output=True, text=True)
    check(r.returncode == 0, "infra/hardened.env.rotating must be git-ignored")


def test_container_name_clash() -> None:
    """SF3: a fixed container name that `up -d` would recreate, owned by another project, stops the tool."""
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        stack.containers["siem-ws3-indexer-init"] = "infra"  # a dependency of the running ws3-indexer
        before = path.read_text(encoding="utf-8")
        check(rot.execute(None, dry_run=False, restart=True) == 2, "a clash: exit 2")
        check(path.read_text(encoding="utf-8") == before and stack.patches == 0 and not rot.staged.exists()
              and not stack.restarts, "a clash: nothing done")
        check(any("siem-ws3-indexer-init" in ln and "'infra'" in ln for ln in lines), f"the clash is named: {lines}")
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        stack.containers["siem-prometheus"] = "infra"  # not running here and nobody's dependency
        stack.containers["unrelated"] = ""
        check(rot.execute(None, dry_run=False, restart=True) == 0, f"a name up -d does not touch is fine: {lines}")


SENDER_A = "Test-only-sender-token-fw01-0123456789abcdefABCDEF"
SENDER_B = "Test-only-sender-token-gw02-0123456789abcdefABCDEF"


def sender_setup(tmp: Path, running: set[str] | None = None):
    env = fake_env()
    env[hardened_env.SENDERS_VAR] = f"fw-01={SENDER_A},gw-02={SENDER_B}"
    path = tmp / "hardened.env"
    path.write_text(env_text(env), encoding="utf-8")
    stack = FakeStack(env, running if running is not None else {"opensearch", "redis", "ws1-collectors", "ws3-indexer"})
    lines: list[str] = []
    return env, path, stack, rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append), lines


def sender_pairs(path: Path) -> list[tuple[str, str]]:
    return hardened_env.parse_sender_pairs(rh.read_env(path.read_text(encoding="utf-8"))[hardened_env.SENDERS_VAR])


def test_sender_rotation() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        check(rot.execute_sender("fw-01", finish=False, dry_run=False, restart=True) == 0, f"--rotate-sender: {lines}")
        pairs = sender_pairs(path)
        fw = [t for k, t in pairs if k == "fw-01"]
        check(len(fw) == 2 and fw[0] == SENDER_A and fw[1] != SENDER_A, "rotate: old token kept, new one added")
        check(("gw-02", SENDER_B) in pairs, "rotate: the other sender is unchanged")
        new = rh.read_env(path.read_text(encoding="utf-8"))
        check([k for k in env if new[k] != env[k]] == [hardened_env.SENDERS_VAR], "rotate: no other key changes")
        check(stack.patches == 0 and len(stack.restarts) == 1
              and stack.restarts[0][-6:] == ["up", "-d", *sorted(stack.running)],
              f"rotate: no API call, one up -d of the running services: {stack.restarts}")
        check(any("--finish-sender fw-01" in ln for ln in lines), f"rotate names the next step: {lines}")
        check(rot.execute_sender("fw-01", finish=False, dry_run=False, restart=True) == 2
              and sender_pairs(path) == pairs and len(stack.restarts) == 1, "a second rotation in progress: exit 2, nothing done")
        check(rot.execute_sender("fw-01", finish=True, dry_run=False, restart=True) == 0, f"--finish-sender: {lines}")
        check(sender_pairs(path) == [("fw-01", fw[1]), ("gw-02", SENDER_B)] and len(stack.restarts) == 2,
              "finish: only the newest token of fw-01 is left, then one more restart")
        check(rot.execute_sender("fw-01", finish=True, dry_run=False, restart=True) == 0 and len(stack.restarts) == 2,
              "finishing again: exit 0, no restart")
        no_leak(stack, lines, [SENDER_A, SENDER_B, fw[1]], "sender rotation")
        if os.name == "posix":
            check((path.stat().st_mode & 0o777) == 0o600, "env file stays mode 600")


def test_sender_rotation_refusals() -> None:
    for label, running, sender, arrange in (
            ("ws1 not running", {"opensearch", "redis"}, "fw-01", None),
            ("unknown sender", None, "nobody", None),
            ("invalid id", None, "bad id", None),
            ("name clash", None, "fw-01", lambda s: s.containers.__setitem__("siem-ws3-indexer-init", "infra"))):
        with tempfile.TemporaryDirectory() as tmp:
            env, path, stack, rot, lines = sender_setup(Path(tmp), running)
            if arrange:
                arrange(stack)
            before = path.read_text(encoding="utf-8")
            check(rot.execute_sender(sender, finish=False, dry_run=False, restart=True) == 2, f"{label}: exit 2 ({lines})")
            check(path.read_text(encoding="utf-8") == before and not stack.restarts, f"{label}: nothing done")
            no_leak(stack, lines, [SENDER_A, SENDER_B], label)
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        before = path.read_text(encoding="utf-8")
        check(rot.execute_sender("fw-01", finish=False, dry_run=True, restart=True) == 0
              and path.read_text(encoding="utf-8") == before and not stack.restarts
              and any(ln.startswith("would rotate sender fw-01") for ln in lines), f"dry run changes nothing: {lines}")
        stack.fail_up = True
        check(rot.execute_sender("fw-01", finish=False, dry_run=False, restart=True) == 4, "a failed restart exits 4")
        check(len([k for k, _ in sender_pairs(path) if k == "fw-01"]) == 2
              and any("services may be stopped" in ln and " up -d " in ln for ln in lines),
              f"a failed restart: env file changed, the command to run is given: {lines[-1:]}")
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        check(rot.execute_sender("fw-01", finish=False, dry_run=False, restart=False) == 0 and not stack.restarts
              and any("up -d" in ln for ln in lines), "--no-restart: env file changed, the command is printed")
    import contextlib
    import io
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            rh.main(["--env-file", __file__, "--only", "REDIS_PASSWORD", "--rotate-sender", "fw-01"])
        code = None
    except SystemExit as exc:
        code = exc.code
    check(code == 2, f"--rotate-sender with --only is refused by the argument parser (exit 2), got {code}")


def test_seal_copy() -> None:
    """ADR-013 Amendment 4: a restart without the overlay of the sealer's second copy, or without its drive, would leave
    services stopped. Both runs refuse that before they change anything, a dry run and --no-restart too."""
    def runs(rot: rh.Rotation, **kw: bool) -> list[int]:
        return [rot.execute(["FENGARDE_INGEST_TOKEN"], **kw), rot.execute_sender("fw-01", finish=False, **kw),
                rot.execute_sender("fw-01", finish=True, **kw)]

    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, _, _ = sender_setup(Path(tmp))
        place = Path(tmp) / "seal-copy"
        plain = path.read_text(encoding="utf-8")
        for seal_copy, there, words in ((False, True, "--seal-copy is missing"), (True, False, "is its drive mounted")):
            place.mkdir() if there else place.rmdir()
            for quote in ("", '"'):
                text = plain + f"SEAL_COPY_HOST_DIR={quote}{place}{quote}\n"
                path.write_text(text, encoding="utf-8")
                for kw in ({"dry_run": False, "restart": True}, {"dry_run": True, "restart": True},
                           {"dry_run": False, "restart": False}):
                    lines: list[str] = []
                    rot = rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append, seal_copy=seal_copy)
                    check(runs(rot, **kw) == [2, 2, 2] and all(words in ln and ln.endswith("Nothing done.") for ln in lines)
                          and len(lines) == 3, f"seal copy, {words}, {kw}: refused ({lines})")
            check(path.read_text(encoding="utf-8") == text and not stack.argv and not rot.staged.exists(),
                  f"seal copy, {words}: nothing changed, Docker not called")
        place.mkdir()
        lines = []
        rot = rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append, seal_copy=True)
        check(rot.execute(["FENGARDE_INGEST_TOKEN"], dry_run=False, restart=True) == 0
              and any("docker-compose.seal-copy.yml" in a for a in stack.restarts[-1]), f"with --seal-copy it goes on ({lines})")
        for text in (plain, plain + "SEAL_COPY_HOST_DIR=\n", plain + "# SEAL_COPY_HOST_DIR=/mnt/x\n"):
            path.write_text(text, encoding="utf-8")
            rot = rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append)
            check(rot.execute(["FENGARDE_INGEST_TOKEN"], dry_run=False, restart=True) == 0, f"no second copy: as before ({lines})")
        for value in (f"{place} # the USB drive", f"{place}\t # it", f'"{place}" # it', f"'{place}'# it", "/${WHERE}/x"):
            path.write_text(plain + f"SEAL_COPY_HOST_DIR={value}\n", encoding="utf-8")
            rot = rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append, seal_copy=True)
            check(rot.execute(["FENGARDE_INGEST_TOKEN"], dry_run=False, restart=True) == 0, f"value {value!r}: goes on ({lines[-1:]})")
        for raw, want in (("/a#b", "/a#b"), ("/a #b", "/a"), ("# none", ""), ("'/a #b' # c", "/a #b"), ('""', ""), ('"/a', '"/a')):
            check(rh.env_value(raw) == want, f"env_value({raw!r}) is {want!r}, got {rh.env_value(raw)!r}")
        path.write_text(plain, encoding="utf-8")
        rot = rh.Rotation(path, "fgtest", run=stack.run, http=stack.http, out=lines.append)
        before = path.read_text(encoding="utf-8")
        with mock.patch.dict(os.environ, {"SEAL_COPY_HOST_DIR": str(place)}):    # Compose takes the shell's value first
            check(runs(rot, dry_run=False, restart=True) == [2, 2, 2] and path.read_text(encoding="utf-8") == before,
                  "seal copy, set in the shell: refused")


def test_sender_dry_run_matches_the_real_run() -> None:
    """Review of #307, finding 2: a dry run refuses what the real run refuses, with the same exit code."""
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        before = path.read_text(encoding="utf-8")
        for label, sender, finish, want, said in (
                ("rotate an unknown sender", "nobody", False, 2, "not registered"),
                ("finish a sender with one token", "fw-01", True, 0, "nothing changed"),
                ("finish an unknown sender", "nobody", True, 2, "not registered")):
            lines.clear()
            dry = rot.execute_sender(sender, finish=finish, dry_run=True, restart=True)
            dry_said = list(lines)
            lines.clear()
            real = rot.execute_sender(sender, finish=finish, dry_run=False, restart=True)
            check(dry == real == want and any(said in ln for ln in dry_said)
                  and not any(ln.startswith("would") for ln in dry_said),
                  f"dry run, {label}: exit {want} like the real run ({dry}/{real}): {dry_said}")
            check(path.read_text(encoding="utf-8") == before and not stack.restarts, f"dry run, {label}: nothing done")
        check(rot.execute_sender("fw-01", finish=False, dry_run=False, restart=True) == 0, "rotate fw-01")
        rotating = path.read_text(encoding="utf-8")
        lines.clear()
        check(rot.execute_sender("fw-01", finish=False, dry_run=True, restart=True) == 2
              and any("in progress" in ln for ln in lines) and not any(ln.startswith("would") for ln in lines),
              f"dry run of a second rotation in progress: exit 2 like the real run: {lines}")
        lines.clear()
        check(rot.execute_sender("fw-01", finish=True, dry_run=True, restart=True) == 0
              and any(ln.startswith("would finish the rotation of sender fw-01") for ln in lines)
              and path.read_text(encoding="utf-8") == rotating and len(stack.restarts) == 1,
              f"dry run of a finish that would change the file: says so, changes nothing: {lines}")
        no_leak(stack, lines, [SENDER_A, SENDER_B], "sender dry run")


def test_env_file_lock() -> None:
    """Review of #307, finding 3: every run that rewrites the env file holds <env-file>.lock, so two runs cannot
    drop each other's change."""
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        lock = path.with_name(path.name + ".lock")
        held = "pid=4242 started=2026-12-09T15:00:00+0100 token=" + "a" * 16 + "\n"  # low entropy: no secret-scanner hit
        lock.write_text(held, encoding="utf-8")
        holder = "held by pid 4242 since 2026-12-09T15:00:00+0100"
        before = path.read_text(encoding="utf-8")
        check(rot.execute_sender("fw-01", finish=False, dry_run=False, restart=True) == 2
              and any(".lock exists" in ln and holder in ln for ln in lines),
              f"sender rotation while locked: exit 2, names the holder's PID and start time: {lines[-1:]}")
        check(rot.execute(None, dry_run=False, restart=True) == 2 and any(holder in ln for ln in lines[-1:]),
              f"default rotation while locked: exit 2, names the holder: {lines[-1:]}")
        check(path.read_text(encoding="utf-8") == before and not stack.restarts and stack.patches == 0
              and not rot.staged.exists(), "while locked: env file, services and .rotating untouched")
        # Re-review R3: a dry run sees the held lock and exits like the real run.
        lines.clear()
        check(rot.execute(None, dry_run=True, restart=True) == 2 and any(holder in ln for ln in lines),
              f"default dry run while locked: exit 2 like the real run, names the holder: {lines[-1:]}")
        lines.clear()
        check(rot.execute_sender("fw-01", finish=False, dry_run=True, restart=True) == 2
              and any(holder in ln for ln in lines) and not any(ln.startswith("would") for ln in lines),
              f"sender dry run while locked: exit 2 like the real run: {lines}")
        check(lock.read_text(encoding="utf-8") == held, "a refused run leaves the holder's lock untouched")
        code, msg = hardened_env.change_senders(path, rotate="fw-01")
        check(code == 1 and ".lock exists" in msg and path.read_text(encoding="utf-8") == before,
              f"hardened_env --rotate-sender while locked: exit 1, nothing changed: {msg}")
        lock.unlink()
        check(rot.execute_sender("fw-01", finish=False, dry_run=False, restart=True) == 0 and not lock.exists(),
              "after a sender rotation the lock is released")
        check(rot.execute(None, dry_run=False, restart=True) == 0 and not lock.exists(),
              f"after a default rotation the lock is released: {lines[-2:]}")
        check(len([k for k, _ in sender_pairs(path) if k == "fw-01"]) == 2,
              "the default rotation kept the sender rotation made before it")
    with tempfile.TemporaryDirectory() as tmp:
        # A change between planning and the lock (here: a hand edit of a key being rotated) is refused.
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        planned = rot.running

        def edit_then_list() -> set[str]:
            path.write_text(path.read_text(encoding="utf-8").replace(env["REDIS_PASSWORD"], "Changed-meanwhile-0123456789"),
                            encoding="utf-8")
            return planned()
        rot.running = edit_then_list  # type: ignore[method-assign]
        check(rot.execute(None, dry_run=False, restart=True) == 2
              and any("changed while this run was planning" in ln for ln in lines) and stack.patches == 0
              and not rot.staged.exists() and not path.with_name(path.name + ".lock").exists(),
              f"env file changed after planning: exit 2, nothing done, lock released: {lines[-1:]}")
    with tempfile.TemporaryDirectory() as tmp:
        # Re-review R4 (ii): another rotation keeps its .rotating file after this run's first check.
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        listed = rot.running
        kept = "kept by another rotation\n"

        def keep_then_list() -> set[str]:
            rot.staged.write_text(kept, encoding="utf-8")
            return listed()
        rot.running = keep_then_list  # type: ignore[method-assign]
        before = path.read_text(encoding="utf-8")
        try:
            code = rot.execute(None, dry_run=False, restart=True)
        except Exception as exc:  # noqa: BLE001 - the finding: a traceback instead of a message
            code = f"traceback {type(exc).__name__}"  # type: ignore[assignment]
        check(code == 2 and any("appeared while this run was planning" in ln for ln in lines)
              and rot.staged.read_text(encoding="utf-8") == kept and path.read_text(encoding="utf-8") == before
              and stack.patches == 0 and not path.with_name(path.name + ".lock").exists(),
              f".rotating appearing after planning: exit 2, message, that file kept, lock released: {code} {lines[-1:]}")
    with tempfile.TemporaryDirectory() as tmp:
        # Re-review R4 (i): the lock cannot be created (no permission): a message, not a traceback.
        env, path, stack, rot, lines = sender_setup(Path(tmp))
        real_lock = hardened_env.env_lock

        @contextlib.contextmanager
        def denied(p: Path) -> Iterator[None]:
            raise PermissionError(13, "Permission denied")
            yield  # pragma: no cover - makes this a generator
        hardened_env.env_lock = denied  # type: ignore[assignment]
        try:
            try:
                code = rot.execute(None, dry_run=False, restart=True)
            except Exception as exc:  # noqa: BLE001
                code = f"traceback {type(exc).__name__}"  # type: ignore[assignment]
        finally:
            hardened_env.env_lock = real_lock
        check(code == 2 and any("cannot create the lock" in ln and "Nothing done" in ln for ln in lines)
              and stack.patches == 0 and not rot.staged.exists(),
              f"lock not creatable: exit 2 with a message, nothing done: {code} {lines[-1:]}")


def _owner_only_problem(path: Path) -> str | None:
    """What makes `path` not owner-only (None when it is): mode 600 on POSIX, the owner-only DACL on Windows."""
    if os.name != "nt":
        st = path.stat()
        return None if st.st_mode & 0o077 == 0 and st.st_uid == os.getuid() else oct(st.st_mode & 0o777)  # type: ignore[attr-defined, unused-ignore]
    api = hardened_env.WinApi()
    sid = api.current_sid()
    return hardened_env.sddl_problem(api.sddl_of(None, path), sid, api.alias(sid))


def test_staged_file_owner_only() -> None:
    """#262 follow-up: the .rotating file holds every secret, so it is created by hardened_env's owner-only helper
    (as the env file is), not by a bare os.open: owner-only from the moment it exists, on Windows too."""
    real = hardened_env.write_owner_only
    with tempfile.TemporaryDirectory() as tmp:
        env, path, stack, rot, lines = setup(Path(tmp))
        seen: list[tuple[Path, str | None]] = []

        def spy(p: Path, text: str, *a, **kw) -> str | None:
            r = real(p, text, *a, **kw)
            seen.append((p, _owner_only_problem(p) if r is None else r))
            return r
        hardened_env.write_owner_only = spy  # type: ignore[assignment]
        try:
            code = rot.execute(None, dry_run=False, restart=True)
        finally:
            hardened_env.write_owner_only = real
        check(code == 0 and [p for p, _ in seen] == [rot.staged],
              f"the .rotating file is written through hardened_env.write_owner_only: rc {code}, {seen}")
        check(all(problem is None for _, problem in seen), f"the .rotating file is owner-only when written: {seen}")
        # os.replace moves the staged file onto the env file: the persisted file must still be owner-only
        # and hold the new values the services were changed to.
        check(not rot.staged.exists() and _owner_only_problem(path) is None,
              f"the env file is owner-only after the replace: {_owner_only_problem(path)}")
        persisted = rh.read_env(path.read_text(encoding="utf-8"))
        check(stack.os["admin"] == persisted["OPENSEARCH_ADMIN_PASSWORD"] != env["OPENSEARCH_ADMIN_PASSWORD"],
              "the persisted env file holds the rotated values")
    for label, fake in (("helper reports a problem", lambda p, t, *a, **kw: "mode 0o644 or owner 0 is not owner-only"),
                        ("helper raises", lambda p, t, *a, **kw: (_ for _ in ()).throw(PermissionError(13, "denied")))):
        with tempfile.TemporaryDirectory() as tmp:
            env, path, stack, rot, lines = setup(Path(tmp))
            before = path.read_text(encoding="utf-8")
            hardened_env.write_owner_only = fake  # type: ignore[assignment]
            try:
                try:
                    code = rot.execute(None, dry_run=False, restart=True)
                except Exception as exc:  # noqa: BLE001
                    code = f"traceback {type(exc).__name__}"  # type: ignore[assignment]
            finally:
                hardened_env.write_owner_only = real
            check(code == 2 and any("cannot write" in ln and "Nothing done" in ln for ln in lines)
                  and stack.patches == 0 and not stack.restarts and not rot.staged.exists()
                  and path.read_text(encoding="utf-8") == before
                  and not path.with_name(path.name + ".lock").exists(),
                  f"{label}: exit 2 with a message, nothing changed, lock released: {code} {lines[-1:]}")
            no_leak(stack, lines, list(env.values()), label)


def test_admin_script() -> None:
    script = rh.ADMIN_CURL
    check('"$(cat "$T/tls.pass")"' in script and "| curl -s -K -" in script,
          "the keystore password is read inside the container and goes to curl through its config on stdin")
    check("--insecure" not in script and " -k " not in script, "the admin call verifies OpenSearch's certificate")
    check(rh._curl_quote('a"b\\c') == '"a\\"b\\\\c"', "curl config quoting")


if __name__ == "__main__":
    for fn in (test_default_rotation, test_dry_run, test_grafana_not_running, test_grafana_failure_rolls_back,
               test_opensearch_failure, test_only_and_refusals, test_fixes_a_leading_dash_value, test_preconditions,
               test_review_r1_login_503,
               test_review_r2_lost_answer, test_review_r3_grafana_check, test_rereview_exceptions, test_rereview3_e6_e7,
               test_rotating_file_ignored, test_container_name_clash, test_sender_rotation,
               test_sender_rotation_refusals, test_seal_copy, test_sender_dry_run_matches_the_real_run, test_env_file_lock,
               test_staged_file_owner_only, test_admin_script):
        fn()
    if FAILS:
        print("[FAIL] rotate_hardened:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] rotate_hardened: services first (OpenSearch via the admin certificate, Grafana API), each new "
          "password checked by login, then the env file and a restart; failures roll back with each undo "
          "registered first and checked (R1-R3), else STATE UNCERTAIN with .rotating kept; name clashes and "
          "--no-restart with the admin password refused; refused and unknown names change nothing; a leading-dash "
          "Dashboards password is replaced by a safe one; per-sender tokens rotate in two runs (old kept, then "
          "dropped) with one restart each, refusals changing nothing and dry runs refusing the same; every writer holds "
          "the env-file lock; no value on "
          "a command line or in the output")
