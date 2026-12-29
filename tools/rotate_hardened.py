"""Rotate the secrets of a running FENGARDE hardened install (roadmap S3b e).

    make rotate-hardened                                                   # the default set
    python tools/rotate_hardened.py --env-file infra/hardened.env --dry-run
    python tools/rotate_hardened.py --env-file infra/hardened.env --only FENGARDE_INGEST_TOKEN
    make rotate-hardened ROTATE_ARGS="--rotate-sender fw-01"               # per-sender token, step 1
    make rotate-hardened ROTATE_ARGS="--finish-sender fw-01"               # step 2, once the shipper switched

Some secrets are stored by a service after its first start, so a new value in infra/hardened.env
alone changes nothing there; this tool changes them in the service first, then in the file:

  OPENSEARCH_ADMIN_PASSWORD        user admin              OpenSearch security REST API, as the
  OPENSEARCH_DASHBOARDS_PASSWORD   user kibanaserver       super-admin client certificate made by
  OPENSEARCH_INDEXER_PASSWORD      user fengarde_indexer   infra/opensearch/hardened-certs.sh (admin
                                                           and kibanaserver are reserved users, which
                                                           the API refuses to change otherwise)
  GF_SECURITY_ADMIN_PASSWORD       Grafana admin           Grafana HTTP API (only if Grafana runs)

Others live only in the environment and take effect when the containers are recreated:
REDIS_PASSWORD, the password of every Redis user and OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD (when the file has them) by
default;
FENGARDE_API_KEY and FENGARDE_INGEST_TOKEN only with --only, because callers outside the stack
(shippers, scripts) hold them and must be updated too. FENGARDE_SENDER_AUTH_KEY also only with --only:
there is no old-and-new key window, so events ws1 signed with the old key and still queued on the bus
read "asserted" (no "observed" key) once WS-2 holds the new one, and ws1 and ws2 are recreated by one
`up -d` but not at the same instant. Never rotated here: FENGARDE_API_KEY_PEPPER
(stored WS-6 key hashes depend on it) and FENGARDE_ADMIN_PASSWORD (used only while the RBAC store
is empty; change console passwords in the console).

Per-sender ingest tokens (FENGARDE_INGEST_SENDER_TOKENS) rotate in two runs, one sender at a time, because the
shipper holds the token: --rotate-sender <id> adds a second token for that sender and keeps the old one, so the
sender is never refused; give the shipper the new token (the last `<id>=` pair in the env file), then
--finish-sender <id> drops the old one. Each run changes only the env file (through hardened_env.edit_senders,
owner-only and atomic) and then runs `up -d` of the running services, which re-runs the ingest-sender-tokens
renderer and restarts ws1-collectors (ws1 depends on it with restart: true). No service API is involved, so there
is nothing to undo: a refusal changes nothing (exit 2), and a failed restart exits 4 with the env file already
changed. These modes take no other secret in the same run. --dry-run runs the same refusal checks.

Every run that writes the env file (these modes, the default rotation, hardened_env.py --add/--revoke/--rotate/
--finish-sender) holds <env-file>.lock while it reads, changes and replaces the file, so two runs cannot drop each
other's change; the second one is refused and changes nothing. A run killed outright leaves the lock; delete it
once no run is active.

Order, so that a failure either leaves the services on their old values, checked, or says plainly
that it cannot tell:
  1. preflight: the containers that step 5 recreates (the running services and what they depend
     on, from `docker compose config`) must not have a fixed container_name that another compose
     project already uses, or `up -d` would fail half-way with services stopped; nothing done
     otherwise. --no-restart is refused when the OpenSearch admin password rotates: OpenSearch's
     healthcheck reads that password from the container environment, which only the restart renews;
  2. the new values go to <env-file>.rotating next to the env file, created owner-only the way
     hardened_env.py creates the env file (mode 600, or an owner-only DACL on Windows);
  3. OpenSearch, then Grafana, are changed through their APIs and each new password is checked by
     logging in with it. Each change's undo is registered before its request is sent, so a failed
     check or a lost answer is undone too: the undo logs in with the old value, sends the old value
     again only if that login fails, and then checks that the old value logs in. Any failure here
     runs the undos, a failed check as much as Ctrl-C or an unexpected error, and an error inside
     one undo does not skip the others. When every undo is checked, the .rotating file is removed
     and the tool says "rolled back" (exit 1). When an undo cannot be checked (or a second Ctrl-C
     stops them), the tool keeps the .rotating file and prints STATE UNCERTAIN, naming the services
     to check (exit 3); a Ctrl-C while the failure line prints counts as stopping them, and Ctrl-C
     is ignored while the final report prints. The undo sets OpenSearch users to the env file's values, so a password that
     had drifted from the file before the run (changed by hand) ends on the file's value; Grafana's
     undo needs the old value to log in, so drift there is reported as uncertain;
  4. the .rotating file replaces the env file. If that fails or is interrupted, the services already
     use the new values: the tool says so (STATE), keeps the .rotating file and exits 3 (move it over
     the env file); interrupted just after the replace, exit 4; with environment-only keys nothing
     was changed anywhere, so exit 1;
  5. `docker compose ... up -d <the services that were running>` recreates the containers whose
     environment changed and starts nothing new (skip with --no-restart; services then keep the
     old values until you run it yourself).
Between steps 3 and 5 the running services still hold the old OpenSearch passwords, so WS-3 and
Dashboards get 401 for the minute the restart takes; events wait on the bus (at-least-once).

No value is printed, and none is put on a command line: credentials reach curl inside the
OpenSearch container through its standard input, and Grafana through an HTTP request from this
process. If the process is killed during step 3 (no chance to undo), the services may hold either
value: find which logs in before you move <env-file>.rotating over the env file or delete it.
Exit codes: 0 rotated; 1 a step failed and was rolled back and checked; 2 nothing done (bad
arguments, stack not running, a container name clash, a leftover .rotating file); 3 a step failed
and the rollback could not be checked (state uncertain, .rotating kept), or every change was made
but the env file could not be replaced (STATE, .rotating kept); 4 rotated (services and env file
agree) but the restart failed or did not run.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import signal
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hardened_env  # noqa: E402
import redis_rights  # noqa: E402


@contextlib.contextmanager
def _no_interrupt() -> Iterator[None]:
    """Ignore Ctrl-C while a final state report prints, so a repeated Ctrl-C cannot cut it short."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    old = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, old)

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.tls.yml", "docker-compose.hardened.yml")
#: ADR-012 S2-M overlay (make up-hardened MTLS=1). A restart without it would recreate ws1 without its
#: client-certificate listeners, so a stack started with it must be rotated with --mtls (make ... MTLS=1).
MTLS_OVERLAY = "docker-compose.mtls.yml"
#: ADR-013 Amendment 4 overlay (SEAL_COPY=1): recreated without it, ws10-sealer would refuse to start.
SEAL_COPY_OVERLAY = "docker-compose.seal-copy.yml"
SEAL_COPY_VAR = "SEAL_COPY_HOST_DIR"
OS_USERS = {
    "OPENSEARCH_ADMIN_PASSWORD": "admin",
    "OPENSEARCH_DASHBOARDS_PASSWORD": "kibanaserver",
    "OPENSEARCH_INDEXER_PASSWORD": "fengarde_indexer",
}
GRAFANA = "GF_SECURITY_ADMIN_PASSWORD"
ENV_ONLY_DEFAULT = ("REDIS_PASSWORD", *redis_rights.USER_SECRETS, "OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD")
OPT_IN = ("FENGARDE_API_KEY", "FENGARDE_INGEST_TOKEN", "FENGARDE_SENDER_AUTH_KEY")
REFUSED = {
    "FENGARDE_API_KEY_PEPPER": "stored WS-6 key hashes depend on it; a new pepper invalidates every key",
    "FENGARDE_ADMIN_PASSWORD": "used only while the RBAC store is empty; change console passwords in the console",
}
TLS = "/usr/share/opensearch/config/fengarde-tls"
SECURITY_API = "https://localhost:9200/_plugins/_security"
# Runs inside the OpenSearch container. The keystore password is read there from the TLS volume and
# joined to the rest of the curl config, which arrives on stdin; nothing secret is in argv.
ADMIN_CURL = (
    f'T={TLS}; {{ printf \'cert = "%s:%s"\\ncert-type = "P12"\\ncacert = "%s"\\n\' '
    '"$T/admin.p12" "$(cat "$T/tls.pass")" "$T/ca.pem"; cat; } '
    "| curl -s -K - -w '\\n%{http_code}'"
)
USER_CURL = "curl -s -o /dev/null -K - -w '%{http_code}'"

Runner = Callable[[list[str], str | None], tuple[int, str]]
Http = Callable[[str, str, str, str, dict | None], int]


class StepFailed(Exception):
    pass


def run_process(args: list[str], stdin: str | None) -> tuple[int, str]:
    r = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if r.returncode != 0 and r.stderr.strip():
        # docker compose / docker exec errors (names, not values): show the last lines.
        print("".join(r.stderr.strip().splitlines(keepends=True)[-5:]), file=sys.stderr)
    return r.returncode, r.stdout


def http_basic(method: str, url: str, user: str, password: str, body: dict | None) -> int:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return 0


def _curl_quote(text: str) -> str:
    """A curl config file string: backslash and double quote escaped."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def read_env(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def env_value(raw: str) -> str:
    """The text after `NAME=` as Compose's documentation says it reads it: a quoted value ends at its closing quote, any
    other at a ` #` comment. Variables and escapes in it are left as they are."""
    if raw[:1] in ("'", '"') and raw.find(raw[0], 1) > 0:
        return raw[1:raw.find(raw[0], 1)]
    return (" " + raw).partition(" #")[0].strip()


def replace_values(text: str, new: dict[str, str]) -> str:
    lines = []
    for line in text.splitlines(keepends=True):
        s = line.strip()
        key = s.split("=", 1)[0].strip() if s and not s.startswith("#") and "=" in s else None
        if key in new:
            end = "\n" if line.endswith("\n") else ""
            line = f"{key}={new[key]}{end}"
        lines.append(line)
    return "".join(lines)


def new_value(name: str) -> str:
    length, classes, _c = hardened_env.SECRETS.get(name, (48, False, ""))
    return hardened_env.make_secret(length, classes)


class Rotation:
    def __init__(self, env_file: Path, project: str | None, run: Runner = run_process, http: Http = http_basic,
                 out: Callable[[str], None] = print, mtls: bool = False, seal_copy: bool = False) -> None:
        self.env_file = env_file
        self.staged = env_file.with_name(env_file.name + ".rotating")
        self.compose = ["docker", "compose"] + (["-p", project] if project else [])
        for f in COMPOSE_FILES + ((MTLS_OVERLAY,) if mtls else ()) + ((SEAL_COPY_OVERLAY,) if seal_copy else ()):
            self.compose += ["-f", str(ROOT / "infra" / f)]
        self.run, self.http, self.out = run, http, out
        self.seal_copy = seal_copy

    # ---- docker helpers
    def _compose(self, *args: str, stdin: str | None = None, env_file: Path | None = None) -> tuple[int, str]:
        return self.run(self.compose + ["--env-file", str(env_file or self.env_file), *args], stdin)

    def running(self) -> set[str]:
        code, out = self._compose("ps", "--status", "running", "--format", "json")
        if code != 0:
            raise StepFailed("docker compose ps failed: is Docker running and the stack up?")
        rows: list = []
        text = out.strip()
        if text.startswith("["):
            rows = json.loads(text)
        else:
            rows = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
        return {r.get("Service", "") for r in rows}

    def _os_admin(self, method: str, path: str, body: object | None = None) -> tuple[int, str]:
        cfg = f'request = "{method}"\nurl = "{SECURITY_API}{path}"\nheader = "Content-Type: application/json"\n'
        if body is not None:
            cfg += f"data = {_curl_quote(json.dumps(body))}\n"
        code, out = self._compose("exec", "-T", "opensearch", "bash", "-c", ADMIN_CURL, stdin=cfg)
        body_text, _, status = out.rpartition("\n")
        return (int(status) if code == 0 and status.strip().isdigit() else 0), body_text

    def _os_login(self, user: str, password: str) -> int:
        cfg = (f"user = {_curl_quote(user + ':' + password)}\ncacert = \"{TLS}/ca.pem\"\n"
               f'url = "{SECURITY_API}/authinfo"\n')
        code, out = self._compose("exec", "-T", "opensearch", "sh", "-c", USER_CURL, stdin=cfg)
        return int(out.strip()) if code == 0 and out.strip().isdigit() else 0

    def _os_set(self, values: dict[str, str]) -> None:
        ops = [{"op": "add", "path": f"/{OS_USERS[k]}/password", "value": v} for k, v in values.items()]
        status, body = self._os_admin("PATCH", "/api/internalusers", ops)
        if status != 200:
            raise StepFailed(f"OpenSearch security API answered {status or 'nothing'} to the password change "
                             f"({body[:160].strip() or 'no body'})")
        for k, v in values.items():
            got = self._os_login(OS_USERS[k], v)
            if got != 200:
                raise StepFailed(f"OpenSearch user {OS_USERS[k]}: login with the password just set answered {got}")

    def _os_restore(self, old: dict[str, str]) -> None:
        """Undo of _os_set, safe whether or not the change was applied: checked by logging in."""
        if all(self._os_login(OS_USERS[k], v) == 200 for k, v in old.items()):
            return
        self._os_set(old)

    def _grafana_url(self) -> str:
        code, out = self._compose("port", "grafana", "3000")
        addr = out.strip().splitlines()[-1] if code == 0 and out.strip() else ""
        if not addr:
            raise StepFailed("Grafana port 3000 is not published; cannot reach its API")
        host, _, port = addr.rpartition(":")
        if host in ("0.0.0.0", "::", "[::]", ""):
            host = "127.0.0.1"
        return f"http://{host}:{port}"

    def _grafana_set(self, base: str, old: str, new: str) -> None:
        status = self.http("PUT", f"{base}/api/user/password", "admin", old,
                           {"oldPassword": old, "newPassword": new, "confirmNew": new})
        if status != 200:
            raise StepFailed(f"Grafana API answered {status or 'nothing'} to the password change")
        got = self.http("GET", f"{base}/api/user", "admin", new, None)
        if got != 200:
            raise StepFailed(f"Grafana: login with the password just set answered {got}")

    def _grafana_restore(self, base: str, old: str, new: str) -> None:
        """Undo of _grafana_set, safe whether or not the change was applied: checked by logging in."""
        if self.http("GET", f"{base}/api/user", "admin", old, None) == 200:
            return
        self._grafana_set(base, new, old)

    def clashes(self, running: set[str]) -> list[str]:
        """Fixed container names that `up -d <running>` would create but another project already uses.

        compose creates every container before it starts any, so one such name makes `up -d` fail
        with the recreated services stopped (live run 2026-12-03). The names come from the compose
        files (all profiles, values not interpolated), never from a list kept here.
        """
        code, out = self._compose("config", "--profiles")
        if code != 0:
            raise StepFailed("docker compose config failed")
        profiles = [a for p in out.split() for a in ("--profile", p)]
        code, out = self._compose(*profiles, "config", "--no-interpolate", "--format", "json")
        if code != 0:
            raise StepFailed("docker compose config failed")
        cfg = json.loads(out)
        project, services = cfg.get("name", ""), cfg.get("services") or {}
        todo, seen = [s for s in running if s in services], set()
        while todo:
            s = todo.pop()
            if s not in seen:
                seen.add(s)
                todo += [d for d in (services[s].get("depends_on") or {}) if d in services]
        names = {services[s].get("container_name") for s in seen} - {None, ""}
        code, out = self.run(["docker", "ps", "-a", "--format",
                              '{{.Names}}\t{{.Label "com.docker.compose.project"}}'], None)
        if code != 0:
            raise StepFailed("docker ps failed")
        bad = []
        for line in out.splitlines():
            name, _, owner = line.strip().partition("\t")
            if name in names and owner != project:
                bad.append(f"{name} (compose project {owner!r})" if owner else f"{name} (not from compose)")
        return sorted(bad)

    def check_seal_copy(self, env: dict[str, str]) -> None:
        """ValueError if the restart would leave ws10-sealer unable to start because of its second copy (ADR-013
        Amendment 4). Compose takes the variable from the shell first, then from the env file."""
        place = os.environ[SEAL_COPY_VAR] if SEAL_COPY_VAR in os.environ else env_value(env.get(SEAL_COPY_VAR, ""))
        if not place:
            return
        if not self.seal_copy:
            raise ValueError(f"{SEAL_COPY_VAR} is set, so ws10-sealer has a second copy of its records, but --seal-copy is "
                             "missing. The restart would drop the copy's mount, and the sealer would refuse to start. Use "
                             "`make rotate-hardened SEAL_COPY=1` (or --seal-copy). If the copy is not set up yet, take the "
                             "variable out until then")
        try:
            if os.path.isabs(place) and "$" not in place:       # another form is Compose's to resolve
                os.stat(place)
        except (FileNotFoundError, NotADirectoryError):
            raise ValueError(f"{SEAL_COPY_VAR} names {place}, which is not there: is its drive mounted? Compose does not "
                             "create it, so the restart would fail with services stopped") from None
        except OSError:
            pass                                 # not ours to look at, for example below a closed directory

    # ---- per-sender tokens (two runs: rotate, then finish)
    def execute_sender(self, sender: str, finish: bool, dry_run: bool, restart: bool) -> int:
        verb = "finish the rotation of" if finish else "rotate"
        if not hardened_env.SENDER_ID.fullmatch(sender):
            self.out("rotate_hardened: the sender id must be 1-31 characters of A-Z a-z 0-9 . _ : @ -. Nothing done.")
            return 2
        if self.staged.exists():
            self.out(f"rotate_hardened: {self.staged} exists from an interrupted rotation; resolve it first (run "
                     "without --rotate-sender for the steps). Nothing done.")
            return 2
        try:
            env = read_env(self.env_file.read_text(encoding="utf-8"))
            self.check_seal_copy(env)
            pairs = hardened_env.parse_sender_pairs(env.get(hardened_env.SENDERS_VAR, ""))
            held = sum(1 for k, _ in pairs if k == sender)
            running = self.running()
            if "ws1-collectors" not in running:
                raise ValueError("ws1-collectors is not running: change the env file with tools/hardened_env.py "
                                 f"--{'finish' if finish else 'rotate'}-sender and start the stack with make up-hardened")
            bad = self.clashes(running)
            if bad:
                raise ValueError("container name(s) already used outside this compose project, so the restart "
                                 f"would fail with services stopped: {', '.join(bad)}. Remove or rename them first")
        except (ValueError, StepFailed) as exc:
            self.out(f"rotate_hardened: {exc}. Nothing done.")
            return 2
        # A dry run runs the same refusal checks as the real run and stops before writing.
        r = hardened_env.edit_senders(self.env_file, rotate=None if finish else sender,
                                      finish=sender if finish else None, check_only=dry_run)
        if r.changed and dry_run:
            self.out(f"would {verb} sender {sender} ({held} token(s) now; environment, applied on restart)")
            return 0
        self.out(f"rotate_hardened: {r.message.split('. Apply:')[0]}" + ("" if r.changed else ". Nothing done."))
        if not r.changed:
            return 0 if r.code == 0 else 2
        cmd = ["up", "-d", *sorted(running)]
        if not restart:
            self.out("not restarted (--no-restart): run "
                     f"`{' '.join(self.compose + ['--env-file', str(self.env_file)] + cmd)}` to apply")
            return 0
        code, _ = self._compose(*cmd)
        if code != 0:
            self.out("rotate_hardened: the env file is changed, but `docker compose up -d` failed and services may be "
                     "stopped. Fix the error above, then run: "
                     + " ".join(self.compose + ["--env-file", str(self.env_file)] + cmd))
            return 4
        self.out("containers recreated: the sender-tokens file is re-rendered and ws1 restarted"
                 + ("" if finish else f"; give the new token to {sender}'s shipper, then run --finish-sender {sender}"))
        return 0

    # ---- the rotation
    def plan(self, only: list[str] | None, env: dict[str, str], running: set[str]) -> list[str]:
        if only:
            bad = [k for k in only if k in REFUSED]
            if bad:
                raise ValueError("; ".join(f"{k} is not rotated here: {REFUSED[k]}" for k in bad))
            known = set(OS_USERS) | {GRAFANA} | set(ENV_ONLY_DEFAULT) | set(OPT_IN)
            unknown = [k for k in only if k not in known]
            if unknown:
                raise ValueError(f"unknown secret(s): {', '.join(unknown)}")
            keys = list(dict.fromkeys(only))
        else:
            keys = list(OS_USERS) + [GRAFANA] + list(ENV_ONLY_DEFAULT)
        missing = [k for k in keys if k not in env]
        if only and missing:
            raise ValueError(f"not in {self.env_file}: {', '.join(missing)}")
        keys = [k for k in keys if k in env]
        if GRAFANA in keys and "grafana" not in running:
            self.out(f"skip {GRAFANA}: Grafana is not running (its password lives in grafana-data; "
                     "rotate it while the observability profile is up)")
            keys.remove(GRAFANA)
        if any(k in OS_USERS for k in keys) and "opensearch" not in running:
            raise ValueError("OpenSearch is not running: start the stack first (make up-hardened)")
        return keys

    def execute(self, only: list[str] | None, dry_run: bool, restart: bool) -> int:
        if self.staged.exists():
            self.out(f"rotate_hardened: {self.staged} exists from an interrupted rotation. It holds new values "
                     "that OpenSearch or Grafana may already use, and it may be their only copy: do not delete it "
                     "yet. For each service the last run named (or every one it rotates), find out which value "
                     f"logs in, the one in {self.env_file} or the one in the .rotating file, and make the env "
                     "file hold the value that logs in. Only then delete the .rotating file. Nothing done.")
            return 2
        text = self.env_file.read_text(encoding="utf-8")
        env = read_env(text)
        try:
            self.check_seal_copy(env)
            running = self.running()
            keys = self.plan(only, env, running)
            if not restart and "OPENSEARCH_ADMIN_PASSWORD" in keys:
                raise ValueError("--no-restart cannot be used while OPENSEARCH_ADMIN_PASSWORD rotates: OpenSearch's "
                                 "healthcheck reads it from the container environment, which only the restart "
                                 "renews (rotate other keys with --only, or drop --no-restart)")
            bad = self.clashes(running) if keys else []
            if bad:
                raise ValueError("container name(s) already used outside this compose project, so the restart "
                                 f"would fail with services stopped: {', '.join(bad)}. Remove or rename them first")
        except (ValueError, StepFailed) as exc:
            self.out(f"rotate_hardened: {exc}. Nothing done.")
            return 2
        if not keys:
            self.out("rotate_hardened: nothing to rotate. Nothing done.")
            return 2
        for k in keys:
            how = (f"OpenSearch user {OS_USERS[k]}, security API" if k in OS_USERS
                   else "Grafana admin, Grafana API" if k == GRAFANA else "environment, applied on restart")
            self.out(f"{'would rotate' if dry_run else 'rotate'} {k} ({how})")
        if dry_run:  # a held lock refuses the real run, so it refuses the dry run too
            held = hardened_env.locked_message(self.env_file)
            if held:
                self.out(f"rotate_hardened: {held}. Nothing done.")
                return 2
            return 0
        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(hardened_env.env_lock(self.env_file))
            except hardened_env.EnvLocked as exc:
                self.out(f"rotate_hardened: {exc}. Nothing done.")
                return 2
            except OSError as exc:  # the lock file could not be created (no permission, no such directory)
                self.out(f"rotate_hardened: cannot create the lock next to {self.env_file}: {type(exc).__name__}: "
                         f"{exc}. Nothing done.")
                return 2
            return self._apply(keys, env, running, restart)
        return 2  # not reached: ExitStack never swallows an exception here (mypy wants a return)

    def _apply(self, keys: list[str], env: dict[str, str], running: set[str], restart: bool) -> int:
        """Change, check and store the planned keys. Runs under the env-file lock, so a sender change made
        meanwhile is either refused or already in the file read here, never dropped by the replace below."""
        text = self.env_file.read_text(encoding="utf-8")
        if any(read_env(text).get(k) != env[k] for k in keys):
            self.out(f"rotate_hardened: a key this run rotates changed while this run was planning ({self.env_file}; "
                     "changes to other keys are kept). Nothing done; run again.")
            return 2
        new = {k: new_value(k) for k in keys}
        # Another rotation may have ended with STATE UNCERTAIN (keeping its .rotating file) after this run's
        # first check: the exclusive create keeps that file, and this run stops with a message instead of a traceback.
        # The staged file holds every secret, so it is created the way hardened_env creates the env file itself
        # (owner-only from the moment it exists, owner and mode or DACL checked before writing, Windows included);
        # on any failure the helper leaves nothing secret behind at that path.
        try:
            problem = hardened_env.write_owner_only(self.staged, replace_values(text, new))
        except FileExistsError:
            self.out(f"rotate_hardened: {self.staged} appeared while this run was planning (another rotation kept "
                     "it); run again for the steps to resolve it. Nothing done.")
            return 2
        except OSError as exc:
            problem = type(exc).__name__
        if problem is not None:
            self.out(f"rotate_hardened: cannot write {self.staged}: {problem}. Nothing done.")
            return 2

        # Each undo is registered BEFORE its request goes out: a change can be applied even when its
        # answer is lost or its check fails, and the undo is safe either way (it checks first).
        undo: list[tuple[str, Callable[[], None]]] = []
        cmd = ["up", "-d", *sorted(running)]
        stage = "change"
        try:
            os_new = {k: new[k] for k in keys if k in OS_USERS}
            if os_new:
                os_old = {k: env[k] for k in os_new}
                undo.append(("OpenSearch users " + ", ".join(OS_USERS[k] for k in os_new),
                             lambda: self._os_restore(os_old)))
                self._os_set(os_new)
                self.out(f"OpenSearch: {len(os_new)} password(s) changed and checked")
            if GRAFANA in new:
                base = self._grafana_url()
                undo.append(("Grafana admin", lambda: self._grafana_restore(base, env[GRAFANA], new[GRAFANA])))
                self._grafana_set(base, env[GRAFANA], new[GRAFANA])
                self.out("Grafana: admin password changed and checked")
            # Every change is checked: from here on the env file follows the services, not the reverse.
            stage = "replace"
            os.replace(self.staged, self.env_file)
        except BaseException as exc:  # noqa: BLE001 - Ctrl-C or any error: undo before anything escapes
            if stage == "replace":
                with _no_interrupt():
                    return self._replace_failed(exc, cmd, applied=bool(undo))
            steps = list(reversed(undo))
            unsure: list[str] = []
            done = 0
            try:
                self.out(f"rotate_hardened: {exc}" if isinstance(exc, StepFailed)
                         else f"rotate_hardened: interrupted ({type(exc).__name__}{f': {exc}' if str(exc) else ''}); "
                              "undoing what was changed")
                for name, step in steps:
                    try:
                        step()
                    except StepFailed as again:
                        unsure.append(f"{name} ({again})")
                    except Exception as again:  # noqa: BLE001 - one failed undo must not skip the others
                        unsure.append(f"{name} ({type(again).__name__}: {again})")
                    done += 1
            except BaseException:  # noqa: BLE001 - Ctrl-C again (message or undo): stop undoing, claim nothing
                unsure += [f"{n} (interrupted before its undo was checked)" for n, _ in steps[done:]]
            with _no_interrupt():  # the report below is the only record of the state: print it whole
                if unsure:
                    self.out(f"rotate_hardened: STATE UNCERTAIN: could not check that these are back on their old "
                             f"values: {'; '.join(unsure)}. {self.env_file} holds the old values and {self.staged} "
                             "the new ones; the .rotating file is kept. For each service named, find out which "
                             "value logs in and make the env file hold that one, then delete the .rotating file.")
                    return 3
                self.staged.unlink()
                self.out("rotate_hardened: rolled back and checked: every service changed so far logs in with its "
                         "old value again, and the env file is unchanged.")
                return 1

        self.out(f"{self.env_file}: {len(keys)} value(s) replaced")
        # Only the services that were running: naming them recreates those whose environment changed
        # (and their one-shot dependencies) without starting anything that was off.
        if not restart:
            self.out("not restarted (--no-restart): run "
                     f"`{' '.join(self.compose + ['--env-file', str(self.env_file)] + cmd)}` to apply")
            return 0
        code, _ = self._compose(*cmd)
        if code != 0:
            # compose creates every container before starting any: a failure here can leave the
            # recreated services stopped (live run 2026-12-03, a container-name clash).
            self.out("rotate_hardened: the values are rotated (services and env file agree), but "
                     "`docker compose up -d` failed and services may be stopped. Fix the error above, then run: "
                     + " ".join(self.compose + ["--env-file", str(self.env_file)] + cmd))
            return 4
        self.out("containers recreated with the new values")
        return 0

    def _replace_failed(self, exc: BaseException, cmd: list[str], applied: bool) -> int:
        """Every change was applied and checked, then replacing the env file failed or was interrupted."""
        why = f"{type(exc).__name__}{f': {exc}' if str(exc) else ''}"
        run = " ".join(self.compose + ["--env-file", str(self.env_file)] + cmd)
        if self.staged.exists() and not applied:  # environment-only keys: nothing was changed anywhere
            self.staged.unlink()
            self.out(f"rotate_hardened: replacing {self.env_file} failed ({why}); no service was changed and the "
                     "env file is unchanged.")
            return 1
        if self.staged.exists():
            self.out(f"rotate_hardened: STATE: the services use the NEW values (every change was checked), but "
                     f"{self.env_file} still holds the old ones: replacing it failed ({why}). {self.staged} holds the "
                     f"values the services use and is kept: move it over {self.env_file}, then run: {run}")
            return 3
        self.out(f"rotate_hardened: interrupted ({why}) right after {self.env_file} was replaced: the services and "
                 f"the env file agree on the new values, but the containers were not recreated. Run: {run}")
        return 4


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rotate_hardened", description=__doc__.split("\n\n")[0])
    ap.add_argument("--env-file", type=Path, default=ROOT / "infra" / "hardened.env")
    ap.add_argument("--project-name", "-p", default=os.environ.get("COMPOSE_PROJECT_NAME"),
                    help="compose project name, if the stack was started with one")
    what = ap.add_mutually_exclusive_group()
    what.add_argument("--only", default="", help="comma-separated secret names to rotate instead of the default set")
    what.add_argument("--rotate-sender", metavar="ID", help="add a second ingest token for this sender (step 1)")
    what.add_argument("--finish-sender", metavar="ID", help="drop this sender's old ingest token (step 2)")
    ap.add_argument("--dry-run", action="store_true", help="list what would rotate; change nothing")
    ap.add_argument("--no-restart", action="store_true", help="do not run `docker compose up -d` afterwards")
    ap.add_argument("--mtls", action="store_true",
                    help=f"the stack runs with {MTLS_OVERLAY} (make up-hardened MTLS=1): keep it on restart")
    ap.add_argument("--seal-copy", action="store_true",
                    help=f"the stack runs with {SEAL_COPY_OVERLAY} (make up-hardened SEAL_COPY=1): keep it on restart")
    args = ap.parse_args(argv)
    if not args.env_file.is_file():
        print(f"rotate_hardened: {args.env_file} not found", file=sys.stderr)
        return 2
    sender = args.rotate_sender or args.finish_sender
    if sender:
        return Rotation(args.env_file, args.project_name, mtls=args.mtls, seal_copy=args.seal_copy).execute_sender(
            sender, finish=bool(args.finish_sender), dry_run=args.dry_run, restart=not args.no_restart)
    only = [k.strip() for k in args.only.split(",") if k.strip()] or None
    return Rotation(args.env_file, args.project_name, mtls=args.mtls, seal_copy=args.seal_copy).execute(
        only, args.dry_run, not args.no_restart)


if __name__ == "__main__":
    sys.exit(main())
