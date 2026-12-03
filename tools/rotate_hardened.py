"""Rotate the secrets of a running FENGARDE hardened install (roadmap S3b e).

    make rotate-hardened                                                   # the default set
    python tools/rotate_hardened.py --env-file infra/hardened.env --dry-run
    python tools/rotate_hardened.py --env-file infra/hardened.env --only FENGARDE_INGEST_TOKEN

Some secrets are stored by a service after its first start, so a new value in infra/hardened.env
alone changes nothing there; this tool changes them in the service first, then in the file:

  OPENSEARCH_ADMIN_PASSWORD        user admin              OpenSearch security REST API, as the
  OPENSEARCH_DASHBOARDS_PASSWORD   user kibanaserver       super-admin client certificate made by
  OPENSEARCH_INDEXER_PASSWORD      user fengarde_indexer   infra/opensearch/hardened-certs.sh (admin
                                                           and kibanaserver are reserved users, which
                                                           the API refuses to change otherwise)
  GF_SECURITY_ADMIN_PASSWORD       Grafana admin           Grafana HTTP API (only if Grafana runs)

Others live only in the environment and take effect when the containers are recreated:
REDIS_PASSWORD and OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD (when the file has it) by default;
FENGARDE_API_KEY and FENGARDE_INGEST_TOKEN only with --only, because callers outside the stack
(shippers, scripts) hold them and must be updated too. Never rotated here: FENGARDE_API_KEY_PEPPER
(stored WS-6 key hashes depend on it) and FENGARDE_ADMIN_PASSWORD (used only while the RBAC store
is empty; change console passwords in the console).

Order, so that a failure never leaves the file and the services disagree:
  1. the new values go to <env-file>.rotating (mode 600) next to the env file;
  2. OpenSearch, then Grafana, are changed through their APIs and each new password is checked by
     logging in with it; if a step fails, the steps already done are undone with the old values,
     the .rotating file is removed and nothing else changes;
  3. the .rotating file replaces the env file;
  4. `docker compose ... up -d <the services that were running>` recreates the containers whose
     environment changed and starts nothing new (skip with --no-restart; services then keep the
     old values until you run it yourself).
Between steps 2 and 4 the running services still hold the old OpenSearch passwords, so WS-3 and
Dashboards get 401 for the minute the restart takes; events wait on the bus (at-least-once).

No value is printed, and none is put on a command line: credentials reach curl inside the
OpenSearch container through its standard input, and Grafana through an HTTP request from this
process. If the tool is interrupted after step 2, <env-file>.rotating holds the values that are
now active: move it over the env file. Exit codes: 0 rotated, 1 a step failed (rolled back), 2
nothing done (bad arguments, stack not running, leftover .rotating file).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hardened_env  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.tls.yml", "docker-compose.hardened.yml")
OS_USERS = {
    "OPENSEARCH_ADMIN_PASSWORD": "admin",
    "OPENSEARCH_DASHBOARDS_PASSWORD": "kibanaserver",
    "OPENSEARCH_INDEXER_PASSWORD": "fengarde_indexer",
}
GRAFANA = "GF_SECURITY_ADMIN_PASSWORD"
ENV_ONLY_DEFAULT = ("REDIS_PASSWORD", "OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD")
OPT_IN = ("FENGARDE_API_KEY", "FENGARDE_INGEST_TOKEN")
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
                 out: Callable[[str], None] = print) -> None:
        self.env_file = env_file
        self.staged = env_file.with_name(env_file.name + ".rotating")
        self.compose = ["docker", "compose"] + (["-p", project] if project else [])
        for f in COMPOSE_FILES:
            self.compose += ["-f", str(ROOT / "infra" / f)]
        self.run, self.http, self.out = run, http, out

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
                raise StepFailed(f"OpenSearch user {OS_USERS[k]}: login with the new password answered {got}")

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
            raise StepFailed(f"Grafana: login with the new password answered {got}")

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
            self.out(f"rotate_hardened: {self.staged} exists from an interrupted rotation. It holds the values "
                     "that may already be active: compare it with the env file, then move it over the env file "
                     "or delete it. Nothing done.")
            return 2
        text = self.env_file.read_text(encoding="utf-8")
        env = read_env(text)
        try:
            running = self.running()
            keys = self.plan(only, env, running)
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
        if dry_run:
            return 0

        new = {k: new_value(k) for k in keys}
        fd = os.open(self.staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(replace_values(text, new))

        undo: list[Callable[[], None]] = []
        try:
            os_new = {k: new[k] for k in keys if k in OS_USERS}
            if os_new:
                self._os_set(os_new)
                undo.append(lambda: self._os_set({k: env[k] for k in os_new}))
                self.out(f"OpenSearch: {len(os_new)} password(s) changed and checked")
            if GRAFANA in new:
                base = self._grafana_url()
                self._grafana_set(base, env[GRAFANA], new[GRAFANA])
                undo.append(lambda: self._grafana_set(base, new[GRAFANA], env[GRAFANA]))
                self.out("Grafana: admin password changed and checked")
        except StepFailed as exc:
            self.out(f"rotate_hardened: {exc}")
            for step in reversed(undo):
                try:
                    step()
                except StepFailed as again:
                    self.out(f"rotate_hardened: ROLLBACK FAILED ({again}). {self.staged} holds the new values; "
                             "keep it until the services and the env file agree again.")
                    return 1
            self.staged.unlink()
            self.out("rotate_hardened: rolled back; the env file and the services keep the old values.")
            return 1

        os.replace(self.staged, self.env_file)
        self.out(f"{self.env_file}: {len(keys)} value(s) replaced")
        # Only the services that were running: naming them recreates those whose environment changed
        # (and their one-shot dependencies) without starting anything that was off.
        cmd = ["up", "-d", *sorted(running)]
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
            return 1
        self.out("containers recreated with the new values")
        return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rotate_hardened", description=__doc__.split("\n\n")[0])
    ap.add_argument("--env-file", type=Path, default=ROOT / "infra" / "hardened.env")
    ap.add_argument("--project-name", "-p", default=os.environ.get("COMPOSE_PROJECT_NAME"),
                    help="compose project name, if the stack was started with one")
    ap.add_argument("--only", default="", help="comma-separated secret names to rotate instead of the default set")
    ap.add_argument("--dry-run", action="store_true", help="list what would rotate; change nothing")
    ap.add_argument("--no-restart", action="store_true", help="do not run `docker compose up -d` afterwards")
    args = ap.parse_args(argv)
    if not args.env_file.is_file():
        print(f"rotate_hardened: {args.env_file} not found", file=sys.stderr)
        return 2
    only = [k.strip() for k in args.only.split(",") if k.strip()] or None
    return Rotation(args.env_file, args.project_name).execute(only, args.dry_run, not args.no_restart)


if __name__ == "__main__":
    sys.exit(main())
