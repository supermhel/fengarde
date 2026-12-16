"""Check a RUNNING FENGARDE hardened stack from outside (roadmap S3b item g).

    python tools/hardened_env.py --write infra/hardened.env
    make up-hardened
    python tools/hardened_live_check.py --env-file infra/hardened.env [-p PROJECT]

CI boots the profile on fresh volumes and runs this (job `hardened-boot` in .github/workflows/ci.yml),
so the claim "the hardened profile boots" is checked on every pull request, not only by hand. It
checks what the recorded hand runs checked (docs/guides/hardened-profile.md, "Live runs"):

- every service is running (healthy where it has a healthcheck) or a one-shot job exited 0, and the
  demo feeder is not part of the stack;
- the env file is required: without FENGARDE_ADMIN_PASSWORD or FENGARDE_INGEST_TOKEN, compose
  refuses to render the stack;
- OpenSearch refuses anonymous requests and the demo credentials (admin:admin, readall:readall)
  and accepts admin, kibanaserver and fengarde_indexer with the env file's passwords; WS-3 is
  configured as fengarde_indexer;
- the console, OpenSearch, Redis and the ingest listener are not reachable on the host; Dashboards
  and the inventory API answer only with credentials;
- the console answers over https://siem.internal with Caddy's root certificate and not without it;
  anonymous API calls and a wrong password get 401; the admin login gets 200 and a cookie flagged
  HttpOnly, SameSite=Strict and Secure;
- HTTP ingest through https://ingest.internal: no token and a wrong token 401, the right token 200,
  and the event reaches an events-* index (written by WS-3 as fengarde_indexer);
- per-sender tokens (S3b item h), when the env file lists senders: ws1's tokens file is owned by
  ws1's user (10001:999) with mode 0400 and holds one line per token; ws1's environment has no
  token list; of the project's containers only the ingest-sender-tokens renderer holds a token
  value (docker inspect); the first sender's token gets 200 and its event is indexed with
  siem.sender.auth.id = that sender; shared-token events carry no sender id. With no sender listed
  this part says so and checks nothing. Revoking a sender needs a restart and is not checked here
  (tools/test_sender_tokens_hardened.py; docs/guides/hardened-profile.md, "Live runs").
- the evidence sealer (ADR-013 WP-2b): its signing key file is owned by the sealer's user (10001)
  with mode 0400; its environment holds no OpenSearch setting (the sealer has no OpenSearch
  access); no container's configuration holds key material (docker inspect). That it runs healthy
  and the keygen one-shot exited 0 is part of the service check above.

No secret is printed or put on a command line: credentials reach curl through a config on stdin or
a mode-600 temporary file. Exit 0 when every check passes, 1 otherwise, 2 when the stack is not up.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hardened_env  # noqa: E402

FILES = ["infra/docker-compose.yml", "infra/docker-compose.tls.yml", "infra/docker-compose.hardened.yml"]
OS_USERS = {"admin": "OPENSEARCH_ADMIN_PASSWORD", "kibanaserver": "OPENSEARCH_DASHBOARDS_PASSWORD",
            "fengarde_indexer": "OPENSEARCH_INDEXER_PASSWORD"}
REQUIRED = ("FENGARDE_ADMIN_PASSWORD", "FENGARDE_INGEST_TOKEN")
CLOSED_PORTS = (8080, 9200, 6379, 8554, 5515)  # console, OpenSearch, Redis, HTTP ingest, syslog TCP
CADDY_ROOT = "/data/caddy/pki/authorities/local/root.crt"
# A successful logon: the windows_eventlog parser maps 4624 (4625 belongs to the AD parser and would be
# dead-lettered by WS-2 after a 200 from WS-1). test_hardened_live_check.py pins that the parser accepts it.
EVENT = '{"EventID":4624,"TimeCreated":"%s","Computer":"hardened-ci-check"}\n'
SHARED_HOST = "hardened-ci-check"  # the parser puts Computer on dst_endpoint.hostname (mapped as keyword)
# S3b h: ws1 reads the rendered tokens file; only the renderer service holds the token list.
WS1, RENDERER = "ws1-collectors", "ingest-sender-tokens"
SENDER_FILE = "/run/fengarde/senders/tokens"
SENDER_FILE_OWNER = "10001:999 400"
# ADR-013 WP-2b: the sealer reads its signing key from a file the keygen one-shot wrote; never env.
SEALER = "ws10-sealer"
SEAL_KEY_FILE = "/run/fengarde/seal-key/signing-key.pem"
SEAL_KEY_OWNER = "10001 400"
KEY_MARKER = "PRIVATE KEY"   # in a PEM header; never in a container's configuration
NO_OPENSEARCH_ENV = "import os, sys; sys.exit(any(k.upper().startswith('OPENSEARCH') for k in os.environ))"


def read_env(path: Path) -> dict[str, str]:
    env = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.lstrip().startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(3)
        return s.connect_ex(("127.0.0.1", port)) == 0


class Check:
    def __init__(self, env_file: Path, project: str | None, run=subprocess.run, is_open=port_open,
                 sleep=time.sleep) -> None:
        self.run, self.is_open, self.sleep = run, is_open, sleep
        self.env_file = env_file
        self.env = read_env(env_file)
        self.compose = ["docker", "compose"] + (["-p", project] if project else [])
        for f in FILES:
            self.compose += ["-f", str(ROOT / f)]
        self.fails: list[str] = []
        self.tmp = Path(tempfile.mkdtemp(prefix="hardened-check-"))
        self.root_crt = self.tmp / "root.crt"

    def ok(self, cond: bool, what: str) -> bool:
        print(f"  [{'OK' if cond else 'FAIL'}] {what}")
        if not cond:
            self.fails.append(what)
        return cond

    def dc(self, *args: str, env_file: Path | None = None, stdin: str | None = None) -> subprocess.CompletedProcess:
        return self.run([*self.compose, "--env-file", str(env_file or self.env_file), *args],
                              input=stdin, capture_output=True, text=True, timeout=180)

    # ---- curl helpers: credentials only on stdin (-K -) or in a mode-600 file, quoted by curl_quote
    def os_code(self, path: str, user: str | None, password: str | None, scheme: str) -> str:
        cfg = f'url = "{scheme}://localhost:9200{path}"\nsilent\noutput = "/dev/null"\nwrite-out = "%{{http_code}}"\n'
        if scheme == "https":
            # Authentication is what is checked here; the certificate check of OpenSearch's own CA is
            # tested in services/ws3-indexer/test_opensearch_tls.py.
            cfg += "insecure\n"
        if user is not None:
            cfg += f"user = {curl_quote(f'{user}:{password}')}\n"
        r = self.dc("exec", "-T", "opensearch", "curl", "-K", "-", stdin=cfg)
        return r.stdout.strip()[-3:] or "000"

    def https(self, host: str, path: str, *, ca: bool = True, method: str = "GET", body: str | None = None,
              headers: list[str] | None = None, header_dump: Path | None = None) -> str:
        cfg = self.tmp / "curl.cfg"
        fd = os.open(cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for h in headers or []:
                fh.write(f"header = {curl_quote(h)}\n")
        args = ["curl", "-s", "--max-time", "30", "-o", os.devnull, "-w", "%{http_code}", "-K", str(cfg),
                "--resolve", f"{host}:443:127.0.0.1", "-X", method]
        if sys.platform == "win32":
            args.append("--ssl-no-revoke")  # schannel: the local CA has no revocation endpoint
        if ca:
            args += ["--cacert", str(self.root_crt)]
        if header_dump:
            args += ["-D", str(header_dump)]
        if body is not None:
            args += ["--data-binary", "@-"]
        r = self.run([*args, f"https://{host}{path}"], input=body, capture_output=True, text=True, timeout=60)
        cfg.unlink()
        return r.stdout.strip() or "000"

    # ---- the checks
    def services(self) -> bool:
        r = self.dc("ps", "-a", "--format", "json")
        if r.returncode != 0 or not r.stdout.strip():
            print("hardened_live_check: the stack is not running (docker compose ps found nothing)")
            return False
        out = r.stdout.strip()  # one object per line (compose >= 2.21) or one array (older)
        rows = json.loads(out) if out.startswith("[") else [json.loads(ln) for ln in out.splitlines() if ln.strip()]
        print("services")
        bad = [f"{s['Service']} {s['State']}/{s.get('Health') or '-'}/{s.get('ExitCode')}" for s in rows
               if not ((s["State"] == "running" and s.get("Health") in ("", None, "healthy"))
                       or (s["State"] == "exited" and s.get("ExitCode") == 0))]
        self.ok(not bad, f"{len(rows)} containers running (healthy) or exited 0" + (f"; not: {', '.join(bad)}" if bad else ""))
        self.ok(not any(s["Service"] == "devkit-feeder" for s in rows), "the demo feeder is not in the stack")
        return True

    def required_secrets(self) -> None:
        print("required secrets")
        for name in REQUIRED:
            p = self.tmp / f"without-{name}.env"
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("".join(f"{k}={v}\n" for k, v in self.env.items() if k != name))
            r = self.dc("config", "-q", env_file=p)
            p.unlink()
            self.ok(r.returncode != 0 and name in r.stderr, f"without {name} compose refuses to render the stack")

    def opensearch(self) -> str:
        print("OpenSearch authentication")
        scheme = "http" if self.os_code("/", None, None, "http") != "000" else "https"
        print(f"  (OpenSearch speaks {scheme} inside the compose network)")
        self.ok(self.os_code("/", None, None, scheme) == "401", "anonymous: 401")
        for user, pw in (("admin", "admin"), ("readall", "readall")):
            self.ok(self.os_code("/", user, pw, scheme) == "401", f"demo credential {user}:{pw}: 401")
        for user, key in OS_USERS.items():
            self.ok(self.os_code("/", user, self.env[key], scheme) == "200", f"{user} with the env file's password: 200")
        # --no-interpolate: the rendered config would hold the secrets.
        r = self.run([*self.compose, "config", "--no-interpolate", "--format", "json"],
                     capture_output=True, text=True, timeout=120)
        raw = json.loads(r.stdout)["services"].get("ws3-indexer", {}).get("environment", {}) if r.returncode == 0 else {}
        ws3 = dict(e.split("=", 1) for e in raw if "=" in e) if isinstance(raw, list) else dict(raw)
        self.ok(ws3.get("OPENSEARCH_USERNAME") == "fengarde_indexer"
                and "OPENSEARCH_INDEXER_PASSWORD" in str(ws3.get("OPENSEARCH_PASSWORD", "")),
                "WS-3 is configured as fengarde_indexer with its own password")
        return scheme

    def host_ports(self) -> None:
        print("host ports")
        for port in CLOSED_PORTS:
            self.ok(not self.is_open(port), f"127.0.0.1:{port} not reachable")
        for port, path, what in ((5601, "/api/status", "Dashboards"), (8000, "/assets", "inventory API")):
            r = self.run(["curl", "-s", "--max-time", "20", "-o", os.devnull, "-w", "%{http_code}",
                                f"http://127.0.0.1:{port}{path}"], capture_output=True, text=True, timeout=30)
            self.ok(r.stdout.strip() == "401", f"{what} on 127.0.0.1:{port} anonymous: 401 (got {r.stdout.strip()})")

    def console(self) -> None:
        print("console over TLS (Caddy)")
        r = self.dc("exec", "-T", "caddy", "cat", CADDY_ROOT)
        self.root_crt.write_text(r.stdout, encoding="utf-8")
        if not self.ok(r.returncode == 0 and "BEGIN CERTIFICATE" in r.stdout, "Caddy's root certificate exported"):
            return
        self.ok(self.https("siem.internal", "/") == "200", "https://siem.internal/ with Caddy's root: 200")
        self.ok(self.https("siem.internal", "/", ca=False) == "000", "without Caddy's root: no answer (not trusted)")
        self.ok(self.https("siem.internal", "/api/alerts") == "401", "anonymous /api/alerts: 401")
        login = "/api/auth/login"
        ct = ["Content-Type: application/json"]
        wrong = json.dumps({"username": "admin", "password": "wrong-password-123"})
        self.ok(self.https("siem.internal", login, method="POST", body=wrong, headers=ct) == "401", "wrong password: 401")
        dump = self.tmp / "headers.txt"
        right = json.dumps({"username": "admin", "password": self.env["FENGARDE_ADMIN_PASSWORD"]})
        code = self.https("siem.internal", login, method="POST", body=right, headers=ct, header_dump=dump)
        cookies = [ln for ln in dump.read_text(encoding="utf-8", errors="replace").splitlines()
                   if ln.lower().startswith("set-cookie:")] if dump.exists() else []
        dump.unlink(missing_ok=True)
        self.ok(code == "200", f"admin with FENGARDE_ADMIN_PASSWORD: 200 (got {code})")
        flags = all(any(f.lower() in c.lower() for c in cookies) for f in ("HttpOnly", "SameSite=Strict", "Secure"))
        self.ok(bool(cookies) and flags, "session cookie flagged HttpOnly, SameSite=Strict, Secure")

    def ingest(self, scheme: str) -> None:
        print("HTTP ingest through Caddy")
        path = "/v1/ingest?source_type=windows_eventlog"
        body = EVENT % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.ok(self.https("ingest.internal", path, method="POST", body=body) == "401", "no token: 401")
        self.ok(self.https("ingest.internal", path, method="POST", body=body,
                           headers=["Authorization: Bearer not-the-token"]) == "401", "wrong token: 401")
        before = self.events(scheme)
        code = self.https("ingest.internal", path, method="POST", body=body,
                          headers=[f"Authorization: Bearer {self.env['FENGARDE_INGEST_TOKEN']}"])
        self.ok(code == "200", f"the right token: 200 (got {code})")
        after = before
        for _ in range(36):  # up to 3 minutes: ws1 -> ws2 -> ws4 -> ws3 -> OpenSearch
            after = self.events(scheme)
            if after > before:
                break
            self.sleep(5)
        self.ok(after > before, f"the ingested event reached an events-* index, written by WS-3 as "
                                f"fengarde_indexer ({before} -> {after} documents)")

    def senders(self, scheme: str) -> None:
        print("per-sender ingest tokens (S3b h)")
        value = self.env.get(hardened_env.SENDERS_VAR, "")
        if not value:
            print(f"  (the env file lists no sender in {hardened_env.SENDERS_VAR}: nothing to check)")
            return
        pairs = hardened_env.parse_senders(value)  # a bad list: ValueError naming the position, never a value
        tokens = [t for _, t in hardened_env.parse_sender_pairs(value)]  # more than one per id while rotating
        r = self.dc("exec", "-T", WS1, "stat", "-c", "%u:%g %a", SENDER_FILE)
        self.ok(r.returncode == 0 and r.stdout.strip() == SENDER_FILE_OWNER,
                f"ws1's tokens file is owned 10001:999, mode 0400 (got {r.stdout.strip() or 'exit ' + str(r.returncode)})")
        r = self.dc("exec", "-T", WS1, "wc", "-l", SENDER_FILE)
        lines = r.stdout.split()[0] if r.returncode == 0 and r.stdout.split() else "?"
        self.ok(lines == str(len(tokens)), f"ws1's tokens file holds one line per token ({lines}, want {len(tokens)})")
        # Exit 1 means the variable is not set; its value, if any, stays in this process and is not printed.
        r = self.dc("exec", "-T", WS1, "printenv", hardened_env.SENDERS_VAR)
        self.ok(r.returncode == 1, f"ws1's environment has no {hardened_env.SENDERS_VAR} (only the file)")
        r = self.dc("ps", "-a", "-q")
        ids = r.stdout.split()
        ins = self.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=60) if ids else None
        try:
            rows = json.loads(ins.stdout) if ins is not None and ins.returncode == 0 else []
        except ValueError:
            rows = []
        holders = sorted({((c.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.service")
                          or str(c.get("Name", "?")) for c in rows if any(t in json.dumps(c) for t in tokens)})
        self.ok(bool(rows) and holders == [RENDERER],
                f"of {len(rows)} containers only {RENDERER} holds a sender token (holders: {', '.join(holders) or 'none'})")
        sid, token = next(iter(pairs.items()))
        marker = f"hardened-ci-sender-{secrets.token_hex(4)}"
        body = (EVENT % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())).replace(SHARED_HOST, marker)
        code = self.https("ingest.internal", "/v1/ingest?source_type=windows_eventlog", method="POST", body=body,
                          headers=[f"Authorization: Bearer {token}"])
        self.ok(code == "200", f"sender {sid}'s token: 200 (got {code})")
        hits: list[dict] = []
        for _ in range(36):  # up to 3 minutes, as for the shared-token event
            hits = self.search(scheme, marker)
            if hits:
                break
            self.sleep(5)
        ids_seen = sorted({str(((h.get("siem") or {}).get("sender") or {}).get("auth", {}).get("id")) for h in hits})
        self.ok(ids_seen == [sid], f"the sender's event is indexed with siem.sender.auth.id = {sid} (got {ids_seen or 'no event'})")
        shared = self.search(scheme, SHARED_HOST)
        stamped = [h for h in shared if ((h.get("siem") or {}).get("sender") or {}).get("auth")]
        self.ok(bool(shared) and not stamped,
                f"shared-token events carry no sender id ({len(stamped)} of {len(shared)} stamped)")

    def sealer(self) -> None:
        print("evidence sealer (ADR-013 WP-2b)")
        r = self.dc("exec", "-T", SEALER, "stat", "-c", "%u %a", SEAL_KEY_FILE)
        self.ok(r.returncode == 0 and r.stdout.strip() == SEAL_KEY_OWNER,
                f"the signing key file is owned by 10001, mode 0400 (got {r.stdout.strip() or 'exit ' + str(r.returncode)})")
        # Exit 0: no OPENSEARCH* variable. Nothing from the environment is printed.
        r = self.dc("exec", "-T", SEALER, "python", "-c", NO_OPENSEARCH_ENV)
        self.ok(r.returncode == 0, "the sealer's environment has no OpenSearch setting (it has no OpenSearch access)")
        r = self.dc("ps", "-a", "-q")
        ids = r.stdout.split()
        ins = self.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=60) if ids else None
        try:
            rows = json.loads(ins.stdout) if ins is not None and ins.returncode == 0 else []
        except ValueError:
            rows = []
        holders = sorted({((c.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.service")
                          or str(c.get("Name", "?")) for c in rows if KEY_MARKER in json.dumps(c)})
        self.ok(bool(rows) and not holders,
                f"of {len(rows)} containers none holds key material in its configuration "
                f"(holders: {', '.join(holders) or 'none'})")

    def search(self, scheme: str, hostname: str) -> list[dict]:
        """_source of events-* documents whose dst_endpoint.hostname is `hostname` (siem.sender is not mapped,
        so it is read from _source, not queried)."""
        query = json.dumps({"size": 50, "_source": ["siem.sender"],
                            "query": {"term": {"dst_endpoint.hostname": hostname}}})
        cfg = (f'url = "{scheme}://localhost:9200/events-*/_search"\nsilent\n'
               f"user = {curl_quote('admin:' + self.env['OPENSEARCH_ADMIN_PASSWORD'])}\n"
               'header = "Content-Type: application/json"\n'
               f"data = {curl_quote(query)}\n" + ("insecure\n" if scheme == "https" else ""))
        r = self.dc("exec", "-T", "opensearch", "curl", "-K", "-", stdin=cfg)
        try:
            return [h.get("_source") or {} for h in json.loads(r.stdout)["hits"]["hits"]]
        except (ValueError, KeyError, TypeError):
            return []

    def events(self, scheme: str) -> int:
        cfg = (f'url = "{scheme}://localhost:9200/events-*/_count"\nsilent\n'
               f"user = {curl_quote('admin:' + self.env['OPENSEARCH_ADMIN_PASSWORD'])}\n"
               + ("insecure\n" if scheme == "https" else ""))
        r = self.dc("exec", "-T", "opensearch", "curl", "-K", "-", stdin=cfg)
        try:
            return int(json.loads(r.stdout).get("count", 0))
        except (ValueError, AttributeError):
            return 0


def curl_quote(value: str) -> str:
    """`value` as a curl config string: double-quoted, with backslash and double quote escaped (curl's
    config syntax), so a password containing either still means itself. A control character is refused:
    a newline would end the line and start a new curl option."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("a credential in the env file contains a control character, which a curl config line "
                         "cannot carry; regenerate it with tools/hardened_env.py")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hardened_live_check", description=__doc__.split("\n\n")[0])
    ap.add_argument("--env-file", type=Path, default=ROOT / "infra" / "hardened.env")
    ap.add_argument("--project-name", "-p", default=os.environ.get("COMPOSE_PROJECT_NAME"))
    args = ap.parse_args(argv)
    c = Check(args.env_file, args.project_name)
    if not c.services():
        return 2
    try:
        c.required_secrets()
        scheme = c.opensearch()
        c.host_ports()
        c.console()
        c.ingest(scheme)
        c.senders(scheme)
        c.sealer()
    except ValueError as exc:
        print(f"[FAIL] hardened_live_check: {exc}")
        return 1
    if c.fails:
        print(f"[FAIL] hardened_live_check: {len(c.fails)} check(s) failed")
        return 1
    print("[OK] hardened_live_check: the hardened profile booted and every check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
