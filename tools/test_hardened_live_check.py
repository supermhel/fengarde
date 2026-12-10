"""Contract test for tools/hardened_live_check.py (roadmap S3b item g), no Docker needed.

The live check runs in CI against a real hardened stack (job hardened-boot). A check that cannot
fail proves nothing, so this test drives it with a fake stack: a healthy stack passes, and each way
the hardened profile can regress makes it fail with that check named. It also pins that no secret
reaches a command line.

Run: python tools/test_hardened_live_check.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hardened_env  # noqa: E402
import hardened_live_check as hlc  # noqa: E402

FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def curl_cfg(text: str) -> dict[str, str]:
    """Parse a curl config as curl does for these lines: `key = "quoted"` with \\ and \" escapes."""
    cfg = {}
    for line in text.splitlines():
        k, _, v = line.partition(" = ")
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] == '"':
            out, i, body = [], 0, v[1:-1]
            while i < len(body):
                if body[i] == "\\" and i + 1 < len(body):
                    i += 1
                out.append(body[i])
                i += 1
            v = "".join(out)
        cfg[k.strip()] = v if v else "1"
    return cfg


class FakeStack:
    def __init__(self, env: dict[str, str]) -> None:
        self.env = env
        self.argv: list[list[str]] = []
        self.events = 0
        # What can go wrong, one knob per regression.
        self.unhealthy = False
        self.feeder = False
        self.renders_without: set[str] = set()   # secrets compose no longer requires
        self.anonymous_os = "401"
        self.readall = "401"
        self.indexer_pw_ok = True
        self.ws3_user = "fengarde_indexer"
        self.open_ports: set[int] = set()
        self.dashboards_anon = "401"
        self.trusted_without_ca = False
        self.alerts_anon = "401"
        self.cookie = "fg_session=x; Path=/; HttpOnly; SameSite=Strict; Secure"
        self.ingest_no_token = "401"
        self.indexed = True
        self.tls_opensearch = False
        # S3b h: per-sender tokens
        self.sender_file = "10001:999 400"
        self.sender_lines: int | None = None      # None: one line per token in the env file
        self.ws1_env_tokens = False
        self.token_holders = {hlc.RENDERER}
        self.sender_ingest = "200"
        self.sender_stamped = True
        self.shared_stamped = False
        self.docs: list[tuple[str, dict]] = []     # (dst_endpoint.hostname, _source)
        # ADR-013 WP-2b: the sealer
        self.seal_key = hlc.SEAL_KEY_OWNER
        self.seal_os_env = False
        self.key_in_config: str | None = None     # a service whose configuration holds a PEM

    def senders(self) -> dict[str, str]:
        value = self.env.get(hardened_env.SENDERS_VAR, "")
        return hardened_env.parse_senders(value) if value else {}

    def index(self, body: str, sender: str | None) -> None:
        host = json.loads(body)["Computer"]
        src: dict = {"siem": {"source_type": "windows_eventlog"}}
        if sender:
            src["siem"]["sender"] = {"auth": {"method": "token", "id": sender}}
        self.docs.append((host, src))
        self.events += 1

    def run(self, args: list[str], input: str | None = None, **kw: object) -> subprocess.CompletedProcess:
        self.argv.append(list(args))

        def done(out: str = "", rc: int = 0, err: str = "") -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess(args, rc, out, err)

        if args[:2] == ["docker", "inspect"]:
            inspected: list[dict] = []
            for svc in ("opensearch", "ws1-collectors", hlc.RENDERER, "caddy", hlc.SEALER):
                env = [f"{hardened_env.SENDERS_VAR}={self.env.get(hardened_env.SENDERS_VAR, '')}"] \
                    if svc in self.token_holders else ["PATH=/usr/bin"]
                if svc == self.key_in_config:
                    env.append("SEAL_KEY=-----BEGIN PRIVATE KEY-----MC4CAQ-----END PRIVATE KEY-----")
                inspected.append({"Name": f"/siem-{svc}", "Config": {"Env": env,
                                                               "Labels": {"com.docker.compose.service": svc}}})
            return done(json.dumps(inspected))
        if args[:2] == ["docker", "compose"]:
            if "ps" in args and "-q" in args:
                return done("c1\nc2\nc3\nc4\n")
            if "exec" in args and hlc.SEALER in args:
                if "stat" in args:
                    return done(self.seal_key + "\n")
                if "python" in args:
                    return done(rc=1 if self.seal_os_env else 0)
            if "exec" in args and hlc.WS1 in args:
                if "stat" in args:
                    return done(self.sender_file + "\n")
                if "wc" in args:
                    pairs = hardened_env.parse_sender_pairs(self.env.get(hardened_env.SENDERS_VAR, ""))
                    n = len(pairs) if self.sender_lines is None else self.sender_lines
                    return done(f"{n} {hlc.SENDER_FILE}\n")
                if "printenv" in args:
                    return done(self.env.get(hardened_env.SENDERS_VAR, "") + "\n") if self.ws1_env_tokens else done(rc=1)
            if "ps" in args:
                rows = [{"Service": s, "State": "running", "Health": h, "ExitCode": 0}
                        for s, h in (("opensearch", "healthy"), ("ws3-indexer", "unhealthy" if self.unhealthy else "healthy"),
                                     ("caddy", ""))]
                rows.append({"Service": "provision", "State": "exited", "Health": "", "ExitCode": 0})
                if self.feeder:
                    rows.append({"Service": "devkit-feeder", "State": "running", "Health": "", "ExitCode": 0})
                return done("\n".join(json.dumps(r) for r in rows))
            if "config" in args and "-q" in args:
                env_file = Path(args[args.index("--env-file") + 1])
                names = {ln.split("=", 1)[0] for ln in env_file.read_text(encoding="utf-8").splitlines() if "=" in ln}
                missing = [n for n in hlc.REQUIRED if n not in names and n not in self.renders_without]
                return done(rc=1, err=f"required variable {missing[0]} is missing a value") if missing else done()
            if "config" in args:
                # compose prints a list for list-style environment blocks (the base file uses them).
                env = [f"OPENSEARCH_USERNAME={self.ws3_user}",
                       "OPENSEARCH_PASSWORD=${OPENSEARCH_INDEXER_PASSWORD:?hardened profile: set it}"]
                return done(json.dumps({"services": {"ws3-indexer": {"environment": env}}}))
            if "exec" in args and "caddy" in args:
                return done("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n")
            if "exec" in args and "opensearch" in args:
                cfg = curl_cfg(input or "")
                url = cfg.get("url", "")
                if url.startswith("http://") and self.tls_opensearch:
                    return done("000")
                if url.startswith("https://") and not self.tls_opensearch:
                    return done("000")
                user, _, pw = cfg.get("user", ":").partition(":")
                if url.endswith("/_count"):
                    return done(json.dumps({"count": self.events}))
                if url.endswith("/_search"):
                    host = json.loads(cfg["data"])["query"]["term"]["dst_endpoint.hostname"]
                    hits = [{"_source": src} for h, src in self.docs if h == host]
                    return done(json.dumps({"hits": {"hits": hits}}))
                if not user:
                    return done(self.anonymous_os)
                if (user, pw) == ("readall", "readall"):
                    return done(self.readall)
                good = {u: self.env[k] for u, k in hlc.OS_USERS.items()}
                if user == "fengarde_indexer" and not self.indexer_pw_ok:
                    return done("401")
                return done("200" if good.get(user) == pw else "401")
        if args[0] == "curl":
            url = args[-1]
            if url.startswith("http://127.0.0.1:5601"):
                return done(self.dashboards_anon)
            if url.startswith("http://127.0.0.1:"):
                return done("401")
            kcfg = Path(args[args.index("-K") + 1]).read_text(encoding="utf-8")
            if "--cacert" not in args:
                return done("200" if self.trusted_without_ca else "000")
            host_path = url.split("://", 1)[1]
            if host_path == "siem.internal/":
                return done("200")
            if host_path == "siem.internal/api/alerts":
                return done(self.alerts_anon)
            if host_path == "siem.internal/api/auth/login":
                body = json.loads(input or "{}")
                ok = body.get("password") == self.env["FENGARDE_ADMIN_PASSWORD"]
                if ok and "-D" in args:
                    Path(args[args.index("-D") + 1]).write_text(f"HTTP/1.1 200 OK\r\nSet-Cookie: {self.cookie}\r\n",
                                                                encoding="utf-8")
                return done("200" if ok else "401")
            if host_path.startswith("ingest.internal/v1/ingest"):
                if "Authorization" not in kcfg:
                    return done(self.ingest_no_token)
                header = curl_cfg(kcfg).get("header")
                if header == "Authorization: Bearer " + self.env["FENGARDE_INGEST_TOKEN"]:
                    if self.indexed:
                        self.index(input or "", "x" if self.shared_stamped else None)
                    return done("200")
                for sid, tok in self.senders().items():
                    if header == "Authorization: Bearer " + tok:
                        if self.sender_ingest == "200":
                            self.index(input or "", sid if self.sender_stamped else None)
                        return done(self.sender_ingest)
                return done("401")
        return done(rc=1)


def run_case(label: str, arrange=None, edit_env=None, senders: tuple[str, ...] = ("fw-01", "fw-02")
             ) -> tuple[int, list[str], FakeStack]:
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "hardened.env"
    hardened_env.main(["--write", str(path)])
    for sid in senders:
        check(hardened_env.main(["--add-sender", sid, "--env-file", str(path)]) == 0, f"{label}: add sender {sid}")
    if edit_env:
        path.write_text(edit_env(path.read_text(encoding="utf-8")), encoding="utf-8")
    env = hlc.read_env(path)
    stack = FakeStack(env)
    if arrange:
        arrange(stack)
    c = hlc.Check(path, "fgtest", run=stack.run, is_open=lambda p: p in stack.open_ports, sleep=lambda s: None)
    rc = 0 if c.services() else 2
    if rc == 0:
        c.required_secrets()
        scheme = c.opensearch()
        c.host_ports()
        c.console()
        c.ingest(scheme)
        c.senders(scheme)
        c.sealer()
        rc = 1 if c.fails else 0
    flat = " ".join(" ".join(a) for a in stack.argv)
    leaked = [k for k, v in env.items() if v and v in flat]
    leaked += [f"sender {s}'s token" for s, tok in stack.senders().items() if tok in flat]
    check(not leaked, f"{label}: secret(s) on a command line: {leaked}")
    return rc, c.fails, stack


def test_healthy_stack_passes() -> None:
    rc, fails, _ = run_case("healthy")
    check(rc == 0 and not fails, f"a healthy hardened stack must pass, failed: {fails}")
    rc, fails, _ = run_case("healthy, OpenSearch on TLS", lambda s: setattr(s, "tls_opensearch", True))
    check(rc == 0 and not fails, f"OpenSearch on https (S3b d) must pass too, failed: {fails}")
    rc, fails, stack = run_case("healthy, no sender listed", senders=())
    check(rc == 0 and not fails and not stack.senders(), f"no sender listed: the sender part checks nothing, failed: {fails}")
    check(not any("printenv" in a for a in stack.argv), "no sender listed: no sender command runs")


REGRESSIONS = [
    ("a service unhealthy", "unhealthy", True, "running (healthy)"),
    ("the demo feeder running", "feeder", True, "demo feeder"),
    ("compose renders without the admin password", "renders_without", {"FENGARDE_ADMIN_PASSWORD"}, "FENGARDE_ADMIN_PASSWORD"),
    ("compose renders without the ingest token", "renders_without", {"FENGARDE_INGEST_TOKEN"}, "FENGARDE_INGEST_TOKEN"),
    ("anonymous OpenSearch 200", "anonymous_os", "200", "anonymous"),
    ("readall:readall accepted", "readall", "200", "readall"),
    ("fengarde_indexer's password not set", "indexer_pw_ok", False, "fengarde_indexer with"),
    ("WS-3 configured as admin", "ws3_user", "admin", "WS-3 is configured"),
    ("Redis published on the host", "open_ports", {6379}, "6379"),
    ("Dashboards open to anonymous", "dashboards_anon", "200", "Dashboards"),
    ("the console trusted without Caddy's root", "trusted_without_ca", True, "without Caddy's root"),
    ("anonymous /api/alerts 200", "alerts_anon", "200", "/api/alerts"),
    ("the session cookie without Secure", "cookie", "fg_session=x; Path=/; HttpOnly; SameSite=Strict", "cookie"),
    ("ingest without a token accepted", "ingest_no_token", "200", "no token"),
    ("the ingested event never indexed", "indexed", False, "events-* index"),
    # S3b h: per-sender tokens
    ("ws1's tokens file readable by others", "sender_file", "10001:999 444", "owned 10001:999, mode 0400"),
    ("ws1's tokens file owned by root", "sender_file", "0:0 400", "owned 10001:999, mode 0400"),
    ("ws1's tokens file missing a sender", "sender_lines", 1, "one line per token"),
    ("ws1 gets the token list in its environment", "ws1_env_tokens", True, "environment has no"),
    ("a token visible in ws1's container", "token_holders", {hlc.RENDERER, "ws1-collectors"}, "only ingest-sender-tokens"),
    ("the renderer holds no token (list never reached it)", "token_holders", set(), "only ingest-sender-tokens"),
    ("the sender's token refused", "sender_ingest", "401", "token: 200"),
    ("the sender's event indexed without its id", "sender_stamped", False, "siem.sender.auth.id"),
    ("a shared-token event stamped with a sender", "shared_stamped", True, "shared-token events carry no sender id"),
    # ADR-013 WP-2b: the sealer
    ("the signing key readable by others", "seal_key", "10001 444", "owned by 10001, mode 0400"),
    ("the signing key owned by root", "seal_key", "0 400", "owned by 10001, mode 0400"),
    ("the signing key missing", "seal_key", "", "owned by 10001, mode 0400"),
    ("OpenSearch settings in the sealer", "seal_os_env", True, "no OpenSearch setting"),
    ("the key in the sealer's environment", "key_in_config", hlc.SEALER, "none holds key material"),
    ("the key in another container", "key_in_config", "caddy", "none holds key material"),
]


def test_each_regression_fails() -> None:
    for label, attr, value, named in REGRESSIONS:
        rc, fails, _ = run_case(label, lambda s, a=attr, v=value: setattr(s, a, v))
        check(rc == 1, f"{label}: the check must fail (exit 1), got {rc}")
        check(any(named in f for f in fails), f"{label}: the failing check must be named ('{named}'): {fails}")


def test_quoting() -> None:
    """N4: a password with a double quote or a backslash still logs in; a control character is refused."""
    check(hlc.curl_quote('a"b\\c') == '"a\\"b\\\\c"', "curl_quote escapes backslash and double quote")
    check(curl_cfg("user = " + hlc.curl_quote('admin:p"w\\x')).get("user") == 'admin:p"w\\x', "round trip")
    for bad in ("a\nuser = x", "a\rb", "a\x7fb"):
        try:
            hlc.curl_quote(bad)
            check(False, f"control character refused: {bad!r}")
        except ValueError as exc:
            check("control character" in str(exc) and bad not in str(exc), "the refusal does not quote the value")

    def odd(text: str) -> str:
        out = []
        for line in text.splitlines():
            k, sep, v = line.partition("=")
            if sep and k in ("OPENSEARCH_ADMIN_PASSWORD", "OPENSEARCH_INDEXER_PASSWORD", "FENGARDE_INGEST_TOKEN"):
                v = v[:8] + '"q\\b' + v[8:]
            out.append(k + sep + v)
        return "\n".join(out) + "\n"
    rc, fails, _ = run_case("passwords with quote and backslash", edit_env=odd)
    check(rc == 0 and not fails, f"passwords with \" and \\ still authenticate: {fails}")


def test_bad_sender_list() -> None:
    """A list the renderer would refuse fails the live check with the position, never a value."""
    def bad(text: str) -> str:
        return text.replace(f"{hardened_env.SENDERS_VAR}=", f"{hardened_env.SENDERS_VAR}=x=short,", 1)
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "hardened.env"
    hardened_env.main(["--write", str(path)])
    hardened_env.main(["--add-sender", "fw-01", "--env-file", str(path)])
    path.write_text(bad(path.read_text(encoding="utf-8")), encoding="utf-8")
    stack = FakeStack(hlc.read_env(path))
    c = hlc.Check(path, "fgtest", run=stack.run, is_open=lambda p: False, sleep=lambda s: None)
    try:
        c.senders("http")
        check(False, "a bad sender list must raise ValueError (main turns it into exit 1)")
    except ValueError as exc:
        check("pair #1" in str(exc) and "short" not in str(exc), f"the error names the position only: {exc}")


def test_stack_down() -> None:
    def down(s: FakeStack) -> None:
        s.run = lambda args, input=None, **k: subprocess.CompletedProcess(args, 0, "", "")  # type: ignore[method-assign]
    rc, _, _ = run_case("stack down", down)
    check(rc == 2, f"no running stack: exit 2, got {rc}")


def test_probe_event_is_parsed() -> None:
    """The ingest probe must be a record WS-2 normalises, or the events-* check waits on a dead letter."""
    sys.path.insert(0, str(ROOT / "services"))
    sys.path.insert(0, str(ROOT / "services" / "ws2-normalization"))
    from parsers.windows_eventlog import WindowsEventLogParser

    rec = json.loads(hlc.EVENT % "2026-12-03T00:00:00Z")
    out = WindowsEventLogParser().parse({"source_type": "windows_eventlog", "raw": rec,
                                         "meta": {"ingest_id": "probe", "received_at": "2026-12-03T00:00:00Z"}})
    check(out is not None, "the ingest probe is accepted by the windows_eventlog parser (not dead-lettered)")


if __name__ == "__main__":
    for fn in (test_healthy_stack_passes, test_each_regression_fails, test_stack_down, test_probe_event_is_parsed,
               test_quoting, test_bad_sender_list):
        fn()
    if FAILS:
        print("[FAIL] hardened_live_check:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print(f"[OK] hardened_live_check: a healthy hardened stack passes (OpenSearch on http or https); each of "
          f"{len(REGRESSIONS)} regressions fails with its check named; a stack that is not up exits 2; no secret "
          "on a command line; per-sender tokens checked when listed, skipped when not")
