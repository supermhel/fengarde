"""Contract test for the S3 hardened profile and tools/check_open_surfaces.py.

What must hold, on the MERGED compose config (built-in renderer always; `docker compose config`
as a cross-check when the docker CLI is present, starting no container):

- demo profile (base file alone) lists exactly the surfaces SECURITY.md calls open, so the
  check cannot silently go blind;
- hardened profile with a full secrets file has no OPEN surface, and each change is the one
  the design note promises (security plugins on, console login, prod gate, TLS edge, Redis and
  OpenSearch unpublished, syslog loopback, Grafana guard);
- a missing secret refuses to render (fail closed), for every required variable;
- operator binds are reported, not hidden (FENGARDE_SYSLOG_BIND, FENGARDE_TLS_BIND);
- the OpenSearch first-boot script replaces the demo users and never puts a password on a
  command line; provisioning authenticates every curl call;
- S3b d: OpenSearch HTTP and transport use FENGARDE's own certificates (hardened-certs.sh,
  opensearch.hardened.yml), every client verifies them against the CA, and the private keys stay
  in the two services that need them;
- tools/hardened_env.py creates mode-600 files, never overwrites, and meets OpenSearch's rules;
- the certificate script, run with a stub keytool: the public volume gets ca.pem and nothing else,
  keytool's errors are shown, and a half-replaced set of TLS files is re-issued (review of #262);
- no compose file repeats a key in one mapping (compose refuses it, PyYAML keeps the last one, so
  a silent git merge of two `depends_on:` blocks would pass every other check here).

The live boot of the hardened stack is NOT reproduced here (docs/hardened-profile.md).

Run: python tools/test_check_open_surfaces.py
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import check_open_surfaces as cos  # noqa: E402
import hardened_env  # noqa: E402

FAILS: list[str] = []
REQUIRED = ("REDIS_PASSWORD", "FENGARDE_API_KEY", "FENGARDE_API_KEY_PEPPER", "OPENSEARCH_ADMIN_PASSWORD",
            "OPENSEARCH_DASHBOARDS_PASSWORD", "OPENSEARCH_INDEXER_PASSWORD", "FENGARDE_ADMIN_PASSWORD",
            "FENGARDE_INGEST_TOKEN")
DEMO_OPEN = {"published-on-all-interfaces", "syslog-udp", "opensearch-security", "dashboards-security",
             "console-login", "triage-api-auth", "prod-gate", "redis-auth", "inventory-api-auth",
             "api-key-pepper", "tls-edge", "grafana-default-credential"}


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def secrets_env() -> dict[str, str]:
    """Fixed, obviously fake values (not from `secrets`): this test renders config and may write
    them to a temp env file; real generation is tested in test_hardened_env."""
    return {n: f"Test-only-{n.lower().replace('_', '-')}-0123456789" for n in hardened_env.SECRETS}


def by_surface(findings) -> dict[str, cos.Finding]:
    return {f.surface: f for f in findings}


def yaml_cfg(profile: str, env: dict[str, str], observability: bool = True) -> dict:
    return cos.render(profile, env, observability=observability, renderer="yaml")


def test_interpolation() -> None:
    env = {"A": "a", "EMPTY": ""}
    cases = {"${A}": "a", "${B:-d}": "d", "${EMPTY:-d}": "d", "${EMPTY-d}": "", "$$X": "$X",
             "${B:-${A:-z}}": "a", "${B:-${C:-z}}": "z", "x${A}y": "xay", "${A:?no}": "a"}
    for text, want in cases.items():
        got = cos.interpolate(text, env)
        check(got == want, f"interpolate({text!r}) = {got!r}, want {want!r}")
    for text in ("${B:?need B}", "${EMPTY:?need it}", "${B?need B}"):
        try:
            cos.interpolate(text, env)
            FAILS.append(f"interpolate({text!r}) should refuse")
        except cos.RenderError:
            pass


def test_demo() -> None:
    f = by_surface(cos.evaluate(yaml_cfg("demo", {})))
    opened = {s for s, x in f.items() if x.status == "OPEN"}
    check(opened == DEMO_OPEN, f"demo OPEN set changed: extra {opened - DEMO_OPEN}, missing {DEMO_OPEN - opened}")
    check("5514/udp" in f["syslog-udp"].detail, "demo syslog finding must name 5514/udp")
    check(f["metrics-endpoints"].status == "ACCEPTED", "metrics endpoints are the accepted surface")
    for sec in ("3", "4", "6", "9", "12"):
        check(f"security-md-{sec}" in f, f"SECURITY.md section {sec} must be listed")
    no_obs = by_surface(cos.evaluate(yaml_cfg("demo", {}, observability=False)))
    check(no_obs["grafana-default-credential"].status == "CLOSED", "no observability profile -> no Grafana surface")


def test_hardened() -> None:
    env = secrets_env()
    cfg = yaml_cfg("hardened", env)
    f = by_surface(cos.evaluate(cfg))
    opened = [s for s, x in f.items() if x.status == "OPEN"]
    check(not opened, f"hardened profile must have no OPEN surface, got {opened}")
    for s in ("opensearch-security", "dashboards-security", "console-login", "triage-api-auth", "prod-gate",
              "redis-auth", "inventory-api-auth", "api-key-pepper", "tls-edge", "syslog-udp",
              "grafana-default-credential", "published-on-all-interfaces", "session-cookie-secure"):
        check(f[s].status == "CLOSED", f"hardened {s} should be CLOSED, got {f[s].status}: {f[s].detail}")
    check(f["console-mfa"].status == "LIMIT", "hardened must disclose console-mfa as LIMIT")
    for s in ("opensearch-transport-certs", "opensearch-http-tls", "opensearch-tls-keys"):
        check(s in f and f[s].status == "CLOSED", f"hardened {s} should be CLOSED, got {f.get(s)}")
    check("opensearch-http-plaintext" not in f, "the plaintext-HTTP LIMIT is gone (S3b d)")

    svcs = cfg["services"]
    check("caddy" in svcs, "caddy must run in hardened without --profile tls")
    check("devkit-feeder" not in svcs, "the demo feeder must not run in the hardened profile")
    check("devkit-feeder" in yaml_cfg("demo", {})["services"], "the demo profile keeps its feeder")
    check(f["http-ingest-auth"].status == "CLOSED", "hardened HTTP ingest must require the token")
    check(svcs["ws1-collectors"]["environment"].get("FENGARDE_PROFILE") == "prod", "ws1 keeps the prod gate")
    check(svcs["ws1-collectors"]["environment"].get("WS1_SEED_MOCK") == "0", "hardened ws1 must not seed mock events")
    ports = [s for s in f if s.startswith("port ")]
    check(ports and all(f[s].status == "INFO" for s in ports), f"every published port needs a reason: {ports}")
    check(f["dashboards-cookie-password"].status == "LIMIT", "Dashboards cookie password disclosed as LIMIT")
    for name in ("redis", "opensearch", "ws7-dashboard"):
        check(not svcs[name].get("ports"), f"{name} must publish nothing in hardened, got {svcs[name].get('ports')}")
    check(svcs["ws1-collectors"].get("ports") == ["127.0.0.1:5514:5514/udp"],
          f"ws1 must publish only loopback syslog UDP, got {svcs['ws1-collectors'].get('ports')}")
    os_env = svcs["opensearch"]["environment"]
    check(os_env.get("DISABLE_SECURITY_PLUGIN") == "false", "OpenSearch security plugin must be on")
    check(os_env.get("OPENSEARCH_INITIAL_ADMIN_PASSWORD") == env["OPENSEARCH_ADMIN_PASSWORD"], "admin password wiring")
    hc = " ".join(svcs["opensearch"]["healthcheck"]["test"])
    check("-K -" in hc and '"$OPENSEARCH_INITIAL_ADMIN_PASSWORD"' in hc and "admin:%s" in hc,
          "OpenSearch healthcheck must authenticate as admin")
    check("https://localhost:9200" in hc and "--cacert /usr/share/opensearch/config/fengarde-tls/ca.pem" in hc,
          "OpenSearch healthcheck must use HTTPS verified against FENGARDE's CA")
    check(os_env.get("DISABLE_INSTALL_DEMO_CONFIG") == "true", "the demo TLS installer must be off")
    check("plugins.security.ssl.http.enabled" not in os_env, "HTTP TLS is set in opensearch.hardened.yml, not env")
    certs = svcs.get("opensearch-certs") or {}
    check(certs.get("user") == "0:0" and certs.get("restart") == "no", "opensearch-certs: one-shot, root")
    check(svcs["opensearch"]["depends_on"]["opensearch-certs"]["condition"] == "service_completed_successfully",
          "OpenSearch must wait for its certificates")
    for name in ("ws3-indexer", "provision"):
        e = svcs[name]["environment"]
        check(e.get("OPENSEARCH_URL") == "https://opensearch:9200", f"{name} must reach OpenSearch over https")
        check(e.get("OPENSEARCH_CA_FILE") == "/fengarde/opensearch-ca/ca.pem", f"{name} must verify with the CA")
    de = svcs["dashboards"]["environment"]
    check(de.get("OPENSEARCH_HOSTS") == '["https://opensearch:9200"]' and de.get("OPENSEARCH_SSL_VERIFICATIONMODE")
          == "full" and de.get("OPENSEARCH_SSL_CERTIFICATEAUTHORITIES") == "/fengarde/opensearch-ca/ca.pem",
          "Dashboards must use https with full verification against the CA")
    for name in ("opensearch-tls-ca", "opensearch-tls", "opensearch-ca"):
        check(name in (cfg.get("volumes") or {}), f"volume {name} must be declared")
    check(" -u " not in hc, "the healthcheck password must not be on curl's command line")
    ws3 = svcs["ws3-indexer"]["environment"]
    check(ws3.get("OPENSEARCH_USERNAME") == "fengarde_indexer", "WS-3 must use its own OpenSearch user, not admin")
    check(ws3.get("OPENSEARCH_PASSWORD") == env["OPENSEARCH_INDEXER_PASSWORD"], "WS-3 OpenSearch password wiring")
    check(ws3.get("FENGARDE_ADMIN_PASSWORD") == env["FENGARDE_ADMIN_PASSWORD"], "first-admin password reaches WS-3")
    check(svcs["dashboards"]["environment"].get("OPENSEARCH_PASSWORD") == env["OPENSEARCH_DASHBOARDS_PASSWORD"],
          "Dashboards server password wiring")
    check(svcs["provision"]["environment"].get("OPENSEARCH_USERNAME") == "admin", "provisioning authenticates")
    check(svcs["ws7-dashboard"]["environment"].get("WS6_INVENTORY_KEY") == env["FENGARDE_API_KEY"],
          "console's server-side inventory key follows FENGARDE_API_KEY")


def test_fail_closed() -> None:
    full = secrets_env()
    for name in REQUIRED:
        env = {k: v for k, v in full.items() if k != name}
        try:
            yaml_cfg("hardened", env)
            FAILS.append(f"hardened profile rendered without {name}")
        except cos.RenderError as exc:
            check(name in str(exc), f"refusal for missing {name} must name it: {exc}")


def test_operator_binds() -> None:
    env = {**secrets_env(), "FENGARDE_SYSLOG_BIND": "0.0.0.0"}
    f = by_surface(cos.evaluate(yaml_cfg("hardened", env)))
    check(f["syslog-udp"].status == "OPEN", "syslog bound to 0.0.0.0 must be OPEN")
    check(f["published-on-all-interfaces"].status == "OPEN", "0.0.0.0 bind must show as all interfaces")
    env["FENGARDE_SYSLOG_BIND"] = "192.0.2.10"
    env["FENGARDE_TLS_BIND"] = "192.0.2.10"
    f = by_surface(cos.evaluate(yaml_cfg("hardened", env)))
    check(f["syslog-udp"].status == "ACCEPTED" and "192.0.2.10" in f["syslog-udp"].detail,
          "syslog on a chosen segment is ACCEPTED and named")
    check("caddy 192.0.2.10:443/tcp" in f["published-on-all-interfaces"].detail,
          "a LAN TLS bind must be listed as operator-chosen")
    env["GF_SECURITY_ADMIN_PASSWORD"] = "admin"
    f = by_surface(cos.evaluate(yaml_cfg("hardened", env)))
    check(f["grafana-default-credential"].status == "CLOSED" and "WILL REFUSE" in f["grafana-default-credential"].detail,
          "hardened Grafana with admin password must say it will refuse to start")


def test_docker_agrees() -> None:
    """Same findings from `docker compose config` and the built-in renderer. The fake secrets go
    in through the process environment (compose interpolates from it), so this test writes no
    credential-shaped file; the --env-file path is covered by test_hardened_env."""
    if not shutil.which("docker"):
        print("  (docker CLI absent: docker compose config cross-check skipped)")
        return
    clean = {k: v for k, v in os.environ.items() if k not in hardened_env.SECRETS
             and k not in ("FENGARDE_SYSLOG_BIND", "FENGARDE_TLS_BIND", "FENGARDE_PROFILE")}
    for profile, extra in (("demo", {}), ("hardened", secrets_env())):
        env = {**clean, **extra}
        try:
            d = cos.render(profile, env, observability=True, renderer="docker")
        except cos.RenderError as exc:
            print(f"  (docker compose config unavailable: {str(exc)[:120]}; cross-check skipped)")
            return
        y = cos.render(profile, env, observability=True, renderer="yaml")
        a = [(x.status, x.surface, x.detail) for x in cos.evaluate(d)]
        b = [(x.status, x.surface, x.detail) for x in cos.evaluate(y)]
        check(a == b, f"{profile}: docker and built-in renderers disagree: "
              f"{[(p, q) for p, q in zip(a, b) if p != q][:3]}")


def test_opensearch_entrypoint() -> None:
    text = (ROOT / "infra" / "opensearch" / "hardened-entrypoint.sh").read_text(encoding="utf-8")
    check("-env \"$1\"" in text and not re.search(r"hash\.sh\"?\s+-p\b", text),
          "hash.sh must read passwords from the environment (-env), never -p")
    users = text.split("internal_users.yml\" <<EOF", 1)[1].split("\nEOF", 1)[0]
    defined = set(re.findall(r"^([a-z_]+):$", users, flags=re.M)) - {"_meta"}
    check(defined == {"admin", "kibanaserver", "fengarde_indexer"}, f"internal users must be exactly three, got {defined}")
    for demo in ("readall", "logstash", "kibanaro", "snapshotrestore", "anomalyadmin"):
        check(f"\n{demo}:" not in users, f"demo user {demo} must not be created")
    check('allowed_actions: ["indices_all"]' in text and "all_access" not in text.split("roles.yml", 1)[1],
          "fengarde_indexer role must stay on its own indices")
    check(text.rstrip().endswith('exec "$HOME_DIR/opensearch-docker-entrypoint.sh" "$@"'),
          "script must hand over to the stock entrypoint")
    bash = shutil.which("bash")
    if bash:
        r = subprocess.run([bash, "-n", str(ROOT / "infra" / "opensearch" / "hardened-entrypoint.sh")],
                           capture_output=True, text=True)
        check(r.returncode == 0, f"hardened-entrypoint.sh syntax: {r.stderr}")


def test_provision_auth() -> None:
    code = [ln for ln in (ROOT / "infra" / "provision.sh").read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")]
    calls = [ln for ln in code if re.search(r"\bcurl\s+-", ln) or re.search(r"\bcurl\s+\$AUTH", ln)]
    check(calls and all("curl $AUTH" in ln for ln in calls), f"every curl call must carry $AUTH: {calls}")
    check(any("user = " in ln for ln in code), "credential must go through a curl config file")
    check(any("cacert = " in ln for ln in code), "the CA must go through the same curl config file (S3b d)")
    check(not any(re.search(r"\s-k\b|--insecure", ln) for ln in code), "provisioning must never skip verification")


def test_opensearch_tls() -> None:
    """S3b d: the certificate script and the OpenSearch config agree, and no key password is on a command line."""
    import yaml

    script = (ROOT / "infra" / "opensearch" / "hardened-certs.sh").read_text(encoding="utf-8")
    conf = yaml.safe_load(cos.OS_CONF.read_text(encoding="utf-8"))
    code = [ln for ln in script.splitlines() if not ln.lstrip().startswith("#")]
    check("umask 077" in script, "certificate script must create files private by default")
    check(not any(re.search(r"-(store|key)pass\s", ln) for ln in code),
          "keystore passwords must go through -storepass:file, never on a command line")
    check(not any("tls.pass" in ln and re.search(r"\b(echo|printf)\b", ln) and "cat" not in ln for ln in code)
          and not any(re.search(r"\bcat\b.*\.pass", ln) for ln in code), "the script must not print a password")
    for dn_var, key in (("NODE_DN", "plugins.security.nodes_dn"), ("ADMIN_DN", "plugins.security.authcz.admin_dn")):
        m = re.search(dn_var + r'="([^"]+)"', script)
        check(m and conf.get(key) == [m.group(1)], f"{key} must match {dn_var} in hardened-certs.sh")
    check("san=dns:opensearch" in script and "dns:localhost" in script,
          "node certificate must name opensearch (clients) and localhost (healthcheck)")
    check(conf.get("plugins.security.ssl.http.enabled") is True, "HTTP TLS on")
    for layer in ("http", "transport"):
        check(conf.get(f"plugins.security.ssl.{layer}.keystore_filepath") == "fengarde-tls/node.p12",
              f"{layer} keystore must be FENGARDE's node certificate")
        check(conf.get(f"plugins.security.ssl.{layer}.keystore_password") == "${FENGARDE_OS_TLS_PASSWORD}",
              f"{layer} keystore password must come from the environment, not the file")
    entry = (ROOT / "infra" / "opensearch" / "hardened-entrypoint.sh").read_text(encoding="utf-8")
    check("export FENGARDE_OS_TLS_PASSWORD" in entry and "refusing to start OpenSearch" in entry,
          "the entrypoint must export the keystore password and refuse to start without the TLS files")
    bash = shutil.which("bash")
    if bash:
        r = subprocess.run([bash, "-n", str(ROOT / "infra" / "opensearch" / "hardened-certs.sh")],
                           capture_output=True, text=True)
        check(r.returncode == 0, f"hardened-certs.sh syntax: {r.stderr}")


STUB_KEYTOOL = r"""#!/bin/bash
op=$1; shift
ks=; f=; o=
while [ $# -gt 0 ]; do
  case "$1" in -keystore) ks=$2; shift ;; -file) f=$2; shift ;; -outfile) o=$2; shift ;; esac
  shift
done
if [ "$op" = "${STUB_FAIL:-none}" ]; then echo "stub keytool: $op refused" >&2; exit 1; fi
case "$op" in
  -genkeypair|-importcert|-delete) echo "$op $RANDOM$RANDOM" >> "$ks" ;;
  -exportcert) echo "PEM $(head -1 "$ks")" > "$f" ;;
  -certreq) echo csr > "$f" ;;
  -gencert) echo "crt $RANDOM" > "$o" ;;
esac
"""


def test_certs_script_run() -> None:
    """Run hardened-certs.sh with a stub keytool: what lands where, errors shown, interrupted swap repaired."""
    bash = shutil.which("bash")
    if sys.platform == "win32" or not bash:
        print("  (skip) certificate script run: needs a POSIX bash (runs in CI)")
        return
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        stub = base / "keytool"
        stub.write_text(STUB_KEYTOOL, encoding="utf-8")
        stub.chmod(0o755)
        dirs = {k: base / k for k in ("ca", "tls", "pub")}
        for d in dirs.values():
            d.mkdir()
        env = dict(os.environ, CERTS_KEYTOOL=str(stub), CERTS_CA_DIR=str(dirs["ca"]), CERTS_TLS_DIR=str(dirs["tls"]),
                   CERTS_PUB_DIR=str(dirs["pub"]), CERTS_OS_UID=str(os.getuid()), CERTS_OS_GID=str(os.getgid()))
        script = str(ROOT / "infra" / "opensearch" / "hardened-certs.sh")

        def run(**extra: str) -> subprocess.CompletedProcess:
            dirs["tls"].chmod(0o700)  # the script leaves it 500; as root it could write anyway
            return subprocess.run([bash, script], env=dict(env, **extra), capture_output=True, text=True)

        def tls() -> dict[str, bytes]:
            return {f.name: f.read_bytes() for f in dirs["tls"].iterdir()}

        r = run()
        check(r.returncode == 0, f"certificate script run: {r.stderr}")
        check(sorted(f.name for f in dirs["pub"].iterdir()) == ["ca.pem"],
              f"the public volume must hold ca.pem only: {sorted(f.name for f in dirs['pub'].iterdir())}")
        check(sorted(f.name for f in dirs["ca"].iterdir()) == ["ca.p12", "ca.pass"], "the CA volume: key + pass")
        check(sorted(tls()) == sorted(["node.p12", "admin.p12", "truststore.p12", "tls.pass", "not_after", "ca.pem",
                                       "set.sha256"]), f"the TLS volume: {sorted(tls())}")
        first = tls()
        r = run()
        check(r.returncode == 0 and tls() == first, "a second run with a complete set changes nothing")
        (dirs["tls"] / "tls.pass").chmod(0o600)
        (dirs["tls"] / "tls.pass").write_text("left over from an interrupted swap", encoding="utf-8")
        r = run()
        now = tls()
        check(r.returncode == 0 and "re-issuing" in r.stdout and now["node.p12"] != first["node.p12"]
              and now["tls.pass"] != b"left over from an interrupted swap",
              f"a half-replaced set is re-issued: {r.stdout}")
        for d in (dirs["tls"], dirs["ca"]):
            d.chmod(0o700)
            for f in d.iterdir():
                f.chmod(0o600)
                f.unlink()
        r = run(STUB_FAIL="-gencert")
        check(r.returncode != 0 and "stub keytool: -gencert refused" in r.stderr,
              f"a keytool failure stops the script and shows keytool's message: {r.returncode} {r.stderr!r}")


def test_compose_unique_keys() -> None:
    """A repeated key in one mapping: compose refuses the file, PyYAML silently keeps the last one."""
    import yaml

    class Strict(yaml.SafeLoader):
        pass

    def mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
        seen: set = set()
        for k, _v in node.value:
            if k.tag == "tag:yaml.org,2002:merge":  # `<<: *anchor`: its keys may be overridden here
                continue
            key = loader.construct_object(k, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"repeated key {key!r}", k.start_mark)
            seen.add(key)
        return loader.construct_mapping(node, deep)

    def tagged(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node) -> object:
        """compose's own tags (!override, !reset): read the value under them."""
        if isinstance(node, yaml.MappingNode):
            return mapping(loader, node)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        return loader.construct_scalar(node)  # type: ignore[arg-type]

    Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    Strict.add_multi_constructor("!", tagged)
    files = sorted((ROOT / "infra").glob("docker-compose*.yml"))
    check(len(files) >= 3, "compose files found")
    for f in files:
        try:
            yaml.load(f.read_text(encoding="utf-8"), Loader=Strict)  # noqa: S506 - SafeLoader subclass
        except yaml.YAMLError as exc:
            check(False, f"{f.name}: {exc}")
    try:
        yaml.load("a:\n  depends_on: {x: 1}\n  depends_on: {y: 1}\n", Loader=Strict)  # noqa: S506
        check(False, "the strict loader must refuse a repeated key")
    except yaml.YAMLError:
        pass


def test_hardened_env() -> None:
    for name, (length, classes, _c) in hardened_env.SECRETS.items():
        v = hardened_env.make_secret(length, classes)
        check(len(v) == length and set(v) <= set(hardened_env.ALPHABET), f"{name}: length/charset")
        if classes:
            check(any(c.isupper() for c in v) and any(c.islower() for c in v) and any(c.isdigit() for c in v)
                  and any(c in "-_" for c in v), f"{name}: needs all four character classes")
    check(hardened_env.SECRETS["REDIS_PASSWORD"][0] >= 16,
          "Redis password must meet the prod gate (16+)")
    check(hardened_env.SECRETS["FENGARDE_API_KEY"][0] >= 24, "API key must meet the prod gate (24+)")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        check(hardened_env.main(["--write", str(path)]) == 0, "first write must succeed")
        first = path.read_text(encoding="utf-8")
        check(hardened_env.main(["--write", str(path)]) == 1, "second write must refuse")
        check(path.read_text(encoding="utf-8") == first, "refused write must leave the file unchanged")
        if os.name == "posix":
            check((path.stat().st_mode & 0o777) == 0o600, f"mode must be 600, got {oct(path.stat().st_mode & 0o777)}")
        env = cos.read_env_file(path)
        check(set(hardened_env.SECRETS) <= set(env), "env file must carry every secret")
        f = by_surface(cos.evaluate(cos.render("hardened", {}, observability=True, renderer="yaml", env_file=path)))
        check(not [s for s, x in f.items() if x.status == "OPEN"], "a generated env file must render with 0 OPEN")


def test_mutations() -> None:
    """Opening any one surface on the rendered hardened config must produce an OPEN line."""
    import copy

    base = yaml_cfg("hardened", secrets_env())

    def env_of(cfg: dict, svc: str) -> dict:
        return cfg["services"][svc]["environment"]

    cases = {
        "redis on all interfaces": (lambda c: c["services"]["redis"].__setitem__("ports", ["6379:6379"]),
                                    "published-on-all-interfaces"),
        "OpenSearch security off": (lambda c: env_of(c, "opensearch").__setitem__("DISABLE_SECURITY_PLUGIN", "true"),
                                    "opensearch-security"),
        "Dashboards security off": (lambda c: env_of(c, "dashboards").__setitem__(
            "DISABLE_SECURITY_DASHBOARDS_PLUGIN", "true"), "dashboards-security"),
        "no RBAC store": (lambda c: env_of(c, "ws3-indexer").__setitem__("FENGARDE_RBAC_DB", ""), "console-login"),
        "ws5 out of prod": (lambda c: env_of(c, "ws5-ai").__setitem__("FENGARDE_PROFILE", ""), "prod-gate"),
        "console published": (lambda c: c["services"]["ws7-dashboard"].__setitem__("ports", ["127.0.0.1:8080:80"]),
                              "tls-edge"),
        "cookie not Secure": (lambda c: env_of(c, "ws3-indexer").pop("FENGARDE_COOKIE_SECURE"), "session-cookie-secure"),
        "ingest dev loopback": (lambda c: env_of(c, "ws1-collectors").update(
            {"FENGARDE_INGEST_TOKEN": "", "FENGARDE_INGEST_DEV_LOOPBACK": "1"}), "http-ingest-auth"),
        "unknown service on loopback": (lambda c: c["services"].__setitem__(
            "mystery", {"ports": ["127.0.0.1:9999:9999"]}), "port mystery 127.0.0.1:9999/tcp"),
        # S3b d: OpenSearch TLS
        "OpenSearch HTTP plaintext": (lambda c: env_of(c, "opensearch").__setitem__(
            "plugins.security.ssl.http.enabled", "false"), "opensearch-http-tls"),
        "demo TLS installer back": (lambda c: env_of(c, "opensearch").__setitem__(
            "DISABLE_INSTALL_DEMO_CONFIG", "false"), "opensearch-transport-certs"),
        "certificate service gone": (lambda c: c["services"].pop("opensearch-certs"), "opensearch-transport-certs"),
        "WS-3 without the CA": (lambda c: env_of(c, "ws3-indexer").pop("OPENSEARCH_CA_FILE"), "opensearch-http-tls"),
        "provision over http": (lambda c: env_of(c, "provision").__setitem__(
            "OPENSEARCH_URL", "http://opensearch:9200"), "opensearch-http-tls"),
        "Dashboards skips verification": (lambda c: env_of(c, "dashboards").__setitem__(
            "OPENSEARCH_SSL_VERIFICATIONMODE", "none"), "opensearch-http-tls"),
        "node key mounted in WS-3": (lambda c: c["services"]["ws3-indexer"]["volumes"].append(
            "opensearch-tls:/tmp/tls:ro"), "opensearch-tls-keys"),
    }
    for label, (mutate, surface) in cases.items():
        cfg = copy.deepcopy(base)
        mutate(cfg)
        f = by_surface(cos.evaluate(cfg))
        check(surface in f and f[surface].status == "OPEN", f"mutation '{label}' must open {surface}")


def test_strict_exit_codes() -> None:
    """--strict through main(): demo exits 1, hardened 0, a missing secret 2 (env passed via os.environ)."""
    saved = dict(os.environ)
    try:
        for k in list(hardened_env.SECRETS) + ["FENGARDE_SYSLOG_BIND", "FENGARDE_TLS_BIND"]:
            os.environ.pop(k, None)
        check(cos.main(["--renderer", "yaml", "--strict"]) == 1, "demo --strict must exit 1")
        check(cos.main(["--renderer", "yaml", "--profile", "hardened"]) == 2, "hardened without secrets must exit 2")
        os.environ.update(secrets_env())
        check(cos.main(["--renderer", "yaml", "--profile", "hardened", "--strict", "--observability"]) == 0,
              "hardened with every secret must exit 0 under --strict")
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_wiring() -> None:
    check("infra/hardened.env" in (ROOT / ".gitignore").read_text(encoding="utf-8"), ".gitignore must cover infra/hardened.env")
    mk = (ROOT / "Makefile").read_text(encoding="utf-8")
    block = mk.split("\nup-hardened:", 1)[1].split("\n\n", 1)[0] if "\nup-hardened:" in mk else ""
    check("check_open_surfaces.py --profile hardened" in block and "--strict" in block,
          "make up-hardened must run the strict surface check first")
    check(block.find("--strict") < block.find(" up -d") if " up -d" in block else False,
          "the check must run before compose up")


if __name__ == "__main__":
    for fn in (test_interpolation, test_demo, test_hardened, test_fail_closed, test_operator_binds,
               test_mutations, test_strict_exit_codes, test_docker_agrees, test_opensearch_entrypoint,
               test_provision_auth, test_opensearch_tls, test_certs_script_run, test_compose_unique_keys,
               test_hardened_env, test_wiring):
        fn()
    if FAILS:
        print("[FAIL] hardened profile / open-surface check:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] hardened profile: demo lists 12 OPEN surfaces, hardened 0 OPEN with every change in place; "
          "missing secrets refuse to render; OpenSearch demo users replaced; provisioning authenticated; "
          "OpenSearch TLS with FENGARDE's own CA, verified by every client (16 mutations)")
