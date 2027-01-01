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
- tools/hardened_env.py creates mode-600 files, never overwrites, and meets OpenSearch's rules;
- S3b d: OpenSearch HTTP and transport use FENGARDE's own certificates (hardened-certs.sh,
  opensearch.hardened.yml), every client verifies them against the CA, and the private keys stay
  in the two services that need them;
- the certificate script, run with a stub keytool: the public volume gets ca.pem and nothing else,
  keytool's errors are shown, and a half-replaced set of TLS files is re-issued (review of #262);
- S3b: Dashboards gets its session-cookie password from a mounted configuration (no plugin
  default), and a one-shot guard refuses to start on data volumes a demo run filled
  (infra/hardened-volume-guard.sh, exercised here on temp directories). Every demo start marks
  the shared state volume first (demo-profile-mark, declared in the base file so `make down`
  deletes it), so hardened -> demo -> hardened is refused; the guard's mounts, script and
  entrypoint are pinned, and every service with a named volume waits for it;
- ADR-012 S2: the sender-auth-integrity row reports, without printing the key, which fail-closed
  refusal a configuration triggers (no per-sender tokens; ws1 exits without a usable key; ws2 without
  the same key copies no sender id; both keyed), and the base file passes FENGARDE_SENDER_AUTH_KEY to
  ws1 and ws2 only;
- ADR-012 S2-M: the opt-in overlay infra/docker-compose.mtls.yml (make up-hardened MTLS=1) adds ws1's
  client-certificate listeners with no OPEN surface, refuses to render without its directory, reports a listener
  missing its certificate, key or CA (ws1 would exit) and certificate listeners without the key as OPEN, and every
  hardened make target (up, check, rotate) keeps the overlay when MTLS is set;
- no compose file repeats a key in one mapping (compose refuses it, PyYAML keeps the last one, so
  a silent git merge of two `depends_on:` blocks would pass every other check here).

The live boot of the hardened stack is NOT reproduced here (docs/guides/hardened-profile.md).

Run: python tools/test_check_open_surfaces.py
"""
from __future__ import annotations

import contextlib
import io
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
import md_tables  # noqa: E402
import hardened_env  # noqa: E402

FAILS: list[str] = []
REQUIRED = ("REDIS_PASSWORD", "FENGARDE_API_KEY", "FENGARDE_API_KEY_PEPPER", "OPENSEARCH_ADMIN_PASSWORD",
            "OPENSEARCH_DASHBOARDS_PASSWORD", "OPENSEARCH_INDEXER_PASSWORD", "FENGARDE_ADMIN_PASSWORD",
            "FENGARDE_INGEST_TOKEN", "OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD", "FENGARDE_SENDER_AUTH_KEY")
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
    for sec in ("3", "4", "6", "9", "12", "13"):
        check(f"security-md-{sec}" in f, f"SECURITY.md section {sec} must be listed")
    check(f["volumes-from-demo"].status == "INFO", "demo profile: the shared-volume note is INFO, not a finding")
    svcs = yaml_cfg("demo", {})["services"]
    mark = svcs.get(cos.DEMO_MARK) or {}
    check(mark.get("entrypoint") == cos.DEMO_MARK_ENTRYPOINT and mark.get("image") == "busybox:1.36",
          "every demo start writes the demo mark into the state volume")
    check(any(m["type"] == "volume" and m["source"] == cos.STATE_VOLUME and m["target"] == "/state"
              for m in cos._mounts(mark)), "the demo mark writes into hardened-profile-state")
    for name, s in sorted(svcs.items()):
        if name != cos.DEMO_MARK and any(m["type"] == "volume" for m in cos._mounts(s)):
            check(cos._waits_for(svcs, name, cos.DEMO_MARK), f"demo {name} must not start before the demo mark")
    import yaml
    base = yaml.load((ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8"), Loader=cos._Loader)
    check(cos.STATE_VOLUME in (base.get("volumes") or {}),
          "the state volume must be declared in the base file, so `make down` (down -v on it) deletes the marker")
    mk = (ROOT / "Makefile").read_text(encoding="utf-8")
    check("COMPOSE := docker compose -f infra/docker-compose.yml" in mk and "\ndown:\n\t$(COMPOSE) down -v" in mk,
          "make down is down -v on the base file (it must delete the state volume)")
    no_obs = by_surface(cos.evaluate(yaml_cfg("demo", {}, observability=False)))
    check(no_obs["grafana-default-credential"].status == "CLOSED", "no observability profile -> no Grafana surface")


def test_hardened() -> None:
    env = secrets_env()
    cfg = yaml_cfg("hardened", env)
    f = by_surface(cos.evaluate(cfg))
    opened = [s for s, x in f.items() if x.status == "OPEN"]
    check(not opened, f"hardened profile must have no OPEN surface, got {opened}")
    for s in ("opensearch-security", "dashboards-security", "console-login", "triage-api-auth", "prod-gate",
              "redis-auth", "redis-users", "inventory-api-auth", "inventory-user-scope", "api-key-pepper", "tls-edge",
              "syslog-udp", "grafana-default-credential", "published-on-all-interfaces", "session-cookie-secure", "console-mfa",
              "dashboards-cookie-password", "dashboards-password-option", "volumes-from-demo"):
        check(f[s].status == "CLOSED", f"hardened {s} should be CLOSED, got {f[s].status}: {f[s].detail}")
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
    limits = sorted(s for s, x in f.items() if x.status == "LIMIT")
    # S3b c closed console-mfa (admins must enrol TOTP); S3b d closed opensearch-http-plaintext and
    # opensearch-transport-certs (FENGARDE's own TLS).
    check(limits == [], f"hardened has no LIMIT line left, got {limits}")
    dash = svcs["dashboards"]
    check(dash["environment"].get("FENGARDE_DASHBOARDS_COOKIE_PASSWORD") == env["OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD"],
          "Dashboards cookie password wiring")
    check(any(m["target"] == cos.DASHBOARDS_CONF and m["type"] == "bind" for m in cos._mounts(dash)),
          "Dashboards must mount the hardened opensearch_dashboards.yml")
    guard = svcs.get(cos.VOLUME_GUARD) or {}
    check(guard.get("image") == "busybox:1.36", "the volume guard reuses the stack's busybox image")
    check(guard.get("entrypoint") == ["sh", "/hardened-volume-guard.sh"], "the guard runs its own script")
    check(sorted(str(v) for v in guard.get("volumes") or [] if not isinstance(v, dict)) == sorted(
        ["./hardened-volume-guard.sh:/hardened-volume-guard.sh:ro", "hardened-profile-state:/state"]
        + [f"{v}:/check/{v}:ro" for v in cos.DATA_VOLUMES]),
          f"guard mounts are pinned (script, /state, each data volume read-only at /check/<name>): {guard.get('volumes')}")
    check([v for v in guard.get("volumes") or [] if isinstance(v, dict)] == [
        {"type": "bind", "source": "./hardened-volume-guard.sh", "target": "/check/seal-copy", "read_only": True,
         "bind": {"create_host_path": False}}],
          f"and the sealer's second copy, a file that is always there without one: {guard.get('volumes')}")
    check(cos._guard_problems(guard) == [], f"guard wiring: {cos._guard_problems(guard)}")
    for name in ("redis", "opensearch", "ws3-indexer", "ws3-indexer-init", "ws6-inventory", "grafana",
                 "ws1-spool-init", "goatcounter"):
        check(cos._deps(svcs[name]).get(cos.VOLUME_GUARD) == "service_completed_successfully",
              f"{name} must wait for the volume guard to finish successfully")
    for name, s in sorted(svcs.items()):
        if name not in (cos.VOLUME_GUARD, cos.DEMO_MARK) and any(m["type"] == "volume" for m in cos._mounts(s)):
            check(cos._waits_for(svcs, name, cos.VOLUME_GUARD), f"hardened {name} holds a named volume: it must wait")
    check(svcs.get(cos.DEMO_MARK, {}).get("entrypoint") == ["true"], "the demo mark is a no-op in the hardened profile")
    check(cos._deps(svcs["grafana"]).get("prometheus"), "grafana keeps its base dependency on prometheus")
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
    check(ws3.get("FENGARDE_REQUIRE_ADMIN_MFA") == "true", "hardened ws3 must require TOTP for admins")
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


def test_name_only_environment() -> None:
    """A variable passed by name only (`- NAME`, or `NAME:`) takes the caller's value, in the built-in renderer as in
    `docker compose config`: WS-1's developer switch set in the shell must not read as a closed ingest."""
    switch, ws1 = "FENGARDE_INGEST_DEV_LOOPBACK", "ws1-collectors"
    forms = {"list": f"[{switch}]", "map": f"{{{switch}: }}", "override": f"!override [FENGARDE_PROFILE=prod, {switch}]"}
    clean = {k: v for k, v in os.environ.items() if k not in hardened_env.SECRETS
             and k not in ("FENGARDE_SYSLOG_BIND", "FENGARDE_TLS_BIND", "FENGARDE_PROFILE", switch)}
    renderers = ["yaml"] + (["docker"] if shutil.which("docker") else [])
    saved = cos.PROFILES["hardened"]
    with tempfile.TemporaryDirectory() as d:
        env_file = Path(d) / "switch.env"
        env_file.write_text(f"{switch}=1\n", encoding="utf-8")
        base = Path(d) / "base.yml"      # a value here is hidden by the name-only entry after it, also when unset
        base.write_text(f"services: {{{ws1}: {{environment: {{{switch}: '1'}}}}}}\n", encoding="utf-8")
        try:
            for form, text in forms.items():
                over = Path(d) / f"{form}.yml"
                over.write_text(f"services: {{{ws1}: {{environment: {text}}}}}\n", encoding="utf-8")
                cos.PROFILES["hardened"] = [*saved, str(base), str(over)]
                for where, shell, file, on in (("shell", {switch: "1"}, None, True), ("shell, 0", {switch: "0"}, None, True),
                                               ("env file", {}, env_file, True), ("nowhere", {}, None, False)):
                    for renderer in renderers:
                        env = {**clean, **secrets_env(), **shell}
                        try:
                            cfg = cos.render("hardened", env, renderer=renderer, env_file=file)
                        except cos.RenderError as exc:
                            if renderer == "yaml":
                                raise
                            print(f"  (docker compose config unavailable: {str(exc)[:120]}; cross-check skipped)")
                            renderers.remove("docker")
                            continue
                        got = by_surface(cos.evaluate(cfg))["http-ingest-auth"]
                        opened = got.status == "OPEN" and switch in got.detail
                        check(opened == on, f"{renderer}, {form} form, switch set in {where}: want "
                              f"{'OPEN' if on else 'not OPEN'}, got {got.status} ({got.detail})")
        finally:
            cos.PROFILES["hardened"] = saved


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
    check(hardened_env.SECRETS["FENGARDE_SENDER_AUTH_KEY"][0] >= cos.SENDER_AUTH_KEY_MIN,
          "the sender-auth key meets ws1/ws2's minimum (32+)")
    check(hardened_env.make_secret(*hardened_env.SECRETS["FENGARDE_SENDER_AUTH_KEY"][:2])[0] in hardened_env.FIRST,
          "the sender-auth key starts with a FIRST-class character (letter or digit)")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        if hardened_env.main(["--write", str(path)]) != 0:
            check(False, "first write must succeed (owner-only restriction refused?)")
            return
        first = path.read_text(encoding="utf-8")
        check(hardened_env.main(["--write", str(path)]) == 1, "second write must refuse")
        check(path.read_text(encoding="utf-8") == first, "refused write must leave the file unchanged")
        if os.name == "posix":
            check((path.stat().st_mode & 0o777) == 0o600, f"mode must be 600, got {oct(path.stat().st_mode & 0o777)}")
        env = cos.read_env_file(path)
        check(set(hardened_env.SECRETS) <= set(env), "env file must carry every secret")
        f = by_surface(cos.evaluate(cos.render("hardened", {}, observability=True, renderer="yaml", env_file=path)))
        check(not [s for s, x in f.items() if x.status == "OPEN"], "a generated env file must render with 0 OPEN")
        # Owner-only on both platforms (the Windows access list, the races and the failure paths):
        # tools/test_hardened_env.py, which also runs on windows-latest in CI.


def test_mutations() -> None:
    """Opening any one surface on the rendered hardened config must produce an OPEN line."""
    import copy

    base = yaml_cfg("hardened", secrets_env())

    def env_of(cfg: dict, svc: str) -> dict:
        return cfg["services"][svc]["environment"]

    cases = {
        "redis on all interfaces": (lambda c: c["services"]["redis"].__setitem__("ports", ["6379:6379"]),
                                    "published-on-all-interfaces"),
        "ws4 logs in as the operator": (lambda c: env_of(c, "ws4-detection").__setitem__("REDIS_USERNAME", "admin"),
                                        "redis-users"),
        "ws4 has no user of its own": (lambda c: env_of(c, "ws4-detection").__setitem__("REDIS_USERNAME", ""), "redis-users"),
        "ws4 has ws5's Redis password": (lambda c: env_of(c, "ws4-detection").__setitem__(
            "REDIS_PASSWORD", env_of(c, "ws5-ai")["REDIS_PASSWORD"]), "redis-users"),
        "two Redis users share a password": (lambda c: env_of(c, "redis").__setitem__(
            "REDIS_FEEDER_PASSWORD", env_of(c, "redis")["REDIS_HEALTH_PASSWORD"]), "redis-users"),
        "OpenSearch security off": (lambda c: env_of(c, "opensearch").__setitem__("DISABLE_SECURITY_PLUGIN", "true"),
                                    "opensearch-security"),
        "Dashboards security off": (lambda c: env_of(c, "dashboards").__setitem__(
            "DISABLE_SECURITY_DASHBOARDS_PLUGIN", "true"), "dashboards-security"),
        "no RBAC store": (lambda c: env_of(c, "ws3-indexer").__setitem__("FENGARDE_RBAC_DB", ""), "console-login"),
        "ws5 out of prod": (lambda c: env_of(c, "ws5-ai").__setitem__("FENGARDE_PROFILE", ""), "prod-gate"),
        "console published": (lambda c: c["services"]["ws7-dashboard"].__setitem__("ports", ["127.0.0.1:8080:80"]),
                              "tls-edge"),
        "cookie not Secure": (lambda c: env_of(c, "ws3-indexer").pop("FENGARDE_COOKIE_SECURE"), "session-cookie-secure"),
        "admin MFA not enforced": (lambda c: env_of(c, "ws3-indexer").pop("FENGARDE_REQUIRE_ADMIN_MFA"), "console-mfa"),
        "WS-6 does not ask WS-3": (lambda c: env_of(c, "ws6-inventory").pop("WS3_AUTH_URL"), "inventory-user-scope"),
        "ingest dev loopback": (lambda c: env_of(c, "ws1-collectors").update(
            {"FENGARDE_INGEST_TOKEN": "", "FENGARDE_INGEST_DEV_LOOPBACK": "1"}), "http-ingest-auth"),
        # the hardened profile is prod, where ws1 exits on any value of the switch, with a token too
        "ingest dev switch next to the token": (lambda c: env_of(c, "ws1-collectors").update(
            {"FENGARDE_INGEST_DEV_LOOPBACK": "0"}), "http-ingest-auth"),
        "ingest dev loopback outside prod": (lambda c: env_of(c, "ws1-collectors").update(
            {"FENGARDE_INGEST_TOKEN": "", "FENGARDE_INGEST_DEV_LOOPBACK": "1", "FENGARDE_PROFILE": "dev"}),
            "http-ingest-auth"),
        **{f"ingest dev loopback {v!r} outside prod": ((lambda v: lambda c: env_of(c, "ws1-collectors").update(
            {"FENGARDE_INGEST_TOKEN": "", "FENGARDE_INGEST_DEV_LOOPBACK": v, "FENGARDE_PROFILE": ""}))(v),
            "http-ingest-auth") for v in ("0", "on", "false", " ")},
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
        "Dashboards default cookie key": (lambda c: c["services"]["dashboards"].pop("volumes"),
                                          "dashboards-cookie-password"),
        "Dashboards short cookie key": (lambda c: env_of(c, "dashboards").__setitem__(
            "FENGARDE_DASHBOARDS_COOKIE_PASSWORD", "short"), "dashboards-cookie-password"),
        "Dashboards password looks like an option": (lambda c: env_of(c, "dashboards").__setitem__(
            "OPENSEARCH_PASSWORD", "-" + env_of(c, "dashboards")["OPENSEARCH_PASSWORD"]), "dashboards-password-option"),
        "no volume guard": (lambda c: c["services"].pop(cos.VOLUME_GUARD), "volumes-from-demo"),
        "sender list the renderer refuses": (lambda c: env_of(c, cos.SENDER_RENDERER).__setitem__(
            hardened_env.SENDERS_VAR, "=x"), "sender-tokens"),
        "OpenSearch starts before the guard": (lambda c: [c["services"][s]["depends_on"].pop(cos.VOLUME_GUARD)
                                                          for s in ("opensearch", "opensearch-certs")],
                                               "volumes-from-demo"),
        "guard does not check grafana-data": (lambda c: c["services"][cos.VOLUME_GUARD].__setitem__(
            "volumes", [v for v in c["services"][cos.VOLUME_GUARD]["volumes"] if "grafana-data" not in str(v)]),
            "volumes-from-demo"),
        "guard mounts os-data at another path": (lambda c: swap_guard_mount(
            c, "os-data:/check/os-data:ro", "os-data:/check/os-data2:ro"), "volumes-from-demo"),
        "guard mounts redis-data read-write": (lambda c: swap_guard_mount(
            c, "redis-data:/check/redis-data:ro", "redis-data:/check/redis-data"), "volumes-from-demo"),
        "guard runs another script": (lambda c: swap_guard_mount(
            c, "./hardened-volume-guard.sh:/hardened-volume-guard.sh:ro",
            "./opensearch/hardened-entrypoint.sh:/hardened-volume-guard.sh:ro"), "volumes-from-demo"),
        "guard entrypoint does nothing": (lambda c: c["services"][cos.VOLUME_GUARD].__setitem__(
            "entrypoint", ["sh", "-c", "exit 0 # hardened-volume-guard.sh"]), "volumes-from-demo"),
        "guard without its state volume": (lambda c: swap_guard_mount(
            c, "hardened-profile-state:/state", "hardened-profile-state:/state:ro"), "volumes-from-demo"),
        "goatcounter starts before the guard": (lambda c: c["services"]["goatcounter"].pop("depends_on"),
                                                "volumes-from-demo"),
        "OpenSearch's guard wait optional": (lambda c: [c["services"][s]["depends_on"][cos.VOLUME_GUARD].__setitem__(
            "required", False) for s in ("opensearch", "opensearch-certs")], "volumes-from-demo"),
        "demo mark runs in hardened": (lambda c: c["services"][cos.DEMO_MARK].__setitem__(
            "entrypoint", cos.DEMO_MARK_ENTRYPOINT), "volumes-from-demo"),
        "adopt flag left in the env file": (lambda c: env_of(c, cos.VOLUME_GUARD).__setitem__(
            "FENGARDE_ADOPT_VOLUMES", "hardened"), "volumes-from-demo"),
    }

    def swap_guard_mount(c: dict, old: str, new: str) -> None:
        vols = c["services"][cos.VOLUME_GUARD]["volumes"]
        check(old in vols, f"mutation setup: {old} not in the guard's volumes")
        vols[vols.index(old)] = new
    for label, (mutate, surface) in cases.items():
        cfg = copy.deepcopy(base)
        mutate(cfg)
        f = by_surface(cos.evaluate(cfg))
        check(surface in f and f[surface].status == "OPEN", f"mutation '{label}' must open {surface}")
    demo = yaml_cfg("demo", {})
    demo_cases = {
        "demo without its mark": lambda c: c["services"].pop(cos.DEMO_MARK),
        "demo redis starts before the mark": lambda c: c["services"]["redis"].pop("depends_on"),
        "demo redis's mark wait optional": lambda c: c["services"]["redis"]["depends_on"][
            cos.DEMO_MARK].__setitem__("required", False),
        "demo mark writes nothing": lambda c: c["services"][cos.DEMO_MARK].__setitem__("entrypoint", ["true"]),
    }
    for label, mutate in demo_cases.items():
        cfg = copy.deepcopy(demo)
        mutate(cfg)
        f = by_surface(cos.evaluate(cfg))
        check(f["volumes-from-demo"].status == "OPEN", f"mutation '{label}' must open volumes-from-demo")
    MUTATIONS.append(len(cases) + len(demo_cases))


MUTATIONS: list[int] = []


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


def test_dashboards_conf() -> None:
    import yaml

    path = ROOT / "infra" / "opensearch" / "opensearch_dashboards.hardened.yml"
    text = path.read_text(encoding="utf-8")
    conf = yaml.safe_load(text)
    check(cos.COOKIE_LINE in text, "the Dashboards config must read the cookie password from the environment")
    check(conf.get("opensearch_security.cookie.password") == "${FENGARDE_DASHBOARDS_COOKIE_PASSWORD}",
          "cookie password is an env reference, never a literal")
    check(conf.get("opensearch_security.cookie.secure") is False,
          "Dashboards is plain HTTP on loopback: a Secure cookie would break login")
    check("opensearch.password" not in conf and "opensearch.username" not in conf,
          "no credential in the mounted file (the image default has kibanaserver/kibanaserver)")
    check(hardened_env.SECRETS["OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD"][0] >= cos.COOKIE_MIN,
          "generated cookie password must meet the plugin's 32-character minimum")
    # the checker parses the mounted file: a commented-out line or a later duplicate key is OPEN
    base = yaml_cfg("hardened", secrets_env())
    bad = {"commented out": text.replace(cos.COOKIE_LINE, "# " + cos.COOKIE_LINE),
           "later duplicate key": text + f'\n{cos.COOKIE_KEY}: "security_cookie_default_password"\n'}
    with tempfile.TemporaryDirectory() as tmp:
        for label, body in bad.items():
            alt = Path(tmp) / "dash.yml"
            alt.write_text(body, encoding="utf-8")
            import copy
            cfg = copy.deepcopy(base)
            cfg["services"]["dashboards"]["volumes"] = [f"{alt}:{cos.DASHBOARDS_CONF}:ro"]
            f = by_surface(cos.evaluate(cfg))
            check(f["dashboards-cookie-password"].status == "OPEN", f"cookie key {label} must be OPEN")


def test_volume_guard() -> None:
    """infra/hardened-volume-guard.sh on temp directories standing in for the mounted volumes."""
    sh = shutil.which("sh")
    if not sh:
        print("  (skip) test_volume_guard: no sh on PATH")
        return
    script = ROOT / "infra" / "hardened-volume-guard.sh"

    def run(check_dir: Path, state: Path, adopt: str = "") -> subprocess.CompletedProcess:
        env = {**os.environ, "GUARD_CHECK_DIR": str(check_dir), "GUARD_STATE_DIR": str(state),
               "FENGARDE_ADOPT_VOLUMES": adopt}
        return subprocess.run([sh, str(script)], env=env, capture_output=True, text=True, timeout=30)

    def layout(tmp: Path, files: dict[str, list[str]]) -> tuple[Path, Path]:
        chk, state = tmp / "check", tmp / "state"
        state.mkdir()
        for vol in cos.DATA_VOLUMES:
            (chk / vol).mkdir(parents=True)
        for vol, names in files.items():
            for n in names:
                (chk / vol / n).write_text("x", encoding="utf-8")
        return chk, state

    def snapshot(chk: Path) -> list[str]:
        return sorted(str(p.relative_to(chk)) for p in chk.rglob("*"))

    marker = "fengarde-profile"
    demo = {"os-data": ["nodes", "batch_metrics_enabled.conf"], "redis-data": ["dump.rdb"],
            "ws3-indexer-data": ["audit.jsonl"], "inventory-data": ["inventory.db"]}
    with tempfile.TemporaryDirectory() as t:
        chk, state = layout(Path(t), {})
        r = run(chk, state)
        check(r.returncode == 0, f"fresh volumes must pass: {r.stderr}")
        check((state / marker).read_text(encoding="utf-8").strip() == "hardened", "fresh volumes get the marker")
        check(snapshot(chk) == sorted(cos.DATA_VOLUMES), "the guard must write nothing into data volumes")
    with tempfile.TemporaryDirectory() as t:
        chk, state = layout(Path(t), demo)
        before = snapshot(chk)
        r = run(chk, state)
        check(r.returncode == 1, "volumes with demo data must be refused")
        check("refusing to start" in r.stderr and "os-data/nodes" in r.stderr and "redis-data/dump.rdb" in r.stderr,
              f"the refusal must name the data it found: {r.stderr}")
        check(not (state / marker).exists(), "a refusal must not write the marker")
        check(snapshot(chk) == before, "a refusal must leave the volumes untouched")
        r = run(chk, state, adopt="yes")
        check(r.returncode == 1, "only FENGARDE_ADOPT_VOLUMES=hardened adopts")
        r = run(chk, state, adopt="hardened")
        check(r.returncode == 0 and (state / marker).exists(), "explicit adoption writes the marker")
        r = run(chk, state)
        check(r.returncode == 0, "marked volumes pass on the next start")
    for vol, name in (("grafana-data", "grafana.db"), ("inventory-data", "inventory.db"),
                      ("ws3-indexer-data", "rbac.sqlite"), ("redis-data", "appendonlydir"), ("seal-copy", "copy.mark")):
        with tempfile.TemporaryDirectory() as t:
            chk, state = layout(Path(t), {})
            (chk / vol).mkdir(exist_ok=True)
            (chk / vol / name).write_text("x", encoding="utf-8")
            r = run(chk, state)
            check(r.returncode == 1, f"{vol}/{name} alone must be refused")
    with tempfile.TemporaryDirectory() as t:
        chk, state = layout(Path(t), {"os-data": ["batch_metrics_enabled.conf"]})
        check(run(chk, state).returncode == 0, "image files copied into a new volume are not data")
    with tempfile.TemporaryDirectory() as t:
        chk, state = layout(Path(t), demo)
        (state / marker).write_text("other\n", encoding="utf-8")
        check(run(chk, state).returncode == 1, "a marker other than 'hardened' does not approve")
        check(run(chk, state, adopt="hardened").returncode == 1, "an unknown marker is not adopted")
    for content in ("", "other\n"):
        with tempfile.TemporaryDirectory() as t:
            chk, state = layout(Path(t), {})
            (state / marker).write_text(content, encoding="utf-8")
            r = run(chk, state, adopt="hardened")
            check(r.returncode == 1 and "unknown profile marker" in r.stderr,
                  f"a marker that is neither 'hardened' nor 'demo' ({content!r}) is refused, even with adoption")
    # hardened -> demo -> hardened: the demo start runs the base file's own mark command first.
    mark_cmd = yaml_cfg("demo", {})["services"][cos.DEMO_MARK]["entrypoint"]
    for data in ({}, demo):
        with tempfile.TemporaryDirectory() as t:
            chk, state = layout(Path(t), {})
            check(run(chk, state).returncode == 0, "first hardened start on fresh volumes passes")
            demo_run = subprocess.run([sh, mark_cmd[1], mark_cmd[2].replace("/state", state.as_posix())],
                                      capture_output=True, text=True, timeout=30)
            check(demo_run.returncode == 0, f"the demo mark command runs: {demo_run.stderr}")
            for vol, names in data.items():
                for n in names:
                    (chk / vol / n).write_text("x", encoding="utf-8")
            r = run(chk, state)
            check(r.returncode == 1 and "demo profile" in r.stderr,
                  f"hardened start after a demo start must be refused ({'with' if data else 'no'} demo data): {r.stderr}")
            check(run(chk, state, adopt="hardened").returncode == 1,
                  "FENGARDE_ADOPT_VOLUMES does not adopt volumes the demo marked")
            check((state / marker).read_text(encoding="utf-8").strip() == "demo", "a refusal keeps the demo mark")


def test_sender_auth_integrity() -> None:
    key = "Test-only-sender-auth-key-0123456789abcdef"
    for profile, env in (("demo", {}), ("hardened", secrets_env())):
        cfg = yaml_cfg(profile, env)
        holders = sorted(n for n, s in cfg["services"].items() if "FENGARDE_SENDER_AUTH_KEY" in cos._env_map(s.get("environment")))
        check(holders == ["ws1-collectors", "ws2-normalization"],
              f"{profile}: only ws1 and ws2 receive FENGARDE_SENDER_AUTH_KEY, got {holders}")
        f = by_surface(cos.evaluate(cfg))
        # demo has no per-sender tokens; hardened mounts #279's rendered tokens file and signs with the env file's key
        want = "no per-sender ingest tokens" if profile == "demo" else "ws1 signs each sender id"
        check(f["sender-auth-integrity"].status == "CLOSED" and want in f["sender-auth-integrity"].detail,
              f"{profile}: sender-auth-integrity CLOSED with '{want}', got {f['sender-auth-integrity']}")
    hk = cos._env(yaml_cfg("hardened", secrets_env()), "ws2-normalization")
    check(hk.get("FENGARDE_PROFILE") == "prod" and hk.get("FENGARDE_SENDER_AUTH_KEY") == secrets_env()["FENGARDE_SENDER_AUTH_KEY"],
          f"hardened ws2 keeps the prod gate and gets the key from the env file, got {sorted(hk)}")
    # each of ws1 and ws2 requires the key itself (`:?`): one alone would still stop the render, so check both
    text = (ROOT / "infra" / "docker-compose.hardened.yml").read_text(encoding="utf-8")
    blocks = dict(re.findall(r"(?m)^  ([a-z0-9-]+):\n((?:(?: {4}.*)?\n)*)", text))
    requiring = sorted(n for n, b in blocks.items() if "${FENGARDE_SENDER_AUTH_KEY:?" in b)
    check(requiring == ["ws1-collectors", "ws2-normalization"],
          f"hardened: ws1 and ws2 each require FENGARDE_SENDER_AUTH_KEY (:?), got {requiring}")
    # the hardened profile sets #279's tokens file for ws1; an operator override that drops the key from ws2 (D1) or
    # empties it in ws1 opens the row
    hcfg = yaml_cfg("hardened", secrets_env())
    check(bool(cos._env(hcfg, "ws1-collectors").get("FENGARDE_INGEST_SENDER_TOKENS_FILE")),
          "hardened ws1 reads the per-sender tokens file (#279)")
    for svc, want in (("ws2-normalization", "WILL COPY NO sender id"), ("ws1-collectors", "WILL EXIT")):
        ocfg = yaml_cfg("hardened", secrets_env())
        ocfg["services"][svc]["environment"] = {**cos._env(ocfg, svc), "FENGARDE_SENDER_AUTH_KEY": ""}
        r = by_surface(cos.evaluate(ocfg))["sender-auth-integrity"]
        check(r.status == "OPEN" and want in r.detail,
              f"hardened tokens with {svc}'s key emptied by an override: OPEN '{want}', got {r}")

    def row(ws1_env: dict, ws2_env: dict) -> cos.Finding:
        cfg = yaml_cfg("demo", {})
        for svc, extra in (("ws1-collectors", ws1_env), ("ws2-normalization", ws2_env)):
            cfg["services"][svc]["environment"] = {**cos._env(cfg, svc), **extra}
        return by_surface(cos.evaluate(cfg))["sender-auth-integrity"]

    tokens = {"FENGARDE_INGEST_SENDER_TOKENS_FILE": "/run/secrets/sender-tokens"}
    cases: tuple[tuple[str, dict[str, str], dict[str, str], str], ...] = (
        ("tokens, no key", {**tokens}, {}, "WILL EXIT"),
        ("tokens, key under 32 characters", {**tokens, "FENGARDE_SENDER_AUTH_KEY": "k" * 31},
         {"FENGARDE_SENDER_AUTH_KEY": "k" * 31}, "WILL EXIT"),
        ("tokens, key with fewer than 8 distinct characters", {**tokens, "FENGARDE_SENDER_AUTH_KEY": "abcdefg" * 6},
         {"FENGARDE_SENDER_AUTH_KEY": "abcdefg" * 6}, "WILL EXIT"),
        ("tokens, ws1 key emptied by an operator override", {**tokens, "FENGARDE_SENDER_AUTH_KEY": ""},
         {"FENGARDE_SENDER_AUTH_KEY": key}, "WILL EXIT"),
        ("tokens, ws2 without the key", {**tokens, "FENGARDE_SENDER_AUTH_KEY": key}, {}, "WILL COPY NO sender id"),
        ("tokens, ws2 with another key", {**tokens, "FENGARDE_SENDER_AUTH_KEY": key},
         {"FENGARDE_SENDER_AUTH_KEY": key[::-1]}, "WILL COPY NO sender id"),
        ("tokens, both keyed", {**tokens, "FENGARDE_SENDER_AUTH_KEY": key}, {"FENGARDE_SENDER_AUTH_KEY": key},
         "ws1 signs each sender id and ws2 checks it"),
    )
    for label, e1, e2, want in cases:
        r = row(e1, e2)
        status = "OPEN" if want.startswith("WILL ") else "CLOSED"
        check(r.status == status and want in r.detail,
              f"sender-auth-integrity ({label}): want {status} '{want}', got {r}")
        check(key not in r.detail and key[::-1] not in r.detail and "k" * 31 not in r.detail
              and "abcdefg" * 6 not in r.detail,
              f"sender-auth-integrity ({label}) never prints the key")


def test_client_cert_ingest() -> None:
    """ADR-012 S2-M: the opt-in overlay infra/docker-compose.mtls.yml (make up-hardened MTLS=1)."""
    env = {**secrets_env(), "FENGARDE_MTLS_DIR": "/srv/fengarde/mtls"}
    cfg = cos.render("hardened", env, observability=True, renderer="yaml", mtls=True)
    f = by_surface(cos.evaluate(cfg))
    opened = [s for s, x in f.items() if x.status == "OPEN"]
    check(not opened, f"hardened + mtls overlay must have no OPEN surface, got {opened}")
    r = f.get("client-cert-ingest")
    check(r is not None and r.status == "CLOSED" and "HTTPS ingest with a client certificate" in r.detail
          and "syslog over TLS" in r.detail and "no CRL" in r.detail,
          f"mtls overlay: client-cert-ingest CLOSED with both listeners and the no-CRL note, got {r}")
    r = f["sender-auth-integrity"]
    check(r.status == "CLOSED" and "HTTPS ingest with a client certificate" in r.detail
          and "per-sender ingest tokens" in r.detail and "ws1 signs each sender id" in r.detail,
          f"mtls overlay: sender-auth-integrity names the certificate listeners too, got {r}")
    ws1 = cfg["services"]["ws1-collectors"]
    pubs = sorted(cos._where(p) for p in cos._ports(ws1))
    check("127.0.0.1:8555/tcp" in pubs and "127.0.0.1:6514/tcp" in pubs and "127.0.0.1:5514/udp" in pubs,
          f"mtls overlay: 8555 and 6514 on loopback by default, next to the hardened syslog UDP port, got {pubs}")
    mounts = [m for m in cos._mounts(ws1) if m["target"] == "/run/fengarde/mtls"]
    check(len(mounts) == 1 and mounts[0]["ro"], f"mtls overlay: the certificate directory is mounted read-only, {mounts}")
    e1 = cos._env(cfg, "ws1-collectors")
    check(e1.get("INGEST_MTLS_HOST") == "0.0.0.0" and e1.get("SYSLOG_TLS_PORT") == "6514"
          and e1.get("INGEST_MTLS_CLIENT_CA_FILE", "").startswith("/run/fengarde/mtls/")
          and not e1.get("INGEST_MTLS_CRL_FILE"), f"mtls overlay: ws1 settings, got {sorted(e1)}")
    # fail closed: the overlay without its directory does not render
    try:
        cos.render("hardened", secrets_env(), observability=True, renderer="yaml", mtls=True)
        check(False, "mtls overlay without FENGARDE_MTLS_DIR must refuse to render")
    except cos.RenderError:
        pass
    # with a CRL the note goes away; an operator bind is reported as such
    crl = cos.render("hardened", {**env, "FENGARDE_MTLS_CRL_FILE": "/run/fengarde/mtls/crl.pem",
                                  "FENGARDE_MTLS_BIND": "10.0.5.2"}, observability=True, renderer="yaml", mtls=True)
    fc = by_surface(cos.evaluate(crl))
    check(fc["client-cert-ingest"].status == "CLOSED" and "no CRL" not in fc["client-cert-ingest"].detail
          and cos._env(crl, "ws1-collectors").get("SYSLOG_TLS_CRL_FILE") == "/run/fengarde/mtls/crl.pem",
          f"mtls overlay with a CRL: no note, both listeners read it, got {fc['client-cert-ingest']}")
    check(fc["port ws1-collectors 10.0.5.2:8555/tcp"].status == "INFO"
          and "operator-chosen" in fc["port ws1-collectors 10.0.5.2:8555/tcp"].detail,
          "mtls overlay with FENGARDE_MTLS_BIND: reported as an operator-chosen address")
    # an override that drops a companion setting: ws1 would exit -> OPEN, so --strict stops first
    for drop in ("INGEST_MTLS_CLIENT_CA_FILE", "SYSLOG_TLS_KEY_FILE"):
        ocfg = cos.render("hardened", env, observability=True, renderer="yaml", mtls=True)
        ocfg["services"]["ws1-collectors"]["environment"] = {**cos._env(ocfg, "ws1-collectors"), drop: ""}
        r = by_surface(cos.evaluate(ocfg))["client-cert-ingest"]
        check(r.status == "OPEN" and "WILL EXIT" in r.detail and drop in r.detail,
              f"mtls overlay without {drop}: OPEN WILL EXIT, got {r}")
    # only a port set (no files): ws1 switches the listener on and exits -> the check must say so (review of #322)
    ocfg = cos.render("hardened", env, observability=True, renderer="yaml", mtls=False)
    ocfg["services"]["ws1-collectors"]["environment"] = {**cos._env(ocfg, "ws1-collectors"), "SYSLOG_TLS_PORT": "6514"}
    r = by_surface(cos.evaluate(ocfg))["client-cert-ingest"]
    check(r.status == "OPEN" and "WILL EXIT" in r.detail and "SYSLOG_TLS_CERT_FILE" in r.detail,
          f"only SYSLOG_TLS_PORT set: OPEN WILL EXIT (ws1 switches the listener on), got {r}")
    # certificate listeners alone (no tokens file) still need the key in ws1 and the same one in ws2
    for svc, want in (("ws1-collectors", "WILL EXIT"), ("ws2-normalization", "WILL COPY NO sender id")):
        ocfg = cos.render("hardened", env, observability=True, renderer="yaml", mtls=True)
        e = {k: v for k, v in cos._env(ocfg, "ws1-collectors").items() if k != "FENGARDE_INGEST_SENDER_TOKENS_FILE"}
        ocfg["services"]["ws1-collectors"]["environment"] = e
        ocfg["services"][svc]["environment"] = {**cos._env(ocfg, svc), "FENGARDE_SENDER_AUTH_KEY": ""}
        r = by_surface(cos.evaluate(ocfg))["sender-auth-integrity"]
        check(r.status == "OPEN" and want in r.detail and "per-sender ingest tokens" not in r.detail,
              f"certificate listeners only, {svc} key emptied: OPEN '{want}', got {r}")
    # off by default: demo and plain hardened report the listener as not configured
    for profile, penv in (("demo", {}), ("hardened", secrets_env())):
        r = by_surface(cos.evaluate(yaml_cfg(profile, penv)))["client-cert-ingest"]
        check(r.status == "INFO" and "no client-certificate listener" in r.detail, f"{profile}: off, got {r}")
    # wiring: MTLS=1 adds the overlay to every hardened compose call and --mtls to the check and the rotation
    mk = (ROOT / "Makefile").read_text(encoding="utf-8")
    check("$(if $(MTLS),-f infra/docker-compose.mtls.yml)" in mk.split("HARDENED_COMPOSE :=", 1)[1].split("\n", 1)[0],
          "Makefile: HARDENED_COMPOSE adds the mtls overlay when MTLS is set")
    for target, needle in (("up-hardened", "check_open_surfaces.py"), ("rotate-hardened", "rotate_hardened.py"),
                           ("check-surfaces", "--profile hardened")):
        block = mk.split(f"\n{target}:", 1)[1].split("\n\n", 1)[0]
        line = next((ln for ln in block.splitlines() if needle in ln), "")
        check("$(if $(MTLS),--mtls)" in line, f"Makefile {target}: passes --mtls when MTLS is set")
    import rotate_hardened  # noqa: PLC0415
    rot = rotate_hardened.Rotation(Path("x.env"), None, mtls=True).compose
    plain = rotate_hardened.Rotation(Path("x.env"), None).compose
    check(any(a.endswith("docker-compose.mtls.yml") for a in rot) and not any(a.endswith("docker-compose.mtls.yml") for a in plain),
          "rotate_hardened --mtls keeps the overlay on restart (else ws1 would lose its certificate listeners)")


def test_seal_copy_overlay() -> None:
    """infra/docker-compose.seal-copy.yml (ADR-013 Amendment 4) on each profile: the second copy is mounted into
    ws10-sealer only (and read-only into the volume guard), no missing directory is created, and nothing starts
    without the variable."""
    overlay = ROOT / "infra" / "docker-compose.seal-copy.yml"
    for name, files, env in (("demo", cos.PROFILES["demo"], {}), ("hardened", cos.PROFILES["hardened"], secrets_env()),
                             ("homelab", ["docker-compose.yml", "docker-compose.homelab.yml"], {})):
        paths = [ROOT / "infra" / f for f in files] + [overlay]
        try:
            cos.render_yaml(paths, env, set())
            check(False, f"seal-copy on {name}: no SEAL_COPY_HOST_DIR must be refused")
        except cos.RenderError as exc:
            check("SEAL_COPY_HOST_DIR" in str(exc), f"seal-copy on {name}: the message names the variable: {exc}")
        cfg = cos.render_yaml(paths, {**env, "SEAL_COPY_HOST_DIR": "/mnt/other/seal-copy"}, set())
        ws10 = cfg["services"]["ws10-sealer"]
        check(ws10["environment"].get("SEAL_COPY_DIR") == "/var/lib/fengarde/seal-copy"
              and ws10["environment"].get("SEAL_STORE_DIR") == "/var/lib/fengarde/seal", f"seal-copy on {name}: the setting")
        # Docker does not start a container that asks for more than the host's hard limit, so the overlay asks for no more
        # than the base file, and one variable sets both
        limits = {n: [int(v) for v in cos.render_yaml(f, {**env, "SEAL_COPY_HOST_DIR": "/mnt/x", **more}, set())
                      ["services"]["ws10-sealer"]["ulimits"]["nofile"].values()]
                  for n, f, more in (("base", paths[:-1], {}), ("copy", paths, {}), ("raised", paths, {"SEAL_NOFILE": "32768"}))}
        check(limits == {"base": [16384] * 2, "copy": [16384] * 2, "raised": [32768] * 2},
              f"seal-copy on {name}: open files: {limits}")
        holders = {s: v for s, svc in cfg["services"].items() for v in svc.get("volumes") or []
                   if "/mnt/other/seal-copy" in str(v)}
        check(set(holders) == ({"ws10-sealer", cos.VOLUME_GUARD} if name == "hardened" else {"ws10-sealer"}),
              f"seal-copy on {name}: who mounts it: {sorted(holders)}")
        check(all(isinstance(v, dict) and v["bind"] == {"create_host_path": False} for v in holders.values()),
              f"seal-copy on {name}: a directory that is missing is not created: {holders}")
        check(any("seal-log:/var/lib/fengarde/seal" == v for v in ws10["volumes"]), f"seal-copy on {name}: the store stays")
    # its drive is not mounted: `make up-hardened` says so before Docker does, because the volume guard needs the directory
    hardened = [ROOT / "infra" / f for f in cos.PROFILES["hardened"]]
    with tempfile.TemporaryDirectory() as tmp:
        place = Path(tmp).resolve() / "seal-copy"
        env_file = Path(tmp) / "hardened.env"
        env_file.write_text("".join(f"{k}={v}\n" for k, v in {**secrets_env(), "SEAL_COPY_HOST_DIR": str(place)}.items()),
                            encoding="utf-8")
        argv = ["--profile", "hardened", "--renderer", "yaml", "--env-file", str(env_file)]
        # SEAL_COPY=1 forgotten: the sealer would refuse to start while everything else runs and Redis fills up
        place.mkdir()
        said = io.StringIO()
        with contextlib.redirect_stderr(said), contextlib.redirect_stdout(io.StringIO()):
            code = cos.main(argv)
        check(code == 2 and "make up-hardened SEAL_COPY=1" in said.getvalue(), f"SEAL_COPY=1 forgotten: {code} {said.getvalue()}")
        place.rmdir()
        for there in (False, True):
            if there:
                place.mkdir()
            found = cos.missing_binds(cos.render_yaml(hardened, {**secrets_env(), "SEAL_COPY_HOST_DIR": str(place)}, set()))
            check(found == ([] if there else [f"{place} (mounted into {cos.VOLUME_GUARD})"]), f"missing_binds: {found}")
            said = io.StringIO()
            with contextlib.redirect_stderr(said), contextlib.redirect_stdout(io.StringIO()):
                code = cos.main([*argv, "--seal-copy"])
            check(code == (0 if there else 2) and ("Is its drive mounted" in said.getvalue()) != there,
                  f"up-hardened's check: {code} {said.getvalue()}")
    check(cos.missing_binds(cos.render_yaml(hardened, secrets_env(), set())) == [], "missing_binds: nothing without a second copy")
    mk = (ROOT / "Makefile").read_text(encoding="utf-8")
    check("$(if $(SEAL_COPY),-f infra/docker-compose.seal-copy.yml)" in mk.split("HARDENED_COMPOSE :=", 1)[1].split("\n", 1)[0]
          and all("$(if $(SEAL_COPY),--seal-copy)" in mk.split(f"\n{target}:", 1)[1].split("\n\n", 1)[0]
                  for target in ("up-hardened", "rotate-hardened", "check-surfaces")),
          "Makefile: SEAL_COPY=1 adds the overlay, and the check before a start and the rotation know it")
    import rotate_hardened  # noqa: PLC0415
    for on in (True, False):
        files = rotate_hardened.Rotation(Path("x.env"), None, seal_copy=on).compose
        check(any(a.endswith(overlay.name) for a in files) == on, "rotate_hardened --seal-copy keeps the overlay on restart")


def test_wiring() -> None:
    check("infra/hardened.env" in (ROOT / ".gitignore").read_text(encoding="utf-8"), ".gitignore must cover infra/hardened.env")
    mk = (ROOT / "Makefile").read_text(encoding="utf-8")
    block = mk.split("\nup-hardened:", 1)[1].split("\n\n", 1)[0] if "\nup-hardened:" in mk else ""
    check("check_open_surfaces.py --profile hardened" in block and "--strict" in block,
          "make up-hardened must run the strict surface check first")
    check(block.find("--strict") < block.find(" up -d") if " up -d" in block else False,
          "the check must run before compose up")


_DURATION = re.compile(r"(?:\d*\.?\d+(?:ns|us|µs|ms|h|m|s))+")
_UNITS = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}


def _seconds(value: object) -> float:
    """Compose duration ("180s", "3m", "1m30s", "500ms") in seconds; 0 when absent or not a whole
    duration string (so "180" or "3 minutes" never pass by accident)."""
    text = str(value or "")
    if not _DURATION.fullmatch(text):
        return 0.0
    return sum(float(num) * _UNITS[unit] for num, unit in re.findall(r"(\d*\.?\d+)(ns|us|µs|ms|h|m|s)", text))


def test_opensearch_start_period() -> None:
    """A slow OpenSearch boot must not abort `up`: the effective (merged) healthcheck start period is at
    least 180 s in the demo profile (live run 2026-12-08: a 172 s JVM boot aborted `up` with "dependency
    failed to start" when it had none) and at least 300 s in the hardened profile, whose first boot also
    initialises the security index (its own override, not the demo value it would otherwise inherit)."""
    check(_seconds("1m30s") == 90 and _seconds("500ms") == 0.5 and _seconds(None) == 0
          and _seconds("180") == 0 and _seconds("3 minutes") == 0 and _seconds("1.5m") == 90, "_seconds parser")
    for profile, env, want in (("demo", {}, 180), ("hardened", secrets_env(), 300)):
        hc = yaml_cfg(profile, env)["services"]["opensearch"].get("healthcheck") or {}
        check(_seconds(hc.get("start_period")) >= want,
              f"{profile}: effective opensearch healthcheck start_period {hc.get('start_period')!r} < {want}s")


def test_dev_switch_any_value() -> None:
    """ws1 reads FENGARDE_INGEST_DEV_LOOPBACK with bool(os.getenv(...)): 0 turns it on too, only empty is off."""
    for value, want in (("1", "OPEN"), ("0", "OPEN"), ("false", "OPEN"), (" ", "OPEN"), ("", "INFO")):
        cfg = yaml_cfg("demo", {})
        cfg["services"]["ws1-collectors"]["environment"] = {
            **cos._env(cfg, "ws1-collectors"), "FENGARDE_INGEST_TOKEN": "", "FENGARDE_INGEST_DEV_LOOPBACK": value}
        got = by_surface(cos.evaluate(cfg))["http-ingest-auth"].status
        check(got == want, f"FENGARDE_INGEST_DEV_LOOPBACK={value!r}: {got}, want {want}")


# Row hardened-profile-surfaces: which findings of the check each row of the table in docs/guides/hardened-profile.md is
# about. A finding that no row takes, or a row that no finding backs, turns this red: add the row or the finding here.
TABLE = {
    "Published ports": {"published-on-all-interfaces", "port"},
    "OpenSearch security plugin": {"opensearch-security"},
    "OpenSearch TLS (HTTP and transport)": {"opensearch-transport-certs", "opensearch-http-tls", "opensearch-tls-keys"},
    "OpenSearch Dashboards": {"dashboards-security", "dashboards-cookie-password", "dashboards-password-option"},
    "Volumes a demo run filled": {"volumes-from-demo"},
    "Grafana (observability profile)": {"grafana-default-credential"},
    "Console login (C1)": {"console-login", "console-mfa", "session-cookie-secure"},
    "Prod start-up gate": {"prod-gate"},
    "Redis `AUTH`": {"redis-auth", "redis-users"},
    "HTTP ingest (WS-1)": {"http-ingest-auth"},
    "Sender ids on the bus (ADR-012 S2)": {"sender-auth-integrity", "sender-tokens"},
    "Client-certificate ingest (ADR-012 S2-M)": {"client-cert-ingest"},
    "Inventory API (WS-6)": {"inventory-api-auth", "inventory-user-scope"},
    "Rule files are executed": {"security-md-3"},
    "Demo credentials": {"security-md-4"},
    "Syslog UDP (unauthenticated)": {"syslog-udp"},
    "LLM triage prompt injection": {"security-md-6"},
    "Triage API (WS-3)": {"triage-api-auth"},
    "Ingest spool in cleartext": {"spool-cleartext"},
    "Webhooks": {"security-md-9"},
    "API key pepper": {"api-key-pepper"},
    "TLS": {"tls-edge"},
    "`/metrics` endpoints": {"metrics-endpoints"},
    "Modbus change ticket": {"security-md-12"},
    "Reconstructed lineage state (WS-4)": {"security-md-13"},
}


def table_gaps(page: str, security: str) -> list[str]:
    """Where the table of hardened-profile.md disagrees with the check's own findings, the files and SECURITY.md."""
    header = ["§", "Surface", "Demo profile", "Hardened profile"]
    rows = {r[1]: r for r in next(t.rows for t in md_tables.tables(page) if t.header == header)}
    if rows.keys() != TABLE.keys():
        return [f"rows and TABLE differ: {sorted(rows.keys() ^ TABLE.keys())}"]
    demo, hard = yaml_cfg("demo", {}), yaml_cfg("hardened", secrets_env())
    spooling = yaml_cfg("hardened", secrets_env())  # the spool finding exists only while a spool is on
    spooling["services"]["ws1-collectors"]["environment"] = {
        **cos._env(spooling, "ws1-collectors"), "SYSLOG_SPOOL_PATH": "/x"}
    found: dict[str, dict[str, cos.Finding]] = {}
    for name, cfg in (("spooling", spooling), ("demo", demo), ("hardened", hard)):
        for f in cos.evaluate(cfg):
            found.setdefault("port" if f.surface.startswith("port ") else f.surface, {})[name] = f
    gaps = [f"no row for the finding {s}" for s in sorted(found.keys() - set().union(*TABLE.values()))]
    gaps += [f"no finding for {s}" for s in sorted(set().union(*TABLE.values()) - found.keys())]
    sections = set()
    for surface, (sec, _, _, after) in rows.items():
        nums = set(sec.split(", "))
        sections |= nums
        mine = [found[s] for s in TABLE[surface] if s in found]
        if not {f.section for by in mine for f in by.values()} <= nums:
            gaps.append(f"{surface}: § {sec}, the check says {sorted({f.section for by in mine for f in by.values()})}")
        # a row may say "unchanged" or "off" exactly when the check closes nothing for it; the credentials row states a habit
        closes = any(by["hardened"].status == "CLOSED" for by in mine if "hardened" in by)
        if surface != "Demo credentials" and closes == bool(re.match(r"(unchanged|off)\b", after)):
            gaps.append(f"{surface}: the check says the hardened profile {'closes' if closes else 'does not close'} it: {after!r}")
    numbered = re.findall(r"(?m)^### (\d+)\.", security.split("\n## Threat boundary\n")[1].split("\n## ")[0])
    if sections != set(numbered):
        gaps.append(f"SECURITY.md has the sections {numbered}, the table {sorted(sections)}")

    ports = rows["Published ports"][3]
    want = {f"{p['host_ip']}:{p['published']}" for s in hard["services"].values() for p in cos._ports(s)}
    if set(re.findall(r"`(127\.0\.0\.1:\d+)`", ports)) != want:
        gaps.append(f"published ports: the files say {sorted(want)}, the table {ports!r}")
    prod = {n for n in hard["services"] if cos._env(hard, n).get("FENGARDE_PROFILE") == "prod"}
    words = "zero one two three four five six seven eight nine ten eleven twelve".split()
    if prod != set(cos.GATED) or f"on all {words[len(cos.GATED)]} gated services" not in rows["Prod start-up gate"][3]:
        gaps.append(f"gated services: {len(cos.GATED)} in the check, {len(prod)} under prod, the table says "
                    f"{rows['Prod start-up gate'][3]!r}")
    certs = (ROOT / "infra" / "opensearch" / "hardened-certs.sh").read_text(encoding="utf-8")
    days = [re.search(rf"(?m)^{v}=(\d+)$", certs)[1] for v in ("LEAF_DAYS", "RENEW_DAYS")]  # type: ignore[index]
    if "last {} days and are re-issued on a start within {} days of".format(*days) \
            not in rows["OpenSearch TLS (HTTP and transport)"][3]:
        gaps.append(f"certificate lifetime: the script says {days}")
    must_enrol = cos._env(hard, "ws3-indexer").get("FENGARDE_REQUIRE_ADMIN_MFA") == "true"
    if must_enrol != ("TOTP is required for admins (`FENGARDE_REQUIRE_ADMIN_MFA`)" in rows["Console login (C1)"][3]):
        gaps.append(f"TOTP: required is {must_enrol} in the files")
    for surface, name in (("OpenSearch Dashboards", "OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD"),
                          ("Sender ids on the bus (ADR-012 S2)", "FENGARDE_SENDER_AUTH_KEY")):
        length = hardened_env.SECRETS[name][0]
        if f"`{name}`" not in rows[surface][3] or re.findall(r"(\d+) random characters", rows[surface][3]) != [str(length)]:
            gaps.append(f"{surface}: {name} has {length} characters")
    roles = (ROOT / "infra" / "opensearch" / "hardened-entrypoint.sh").read_text(encoding="utf-8")
    patterns = re.findall(r'"([^"]+)"', re.search(r"index_patterns: \[(.*)\]", roles)[1])  # type: ignore[index]
    if f"read/write on {', '.join(f'`{p}`' for p in patterns)} only" not in rows["OpenSearch security plugin"][3]:
        gaps.append(f"WS-3's index patterns: the script says {patterns}")
    return gaps


def test_table_of_surfaces() -> None:
    page = (ROOT / "docs" / "guides" / "hardened-profile.md").read_text(encoding="utf-8")
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    check(table_gaps(page, security) == [], f"docs/guides/hardened-profile.md: {table_gaps(page, security)}")
    for old, new in (("all nine gated", "all eight gated"), ("last 825 days", "last 365 days"), ("`seal-*` only;", "only;"),
                     ("TOTP is required for admins", "TOTP is optional for admins"),
                     ("(48 random characters from", "(32 random characters from"),
                     ("48 random characters, letter", "64 random characters, letter"),
                     ("| 7 | Triage API", "| 6 | Triage API"), ("Prometheus `127.0.0.1:9090`", "Prometheus"),
                     ("| off | required, one user and password per service", "| off | unchanged, one user and password per service"),
                     ("| Webhooks | none configured | unchanged", "| Webhooks | none configured | closed")):
        check(old in page and len(table_gaps(page.replace(old, new), security)) >= 1, f"control: {old!r} -> {new!r} not noticed")
    check(table_gaps(page, security.replace("\n## Out of scope", "\n### 14. New\n\n## Out of scope")) != [],
          "control: a new section of SECURITY.md is not noticed")


if __name__ == "__main__":
    for fn in (test_opensearch_start_period, test_interpolation, test_demo, test_hardened, test_fail_closed,
               test_operator_binds,
               test_mutations, test_strict_exit_codes, test_docker_agrees, test_name_only_environment,
               test_opensearch_entrypoint,
               test_provision_auth, test_opensearch_tls, test_certs_script_run, test_compose_unique_keys,
               test_hardened_env, test_dashboards_conf, test_volume_guard, test_sender_auth_integrity, test_seal_copy_overlay,
               test_wiring, test_client_cert_ingest, test_table_of_surfaces, test_dev_switch_any_value):
        fn()
    if FAILS:
        print("[FAIL] hardened profile / open-surface check:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] hardened profile: demo lists 12 OPEN surfaces, hardened 0 OPEN with every change in place; "
          "missing secrets refuse to render; OpenSearch demo users replaced; provisioning authenticated; "
          "OpenSearch TLS with FENGARDE's own CA, verified by every client; Dashboards cookie key from the env; "
          f"volume guard refuses demo data and demo-marked volumes ({sum(MUTATIONS)} mutations)")
