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
- S3b: Dashboards gets its session-cookie password from a mounted configuration (no plugin
  default), and a one-shot guard refuses to start on data volumes a demo run filled
  (infra/hardened-volume-guard.sh, exercised here on temp directories). Every demo start marks
  the shared state volume first (demo-profile-mark, declared in the base file so `make down`
  deletes it), so hardened -> demo -> hardened is refused; the guard's mounts, script and
  entrypoint are pinned, and every service with a named volume waits for it.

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
            "FENGARDE_INGEST_TOKEN", "OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD")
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
              "redis-auth", "inventory-api-auth", "api-key-pepper", "tls-edge", "syslog-udp",
              "grafana-default-credential", "published-on-all-interfaces", "session-cookie-secure", "console-mfa",
              "dashboards-cookie-password", "volumes-from-demo"):
        check(f[s].status == "CLOSED", f"hardened {s} should be CLOSED, got {f[s].status}: {f[s].detail}")
    for s in ("opensearch-transport-certs", "opensearch-http-plaintext"):
        check(f[s].status == "LIMIT", f"hardened must disclose {s} as LIMIT")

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
    # S3b c closed console-mfa (admins must enrol TOTP).
    check(limits == ["opensearch-http-plaintext", "opensearch-transport-certs"],
          f"hardened LIMIT lines must be exactly the two open follow-ups, got {limits}")
    dash = svcs["dashboards"]
    check(dash["environment"].get("FENGARDE_DASHBOARDS_COOKIE_PASSWORD") == env["OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD"],
          "Dashboards cookie password wiring")
    check(any(m["target"] == cos.DASHBOARDS_CONF and m["type"] == "bind" for m in cos._mounts(dash)),
          "Dashboards must mount the hardened opensearch_dashboards.yml")
    guard = svcs.get(cos.VOLUME_GUARD) or {}
    check(guard.get("image") == "busybox:1.36", "the volume guard reuses the stack's busybox image")
    check(guard.get("entrypoint") == ["sh", "/hardened-volume-guard.sh"], "the guard runs its own script")
    check(sorted(str(v) for v in guard.get("volumes") or []) == sorted(
        ["./hardened-volume-guard.sh:/hardened-volume-guard.sh:ro", "hardened-profile-state:/state"]
        + [f"{v}:/check/{v}:ro" for v in cos.DATA_VOLUMES]),
          f"guard mounts are pinned (script, /state, each data volume read-only at /check/<name>): {guard.get('volumes')}")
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
    check("curl -sf -K -" in hc and '"$OPENSEARCH_INITIAL_ADMIN_PASSWORD"' in hc and "admin:%s" in hc,
          "OpenSearch healthcheck must authenticate as admin")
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
        "ingest dev loopback": (lambda c: env_of(c, "ws1-collectors").update(
            {"FENGARDE_INGEST_TOKEN": "", "FENGARDE_INGEST_DEV_LOOPBACK": "1"}), "http-ingest-auth"),
        "unknown service on loopback": (lambda c: c["services"].__setitem__(
            "mystery", {"ports": ["127.0.0.1:9999:9999"]}), "port mystery 127.0.0.1:9999/tcp"),
        "Dashboards default cookie key": (lambda c: c["services"]["dashboards"].pop("volumes"),
                                          "dashboards-cookie-password"),
        "Dashboards short cookie key": (lambda c: env_of(c, "dashboards").__setitem__(
            "FENGARDE_DASHBOARDS_COOKIE_PASSWORD", "short"), "dashboards-cookie-password"),
        "no volume guard": (lambda c: c["services"].pop(cos.VOLUME_GUARD), "volumes-from-demo"),
        "sender list the renderer refuses": (lambda c: env_of(c, cos.SENDER_RENDERER).__setitem__(
            hardened_env.SENDERS_VAR, "=x"), "sender-tokens"),
        "OpenSearch starts before the guard": (lambda c: c["services"]["opensearch"]["depends_on"].pop(
            cos.VOLUME_GUARD), "volumes-from-demo"),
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
        "OpenSearch's guard wait optional": (lambda c: c["services"]["opensearch"]["depends_on"][
            cos.VOLUME_GUARD].__setitem__("required", False), "volumes-from-demo"),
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
                      ("ws3-indexer-data", "rbac.sqlite"), ("redis-data", "appendonlydir")):
        with tempfile.TemporaryDirectory() as t:
            chk, state = layout(Path(t), {vol: [name]})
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
               test_provision_auth, test_hardened_env, test_dashboards_conf, test_volume_guard, test_wiring):
        fn()
    if FAILS:
        print("[FAIL] hardened profile / open-surface check:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] hardened profile: demo lists 12 OPEN surfaces, hardened 0 OPEN with every change in place; "
          "missing secrets refuse to render; OpenSearch demo users replaced; provisioning authenticated; "
          "Dashboards cookie key from the env; volume guard refuses demo data and demo-marked volumes "
          f"({sum(MUTATIONS)} mutations)")
