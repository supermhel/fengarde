"""List the open surfaces of a FENGARDE install before it starts (roadmap S3).

    python tools/check_open_surfaces.py                       # demo profile (the base compose file)
    python tools/check_open_surfaces.py --profile hardened --env-file infra/hardened.env
    python tools/check_open_surfaces.py --profile hardened --env-file infra/hardened.env --strict

It renders the compose stack exactly as `docker compose up` would see it (same files, same
environment) and walks every surface SECURITY.md names. Each line says one of:

  OPEN      reachable without a credential, or a known default credential is in place
  CLOSED    the surface is shut, or needs a credential the operator chose
  ACCEPTED  open on purpose and documented (an operator bind choice, or open by design)
  LIMIT     a known gap that configuration cannot close today; read it before going live
  INFO      operator configuration outside the compose files; see the SECURITY.md section

Rendering uses `docker compose config --format json` when the docker CLI is present (no
container is started), else a built-in renderer that models what these files use: list/map
`environment` merged by key (a name without a value takes the caller's value), `!override`,
`!reset`, and `${VAR}`, `${VAR:-default}`, `${VAR:?error}` interpolation. A missing required secret in the hardened profile is a render
error (exit 2), the same refusal compose gives.

This reads configuration, not a running stack: it says what a fresh install of these files
exposes, not what is listening right now. It reads the repository's own compose files only, not
an override file an operator adds with another `-f`.

Exit codes: 0 rendered (and, with --strict, nothing OPEN); 1 --strict and at least one OPEN;
2 the stack could not be rendered (missing required variable, bad file, docker error).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hardened_env  # noqa: E402  (the per-sender token rules, shared with the renderer)
import redis_rights  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "infra"
PROFILES = {
    "demo": ["docker-compose.yml"],
    "hardened": ["docker-compose.yml", "docker-compose.tls.yml", "docker-compose.hardened.yml"],
}
# ADR-012 S2-M: opt-in overlay (make up-hardened MTLS=1): ws1's client-certificate listeners.
MTLS_OVERLAY = "docker-compose.mtls.yml"
# ADR-013 Amendment 4: opt-in overlay (make up-hardened SEAL_COPY=1): the sealer's second copy, in SEAL_COPY_HOST_DIR.
SEAL_COPY_OVERLAY = "docker-compose.seal-copy.yml"
# per listener: its label, the settings that turn it on (any one), the ones it then needs, its CRL setting
# (label, required files, CRL setting, every setting that switches the listener on: ws1's MTLS_SWITCH_ENV /
# SYSLOG_TLS_SWITCH_ENV, so the check and ws1 agree on when a listener is on and must have its files)
CERT_LISTENERS = (
    ("HTTPS ingest with a client certificate", ("INGEST_MTLS_CERT_FILE", "INGEST_MTLS_KEY_FILE",
                                               "INGEST_MTLS_CLIENT_CA_FILE"), "INGEST_MTLS_CRL_FILE",
     ("INGEST_MTLS_HOST", "INGEST_MTLS_PORT", "INGEST_MTLS_MAX_CONN_PER_PEER")),
    ("syslog over TLS", ("SYSLOG_TLS_CERT_FILE", "SYSLOG_TLS_KEY_FILE", "SYSLOG_TLS_CLIENT_CA_FILE"),
     "SYSLOG_TLS_CRL_FILE", ("SYSLOG_TLS_HOST", "SYSLOG_TLS_PORT", "SYSLOG_TLS_MAX_CONN_PER_PEER")),
)


def _cert_listener_on(env: dict, names, crl, extra) -> bool:
    return any(env.get(n, "").strip() for n in (*names, crl, *extra))
ALL_IFACES = (None, "", "0.0.0.0", "::", "[::]")
LOOPBACK = ("127.0.0.1", "::1", "[::1]", "localhost")
GATED = ("ws1-collectors", "ws2-normalization", "ws3-indexer", "ws4-detection",
         "ws5-ai", "ws6-inventory", "ws8-correlation", "ws9-resolver", "ws10-sealer")
GRAFANA_GUARD = "refusing to start Grafana"
# S3b d: FENGARDE's own OpenSearch TLS (infra/opensearch/hardened-certs.sh, opensearch.hardened.yml).
OS_CONF = INFRA / "opensearch" / "opensearch.hardened.yml"
OS_CONF_TARGET = "/usr/share/opensearch/config/opensearch.yml"
OS_CERTS_SERVICE = "opensearch-certs"
# volume -> the only services allowed to mount it (the CA key, then the node and admin keys)
OS_KEY_VOLUMES = {"opensearch-tls-ca": {"opensearch-certs"}, "opensearch-tls": {"opensearch-certs", "opensearch"}}
OS_CA_VOLUME = "opensearch-ca"
# S3b (a): the mounted Dashboards configuration and the line in it that reads the cookie password.
DASHBOARDS_CONF = "/usr/share/opensearch-dashboards/config/opensearch_dashboards.yml"
COOKIE_KEY = "opensearch_security.cookie.password"
COOKIE_REF = "${FENGARDE_DASHBOARDS_COOKIE_PASSWORD}"
COOKIE_LINE = f'{COOKIE_KEY}: "{COOKIE_REF}"'
COOKIE_MIN = 32  # the security plugin refuses a shorter cookie password
# ADR-012 S2: ws1 signs meta.sender_auth with this key and ws2 copies a sender id only with a valid signature
# (services/shared/sender_auth.py, which treats a key under 32 characters as no key).
SENDER_AUTH_KEY = "FENGARDE_SENDER_AUTH_KEY"
SENDER_AUTH_KEY_MIN = 32
SENDER_AUTH_KEY_MIN_DISTINCT = 8  # shared/sender_auth.py MIN_KEY_DISTINCT
# S3b (b): named volumes that hold data, and the one-shot guard that must approve them first.
VOLUME_GUARD = "hardened-volume-guard"
GUARD_SCRIPT = "hardened-volume-guard.sh"
GUARD_ENTRYPOINT = ["sh", "/hardened-volume-guard.sh"]
DATA_VOLUMES = ("os-data", "redis-data", "ws3-indexer-data", "inventory-data", "grafana-data",
                "seal-log", "seal-key")
# The shared state volume and the base file's one-shot that marks it "demo" on every demo start.
STATE_VOLUME = "hardened-profile-state"
DEMO_MARK = "demo-profile-mark"
DEMO_MARK_ENTRYPOINT = ["sh", "-c", "echo demo > /state/fengarde-profile"]
SENDER_RENDERER = "ingest-sender-tokens"
# Why each known service may publish a port, and which surface row decides whether it is safe.
# A published port of a service not listed here is OPEN: nobody recorded a reason for it.
PORT_REASONS = {
    "caddy": "TLS edge (console login and ingest token behind it; see tls-edge)",
    "redis": "bus (see redis-auth)",
    "opensearch": "search store (see opensearch-security)",
    "dashboards": "OpenSearch Dashboards (see dashboards-security)",
    "ws1-collectors": ("ingest: syslog UDP (see syslog-udp), syslog TCP unauthenticated, HTTP (see http-ingest-auth), "
                       "client-certificate HTTPS and syslog over TLS (see client-cert-ingest)"),
    "ws6-inventory": "inventory API (see inventory-api-auth, inventory-user-scope)",
    "ws7-dashboard": "console over plain HTTP (see console-login, tls-edge)",
    "prometheus": "metrics UI, unauthenticated by design (see metrics-endpoints)",
    "grafana": "Grafana (see grafana-default-credential)",
    "goatcounter": "visit counter, own login created at first run",
}


class RenderError(Exception):
    pass


@dataclass
class Finding:
    status: str
    surface: str
    section: str
    detail: str


# ---------------------------------------------------------------- rendering

class _Tag:
    def __init__(self, kind: str, value: object) -> None:
        self.kind, self.value = kind, value


class _Loader(yaml.SafeLoader):
    pass


def _tag_constructor(kind: str):
    def construct(loader: yaml.SafeLoader, node: yaml.Node) -> _Tag:
        if isinstance(node, yaml.SequenceNode):
            return _Tag(kind, loader.construct_sequence(node, deep=True))
        if isinstance(node, yaml.MappingNode):
            return _Tag(kind, loader.construct_mapping(node, deep=True))
        assert isinstance(node, yaml.ScalarNode)
        return _Tag(kind, loader.construct_scalar(node))
    return construct


_Loader.add_constructor("!override", _tag_constructor("override"))
_Loader.add_constructor("!reset", _tag_constructor("reset"))


def interpolate(text: str, env: dict[str, str]) -> str:
    """Compose-style interpolation: $$ -> $, ${VAR}, ${VAR:-d}, ${VAR-d}, ${VAR:?e}, ${VAR?e}, ${VAR:+a}, ${VAR+a}, nested."""
    out: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c != "$":
            out.append(c)
            i += 1
            continue
        if text.startswith("$$", i):
            out.append("$")
            i += 2
            continue
        if text.startswith("${", i):
            depth, j = 1, i + 2
            while j < len(text) and depth:
                if text.startswith("${", j):
                    depth, j = depth + 1, j + 2
                    continue
                if text[j] == "}":
                    depth -= 1
                j += 1
            if depth:
                raise RenderError(f"unclosed ${{ in {text!r}")
            out.append(_expand(text[i + 2:j - 1], env))
            i = j
            continue
        m = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)", text[i:])
        if m:
            out.append(env.get(m.group(1), ""))
            i += len(m.group(0))
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _expand(body: str, env: dict[str, str]) -> str:
    m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)(?:(:?)([-?+])(.*))?$", body, flags=re.S)
    if not m:
        raise RenderError(f"bad variable expression ${{{body}}}")
    name, colon, op, rest = m.groups()
    value = env.get(name)
    missing = value is None or (colon == ":" and value == "")
    if op is None:
        return value or ""
    if op == "-":
        return interpolate(rest, env) if missing else value  # type: ignore[return-value]
    if op == "+":
        return "" if missing else interpolate(rest, env)  # type: ignore[return-value]
    if missing:
        raise RenderError(f"required variable {name} is missing: {interpolate(rest, env) or 'no message'}")
    return value  # type: ignore[return-value]


def _interp_tree(node: object, env: dict[str, str]) -> object:
    if isinstance(node, _Tag):
        return _Tag(node.kind, _interp_tree(node.value, env))
    if isinstance(node, dict):
        return {k: _interp_tree(v, env) for k, v in node.items()}
    if isinstance(node, list):
        return [_interp_tree(v, env) for v in node]
    if isinstance(node, str):
        return interpolate(node, env)
    return node


def _env_map(value: object) -> dict[str, str]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return {str(k): "" if v is None else str(v) for k, v in value.items()}
    out = {}
    for item in value if isinstance(value, list) else []:
        key, _, val = str(item).partition("=")
        out[key] = val
    return out


def _pass_through(node: object, env: dict[str, str]) -> object:
    """Compose's pass-through in one `environment`: `- NAME` or `NAME:` without a value takes NAME from the caller's
    environment ("" when it is unset there; a container then has no NAME, which every check here reads the same)."""
    if isinstance(node, _Tag):
        return _Tag(node.kind, _pass_through(node.value, env))
    if isinstance(node, dict):
        return {k: env.get(str(k), "") if v is None else v for k, v in node.items()}
    if isinstance(node, list):
        return [i if "=" in str(i) else f"{i}={env.get(str(i), '')}" for i in node]
    return node


def _service_env(node: object, env: dict[str, str]) -> object:
    """One service with its `environment` passed through; before the merge, as an unset name still hides the base's."""
    if isinstance(node, _Tag):
        return _Tag(node.kind, _service_env(node.value, env))
    if isinstance(node, dict) and "environment" in node:
        return {**node, "environment": _pass_through(node["environment"], env)}
    return node


def _deps_map(value: object) -> dict[str, dict]:
    """depends_on as {service: {condition: ...}}: compose accepts a list or a map."""
    if isinstance(value, dict):
        return {str(k): dict(v) if isinstance(v, dict) else {"condition": "service_started"}
                for k, v in value.items()}
    if isinstance(value, list):
        return {str(k): {"condition": "service_started"} for k in value}
    return {}


def _untag(node: object) -> object:
    if isinstance(node, _Tag):
        return None if node.kind == "reset" else _untag(node.value)
    if isinstance(node, dict):
        return {k: _untag(v) for k, v in node.items() if not (isinstance(v, _Tag) and v.kind == "reset")}
    if isinstance(node, list):
        return [_untag(v) for v in node]
    return node


def _merge(base: object, over: object, key: str = "") -> object:
    if isinstance(over, _Tag):
        return None if over.kind == "reset" else _untag(over.value)
    if key == "environment":
        merged = _env_map(base)
        merged.update(_env_map(_untag(over)))
        return merged
    if key == "depends_on":
        deps = _deps_map(base)
        deps.update(_deps_map(_untag(over)))
        return deps
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            out[k] = _merge(out.get(k), v, k) if k in out else _untag(v)
            if out[k] is None and isinstance(v, _Tag) and v.kind == "reset":
                del out[k]
        return out
    if isinstance(base, list) and isinstance(over, list) and key not in ("entrypoint", "command", "test"):
        items = list(base)
        for item in over:
            item = _untag(item)
            if item not in items:
                items.append(item)
        return items
    return _untag(over)


def render_yaml(files: list[Path], env: dict[str, str], profiles: set[str]) -> dict:
    merged: dict = {}
    for path in files:
        try:
            doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise RenderError(f"{path.name}: {exc}") from exc
        doc = _interp_tree(doc, env)
        if isinstance(doc, dict) and isinstance(doc.get("services"), dict):
            doc["services"] = {n: _service_env(s, env) for n, s in doc["services"].items()}
        merged = _merge(merged, doc) if merged else _untag(doc)  # type: ignore[assignment]
    services = {}
    for name, svc in (merged.get("services") or {}).items():
        svc = svc or {}
        svc_profiles = set(svc.get("profiles") or [])
        if svc_profiles and not svc_profiles & profiles:
            continue
        if "environment" in svc:
            svc["environment"] = _env_map(svc["environment"])
        services[name] = svc
    merged["services"] = services
    return merged


def render_docker(files: list[Path], env: dict[str, str], profiles: set[str],
                  env_file: Path | None) -> dict:
    cmd = ["docker", "compose"]
    for f in files:
        cmd += ["-f", str(f)]
    for p in sorted(profiles):
        cmd += ["--profile", p]
    if env_file:
        cmd += ["--env-file", str(env_file)]
    cmd += ["config", "--format", "json"]
    try:
        r = subprocess.run(cmd, cwd=INFRA, capture_output=True, text=True, timeout=120, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RenderError(f"docker compose config failed: {exc}") from exc
    if r.returncode != 0:
        raise RenderError(f"docker compose config refused: {r.stderr.strip()[:800]}")
    return json.loads(r.stdout)


def read_env_file(path: Path) -> dict[str, str]:
    out = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        out[key.strip()] = val
    return out


def render(profile: str, env: dict[str, str], *, observability: bool = False,
           renderer: str = "auto", env_file: Path | None = None, mtls: bool = False, seal_copy: bool = False) -> dict:
    files = [INFRA / f for f in PROFILES[profile] + [MTLS_OVERLAY] * mtls + [SEAL_COPY_OVERLAY] * seal_copy]
    profiles = {"observability"} if observability else set()
    # compose: variables from the process environment win over the --env-file ones
    full_env = {**(read_env_file(env_file) if env_file else {}), **env}
    if renderer == "docker" or (renderer == "auto" and shutil.which("docker")):
        return render_docker(files, {**os.environ, **env}, profiles, env_file)
    return render_yaml(files, full_env, profiles)


# ---------------------------------------------------------------- evaluation

def _ports(svc: dict) -> list[dict]:
    out = []
    for spec in svc.get("ports") or []:
        if isinstance(spec, dict):
            out.append({"host_ip": spec.get("host_ip"), "published": str(spec.get("published", "")),
                        "target": str(spec.get("target", "")), "protocol": spec.get("protocol") or "tcp"})
            continue
        s, proto = str(spec), "tcp"
        if "/" in s:
            s, proto = s.rsplit("/", 1)
        parts = s.split(":")
        out.append({"host_ip": parts[0] if len(parts) == 3 else None,
                    "published": parts[-2] if len(parts) > 1 else "", "target": parts[-1], "protocol": proto})
    return out


def _where(p: dict) -> str:
    ip = p["host_ip"] or "0.0.0.0"
    return f"{ip}:{p['published']}/{p['protocol']}"


def _env(cfg: dict, service: str) -> dict[str, str]:
    return _env_map((cfg["services"].get(service) or {}).get("environment"))


def _shared_redis_logins(cfg: dict) -> list[str]:
    """Services that log in to Redis without a user of their own or with a password someone else has too, and Redis
    users that share a password. Names only, never a value."""
    logins = {s: _env(cfg, s) for s in cfg["services"] if s != "redis" and _env(cfg, s).get("REDIS_URL")}
    broker = _env(cfg, "redis")
    owner: dict[str, set[str]] = {}
    for user, name in redis_rights.USERS:
        if broker.get(name):
            owner.setdefault(broker[name], set()).add(user)
    bad = {u for users in owner.values() if len(users) > 1 for u in users}
    for service, env in logins.items():
        user, password = env.get("REDIS_USERNAME", ""), env.get("REDIS_PASSWORD", "")
        if user != service or owner.get(password) != {user}:
            bad.add(service)
    return sorted(bad)


def _mounts(svc: dict) -> list[dict]:
    """volumes as [{type, source, target, ro}]; bind sources resolved against infra/ like compose does."""
    out = []
    for spec in svc.get("volumes") or []:
        if isinstance(spec, dict):
            out.append({"type": spec.get("type", "volume"), "source": str(spec.get("source", "")),
                        "target": str(spec.get("target", "")), "ro": bool(spec.get("read_only"))})
            continue
        parts = str(spec).split(":")
        if len(parts) < 2:
            continue
        source, target = parts[0], parts[1]
        ro = len(parts) > 2 and "ro" in parts[2].split(",")
        if source.startswith((".", "/", "~")):
            out.append({"type": "bind", "source": str((INFRA / source).resolve()), "target": target, "ro": ro})
        else:
            out.append({"type": "volume", "source": source, "target": target, "ro": ro})
    return out


def _is_volume(mount: dict, name: str) -> bool:
    """docker compose config prefixes named volumes with the project name (infra_opensearch-tls)."""
    src = mount["source"]
    return mount["type"] == "volume" and (src == name or src.endswith("_" + name))


def _os_conf(svc: dict) -> dict:
    """FENGARDE's opensearch.yml when the service mounts it, else {} (the image's own, or the demo's)."""
    for m in _mounts(svc):
        if m["target"] == OS_CONF_TARGET and m["type"] == "bind" and Path(m["source"]).name == OS_CONF.name:
            loaded = yaml.safe_load(OS_CONF.read_text(encoding="utf-8"))
            return loaded if isinstance(loaded, dict) else {}
    return {}


def _os_clients(cfg: dict) -> list[str]:
    """Why each OpenSearch client in the stack would not verify FENGARDE's certificate ([] = all do)."""
    svcs = cfg["services"]
    bad = []
    for name in ("ws3-indexer", "provision"):
        if name not in svcs:
            continue
        env = _env(cfg, name)
        if not env.get("OPENSEARCH_URL", "").startswith("https://"):
            bad.append(f"{name}: OPENSEARCH_URL is not https")
        elif not env.get("OPENSEARCH_CA_FILE"):
            bad.append(f"{name}: no OPENSEARCH_CA_FILE")
        elif not any(_is_volume(m, OS_CA_VOLUME) for m in _mounts(svcs[name])):
            bad.append(f"{name}: does not mount the {OS_CA_VOLUME} volume")
    if "dashboards" in svcs:
        env = _env(cfg, "dashboards")
        if "http://" in env.get("OPENSEARCH_HOSTS", "") or "https://" not in env.get("OPENSEARCH_HOSTS", ""):
            bad.append("dashboards: OPENSEARCH_HOSTS is not https")
        if env.get("OPENSEARCH_SSL_VERIFICATIONMODE", "") != "full":
            bad.append("dashboards: OPENSEARCH_SSL_VERIFICATIONMODE is not full")
        if not env.get("OPENSEARCH_SSL_CERTIFICATEAUTHORITIES") or not any(
                _is_volume(m, OS_CA_VOLUME) for m in _mounts(svcs["dashboards"])):
            bad.append("dashboards: no FENGARDE CA (OPENSEARCH_SSL_CERTIFICATEAUTHORITIES + the volume)")
    return bad


def _volume_name(source: str) -> str:
    """docker compose config prefixes named volumes with the project name (infra_os-data)."""
    for name in (*DATA_VOLUMES, STATE_VOLUME):
        if source == name or source.endswith("_" + name):
            return name
    return source


def _same_file(a: str, b: Path) -> bool:
    return os.path.normcase(str(Path(a).resolve())) == os.path.normcase(str(b.resolve()))


def _waits_for(svcs: dict, name: str, target: str) -> bool:
    """True when `name` cannot start before `target` completed successfully: a direct dependency
    with that condition, or any dependency (of any condition) that itself waits for it."""
    seen: set[str] = set()
    todo = [name]
    while todo:
        cur = todo.pop()
        if cur in seen:
            continue
        seen.add(cur)
        for dep, cond in _deps(svcs.get(cur) or {}).items():
            if dep == target:
                if cond == "service_completed_successfully":
                    return True
            elif dep in svcs:
                todo.append(dep)
    return False


def _guard_problems(guard: dict) -> list[str]:
    """What is wrong with the volume guard's own wiring: entrypoint, script, mounts."""
    out = []
    if guard.get("entrypoint") != GUARD_ENTRYPOINT:
        out.append("entrypoint is not " + " ".join(GUARD_ENTRYPOINT))
    mounts = _mounts(guard)
    if not any(m["type"] == "bind" and m["target"] == "/" + GUARD_SCRIPT and _same_file(m["source"], INFRA / GUARD_SCRIPT)
               for m in mounts):
        out.append(f"/{GUARD_SCRIPT} is not infra/{GUARD_SCRIPT}")
    wrong = [v for v in DATA_VOLUMES
             if not any(m["type"] == "volume" and _volume_name(m["source"]) == v and m["target"] == f"/check/{v}"
                        and m["ro"] for m in mounts)]
    if wrong:
        out.append("does not check " + ", ".join(wrong) + " (each read-only at /check/<volume>)")
    if not any(m["type"] == "volume" and _volume_name(m["source"]) == STATE_VOLUME and m["target"] == "/state"
               and not m["ro"] for m in mounts):
        out.append(f"{STATE_VOLUME} is not its writable /state")
    return out


def _demo_mark_ok(svc: dict | None) -> bool:
    if not svc or svc.get("entrypoint") != DEMO_MARK_ENTRYPOINT:
        return False
    return any(m["type"] == "volume" and _volume_name(m["source"]) == STATE_VOLUME and m["target"] == "/state"
               for m in _mounts(svc))


def _deps(svc: dict) -> dict[str, str]:
    """{dependency: condition}, leaving out `required: false` ones: compose starts the service
    without them, so they order nothing."""
    return {k: v.get("condition", "service_started") for k, v in _deps_map(svc.get("depends_on")).items()
            if v.get("required", True) not in (False, "false")}


def _entrypoint_text(svc: dict) -> str:
    ep = svc.get("entrypoint")
    return " ".join(ep) if isinstance(ep, list) else str(ep or "")


def _inventory_users(ws6: dict, rbac: bool) -> tuple[str, str, str, str]:
    """ADR-014: does the inventory API tell the console's users apart (it asks ws3 at WS3_AUTH_URL)?"""
    if not rbac:
        return "INFO", "inventory-user-scope", "2", "no users (RBAC off): the inventory API knows keys only"
    if not ws6.get("WS3_AUTH_URL", "").strip():
        return ("OPEN", "inventory-user-scope", "2",
                "WS3_AUTH_URL is not set for ws6-inventory: it cannot see which user asks, and refuses or ignores logins")
    return "CLOSED", "inventory-user-scope", "2", "the inventory API asks ws3 who the user is and applies role and customer"


def evaluate(cfg: dict) -> list[Finding]:
    svcs = cfg["services"]
    found: list[Finding] = []

    def add(status: str, surface: str, section: str, detail: str) -> None:
        found.append(Finding(status, surface, section, detail))

    # 1. what is published, and where
    wide, lan, local = [], [], []
    for name, svc in sorted(svcs.items()):
        for p in _ports(svc):
            entry = f"{name} {_where(p)}"
            if p["host_ip"] in ALL_IFACES:
                wide.append(entry)
            elif p["host_ip"] in LOOPBACK:
                local.append(entry)
            else:
                lan.append(entry)
    if wide:
        add("OPEN", "published-on-all-interfaces", "1", "reachable from any network: " + ", ".join(wide))
    else:
        detail = "nothing published on all interfaces"
        if lan:
            detail += "; on an operator-chosen address: " + ", ".join(lan)
        add("CLOSED", "published-on-all-interfaces", "1", detail)
    for name, svc in sorted(svcs.items()):
        for p in _ports(svc):
            scope = ("all interfaces" if p["host_ip"] in ALL_IFACES
                     else "loopback" if p["host_ip"] in LOOPBACK else "operator-chosen address")
            reason = PORT_REASONS.get(name)
            if reason is None:
                add("OPEN", f"port {name} {_where(p)}", "1", f"published on {scope} with no recorded reason")
            else:
                add("INFO", f"port {name} {_where(p)}", "1", f"{scope}: {reason}")

    # 2. syslog UDP
    udp = [(n, p) for n, s in svcs.items() for p in _ports(s) if p["protocol"] == "udp"]
    if not udp:
        add("CLOSED", "syslog-udp", "5", "not published")
    elif any(p["host_ip"] in ALL_IFACES for _n, p in udp):
        add("OPEN", "syslog-udp", "5", "unauthenticated syslog on all interfaces: "
            + ", ".join(f"{n} {_where(p)}" for n, p in udp))
    elif all(p["host_ip"] in LOOPBACK for _n, p in udp):
        add("CLOSED", "syslog-udp", "5", "loopback only (set FENGARDE_SYSLOG_BIND to receive from devices)")
    else:
        add("ACCEPTED", "syslog-udp", "5", "unauthenticated syslog bound by the operator to "
            + ", ".join(_where(p) for _n, p in udp) + " (trusted segment only)")

    # 3. OpenSearch and its Dashboards
    os_svc = svcs.get("opensearch") or {}
    os_env = _env(cfg, "opensearch")
    os_pub = [_where(p) for p in _ports(os_svc)]
    if os_env.get("DISABLE_SECURITY_PLUGIN", "").lower() == "true":
        add("OPEN", "opensearch-security", "1",
            "security plugin disabled: anyone who reaches :9200 reads and writes every index"
            + (f" (published {', '.join(os_pub)})" if os_pub else " (compose network only)"))
    else:
        if "hardened-entrypoint" in _entrypoint_text(os_svc):
            add("CLOSED", "opensearch-security", "1",
                "security plugin on; users admin, kibanaserver, fengarde_indexer with operator passwords; "
                + (f"published {', '.join(os_pub)}" if os_pub else "not published"))
        else:
            add("OPEN", "opensearch-security", "1",
                "security plugin on but the image's demo users (published passwords) are not replaced")
        # S3b d: TLS on HTTP and transport with FENGARDE's own certificates, verified by every client.
        os_conf = _os_conf(os_svc)
        demo_installer = os_env.get("DISABLE_INSTALL_DEMO_CONFIG", "").lower() != "true"
        certs = svcs.get(OS_CERTS_SERVICE) or {}
        own = (not demo_installer and "hardened-certs" in _entrypoint_text(certs)
               and _deps(os_svc).get(OS_CERTS_SERVICE) == "service_completed_successfully"
               and all(str(os_conf.get(f"plugins.security.ssl.{layer}.keystore_filepath", "")).startswith("fengarde-tls/")
                       for layer in ("http", "transport")))
        if demo_installer:
            add("OPEN", "opensearch-transport-certs", "1",
                "the image's demo installer runs: transport and HTTP TLS use demo certificates whose private keys "
                "ship with the plugin")
        elif own:
            add("CLOSED", "opensearch-transport-certs", "1",
                "transport TLS with FENGARDE's own CA and node certificate (opensearch-certs, before OpenSearch)")
        else:
            add("OPEN", "opensearch-transport-certs", "1",
                "demo installer off but FENGARDE's certificates are not wired (opensearch-certs service, "
                "dependency, or opensearch.hardened.yml keystores missing)")
        if os_env.get("plugins.security.ssl.http.enabled", "").lower() == "false" or (
                own and os_conf.get("plugins.security.ssl.http.enabled") is not True):
            add("OPEN", "opensearch-http-tls", "1",
                "OpenSearch HTTP is plaintext inside the compose network: credentials and events travel in clear")
        elif not own:
            add("OPEN", "opensearch-http-tls", "1", "OpenSearch HTTP TLS does not use FENGARDE's own certificates")
        else:
            bad = _os_clients(cfg)
            if bad:
                add("OPEN", "opensearch-http-tls", "1",
                    "OpenSearch serves HTTPS but a client does not verify it: " + "; ".join(bad))
            else:
                add("CLOSED", "opensearch-http-tls", "1",
                    "HTTPS with FENGARDE's own CA; WS-3, provision and Dashboards verify the certificate "
                    "and host name")
        key_holders = {vol: sorted(n for n, svc in svcs.items() if any(_is_volume(m, vol) for m in _mounts(svc)))
                   for vol in OS_KEY_VOLUMES}
        extra = {vol: [n for n in names if n not in OS_KEY_VOLUMES[vol]] for vol, names in key_holders.items()}
        if own and not any(extra.values()):
            add("CLOSED", "opensearch-tls-keys", "1",
                "CA key only in opensearch-certs; node and admin keys only in opensearch-certs and opensearch")
        elif own:
            add("OPEN", "opensearch-tls-keys", "1", "TLS private keys mounted into other services: "
                + "; ".join(f"{vol}: {', '.join(names)}" for vol, names in extra.items() if names))
    dash = svcs.get("dashboards")
    if dash:
        dash_env = _env(cfg, "dashboards")
        pub = [_where(p) for p in _ports(dash)]
        # The image's entrypoint passes OPENSEARCH_PASSWORD as --opensearch.password=<value>; the Dashboards CLI
        # splits that in two and refuses a value starting with '-' ("must have a value"), so Dashboards does not
        # start. tools/hardened_env.py no longer generates such values; env files written before may hold one.
        if dash_env.get("OPENSEARCH_PASSWORD", "").startswith("-"):
            add("OPEN", "dashboards-password-option", "1",
                "the Dashboards server password (OPENSEARCH_DASHBOARDS_PASSWORD) starts with '-': Dashboards takes it "
                "for a command-line option and does not start. Running stack: python tools/rotate_hardened.py "
                "--env-file infra/hardened.env --only OPENSEARCH_DASHBOARDS_PASSWORD (OpenSearch must be up). Never "
                "started: delete infra/hardened.env and run tools/hardened_env.py --write again")
        elif dash_env.get("OPENSEARCH_PASSWORD"):
            add("CLOSED", "dashboards-password-option", "1",
                "the Dashboards server password does not start with '-' (its CLI would take it for an option)")
        if dash_env.get("DISABLE_SECURITY_DASHBOARDS_PLUGIN", "").lower() == "true":
            add("OPEN", "dashboards-security", "1", "OpenSearch Dashboards without login"
                + (f" on {', '.join(pub)}" if pub else ""))
        else:
            add("CLOSED", "dashboards-security", "1", "OpenSearch Dashboards security plugin on (login page)")
            conf = next((m for m in _mounts(dash) if m["target"] == DASHBOARDS_CONF and m["type"] == "bind"), None)
            try:
                conf_doc = yaml.safe_load(Path(conf["source"]).read_text(encoding="utf-8")) if conf else None
            except (OSError, yaml.YAMLError):
                conf_doc = None
            # parsed, not a text search: a commented-out line or a later duplicate key must not pass
            cookie_ref = conf_doc.get(COOKIE_KEY) if isinstance(conf_doc, dict) else None
            cookie = dash_env.get("FENGARDE_DASHBOARDS_COOKIE_PASSWORD", "")
            if cookie_ref != COOKIE_REF:
                add("OPEN", "dashboards-cookie-password", "1",
                    "Dashboards session cookies are signed with the plugin's default cookie password (a published key): "
                    "mount a configuration that sets opensearch_security.cookie.password")
            elif len(cookie) < COOKIE_MIN:
                add("OPEN", "dashboards-cookie-password", "1",
                    f"FENGARDE_DASHBOARDS_COOKIE_PASSWORD is shorter than {COOKIE_MIN} characters: Dashboards refuses it")
            else:
                add("CLOSED", "dashboards-cookie-password", "1",
                    "session-cookie password set from OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD (mounted opensearch_dashboards.yml)")

    # 4. console login, triage API, prod gate
    ws3 = _env(cfg, "ws3-indexer")
    rbac, key = ws3.get("FENGARDE_RBAC_DB", ""), ws3.get("FENGARDE_API_KEY", "")
    if rbac:
        add("CLOSED", "console-login", "2", f"RBAC on (FENGARDE_RBAC_DB={rbac}): the console asks for a login")
        if ws3.get("FENGARDE_REQUIRE_ADMIN_MFA", "").strip().lower() in ("1", "true", "yes"):
            add("CLOSED", "console-mfa", "2",
                "TOTP required for admins: an admin without it can only enrol (FENGARDE_REQUIRE_ADMIN_MFA)")
        else:
            add("OPEN", "console-mfa", "2",
                "admins may sign in with a password alone: TOTP is per-user opt-in (set FENGARDE_REQUIRE_ADMIN_MFA=true)")
        if ws3.get("FENGARDE_COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes"):
            add("CLOSED", "session-cookie-secure", "2", "session cookie carries Secure (HTTPS only)")
        elif "caddy" in svcs:
            add("OPEN", "session-cookie-secure", "2",
                "console behind TLS but the session cookie lacks Secure (set FENGARDE_COOKIE_SECURE=true)")
        else:
            add("INFO", "session-cookie-secure", "2", "no TLS edge, so the session cookie cannot be Secure")
    else:
        add("OPEN", "console-login", "2", "no RBAC store: the console has no login")
    if rbac or key:
        add("CLOSED", "triage-api-auth", "7", "triage API needs a session or the API key"
            + ("" if key else " (no machine key set)"))
    else:
        add("OPEN", "triage-api-auth", "7", "no API key and no RBAC: anyone on the network path can change triage state")
    unarmed = [s for s in GATED if s in svcs and _env(cfg, s).get("FENGARDE_PROFILE", "") != "prod"]
    if unarmed:
        add("OPEN", "prod-gate", "2", "FENGARDE_PROFILE is not prod for " + ", ".join(unarmed)
            + ": missing secrets fall back to demo behaviour instead of refusing to start")
    else:
        add("CLOSED", "prod-gate", "2", "FENGARDE_PROFILE=prod on every gated service (refuses to start without secrets)")

    # 5. bus, inventory, pepper
    if "redis" in svcs:
        if _env(cfg, "redis").get("REDIS_PASSWORD"):
            add("CLOSED", "redis-auth", "2", "Redis requires AUTH")
            shared = _shared_redis_logins(cfg)
            if shared:
                add("OPEN", "redis-users", "2", f"no own Redis user or a shared Redis password: {', '.join(shared)}. "
                    "Whoever takes over one of them can act as the others (tools/hardened_env.py --redis-users)")
            else:
                add("CLOSED", "redis-users", "2", "each service logs in to Redis as its own user, with its own password")
        else:
            add("OPEN", "redis-auth", "2", "Redis without a password: anyone reaching :6379 reads and injects bus topics")
    if "ws6-inventory" in svcs:
        ws6 = _env(cfg, "ws6-inventory")
        if ws6.get("FENGARDE_API_KEY"):
            add("CLOSED", "inventory-api-auth", "2", "inventory API needs a key")
        else:
            add("OPEN", "inventory-api-auth", "2", "inventory API (POST /assets/upsert) without a key")
        add(*_inventory_users(ws6, bool(rbac)))
        if ws6.get("FENGARDE_API_KEY_PEPPER"):
            add("CLOSED", "api-key-pepper", "10", "API key pepper set")
        else:
            add("OPEN", "api-key-pepper", "10", "no API key pepper: a leaked keys table can be brute-forced offline")

    # 5b. HTTP ingest (WP-1.1): bearer token, or the listener stays off
    if "ws1-collectors" in svcs:
        ws1 = _env(cfg, "ws1-collectors")
        if ws1.get("FENGARDE_INGEST_DEV_LOOPBACK") and ws1.get("FENGARDE_PROFILE", "").strip().lower() == "prod":
            # Not a way in (the prod gate refuses any value, a token next to it or not): --strict stops it here first.
            add("OPEN", "http-ingest-auth", "2", "FENGARDE_INGEST_DEV_LOOPBACK is set under FENGARDE_PROFILE=prod: "
                "ws1 WILL EXIT at start (status 1); remove it")
        elif ws1.get("FENGARDE_INGEST_TOKEN"):
            add("CLOSED", "http-ingest-auth", "2", "HTTP ingest requires the bearer token")
        elif ws1.get("FENGARDE_INGEST_DEV_LOOPBACK"):  # ws1's own rule: any non-empty value is on, "0" too
            add("OPEN", "http-ingest-auth", "2", "FENGARDE_INGEST_DEV_LOOPBACK: HTTP ingest takes posts without a token")
        else:
            add("INFO", "http-ingest-auth", "2", "no ingest token: the HTTP ingest listener refuses to start (fails closed)")

    # 5c. ADR-012 S2: who can make a sender id (and so an "observed" evidence key). The code fails closed in every
    # configuration (ws1 refuses per-sender tokens without the key, ws2 copies nothing without a valid signature), so
    # this row reports which of those refusals the configuration triggers. Per-sender tokens without the key in ws1
    # (ws1 would exit) or without the same key in ws2 (the authenticated path would be silently dead) are OPEN, so
    # --strict (make up-hardened) refuses first. Never prints the key.
    if "ws1-collectors" in svcs:
        ws1 = _env(cfg, "ws1-collectors")
        k1 = ws1.get(SENDER_AUTH_KEY, "").strip()
        k2 = _env(cfg, "ws2-normalization").get(SENDER_AUTH_KEY, "").strip() if "ws2-normalization" in svcs else ""
        base = "a sender id written onto the bus without ws1's signature is ignored"
        # S2-M: client-certificate listeners make sender ids too, under the same key and the same ws1/ws2 rule
        creds = (["per-sender ingest tokens"] if ws1.get("FENGARDE_INGEST_SENDER_TOKENS_FILE", "").strip() else []) + [
            label for label, names, crl, extra in CERT_LISTENERS if _cert_listener_on(ws1, names, crl, extra)]
        what = " and ".join(creds)
        if not creds:
            add("CLOSED", "sender-auth-integrity", "2",
                f"no per-sender ingest tokens and no client-certificate listener: every evidence key stays asserted; "
                f"{base}")
        elif len(k1) < SENDER_AUTH_KEY_MIN or len(set(k1)) < SENDER_AUTH_KEY_MIN_DISTINCT:
            # Not a way in (ws1 refuses), but the authenticated ingest path would be dead: --strict stops it here.
            add("OPEN", "sender-auth-integrity", "2",
                f"{what} set but {SENDER_AUTH_KEY} is missing, under {SENDER_AUTH_KEY_MIN} "
                f"characters or under {SENDER_AUTH_KEY_MIN_DISTINCT} distinct ones: ws1 WILL EXIT at start (status 2); "
                "set it for ws1 and ws2-normalization")
        elif k2 != k1:
            # Not a way in either (ws2 copies nothing), but every per-sender id would be dropped: --strict stops it.
            add("OPEN", "sender-auth-integrity", "2",
                f"{what} set but ws2-normalization has no {SENDER_AUTH_KEY} or another value: "
                "ws2 WILL COPY NO sender id, every evidence key stays asserted; set the same value for both")
        else:
            add("CLOSED", "sender-auth-integrity", "2",
                f"{what}: ws1 signs each sender id and ws2 checks it ({SENDER_AUTH_KEY}); {base}")

    # 5d. ADR-012 S2-M: ws1's own client-certificate listeners (overlay docker-compose.mtls.yml). One that is set up
    # without its certificate, key or client CA makes ws1 exit at start (status 2): OPEN, so --strict stops first.
    # The client-CA file is the sender registry (every certificate it signed names a sender).
    if "ws1-collectors" in svcs:
        ws1 = _env(cfg, "ws1-collectors")
        on, broken = [], []
        for label, names, crl, switch in CERT_LISTENERS:
            if not _cert_listener_on(ws1, names, crl, switch):
                continue
            missing = [n for n in names if not ws1.get(n, "").strip()]
            if missing:
                broken.append(f"{label} without {', '.join(missing)}")
            else:
                on.append(label + ("" if ws1.get(crl, "").strip() else " (no CRL: revoking a certificate needs a "
                                   "new CA or its expiry)"))
        if broken:
            add("OPEN", "client-cert-ingest", "2", "; ".join(broken) + ": ws1 WILL EXIT at start (status 2)")
        elif on:
            add("CLOSED", "client-cert-ingest", "2",
                "; ".join(on) + ": ws1 requires a client certificate chained to the client CA (no certificate, no "
                "connection) and names the sender by its CN; issue sender certificates from a CA used for nothing "
                "else")
        else:
            add("INFO", "client-cert-ingest", "2", "no client-certificate listener (ADR-012 S2-M, opt-in: "
                "make up-hardened MTLS=1)")

    # 6. TLS at the edge
    ws7_pub = [_where(p) for p in _ports(svcs.get("ws7-dashboard") or {})]
    if "caddy" in svcs and not ws7_pub:
        caddy_pub = ", ".join(_where(p) for p in _ports(svcs["caddy"]))
        add("CLOSED", "tls-edge", "10", f"console and HTTP ingest only through Caddy TLS ({caddy_pub})")
    else:
        add("OPEN", "tls-edge", "10", "console served over plain HTTP"
            + (f" on {', '.join(ws7_pub)}" if ws7_pub else ""))

    # 7. Grafana (observability profile)
    graf = svcs.get("grafana")
    if not graf:
        add("CLOSED", "grafana-default-credential", "1", "Grafana not in this install (observability profile off)")
    else:
        pw = _env(cfg, "grafana").get("GF_SECURITY_ADMIN_PASSWORD", "")
        guarded = GRAFANA_GUARD in _entrypoint_text(graf)
        weak = pw in ("", "admin") or len(pw) < 12
        if guarded:
            add("CLOSED", "grafana-default-credential", "1", "start-up guard refuses an empty, admin or short password"
                + ("; with the current value Grafana WILL REFUSE TO START" if weak else ""))
        elif pw in ("", "admin"):
            add("OPEN", "grafana-default-credential", "1", "Grafana admin/admin")
        else:
            add("CLOSED", "grafana-default-credential", "1", "Grafana admin password set by the operator")

    # 7b. volumes from another profile (S3b): the demo uses the same compose project and volumes
    hardened = os_env.get("DISABLE_SECURITY_PLUGIN", "").lower() != "true"
    guard = svcs.get(VOLUME_GUARD)
    holders = sorted(n for n, s in svcs.items() if n not in (VOLUME_GUARD, DEMO_MARK)
                     and any(m["type"] == "volume" for m in _mounts(s)))
    mark = svcs.get(DEMO_MARK)
    if guard:
        problems = _guard_problems(guard)
        early = [n for n in holders if not _waits_for(svcs, n, VOLUME_GUARD)]
        if early:
            problems.append("can start before it: " + ", ".join(early))
        if mark and mark.get("entrypoint") != ["true"]:
            problems.append(f"{DEMO_MARK} is not a no-op here, so it would mark these volumes as demo volumes")
        if _env(cfg, VOLUME_GUARD).get("FENGARDE_ADOPT_VOLUMES", ""):
            problems.append("FENGARDE_ADOPT_VOLUMES is set: it is for one adopting start, passed on the command "
                            "line; remove it from the env file")
        if problems:
            add("OPEN", "volumes-from-demo", "1", "volume guard incomplete: " + "; ".join(problems))
        else:
            add("CLOSED", "volumes-from-demo", "1",
                "a one-shot guard refuses volumes that hold data the hardened profile did not create, and volumes "
                "a demo start marked; every service with a named volume waits for it (" + ", ".join(holders) + ")")
    elif hardened:
        add("OPEN", "volumes-from-demo", "1",
            "no volume guard: a hardened start on volumes a demo run filled keeps its data and Grafana's admin password")
    else:
        early = [n for n in holders if not _waits_for(svcs, n, DEMO_MARK)]
        if not _demo_mark_ok(mark) or early:
            add("OPEN", "volumes-from-demo", "1", "the demo does not mark its volumes before it writes to them ("
                + (", ".join(early) if early else DEMO_MARK + " missing or changed")
                + "), so the hardened profile's guard could approve them later")
        else:
            add("INFO", "volumes-from-demo", "1",
                "demo profile: its volumes are the hardened profile's too; every demo start marks them, so the hardened "
                "profile refuses them afterwards; 'make down' deletes them (-v)")

    # 7c. per-sender ingest tokens (S3b h). The renderer refuses a bad list with exit 1, and compose then never
    # starts ws1 (it already stopped a running ws1 to restart it): HTTP and syslog ingest are down. Checking the list
    # here, with the renderer's rules, stops `make up-hardened` before compose touches ws1.
    if SENDER_RENDERER in svcs:
        value = _env(cfg, SENDER_RENDERER).get(hardened_env.SENDERS_VAR, "")
        try:
            pairs = hardened_env.parse_sender_pairs(value)
        except ValueError as exc:  # names a position, never a value
            add("OPEN", "sender-tokens", "5", f"{exc}: the renderer would refuse the list and ws1 would not start "
                "(HTTP and syslog ingest down); fix it with tools/hardened_env.py")
        else:
            add("CLOSED", "sender-tokens", "5", f"{len({k for k, _ in pairs})} sender(s), {len(pairs)} per-sender "
                "ingest token(s), list valid for the renderer")

    # 8. accepted and operator-side surfaces
    add("ACCEPTED", "metrics-endpoints", "11", "/metrics and /metrics/prom unauthenticated by design, compose network only")
    if _env(cfg, "ws1-collectors").get("SYSLOG_SPOOL_PATH"):
        add("LIMIT", "spool-cleartext", "8", "ingest spool enabled: raw events in cleartext on its volume")
    for section, text in (("3", "detection rules are executed: load only reviewed rule files"),
                          ("4", "never commit a real .env; keep infra/hardened.env out of git (it is ignored)"),
                          ("6", "LLM triage is advisory and prompt-injectable; point OLLAMA_URL at a trusted model"),
                          ("9", "webhooks send alert content to the URLs in contracts/webhooks/*.yml"),
                          ("12", "Modbus changeTicketId is not checked against a ticketing system"),
                          ("13", "WS-4 lineage state is shared: a sender above an equal share can lose all its ancestry to others' "
                                 "bursts unless FENGARDE_LINEAGE_RESERVED_HOSTS reserves its share")):
        add("INFO", f"security-md-{section}", section, text)
    return found


def missing_binds(cfg: dict) -> list[str]:
    """Host paths that Docker is told not to create and that are not there. One of them keeps `up` from creating its
    container, and with it everything that waits for that one: for the volume guard, the whole hardened stack."""
    out = []
    for name, svc in (cfg.get("services") or {}).items():
        for vol in svc.get("volumes") or []:
            if not isinstance(vol, dict) or vol.get("type") != "bind" or (vol.get("bind") or {}).get("create_host_path"):
                continue
            source = str(vol.get("source", ""))
            try:
                if os.path.isabs(source):
                    os.stat(source)
            except (FileNotFoundError, NotADirectoryError):
                out.append(f"{source} (mounted into {name})")
            except OSError:
                pass                             # this user may not look there; Docker may
    return out


def forgotten_seal_copy(cfg: dict) -> str | None:
    """The host directory of the sealer's second copy, if the variable names one but ws10-sealer does not get it. The
    volume guard mounts it whenever the variable is set, so the rendered files say how Compose read it."""
    services = cfg.get("services") or {}
    place = next((str(m.get("source")) for m in (services.get(VOLUME_GUARD) or {}).get("volumes") or []
                  if isinstance(m, dict) and m.get("target") == "/check/seal-copy"), "")
    if not place or place.endswith("hardened-volume-guard.sh"):      # the file that stands in for it without the variable
        return None
    return None if "SEAL_COPY_DIR" in _env(cfg, "ws10-sealer") else place


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="check_open_surfaces", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", choices=sorted(PROFILES), default="demo")
    ap.add_argument("--env-file", type=Path, help="env file passed to compose (e.g. infra/hardened.env)")
    ap.add_argument("--observability", action="store_true", help="include the observability profile (Grafana)")
    ap.add_argument("--mtls", action="store_true",
                    help=f"include the client-certificate overlay ({MTLS_OVERLAY}, ADR-012 S2-M)")
    ap.add_argument("--seal-copy", action="store_true",
                    help=f"include the overlay of the sealer's second copy ({SEAL_COPY_OVERLAY}, ADR-013 Amendment 4)")
    ap.add_argument("--renderer", choices=("auto", "docker", "yaml"), default="auto")
    ap.add_argument("--strict", action="store_true", help="exit 1 when any surface is OPEN")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    env_file = args.env_file.resolve() if args.env_file else None
    if env_file and not env_file.is_file():
        print(f"check_open_surfaces: env file not found: {env_file}", file=sys.stderr)
        return 2
    try:
        cfg = render(args.profile, dict(os.environ), observability=args.observability,
                     renderer=args.renderer, env_file=env_file, mtls=args.mtls, seal_copy=args.seal_copy)
    except RenderError as exc:
        print(f"check_open_surfaces: cannot render the {args.profile} profile: {exc}", file=sys.stderr)
        return 2
    if missing := missing_binds(cfg):
        print(f"check_open_surfaces: not there on this host: {', '.join(missing)}. Is its drive mounted? Docker is told not to "
              "create it, and no service of this profile that waits for that container starts without it", file=sys.stderr)
        return 2
    if place := forgotten_seal_copy(cfg):
        print(f"check_open_surfaces: SEAL_COPY_HOST_DIR is set ({place}), so ws10-sealer has a second copy of its records, but "
              f"--seal-copy is missing. The stack would start without {SEAL_COPY_OVERLAY}, the sealer would refuse to start, and "
              "Redis would fill up. Use `make up-hardened SEAL_COPY=1` (or --seal-copy here and the overlay in the compose "
              "command). If the copy is not set up yet, or was stopped with --copy stop, take the variable out", file=sys.stderr)
        return 2
    findings = evaluate(cfg)
    n_open = sum(f.status == "OPEN" for f in findings)
    if args.json:
        print(json.dumps({"profile": args.profile, "open": n_open,
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        label = "DEMO (not for real data)" if args.profile == "demo" else "hardened"
        files = PROFILES[args.profile] + [MTLS_OVERLAY] * args.mtls + [SEAL_COPY_OVERLAY] * args.seal_copy
        print(f"FENGARDE open surfaces, {label} profile ({' + '.join(files)})")
        for f in findings:
            print(f"  {f.status:<8} {f.surface:<30} SECURITY.md sec. {f.section:<3} {f.detail}")
        print(f"{n_open} OPEN")
    return 1 if (args.strict and n_open) else 0


if __name__ == "__main__":
    sys.exit(main())
