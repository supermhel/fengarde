"""Contract test: per-sender HTTP ingest tokens in the hardened profile (roadmap S3b item h).

What must hold:
- the tokens reach only the one-shot `ingest-sender-tokens` service: no other service's environment,
  command, labels or anything else in the rendered compose config carries a token value, no
  service reads infra/hardened.env as an env_file, and the compose files name the variable only in
  that service (checked with the built-in renderer everywhere and with `docker compose config`
  when the docker CLI is present, as in CI);
- ws1 gets only the file path, mounts the rendered volume read-only, and restarts when the renderer
  re-runs (it does not reload the file itself); the renderer and the volume sit behind the volume
  guard, and the strict open-surface check stays at 0 OPEN with senders configured;
- `hardened_env.py --add-sender/--revoke-sender` rewrite the env file owner-only (new file through
  write_owner_only, then an atomic replace), refuse a duplicate id, are idempotent for a revoked id,
  print the sender id but never a token, and keep everything else in the file unchanged.

Run: python tools/test_sender_tokens_hardened.py
"""
from __future__ import annotations

import contextlib
import io
import json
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
import hardened_env as he  # noqa: E402

FAILS: list[str] = []
RENDERER = "ingest-sender-tokens"
FAKE = {"fw-01": "Test-only-sender-token-fw01-0123456789abcdefABCDEF",
        "gw@site:2": "Test-only-sender-token-gw02-0123456789abcdefABCDEF"}


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def env_with_senders() -> dict[str, str]:
    env = {n: f"Test-only-{n.lower().replace('_', '-')}-0123456789" for n in he.SECRETS}
    env[he.SENDERS_VAR] = ",".join(f"{k}={v}" for k, v in FAKE.items())
    return env


def exposure(cfg: dict, label: str) -> None:
    services = cfg.get("services") or {}
    check(RENDERER in services, f"{label}: the {RENDERER} service is rendered")
    for name, svc in services.items():
        text = json.dumps(svc)
        leaked = [sid for sid, tok in FAKE.items() if tok in text]
        if name == RENDERER:
            check(len(leaked) == len(FAKE), f"{label}: the renderer receives every token")
            check(set((svc.get("environment") or {})) == {he.SENDERS_VAR},
                  f"{label}: the renderer gets the tokens and nothing else: {sorted(svc.get('environment') or {})}")
        else:
            check(not leaked, f"{label}: no token in service {name}")
            check(he.SENDERS_VAR not in (svc.get("environment") or {}), f"{label}: {name} has no {he.SENDERS_VAR}")
        check(not any("hardened.env" in str(e) for e in (svc.get("env_file") or [])),
              f"{label}: {name} does not read hardened.env as an env_file")
    rest = json.dumps({k: v for k, v in cfg.items() if k != "services"})
    check(not any(tok in rest for tok in FAKE.values()), f"{label}: no token outside services")
    ws1 = services.get("ws1-collectors") or {}
    env = ws1.get("environment") or {}
    check(env.get("FENGARDE_INGEST_SENDER_TOKENS_FILE") == "/run/fengarde/senders/tokens",
          f"{label}: ws1 is given the rendered file's path")
    mounts = [m for m in cos._mounts(ws1) if m["target"] == "/run/fengarde/senders"]
    check(len(mounts) == 1 and mounts[0]["ro"] and cos._volume_name(mounts[0]["source"]) == RENDERER,
          f"{label}: ws1 mounts the rendered volume read-only: {mounts}")
    dep = (ws1.get("depends_on") or {}).get(RENDERER) or {}
    check(dep.get("condition") == "service_completed_successfully" and dep.get("restart") is True,
          f"{label}: ws1 waits for the renderer and restarts when it re-runs: {dep}")
    rend = services.get(RENDERER) or {}
    check((rend.get("depends_on") or {}).get(cos.VOLUME_GUARD, {}).get("condition") == "service_completed_successfully",
          f"{label}: the renderer waits for the volume guard")
    out = [m for m in cos._mounts(rend) if m["target"] == "/out"]
    check(len(out) == 1 and cos._volume_name(out[0]["source"]) == RENDERER, f"{label}: the renderer writes the volume")


def test_tokens_reach_only_the_renderer() -> None:
    env = env_with_senders()
    exposure(cos.render("hardened", env, observability=True, renderer="yaml"), "built-in renderer")
    texts = {f.name: f.read_text(encoding="utf-8") for f in (ROOT / "infra").glob("docker-compose*.yml")}
    users = [(n, i) for n, t in texts.items() for i, line in enumerate(t.splitlines(), 1) if he.SENDERS_VAR + "}" in line
             or "${" + he.SENDERS_VAR in line]
    check(len(users) == 1 and users[0][0] == "docker-compose.hardened.yml",
          f"the compose files interpolate {he.SENDERS_VAR} once, in the renderer: {users}")
    findings = cos.evaluate(cos.render("hardened", env, observability=True, renderer="yaml"))
    opened = [f.surface for f in findings if f.status == "OPEN"]
    check(not opened, f"strict check stays CLOSED with senders configured: {opened}")
    if not shutil.which("docker"):
        print("  (docker CLI absent: docker compose config exposure check skipped; CI runs it)")
        return
    clean = {k: v for k, v in os.environ.items() if k not in env and k not in ("FENGARDE_SYSLOG_BIND", "FENGARDE_TLS_BIND")}
    try:
        cfg = cos.render("hardened", {**clean, **env}, observability=True, renderer="docker")
    except cos.RenderError as exc:
        check(False, f"docker compose config failed: {str(exc)[:200]}")
        return
    exposure(cfg, "docker compose config")


def test_renderer_script() -> None:
    script = (ROOT / "infra" / "hardened-sender-tokens.sh").read_text(encoding="utf-8")
    check("\r" not in script, "the renderer script has LF line endings")
    for must in ("set -f", "umask 077", "chown 10001:999", "chmod 0400", 'mv -f "$tmp" "$out"'):
        check(must in script, f"renderer script: {must}")
    check(not re.search(r"echo[^\n]*\$\{?pair", script), "the renderer never echoes a pair")
    if shutil.which("sh"):
        r = subprocess.run(["sh", "-n", str(ROOT / "infra" / "hardened-sender-tokens.sh")], capture_output=True)
        check(r.returncode == 0, f"renderer script parses: {r.stderr[:200]!r}")


def run(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = he.main(argv)
    return rc, buf.getvalue()


def senders_in(path: Path) -> dict[str, str]:
    line = next(x for x in path.read_text(encoding="utf-8").splitlines() if x.startswith(he.SENDERS_VAR + "="))
    return he.parse_senders(line.split("=", 1)[1])


def test_add_and_revoke() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        check(run(["--write", str(path)])[0] == 0, "env file written")
        with open(path, "a", encoding="utf-8") as fh:  # an operator line after the sender line must survive
            fh.write("FENGARDE_TLS_BIND=127.0.0.1\n")
        before =[x for x in path.read_text(encoding="utf-8").splitlines() if not x.startswith(he.SENDERS_VAR)]
        check(senders_in(path) == {}, "a new env file has no senders")
        rc, out = run(["--add-sender", "fw-01", "--env-file", str(path)])
        token = senders_in(path).get("fw-01", "")
        check(rc == 0 and len(token) == he.SENDER_TOKEN_LENGTH, f"add: exit 0, a {he.SENDER_TOKEN_LENGTH}-character token")
        check("fw-01" in out and token not in out, "add prints the sender id, never the token")
        shared = next(x.split("=", 1)[1] for x in before if x.startswith("FENGARDE_INGEST_TOKEN="))
        check(token != shared, "the sender token is not the shared token")
        rc, out = run(["--add-sender", "fw-01", "--env-file", str(path)])
        check(rc == 1 and senders_in(path) == {"fw-01": token}, "a duplicate id is refused and nothing changes")
        check(run(["--add-sender", "gw@site:2", "--env-file", str(path)])[0] == 0, "a second sender")
        both = senders_in(path)
        check(set(both) == {"fw-01", "gw@site:2"} and len(set(both.values())) == 2, "two senders, two tokens")
        rc, out = run(["--revoke-sender", "fw-01", "--env-file", str(path)])
        check(rc == 0 and senders_in(path) == {"gw@site:2": both["gw@site:2"]}, "revoke removes only that sender")
        check(not any(t in out for t in both.values()), "revoke prints no token")
        rc, _ = run(["--revoke-sender", "fw-01", "--env-file", str(path)])
        check(rc == 0 and senders_in(path) == {"gw@site:2": both["gw@site:2"]}, "revoking again: exit 0, nothing changes")
        after = [x for x in path.read_text(encoding="utf-8").splitlines() if not x.startswith(he.SENDERS_VAR)]
        check(after == before, "every other line of the env file is unchanged")
        for bad in ("bad id", "", "x" * 32, "a/b"):
            check(run(["--add-sender", bad, "--env-file", str(path)])[0] == 2, f"an invalid id is refused: {bad!r}")
        if os.name == "posix":
            check(path.stat().st_mode & 0o777 == 0o600, "POSIX: the replaced file is mode 600")
        if os.name == "nt":
            api = he.WinApi()
            sid = api.current_sid()
            problem = he.sddl_problem(api.sddl_of(None, path), sid, api.alias(sid))
            check(problem is None, f"Windows: the replaced file is owner-only: {problem}")
        check(not (Path(tmp) / "hardened.env.new").exists(), "no staging file is left behind")


def test_refusals_change_nothing() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        run(["--write", str(path)])
        run(["--add-sender", "fw-01", "--env-file", str(path)])
        original = path.read_bytes()
        stale = Path(tmp) / "hardened.env.new"
        stale.write_text("x", encoding="utf-8")
        rc, out = run(["--add-sender", "gw-02", "--env-file", str(path)])
        check(rc == 1 and "exists" in out and path.read_bytes() == original and stale.read_text() == "x",
              "a leftover staging file is refused and left alone; the env file is unchanged")
        stale.unlink()
        path.write_text(path.read_text(encoding="utf-8") + f"{he.SENDERS_VAR}=x\n", encoding="utf-8")
        check(run(["--add-sender", "gw-02", "--env-file", str(path)])[0] == 1, "two sender lines are refused")
        path.write_bytes(original.replace(b"fw-01=", b"fw 01="))
        rc, out = run(["--revoke-sender", "fw-01", "--env-file", str(path)])
        check(rc == 1 and "pair #1" in out, "a malformed sender list is refused by position, no value quoted")
        check(run(["--add-sender", "fw-01", "--env-file", str(Path(tmp) / "missing.env")])[0] == 1,
              "a missing env file is refused")

        real = he.write_owner_only

        def broken(p: Path, text: str, *a: object, **k: object) -> str | None:
            return "refused for the test"
        he.write_owner_only = broken  # type: ignore[assignment]
        try:
            path.write_bytes(original)
            rc, _ = run(["--add-sender", "gw-02", "--env-file", str(path)])
        finally:
            he.write_owner_only = real  # type: ignore[assignment]
        check(rc == 1 and path.read_bytes() == original, "a refused owner-only write leaves the env file as it was")


def test_old_env_file_without_the_variable() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        run(["--write", str(path)])
        text = "\n".join(x for x in path.read_text(encoding="utf-8").splitlines() if not x.startswith(he.SENDERS_VAR))
        path.write_text(text + "\n", encoding="utf-8")
        check(cos.read_env_file(path).get(he.SENDERS_VAR) is None, "an env file from before S3b h has no sender line")
        check(run(["--add-sender", "fw-01", "--env-file", str(path)])[0] == 0 and "fw-01" in senders_in(path),
              "--add-sender appends the variable to an older env file")


if __name__ == "__main__":
    for fn in (test_tokens_reach_only_the_renderer, test_renderer_script, test_add_and_revoke,
               test_refusals_change_nothing, test_old_env_file_without_the_variable):
        fn()
    if FAILS:
        print("[FAIL] sender tokens:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] sender tokens (S3b h): tokens reach only the ingest-sender-tokens renderer (built-in renderer"
          f"{' and docker compose config' if shutil.which('docker') else ''}); ws1 gets a read-only file and restarts "
          "when it changes; the renderer waits for the volume guard; strict check 0 OPEN; --add-sender/--revoke-sender "
          "rewrite the env file owner-only, refuse duplicates, are idempotent and never print a token")
