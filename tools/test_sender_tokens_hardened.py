"""Contract test: per-sender HTTP ingest tokens in the hardened profile (roadmap S3b item h).

What must hold:
- the tokens reach only the one-shot `ingest-sender-tokens` service: no other service's environment,
  command, labels or anything else in the rendered compose config carries a token value, no
  service reads infra/hardened.env as an env_file, and the compose files name the variable only in
  that service (checked with the built-in renderer everywhere and with `docker compose config`
  when the docker CLI is present, as in CI);
- the renderer has no network (`network_mode: none`); run for real (POSIX sh), it writes a good list
  as `<id> <token>` lines that ws1's own loader accepts, and refuses every bad class (no `=`, empty or
  bad id, empty, short, long or bad token, an id listed more than 4 times, a duplicate token) with exit 1, no
  value in its
  output, no staging file left and the previous file unchanged;
- the tool, the renderer and ws1 agree on the character rules: the same id rule, and every token the
  tool and the renderer accept is one ws1 accepts; the longest id (31) and token (512) pass all three;
- the strict open-surface check (run by `make up-hardened` before compose) applies the same rules: a
  list the renderer would refuse is OPEN `sender-tokens` and --strict exits 1, so compose never stops
  ws1 for a list it cannot render; its message names a position, never a value;
- ws1 gets only the file path, mounts the rendered volume read-only, and restarts when the renderer
  re-runs (it does not reload the file itself); the renderer and the volume sit behind the volume
  guard, and the strict open-surface check stays at 0 OPEN with senders configured;
- `hardened_env.py --add-sender/--revoke-sender` rewrite the env file owner-only (new file through
  write_owner_only, then an atomic replace), refuse a duplicate id, are idempotent for a revoked id,
  print the sender id but never a token, and keep everything else in the file unchanged;
- a rotation lists one id with up to 4 tokens (ws1's own MAX_TOKENS_PER_SENDER), newest last:
  `--rotate-sender` adds one next to the old (the renderer writes both lines, ws1 accepts both as that
  sender), refuses an unknown id or a second rotation in progress, and `--finish-sender` keeps only the
  newest; neither prints a token.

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
sys.path.insert(0, str(ROOT / "services"))
sys.path.insert(0, str(ROOT / "services" / "ws1-collectors"))

import check_open_surfaces as cos  # noqa: E402
import hardened_env as he  # noqa: E402
from collectors import http_json_collector as ws1  # noqa: E402

SCRIPT = ROOT / "infra" / "hardened-sender-tokens.sh"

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
    check(rend.get("network_mode") == "none", f"{label}: the renderer has no network: {rend.get('network_mode')!r}")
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
    for must in ("set -f", "umask 077", "chown 10001:999", "chmod 0400", 'mv -f "$tmp" "$out/tokens"'):
        check(must in script, f"renderer script: {must}")
    check(not re.search(r"echo[^\n]*\$\{?pair", script), "the renderer never echoes a pair")
    if shutil.which("sh"):
        r = subprocess.run(["sh", "-n", str(ROOT / "infra" / "hardened-sender-tokens.sh")], capture_output=True)
        check(r.returncode == 0, f"renderer script parses: {r.stderr[:200]!r}")


T1 = "Renderer-test-token-one-0123456789abcdefABCDEF"
T2 = "Renderer-test-token-two-0123456789abcdefABCDEF"


def render_with(sh: str, out: Path, shim: Path, value: str | None) -> subprocess.CompletedProcess:
    """Run the renderer the way the container does, with /out moved to `out` and `chown` replaced by a no-op
    (the container runs as root; the test does not)."""
    env = {k: v for k, v in os.environ.items() if k != he.SENDERS_VAR}
    env["PATH"] = str(shim) + os.pathsep + env.get("PATH", "")
    env["FENGARDE_SENDER_TOKENS_OUT"] = out.as_posix()
    if value is not None:
        env[he.SENDERS_VAR] = value
    os.chmod(out, 0o700)  # root writes into the 0500 directory; the test user needs the bit back
    return subprocess.run([sh, str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)


BAD = {
    "no =": f"fw-01{T1}",
    "empty id": f"={T1}",
    "empty token": "fw-01=",
    "bad id character": f"fw 01={T1}",
    "id of 32 characters": f"{'a' * 32}={T1}",
    "token of 31 characters": f"fw-01={'a' * 31}",
    "token of 513 characters": f"fw-01={'a' * 513}",
    "bad token character": f"fw-01={T1[:-1]}+",
    "= inside the token": f"fw-01={T1}=",
    "an id listed 5 times": ",".join(f"fw-01={T1[:-2]}{i:02d}" for i in range(5)),
    "duplicate token": f"fw-01={T1},gw-02={T1}",
    "bad pair after a good one": f"fw-01={T1},gw-02",
}


def numbered(ids: list[str]) -> str:
    """A sender list with one distinct valid token per pair."""
    return ",".join(f"{k}={T1[:-3]}{i:03d}" for i, k in enumerate(ids))


DC = ["dc10", "dc11", "dc12"]
# Good lists in which some ids start with another id: (label, ids in order, distinct senders).
PREFIX_LISTS = [
    ("dc1 rotating after dc10..dc12", DC + ["dc1", "dc1"], 4),
    ("dc1 rotating before dc10..dc12", ["dc1", "dc1"] + DC, 4),
    ("dc1 four times after dc10..dc12", DC + ["dc1"] * 4, 4),
    ("dc1 interleaved with dc10..dc12", ["dc10", "dc1", "dc11", "dc1", "dc12", "dc1"], 4),
    ("ab then a twice", ["ab", "a", "a"], 2),
    ("fw-010 four times, then fw-01 four times", ["fw-010"] * 4 + ["fw-01"] * 4, 2),
]
PREFIX_TOO_MANY = [
    ("dc1 five times after dc10..dc12", DC + ["dc1"] * 5),
    ("a five times", ["a"] * 5),
]


def test_renderer_runs() -> None:
    sh = shutil.which("sh")
    if not sh:
        print("  (no POSIX sh: renderer run skipped; CI runs it)")
        return
    with tempfile.TemporaryDirectory() as tmp:
        out, shim = Path(tmp) / "out", Path(tmp) / "shim"
        out.mkdir()
        shim.mkdir()
        (shim / "chown").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
        os.chmod(shim / "chown", 0o700)  # the shim only has to run for this user
        tokens = out / "tokens"

        r = render_with(sh, out, shim, None)
        check(r.returncode == 0 and tokens.read_text(encoding="utf-8") == "" and "wrote 0 sender(s)" in r.stdout,
              f"no variable: exit 0, empty file: rc={r.returncode} {r.stderr[:200]!r}")
        r = render_with(sh, out, shim, f",fw-01={T1},,gw@site:2={T2},")
        text = tokens.read_text(encoding="utf-8") if tokens.exists() else ""
        check(r.returncode == 0 and text == f"fw-01 {T1}\ngw@site:2 {T2}\n" and "wrote 2 sender(s)" in r.stdout,
              f"good list: exit 0, one '<id> <token>' line each: rc={r.returncode} {r.stderr[:200]!r}")
        check(T1 not in r.stdout + r.stderr and "fw-01" not in r.stdout + r.stderr, "a good run prints no value")
        try:
            loaded = ws1.load_sender_tokens(str(tokens), shared_token="Test-only-shared-token-0123456789abcdef")
        except (OSError, ValueError) as exc:
            loaded = {"error": str(exc)}
        check(loaded == {"fw-01": (T1,), "gw@site:2": (T2,)}, f"ws1's own loader accepts the rendered file: {loaded}")
        if os.name == "posix" and tokens.exists():
            check(tokens.stat().st_mode & 0o777 == 0o400, "the rendered file is mode 0400")
            check(out.stat().st_mode & 0o777 == 0o500, "the tokens directory ends read-only (0500)")
        longest = f"{'i' * 31}={'t' * 512}"
        r = render_with(sh, out, shim, longest)
        check(r.returncode == 0 and tokens.read_text(encoding="utf-8") == f"{'i' * 31} {'t' * 512}\n",
              f"the longest id (31) and token (512) are accepted: rc={r.returncode} {r.stderr[:120]!r}")
        # A rotation in progress: one id, two tokens, newest last; ws1 reads both as that sender.
        r = render_with(sh, out, shim, f"fw-01={T1},fw-01={T2}")
        text = tokens.read_text(encoding="utf-8") if tokens.exists() else ""
        check(r.returncode == 0 and text == f"fw-01 {T1}\nfw-01 {T2}\n" and "wrote 1 sender(s), 2 token(s)" in r.stdout,
              f"rotation: one id twice is accepted: rc={r.returncode} {r.stderr[:200]!r}")
        try:
            loaded = ws1.load_sender_tokens(str(tokens))
        except (OSError, ValueError) as exc:
            loaded = {"error": str(exc)}
        check(loaded == {"fw-01": (T1, T2)}, f"ws1 accepts both tokens of a rotating sender: {loaded}")
        four = ",".join(f"fw-01={T1[:-2]}{i:02d}" for i in range(4))
        check(render_with(sh, out, shim, four).returncode == 0, "an id with 4 tokens (ws1's limit) is accepted")
        # Ids that start with the rotating id (dc10 for dc1) are other senders: the per-id count ignores them
        # (review of #307: the renderer refused dc10,dc11,dc12,dc1,dc1 and left ws1 down).
        for label, ids, senders in PREFIX_LISTS:
            value = numbered(ids)
            r = render_with(sh, out, shim, value)
            check(r.returncode == 0 and f"wrote {senders} sender(s), {len(ids)} token(s)" in r.stdout,
                  f"prefix ids, {label}: accepted, {senders} senders: rc={r.returncode} {(r.stdout + r.stderr)[:200]!r}")
            check(r.returncode == 0 and tool_accepts(value) and len(he.parse_senders(value)) == senders,
                  f"prefix ids, {label}: the tool accepts it too and counts {senders} senders")
            try:
                loaded = ws1.load_sender_tokens(str(tokens))
            except (OSError, ValueError) as exc:
                loaded = {"error": str(exc)}
            check({k: len(v) for k, v in loaded.items()} == {k: ids.count(k) for k in ids},
                  f"prefix ids, {label}: ws1 loads each sender's own tokens: {loaded if 'error' in loaded else ''}")
        for label, ids in PREFIX_TOO_MANY:
            r = render_with(sh, out, shim, numbered(ids))
            check(r.returncode == 1 and f"pair #{len(ids)}" in r.stdout + r.stderr and not tool_accepts(numbered(ids)),
                  f"prefix ids, {label}: renderer and tool both refuse, at pair #{len(ids)}: rc={r.returncode}")
        r = render_with(sh, out, shim, f"fw-01={T1},gw@site:2={T2}")
        good = tokens.read_bytes()
        for label, value in BAD.items():
            r = render_with(sh, out, shim, value)
            said = r.stdout + r.stderr
            check(r.returncode == 1, f"{label}: exit 1, got {r.returncode}")
            check(tokens.read_bytes() == good, f"{label}: the previous file is unchanged")
            check(not (out / ".tokens.new").exists(), f"{label}: no staging file is left")
            values = [x for pair in value.split(",") for x in pair.split("=") if x]
            check("pair #" in said and not any(v in said for v in values),
                  f"{label}: the message names the pair's position and no value: {said[:160]!r}")
        # The renderer accepts exactly the lists the tool accepts, on the boundary characters.
        for c in " =,.@:/+#$*\"'\\~!%&()[]{}|;<>?^`_-":
            for value in (f"a{c}b={T1}", f"fw-01={T1[:-1]}{c}"):
                ok = render_with(sh, out, shim, value).returncode == 0
                check(ok == tool_accepts(value), f"character {c!r} in {value[:5]!r}...: renderer and tool agree")


def tool_accepts(value: str) -> bool:
    try:
        he.parse_senders(value)
        return True
    except ValueError:
        return False


def test_strict_check_refuses_what_the_renderer_refuses() -> None:
    env = env_with_senders()
    f = {x.surface: x for x in cos.evaluate(cos.render("hardened", env, observability=True, renderer="yaml"))}
    check(f.get("sender-tokens") is not None and f["sender-tokens"].status == "CLOSED",
          f"a valid list is CLOSED sender-tokens: {f.get('sender-tokens')}")
    check(f["sender-tokens"].detail.startswith("2 "), f"it counts the senders: {f['sender-tokens'].detail}")
    for label, ids, senders in PREFIX_LISTS:  # good lists: the strict check passes what the renderer passes
        ok = {**env, he.SENDERS_VAR: numbered(ids)}
        g = {x.surface: x for x in cos.evaluate(cos.render("hardened", ok, observability=True, renderer="yaml"))}
        check(g["sender-tokens"].status == "CLOSED"
              and g["sender-tokens"].detail.startswith(f"{senders} sender(s), {len(ids)} per-sender ingest token(s)"),
              f"strict check, prefix ids, {label}: CLOSED, counts senders and tokens: {g['sender-tokens'].detail}")
    for label, value in BAD.items():
        bad = {**env, he.SENDERS_VAR: value}
        g = {x.surface: x for x in cos.evaluate(cos.render("hardened", bad, observability=True, renderer="yaml"))}
        s = g.get("sender-tokens")
        values = [x for pair in value.split(",") for x in pair.split("=") if x]
        check(s is not None and s.status == "OPEN", f"strict check, {label}: OPEN sender-tokens, got {s}")
        check(s is not None and "pair #" in s.detail and not any(v in s.detail for v in values),
              f"strict check, {label}: names the position, no value: {s.detail if s else None!r}")
    longest = {**env, he.SENDERS_VAR: f"{'i' * 31}={'t' * 512}"}
    h = {x.surface: x for x in cos.evaluate(cos.render("hardened", longest, observability=True, renderer="yaml"))}
    check(h["sender-tokens"].status == "CLOSED", "strict check: the longest id and token pass")
    demo = {x.surface for x in cos.evaluate(cos.render("demo", {}, observability=True, renderer="yaml"))}
    check("sender-tokens" not in demo, "the demo profile has no sender-tokens line (no renderer there)")
    saved = dict(os.environ)
    try:
        for k in list(he.SECRETS) + [he.SENDERS_VAR, "FENGARDE_SYSLOG_BIND", "FENGARDE_TLS_BIND"]:
            os.environ.pop(k, None)
        os.environ.update({**env, he.SENDERS_VAR: BAD["empty id"]})
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cos.main(["--renderer", "yaml", "--profile", "hardened", "--strict", "--observability"])
        check(rc == 1, f"--strict exits 1 on a bad sender list (make up-hardened stops before compose), got {rc}")
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_rules_agree_with_ws1() -> None:
    for code in range(0x20, 0x7f):
        c = chr(code)
        check(bool(he.SENDER_ID.fullmatch(f"a{c}b")) == bool(ws1._SENDER_ID_RE.match(f"a{c}b")),
              f"id character {c!r}: the tool and ws1 agree")
        tok = T1[:-1] + c
        if he.SENDER_TOKEN.fullmatch(tok):
            check(bool(ws1._SENDER_TOKEN_RE.match(tok)), f"token character {c!r}: accepted by the tool, so by ws1")
    for n, ok in ((31, False), (32, True), (512, True), (513, False)):
        check(bool(he.SENDER_TOKEN.fullmatch("a" * n)) == ok == bool(ws1._SENDER_TOKEN_RE.match("a" * n)),
              f"token length {n}: tool and ws1 agree")
    check(bool(ws1._SENDER_ID_RE.match("i" * 31)) and bool(ws1._SENDER_TOKEN_RE.match("t" * 512))
          and tool_accepts(f"{'i' * 31}={'t' * 512}"), "the longest id (31) and token (512): tool and ws1 accept")
    for n, ok in ((31, True), (32, False)):
        check(bool(he.SENDER_ID.fullmatch("a" * n)) == ok == bool(ws1._SENDER_ID_RE.match("a" * n)),
              f"id length {n}: tool and ws1 agree")
    check(he.MAX_TOKENS_PER_SENDER == ws1.MAX_TOKENS_PER_SENDER,
          f"tokens per sender: the tool allows {he.MAX_TOKENS_PER_SENDER}, ws1 {ws1.MAX_TOKENS_PER_SENDER}")
    script = SCRIPT.read_text(encoding="utf-8")
    check(f'-lt {ws1.MAX_TOKENS_PER_SENDER} ]' in script, "the renderer's per-sender limit is ws1's")
    for value, label in ((f"fw-01={T1},gw-02={T1}", "duplicate token"), (f" fw-01={T1}", "leading space"),
                         (f"fw-01={T1},fw-01={T1}", "token listed twice for one id")):
        try:
            he.parse_senders(value)
            check(False, f"the tool refuses a {label}")
        except ValueError:
            pass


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


def pairs_in(path: Path) -> list[tuple[str, str]]:
    line = next(x for x in path.read_text(encoding="utf-8").splitlines() if x.startswith(he.SENDERS_VAR + "="))
    return he.parse_sender_pairs(line.split("=", 1)[1])


def test_rotate_and_finish() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        run(["--write", str(path)])
        run(["--add-sender", "fw-01", "--env-file", str(path)])
        run(["--add-sender", "gw@site:2", "--env-file", str(path)])
        before = pairs_in(path)
        old = dict(before)["fw-01"]
        rc, out = run(["--rotate-sender", "fw-01", "--env-file", str(path)])
        after = pairs_in(path)
        new = [t for k, t in after if k == "fw-01"]
        check(rc == 0 and len(new) == 2 and new[0] == old and len(new[1]) == he.SENDER_TOKEN_LENGTH,
              f"rotate: the old token stays, a new one follows it: rc={rc}")
        check([p for p in after if p[0] != "fw-01"] == [p for p in before if p[0] != "fw-01"],
              "rotate changes no other sender")
        check(he.parse_senders(",".join(f"{k}={v}" for k, v in after))["fw-01"] == new[1],
              "parse_senders gives the newest token of a rotating sender")
        check(not any(t in out for _, t in after) and "fw-01" in out and "--finish-sender" in out,
              "rotate prints the id and the next step, never a token")
        rc, out = run(["--rotate-sender", "fw-01", "--env-file", str(path)])
        check(rc == 1 and pairs_in(path) == after and "in progress" in out, "a second rotation in progress is refused")
        rc, out = run(["--rotate-sender", "nobody", "--env-file", str(path)])
        check(rc == 1 and pairs_in(path) == after and "--add-sender" in out, "rotating an unknown sender is refused")
        rc, out = run(["--add-sender", "fw-01", "--env-file", str(path)])
        check(rc == 1 and pairs_in(path) == after, "--add-sender still refuses a registered id")
        rc, out = run(["--finish-sender", "fw-01", "--env-file", str(path)])
        check(rc == 0 and pairs_in(path) == [p for p in after if p[0] != "fw-01" or p[1] == new[1]],
              "finish keeps only the newest token, in its place")
        check(not any(t in out for _, t in after), "finish prints no token")
        rc, out = run(["--finish-sender", "fw-01", "--env-file", str(path)])
        check(rc == 0 and "nothing changed" in out, "finishing with one token: exit 0, nothing changed")
        check(run(["--finish-sender", "nobody", "--env-file", str(path)])[0] == 1, "finishing an unknown sender: exit 1")
        run(["--rotate-sender", "fw-01", "--env-file", str(path)])
        rc, _ = run(["--revoke-sender", "fw-01", "--env-file", str(path)])
        check(rc == 0 and all(k != "fw-01" for k, _ in pairs_in(path)), "revoke removes every token of a rotating sender")
        check(not (Path(tmp) / "hardened.env.new").exists(), "no staging file is left behind")
        check(not (Path(tmp) / "hardened.env.lock").exists(), "no lock is left behind")
        # check_only runs the same refusals and writes nothing; `changed` says whether a real run would write.
        snap = path.read_text(encoding="utf-8")
        for kw, want in ((dict(rotate="gw@site:2"), (0, True)), (dict(rotate="nobody"), (1, False)),
                         (dict(finish="gw@site:2"), (0, False)), (dict(add="gw@site:2"), (1, False)),
                         (dict(revoke="gw@site:2"), (0, True)), (dict(revoke="nobody"), (0, False))):
            r = he.edit_senders(path, check_only=True, **kw)
            check((r.code, r.changed) == want and path.read_text(encoding="utf-8") == snap,
                  f"check_only {kw}: {(r.code, r.changed)} == {want}, file unchanged: {r.message}")
        (Path(tmp) / "hardened.env.lock").write_text("1\n", encoding="utf-8")
        rc, out = run(["--rotate-sender", "gw@site:2", "--env-file", str(path)])
        check(rc == 1 and ".lock exists" in out and path.read_text(encoding="utf-8") == snap,
              f"a held lock refuses the change: rc={rc} {out[:120]!r}")
        # Re-review R3: check_only sees the held lock (and a leftover .new) like the real run.
        r = he.edit_senders(path, rotate="gw@site:2", check_only=True)
        check((r.code, r.changed) == (1, False) and ".lock exists" in r.message,
              f"check_only with a held lock: exit 1 like the real run: {r.message[:120]!r}")
        (Path(tmp) / "hardened.env.lock").unlink()
        (Path(tmp) / "hardened.env.new").write_text("", encoding="utf-8")
        r = he.edit_senders(path, rotate="gw@site:2", check_only=True)
        real = he.edit_senders(path, rotate="gw@site:2")
        check((r.code, r.changed) == (real.code, real.changed) == (1, False) and ".new exists" in r.message
              and path.read_text(encoding="utf-8") == snap, f"check_only with a leftover .new: like the real run: {r.message[:120]!r}")
        (Path(tmp) / "hardened.env.new").unlink()


def test_env_lock_releases_only_its_own() -> None:
    """Re-review R1/R2: the lock names its holder (PID, start time) and a run removes only its own lock."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "hardened.env"
        path.write_text("", encoding="utf-8")
        lock = he.lock_path(path)
        with he.env_lock(path):
            mine = lock.read_text(encoding="utf-8")
            check(re.fullmatch(rf"pid={os.getpid()} started=\S+ token=[0-9a-f]{{16}}\n", mine) is not None,
                  f"the lock holds pid, start time and a random token: {mine!r}")
            msg = he.locked_message(path) or ""
            check(f"held by pid {os.getpid()} since " in msg, f"the refusal names the holder: {msg[:140]!r}")
            try:
                with he.env_lock(path):
                    pass
                second = "entered"
            except he.EnvLocked as exc:
                second = str(exc)
            check(second != "entered" and lock.read_text(encoding="utf-8") == mine,
                  "a second run is refused and leaves the first run's lock in place")
            # The operator deletes the live lock by hand; another run takes a new one before this run ends.
            lock.unlink()
            other = "pid=99999 started=2026-12-09T16:00:00+0100 token=" + "b" * 16 + "\n"  # low entropy: no secret-scanner hit
            lock.write_text(other, encoding="utf-8")
        check(lock.exists() and lock.read_text(encoding="utf-8") == other,
              "leaving the block does not remove another run's lock")
        lock.unlink()
        with he.env_lock(path):
            pass
        check(not lock.exists(), "leaving the block removes this run's own lock")
        check(he.locked_message(path) is None, "no lock: no refusal")
        # Re-check N1: the PID line cannot be written. O_EXCL made the file this run's own, so it goes too.
        real_fdopen = os.fdopen

        class FailingWrite:
            def __init__(self, fd: int, *a: object, **k: object) -> None:
                self.fh = real_fdopen(fd, "w", encoding="utf-8")  # closed on exit, so Windows can unlink

            def __enter__(self) -> "FailingWrite":
                return self

            def __exit__(self, *exc: object) -> None:
                self.fh.close()

            def write(self, text: str) -> int:
                raise OSError(28, "No space left on device")
        he.os.fdopen = FailingWrite  # type: ignore[assignment]
        try:
            try:
                with he.env_lock(path):
                    pass
                raised = "nothing"
            except OSError as exc:
                raised = type(exc).__name__
            r = he.edit_senders(path, add="fw-01")
        finally:
            he.os.fdopen = real_fdopen
        check(raised == "OSError" and not lock.exists(), f"a failed PID-line write raises and removes its own lock: {raised}")
        check((r.code, r.changed) == (1, False) and "cannot lock" in r.message and not lock.exists()
              and he.SENDERS_VAR not in path.read_text(encoding="utf-8"),
              f"edit_senders after a failed PID-line write: exit 1, nothing changed, no lock left: {r.message[:100]!r}")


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
    for fn in (test_tokens_reach_only_the_renderer, test_renderer_script, test_renderer_runs,
               test_strict_check_refuses_what_the_renderer_refuses, test_rules_agree_with_ws1,
               test_add_and_revoke, test_rotate_and_finish, test_env_lock_releases_only_its_own,
               test_refusals_change_nothing, test_old_env_file_without_the_variable):
        fn()
    if FAILS:
        print("[FAIL] sender tokens:", *FAILS, sep="\n  - ")
        sys.exit(1)
    print("[OK] sender tokens (S3b h): tokens reach only the ingest-sender-tokens renderer (built-in renderer"
          f"{' and docker compose config' if shutil.which('docker') else ''}); ws1 gets a read-only file and restarts "
          "when it changes; the renderer waits for the volume guard, has no network and refuses every bad list "
          f"{'(run with sh) ' if shutil.which('sh') else ''}without touching the last good file; --strict refuses the same lists; "
          "tool, renderer and ws1 agree on the rules; strict check 0 OPEN; --add-sender/--revoke-sender "
          "rewrite the env file owner-only, refuse duplicates, are idempotent and never print a token; "
          "--rotate-sender/--finish-sender rotate one sender with an overlap (up to ws1's 4 tokens per id)")
