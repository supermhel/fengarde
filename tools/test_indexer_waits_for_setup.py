"""ws3-indexer must not start before the index templates and retention policies are installed. No Docker needed.

Both apply only to an index created after them, and ws3-indexer is the only service that creates indexes. When it won
the race on a fresh install, `seal-receipts-*` got `text` ids and every evidence export of that day answered 409.

1. In every combination of compose files that is documented, ws3-indexer waits for the setup job of that combination
   with `service_completed_successfully`. The job is one-shot, active in the same profile, runs infra/provision.sh and
   writes to an OpenSearch that ws3-indexer uses. Controls: each file losing the dependency, or making it optional
   (`required: false`: compose then goes on when the job fails), is noticed.
2. infra/provision.sh, run with a stand-in for curl: it repeats what failed once, and when it gives up it says why and
   what to do, and exits 1. A job that never ended or failed without a word would hold the indexer back unexplained.

Run: python tools/test_indexer_waits_for_setup.py
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_open_surfaces import RenderError, render_yaml  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "infra"
BASE = "docker-compose.yml"
#: name -> (overlay files on top of the base file, compose profiles)
STACKS: dict[str, tuple[list[str], set[str]]] = {
    "base": ([], set()),
    "homelab": (["docker-compose.homelab.yml"], set()),
    "TLS": (["docker-compose.tls.yml"], set()),
    "hardened": (["docker-compose.tls.yml", "docker-compose.hardened.yml"], set()),
    "load test": (["docker-compose.loadtest.yml"], set()),
    "HA": (["docker-compose.ha.yml"], {"ha"}),
    "HA proof": (["docker-compose.ha.yml", "docker-compose.ws8-ha-proof.yml"], {"ha"}),
}
OPTIONAL = ", required: false }\n"
FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def render(infra: Path, stack: str) -> dict:
    """The merged services of one stack; variables that a file requires get a stand-in value."""
    overlays, profiles = STACKS[stack]
    env: dict[str, str] = {}
    while True:
        try:
            return render_yaml([infra / f for f in (BASE, *overlays)], env, profiles)["services"]
        except RenderError as exc:
            missing = re.match(r"required variable (\w+) is missing", str(exc))
            if not missing or missing[1] in env:
                raise
            env[missing[1]] = "x" * 40


def problems(services: dict) -> list[str]:
    """Why ws3-indexer could start before the setup is done in this stack (empty: it cannot)."""
    indexer = services["ws3-indexer"]
    jobs = [n for n, s in services.items() if any("provision.sh" in str(v) for v in s.get("volumes") or [])]
    if len(jobs) != 1:
        return [f"expected one setup job in this profile, found {jobs}"]
    job, bad = services[jobs[0]], []
    wait = (indexer.get("depends_on") or {}).get(jobs[0], {})
    condition = wait.get("condition")
    if condition != "service_completed_successfully":
        bad.append(f"ws3-indexer does not wait until {jobs[0]} has succeeded (condition: {condition})")
    if wait.get("required", True) not in (True, "true"):
        bad.append(f"ws3-indexer starts even when {jobs[0]} has failed (required: {wait['required']})")
    if str(job.get("restart")) != "no":
        bad.append(f"{jobs[0]} is not one-shot (restart: {job.get('restart')})")
    target = (job.get("environment") or {}).get("OPENSEARCH_URL", "http://opensearch:9200")  # the script's default
    if target not in indexer["environment"].get("OPENSEARCH_URL", "").split(","):
        bad.append(f"{jobs[0]} writes to {target}, which ws3-indexer does not use")
    gone = [d for d in indexer.get("depends_on") or {} if d not in services]
    if gone:
        bad.append(f"ws3-indexer waits for services this profile does not run: {gone}")
    return bad


def test_compose() -> None:
    known = {f for overlays, _ in STACKS.values() for f in overlays} | {BASE}
    for path in sorted(INFRA.glob("docker-compose*.yml")):
        if re.search(r"^  ws3-indexer:", path.read_text(encoding="utf-8"), re.M):
            check(path.name in known, f"{path.name} changes ws3-indexer but is in no stack of this test: add it")
    for stack in STACKS:
        for bad in problems(render(INFRA, stack)):
            FAILS.append(f"{stack}: {bad}")


def test_compose_controls() -> None:
    """The check notices when a file loses the dependency or makes it optional."""
    line = re.compile(r"^ +provision(?:-ha)?: \{ ?condition: service_completed_successfully ?\}\n", re.M)
    for name, hit in ((BASE, {"base", "homelab", "TLS", "hardened", "load test"}), ("docker-compose.ha.yml", {"HA", "HA proof"})):
        with tempfile.TemporaryDirectory() as tmp:
            for path in INFRA.glob("docker-compose*.yml"):
                shutil.copy(path, tmp)
            shipped = (INFRA / name).read_text(encoding="utf-8")
            for what, new in (("without the line", ""), ("with required: false", OPTIONAL)):
                text, n = line.subn(lambda m: m[0].replace("}\n", new) if new else "", shipped)
                check(n == 1, f"control: {name} must hold the dependency exactly once, found {n}")
                (Path(tmp) / name).write_text(text, encoding="utf-8")
                noticed = {s for s in STACKS if problems(render(Path(tmp), s))}
                check(noticed == hit, f"control: {what} in {name}, expected {sorted(hit)}, got {sorted(noticed)}")


#: Stands in for curl. $FAKE: ok | down (no answer) | hiccup (the first PUT of everything fails) | refuse (400 on one
#: template) | html (200 without "acknowledged") | exists (policies are there, updated through _seq_no).
FAKE_CURL = r"""#!/bin/sh
url=; put=; for a; do case "$a" in http*) url="$a" ;; PUT) put=1 ;; esac; done
echo "${put:+PUT }$url" >> "$FAKE_LOG"
case " $* " in *" --max-time "*) ;; *) echo "NO TIME LIMIT $url" >> "$FAKE_LOG" ;; esac
case "$FAKE" in
  down) echo "curl: (7) Failed to connect" >&2; exit 7 ;;
  hiccup) if [ -n "$put" ]; then seen="$FAKE_LOG.$(echo "$url" | tr -c 'a-zA-Z0-9\n' _)"
            [ -e "$seen" ] || { : > "$seen"; echo '{"error":"not ready"}'; exit 22; }; fi ;;
  refuse) case "$url" in */_index_template/alerts) echo '{"error":"unknown field [oops]"}'; exit 22 ;; esac ;;
  html) case "$url" in */_index_template/*) echo '<html>login</html>'; exit 0 ;; esac ;;
  exists) case "$put $url" in "1 "*if_seq_no=7*if_primary_term=2) ;;
            "1 "*/policies/*) echo '{"error":"version conflict"}'; exit 22 ;; esac ;;
esac
case "$put $url" in " "*/policies/*) echo '{"_id":"x","_seq_no":7,"_primary_term":2}' ;; *) echo '{"acknowledged":true}' ;; esac
"""


def provision(mode: str) -> tuple[int, str, list[str]]:
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in (("curl", FAKE_CURL), ("sleep", "#!/bin/sh\n")):
            (Path(tmp) / name).write_text(text, encoding="utf-8")
            (Path(tmp) / name).chmod(0o755)
        log = Path(tmp) / "log"
        env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}", FAKE=mode, FAKE_LOG=str(log),
                   PROVISION_WAIT_S="1", OPENSEARCH_URL="http://store:9200")
        for name in ("OPENSEARCH_USERNAME", "OPENSEARCH_CA_FILE"):
            env.pop(name, None)
        try:
            r = subprocess.run(["sh", str(INFRA / "provision.sh")], env=env, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            return -1, "still running after 60 s", []
        return r.returncode, r.stdout + r.stderr, log.read_text(encoding="utf-8").splitlines()


def test_provision_script() -> None:
    if sys.platform == "win32" or not shutil.which("sh"):
        print("  (skip) provision.sh run: needs a POSIX sh (runs in CI)")
        return
    for mode in ("ok", "hiccup", "exists"):
        code, out, calls = provision(mode)
        check(code == 0 and "Provisioning complete." in out, f"provision.sh [{mode}]: exit {code}: {out}")
        endless = [c for c in calls if c.startswith("NO TIME LIMIT")]
        check(not endless, f"provision.sh [{mode}]: a store that never answers would hold the setup for ever: {endless}")
        want = {p.stem.removeprefix("ism-") for p in (ROOT / "contracts" / "opensearch-mappings").glob("*.json")}
        put = {c.split("/")[-1].split("?")[0] for c in calls if c.startswith("PUT ")}
        check(put == want, f"provision.sh [{mode}] installs every mapping file, difference: {put ^ want}")
    for mode, reason in (("down", "no answer from OpenSearch at http://store:9200 within 1 s: curl: (7)"),
                         ("refuse", 'template alerts: rejected by OpenSearch at http://store:9200: {"error":"unknown'),
                         ("html", "template events-common: not acknowledged by OpenSearch: <html>login")):
        code, out, calls = provision(mode)
        check(code == 1, f"provision.sh [{mode}] exits 1, got {code}")
        check(f"provision: FAILED: {reason}" in out, f"provision.sh [{mode}] names the reason, got: {out}")
        check("ws3-indexer starts only after this job has succeeded" in out and "run the same 'up -d' again" in out,
              f"provision.sh [{mode}] says what is held back and what to do, got: {out}")
        check("Provisioning complete." not in out, f"provision.sh [{mode}] does not claim success")


def main() -> int:
    test_compose()
    test_compose_controls()
    test_provision_script()
    if FAILS:
        print("[FAIL] ws3-indexer waits for the setup:", *FAILS, sep="\n  - ")
        return 1
    print(f"[OK] ws3-indexer waits for the setup job in {len(STACKS)} stacks ({', '.join(STACKS)}); provision.sh repeats "
          "what failed once and names the reason when it gives up")
    return 0


if __name__ == "__main__":
    sys.exit(main())
