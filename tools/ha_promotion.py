"""Host-side helpers for the HA kill tools: time a Redis Sentinel promotion, and wait for the replicas first.

The two HA host tools (tools/sentinel_failover_live.py, tools/chaos_failover_test.py) each kill the current
master. Claim row cap-ha (docs/claims.yml) says the promotion is under 8 s, CI-enforced (this module is the
enforcement). The 2026-10-23 recorded runs counted 5-7 s in whole seconds by polling Sentinel for the new master.

Timing: from the killed container's exit (`docker inspect` State.FinishedAt) to the earliest `+switch-master`
any Sentinel logs (`docker logs --timestamps`). Both ends are stamped by the Docker daemon, so a host clock that
drifts from the daemon's (Docker Desktop and WSL2 run the daemon in a VM) does not enter the number, and neither
does the CLI's own delay. `+switch-master` is when clients are pointed at the new master; it comes after
`+promoted-slave` and after the other replicas are reconfigured, so it is the later, conservative end.

Bound: 8 s or more fails (the bound in that row). Outside the 5-7 s seen so far it passes with a warning: under
5 s, and from 7 s up to 8 s (the upper edge). Both warnings are also printed as GitHub `::warning::`
annotations, so a green CI run still shows them on its summary page. Under 5 s has been recorded at the same
settings (Sentinel counts its 5 s down-after from the master's last good
reply, up to a ping period before the kill; docs/design/ws8-shared-correlator-state.md lists 2.9 s under
load).

A failure also says whether the Sentinels split their votes (`why_slow`). That does not excuse it: a split vote fails like
any other slow promotion.

Replicas: the 2026-10-23 rounds waited for `connected_slaves:2` before each kill. A node restarted after the
previous kill boots as a master and is re-synced as a replica only after Sentinel converts it; a kill before
that leaves the election waiting on a replica that is still syncing. `replicas_attached` waits until the master
lists two replicas whose link state is `online` (a replica still in its initial sync is listed, but not online).
"""
from __future__ import annotations

import datetime as _dt
import re
import subprocess
import time
from typing import Callable, Iterable

SENTINELS = ("siem-sentinel-ha-1", "siem-sentinel-ha-2", "siem-sentinel-ha-3")
FAIL_AT_S = 8.0
WARN_UNDER_S = 5.0
WARN_FROM_S = 7.0

# RFC 3339 with up to nanoseconds, UTC "Z", as `docker logs -t` and `docker inspect` print it.
_TS = r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z"
# e.g. 2026-12-15T18:00:06.123456789Z 1:X 15 Dec 2026 18:00:06.120 # +switch-master mymaster 172.28.0.11 6379 ...
_LINE = re.compile(r"^" + _TS + r"\s.*\+switch-master\s")
_STAMP = re.compile(r"^" + _TS + r"$")
# ... # +sdown master mymaster 172.28.0.11 6379 | # +vote-for-leader <id> 7 | # -failover-abort-not-elected master ...
_EVENT = re.compile(r"^" + _TS + r"\s.*?\s([+-](?:sdown|odown|try-failover|vote-for-leader|elected-leader|"
                    r"failover-abort-not-elected|switch-master|tilt))\s+(\S+)")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def _epoch(date_s: str, frac: str | None) -> float:
    base = _dt.datetime.strptime(date_s, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc)
    return base.timestamp() + (float("0." + frac) if frac else 0.0)


def parse_stamp(text: str) -> float | None:
    """Epoch seconds of one RFC 3339 UTC timestamp, or None (also for Docker's zero time, year 0001)."""
    m = _STAMP.match(text.strip())
    if not m or m.group(1).startswith("0001-"):
        return None
    return _epoch(m.group(1), m.group(2))


def switch_times(text: str) -> list[float]:
    """Epoch seconds of every `+switch-master` line in `docker logs -t` output."""
    out = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if m:
            out.append(_epoch(m.group(1), m.group(2)))
    return out


def first_switch_after(kill_epoch: float, logs: Iterable[str]) -> float | None:
    """Seconds from the kill to the earliest `+switch-master` at or after it, across all Sentinel logs."""
    times = [t for text in logs for t in switch_times(text) if t >= kill_epoch]
    return min(times) - kill_epoch if times else None


def election_events(text: str, kill_epoch: float) -> dict[str, float]:
    """First time (seconds after the kill) of each election event in one Sentinel's `docker logs -t` output.

    A vote is stored as `voted:<first 8 characters of the id>`."""
    out: dict[str, float] = {}
    for line in text.splitlines():
        m = _EVENT.match(line.strip())
        if not m:
            continue
        t = _epoch(m.group(1), m.group(2)) - kill_epoch
        name = m.group(3)
        if t < 0 or (name in ("+sdown", "+odown") and m.group(4) != "master"):
            continue
        out.setdefault(name if name != "+vote-for-leader" else f"voted:{m.group(4)[:8]}", round(t, 3))
    return out


def is_split(events: dict[str, dict[str, float]]) -> bool:
    """True when an election ended without a leader: a Sentinel gave up its own try before the first
    `+switch-master`. (A Sentinel that lost to another one stops without that line once the switch is announced.)"""
    switches = [e["+switch-master"] for e in events.values() if "+switch-master" in e]
    end = min(switches) if switches else float("inf")
    return any(e.get("-failover-abort-not-elected", float("inf")) < end for e in events.values())


def logs_since(name: str, kill_epoch: float, run: Runner = subprocess.run) -> str:
    r = run(["docker", "logs", "--timestamps", "--since", f"{kill_epoch - 1:.3f}", name],
            capture_output=True, text=True, timeout=30)
    return (r.stdout or "") + "\n" + (r.stderr or "")


def killed_at(container: str, run: Runner = subprocess.run) -> float | None:
    """When `container` exited, on the Docker daemon's clock (State.FinishedAt), or None."""
    r = run(["docker", "inspect", "-f", "{{.State.FinishedAt}}", container],
            capture_output=True, text=True, timeout=30)
    return parse_stamp(r.stdout) if r.returncode == 0 else None


def measure(kill_epoch: float, wait_s: float = 30.0, run: Runner = subprocess.run,
            sleep: Callable[[float], None] = time.sleep) -> float | None:
    """Promotion time for the kill at `kill_epoch`, or None if no Sentinel logged a switch within `wait_s`."""
    since = f"{kill_epoch - 1:.3f}"
    deadline = time.monotonic() + wait_s
    while True:
        logs = []
        for name in SENTINELS:
            r = run(["docker", "logs", "--timestamps", "--since", since, name],
                    capture_output=True, text=True, timeout=30)
            logs.append((r.stdout or "") + "\n" + (r.stderr or ""))  # redis logs to stdout; keep stderr too
        seconds = first_switch_after(kill_epoch, logs)
        if seconds is not None or time.monotonic() >= deadline:
            return seconds
        sleep(1)


def why_slow(kill_epoch: float, run: Runner = subprocess.run) -> str:
    """One sentence from the Sentinel logs that tells a split vote from a promotion that was slow for another reason."""
    events = {name: election_events(logs_since(name, kill_epoch, run=run), kill_epoch) for name in SENTINELS}
    tried = sum("+try-failover" in e for e in events.values())
    if is_split(events):
        first = min(e["-failover-abort-not-elected"] for e in events.values() if "-failover-abort-not-elected" in e)
        return (f"SPLIT VOTE: {tried} Sentinels stood for election and none was elected (first gave up after "
                f"{first:.2f} s; the next try comes after 2 x failover-timeout). With Sentinel 3 set later than the other "
                "two (infra/docker-compose.ha.yml) this should not happen: check what it runs with.")
    if any("+tilt" in e for e in events.values()):
        return "No split vote. A Sentinel went into TILT (its clock or its event loop stood still)."
    down = [e["+sdown"] for e in events.values() if "+sdown" in e]
    return ("No split vote in the Sentinel logs. "
            + (f"The Sentinels saw the master down after {min(down):.2f} to {max(down):.2f} s." if down
               else "No Sentinel saw the master down."))


def report(container: str, host_kill_epoch: float, run: Runner = subprocess.run) -> int:
    """Print the measured promotion and its verdict: 1 when untimed or >= FAIL_AT_S, else 0."""
    start = killed_at(container, run=run)
    clock = "container exit (daemon clock)"
    if start is None:
        start, clock = host_kill_epoch, "host clock before docker kill (FinishedAt unreadable)"
    seconds = measure(start, run=run)
    if seconds is None:
        print("[FAIL] promotion time: no Sentinel logged +switch-master after the kill, so it could not be "
              "timed (claim row cap-ha: under 8 s, CI-enforced).")
        print(f"       {why_slow(start, run=run)}")
        return 1
    what = f"promotion took {seconds:.2f} s ({clock} to +switch-master)"
    if seconds >= FAIL_AT_S:
        print(f"[FAIL] {what}; claim row cap-ha says under {FAIL_AT_S:.0f} s, CI-enforced.")
        print(f"       {why_slow(start, run=run)}")
        return 1
    if seconds < WARN_UNDER_S:
        print(f"[OK] {what}. WARNING: faster than the 5-7 s seen so far (the bound is {FAIL_AT_S:.0f} s).")
        print(f"::warning title=HA promotion under 5 s::{what}; outside the 5-7 s seen so far")
        return 0
    if seconds >= WARN_FROM_S:
        print(f"[OK] {what}. WARNING: at the upper edge ({FAIL_AT_S:.0f} s fails).")
        print(f"::warning title=HA promotion at the upper edge::{what}; {FAIL_AT_S:.0f} s or more fails")
        return 0
    print(f"[OK] {what}, under the {FAIL_AT_S:.0f} s bound and inside the 5-7 s seen so far.")
    return 0


def replicas_attached(ws4: str, want: int = 2, wait_s: float = 90.0, run: Runner = subprocess.run,
                      sleep: Callable[[float], None] = time.sleep) -> int | None:
    """Wait until the current master lists `want` replicas with link state `online`, asked from inside `ws4`
    (the HA Redis nodes are not host-published). Returns the last count seen, or None if it could never be read."""
    code = (
        "import os;from redis.sentinel import Sentinel;"
        "h=[(p.split(':')[0],int(p.split(':')[1])) "
        "for p in os.environ['REDIS_SENTINEL_HOSTS'].split(',')];"
        "pw=os.environ.get('REDIS_PASSWORD') or None;"
        "s=Sentinel(h,password=pw,socket_timeout=1);"
        "m=s.master_for(os.getenv('REDIS_SENTINEL_MASTER','mymaster'),password=pw,socket_timeout=2);"
        "i=m.info('replication');"
        "print(sum(1 for k,v in i.items() if k.startswith('slave') and isinstance(v,dict) and v.get('state')=='online'))"
    )
    deadline = time.monotonic() + wait_s
    seen: int | None = None
    while True:
        r = run(["docker", "exec", ws4, "python", "-c", code], capture_output=True, text=True, timeout=30)
        if r.returncode == 0 and r.stdout.strip().isdigit():
            seen = int(r.stdout.strip())
            if seen >= want:
                return seen
        if time.monotonic() >= deadline:
            return seen
        sleep(2)
