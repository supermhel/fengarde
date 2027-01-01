"""Zero-infra checks for the HA live lane's host side (CI job ha-live, claim row cap-ha).

    python tools/test_ha_promotion.py

  tools/ha_promotion.py      times container exit (State.FinishedAt) -> earliest +switch-master, both on the
                             daemon's clock; fails at 8 s or more, warns under 5 s; waits for 2 replicas
  sentinel_failover_live.py  a skip is 0, or 1 under FENGARDE_E2E_STRICT; nothing is killed on a skip or
  chaos_failover_test.py     with fewer than 2 replicas; after the probe's [OK] the promotion verdict decides

No Docker: every `docker` call goes to a fake. Stdlib only.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chaos_failover_test  # noqa: E402
import ha_promotion  # noqa: E402
import sentinel_failover_live  # noqa: E402

CASES: list[Callable[[], None]] = []
KILL = 1_781_546_400.0  # 2026-06-15T18:00:00Z
TS = "2026-06-15T18:00:0{s}.{frac}Z"


def case(fn: Callable[[], None]) -> Callable[[], None]:
    CASES.append(fn)
    return fn


def _switch(sec: int, frac: str = "500000000") -> str:
    return (f"{TS.format(s=sec, frac=frac)} 1:X 15 Jun 2026 18:00:0{sec}.500 # +switch-master mymaster "
            f"172.28.0.11 6379 172.28.0.12 6379")


def _done(rc: int = 0, out: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], rc, out, "")


@case
def parses_docker_timestamps_and_ignores_other_lines():
    text = "\n".join([
        f"{TS.format(s=1, frac='0')} 1:X 15 Jun 2026 18:00:01.000 # +sdown master mymaster 172.28.0.11 6379",
        _switch(6, "250000000"),
        "garbage line",
        "2026-06-15T18:00:09Z 1:X # +switch-master mymaster 172.28.0.12 6379 172.28.0.13 6379",
    ])
    got = ha_promotion.switch_times(text)
    assert [round(t - KILL, 3) for t in got] == [6.25, 9.0], got


@case
def earliest_switch_after_the_kill_across_sentinels():
    before = "2026-06-15T17:59:00.000000000Z 1:X # +switch-master mymaster a 6379 b 6379"  # an earlier failover
    secs = ha_promotion.first_switch_after(KILL, [before + "\n" + _switch(7), _switch(6), ""])
    assert secs is not None and abs(secs - 6.5) < 1e-6, secs
    assert ha_promotion.first_switch_after(KILL, [before, ""]) is None


@case
def stamps_parse_and_docker_zero_time_is_none():
    assert ha_promotion.parse_stamp("2026-06-15T18:00:00.25Z\n") == KILL + 0.25
    assert ha_promotion.parse_stamp("2026-06-15T18:00:00Z") == KILL
    assert ha_promotion.parse_stamp("0001-01-01T00:00:00Z") is None
    assert ha_promotion.parse_stamp("") is None


def _docker(finished: str | None, switch_sec: int | None):
    """Fake `docker` for report(): inspect gives FinishedAt (or fails), logs give one switch line (or none)."""
    def run(cmd, **_kw):
        if cmd[1] == "inspect":
            return _done(0, finished + "\n") if finished else _done(1)
        return _done(0, _switch(switch_sec) if switch_sec is not None else "")
    return run


@case
def measure_reads_every_sentinel_and_retries_until_a_switch():
    calls: list[list[str]] = []
    rounds = {"n": 0}

    def run(cmd, **_kw):
        calls.append(cmd)
        if cmd[-1] == ha_promotion.SENTINELS[0]:
            rounds["n"] += 1
        found = rounds["n"] >= 2 and cmd[-1] == ha_promotion.SENTINELS[2]
        return _done(0, _switch(6) if found else "")

    secs = ha_promotion.measure(KILL, wait_s=60, run=run, sleep=lambda _s: None)
    assert secs is not None and abs(secs - 6.5) < 1e-6, secs
    assert {c[-1] for c in calls} == set(ha_promotion.SENTINELS)
    assert all(c[:4] == ["docker", "logs", "--timestamps", "--since"] for c in calls)


@case
def report_times_from_the_daemon_clock_and_fails_only_at_eight_seconds():
    # The host clock (KILL + 100) is far off; FinishedAt (the daemon clock) is what the switch is timed from.
    exit_at = TS.format(s=1, frac="0")
    assert ha_promotion.report("c", KILL + 100, run=_docker(exit_at, 6)) == 0      # 5.5 s
    assert ha_promotion.report("c", KILL + 100, run=_docker(exit_at, 5)) == 0      # 4.5 s: warns, passes
    assert ha_promotion.report("c", KILL + 100, run=_docker(exit_at, 8)) == 0      # 7.5 s: upper-edge warning
    assert ha_promotion.report("c", KILL + 100, run=_docker(exit_at, 9)) == 1      # 8.5 s: fails
    # FinishedAt unreadable: falls back to the host epoch.
    assert ha_promotion.report("c", KILL, run=_docker(None, 7)) == 0               # 7.5 s
    assert ha_promotion.report("c", KILL, run=_docker(None, 8)) == 1               # 8.5 s
    orig = ha_promotion.measure
    try:
        ha_promotion.measure = lambda *_a, **_k: None  # type: ignore[assignment]
        assert ha_promotion.report("c", KILL, run=_docker(exit_at, 6)) == 1        # untimed
    finally:
        ha_promotion.measure = orig  # type: ignore[assignment]


def _log(at: float, event: str) -> str:
    sec, ms = divmod(round(at * 1000), 1000)
    return f"2026-06-15T18:{sec // 60:02d}:{sec % 60:02d}.{ms:03d}Z 1:X 15 Jun 2026 18:00:00.000 # {event}"


MASTER_ARGS = "master mymaster 172.28.0.11 6379"


def _sentinel_log(own: str, voted: str, down: float, lost: bool, switch: float) -> str:
    lines = [_log(down, f"+sdown {MASTER_ARGS}"), _log(down, "+sdown slave 172.28.0.12:6379 172.28.0.12 6379 @ mymaster"),
             _log(down + 0.1, f"+vote-for-leader {voted * 40} 5")]
    if own == voted:
        lines.insert(2, _log(down + 0.09, f"+try-failover {MASTER_ARGS}"))
    if lost:
        lines.append(_log(down + 10.8, f"-failover-abort-not-elected {MASTER_ARGS}"))
    return "\n".join([*lines, _log(switch, "+switch-master mymaster 172.28.0.11 6379 172.28.0.12 6379")])


@case
def a_split_vote_is_told_from_an_elected_and_from_a_slow_promotion():
    def events(*logs: str) -> dict:
        return {str(i): ha_promotion.election_events(t, KILL) for i, t in enumerate(logs)}
    # CI run 51747111449: all three vote for themselves within 50 ms, all give up, the next election is 40 s later.
    split = [_sentinel_log(x, x, 5.2 + d, True, 46.97) for x, d in (("a", 0.0), ("b", 0.03), ("c", 0.04))]
    assert ha_promotion.is_split(events(*split))
    # Two stand, the third votes for one of them: elected at once.
    two = [_sentinel_log("a", "a", 5.0, False, 6.2), _sentinel_log("b", "b", 5.0, False, 6.2),
           _sentinel_log("c", "a", 5.0, False, 6.2)]
    assert not ha_promotion.is_split(events(*two))
    # The loser of a decided election may give up after the switch: no split.
    late = [two[0], two[1] + "\n" + _log(15.9, f"-failover-abort-not-elected {MASTER_ARGS}"), two[2]]
    assert not ha_promotion.is_split(events(*late))
    first = ha_promotion.election_events(split[0], KILL)
    assert first["+sdown"] == 5.2 and first["voted:aaaaaaaa"] == 5.3, first
    # An event of an earlier failover does not count.
    assert ha_promotion.election_events(split[0], KILL + 60) == {}


@case
def a_split_vote_still_fails_and_is_named():
    import contextlib
    import io

    def docker(logs: dict[str, str]):
        def run(cmd, **_k):
            return _done(0, "2026-06-15T18:00:00Z\n") if cmd[1] == "inspect" else _done(0, logs[cmd[-1]])
        return run
    split = {s: _sentinel_log(x, x, 5.2, True, 46.97) for s, x in zip(ha_promotion.SENTINELS, "abc")}
    slow = {s: _sentinel_log(x, "a", 12.0, False, 13.2) for s, x in zip(ha_promotion.SENTINELS, "abc")}
    for logs, want in ((split, "SPLIT VOTE: 3 Sentinels"), (slow, "No split vote")):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert ha_promotion.report("c", KILL, run=docker(logs)) == 1
        assert want in buf.getvalue(), buf.getvalue()


@case
def warnings_are_github_annotations_and_only_outside_five_to_seven():
    import contextlib
    import io
    exit_at = TS.format(s=1, frac="0")
    for switch, want in ((5, True), (6, False), (8, True)):     # 4.5 s, 5.5 s, 7.5 s
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert ha_promotion.report("c", KILL, run=_docker(exit_at, switch)) == 0
        assert ("::warning " in buf.getvalue()) is want, (switch, buf.getvalue())


@case
def replica_probe_counts_only_online_links():
    code = []
    ha_promotion.replicas_attached("ws4", wait_s=0, run=lambda cmd, **k: code.append(cmd[-1]) or _done(0, "2\n"))
    assert "state')=='online'" in code[0] and "connected_slaves" not in code[0], code


@case
def replicas_wait_until_two_or_gives_up():
    answers = iter(["1\n", "garbage", "2\n"])
    got = ha_promotion.replicas_attached("ws4", run=lambda *a, **k: _done(0, next(answers)), sleep=lambda _s: None)
    assert got == 2, got
    got = ha_promotion.replicas_attached("ws4", wait_s=0, run=lambda *a, **k: _done(0, "1\n"))
    assert got == 1, got
    got = ha_promotion.replicas_attached("ws4", wait_s=0, run=lambda *a, **k: _done(1))
    assert got is None, got


class _FakeDocker:
    """Answers the host tools' `docker` calls for one run: either a missing stack or a full kill round."""

    def __init__(self, stack_up: bool, probe_verdict: str = "[OK] fine"):
        self.stack_up, self.verdict, self.killed = stack_up, probe_verdict, False
        self.cmds: list[tuple[str, ...]] = []

    def sh(self, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
        self.cmds.append(args)
        sub = args[1]
        if sub == "version":
            return _done(0)
        if not self.stack_up:
            return _done(1)
        if sub == "kill":
            self.killed = True
            return _done(0)
        if sub == "exec" and "python" in args and "-c" in args:
            return _done(0, "172.28.0.11\n")
        if sub == "exec" and args[-1].startswith("grep -c"):
            return _done(0, "1" if self.killed else "0")
        if sub == "exec" and args[-1].startswith("cat"):
            return _done(0, "READY-FOR-KILL\n" + (self.verdict if self.killed else ""))
        return _done(0)


def _run_tool(mod, fake: _FakeDocker, strict: bool, promotion_rc: int = 0, replicas: int | None = 2) -> int:
    hp = mod.ha_promotion
    saved = (mod.sh, mod._STRICT, mod.time.sleep, hp.report, hp.replicas_attached)
    try:
        mod.sh, mod._STRICT = fake.sh, strict
        mod.time.sleep = lambda _s: None
        hp.report = lambda _container, _kill: promotion_rc
        hp.replicas_attached = lambda _ws4: replicas
        return mod.main()
    finally:
        mod.sh, mod._STRICT, mod.time.sleep, hp.report, hp.replicas_attached = saved


TOOLS = (sentinel_failover_live, chaos_failover_test)


@case
def missing_stack_skips_or_fails_under_strict_and_kills_nothing():
    for mod in TOOLS:
        for strict, want in ((False, 0), (True, 1)):
            fake = _FakeDocker(stack_up=False)
            assert _run_tool(mod, fake, strict) == want, (mod.__name__, strict)
            assert not any(c[1] in ("kill", "start") for c in fake.cmds), (mod.__name__, fake.cmds)


@case
def fewer_than_two_replicas_is_a_skip_and_kills_nothing():
    for mod in TOOLS:
        for replicas in (1, None):
            for strict, want in ((False, 0), (True, 1)):
                fake = _FakeDocker(stack_up=True)
                assert _run_tool(mod, fake, strict, replicas=replicas) == want, (mod.__name__, replicas, strict)
                assert not any(c[1] in ("kill", "start", "cp") for c in fake.cmds), (mod.__name__, fake.cmds)


@case
def promotion_verdict_decides_after_an_ok_probe():
    for mod in TOOLS:
        for promotion_rc in (0, 1):
            fake = _FakeDocker(stack_up=True)
            assert _run_tool(mod, fake, True, promotion_rc) == promotion_rc, (mod.__name__, promotion_rc)
            kills = [c for c in fake.cmds if c[1] == "kill"]
            starts = [c for c in fake.cmds if c[1] == "start"]
            assert kills == [("docker", "kill", "siem-bus-ha-1")] and starts == [("docker", "start", "siem-bus-ha-1")]


@case
def no_ok_from_the_probe_fails_whatever_the_timing():
    for mod in TOOLS:
        fake = _FakeDocker(stack_up=True, probe_verdict="[SKIP] master never moved")
        assert _run_tool(mod, fake, False, promotion_rc=0) == 1, mod.__name__


def main() -> int:
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"  ok   {fn.__name__}")
        except Exception as e:  # one broken case does not hide the others
            failed += 1
            print(f"  FAIL {fn.__name__}: {type(e).__name__}: {e}")
    print(f"[{'FAIL' if failed else 'OK'}] HA live lane host side: {len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
