"""Zero-infra checks for the HA live lane's host side (CI job ha-live, README row cap-ha).

    python tools/test_ha_promotion.py

  tools/ha_promotion.py      reads +switch-master from `docker logs -t`, times kill -> switch, bound 5 <= t < 8 s
  sentinel_failover_live.py  a skip is 0, or 1 under FENGARDE_E2E_STRICT; nothing is killed on a skip;
  chaos_failover_test.py     after the probe's [OK] the promotion verdict decides the exit code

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
def bound_is_five_to_under_eight_seconds():
    assert ha_promotion.in_bound(5.0) and ha_promotion.in_bound(7.99)
    assert not ha_promotion.in_bound(4.99) and not ha_promotion.in_bound(8.0)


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
def report_fails_when_untimed_or_out_of_bound():
    assert ha_promotion.report(KILL, run=lambda *a, **k: _done(0, _switch(6))) == 0
    assert ha_promotion.report(KILL, run=lambda *a, **k: _done(0, _switch(9))) == 1
    orig = ha_promotion.measure
    try:
        ha_promotion.measure = lambda *_a, **_k: None  # type: ignore[assignment]
        assert ha_promotion.report(KILL) == 1
    finally:
        ha_promotion.measure = orig  # type: ignore[assignment]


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


def _run_tool(mod, fake: _FakeDocker, strict: bool, promotion_rc: int = 0) -> int:
    saved = (mod.sh, mod._STRICT, mod.time.sleep, mod.ha_promotion.report)
    try:
        mod.sh, mod._STRICT = fake.sh, strict
        mod.time.sleep = lambda _s: None
        mod.ha_promotion.report = lambda _kill: promotion_rc
        return mod.main()
    finally:
        mod.sh, mod._STRICT, mod.time.sleep, mod.ha_promotion.report = saved


TOOLS = (sentinel_failover_live, chaos_failover_test)


@case
def missing_stack_skips_or_fails_under_strict_and_kills_nothing():
    for mod in TOOLS:
        for strict, want in ((False, 0), (True, 1)):
            fake = _FakeDocker(stack_up=False)
            assert _run_tool(mod, fake, strict) == want, (mod.__name__, strict)
            assert not any(c[1] in ("kill", "start") for c in fake.cmds), (mod.__name__, fake.cmds)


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
