"""What reading the date costs WS-2, by kind of line: python ws2_dates.py TREE NAME

CPU us per event through WS-2's normalize_one, the fastest of seven passes, with the lines of the live harness's mix
(20,000 events) and the same sshd lines with other dates. The harness gives its sshd lines 36
date texts, all in one minute of 10 June: the best case for a tree that remembers them. So:

  sshd                       as the harness writes them
  sshd, 20 a second          today's date, 20 lines share a second
  sshd, all different        every line another second, over an hour: more texts than are remembered, so each is read anew
  sshd, ISO, all different   the same as ISO 8601 with microseconds and zone
  sshd, no date              no syslog header
  cef, rt all different      a CEF line dated by epoch ms in rt=, behind a syslog header without one
"""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

tree = Path(sys.argv[1]).resolve()
os.environ["BUS_BACKEND"] = "memory"
sys.path[:0] = [str(tree / d) for d in ("services/ws2-normalization", "services", "tools")]
import fengarde_loadtest_live as live  # noqa: E402

spec = importlib.util.spec_from_file_location("ws2_main", tree / "services/ws2-normalization/main.py")
assert spec and spec.loader
ws2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ws2)


def cost(events):
    best = 1e9
    for _ in range(7):
        start = time.process_time()
        done = [ws2.normalize_one(e)[0] for e in events]
        best = min(best, time.process_time() - start)
        assert all(done)
    return round(best / len(events) * 1e6, 1), sum(bool(e["siem"].get("time_from_line")) for e in done)


kinds: dict = {}
for e in live.make_chunk(0, 20_000, "cost"):
    kinds.setdefault(e["source_type"], []).append(e)
ssh = kinds.pop("linux_ssh")
assert len({e["raw"][:15] for e in ssh}) < 100


def dated(stamp):
    """The sshd lines with the date text that ``stamp`` makes of the line's number and its time of receipt."""
    return [dict(e, raw=stamp(i, int(e["meta"]["received_at"])) + e["raw"][15:]) for i, e in enumerate(ssh)]


def bsd(at):
    return time.strftime("%b %d %H:%M:%S", time.gmtime(at))


def iso(i, at):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at - 1 - i)) + f".{i:06d}+00:00"


cases = {"sshd": ssh, "sshd, 20 a second": dated(lambda i, at: bsd(at - 1 - i // 20)),
         "sshd, all different": dated(lambda i, at: bsd(at - 1 - i)),
         "sshd, ISO, all different": dated(iso),
         "sshd, no date": [dict(e, raw=e["raw"][e["raw"].index("sshd["):]) for e in ssh],
         "cef, rt all different": [dict(e, source_type="cef", raw="CEF:0|Acme|Firewall|1.0|100|Auth failure|5|rt="
                                        f"{int(e['meta']['received_at']) * 1000 - i} suser=admin src=203.0.113.5 outcome=failure")
                                   for i, e in enumerate(ssh)], **kinds}
assert len({e["raw"][:15] for e in cases["sshd, all different"]}) > 4000
out: dict = {"tree": sys.argv[2], "events": {k: len(v) for k, v in cases.items()}, "us": {}, "dated_by_line": {}}
for name, events in cases.items():
    out["us"][name], out["dated_by_line"][name] = cost(events)
print(json.dumps(out))
