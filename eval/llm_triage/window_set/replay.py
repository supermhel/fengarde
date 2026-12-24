"""Raw records -> real WS-2 -> real WS-4 -> the first request of the burst, with its `context`."""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
for _p in (HERE, ROOT / "eval" / "twin", ROOT / "services"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import report  # noqa: E402  (eval/twin/report.py loads the real ws2 and ws4 modules)
from shared.bus import Bus  # noqa: E402

WS4 = report._WS4_MOD
_ws2_dir = str(ROOT / "services" / "ws2-normalization")
sys.path[:] = [_ws2_dir] + [p for p in sys.path if p != _ws2_dir]
WS2 = report.scenario._get_ws2()

import context as ctx  # noqa: E402

GROUP = "window-set-builder"


class BuildError(Exception):
    """A scenario does not hold what PROTOCOL.md promises."""


def replay(envelopes: list) -> dict:
    """`envelopes`: raw envelopes in time order, each with a flag: {"burst": bool, "envelope": {...}}.

    Returns {"request", "rules", "context", "kind", "earlier"} for the first request during the burst."""
    os.environ["BUS_BACKEND"] = "memory"
    for var in ("FENGARDE_OPT_IN_RULES", "TENANT_ID"):
        os.environ.pop(var, None)
    detector, bus, earlier = WS4.Detector(plugin_rule_dirs=[]), Bus(), ctx.Earlier()
    by_title = {r.title: r for r in detector.rules}
    for item in envelopes:
        event, errors = WS2.normalize_one(copy.deepcopy(item["envelope"]))
        if event is None or errors:
            raise BuildError(f"did not normalize: {errors} {item['envelope']['raw']}")
        before = ctx.Earlier.before(earlier, event)
        WS4.detect_one(bus, detector, event)
        alerts = [m.payload for m in bus.consume("alerts", group=GROUP)]
        requests = [m.payload for m in bus.consume("ai.requests", group=GROUP)]
        if item["burst"] and requests:
            matched = [by_title[t] for t in requests[0]["reason"]]
            return {"request": requests[0], "rules": sorted(r.id for r in matched),
                    "context": ctx.context(matched, requests[0]["event"], before), "kind": ctx.kind(matched, before),
                    "earlier": {k: dict(v) if v is not None else None for k, v in before.items()}}
        earlier.note(event, alerts)
    raise BuildError("the burst raises no request to WS-5")
