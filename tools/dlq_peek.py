#!/usr/bin/env python3
"""Dead-letter queue inspector (P1.2).

The pipeline routes un-processable messages to ``<topic>.deadletter`` streams
(a poison message after max_redeliveries, or a parse/validate failure in WS-2).
Before v0.4 nothing ever looked at them -- they were a black hole. This tool
makes the DLQ visible and, opt-in, drainable.

Usage (needs Redis; this is an operational tool, not part of the zero-infra gate):

    python tools/dlq_peek.py                 # list every *.deadletter stream + counts
    python tools/dlq_peek.py --show 5        # + up to 5 recent sample entries each
    python tools/dlq_peek.py --json          # machine-readable summary
    python tools/dlq_peek.py --requeue raw.events.deadletter
                                             # put the entries back on raw.events
                                             # (asks first)

Requeue is deliberately explicit and per-stream: fixing the root cause first,
then replaying, is the intended flow. The base topic is the DLQ name minus the
``.deadletter`` suffix.

A failed or refused message goes back in its wrapper, addressed to the consumer
group that failed on it; the services open it (``services/shared/deadletter.py``
says why the tool does not). **The services must run a version that does so:
update them before you requeue.** An older ws3 drops the wrapper, and the entry
is gone.

Each entry is written to the topic first and deleted from the dead letters only
then, so an interruption can repeat one entry but not lose it. Entries that
nobody could process stay where they are and are named: the exit code is then 1.
Entries that arrive during the run are left for the next one.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services"))
from shared.deadletter import innermost, is_unreadable, is_ws2_entry  # noqa: E402

_SUFFIX = ".deadletter"
_PAGE = 500
_NAMED = 10     # ids printed per reason
# These topics carry the latest state of one record under one id, and the index keeps the last one written.
_LATEST_STATE = frozenset({"alerts", "incidents", "incident.graph", "entity.updates"})


def _connect(url: str):
    try:
        import redis  # type: ignore
    except ImportError:
        sys.exit("redis-py not installed; this tool needs it (pip install redis).")
    try:
        r = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=3)
        r.ping()
        return r
    except Exception as exc:  # noqa: BLE001
        sys.exit(f"cannot reach Redis at {url}: {exc}")


def _dlq_streams(r) -> list[str]:
    """Every stream key ending in .deadletter (SCAN, so it's safe on a big db)."""
    out = []
    for key in r.scan_iter(match=f"*{_SUFFIX}", count=100):
        try:
            if r.type(key) == "stream":
                out.append(key)
        except Exception:  # noqa: BLE001
            continue
    return sorted(out)


def _summary(r, show: int) -> list[dict]:
    rows = []
    for stream in _dlq_streams(r):
        count = int(r.xlen(stream))
        samples = []
        if show > 0 and count:
            for _id, fields in r.xrevrange(stream, count=show):
                # entries carry {payload/errors/...}; keep it short
                samples.append({k: (v[:200] if isinstance(v, str) else v)
                                for k, v in fields.items()})
        rows.append({"stream": stream, "count": count, "samples": samples})
    return rows


def _to_send(base: str, fields: dict, groups: set[str]) -> tuple[dict | None, str]:
    """(the fields to put on ``base``, "") or (None, why the entry has to stay)."""
    try:
        payload = json.loads(fields["payload"])
    except (KeyError, ValueError, TypeError):
        return None, "the entry holds no JSON payload"
    entry = innermost(base, payload)
    if is_unreadable(base, entry["payload"] if entry else payload):
        return None, "the message was not readable JSON when it arrived, there is nothing to process"
    if entry is None:
        if is_ws2_entry(payload):       # the original message with WS-2's note on it
            return fields, ""
        return None, "not a dead letter this pipeline writes for this topic"
    if entry["group"] not in groups:
        return None, f"its consumer group {ascii(entry['group'][:64])} does not read {base}"
    return (fields if entry is payload else {**fields, "payload": json.dumps(entry)}), ""


def _requeue(r, dlq: str) -> int:
    """Returns the exit code: 0 when every entry that was there has been requeued."""
    if not dlq.endswith(_SUFFIX):
        sys.exit(f"'{dlq}' is not a *.deadletter stream")
    base = dlq[: -len(_SUFFIX)]
    n = int(r.xlen(dlq))
    if not n:
        print(f"{dlq} is empty; nothing to requeue.")
        return 0
    last = r.xrevrange(dlq, count=1)[0][0]      # what arrives after this is not touched
    try:
        groups = {g["name"] for g in r.xinfo_groups(base)}
    except Exception as exc:  # noqa: BLE001 - "no such key" is a ResponseError, anything else is no better
        groups = set()
        print(f"cannot list the consumer groups of {base}: {exc}")
    if not groups:
        print(f"nothing requeued: no service reads {base}. Start the services first.")
        return 1
    if base in _LATEST_STATE:
        print(f"note: {base} carries the latest state of a record. A requeued entry replaces a newer state that was "
              f"stored since, until the next update of that record.")
    print("note: the services must run a version that opens requeued entries (see --help); update them first.")
    reply = input(f"Put {n} entries from {dlq} back on {base} and remove them "
                  f"from the dead letters? [y/N] ").strip().lower()
    if reply != "y":
        print("aborted.")
        return 0
    moved = 0
    stay: dict[str, list[str]] = {}
    problem = ""
    start = "-"
    while not problem:
        page = r.xrange(dlq, min=start, max=last, count=_PAGE)
        if not page:
            break
        for entry_id, fields in page:
            send, why = _to_send(base, fields, groups)
            if send is None:
                stay.setdefault(why, []).append(entry_id)
                continue
            try:
                r.xadd(base, send)
            except Exception as exc:  # noqa: BLE001 - e.g. a full Redis: nothing is deleted
                problem = f"stopped at entry {entry_id}, it could not be written to {base}: {exc}"
                break
            moved += 1
            try:
                r.xdel(dlq, entry_id)
            except Exception as exc:  # noqa: BLE001
                problem = (f"stopped at entry {entry_id}: it is on {base} again but could not be removed from {dlq} "
                           f"({exc}). The next requeue sends it twice; the consumers absorb that.")
                break
        start = f"({page[-1][0]}"
    print(f"requeued {moved} of {n} entries to {base}.")
    for why, ids in stay.items():
        more = f" and {len(ids) - _NAMED} more" if len(ids) > _NAMED else ""
        print(f"left {len(ids)} in {dlq}: {why} ({', '.join(ids[:_NAMED])}{more})")
    if problem:
        print(f"{problem}\nEverything not requeued is still in {dlq}.")
        return 1
    arrived = len(r.xrange(dlq, min=f"({last}", max="+", count=_PAGE))
    if arrived:
        print(f"{arrived}{'+' if arrived == _PAGE else ''} arrived in {dlq} meanwhile and were left there.")
    return 1 if stay else 0


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Inspect/drain the pipeline's dead-letter queues.")
    ap.add_argument("--url", default=os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    ap.add_argument("--show", type=int, default=0, metavar="N",
                    help="show up to N recent sample entries per stream")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--requeue", metavar="DLQ_STREAM",
                    help="put the entries of a <topic>.deadletter stream back on <topic>, for the consumer "
                         "group that failed on them (update the services first: older ones drop such entries)")
    return ap


def main() -> None:
    args = _parser().parse_args()

    r = _connect(args.url)

    if args.requeue:
        sys.exit(_requeue(r, args.requeue))

    rows = _summary(r, args.show)
    if args.json:
        print(json.dumps(rows, indent=2))
        return
    if not rows:
        print("No dead-letter streams. Clean.")
        return
    total = sum(row["count"] for row in rows)
    print(f"Dead-letter streams ({total} message(s) total):\n")
    for row in rows:
        print(f"  {row['stream']}: {row['count']}")
        for s in row["samples"]:
            print(f"      - {json.dumps(s)[:200]}")
    print("\nRoot-cause the failures, then replay with --requeue <stream>.")


if __name__ == "__main__":
    main()
