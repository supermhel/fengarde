"""WS-3: the opt-in, gap-free seal catch-up (ADR-013 Amendment 1, owner answer 2).

WS-10's per-document map starts at the log size it had when the index was
added (`map_from`); documents sealed below it keep the WP-4 limits (their
newest version is not proven). This one-shot command replays the receipts WS-3
stored for those leaves, newest first, onto ``seal.catchup``. WS-10 takes a
record only for the leaf just below the run it already holds, and only if the
document leaf input it rebuilds hashes to the leaf on disk (``TenantLog.add_catchup``),
so a forged or edited receipt is refused, not recorded.

Receipts come from OpenSearch, so one may be missing (deleted, or never
stored). The command stops at the first leaf without a receipt: WS-10 would
stop there anyway (a "gap"), and going past it would let a deleted newer
receipt hide a newer version behind an older one. The documents below that
leaf keep today's limits. Run it again after restoring the receipt to go on.

Leaves without a document input (``raw`` leaves) have no receipt WS-10 can
use, so the catch-up also stops at one; no producer seals raw leaves today.

    python services/ws3-indexer/seal_catchup.py --tenant acme [--below N] [--max 100000]

``--below`` is the first leaf WS-10 already holds; without it the command
reads it from WS-10's store, mounted read-only at ``WS3_SEAL_TILES_DIR``.
With WS-10's store mounted, the command then waits (``--wait``, default 60 s)
until WS-10 has taken the records, and reads its frontier again: what WS-10
recorded, not what was sent, is what it reports (review of #340, L1).

Exit codes: 0 WS-10 holds every record sent (down to the bottom of the log, or
to a leaf without a stored receipt; both are printed); 3 WS-10 did not take them
all in time: a record was refused (a forged or edited receipt, see WS-10's
``catchup_refused``) or WS-10 is behind; the real frontier is printed; 2 bad
arguments or WS-10's store unreadable without ``--below``. With ``--below`` and no
mount nothing can be confirmed: exit 0, and the output says "not confirmed".
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

TOPIC = "seal.catchup"
PAGE = 500


def frontier_of(tiles_dir: str, tenant: str) -> int:
    """The lowest leaf WS-10's index holds: the last catch-up line, else the
    index start (inputs.log's `#from N` header)."""
    from shared import seal_tiles as st
    d = st.TileReader(tiles_dir, tenant).dir
    with open(d / st.INPUTS, "rb") as f:
        head = f.readline(64)
    if not head.startswith(st.INPUTS_HEADER):
        raise st.TileError(f"{st.INPUTS} has no header")
    n = int(head[len(st.INPUTS_HEADER):].strip())
    path = d / st.CATCHUP
    if path.exists() and path.stat().st_size:
        with open(path, "rb") as f:
            f.seek(max(0, path.stat().st_size - 2 * st.MAX_INPUT_LINE))
            lines = f.read().split(b"\n")[:-1]
        if lines:
            n = st.parse_input_line(lines[-1])[0]
    return n


def catchup_messages(store, tenant: str, below: int, limit: int = 100_000):
    """Yield ``seal.catchup`` payloads for leaves below-1, below-2, ... from the
    stored receipts: every distinct document receipt of a leaf (WS-10 takes the
    one that matches the leaf on disk). Stops at the first leaf with no
    document receipt, or once `limit` messages are out (at a leaf boundary).
    The generator's return value is the next leaf still needed (None: the
    bottom of the log was reached). A leaf with more than ``PAGE`` stored
    copies is read from its first page only."""
    want = below - 1
    sent = 0
    while want >= 0:
        page = store.find_receipts_below(tenant, want + 1, PAGE)
        groups: dict[int, list[dict]] = {}
        for r in page:
            li = r.get("leaf_index") if isinstance(r, dict) else None
            if isinstance(li, int) and not isinstance(li, bool) and 0 <= li <= want:
                groups.setdefault(li, []).append(r)
        if not groups:
            return want
        leaves = sorted(groups, reverse=True)
        if len(page) >= PAGE and len(leaves) > 1:
            leaves = leaves[:-1]                  # the lowest leaf may go on in the next page
        for li in leaves:
            if li != want:
                return want                       # a leaf without a receipt: the gap
            seen: set[tuple] = set()
            for r in groups[li]:
                k = (r.get("doc_type"), r.get("doc_id"), r.get("sha256"))
                if r.get("tenant_id") != tenant or r.get("leaf_kind") != "doc" or k in seen \
                        or not all(isinstance(x, str) for x in k):
                    continue
                seen.add(k)
                yield {"v": 1, "tenant_id": tenant, "leaf_index": li, "doc_type": k[0], "doc_id": k[1],
                       "doc_sha256": k[2]}
                sent += 1
            if not seen:
                return want                       # only raw or foreign receipts: no input to give
            want -= 1
            if sent >= limit:
                return want
    return None


def run(store, bus, tenant: str, below: int, limit: int = 100_000) -> tuple[int, int | None]:
    """Publish the catch-up; (messages sent, the leaf it stopped at or None)."""
    gen = catchup_messages(store, tenant, below, limit)
    sent = 0
    while True:
        try:
            msg = next(gen)
        except StopIteration as stop:
            return sent, stop.value
        bus.produce(TOPIC, key=tenant, payload=msg)
        sent += 1


def confirm(tiles_dir: str, tenant: str, below: int, sent: int, stopped: int | None, *, wait_s: float = 60.0,
            sleep: Callable[[float], None] = time.sleep) -> tuple[int, str]:
    """(exit code, report) once WS-10 has taken what was sent: its frontier,
    read again from the store, must reach the leaf the catch-up stopped at
    (0 at the bottom). Polls once a second for up to `wait_s` seconds."""
    want = 0 if stopped is None else stopped + 1
    if sent == 0:
        want = below
    deadline = time.monotonic() + wait_s
    while True:
        try:
            now = frontier_of(tiles_dir, tenant)
        except (OSError, ValueError) as exc:
            return 3, f"WS-10's store could not be read again ({exc}): not confirmed"
        if now <= want:
            where = "the bottom of the log" if now == 0 else f"leaf {now}, where the catch-up stopped"
            return 0, f"WS-10 now holds every input down to {where}; map_from follows at its next checkpoint"
        if time.monotonic() >= deadline:
            return 3, (f"WS-10 holds inputs only down to leaf {now} (expected {want}): a record was refused "
                       f"(a forged or edited receipt; see WS-10's catchup_refused) or WS-10 has not consumed "
                       f"them yet. Documents below leaf {now} keep the WP-4 limits")
        sleep(1.0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Replay stored seal receipts below WS-10's index start onto "
                                             "seal.catchup (ADR-013 Amendment 1, opt-in, gap-free).")
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--below", type=int, help="the first leaf WS-10 already holds (default: read from "
                                              "WS3_SEAL_TILES_DIR)")
    ap.add_argument("--max", type=int, default=100_000, help="at most this many messages")
    ap.add_argument("--wait", type=float, default=60.0, help="seconds to wait for WS-10 to take the records")
    args = ap.parse_args(argv)
    below = args.below
    tiles = os.getenv("WS3_SEAL_TILES_DIR", "").strip()
    if below is None:
        if not tiles:
            print("seal_catchup: give --below or mount WS-10's store at WS3_SEAL_TILES_DIR", file=sys.stderr)
            return 2
        try:
            below = frontier_of(tiles, args.tenant)
        except (OSError, ValueError) as exc:
            print(f"seal_catchup: WS-10's store: {exc}", file=sys.stderr)
            return 2
    if below < 0 or args.max < 1:
        print("seal_catchup: --below must be >= 0 and --max >= 1", file=sys.stderr)
        return 2
    from shared.bus import Bus
    from main import make_store
    sent, stopped = run(make_store(), Bus(), args.tenant, below, args.max)
    where = "leaf 0" if stopped is None else f"leaf {stopped + 1} (leaf {stopped} has no usable receipt)"
    print(f"seal_catchup: {sent} record(s) published for tenant {args.tenant!r}, leaf {below - 1} down to {where}")
    if not tiles:
        print("seal_catchup: not confirmed: WS-10's store is not mounted (WS3_SEAL_TILES_DIR), so whether WS-10 "
              "took or refused the records is unknown; check its catchup_* counters")
        return 0
    code, report = confirm(tiles, args.tenant, below, sent, stopped, wait_s=args.wait)
    print(f"seal_catchup: {report}")
    return code


if __name__ == "__main__":
    sys.exit(main())
