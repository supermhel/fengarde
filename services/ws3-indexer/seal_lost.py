"""WS-3: list the entries the sealing log has lost (ADR-013 Amendment 4, A6).

When WS-10's store is put back to an earlier state (an old backup, a swapped
volume), the documents sealed since then are no longer in the log. WS-3 still
holds their receipts. This command lists every receipt whose leaf the log does
not hold: past its end, or with another leaf at that number.

    python services/ws3-indexer/seal_lost.py --tenant acme [--upto SIZE ROOT]

SIZE and ROOT are the size and root hash of the signed record that names the
newest state (``SIZE:ROOT`` as one argument works too). With them the part
below SIZE can be PROVEN complete and unchanged: the lost leaves are rebuilt
from the receipts, put into the log's tree, and the root must be ROOT. Whoever
can write to OpenSearch can make that fail, not make a wrong list pass.
Receipts from SIZE on, and everything without ``--upto``, are never proven.

WS-10's store is read at ``WS3_SEAL_TILES_DIR``. The command only reads: it
writes nothing to the store or to OpenSearch.

Exit codes: 0 nothing missing below SIZE, and every receipt found is in the log
(which says nothing about what has no receipt here); 3 something is missing
(also when the log does not have ROOT at SIZE); 2 no answer possible: the store
or OpenSearch could not be read, or nothing is known to be missing and there is
no receipt at all, a receipt that cannot be used or read, or a stored seal
checkpoint that covers more leaves than the log or cannot be read. 3 wins over 2.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import sealing  # noqa: E402
from shared.seal_tiles import LEAVES, TileError, TileReader, tenant_dir_name  # noqa: E402

TILES_ENV = "WS3_SEAL_TILES_DIR"
PAGE = 1000                  # the most `find_receipts_below` gives a call (OpenSearch adapter)
CHUNK = 4096                 # leaves read from leaves.bin at a time
TOP = (1 << 63) - 1          # above every leaf number OpenSearch can hold


class Lost(NamedTuple):
    leaf_index: int
    doc_type: str
    doc_id: str
    sha256: str


class Report(NamedTuple):
    proven: bool
    why: str                        # why not, if it is not proven
    below: list[Lost]               # below SIZE
    after: list[Lost]               # from SIZE on, or all without --upto: never proven
    code: int                       # the exit code
    unnamed: int                    # leaf numbers with neither a leaf here nor a usable receipt
    covered: int                    # size of a stored checkpoint that is larger than the log, else 0
    unread: bool                    # the newest stored checkpoint could not be read


def _number(receipt) -> int | None:
    li = receipt.get("leaf_index") if isinstance(receipt, dict) else None
    return li if isinstance(li, int) and not isinstance(li, bool) and li >= 0 else None


def receipts(store, tenant: str) -> Iterator[tuple[int, list[dict]]]:
    """(leaf number, every stored copy of its receipt), newest leaf first. A
    group of ``PAGE`` or more means that the leaf may have copies that were not
    read. Receipts without a usable leaf number come under -1."""
    below = TOP
    while True:
        page = store.find_receipts_below(tenant, below, PAGE)
        groups: dict[int, list[dict]] = {}
        odd: list[dict] = []
        for r in page:
            li = _number(r)
            if li is None:
                odd.append(r)
            elif li < below:
                groups.setdefault(li, []).append(r)
        if odd:
            yield -1, odd
        full = len(page) >= PAGE
        if not groups:
            if full:
                raise ValueError("OpenSearch gave a full page of receipts without a leaf number to go on from")
            return
        numbers = sorted(groups, reverse=True)
        if full and len(numbers) > 1:
            numbers = numbers[:-1]                  # the lowest leaf may go on in the next page
        for li in numbers:
            yield li, groups[li]
        if not full:
            return
        below = numbers[-1]


class _Leaves:
    """The log's leaf hashes, `CHUNK` of them in memory."""

    def __init__(self, reader: TileReader | None):
        self.reader = reader
        self.size = reader.size() if reader is not None else 0
        self._start = -1
        self._data = b""

    def chunk(self, start: int, count: int) -> bytes:
        assert self.reader is not None
        try:
            with open(self.reader.dir / LEAVES, "rb") as f:
                f.seek(start * sealing.HASH_SIZE)
                data = f.read(count * sealing.HASH_SIZE)
        except OSError as exc:
            raise TileError(f"{LEAVES} unreadable: {type(exc).__name__}") from None
        if len(data) != count * sealing.HASH_SIZE:
            raise TileError(f"{LEAVES} became shorter while it was read")
        return data

    def at(self, index: int) -> bytes | None:
        """The leaf hash at `index`, None past the end of the log."""
        if index >= self.size and self.reader is not None:
            self.size = self.reader.size()          # WS-10 may have appended meanwhile
        if index >= self.size:
            return None
        start = index - index % CHUNK
        off = (index - start) * sealing.HASH_SIZE
        if start != self._start or off >= len(self._data):
            self._start, self._data = start, self.chunk(start, min(CHUNK, self.size - start))
        return self._data[off:off + sealing.HASH_SIZE]


def root_over(reader: TileReader | None, size: int, lost: dict[int, bytes]) -> bytes | None:
    """The root of the first `size` leaves: the log's, with `lost` in place of
    or past them. None when a number below `size` has neither."""
    log = _Leaves(reader)
    have = min(size, log.size)
    if size - have > len(lost) or any(i not in lost for i in range(have, size)):
        return None
    stack: list[tuple[int, bytes]] = []             # (height, hash) of the complete subtrees so far

    def push(h: bytes) -> None:
        height = 0
        while stack and stack[-1][0] == height:
            h = sealing.node_hash(stack.pop()[1], h)
            height += 1
        stack.append((height, h))

    for start in range(0, have, CHUNK):
        data = log.chunk(start, min(CHUNK, have - start))
        for i in range(len(data) // sealing.HASH_SIZE):
            held = data[i * sealing.HASH_SIZE:(i + 1) * sealing.HASH_SIZE]
            push(lost.get(start + i, held))
    for i in range(have, size):
        push(lost[i])
    if not stack:
        return sealing.EMPTY_ROOT
    root = stack.pop()[1]
    while stack:
        root = sealing.node_hash(stack.pop()[1], root)
    return root


def _usable(tenant: str, receipt: dict) -> tuple[Lost, bytes] | None:
    """The entry a document receipt describes and its leaf hash, None when the
    leaf cannot be rebuilt from it."""
    li = _number(receipt)
    doc_type, doc_id, sh = receipt.get("doc_type"), receipt.get("doc_id"), receipt.get("sha256")
    if li is None or receipt.get("tenant_id") != tenant or receipt.get("leaf_kind") != "doc" \
            or not (isinstance(doc_type, str) and isinstance(doc_id, str) and isinstance(sh, str)):
        return None
    try:
        leaf = sealing.leaf_hash(sealing.doc_leaf_input(tenant, doc_type, doc_id, sh))
    except ValueError:
        return None
    return Lost(li, doc_type, doc_id, sh), leaf


def _stored_size(store, tenant: str) -> int | None:
    """The size of the newest checkpoint WS-3 stored, 0 when there is none, None
    when it cannot be read. Never raises: the list must come out all the same."""
    try:
        newest = store.find_seal_checkpoints(tenant, 1)
        if not isinstance(newest, list):
            return None
        if not newest:
            return 0
        size = newest[0].get("tree_size")
    except Exception:  # noqa: BLE001 -- whatever fails, only a 0 becomes a 2
        return None
    return size if isinstance(size, int) and not isinstance(size, bool) and 0 <= size <= TOP else None


def lost(store, reader: TileReader | None, tenant: str, upto: tuple[int, str] | None = None) -> Report:
    """What the receipts name and the log does not hold. `reader` None: an empty
    log. Raises when the log or the receipts cannot be read."""
    log = _Leaves(reader)
    size, root = upto if upto is not None else (0, "")
    scope = size if upto is not None else TOP            # the leaf numbers a doubt is about
    below: list[Lost] = []
    after: list[Lost] = []
    rebuilt: dict[int, bytes] = {}
    numbers: list[int] = []                 # past the log, with a usable receipt
    seen = 0
    unusable = unreadable = 0
    doubt_unusable = doubt_full = doubt_two = 0         # the ones that touch the part below SIZE
    end = 0                                 # one past the newest usable receipt
    for li, group in receipts(store, tenant):
        seen += len(group)
        if len(group) >= PAGE:
            unreadable += 1
            doubt_full += li < scope
        held = log.at(li) if li >= 0 else None
        versions: dict[Lost, bytes] = {}
        usable_here = False
        for r in group:
            entry = _usable(tenant, r) if li >= 0 else None
            if entry is None:
                unusable += 1
                doubt_unusable += li < scope        # -1: no number, so it could be any
                continue
            usable_here = True
            if entry[1] != held:
                versions[entry[0]] = entry[1]
        if not usable_here:
            continue
        end = max(end, li + 1)
        if held is None:
            numbers.append(li)
        (below if li < size else after).extend(sorted(versions))
        if li < size and versions:
            rebuilt[li] = next(iter(versions.values()))
            doubt_two += len(versions) > 1
    below.sort()
    after.sort()

    # Numbers with neither a leaf nor a usable receipt. Counted, not walked: a forged
    # receipt or a mistyped SIZE can name a huge one.
    past = sum(1 for n in set(numbers) if n >= log.size)
    unnamed = max(0, max(size, end) - log.size - past)

    why: list[str] = []
    differs = False                         # the log itself does not have ROOT at SIZE
    neither = 0
    if upto is None:
        why.append("no --upto SIZE ROOT was given, so no signature covers this list")
    else:
        own = root_over(reader, size, {})
        differs = own is None or own.hex() != root
        neither = size - min(size, log.size) - len({n for n in numbers if log.size <= n < size})
    if not seen:
        why.append("no receipt at all was found for this tenant")
    if neither:
        why.append(f"{neither} leaf number(s) below {size} have neither an entry here nor a usable receipt")
    if doubt_two:
        why.append(f"{doubt_two} leaf number(s) have two different receipts that the log does not hold")
    if doubt_full:
        why.append(f"{doubt_full} leaf number(s) have more receipts than can be read")
    if doubt_unusable:
        why.append(f"{doubt_unusable} stored receipt(s) cannot be used (changed, damaged or of a raw leaf)")
    if upto is not None and not neither:
        got = root_over(reader, size, rebuilt)
        if got is None or got.hex() != root:
            why.append(f"the rebuilt tree does not have the root you gave at size {size}: a receipt was "
                       "removed, changed or added, or SIZE or ROOT is wrong")

    # OpenSearch can answer in part without an error. The newest checkpoint WS-3 stored is
    # a cheap second witness. Its signature is not checked: it can only stop a 0.
    stored = _stored_size(store, tenant)
    here = reader.size() if reader is not None else 0
    covered = stored if stored is not None and stored > here else 0
    unread = stored is None

    if below or after or unnamed or differs:
        code = 3
    elif not seen or unusable or unreadable or covered or unread:
        code = 2
    else:
        code = 0
    return Report(upto is not None and not why, "; ".join(why), below, after, code, unnamed, covered, unread)


def _shown(text: str) -> str:
    """`text` as it is, or quoted with escapes when it could break the line."""
    plain = text.isascii() and text.isprintable() and " " not in text and '"' not in text
    return text if plain else json.dumps(text)


def _line(e: Lost) -> str:
    return f"  leaf {e.leaf_index}  {_shown(e.doc_type)}  {_shown(e.doc_id)}  sha256 {e.sha256}"


def _print(report: Report, tenant: str, size_here: int, gone: bool, upto: tuple[int, str] | None) -> None:
    print(f"seal_lost: tenant {_shown(tenant)}: the log here has {size_here} leaves.")
    if gone:
        print("There is no log directory for this tenant here. If you did not expect that, check the mount "
              "and the tenant name.")
    if report.proven:
        assert upto is not None
        print(f"PROVEN: the list below leaf {upto[0]} is complete and unchanged.")
    else:
        print(f"NOT PROVEN: {report.why}.")
    if upto is not None:
        if report.below:
            print(f"Missing below leaf {upto[0]}: {len(report.below)} document(s).")
            for e in report.below:
                print(_line(e))
        if report.code == 3 and not (report.below or report.after or report.unnamed):
            print(f"The log here does not hold what the root you gave covers at size {upto[0]}. Check SIZE and ROOT.")
        if report.after:
            print(f"Missing from leaf {upto[0]} on: {len(report.after)} document(s). This part is never proven: "
                  "no signature covers it.")
    elif report.after:
        print(f"Missing: {len(report.after)} document(s). Never proven without --upto.")
    for e in report.after:
        print(_line(e))
    if report.unnamed:
        print(f"{report.unnamed} leaf number(s) have neither an entry here nor a usable receipt: "
              "those documents cannot be named.")
    if report.covered:
        print(f"A seal checkpoint that WS-3 stored covers {report.covered} leaves, the log here has {size_here}: "
              "something is missing, or not all of it could be read from OpenSearch.")
    if report.unread:
        print("The newest seal checkpoint that WS-3 stored could not be read, so it could not be compared with "
              "the log.")
    if report.code == 0:
        if upto is not None:
            print(f"Nothing is missing below leaf {upto[0]}. From {upto[0]} on, every receipt found is in the "
                  "log; that proves nothing.")
        else:
            print("Every receipt found is in the log; that proves nothing.")
    elif report.code == 2 and (report.covered or report.unread):
        print("No answer: let WS-3 catch up and run this again.")
    elif report.code == 2:
        print("No answer: nothing is known to be missing, but that could not be checked. Check the tenant name "
              "and STORAGE_BACKEND, and let WS-3 catch up.")
    elif report.below or report.after or report.unnamed:
        print("Next: keep this list. A receipt still on the bus is not in it: let WS-3 catch up and run this "
              "again.")
        if upto is None:
            print("      Run it again with --upto SIZE ROOT from the signed record, so that the list can be proven.")
        print("      If a newer copy of WS-10's store still exists, put it back (keep this one too).")
        print("      Only if WS-10 refuses this log and its newer files are gone: follow \"The signed tail\" in "
              "WS-10's INTERFACE.md.")


def _upto(values: list[str]) -> tuple[int, str]:
    if len(values) == 1:
        values = values[0].split(":")
    if len(values) != 2 or not (values[0].isascii() and values[0].isdigit()):
        raise ValueError("--upto takes SIZE ROOT: a number and 64 hex characters")
    root = values[1].lower()
    if len(root) != 64 or any(c not in "0123456789abcdef" for c in root):
        raise ValueError("--upto: ROOT must be 64 hex characters")
    return int(values[0]), root


def _open_log(tiles: str, tenant: str) -> TileReader | None:
    """The tenant's log, None when the store has no directory for it. Raises
    OSError when the store or the log cannot be read."""
    os.listdir(tiles)
    try:
        os.stat(Path(tiles) / tenant_dir_name(tenant))
    except FileNotFoundError:
        return None
    reader = TileReader(tiles, tenant)
    reader.size()
    return reader


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="List the sealed entries that WS-10's log no longer holds, from "
                                             "the stored receipts (ADR-013 Amendment 4). Reads only.")
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--upto", nargs="+", metavar=("SIZE", "ROOT"),
                    help="the size and root hash of the newest signed record; proves the list below SIZE")
    args = ap.parse_args(argv)
    try:
        upto = _upto(args.upto) if args.upto is not None else None
    except ValueError as exc:
        print(f"seal_lost: {exc}", file=sys.stderr)
        return 2
    tiles = os.getenv(TILES_ENV, "").strip()
    if not tiles:
        print(f"seal_lost: mount WS-10's store read-only and set {TILES_ENV}", file=sys.stderr)
        return 2
    try:
        reader = _open_log(tiles, args.tenant)
    except (OSError, ValueError) as exc:
        print(f"seal_lost: no answer: WS-10's store ({TILES_ENV}) could not be read: {exc}", file=sys.stderr)
        return 2
    try:
        from main import make_store
        report = lost(make_store(), reader, args.tenant, upto)
        size_here = reader.size() if reader is not None else 0
        _print(report, args.tenant, size_here, reader is None, upto)
    except Exception as exc:  # noqa: BLE001 -- whatever fails, the answer is "no answer" (2), never 0 or 1
        print(f"seal_lost: no answer: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return report.code


if __name__ == "__main__":
    sys.exit(main())
