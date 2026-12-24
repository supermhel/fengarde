"""What the signed tail record costs (ADR-013 Amendment 3, "Pass criteria"), with
the product code and an Ed25519 key made for the run. Not in the gate.

  1. Per batch: append and fsync as before, then the record (sign, check, write,
     fsync, compare with its name), for 1, 13, 100 and 500 leaves; and 1,000
     batches of 100: at most 5 ms median and 50 ms worst for the record.
  2. The start of a log of a million leaves with 10,000 waiting, as it is and
     with half a batch behind the record, as a kill leaves it: at most 2 s.
  3. `--copy` measures only this (Amendment 4, A8): 1,000 batches of 100 with a
     second copy, in turn with as many without one, each up to where the receipts
     may go out: at most 5 ms more in the median, both directories on one drive.
     `--copy-dir DIR` puts the copy on another drive.

Name the machine, the drive and the file system with the numbers, and run it on
an idle machine. About two minutes, half of them to build the log.

Run: python services/ws10-sealer/bench_tail.py [--leaves 1000000] [--dir DIR] [--copy [--copy-dir DIR]]
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import statistics
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing  # noqa: E402

import copy_command  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402
from ed25519_signer import Ed25519Signer, TrustedKeys  # noqa: E402

T0 = 1_750_000_000_000


def docs(first: int, n: int) -> list[bytes]:
    return [sealing.doc_leaf_input("bench", "event", f"d{i}", hashlib.sha256(b"%d" % i).hexdigest())
            for i in range(first, first + n)]


def show(what: str, ms: list[float]) -> str:
    return f"{what} median {statistics.median(ms):.1f} ms, worst {max(ms):.1f} ms"


def second_copy(directory: str | None, copy_directory: str | None, batches: int = 1000) -> None:
    """The time of a batch of 100 with and without a second copy, in turn, so that
    what else the machine does hits both."""
    key = Ed25519Signer.generate()
    keys = sl.KeyMap(key, TrustedKeys([key.public_key]).verify)
    with tempfile.TemporaryDirectory(dir=directory) as tmp, tempfile.TemporaryDirectory(dir=copy_directory) as other:
        store, copy = Path(tmp) / "store", Path(other) / "copy"
        store.mkdir()
        copy.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            assert copy_command.set_up(store, copy, keys, yes=True) == 0
        both = {"without a copy": sl.Sealer(Path(tmp) / "plain", keys), "with a copy": sl.Sealer(store, keys, copy=copy)}
        took: dict[str, list[float]] = {name: [] for name in both}
        waited: list[float] = []
        for i in range(batches):
            batch = docs(i * 100, 100)
            for name, s in list(both.items())[::1 if i % 2 else -1]:
                t = time.perf_counter()
                s.append("bench", batch, T0)
                s.tenant("bench").sync()
                synced = time.perf_counter()
                s.copy_wait(["bench"])
                done = time.perf_counter()
                took[name].append((done - t) * 1000)
                if name == "with a copy":
                    waited.append((done - synced) * 1000)
        info = both["with a copy"].copy_info()
        assert info["copy"] == "ok" and not info["copy_errors"], info
        for s in both.values():
            s.close()
    more = [a - b for a, b in zip(took["with a copy"], took["without a copy"])]
    print(f"{batches} batches of 100: {'; '.join(show(name, ms) for name, ms in took.items())}; "
          f"{show('the wait for the copy', waited)}; "
          f"median of the difference {statistics.median(more):.1f} ms (same file system: {bool(info['copy_same_device'])})")


def main() -> int:
    ap = argparse.ArgumentParser(description="Cost of the signed tail record.")
    ap.add_argument("--leaves", type=int, default=1_000_000)
    ap.add_argument("--dir", help="where to write; default: the temporary directory")
    ap.add_argument("--copy", action="store_true", help="measure the second copy instead")
    ap.add_argument("--copy-dir", help="with --copy: where the copy goes; default: the temporary directory")
    args = ap.parse_args()
    if args.copy:
        second_copy(args.dir, args.copy_dir)
        return 0
    key = Ed25519Signer.generate()
    keys = sl.KeyMap(key, TrustedKeys([key.public_key]).verify)
    took: list[float] = []
    record = log_store.TenantLog._record

    def timed(self: log_store.TenantLog, held: log_store.Held) -> None:
        t = time.perf_counter()
        record(self, held)
        took.append((time.perf_counter() - t) * 1000)
    log_store.TenantLog._record = timed                                      # type: ignore[method-assign]
    with tempfile.TemporaryDirectory(dir=args.dir) as tmp:
        s = sl.Sealer(Path(tmp) / "store", keys)
        log = s.tenant("bench")
        n = 0
        for size, batches in ((1, 200), (13, 200), (500, 200), (100, 1000)):
            took.clear()
            total = []
            for _ in range(batches):
                batch = docs(n, size)
                n += size
                t = time.perf_counter()
                s.append("bench", batch, T0)
                log.sync()
                total.append((time.perf_counter() - t) * 1000)
            rest = [a - b for a, b in zip(total, took)]
            print(f"{batches} batches of {size}: {show('without the record', rest)}; {show('the record', took)}; "
                  f"{size * batches / sum(rest) * 1000:.0f} and {size * batches / sum(total) * 1000:.0f} leaves a second")
        while n < args.leaves - 10_000:                                      # in large steps, to save time
            step = min(100_000, args.leaves - 10_000 - n)
            s.append("bench", docs(n, step), T0)
            n += step
        s.checkpoint("bench", T0)
        for _ in range(100):
            s.append("bench", docs(n, 100), T0)
            log.sync()
            n += 100
        s.close()
        for what in ("as it is", "with half a batch behind the record"):
            if what != "as it is":
                extra = docs(n, 500)
                with open(log.dir / st.INPUTS, "ab") as f:
                    f.write(b"".join(st.input_line(n + i, x) for i, x in enumerate(extra)))
                with open(log.dir / st.LEAVES, "ab") as f:
                    f.write(b"".join(map(sealing.leaf_hash, extra[:250])))
            t = time.perf_counter()
            s = sl.Sealer(Path(tmp) / "store", keys, defer_verify=True)
            log = s.tenant("bench")
            print(f"start with {log.size:,} leaves, 10,000 waiting, {what}: {time.perf_counter() - t:.2f} s "
                  f"({log.open_mode} open, {log.tail_cut_leaves} leaves set aside)")
            s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
