"""What one tree of WS-10 does for each kind of damage, as text: python verdicts.py TREE

First the 2 x START and RUNNING cases of test_damaged_log.py (`--table`). Then, while the sealer runs: each of the 13 names
that `check_files` asks for, replaced by something that is no regular file, noticed by a batch, a tick or the verify, with the reason that
halted the log. Two trees give the same verdicts if the two outputs are the same.
"""
import contextlib
import io
import os
import re
import sys
import tempfile
from pathlib import Path

tree = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(tree / "services/ws10-sealer"), str(tree / "services")]
import log_store  # noqa: E402
import test_damaged_log as t  # noqa: E402

KINDS = {"a directory": Path.mkdir, "a FIFO": os.mkfifo, "a link to a file": lambda p: p.symlink_to("../elsewhere"),
         "a link to nothing": lambda p: p.symlink_to("gone"), "a link to itself": t.link_to_itself}
out = io.StringIO()
with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(out):
    stores = t.Stores(Path(tmp))
    t.table(stores)
    print("\n## each name while it runs")
    for name in (*log_store.LOG_FILES, *log_store.LEFTOVERS):
        for what, make in KINDS.items():
            for who in ("batch", "tick", "verify"):
                w = stores.world(False)
                (w.root / "elsewhere").write_bytes(b"x")

                def change(d, name=name, make=make):
                    if (d / name).exists():
                        (d / name).unlink()
                    make(d / name)
                row = t.run_running(w, change, who)
                why = "; ".join(s.reason for s in w.service.sealer.stopped())
                print(f"{what} in place of {name}, {who} | {row} | {why}")
                with contextlib.suppress(Exception):
                    w.stop()
for line in out.getvalue().splitlines():
    if line and not line.startswith("{"):        # the service's own log lines
        print(re.sub(r"case-\d+", "case-N", line.replace(tmp, "TMP")))
