#!/bin/bash
# The second series, after run.sh had shown that WS-2 costs more: bash run2.sh TREES_DIR (4f155379 too), about 45 minutes.
here=$(cd "$(dirname "$0")" && pwd); raw=$here/..; T=$1
head_() { echo "# date: $(date -u +%FT%TZ); $(nproc) x$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); Linux $(uname -r); $(python --version); load $(cut -d' ' -f1-3 /proc/loadavg)"; }
end_() { echo "# end: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"; }

# the recorded command of perf-zero-infra, in full, with its idle minutes
for run in 46840886-1 8cf63c17-1 8cf63c17-2 46840886-2 affe4f26-1 affe4f26-2; do
  (cd "$T/${run%-*}" && python "$raw/cloud-2026-12-29-zero-infra/record.py" "$here/full-$run.host.jsonl" \
    python tools/fengarde_loadtest.py --repeat 3 --max-events 20000 --out "$here/full-$run.json"); done

# pull request 430 alone: 8cf63c17 is its merge, 4f155379 the main it was merged into
{ head_; for i in $(seq 1 8); do for t in $( ((i % 2)) && echo 4f155379 8cf63c17 || echo 8cf63c17 4f155379); do
  python "$here/ws2_cause.py" "$T/$t" "$t" 2>/dev/null; done; done; end_; } > "$here/ws2_cause.txt"

# one checkpoint with a new document per leaf; the check of one large checkpoint; a log of 218 uneven checkpoints
{ head_; for t in c055a3c3 8cf63c17; do for n in 100000 1000000; do python "$here/sealer_memory.py" "$T/$t" "$t" sign $n --versions 1; done; done
  for sizes in 100000 1000000 "28x100000 189x1050 1550"; do for v in 1 2; do
    store=$(mktemp -d); python "$here/sealer_memory.py" "$T/8cf63c17" 8cf63c17 build "$store" $sizes --versions $v
    for t in c055a3c3 8cf63c17; do echo "# sizes $sizes, $v leaves per document"; python "$here/sealer_memory.py" "$T/$t" "$t" check "$store"; done; rm -rf "$store"; done; done; end_; } > "$here/sealer_memory2.txt" 2>&1
