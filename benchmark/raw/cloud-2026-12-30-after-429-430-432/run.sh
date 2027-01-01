#!/bin/bash
# All comparisons, one after the other: bash run.sh TREES_DIR (one `git archive` per commit, named by it), about 90 minutes.
# Needs python with the repository's pins, and redis-server. It writes its .txt files beside itself.
here=$(cd "$(dirname "$0")" && pwd); raw=$here/..; T=$1
head_() { echo "# date: $(date -u +%FT%TZ); $(nproc) x$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); Linux $(uname -r); $(python --version); load $(cut -d' ' -f1-3 /proc/loadavg)"; }
end_() { echo "# end: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"; }
turn() { local i=$1 n; shift; n=$#; for ((k = 0; k < n; k++)); do local j=$(((i + k) % n + 1)); echo "${!j}"; done; }   # rotates the order

{ head_; for i in $(seq 1 8); do for t in $(turn "$i" a27545ff 8cf63c17 affe4f26); do
  python "$raw/cloud-2026-12-28-rule-cost/rule_cost.py" "$T/$t" "$t" 2>/dev/null; done; done; end_; } > "$here/rule_cost.txt"

redis-server --port 16390 --save "" --appendonly no --daemonize yes >/dev/null; sleep 1
{ head_; redis-server --version; for i in $(seq 1 6); do for t in $(turn "$i" a27545ff 8cf63c17); do
  python "$here/redis_cost.py" "$T/$t" "$t" 16390 2>/dev/null; done; done; end_; } > "$here/redis_cost.txt"
redis-cli -p 16390 shutdown nosave

{ head_; for i in $(seq 1 8); do for t in $(turn "$i" 46840886 8cf63c17 affe4f26); do
  for w in "stage-ws2 --n 20000" "stage-ws4 --n 20000" "e2e --rate 0 --max-events 20000"; do
    echo "$t $(cd "$T/$t" && python tools/fengarde_loadtest.py --worker $w --profile realistic 2>/dev/null)"; done; done; done; end_; } > "$here/zero_infra.txt"

{ head_; for i in $(seq 1 8); do for t in $(turn "$i" c055a3c3 8cf63c17); do
  python "$raw/cloud-2026-12-29-sealer-cost/seal_cost.py" "$T/$t" "$t"
  for a in "" "--per 1200 --versions 2" "--per 1000"; do
    echo "$t $(cd "$T/$t" && python services/ws10-sealer/test_tile_store.py --bench-docs 100000 $a)"; done; done; done; end_; } > "$here/sealer_cost.txt"

{ head_; for i in 1 2 3; do for t in $(turn "$i" c055a3c3 8cf63c17); do python "$here/sealer_memory.py" "$T/$t" "$t" sign 100000; done; done
  for t in c055a3c3 8cf63c17; do python "$here/sealer_memory.py" "$T/$t" "$t" sign 1000000; done
  store=$(mktemp -d); python "$here/sealer_memory.py" "$T/8cf63c17" 8cf63c17 build "$store" 217x13762 13646
  for t in 8cf63c17 c055a3c3; do python "$here/sealer_memory.py" "$T/$t" "$t" check "$store"; done; rm -rf "$store"; end_; } > "$here/sealer_memory.txt" 2>&1

for t in c055a3c3 8cf63c17; do { head_; echo "# mem.py $t 1000000 --split, 860 leaves/s of simulated time"
  python "$raw/sealer-memory-2026-12-25/mem.py" "$T/$t" 1000000 --split; end_; } > "$here/sealer_growth_$t.txt" 2>&1; done
