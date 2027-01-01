#!/bin/bash
# The sealer before 434, on `main` with 434 and 436, and with the cheaper file check, in turn: bash run3.sh TREES_DIR (one `git archive` per commit, named by it).
# About 30 minutes. Needs python with the repository's pins. It writes its .txt and .jsonl beside itself.
here=$(cd "$(dirname "$0")" && pwd); raw=$here/..; T=$1
if [ "$2" != inner ]; then exec python "$raw/cloud-2026-12-29-zero-infra/record.py" "$here/host3.jsonl" bash "$here/run3.sh" "$T" inner; fi
head_() { echo "# date: $(date -u +%FT%TZ); $(nproc) x$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); Linux $(uname -r); $(python --version); load $(cut -d' ' -f1-3 /proc/loadavg)"; }
end_() { echo "# end: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"; }
turn() { case $(($1 % 3)) in 1) echo be24e6e3 3439658a 55f327d9;; 2) echo 3439658a 55f327d9 be24e6e3;; 0) echo 55f327d9 be24e6e3 3439658a;; esac; }
{ head_; for i in $(seq 1 8); do for t in $(turn "$i"); do
  python "$raw/cloud-2026-12-29-sealer-cost/seal_cost.py" "$T/$t" "$t"
  python "$here/seal_small.py" "$T/$t" "$t"
  for a in "" "--per 1200 --versions 2" "--per 1000"; do
    echo "$t $(cd "$T/$t" && python services/ws10-sealer/test_tile_store.py --bench-docs 100000 $a)"; done; done; done; end_; } > "$here/check_cost.txt" 2>&1
{ head_; for i in 1 2 3; do for t in $(turn "$i"); do
  python "$raw/cloud-2026-12-30-after-429-430-432/sealer_memory.py" "$T/$t" "$t" sign 100000; done; done; end_; } > "$here/check_memory.txt" 2>&1
