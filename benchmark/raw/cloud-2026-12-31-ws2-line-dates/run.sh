#!/bin/bash
# Part 1, the cost of reading dates: bash run.sh TREES_DIR (one `git archive` per commit, named by it), about 80 minutes.
# Needs python with the repository's pins. It writes its .txt and .json files beside itself.
here=$(cd "$(dirname "$0")" && pwd); raw=$here/..; T=$1; B=4f155379 M=be24e6e3 N=e7e251eb
head_() { echo "# date: $(date -u +%FT%TZ); $(nproc) x$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); Linux $(uname -r); $(python --version); load $(cut -d' ' -f1-3 /proc/loadavg)"; }
end_() { echo "# end: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"; }
turn() { local i=$1 n; shift; n=$#; for ((k = 0; k < n; k++)); do local j=$(((i + k) % n + 1)); echo "${!j}"; done; }   # rotates the order

{ head_; for i in $(seq 1 16); do for t in $(turn "$i" $B $M $N); do
  python "$here/ws2_dates.py" "$T/$t" "$t" 2>/dev/null; done; done; end_; } > "$here/ws2_dates.txt"
{ head_; for i in $(seq 1 16); do for t in $(turn "$i" $B $M $N); do
  python "$raw/cloud-2026-12-28-rule-cost/rule_cost.py" "$T/$t" "$t" 2>/dev/null; done; done; end_; } > "$here/rule_cost.txt"
{ head_; for i in $(seq 1 8); do for t in $(turn "$i" $M $N); do
  for w in "stage-ws2 --n 20000" "stage-ws4 --n 20000" "e2e --rate 0 --max-events 20000"; do
    echo "$t $(cd "$T/$t" && python tools/fengarde_loadtest.py --worker $w --profile realistic 2>/dev/null)"; done; done; done; end_; } > "$here/zero_infra.txt"
# the recorded command of perf-zero-infra, in full, with its idle minutes
for run in $M-1 $N-1 $N-2 $M-2; do
  (cd "$T/${run%-*}" && python "$raw/cloud-2026-12-29-zero-infra/record.py" "$here/full-$run.host.jsonl" \
    python tools/fengarde_loadtest.py --repeat 3 --max-events 20000 --out "$here/full-$run.json"); done
{ head_; python "$here/same_dates.py" "$T/$M" "$T/$N" 600; end_; } > "$here/same_dates.txt"
