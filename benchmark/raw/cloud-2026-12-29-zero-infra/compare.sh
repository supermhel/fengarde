#!/bin/sh
# d44b158 (the runs of 2026-12-24) and 46840886 in turn on one machine: sh compare.sh OLD_DIR NEW_DIR
# Each directory is a `git archive` of its commit. The harness's own workers, realistic mix, 20,000 events, one process each.
echo "# date: $(date -u +%FT%TZ); $(nproc) x$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); Linux $(uname -r); $(python --version); load $(cut -d' ' -f1-3 /proc/loadavg)"
for i in 1 2 3 4 5 6 7 8; do
  [ $((i % 2)) = 1 ] && order="d44b158=$1 46840886=$2" || order="46840886=$2 d44b158=$1"
  for t in $order; do
    for worker in "stage-ws2 --n 20000" "stage-ws4 --n 20000" "e2e --rate 0 --max-events 20000"; do
      echo "${t%%=*} $(cd "${t#*=}" && python tools/fengarde_loadtest.py --worker $worker --profile realistic)"
    done
  done
done
echo "# end: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"
