#!/bin/bash
# The commands of ../sealer-verify-2026-12-24-cloud.txt on one tree: bash verify.sh TREE full|before
# full: all of them, 6 repeats, 3 cold, one million leaves once. before: only the cold and the million-leaf runs.
cd "$1" || exit 1
t=services/ws10-sealer/test_tile_store.py
run() { echo "\$ python3 $t --bench-docs $*"; python3 $t --bench-docs "$@" 2>&1; }
echo "date: $(date -u +%FT%TZ)"
echo "machine: shared cloud virtual machine; $(nproc) x$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); $(awk '/MemTotal/{printf "%.1f GiB", $2/1048576}' /proc/meminfo); Linux $(uname -r | cut -d- -f1); $(python3 --version); $(stat -f -c %T "${TMPDIR:-/tmp}")"
echo "code: $(basename "$1")"
if [ "$2" = full ]; then for i in 1 2 3 4 5 6; do
  echo; echo "## repeat $i, loadavg $(cut -d' ' -f1-3 /proc/loadavg)"
  run 1000; run 10000; run 100000; run 100000 --per 1200 --versions 2; run 100000 --per 1000; done; fi
echo "## cold page cache"; for i in 1 2 3; do run 100000 --cold; done
echo "## one million leaves, one run"; run 1000000
echo "end: $(date -u +%FT%TZ)"
