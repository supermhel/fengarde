#!/bin/sh
# The two sealer costs before (c055a3c3) and after (46840886) pull request 407, in turn: sh compare.sh BEFORE_DIR AFTER_DIR
# Each directory is a `git archive` of its commit. About 12 minutes on an idle machine.
here=$(dirname "$0")
echo "# date: $(date -u +%FT%TZ); $(nproc) x$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); Linux $(uname -r); $(python --version); load $(cut -d' ' -f1-3 /proc/loadavg)"
for i in 1 2 3 4 5; do
  [ $((i % 2)) = 1 ] && order="c055a3c3=$1 46840886=$2" || order="46840886=$2 c055a3c3=$1"
  for t in $order; do
    python "$here/seal_cost.py" "${t#*=}" "${t%%=*}"
    echo "${t%%=*} $(cd "${t#*=}" && python services/ws10-sealer/test_tile_store.py --bench-docs 100000)"
    echo "${t%%=*} $(cd "${t#*=}" && python services/ws10-sealer/test_tile_store.py --bench-docs 100000 --per 1200 --versions 2)"
  done
done
echo "# end: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"
