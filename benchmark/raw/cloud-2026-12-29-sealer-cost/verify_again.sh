#!/bin/sh
# Eight more pairs of the one row in which compare.sh saw a difference: sh verify_again.sh BEFORE_DIR AFTER_DIR
echo "# date: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"
for i in 1 2 3 4 5 6 7 8; do
  [ $((i % 2)) = 1 ] && order="46840886=$2 c055a3c3=$1" || order="c055a3c3=$1 46840886=$2"
  for t in $order; do
    echo "${t%%=*} $(cd "${t#*=}" && python services/ws10-sealer/test_tile_store.py --bench-docs 100000 --per 1200 --versions 2)"
  done
done
echo "# end: $(date -u +%FT%TZ); load $(cut -d' ' -f1-3 /proc/loadavg)"
