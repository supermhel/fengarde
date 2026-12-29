#!/usr/bin/env bash
# usage: chain2.sh <checkout of the fix> <checkout of main> <images fgdemo / fgmain are built>
R=$(cd "$(dirname "$0")" && pwd); O=$R/no-memlock.yml; F=$1; M=$2
sed 's/-f "$4")/-f "$4" -f "$6")/' "$R/boot_series.sh" > /tmp/boot_fast.sh
bash /tmp/boot_fast.sh "$M" 8 "$R/fast-cleanup-main.tsv" "$O" fgmain "$R/fast-cleanup.yml"
bash /tmp/boot_fast.sh "$F" 8 "$R/fast-cleanup-fix.tsv" "$O" fgdemo "$R/fast-cleanup.yml"
cd "$F" || exit 1; C=(docker compose -p fgdemo -f infra/docker-compose.yml -f "$O"); : > "$R/page-at-return.tsv"
for _ in 1 2 3 4 5; do
  T=$(date +%s.%N); "${C[@]}" up -d >/dev/null 2>&1; node "$R/page_at_return.mjs" "$T" | tee -a "$R/page-at-return.tsv"
  "${C[@]}" down -v >/dev/null 2>&1; sleep 3
done
"${C[@]}" up -d >/dev/null 2>&1; sleep 30
echo CHAIN2-DONE
