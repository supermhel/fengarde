#!/usr/bin/env bash
# The runs of docs/reports/first-alert-2026-12-24-cloud.md, in order. Needs a machine of its own: it removes every
# Docker image, container and volume before each cold clone.
# usage: chain.sh <scratch dir> <dir with the proxy-certificate build overlay> <branch> <main commit>
R=$(cd "$(dirname "$0")" && pwd); S=$1; CA=$2; BRANCH=$3; MAIN=$4; O=$R/no-memlock.yml
rm -rf "$S/clone" "$S/main"; mkdir -p "$S/clone" "$S/main"
python3 "$R/hostmon.py" "$R/host.jsonl" & MON=$!
step() { local n=$1 a rc=0; shift; a=$(date +%s.%N); "$@" > "$S/$n.log" 2>&1 || rc=$?
  printf '%-30s %7.1f s  exit %s\n' "$n" "$(echo "$(date +%s.%N)-$a" | bc)" $rc | tee -a "$L"; }
bases() { for t in py312 py313 node22; do docker build --no-cache --target $t -t fgca-$t "$CA" || return 1; done; }
for n in 1 2; do
  docker compose -p fgdemo down -v >/dev/null 2>&1; docker system prune -af --volumes >/dev/null; docker volume prune -af >/dev/null; docker builder prune -af >/dev/null
  rm -rf "$S/clone/fengarde"; cd "$S/clone" || exit 1; sync; echo 3 > /proc/sys/vm/drop_caches; sleep 5
  L=$R/cold$n-steps.txt; : > "$L"; A=$(date +%s.%N)
  step clone git clone -b "$BRANCH" https://github.com/supermhel/fengarde.git
  cd fengarde || exit 1; echo "commit $(git rev-parse HEAD)" >> "$L"
  C=(docker compose -p fgdemo -f infra/docker-compose.yml)
  step make-preflight make preflight
  step pull-third-party-images "${C[@]}" pull --ignore-buildable
  step base-images-plus-proxy-ca bases
  step build "${C[@]}" -f "$CA/ca-overlay.yml" build
  step make-preflight-again make preflight
  echo "clone start to compose up: $(echo "$(date +%s.%N)-$A" | bc | cut -c1-6) s" >> "$L"
  python3 "$R/demo_timing.py" --repo . --project fgdemo --overlay "$O" --out "$R/cold$n" --watch-after 15
done
for n in 1 2 3 4 5 6; do
  "${C[@]}" -f "$O" down -v >/dev/null 2>&1; sleep 5
  python3 "$R/demo_timing.py" --repo . --project fgdemo --overlay "$O" --out "$R/warm$n" --watch-after 15
done
"${C[@]}" -f "$O" down -v >/dev/null 2>&1; sleep 5
bash "$R/boot_series.sh" "$PWD" 20 "$R/first-starts-fix.tsv" "$O" fgdemo
cd "$S/main" && git clone -q https://github.com/supermhel/fengarde.git && cd fengarde && git checkout -q "$MAIN" || exit 1
docker compose -p fgmain -f infra/docker-compose.yml -f "$CA/ca-overlay.yml" build > "$S/build-main.log" 2>&1; echo "build of main: exit $?"; sleep 5
bash "$R/boot_series.sh" "$PWD" 12 "$R/first-starts-main.tsv" "$O" fgmain
kill $MON; echo CHAIN-DONE
