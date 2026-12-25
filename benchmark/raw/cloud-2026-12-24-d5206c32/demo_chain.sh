#!/usr/bin/env bash
# The demo starts of docs/reports/demo-and-speed-2026-12-24-cloud.md, in order: 2 fresh clones with nothing built, 10 starts
# with the host's file cache dropped, 6 without (the procedure of the runs of 9e26cb89). Fresh volumes every time.
# Needs a machine of its own: it prunes every unused Docker image, container and volume before each clone.
# usage: demo_chain.sh <new empty dir for the clones> <dir with the proxy-certificate build overlay> <branch> <full commit>
R=$(cd "$(dirname "$0")" && pwd); S=$1; CA=$2; BRANCH=$3; WANT=$4; O=$R/no-memlock.yml
python3 "$R/hostmon.py" "$R/host-demo.jsonl" & MON=$!; trap 'kill $MON' EXIT
now() { date +%s.%N; }; since() { echo "$(now)-$1" | bc | cut -c1-6; }
step() { local n=$1 a rc=0; shift; a=$(now); "$@" > "$S/$n.log" 2>&1 || rc=$?
  printf '%-30s %7.1f s  exit %s\n' "$n" "$(echo "$(now)-$a" | bc)" $rc | tee -a "$L"; }
bases() { for t in py312 py313 node22; do docker build --no-cache --target $t -t fgca-$t "$CA" || return 1; done; }
down() { docker compose -p fgdemo -f infra/docker-compose.yml -f "$O" down -v >/dev/null 2>&1; }
cold_cache() { sync; echo 3 > /proc/sys/vm/drop_caches; sleep 5; }
start() {  # the two parts of `make demo`: preflight, then compose up. The preflight's time is recorded beside the run.
  local a; a=$(now); make preflight > "$S/pre.log" 2>&1; echo "$1 commit=$(git rev-parse HEAD) preflight_s=$(since "$a") exit=$?" >> "$R/preflight.txt"
  python3 "$R/demo_timing.py" --repo . --project fgdemo --overlay "$O" --out "$R/$1" --watch-after 15; }
: > "$R/preflight.txt"
for n in 1 2; do
  docker system prune -af --volumes >/dev/null; docker volume prune -af >/dev/null; docker builder prune -af >/dev/null
  mkdir -p "$S/clone$n"; cd "$S/clone$n" || exit 1; cold_cache
  L=$R/clone$n-steps.txt; : > "$L"; A=$(now)
  step clone git clone -b "$BRANCH" https://github.com/supermhel/fengarde.git
  cd fengarde || exit 1; [ "$(git rev-parse HEAD)" = "$WANT" ] || { echo "WRONG COMMIT"; exit 1; }
  echo "commit $(git rev-parse HEAD)" >> "$L"
  C=(docker compose -p fgdemo -f infra/docker-compose.yml)
  step pull-third-party-images "${C[@]}" pull --ignore-buildable
  step base-images-plus-proxy-ca bases
  step build "${C[@]}" -f "$CA/ca-overlay.yml" build
  echo "clone start to the demo command: $(since "$A") s" >> "$L"
  start clone$n; down
done
docker image inspect $(docker images -q 'fgdemo-*') --format '{{index .RepoTags 0}} {{.Id}} {{.Created}}' > "$R/demo-images.txt"
for n in 01 02 03 04 05 06 07 08 09 10; do cold_cache; start cold$n; down; done
for n in 1 2 3 4 5 6; do sleep 5; start warm$n; down; done
echo CHAIN-DONE
