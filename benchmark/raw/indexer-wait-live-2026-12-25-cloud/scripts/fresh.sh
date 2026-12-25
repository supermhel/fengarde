#!/bin/bash
# fresh.sh <series> <checkout> <runs> <mode base|ha>: <runs> starts on empty volumes, measured with iw.py.
# $IW is the directory of this script; $OV the machine overlay(s). The recipe is the one of `make up` / `make ha-up`.
IW=$(cd "$(dirname "$0")" && pwd); SERIES=$1; REPO=$2; RUNS=$3; MODE=$4; OUT=$IW/raw/$SERIES; mkdir -p "$OUT"; cd "$REPO" || exit 1
export COMPOSE_PROJECT_NAME=infra
if [ "$MODE" = ha ]; then dc() { docker compose -f infra/docker-compose.yml -f infra/docker-compose.ha.yml -f "$IW/cloud.yml" -f "$IW/cloud-ha.yml" --profile ha "$@"; }
else dc() { docker compose -f infra/docker-compose.yml -f "$IW/cloud.yml" "$@"; }; fi
dc build -q > "$OUT/build.log" 2>&1; echo "build exit $?"
for r in $(seq 1 "$RUNS"); do
  { echo "=== $SERIES run $r, commit $(git rev-parse HEAD), $(date -u +%FT%TZ)"
    dc down -v > /dev/null 2>&1
    echo "volumes of the project before the start: $(docker volume ls -q --filter label=com.docker.compose.project=infra | wc -l), containers: $(docker ps -aq --filter label=com.docker.compose.project=infra | wc -l)"
    [ "$MODE" = base ] && { sh infra/preflight.sh > "$OUT/run$r.preflight.txt" 2>&1; echo "preflight exit $?"; }
    b=$(date +%s); docker events --since "$b" --filter type=container --filter event=start --filter event=die --format '{{.Time}} {{.TimeNano}} {{.Action}} {{.Actor.Attributes.name}} {{.Actor.Attributes.exitCode}}' > "$OUT/run$r.events.txt" & EV=$!
    dc up -d > "$OUT/run$r.up.txt" 2>&1; rc=$?; e=$(date +%s); echo "up -d: exit $rc after $((e-b)) s"
    until curl -sf -o /dev/null http://127.0.0.1:8080/api/incidents; do sleep 1; [ $(( $(date +%s)-e )) -gt 180 ] && break; done; echo "console answers $(( $(date +%s)-b )) s after the start"
    [ "$MODE" = ha ] && export IW_OS="http://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' siem-store-ha-1 | awk '{print $1}'):9200"
    python3 tools/console_tour_traffic.py; python3 "$IW/iw.py" send "$SERIES-r$r" 3
    sleep 25; python3 "$IW/iw.py" snap "$SERIES-r$r-early"
    sleep 65; python3 "$IW/iw.py" count "$SERIES-r$r" 3; python3 "$IW/iw.py" snap "$SERIES-r$r-late"
    kill $EV; docker logs "$(docker ps -a --format '{{.Names}}' | grep provision | head -1)" > "$OUT/run$r.provision.log" 2>&1
    docker logs infra-ws3-indexer-1 2>&1 | grep -E '"level": ?"(error|warn|warning)"|Traceback' | sort | uniq -c > "$OUT/run$r.ws3-warnings.txt"
  } > "$OUT/run$r.txt" 2>&1
  echo "$SERIES run $r done"; grep -h SUMMARY "$OUT/run$r.txt"
done
