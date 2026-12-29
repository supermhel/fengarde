#!/usr/bin/env bash
# The live stack in the homelab profile (all its memory limits), WS-2 x1, WS-4 x3, fresh volumes. Not a speed measurement.
# usage: live.sh <run name> <sealer image> <events/s> <minutes> <python with redis> [seconds after the load start at which the sealer gets SIGKILL...]
R=$(cd "$(dirname "$0")" && pwd); H=$R/../cloud-2026-12-24-d5206c32; cd "$R/../../.." || exit 1
name=$1; img=$2; rate=$3; min=$4; PY=$5; shift 5
export COMPOSE_PROJECT_NAME=fgloadtest LT_REDIS_PORT=16379 LT_OS_PORT=19200 FENGARDE_HOMELAB_VOL_PREFIX=fgloadtest-homelab
docker tag "$img" fgloadtest-ws10-sealer
L=(docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml -f infra/docker-compose.loadtest.yml -f "$H/no-memlock.yml")
"${L[@]}" down -v --remove-orphans >/dev/null 2>&1
"${L[@]}" up -d --no-build redis opensearch provision ws2-normalization ws3-indexer ws4-detection ws5-ai ws8-correlation ws9-resolver ws10-sealer 2>&1 | tail -1
"${L[@]}" up -d --no-build --no-recreate --scale ws4-detection=3 ws4-detection 2>&1 | tail -1; sleep 45
C=$("${L[@]}" ps -q ws10-sealer)
{ docker inspect -f 'image={{.Image}} limit={{.HostConfig.Memory}} restart={{.HostConfig.RestartPolicy.Name}}' "$C"
docker events --filter "label=com.docker.compose.project=fgloadtest" --filter event=oom --filter event=die --filter event=start \
  --format '{{.Time}} {{.Actor.Attributes.name}} {{.Action}} {{.Actor.Attributes.exitCode}}' > "$R/$name.events.txt" & e=$!
bash "$H/ws10_mem.sh" "$C" "$R/$name.ws10-memory.tsv" & m=$!
$PY "$H/streams.py" 16379 "$R/$name.streams.jsonl" & s=$!
date -u +"load starts %s %FT%TZ"
( t=0; for k in "$@"; do sleep $((k - t)); t=$k; kill -9 "$(docker inspect -f '{{.State.Pid}}' "$C")" && date -u +"SIGKILL sent %s %FT%TZ"; done ) & k=$!
$PY tools/fengarde_loadtest_live.py --redis-port 16379 --os-port 19200 --project fgloadtest --rates --soak-rate "$rate" --soak-min "$min" --out "$R/$name"
wait $k; date -u +"harness done %s %FT%TZ"
for _ in $(seq 1 120); do q=$("${L[@]}" exec -T redis redis-cli XINFO GROUPS seal.leaves | tr '\n' ' '); echo "$q" | grep -q "pending 0 .*lag 0" && break; sleep 5; done
date -u +"seal.leaves: $q at %s %FT%TZ"; sleep 75                          # one more checkpoint
for x in $("${L[@]}" ps -aq); do docker inspect -f '{{.Name}} restarts={{.RestartCount}} oom={{.State.OOMKilled}} status={{.State.Status}} exit={{.State.ExitCode}} limit={{.HostConfig.Memory}}' "$x"; done
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'
"${L[@]}" exec -T redis redis-cli --scan --pattern '*deadletter*'
"${L[@]}" exec -T ws10-sealer python -c "import urllib.request as u;print(u.urlopen('http://127.0.0.1:8010/metrics').read().decode())" | grep -v '^#' | cut -c1-1500
docker logs "$C" 2>&1 | grep -v '"level": "debug"' | cut -c1-300 | tail -40
"${L[@]}" run --rm --no-deps -T --user 0 -v "$R/every_record.py:/every_record.py:ro" --entrypoint python ws3-indexer /every_record.py; rc=$?; echo "check exit $rc"
} > "$R/$name.txt" 2>&1
kill $e $m $s; [ "$rc" = 0 ] || { echo "LIVE-DONE (check failed, stack left up)" >> "$R/$name.txt"; exit 1; }
"${L[@]}" down -v --remove-orphans >/dev/null 2>&1; echo "LIVE-DONE" >> "$R/$name.txt"
