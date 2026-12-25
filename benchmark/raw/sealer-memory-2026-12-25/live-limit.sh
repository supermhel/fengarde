#!/usr/bin/env bash
# The live stack at 300 events/s for 25 minutes with ws10-sealer under the 256 MB limit of infra/docker-compose.homelab.yml.
# Only the sealer has that limit; this is not the whole homelab profile. Not a speed measurement: other work ran on the machine.
H=benchmark/raw/cloud-2026-12-24-d5206c32; O=<output dir>; PY=<python with redis>
export COMPOSE_PROJECT_NAME=fgloadtest LT_REDIS_PORT=16379 LT_OS_PORT=19200
L=(docker compose -f infra/docker-compose.yml -f infra/docker-compose.loadtest.yml -f $H/no-memlock.yml)
"${L[@]}" down -v --remove-orphans >/dev/null 2>&1
"${L[@]}" up -d --no-build redis opensearch provision ws2-normalization ws3-indexer ws4-detection ws5-ai ws8-correlation ws9-resolver ws10-sealer 2>&1 | tail -1
"${L[@]}" up -d --no-build --no-recreate --scale ws4-detection=3 ws4-detection 2>&1 | tail -1; sleep 45
C=$("${L[@]}" ps -q ws10-sealer); docker update --memory 256m --memory-swap 256m $C
docker inspect -f 'limit={{.HostConfig.Memory}} restart={{.HostConfig.RestartPolicy.Name}}' $C
docker events --filter container=$C --format '{{.Time}} {{.Action}}' | grep --line-buffered -v exec_ > $O/live-limit.events & e=$!
bash $H/ws10_mem.sh $C $O/live-limit.tsv & m=$!
date -u +"load starts %s %FT%TZ"
$PY tools/fengarde_loadtest_live.py --redis-port 16379 --os-port 19200 --project fgloadtest --rates --soak-rate 300 --soak-min 25 --out $O/live-limit
docker inspect -f 'restarts={{.RestartCount}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}} started={{.State.StartedAt}}' $C
docker logs --since 70m $C 2>&1 | grep -v '"level": "debug"' | tail -60 > $O/live-limit.log
kill $e $m; "${L[@]}" down -v --remove-orphans >/dev/null 2>&1; echo LIMIT-DONE
