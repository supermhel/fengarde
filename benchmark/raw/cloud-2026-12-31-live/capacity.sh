#!/usr/bin/env bash
# One load run on fresh volumes with the sealer, for the measured-capacity and live-stack tables of docs/guides/sizing.md.
# The steps of ../cloud-2026-12-25-a27545ff/capacity.sh. New: "CUT" when the harness ends with an error, and the number of events
# that OpenSearch counts after the drain (in <name>.counters.txt).
# usage: capacity.sh <run name> <ws2 replicas> <ws4 replicas> <python with redis> <dir for the state file> <harness arguments...>
R=$(cd "$(dirname "$0")" && pwd); H=$R/../cloud-2026-12-24-d5206c32; cd "$R/../../.." || exit 1
name=$1; n2=$2; n4=$3; PY=$4; ST=$5/$name.state; shift 5
export COMPOSE_PROJECT_NAME=fgloadtest LT_REDIS_PORT=16379 LT_OS_PORT=19200
L=(docker compose -f infra/docker-compose.yml -f infra/docker-compose.loadtest.yml -f "$H/no-memlock.yml")
W="ws2-normalization ws3-indexer ws4-detection ws5-ai ws8-correlation ws9-resolver ws10-sealer"
"${L[@]}" down -v --remove-orphans >/dev/null 2>&1
"${L[@]}" up -d --no-build redis opensearch provision $W 2>&1 | tail -1
"${L[@]}" up -d --no-build --no-recreate --scale ws2-normalization=$n2 --scale ws4-detection=$n4 ws2-normalization ws4-detection 2>&1 | tail -1
for _ in $(seq 1 60); do bad=0; for s in $W; do st=$("${L[@]}" ps --format '{{.Health}}' $s); { [ -z "$st" ] || echo "$st" | grep -qv '^healthy$'; } && bad=1; done; [ $bad = 0 ] && break; sleep 3; done; echo "bad=$bad"
$PY "$H/context.py" snap $COMPOSE_PROJECT_NAME "$PWD" "$ST" start
for _ in $(seq 1 40); do l=$(cut -d' ' -f1 /proc/loadavg); [ "$(echo "$l < 0.6" | bc)" = 1 ] && break; sleep 5; done; echo "load1 $l before the run"
bash "$H/ws10_mem.sh" "$("${L[@]}" ps -q ws10-sealer)" "$R/$name.ws10-memory.tsv" & c=$!
python3 "$H/hostmon.py" "$R/$name.host.jsonl" & a=$!; sleep 60
$PY "$H/streams.py" 16379 "$R/$name.streams.jsonl" & b=$!
date -u +"$name load starts %s %FT%TZ" | tee -a "$R/starts.txt"
$PY tools/fengarde_loadtest_live.py --redis-port 16379 --os-port 19200 --project fgloadtest "$@" --out "benchmark/raw/$(basename "$R")/$name" || echo "CUT $name" | tee -a "$R/starts.txt"
$PY "$H/context.py" snap $COMPOSE_PROJECT_NAME "$PWD" "$ST" end; kill $a $b $c
$PY "$H/context.py" merge "$ST" "$R/$name.json"
{ echo "# state after $name, $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "## ws3-indexer /metrics: conflicts, failures, retries"
  "${L[@]}" exec -T ws3-indexer python -c "import urllib.request as u;print(u.urlopen('http://127.0.0.1:8003/metrics').read().decode())" | grep -v '^#' | grep -E 'conflict|fail|retr|bulk|dead'
  echo "## events in OpenSearch"; curl -s -X POST localhost:19200/events-*/_refresh >/dev/null; curl -s "localhost:19200/events-*/_count"; echo
  echo "## container restarts"; docker inspect -f '{{.Name}} restarts={{.RestartCount}} oom={{.State.OOMKilled}} started={{.State.StartedAt}}' $("${L[@]}" ps -q)
  echo "## dead-letter streams"; "${L[@]}" exec -T redis redis-cli --scan --pattern '*deadletter*'
  echo "## warnings and errors in the service logs, grouped"; "${L[@]}" logs --no-color --no-log-prefix 2>/dev/null | grep -E '"level": "(warn|error)"' | grep -oE '"service": "[^"]*"|"msg": "[^"]{0,160}' | paste - - | sort | uniq -c | sort -rn | head -20
} > "$R/$name.counters.txt" 2>&1
"${L[@]}" down -v --remove-orphans >/dev/null 2>&1; echo "RUN-DONE $name"
