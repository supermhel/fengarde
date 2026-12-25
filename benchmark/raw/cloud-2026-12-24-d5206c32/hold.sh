#!/usr/bin/env bash
# One 12-minute hold on fresh volumes with the sealer, as in section 11d of benchmark/loadtest.md (branch bench/live-stack-cloud).
# REPO=<other checkout> runs that commit instead (the control).
# usage: hold.sh <run name> <events/s> <ws2 replicas> <python with redis> <dir for the state file>   images are built beforehand
R=$(cd "$(dirname "$0")" && pwd); cd "${REPO:-$R/../../..}" || exit 1; name=$1; rate=$2; n2=$3; PY=$4; ST=$5/$name.state
export COMPOSE_PROJECT_NAME=fgloadtest LT_REDIS_PORT=16379 LT_OS_PORT=19200
L=(docker compose -f infra/docker-compose.yml -f infra/docker-compose.loadtest.yml -f "$R/no-memlock.yml")
W="ws2-normalization ws3-indexer ws4-detection ws5-ai ws8-correlation ws9-resolver ws10-sealer"
"${L[@]}" down -v --remove-orphans >/dev/null 2>&1
"${L[@]}" up -d --no-build redis opensearch provision $W 2>&1 | tail -1
"${L[@]}" up -d --no-build --no-recreate --scale ws2-normalization=$n2 --scale ws4-detection=3 ws2-normalization ws4-detection 2>&1 | tail -1
for _ in $(seq 1 60); do bad=0; for s in $W; do st=$("${L[@]}" ps --format '{{.Health}}' $s); { [ -z "$st" ] || echo "$st" | grep -qv '^healthy$'; } && bad=1; done; [ $bad = 0 ] && break; sleep 3; done; echo "bad=$bad"
$PY "$R/context.py" snap $COMPOSE_PROJECT_NAME "$PWD" "$ST" start
for _ in $(seq 1 40); do l=$(cut -d' ' -f1 /proc/loadavg); [ "$(echo "$l < 0.6" | bc)" = 1 ] && break; sleep 5; done; echo "load1 $l before the run"
python3 "$R/hostmon.py" "$R/$name.host.jsonl" & a=$!; $PY "$R/streams.py" 16379 "$R/$name.streams.jsonl" & b=$!
bash "$R/ws10_mem.sh" "$("${L[@]}" ps -q ws10-sealer)" "$R/$name.ws10-memory.tsv" & c=$!
$PY tools/fengarde_loadtest_live.py --redis-port 16379 --os-port 19200 --project fgloadtest --rates --soak-rate $rate --soak-min 12 --out "$R/$name"
$PY "$R/context.py" snap $COMPOSE_PROJECT_NAME "$PWD" "$ST" end; kill $a $b $c
$PY "$R/context.py" merge "$ST" "$R/$name.json"
{ echo "# state after $name, $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "## ws3-indexer /metrics: conflicts, failures, retries"
  "${L[@]}" exec -T ws3-indexer python -c "import urllib.request as u;print(u.urlopen('http://127.0.0.1:8003/metrics').read().decode())" | grep -v '^#' | grep -E 'conflict|fail|retr|bulk|dead'
  echo "## container restarts"; docker inspect -f '{{.Name}} restarts={{.RestartCount}} oom={{.State.OOMKilled}} started={{.State.StartedAt}}' $("${L[@]}" ps -q)
  echo "## dead-letter streams"; "${L[@]}" exec -T redis redis-cli --scan --pattern '*deadletter*'
  echo "## warnings and errors in the service logs, grouped"; "${L[@]}" logs --no-color --no-log-prefix 2>/dev/null | grep -E '"level": "(warn|error)"' | grep -oE '"service": "[^"]*"|"msg": "[^"]{0,160}' | paste - - | sort | uniq -c | sort -rn | head -20
} > "$R/$name.counters.txt" 2>&1
"${L[@]}" down -v --remove-orphans >/dev/null 2>&1; echo "HOLD-DONE $name"
