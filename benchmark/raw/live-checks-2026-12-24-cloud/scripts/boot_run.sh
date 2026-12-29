#!/bin/bash
# One fresh start: new volumes, `compose up -d`, watch OpenSearch and the console. boot_run.sh <run> <full|quick> [extra -f overlay ...]
S=${WORK:?set WORK to a scratch directory}; R=$1; MODE=$2; shift 2; O=$S/raw/g2/console; cd "${REPO:?set REPO to the checkout}"
export COMPOSE_PROJECT_NAME=fglc; F="-f infra/docker-compose.yml -f $S/ca/nomemlock.yml $*"
docker compose $F down -v >/dev/null 2>&1
T0=$(date +%s%3N); echo "run $R $MODE t0=$(date -u +%FT%T.%3NZ)" > $O/run$R.txt
( docker compose $F up -d > $O/run$R.up.txt 2>&1; echo "up_exit=$? up_s=$(( ($(date +%s%3N)-T0) ))ms" >> $O/run$R.txt ) &
if [ $MODE = full ]; then NODE_PATH=$(npm root -g) node $S/tools/console_time.cjs 198.51.100.23 $T0 60 $O/run$R-first.png >> $O/run$R.txt 2>&1 & W=$!; fi
IDX=never; LIM=$([ $MODE = full ] && echo 55 || echo 40)
while [ $(( $(date +%s%3N)-T0 )) -lt $((LIM*1000)) ]; do
  if curl -s -m 2 'http://127.0.0.1:9200/alerts-*/_search?size=1&q=src_endpoint.ip:%22198.51.100.23%22' 2>/dev/null | grep -q '"total":{"value":[1-9]'; then IDX=$(( $(date +%s%3N)-T0 ))ms; break; fi; sleep 0.25; done
echo "demo_alert_in_opensearch=$IDX" >> $O/run$R.txt
[ -n "$W" ] && wait $W
echo "events_indexed=$(curl -s 'http://127.0.0.1:9200/events-*/_count' | grep -o '"count":[0-9]*')" >> $O/run$R.txt
docker logs fglc-ws3-indexer-1 2>&1 | grep "trimmed" > $O/run$R.ws3-trim.txt
docker exec siem-bus redis-cli zrange "$(docker exec siem-bus redis-cli --scan --pattern 'ws8:corr:*' | head -1)" 0 -1 > $O/run$R.ws8-has.txt 2>&1
echo "ws3_trimmed_before_reading=$(wc -l < $O/run$R.ws3-trim.txt) ws8_got_demo_alert=$(grep -c 198.51.100.23 $O/run$R.ws8-has.txt)" >> $O/run$R.txt
curl -s 'http://127.0.0.1:9200/_plugins/_ism/explain/*' | python3 -c "
import json,sys
d=json.load(sys.stdin); print('indices_without_ism_policy='+(','.join(sorted(k for k,v in d.items() if isinstance(v,dict) and not k.startswith('.') and not v.get('policy_id') and not v.get('index.plugins.index_state_management.policy_id'))) or 'none'))" >> $O/run$R.txt
curl -s 'http://127.0.0.1:9200/_cat/indices?h=index,creation.date.string,docs.count&s=creation.date' > $O/run$R.indices.txt
for c in opensearch provision ws3-indexer devkit-feeder; do echo "started $c $(docker inspect -f '{{.State.StartedAt}} finished {{.State.FinishedAt}}' $(docker compose $F ps -aq $c))"; done >> $O/run$R.txt
if [ $MODE = full ]; then NODE_PATH=$(npm root -g) node $S/tools/console_burst.cjs 3 $((R*10)) $O/bursts.jsonl $O/run$R-bursts.png >> $O/run$R.txt 2>&1; fi
cat $O/run$R.txt
