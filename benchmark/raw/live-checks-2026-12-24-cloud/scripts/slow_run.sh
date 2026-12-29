#!/bin/bash
# slow_run.sh <project> <delay s> <fix|nofix> : compose up on fresh volumes with a delayed OpenSearch; log what `up` does.
S=${WORK:?set WORK to a scratch directory}; P=$1; export OS_DELAY=$2; O=$S/raw/g2/slow/$P.txt; cd "${REPO:?set REPO to the checkout}"
F="-p $P -f infra/docker-compose.yml -f $S/ca/nomemlock.yml -f $S/ca/noports.yml -f $S/ca/slow.yml"; [ $3 = nofix ] && F="$F -f $S/ca/nostartperiod.yml"
docker compose $F down -v >/dev/null 2>&1
el() { echo "$(( $(date +%s)-T0 ))s"; }
T0=$(date +%s); echo "$(date -u +%FT%TZ) $P delay=${OS_DELAY}s $3 healthcheck: $(docker compose $F config --format json | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["services"]["opensearch"]["healthcheck"]))')" > $O
docker compose $F up -d > $O.up 2>&1; E=$?; echo "up_exit=$E after $(el)" >> $O; tail -4 $O.up >> $O
for i in $(seq 1 24); do n=$(docker compose $F ps -a --format '{{.Service}} {{.State}} {{.Health}}' | grep -E "opensearch|ws3-indexer|provision" | tr '\n' ';'); echo "$(el) $n" >> $O
  docker compose $F exec -T opensearch curl -s 'localhost:9200/alerts-*/_search?size=0' 2>/dev/null | grep -q '"value":[1-9]' && { echo "$(el) alert in OpenSearch" >> $O; break; }; [ $E = 0 ] && [ $i -ge 8 ] && break; sleep 5; done
docker logs $(docker compose $F ps -aq opensearch) 2>&1 | grep -E "delaying|\] started" | head -3 >> $O
docker inspect -f '{{json .State.Health.Status}} failing={{.State.Health.FailingStreak}}' $(docker compose $F ps -aq opensearch) >> $O
docker compose $F ps -a --format '{{.Service}} {{.State}} {{.Health}}' >> $O; docker compose $F down -v >/dev/null 2>&1; echo "$(el) done" >> $O
