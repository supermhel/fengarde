#!/bin/bash
# slow_retry.sh <project>: control without start_period, 160 s delay: `up` aborts; run it again once OpenSearch is healthy.
# Then give the indices without an ISM policy one by hand.
S=${WORK:?set WORK to a scratch directory}; P=$1; export OS_DELAY=160; O=$S/raw/g2/slow/retry-$P.txt; cd "${REPO:?set REPO to the checkout}"
F="-p $P -f infra/docker-compose.yml -f $S/ca/nomemlock.yml -f $S/ca/noports.yml -f $S/ca/slow.yml -f $S/ca/nostartperiod.yml"
docker compose $F down -v >/dev/null 2>&1; T0=$(date +%s); el() { echo "$(( $(date +%s)-T0 ))s"; }; q() { docker compose $F exec -T opensearch curl -s "$@" 2>/dev/null; }
echo "$(date -u +%FT%TZ) $P" > $O
docker compose $F up -d > $O.up 2>&1; echo "first up_exit=$? after $(el): $(tail -1 $O.up)" >> $O
until [ "$(docker inspect -f '{{.State.Health.Status}}' $(docker compose $F ps -aq opensearch))" = healthy ]; do sleep 2; [ $(( $(date +%s)-T0 )) -gt 400 ] && break; done; echo "$(el) OpenSearch healthy" >> $O
docker compose $F up -d > $O.up2 2>&1; echo "second up_exit=$? at $(el)" >> $O
for i in $(seq 1 30); do q 'localhost:9200/alerts-*/_search?size=0' | grep -q '"value":[1-9]' && { echo "$(el) alert in OpenSearch" >> $O; break; }; sleep 2; done
docker compose $F ps -a --format '{{.Service}} {{.State}} {{.Health}}' | sort >> $O; sleep 45
un() { q 'localhost:9200/_plugins/_ism/explain/*' | python3 -c "
import json,sys
d=json.load(sys.stdin); print(' '.join(sorted(k for k,v in d.items() if isinstance(v,dict) and not k.startswith('.') and not v.get('policy_id') and not v.get('index.plugins.index_state_management.policy_id'))))"; }
U=$(un); echo "$(el) without a policy: ${U:-none}" >> $O
for x in $U; do case $x in reports-*) p=reports-365d;; entities-*) p=entities-365d;; alerts-*) p=alerts-365d;; events-common-*) p=events-common-90d;; seal-*) p=seal-400d;; esac
  echo "add $p to $x: $(q -X POST "localhost:9200/_plugins/_ism/add/$x" -H 'Content-Type: application/json' -d "{\"policy_id\":\"$p\"}")" >> $O; done
sleep 5; U=$(un); echo "$(el) without a policy after the add calls: ${U:-none}" >> $O
docker compose $F down -v >/dev/null 2>&1; echo "$(el) done" >> $O
