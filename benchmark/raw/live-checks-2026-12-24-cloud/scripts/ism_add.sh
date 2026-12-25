#!/bin/bash
# ism_add.sh <project>: default start, then give every index without an ISM policy one by hand and read it back for a minute.
S=${WORK:?set WORK to a scratch directory}; P=$1; O=$S/raw/g2/ism-attach/$P-add.txt; cd "${REPO:?set REPO to the checkout}"
F="-p $P -f infra/docker-compose.yml -f $S/ca/nomemlock.yml -f $S/ca/noports.yml"; q() { docker compose $F exec -T opensearch curl -s "$@" 2>/dev/null; }
un() { q 'localhost:9200/_plugins/_ism/explain/*' | python3 -c "
import json,sys
d=json.load(sys.stdin); print(' '.join(sorted(k for k,v in d.items() if isinstance(v,dict) and not k.startswith('.') and not v.get('policy_id') and not v.get('index.plugins.index_state_management.policy_id'))))"; }
docker compose $F down -v >/dev/null 2>&1; T0=$(date +%s); el() { echo "$(( $(date +%s)-T0 ))s"; }; echo "$(date -u +%FT%TZ) $P" > $O
docker compose $F up -d >/dev/null 2>&1; echo "up_exit=$? $(el)" >> $O; sleep 20; U=$(un); echo "$(el) without a policy: ${U:-none}" >> $O
for x in $U; do case $x in reports-*) p=reports-365d;; entities-*) p=entities-365d;; alerts-*) p=alerts-365d;; events-common-*) p=events-common-90d;; seal-*) p=seal-400d;; esac
  echo "POST _plugins/_ism/add/$x $p: $(q -X POST "localhost:9200/_plugins/_ism/add/$x" -H 'Content-Type: application/json' -d "{\"policy_id\":\"$p\"}")" >> $O; done
for i in 1 2 3; do sleep 3; U=$(un); echo "$(el) without a policy: ${U:-none}" >> $O; done
q 'localhost:9200/_plugins/_ism/explain/reports-*' >> $O; docker compose $F down -v >/dev/null 2>&1; echo >> $O; echo done >> $O
