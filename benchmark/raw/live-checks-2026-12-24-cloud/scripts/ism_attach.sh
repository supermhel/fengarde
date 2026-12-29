#!/bin/bash
# ism_attach.sh <project> <base|provfirst>: fresh start, then read every 15 s for 3 min which indices ISM manages.
S=${WORK:?set WORK to a scratch directory}; P=$1; O=$S/raw/g2/ism-attach/$P-$2.txt; cd "${REPO:?set REPO to the checkout}"
F="-p $P -f infra/docker-compose.yml -f $S/ca/nomemlock.yml -f $S/ca/noports.yml"; [ $2 = provfirst ] && F="$F -f $S/ca/provfirst.yml"
docker compose $F down -v >/dev/null 2>&1; T0=$(date +%s); echo "$(date -u +%FT%TZ) $P $2" > $O
docker compose $F up -d > /dev/null 2>&1; echo "up_exit=$?" >> $O
echo "provision $(docker inspect -f '{{.State.StartedAt}} to {{.State.FinishedAt}}' $(docker compose $F ps -aq provision))" >> $O
for i in $(seq 1 12); do echo "$(( $(date +%s)-T0 ))s without a policy: $(docker compose $F exec -T opensearch curl -s 'localhost:9200/_plugins/_ism/explain/*' | python3 -c "
import json,sys
d=json.load(sys.stdin); print(','.join(sorted(k for k,v in d.items() if isinstance(v,dict) and not k.startswith('.') and not v.get('policy_id') and not v.get('index.plugins.index_state_management.policy_id'))) or 'none')")" >> $O; sleep 15; done
docker compose $F exec -T opensearch curl -s 'localhost:9200/_cat/indices?h=index,creation.date.string&s=creation.date' | grep -v '^\.' >> $O
docker compose $F down -v >/dev/null 2>&1; echo done >> $O
