#!/bin/bash
# Point 4: the setup job fails on a first start. p4.sh <case>; the way back is the text of docs/guides/ops-lifecycle.md.
. "$(dirname "$0")/lib.sh"; REPO=$1; CASE=$2; cd "$REPO" || exit 1; M=p4$CASE
nofault; dc down -v >/dev/null 2>&1; echo "=== point 4, case $CASE, commit $(git rev-parse HEAD), $(date -u +%FT%TZ), volumes before: $(docker volume ls -q --filter label=com.docker.compose.project=infra | wc -l)"
RO='{"persistent":{"cluster.blocks.read_only":true}}'; RW='{"persistent":{"cluster.blocks.read_only":null}}'
case $CASE in
a) say "fault: OpenSearch listens inside its container only (http.host=127.0.0.1): its own health check is good, the job gets no answer. PROVISION_WAIT_S=20"
   printf 'services:\n  opensearch:\n    environment: ["http.host=127.0.0.1"]\n' > "$IW/fault.yml"; export PROVISION_WAIT_S=20;;
b|c) say "OpenSearch first, alone; then the whole cluster is set read-only: it refuses every write"
   dc up -d --wait opensearch 2>&1 | tail -1; os /_cluster/settings -X PUT -H 'Content-Type: application/json' -d "$RO"; echo
   [ $CASE = c ] && { say "the block is taken away 5 s after the job has started (in the background)"
     ( until docker ps -a --format '{{.Names}}|{{.State}}' | grep -q 'siem-provision|running'; do sleep 0.2; done; sleep 5; os /_cluster/settings -X PUT -H 'Content-Type: application/json' -d "$RW" >/dev/null; echo "    block removed $(date -u +%T)" ) & };;
d) say "fault: OpenSearch never starts (its container only sleeps), so it never gets healthy"
   printf 'services:\n  opensearch:\n    entrypoint: ["sleep", "infinity"]\n' > "$IW/fault.yml"; export PROVISION_WAIT_S=20;;
esac
say "docker compose ... up -d"; b=$(date +%s); dc up -d > /tmp/iw-up 2>&1; rc=$?; echo "exit $rc after $(( $(date +%s)-b )) s; last lines:"; tail -4 /tmp/iw-up
say "state"; state
say "the guide's command, word for word: docker compose -f infra/docker-compose.yml logs provision"; docker compose -f infra/docker-compose.yml logs provision
say "events that arrive now"; python3 "$IW/iw.py" send $M-1 4; sleep 20
say "what the console answers"; api; say "bus"; bus
[ -n "$SHOT" ] && node "$IW/shot.js" "$IW/raw/4-setup-fails/$CASE-console-while-stopped" 2>&1 | head -40
sleep 40; python3 "$IW/iw.py" send $M-2 4; sleep 5; say "65 s later"; state
if [ $CASE != c ]; then
  say "fix the cause"
  case $CASE in a|d) nofault; echo "fault.yml is empty again";; b) os /_cluster/settings -X PUT -H 'Content-Type: application/json' -d "$RW"; echo;; esac
  say "the same up -d again"; b=$(date +%s); dc up -d > /tmp/iw-up 2>&1; rc=$?; echo "exit $rc after $(( $(date +%s)-b )) s; last lines:"; tail -3 /tmp/iw-up
fi
console; python3 "$IW/iw.py" send $M-3 4; python3 tools/console_tour_traffic.py; sleep 90
say "after"; state; for i in 1 2 3; do python3 "$IW/iw.py" count $M-$i 4; done; bus; python3 "$IW/iw.py" snap p4$CASE-after; dc logs provision 2>&1 | tail -3
