#!/bin/bash
# Point 5: a running stack of main with data, then the new commit, step by step as docs/guides/upgrade.md says.
# p5.sh <main checkout that is moved to the new commit> <case: racy|clean|blocked> <new commit>
# racy: main started as it is. clean: main with the setup first, so its indices are right. blocked: like clean, and
# OpenSearch refuses writes during the upgrade (flood-stage limit of the disk set to 1 %, which is how a full disk looks).
. "$(dirname "$0")/lib.sh"; REPO=$1; CASE=$2; NEW=$3; cd "$REPO" || exit 1; M=p5$CASE; nofault; dc down -v >/dev/null 2>&1; git checkout -q --detach 311db01e
LIM='{"persistent":{"cluster.routing.allocation.disk.watermark.low":"1%","cluster.routing.allocation.disk.watermark.high":"1%","cluster.routing.allocation.disk.watermark.flood_stage":"1%","cluster.info.update.interval":"10s"}}'
OFF='{"persistent":{"cluster.routing.allocation.disk.watermark.low":null,"cluster.routing.allocation.disk.watermark.high":null,"cluster.routing.allocation.disk.watermark.flood_stage":null,"cluster.info.update.interval":null}}'
echo "=== point 5, case $CASE, from $(git rev-parse HEAD) to $NEW, $(date -u +%FT%TZ)"
dc build -q >/dev/null 2>&1; [ $CASE != racy ] && { dc up -d provision >/dev/null 2>&1; docker wait siem-provision; }
dc up -d > /tmp/iw-up 2>&1; echo "main: up -d exit $?"; console; python3 "$IW/iw.py" send $M-1 4; python3 tools/console_tour_traffic.py; sleep 90; python3 "$IW/iw.py" count $M-1 4; python3 "$IW/iw.py" snap $M-before
rm -f /tmp/iw-flag /tmp/iw-flag.ready; [ $CASE = blocked ] && { node "$IW/open_page.js" /tmp/iw-flag "$IW/raw/5-upgrade/blocked" > "$IW/raw/5-upgrade/blocked-console.txt" 2>&1 & until [ -e /tmp/iw-flag.ready ]; do sleep 0.5; done; }
[ $CASE = blocked ] && { say "disk limits to 1 %"; os /_cluster/settings -X PUT -H 'Content-Type: application/json' -d "$LIM"; echo; sleep 25; os '/_all/_settings/index.blocks.*?flat_settings=true' | head -c 600; echo; python3 "$IW/iw.py" send $M-2 4; sleep 5; }
say "guide step 1: note the sealer's volume, down"; VOL=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/fengarde/seal"}}{{.Name}}{{end}}{{end}}' "$(dc ps -aq ws10-sealer)"); echo "sealer's volume: $VOL"; dc down 2>&1 | tail -1
say "guide step 2: copies and backup.py (the guide's commands, <project> = infra)"; W=$IW/stage-$CASE; mkdir -p "$W"; HERE=$PWD; cd "$W"
docker volume inspect -f '{{.Name}}' infra_ws3-indexer-data infra_inventory-data infra_ws1-spool
mkdir -p stage/ws3 stage/inventory stage/spool
docker run --rm -v infra_ws3-indexer-data:/src:ro -v "$PWD/stage/ws3":/dst alpine cp -a /src/. /dst/ 2>/dev/null; echo "ws3 copy: exit $?"
docker run --rm -v infra_inventory-data:/src:ro   -v "$PWD/stage/inventory":/dst alpine cp -a /src/. /dst/; echo "inventory copy: exit $?"
docker run --rm -v infra_ws1-spool:/src:ro        -v "$PWD/stage/spool":/dst alpine cp -a /src/. /dst/; echo "spool copy: exit $?"
mkdir -p stage/seal-log
docker volume inspect -f 'volume: {{.Name}}' "$VOL" &&
{ [ -z "$(docker ps -q --filter volume="$VOL")" ] ||
  { echo "refusing: a running container uses this volume (is the stack down?)"; false; }; } &&
docker run --rm -v "$VOL":/src:ro -v "$PWD/stage/seal-log":/dst alpine sh -ec '
  no() { echo "refusing, nothing was copied: $1"; exit 1; }
  ls /src/*/leaves.bin >/dev/null 2>&1 || no "this volume holds no sealing log"
  [ -z "$(ls -A /dst)" ] || no "stage/seal-log already holds files"
  cp -a /src/. /dst/
  echo "copied"'
chown -R "$(id -u):$(id -g)" stage/ws3 stage/inventory stage/spool; echo "ws3 store holds: $(ls -A stage/ws3 | tr '\n' ' ')"; cd "$HERE"
python3 tools/backup.py --out "$W/backups" --audit-log "$W/stage/ws3/audit.jsonl" 2>&1 | sed "s#$W#WORK#g" | tail -8
say "guide step 3: checkout, up -d --build"; git checkout -q --detach "$NEW" && git rev-parse HEAD; b=$(date +%s); dc up -d --build > /tmp/iw-up 2>&1; rc=$?; echo "exit $rc after $(( $(date +%s)-b )) s"; tail -3 /tmp/iw-up; state
if [ $CASE = blocked ]; then
  say "logs provision"; docker compose -f infra/docker-compose.yml logs provision | tail -6; api; python3 "$IW/iw.py" send $M-3 4; touch /tmp/iw-flag; sleep 45; state; bus
  say "remove the cause: disk limits back to normal"; os /_cluster/settings -X PUT -H 'Content-Type: application/json' -d "$OFF"; echo; sleep 40; os '/_all/_settings/index.blocks.*?flat_settings=true' | head -c 300; echo
  say "the same up -d --build again"; b=$(date +%s); dc up -d --build > /tmp/iw-up 2>&1; rc=$?; echo "exit $rc after $(( $(date +%s)-b )) s"; tail -2 /tmp/iw-up; state
fi
say "guide step 4: verify"; console; for n in 1 2 3 4 5 8; do curl -s -o /dev/null -w "ops/ws$n HTTP %{http_code}\n" http://127.0.0.1:8080/api/ops/ws$n; done; dc images 2>/dev/null | awk 'NR==1 || /ws3-indexer|ws7/'
python3 "$IW/iw.py" send $M-4 4; sleep 90; for i in 1 $([ $CASE = blocked ] && echo 2 3) 4; do python3 "$IW/iw.py" count $M-$i 4; done; python3 "$IW/iw.py" snap $M-after
