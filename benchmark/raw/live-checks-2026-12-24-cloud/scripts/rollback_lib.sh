S=${WORK:?set WORK to a scratch directory}; O=$S/raw/g2/rollback; cd $S/upg/fengarde
export FENGARDE_ADMIN_PASSWORD=$(cat $S/upg/pw)
OV="-f $S/upg/overlay.yml -f $S/ca/nomemlock.yml"
new() { echo "docker compose -f infra/docker-compose.yml $OV -f $S/ca/override.yml $*"; docker compose -f infra/docker-compose.yml $OV -f $S/ca/override.yml "$@"; }
old() { echo "docker compose -f infra/docker-compose.yml $OV -f $S/ca/override-v0130.yml $*"; docker compose -f infra/docker-compose.yml $OV -f $S/ca/override-v0130.yml "$@"; }
probe() { $S/venv/bin/python $S/tools/rb_probe.py "$@"; }
step() { echo; echo "### $(date -u +%H:%M:%SZ) $*"; }
imgs() { docker ps --format '{{.Names}} {{.Image}} {{.Status}}' | grep -E "infra-|siem-" | sort; echo "ws3 image: $(docker inspect -f '{{.Image}} created {{.Created}}' infra-ws3-indexer-1)"; echo "ws6 store has the MAC rewrite: $(docker exec infra-ws6-inventory-1 grep -c _canonicalize_stored_macs /app/ws6-inventory/store.py 2>/dev/null)"; }
