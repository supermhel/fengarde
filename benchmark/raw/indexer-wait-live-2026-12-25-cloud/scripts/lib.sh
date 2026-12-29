# Shared by p4.sh, p5.sh, p6.sh. $IW: directory of these scripts. $REPO: the checkout under test.
IW=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); export COMPOSE_PROJECT_NAME=infra
F="-f infra/docker-compose.yml -f $IW/cloud.yml -f $IW/fault.yml"   # fault.yml is empty unless a step fills it
dc() { docker compose $F "$@"; }
os() { curl -s "http://127.0.0.1:9200$1" "${@:2}"; }
say() { echo; echo "--- $(date -u +%T) $*"; }
nofault() { printf 'services: {}\n' > "$IW/fault.yml"; }
state() { docker ps -a --filter label=com.docker.compose.project=infra --format '{{.Names}} | {{.State}} | {{.Status}}' | grep -E 'ws3-indexer-1|provision|siem-store|ws1-coll|ws4|ws7|siem-bus'; }
api() { for p in / /api/incidents /api/dashboard /api/alerts /api/rules /api/ops/ws3; do printf '  GET %-16s HTTP %s\n' "$p" "$(curl -s -o /tmp/iw-body -w '%{http_code}' -m 10 "http://127.0.0.1:8080$p") $(head -c 90 /tmp/iw-body | tr -d '\n')"; done; }
console() { t=$(date +%s); until curl -sf -o /dev/null http://127.0.0.1:8080/api/incidents; do sleep 0.5; [ $(( $(date +%s)-t )) -gt 120 ] && { echo "console does not answer after 120 s"; return 1; }; done; echo "console answers"; }
group() { docker exec siem-bus redis-cli XINFO GROUPS "$1" 2>/dev/null | paste -sd' ' | grep -o 'name [^ ]* consumers [0-9]* pending [0-9]* last-delivered-id [^ ]* entries-read [^ ]* lag [^ ]*' | grep -E 'cg-index ' || echo "  (no group cg-index on $1)"; }
bus() { for t in normalized.events alerts incidents seal.receipts; do echo "  bus $t: length $(docker exec siem-bus redis-cli XLEN $t) $(group $t)"; done; }
