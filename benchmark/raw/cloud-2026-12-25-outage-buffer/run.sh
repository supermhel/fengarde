#!/usr/bin/env bash
# One outage on a fresh homelab stack: start, 60 s of normal traffic, OpenSearch stopped, lines until Redis refuses
# writes (UNTIL=refused) or ws1 loses lines (UNTIL=lost), OpenSearch started again, catch-up, every line counted.
#   run.sh <label> <events per second> <mean message characters> <port offset>
# REMEDY=hold: ws2 and ws4 stay stopped until the indexer has caught up, 900 MB, a clean-up every 5 s.
# REMEDY=none (with UNTIL=lost): nobody helps, as in the runs of docs/reports/redis-full-recovery-2026-12-25-cloud.md.
# DOWN=ws4-detection: this service is stopped instead of OpenSearch.
# With REDIS_PASSWORD and the other passwords of tools/hardened_env.py --redis-users in the environment, each service
# logs in to Redis as its own user.
# OUT_DIR: where the output goes, instead of next to this file.
# REMEDY=reap5 (with UNTIL=lost): besides the higher limit, a clean-up every 5 s during the catch-up.
# EXTRA_OVERLAY: a further compose file for the machine at hand. PYTHON: a Python with the redis package.
set -u
LABEL=$1; RATE=$2; CHARS=$3; OFF=$4
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../../.." && pwd); PY=${PYTHON:-python3}
export COMPOSE_PROJECT_NAME="ob-$LABEL" FENGARDE_HOMELAB_VOL_PREFIX="ob-$LABEL"
export OB_REDIS_PORT=$((20000 + OFF)) OB_OS_PORT=$((21000 + OFF)) OB_SYSLOG_PORT=$((22000 + OFF))
DC="docker compose -f $ROOT/infra/docker-compose.yml -f $ROOT/infra/docker-compose.homelab.yml -f $HERE/overlay-side-by-side.yml ${EXTRA_OVERLAY:+-f $EXTRA_OVERLAY} -f $HERE/overlay-cloud.yml"
OUT="${OUT_DIR:-$HERE}/$LABEL.jsonl"; TXT="${OUT_DIR:-$HERE}/$LABEL.txt"; : > "$OUT"; : > "$TXT"
say() { echo "$(date -u +%H:%M:%S) $*" | tee -a "$TXT"; }
tool() { "$PY" "$HERE/outage_buffer.py" "$@" --project "$COMPOSE_PROJECT_NAME" --redis-port "$OB_REDIS_PORT" --os-port "$OB_OS_PORT" --syslog-port "$OB_SYSLOG_PORT" --run "$LABEL" --out "$OUT"; }
redis() { $DC exec -T redis sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ${REDIS_PASSWORD:+--user admin} "$@"' _ "$@"; }
say "commit $(git -C "$ROOT" rev-parse HEAD), rate $RATE/s, mean $CHARS characters, until ${UNTIL:-refused}"
$DC up -d --quiet-pull >> "$TXT.up" 2>&1; say "up exit $?"
for _ in $(seq 60); do [ "$($DC ps --format '{{.Health}}' ws3-indexer)" = healthy ] && break; sleep 2; done
say "maxmemory $(redis config get maxmemory | tail -1), container limit $(docker inspect -f '{{.HostConfig.Memory}}' "$($DC ps -q redis)")"
say "logged in to Redis: $(redis client list | grep -o ' user=[^ ]*' | sort | uniq -c | tr -s ' \n' ' ')"
tool fill --stop "${DOWN:-opensearch}" --rate "$RATE" --chars "$CHARS" --until "${UNTIL:-refused}" --sample-s "${SAMPLE_S:-30}" --after-s "${AFTER_S:-30}"
SENT=$(tail -1 "$OUT" | "$PY" -c 'import json,sys; print(json.loads(sys.stdin.read())["sent"])')
say "sent $SENT lines; mean JSON bytes of the last 2000 messages:"
for t in raw.events normalized.events scored.events; do
  redis --raw xrevrange $t + - count 2000 | grep '^{' | awk -v t=$t '{n++; s+=length($0)} END {printf "  %s %.1f\n", t, n ? s/n : 0}' | tee -a "$TXT"
done
spool() { $DC exec -T ws1-collectors sh -c 'ls -l /var/lib/fengarde/spool; wc -l /var/lib/fengarde/spool/*.jsonl' | tee -a "$TXT"; }
say "spool after the last line:"; spool
say "ws3 /ready: $($DC exec -T ws3-indexer python -c 'import urllib.request as u
try: print(u.urlopen("http://127.0.0.1:8003/ready").status)
except Exception as e: print(e.code, e.read().decode()[:300])' 2>&1)"
[ "${REMEDY:-}" != hold ] || { $DC stop ws2-normalization ws4-detection >> "$TXT.up" 2>&1; say "ws2-normalization and ws4-detection stopped"; }
$DC start "${DOWN:-opensearch}" >> "$TXT.up" 2>&1; say "${DOWN:-opensearch} started again"
if [ "${REMEDY:-}" = hold ]; then
  say "maxmemory 900mb: $(redis config set maxmemory 900mb)"
  $DC -f "$HERE/overlay-reap-5s.yml" up -d --no-deps ws3-indexer >> "$TXT.up" 2>&1; say "ws3-indexer started again with STREAM_REAP_INTERVAL_S=5: exit $?"
  tool watch --label catchup_held --only cg-index --sample-s 10 --max-s 5400
  $DC start ws2-normalization ws4-detection >> "$TXT.up" 2>&1; say "nothing waits for the indexer: ws2-normalization and ws4-detection started again"
elif [ "${UNTIL:-refused}" = lost ] && [ "${REMEDY:-}" != none ]; then
  tool watch --label catchup_768mb --sample-s 10 --max-s 300
  say "after 5 minutes at 768 MB: maxmemory 900mb: $(redis config set maxmemory 900mb)"
  if [ "${REMEDY:-}" = reap5 ]; then
    $DC -f "$HERE/overlay-reap-5s.yml" up -d --no-deps ws3-indexer >> "$TXT.up" 2>&1; say "ws3-indexer started again with STREAM_REAP_INTERVAL_S=5: exit $?"
  fi
fi
tool watch --label catchup --sample-s 10 --max-s 5400
say "spool after the catch-up:"; spool
say "verify: $(tool verify --sent "$SENT")"
say "dead letters: $(redis --scan --pattern '*deadletter*' | tr '\n' ' ')"
say "may not run INFO: $($DC logs 2>&1 | grep -c "may not run INFO")"
say "redis killed or restarted: $(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$($DC ps -q redis)")"
for s in ws1-collectors ws2-normalization ws3-indexer ws4-detection redis; do
  $DC logs --no-log-prefix "$s" 2>&1 | grep -iE '"(warn|warning|error)"|OOM|fork|rewrite' | sed -E 's/"ts": "[^"]*"/"ts": "-"/; s/[0-9]+(\.[0-9]+)?/N/g' | sort | uniq -c | sort -rn | head -12 | cut -c1-420 | sed "s/^/  $s /" >> "$TXT"
done
[ -n "${KEEP:-}" ] || $DC down -v >> "$TXT.up" 2>&1
say done
