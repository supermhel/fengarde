#!/usr/bin/env bash
# N plain demo starts on fresh volumes: does the demo alert reach OpenSearch? No browser. Output: one TSV row per start.
# usage: boot_series.sh <repo> <n> <out.tsv> <overlay.yml> <project>     (images of the project must be built)
cd "$1" || exit 1
C=(docker compose -p "$5" -f infra/docker-compose.yml -f "$4")
count() { curl -s 'http://127.0.0.1:9200/alerts-*/_count' | grep -oE '"count":[0-9]+' | cut -d: -f2; }
printf 'start_utc\talert_docs\tseconds_to_alert\tup_exit\tws3_first_trim_of_alerts_stream\talerts_read_by_ws3\n' > "$3"
for _ in $(seq 1 "$2"); do
  t0=$(date +%s.%N); utc=$(date -u +%H:%M:%SZ); "${C[@]}" up -d >/dev/null 2>&1; rc=$?; n=0; s=-
  for _ in $(seq 1 100); do
    n=$(count); if [ "${n:-0}" -gt 0 ]; then s=$(echo "$(date +%s.%N)-$t0" | bc | cut -c1-5); break; fi; sleep 0.3
  done
  trim=$("${C[@]}" logs --no-color --no-log-prefix ws3-indexer 2>/dev/null | grep '"trimmed acked' | grep -m1 '"topic": "alerts"' | grep -oE '"trimmed": [0-9]+' | cut -d' ' -f2)
  read_n=$(docker exec siem-bus redis-cli --raw xinfo groups alerts | tr '\n' ' ' | grep -oE 'cg-index .*' | grep -oE 'entries-read [0-9]*' | head -1 | cut -d' ' -f2)
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$utc" "${n:-0}" "$s" "$rc" "${trim:-none}" "${read_n:-none}" | tee -a "$3"
  "${C[@]}" down -v >/dev/null 2>&1; sleep 3
done
echo SERIES-DONE
