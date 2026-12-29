#!/usr/bin/env bash
# The race, step by step on the real images: everything but ws3 starts and reads the demo's alert; then ONE clean-up
# of `alerts` runs in ws3's image (its own bus code); then ws3 starts. Does the alert reach OpenSearch?
# usage: forced_race.sh <checkout> <project> <n> <out.tsv>
R=$(cd "$(dirname "$0")" && pwd); cd "$1" || exit 1
C=(docker compose -p "$2" -f infra/docker-compose.yml -f "$R/no-memlock.yml")
printf 'groups_before\tentries_trimmed\talert_docs_after_60s_or_first\n' > "$4"
for _ in $(seq 1 "$3"); do
  "${C[@]}" up -d $("${C[@]}" config --services | grep -vE '^(ws3-indexer|ws7-dashboard|dashboards)$') >/dev/null 2>&1
  for _ in $(seq 1 60); do g=$(docker exec siem-bus redis-cli --raw xinfo groups alerts 2>/dev/null | grep -oE '^cg-.*' | sort | tr '\n' ' '); [ "$g" = "cg-correlate cg-entity " ] && break; sleep 1; done
  sleep 3
  t=$("${C[@]}" run --rm --no-deps -T ws3-indexer python -c "from shared.bus import Bus; print('trimmed', Bus().trim_acked('alerts'))" 2>/dev/null | grep -oE 'trimmed [0-9]+')
  "${C[@]}" up -d ws3-indexer >/dev/null 2>&1; n=0
  for _ in $(seq 1 60); do n=$(curl -s 'http://127.0.0.1:9200/alerts-*/_count' | grep -oE '"count":[0-9]+' | cut -d: -f2); [ "${n:-0}" -gt 0 ] && break; sleep 1; done
  printf '%s\t%s\t%s\n' "$g" "$t" "${n:-0}" | tee -a "$4"; "${C[@]}" down -v >/dev/null 2>&1; sleep 2
done
