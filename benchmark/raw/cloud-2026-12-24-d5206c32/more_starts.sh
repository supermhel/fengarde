#!/usr/bin/env bash
# 20 more first starts on fresh volumes; if no container has started 12 s after `up`, the Docker engine and Compose write down
# what they are waiting for (SIGUSR1 / SIGQUIT to the processes this script and its machine own).
# usage: stall.sh <checkout> <overlay> <out.tsv> <dump dir> <dockerd pid>
cd "$1" || exit 1; C=(docker compose -p fgdemo -f infra/docker-compose.yml -f "$2"); OUT=$3; D=$4; DP=$5
printf 'start\tutc\tfirst_container_started_s\tup_returned_s\talert_in_opensearch_s\n' > "$OUT"
for n in $(seq 1 20); do
  U=$(date -u +%H:%M:%S); T=$(date +%s.%N); s() { echo "$(date +%s.%N)-$T" | bc | cut -c1-5; }
  "${C[@]}" --progress plain up -d > "$D/up$n.log" 2>&1 & P=$!
  F=-; dumped=0; R=-; A=-
  while :; do
    [ "$F" = - ] && [ -n "$(docker ps -aq --filter label=com.docker.compose.project=fgdemo --filter status=running --filter status=exited | head -1)" ] && F=$(s)
    if [ "$F" = - ] && [ $dumped = 0 ] && [ "$(s | cut -d. -f1)" -ge 12 ] 2>/dev/null; then dumped=1; cp "$D/up$n.log" "$D/up$n.at-stall.log"; kill -USR1 "$DP"; docker events --since 30s --until 0s > "$D/events$n.txt" 2>&1; fi
    [ "$R" = - ] && ! kill -0 $P 2>/dev/null && R=$(s)
    [ "$R" != - ] && curl -s -m 2 'http://127.0.0.1:9200/alerts-*/_count' | grep -q '"count":[1-9]' && { A=$(s); break; }
    [ "$(s | cut -d. -f1)" -ge 150 ] 2>/dev/null && break
    sleep 0.3
  done
  printf '%s\t%s\t%s\t%s\t%s\n' $n $U "$F" "$R" "$A" | tee -a "$OUT"
  "${C[@]}" down -v >/dev/null 2>&1; sleep 3
done
echo STALL-DONE
