#!/usr/bin/env bash
# Second run: the capture sits inside the network namespace BEFORE GoatCounter starts, so its first packet and every
# name lookup (Docker answers those on 127.0.0.11, they never reach the bridge under the container's address) are in it.
# A small holder container owns the namespace; GoatCounter joins it, image and settings as in infra/docker-compose.yml.
# Needs root. MINUTES: length (default 17).
set -u
HERE=$(cd "$(dirname "$0")" && pwd); LOG=$HERE/first-packet.txt; T=$(mktemp -d); : > "$LOG"
say() { echo "$(date -u +%H:%M:%S) $*" | tee -a "$LOG"; }
seen() { tcpdump -n -r "$T/all.pcap" 'not tcp port 8081' 2>/dev/null | cut -c1-160; }
docker network create gc-first >/dev/null; docker run -d --name gc-holder --network gc-first busybox:1.36 sleep 7200 >/dev/null
nsenter -t "$(docker inspect -f '{{.State.Pid}}' gc-holder)" -n tcpdump -i any -n -U -w "$T/all.pcap" 2>/dev/null & P=$!
sleep 3; say "capture runs; packets so far: $(seen | wc -l)"
docker run -d --name gc-counter --network container:gc-holder -e GOATCOUNTER_LISTEN=:8081 arp242/goatcounter:2.7.0 >/dev/null; say "GoatCounter started"
sleep 5; docker exec gc-counter goatcounter db create site -vhost=counter.example.local -user.email=owner@example.com -user.password="$(head -c 18 /dev/urandom | base64)" >/dev/null 2>&1; say "site created: exit $?"
END=$(( $(date +%s) + ${MINUTES:-17} * 60 ))
while [ "$(date +%s)" -lt $END ]; do
  docker exec gc-holder wget -q -O /dev/null --header "Host: counter.example.local" -U "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0 Safari/537.36" "http://127.0.0.1:8081/count?p=/page-$((RANDOM % 9)).html" 2>/dev/null; sleep 20
done
say "views stored: $(docker exec gc-counter goatcounter db query 'select sum(total) as views from hit_counts' 2>&1 | tr -s ' \n' ' ')"
say "packets that are not the counter's own port 8081, start to end:"; seen | tee -a "$LOG"; say "(end of list: $(seen | wc -l) packets)"
say "control: a lookup and a connection from the same namespace"
docker exec gc-holder sh -c 'nslookup counter-control.example.com >/dev/null 2>&1; wget -T 3 -q -O /dev/null http://192.0.2.1/; true'; sleep 2
seen | tail -8 | tee -a "$LOG"
kill $P; sleep 1; tcpdump -n -r "$T/all.pcap" -w "$HERE/first-packet.not-8081.pcap" 'not tcp port 8081' 2>/dev/null
docker rm -f gc-counter gc-holder >/dev/null; docker network rm gc-first >/dev/null; rm -rf "$T"; say done
