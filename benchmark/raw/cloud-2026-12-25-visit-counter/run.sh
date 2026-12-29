#!/usr/bin/env bash
# Visit counter (claim row visit-counter-cookies): the pinned image as the guide starts it, with a packet capture that
# begins before the container. Needs root (tcpdump, nsenter), curl, node with playwright, editcap. MINUTES: length (default 20).
set -u
HERE=$(cd "$(dirname "$0")" && pwd); cd "$HERE/../../.."; MIN=${MINUTES:-20}; T=$(mktemp -d); LOG=$HERE/run.txt; : > "$LOG"
say() { echo "$(date -u +%H:%M:%S) $*" | tee -a "$LOG"; }
DC="docker compose -f infra/docker-compose.yml --profile observability"; H=counter.example.local; B=http://127.0.0.1:8081
$DC create goatcounter >/dev/null 2>&1
NET=$(docker network inspect infra_default -f '{{.Id}}'); BR=br-${NET:0:12}
say "image $(docker inspect -f '{{index .RepoDigests 0}}' arp242/goatcounter:2.7.0), network infra_default = $BR, $(docker network inspect infra_default -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
tcpdump -i "$BR" -n -U -w "$T/bridge.pcap" 2>/dev/null & P1=$!; sleep 2; say "capture on the network started"
$DC up -d goatcounter 2>&1 | tail -1; START=$(date +%s)
ns() { tcpdump_pid=$(docker inspect -f '{{.State.Pid}}' siem-goatcounter); nsenter -t "$tcpdump_pid" -n tcpdump -i any -n -U -w "$1" 2>/dev/null & }
ns "$T/inside-1.pcap"; say "container started, second capture inside its network namespace (loopback included)"
sleep 5; docker logs siem-goatcounter 2>&1 | tail -5 >> "$LOG"
head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$T/pw"
docker exec siem-goatcounter goatcounter db create site -vhost=$H -user.email=owner@example.com -user.password="$(cat "$T/pw")" >> "$LOG" 2>&1
say "site created: exit $?"
hdr() { say "$1"; shift; curl -s -o "$T/body" -D - -H "Host: $H" "$@" | tr -d '\r' | sed 's/^/    /' >> "$LOG"; echo "    [body $(stat -c %s "$T/body") bytes] Set-Cookie lines: $(tail -40 "$LOG" | tac | sed '/^[0-9][0-9]:/q' | grep -ci '^ *set-cookie')" >> "$LOG"; }
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
hdr "GET /count (page view)" -A "$UA" "$B/count?p=/index.html&t=Test&s=1920,1080,1"
hdr "GET /count again, same visitor" -A "$UA" "$B/count?p=/second.html&t=Test"
hdr "GET /count.js (counter script)" -A "$UA" "$B/count.js"
hdr "GET / (dashboard, not signed in)" -A "$UA" "$B/"
hdr "GET /user/new (sign-in page)" -A "$UA" "$B/user/new"
mkdir "$T/site"; echo "<!doctype html><title>page</title><p>page<script data-goatcounter=\"http://$H:8081/count\" data-goatcounter-settings='{\"allow_local\": true}' async src=\"http://$H:8081/count.js\"></script>" > "$T/site/index.html"
python3 -m http.server 8099 --bind 127.0.0.1 -d "$T/site" >/dev/null 2>&1 & P3=$!; sleep 1
say "browser:"; node "$HERE/browser.cjs" http://127.0.0.1:8099/index.html http://$H:8081 $H owner@example.com "$T/pw" 2>&1 | tee -a "$LOG"
kill $P3; sleep 15
say "page views stored: $(docker exec siem-goatcounter goatcounter db query 'select p.path, sum(c.total) as views from hit_counts c join paths p using (path_id) group by p.path' 2>&1 | tr '\n' ' ')"
while [ $(( $(date +%s) - START )) -lt $(( MIN * 60 )) ]; do sleep 10; curl -s -o /dev/null -A "$UA" -H "Host: $H" "$B/count?p=/later.html"; done
say "$MIN minutes after the start; restart, 2 more minutes"
docker restart siem-goatcounter >/dev/null; ns "$T/inside-2.pcap"; sleep 120
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' siem-goatcounter)
say "control: a name lookup and a connection to an outside address from another container on the same network"
docker run --rm --network infra_default busybox:1.36 sh -c 'nslookup example.com >/dev/null 2>&1; wget -T 3 -q -O /dev/null http://192.0.2.1/; true'
sleep 3; kill $P1; pkill -P $$ tcpdump; sleep 1
docker logs siem-goatcounter > "$HERE/container.log" 2>&1
{ echo "container address: $IP"; echo; echo "== bridge.pcap: TCP connections opened (SYN without ACK), source -> destination:port, count"
  tcpdump -n -r "$T/bridge.pcap" 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | awk '{sub(/:$/,"",$5); split($3,a,"."); print a[1]"."a[2]"."a[3]"."a[4]" -> "$5}' | sort | uniq -c
  echo; echo "== bridge.pcap: everything the container sent that is not an answer on its port 8081, by protocol"
  tcpdump -n -e -r "$T/bridge.pcap" "src host $IP and not (tcp src port 8081)" 2>/dev/null | cut -c1-220 | sort -k2 | uniq -c -f1 | head -40
  echo; echo "== bridge.pcap: DNS packets (the control container's are expected)"
  tcpdump -n -r "$T/bridge.pcap" port 53 2>/dev/null
  for f in inside-1 inside-2; do echo; echo "== $f.pcap: connections and DNS seen inside the container's own network namespace, answers on 8081 left out"
    tcpdump -n -r "$T/$f.pcap" 'port 53 or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and not dst port 8081)' 2>/dev/null; echo "($(tcpdump -n -r "$T/$f.pcap" 2>/dev/null | wc -l) packets in total)"; done
  echo; tcpdump -tttt -n -r "$T/bridge.pcap" 2>/dev/null | sed -n '1p;$p' | cut -c1-120; } > "$HERE/capture.txt"
# Committed: every packet, cut after the TCP header where it is the counter's own HTTP traffic (it holds the test
# account's password), and everything else in full length.
for f in bridge inside-1 inside-2; do
  tcpdump -n -r "$T/$f.pcap" -w "$HERE/$f.not-8081.pcap" 'not tcp port 8081' 2>/dev/null
  editcap -s 66 "$T/$f.pcap" "$HERE/$f.headers.pcap" 2>/dev/null
done
say done; rm -rf "$T"
