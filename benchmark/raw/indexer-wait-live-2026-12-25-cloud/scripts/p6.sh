#!/bin/bash
# Point 6: normal restarts of a running stack of the new commit. p6.sh <checkout>
. "$(dirname "$0")/lib.sh"; REPO=$1; cd "$REPO" || exit 1; nofault; dc down -v >/dev/null 2>&1; echo "=== point 6, commit $(git rev-parse HEAD), $(date -u +%FT%TZ)"
D=$(mktemp -d); dc build -q >/dev/null 2>&1; dc up -d >/dev/null 2>&1; echo "first start: exit $?"; console; python3 "$IW/iw.py" send p6-0 4; python3 tools/console_tour_traffic.py; sleep 90; python3 "$IW/iw.py" snap p6-before
one() { # <label> <command...>: dump, events while it runs, the command, dump
  L=$1; shift; say "$L: $*"; sleep 65; python3 "$IW/dump.py" "$D/a.json"; python3 "$IW/iw.py" snap x | grep -E "provision|ws3  "
  python3 "$IW/poll.py" 45 > "$D/poll" & P=$!; sleep 2; date -u +"  command at %T.%3N"; b=$(date +%s%N); "$@" > "$D/out" 2>&1; rc=$?; echo "  exit $rc after $(( ($(date +%s%N)-b)/1000000 )) ms"; tail -2 "$D/out"
  [ -n "$NOSEND" ] || python3 "$IW/iw.py" send "$L" 4; wait $P; cat "$D/poll"; sleep 15
  python3 "$IW/dump.py" "$D/b.json"; python3 "$IW/cmp.py" "$D/a.json" "$D/b.json"; python3 "$IW/iw.py" snap x | grep -E "provision|ws3  |evidence|HTTP"; [ -n "$NOSEND" ] || python3 "$IW/iw.py" count "$L" 4; }
for r in 1 2 3; do one p6-up$r dc up -d; one p6-re$r dc restart ws3-indexer; done
NOSEND=1; say "without any events of this test, to see what the commands alone change"; one p6-quiet-up dc up -d; one p6-quiet-restart dc restart ws3-indexer; NOSEND=
say "a changed setting, so that up -d replaces ws3-indexer"; export WS3_SEAL_LEAVES=1 BUS_REFUSED_MAX_WAIT_HOURS=2; for r in 1 2 3; do export BUS_REFUSED_MAX_WAIT_HOURS=$((r+1)); one p6-replace$r dc up -d; done
say "the setup fails while ws3-indexer runs unchanged (cluster read-only for policies only)"; docker logs siem-provision > "$D/plog" 2>&1
os /.opendistro-ism-config/_settings -X PUT -H 'Content-Type: application/json' -d '{"index.blocks.write":true}'; echo; one p6-fail dc up -d; docker logs --tail 5 siem-provision 2>&1 | cut -c1-400
os /.opendistro-ism-config/_settings -X PUT -H 'Content-Type: application/json' -d '{"index.blocks.write":null}'; echo; dc up -d >/dev/null 2>&1; echo "up -d afterwards: exit $?"; rm -r "$D"
