#!/bin/sh
# Keep the project's Lua scripts loaded in the Redis of this container: sh /redis-scripts.sh &   (before redis-server)
#
# The services may run a known script (EVALSHA) but not send one (services/shared/redis_scripts.py says why), so Redis
# has to know them. It forgets them at every restart and does not copy them to replicas: this runs beside each node, for
# as long as the container does, and loads whatever is missing. A node that is promoted later therefore has them too.
# It also picks up a changed file, for an update that does not recreate the container.
#
# /tmp/redis-scripts.ready exists once all are loaded; the health check asks for it. Nothing here prints a password.
set -u
DIR=${1:-/redis-scripts}
READY=${REDIS_SCRIPTS_READY:-/tmp/redis-scripts.ready}
rm -f "$READY"
cli() { REDISCLI_AUTH="$REDIS_PASSWORD" timeout 5 redis-cli --no-auth-warning --user admin -p "${REDIS_PORT:-6379}" "$@" 2>/dev/null; }

while :; do
  # one line per script: 1 loaded, 0 missing; nothing while Redis starts or is busy
  known=$(cli script exists $(sha1sum "$DIR"/*.lua | cut -d' ' -f1))
  if [ "$(printf '%s\n' "$known" | grep -c '^1$')" = "$(ls "$DIR"/*.lua | wc -l | tr -d ' ')" ]; then
    [ -e "$READY" ] || { : > "$READY"; echo "Redis scripts loaded"; }
    sleep 5
    continue
  fi
  case $known in *0*) for f in "$DIR"/*.lua; do cli -x script load < "$f" > /dev/null; done;; esac
  sleep 1
done
