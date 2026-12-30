#!/bin/sh
# Start a Redis data node of the HA profile in the ROLE it last had: sh /redis-node-entrypoint.sh redis-server <flags>
#
# Sentinel records a failover on the node itself: it sends REPLICAOF and then CONFIG REWRITE. Without a config file
# there is nothing to rewrite, so a restarted node used to take its role from the compose command line again: redis-1
# as master, redis-2 and redis-3 as its replicas. Restart all nodes after a failover and redis-1 came back as master
# with whatever it held when it died, and the other two copied that over their own data. If redis-1 had
# still been down at the restart, every write acknowledged since the failover was gone. In any case writes were refused
# for 25 s or more, until the Sentinels noticed (docs/reports/ha-recovery-2026-12-24.md has the numbers).
#
# So the node now runs from a config file on its /data volume, and `--replicaof <host> <port>` on the command line
# only counts on the first start, when that file does not exist yet. Of an existing file only the `replicaof` line is
# kept; every other setting, the password included, comes from the compose file at each start, so changing one there
# still works. REDIS_REPLICA_PASSWORD, if set, is what this node logs in to its master with, as the user "replica"; it
# goes into the file and not on the command line, where every process of the container could read it. To forget the
# role, remove the volumes (`make ha-down`) or this file.
set -eu
umask 077   # CONFIG REWRITE also writes the password into the file
CONF="${REDIS_NODE_CONF:-/data/redis-node.conf}"

[ "${1:-}" = "redis-server" ] || { echo "usage: $0 redis-server [--replicaof host port] [flags]" >&2; exit 1; }
shift

# Rebuild "$@" without --replicaof, keeping every other argument as it is.
first_role=""
left=$#
while [ "$left" -gt 0 ]; do
  arg=$1; shift; left=$((left - 1))
  if [ "$arg" = "--replicaof" ]; then
    [ "$left" -ge 2 ] || { echo "--replicaof needs a host and a port" >&2; exit 1; }
    first_role="replicaof $1 $2"; shift 2; left=$((left - 2))
  else
    set -- "$@" "$arg"
  fi
done

if [ -f "$CONF" ]; then
  role=$(grep -E '^replicaof [^ ]+ [0-9]+$' "$CONF" || true)
  echo "Redis node role from $CONF: ${role:-master}"
else
  role=$first_role
  echo "Redis node role on first start: ${role:-master}"
fi
# Through a temporary file: a crash while writing must not leave an empty file, which would mean "master".
printf '%s\n' "$role" > "$CONF.tmp"
if [ -n "${REDIS_REPLICA_PASSWORD:-}" ]; then
  printf 'masteruser replica\nmasterauth %s\n' "$REDIS_REPLICA_PASSWORD" >> "$CONF.tmp"
fi
mv "$CONF.tmp" "$CONF"
exec redis-server "$CONF" "$@"
