#!/bin/sh
set -eu
# FIX 23 (async-replication durability): the PRIMARY's redis-server (started by
# docker-compose.ha.yml's redis-1, NOT by this script -- this script only runs
# the *Sentinel*) carries `--min-replicas-to-write 1 --min-replicas-max-lag 10`.
# That makes the primary refuse writes while no replica is connected (or all
# replicas lag >10s), which bounds the acked tail a failover can lose to a
# replica that never received the last writes. It does not make that loss
# impossible: replication stays asynchronous. This script adds
# no config of its own for those knobs -- Sentinel has no equivalent setting --
# but it is listed here so the durability guarantee stays discoverable next to
# the failover machinery it protects. Trade-off documented in docker-compose.ha.yml
# and SSOT.md §2: with every replica down the primary goes read-only.
if [ -z "${REDIS_PASSWORD:-}" ]; then
  echo "REDIS_PASSWORD must be set for HA Sentinel" >&2
  exit 1
fi
MASTER_NAME="${REDIS_SENTINEL_MASTER:-mymaster}"
RAW_HOST="${REDIS_SENTINEL_PRIMARY_HOST:-172.28.0.11}"
RAW_PORT="${REDIS_SENTINEL_PRIMARY_PORT:-6379}"

# The config lives on the MOUNTED VOLUME (/data), not /tmp, and is generated
# only when it does not already exist.
#
# A sentinel.conf is not an input file, it is Sentinel's persistent STATE.
# Sentinel CONFIG REWRITEs its own runtime state back into whichever file it was
# started with: its `myid`, every `known-sentinel`/`known-replica` it has
# discovered, its current epoch, and -- critically -- which node is currently
# the master after a failover.
#
# This script previously wrote to /tmp/sentinel.conf and overwrote it
# unconditionally on every start, while docker-compose.ha.yml mounted a named
# volume at /data that consequently held nothing at all. Every restart therefore
# handed Sentinel a fresh identity and reset it to monitoring the ORIGINAL
# primary from the template. A single Sentinel restarting re-learns the true
# master from its peers over the hello channel and self-corrects, so this hid
# well; but restart all three together (compose recreate, host reboot, Docker
# Desktop restart) after a failover has moved the master and there is no
# surviving peer to correct them -- the whole quorum comes back monitoring a
# node that is now a replica.
#
# Regenerating is still available for the case where the tunables below actually
# need to change: set REDIS_SENTINEL_FORCE_RECONFIG=1. `make ha-down` already
# runs `down -v`, which removes the volume, so a clean teardown resets state
# without needing the flag.
#
# Do not regenerate (or delete only the Sentinels' volumes) after a failover: the data nodes keep their role on their own
# volumes, so the Sentinels would watch a replica and never find the master. Tried live 2026-12-24; the repair is in
# docs/guides/running-the-stack.md. The compose file does not pass the flag on, so setting it needs an override file.
#
# Trade-off worth stating: `sentinel auth-pass` means REDIS_PASSWORD is written
# into this file, so it now persists in the named volume rather than living only
# in the container's ephemeral layer. Treat the volume as secret-bearing.
SENTINEL_CONF="${REDIS_SENTINEL_CONF:-/data/sentinel.conf}"

# Own users (infra/redis-sentinel-users.acl), when REDIS_SENTINEL_PASSWORD is set: who may ask this Sentinel, how the
# Sentinels log in to each other, and how they log in to the Redis nodes. These lines are renewed at EVERY start, also
# in a state file that is kept, so a new password counts; everything else in that file is Sentinel's and stays.
# Without REDIS_SENTINEL_PASSWORD (the small proof stacks) nothing here applies.
USERS="${REDIS_SENTINEL_USERS_FILE:-/tmp/redis-sentinel-users.acl}"
if [ -n "${REDIS_SENTINEL_PASSWORD:-}" ]; then
  sh "${REDIS_USERS_SCRIPT:-/redis-users.sh}" "${REDIS_SENTINEL_USERS_TEMPLATE:-/redis-sentinel-users.acl}" "$USERS"
fi
logins() {
  [ -n "${REDIS_SENTINEL_PASSWORD:-}" ] || return 0
  # Through a temporary file, so that a crash while writing cannot cost Sentinel its state.
  ( umask 077
    grep -vE '^(aclfile|user|requirepass|sentinel (auth-pass|auth-user|sentinel-user|sentinel-pass)) ' \
      "$SENTINEL_CONF" > "$SENTINEL_CONF.tmp"
    cat >> "$SENTINEL_CONF.tmp" <<EOF
aclfile $USERS
sentinel auth-user ${MASTER_NAME} sentinel
sentinel auth-pass ${MASTER_NAME} ${REDIS_SENTINEL_PASSWORD}
sentinel sentinel-user sentinel
sentinel sentinel-pass ${REDIS_SENTINEL_PASSWORD}
EOF
  )
  mv "$SENTINEL_CONF.tmp" "$SENTINEL_CONF"
}

if [ -s "$SENTINEL_CONF" ] && [ "${REDIS_SENTINEL_FORCE_RECONFIG:-0}" != "1" ]; then
  echo "Reusing existing Sentinel state at $SENTINEL_CONF (myid, known peers and"
  echo "current master preserved across restart). Set"
  echo "REDIS_SENTINEL_FORCE_RECONFIG=1 to regenerate it from the environment."
  logins
  exec redis-sentinel "$SENTINEL_CONF"
fi

mkdir -p "$(dirname "$SENTINEL_CONF")"

# Resolve the primary to an IP HERE, in the shell, once, at startup -- never
# inside Sentinel's event loop.
#
# Live-verified bug (2026-08-05, measured not inferred): the previous config
# used `sentinel resolve-hostnames yes` and monitored the primary by the
# hostname `redis-1`. Sentinel then re-resolves that hostname on every health
# check, using a BLOCKING getaddrinfo() on its single-threaded event loop. When
# the primary container dies, Docker's embedded DNS (127.0.0.11) no longer has
# the name and forwards the query upstream, where it takes the stock resolv.conf
# timeout to come back NXDOMAIN. Measured from inside this container: an
# existing name resolves in 0.00s, a dead/unknown name takes 5.06s.
#
# Sentinel's TILT trigger is a hardcoded 2000ms (SENTINEL_TILT_TRIGGER in
# sentinel.c -- a compile-time constant, NOT settable from this config file), so
# a 5.06s stall trips it every time. TILT suspends the failover state machine
# for 30s; on exit Sentinel immediately retries the same dead hostname, blocks
# 5s again, and re-tilts. Observed live: perpetual `+tilt` loop, `+sdown master`
# but never `+odown`, never `+try-failover`, zero promotions -- the primary
# stayed dead and every replica sat at `master_link_status:down` indefinitely.
# `SENTINEL ckquorum` reported OK the whole time, which is what isolates this to
# the failure-detection path rather than quorum or connectivity.
#
# This is NOT a Docker Desktop quirk: the 5s is the stock resolv.conf upstream
# timeout, so any Docker host resolves a dead container name the same way.
#
# Feeding Sentinel a literal IP means it never calls the resolver at all, so the
# event loop can't stall and TILT can't trigger. Accepting a hostname here and
# resolving it ourselves keeps REDIS_SENTINEL_PRIMARY_HOST backward compatible
# for anyone who overrides it -- blocking in this shell, before Sentinel starts,
# is harmless. docker-compose.ha.yml pins the Redis nodes to static IPs so the
# address resolved at boot stays correct for the life of the cluster.
case "$RAW_HOST" in
  *[!0-9.]*)
    # Bounded on ELAPSED WALL-CLOCK, not on an iteration count.
    #
    # This loop used to run `30` iterations of getent + `sleep 1` and report
    # "after 30s" on failure. Those are not the same thing: an unresolvable name
    # is exactly the case where getent BLOCKS for the resolv.conf timeout (the
    # 5s+ stall this whole script exists to keep off Sentinel's event loop), so
    # each iteration costs that timeout plus the sleep, not one second. Measured
    # end to end against a name that does not resolve: 179 seconds before the
    # script gave up and printed "after 30s". An operator sees a Sentinel wedged
    # in `starting` for three minutes and a message understating it 6x, which
    # points diagnosis away from DNS -- the actual cause.
    RESOLVE_TIMEOUT_S="${REDIS_SENTINEL_RESOLVE_TIMEOUT_S:-60}"
    started_at=$(date +%s)
    PRIMARY_IP=""
    while :; do
      PRIMARY_IP=$(getent hosts "$RAW_HOST" 2>/dev/null | awk '{print $1; exit}')
      [ -n "$PRIMARY_IP" ] && break
      elapsed=$(( $(date +%s) - started_at ))
      if [ "$elapsed" -ge "$RESOLVE_TIMEOUT_S" ]; then
        echo "Could not resolve REDIS_SENTINEL_PRIMARY_HOST='$RAW_HOST' after
${elapsed}s (limit ${RESOLVE_TIMEOUT_S}s). A name that does not resolve makes
each lookup block for the resolver's own timeout, so this can overshoot the
limit by one lookup. Set REDIS_SENTINEL_PRIMARY_HOST to a literal IP to skip
resolution entirely." >&2
        exit 1
      fi
      sleep 1
    done
    echo "Resolved primary '$RAW_HOST' -> $PRIMARY_IP (monitoring by IP)"
    ;;
  *)
    PRIMARY_IP="$RAW_HOST"
    ;;
esac

# resolve-hostnames/announce-hostnames must both stay "no" -- see the header
# comment. "yes" reintroduces blocking DNS on Sentinel's event loop and with it
# the perpetual-tilt failover deadlock.
#
# down-after-milliseconds: 5000 here, and 6500 for ONE of the three Sentinels (docker-compose.ha.yml sets it for
# redis-sentinel-3). Keep it that way; tools/check_ha_sentinel_timing.py checks it. When the master dies, all three
# lose their connection in the same instant, reconnect on their next timer tick, and count from there, so with
# equal values they notice within about 0.1 s of each other. A Sentinel that stands for election votes for itself, and syncs
# its config file before its requests go out. If all three stand before one hears another's request, the votes split three
# ways. One Sentinel that is later never stands: it votes for whoever asks first, also when it does not see the
# master down yet. It costs nothing in the normal case: the failover starts when the SECOND Sentinel notices.
# Why 6500 and not 7000: with Sentinel 1 or 2 already down, the other one notices at about 5.0 s and then asks its peers again
# every 1.0 to 1.1 s, so at about 6.1 and 7.2 s. If Sentinel 3 notices just before such a question, both learn in the same moment
# that the other agrees, both stand, and two votes split two ways: with 7000 in 8 of 20 kills on a slow disk, up to 89 s.
# 6500 lies halfway between two questions, and so does 7500, which only makes that failover a second slower.
# Never raise only one of the two early ones: that delays every failover. Measured: docs/reports/sentinel-split-vote-2026-12-29.md.
#
# failover-timeout is 20s (default below), not the 60s this script used to carry. Sentinel's
# leader election is Raft-like and CAN split: all three Sentinels see the master go objectively
# down within milliseconds of each other, each votes for itself, none reaches the 2-vote
# majority, and the round dies with "failover-abort-not-elected". That is normal protocol
# behaviour, not a misconfiguration -- but Sentinel gates the retry at 2x failover-timeout, so
# every split vote costs 2x failover-timeout of write-unavailability (60000 -> ~2 minutes,
# 20000 -> ~40 s) before the next round, which then elects a leader and finishes the switch in
# a few seconds. Measured (2026-10-28, tools/ws8_sentinel_failover_dist.py, 16 busy-loop
# containers on an 8-CPU host): median time until the new master accepted a write ~10 s, worst
# observed 50.8 s with 20000. A trial with 5000 (12 kills) showed a worst round of 22.6 s with
# the same median, but it is one sample on a shared host, it counted abort log lines rather than
# rounds, and failover-timeout also bounds how long replica reconfiguration may take, so 5000 is
# NOT the default: it is an unproven candidate. Raise the value if your replicas carry enough
# data that promotion is slow.
#
# NOTE: this rationale lives out here as shell comments on purpose. The heredoc
# below is unquoted (it has to be -- it interpolates the password and master
# name), so backticks or $ inside it get command-substituted by the shell rather
# than written to the file. An earlier revision put this text inside the heredoc
# and the shell tried to execute a backticked Sentinel event name out of the
# prose, logging "-failover-abort-not-elected: not found" on every boot.
cat > "$SENTINEL_CONF" <<EOF
port 26379
sentinel resolve-hostnames no
sentinel announce-hostnames no
sentinel monitor ${MASTER_NAME} ${PRIMARY_IP} ${RAW_PORT} 2
sentinel auth-pass ${MASTER_NAME} ${REDIS_PASSWORD}
sentinel down-after-milliseconds ${MASTER_NAME} ${REDIS_SENTINEL_DOWN_AFTER_MS:-5000}
sentinel parallel-syncs ${MASTER_NAME} 1
sentinel failover-timeout ${MASTER_NAME} ${REDIS_SENTINEL_FAILOVER_TIMEOUT_MS:-20000}
EOF
# The file carries the Redis password; keep it off other users on the volume.
chmod 600 "$SENTINEL_CONF"
logins
echo "Generated Sentinel config at $SENTINEL_CONF (monitoring ${PRIMARY_IP}:${RAW_PORT})"
exec redis-sentinel "$SENTINEL_CONF"
