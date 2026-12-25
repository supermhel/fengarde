#!/bin/sh
# FENGARDE hardened profile (roadmap S3b, item b): refuse to start on volumes another profile used.
#
# Runs once, before redis, opensearch, ws3-indexer, ws6-inventory, ws10-sealer and grafana start
# (infra/docker-compose.hardened.yml, service hardened-volume-guard). Those services depend on
# it with condition service_completed_successfully, so a non-zero exit here stops the stack.
#
# Why: `make up` (demo) and `make up-hardened` use the same compose project and therefore the
# same named volumes. Volumes a demo run filled keep its unsecured OpenSearch indices and demo
# events, Grafana's admin/admin password (stored in grafana.db on the first start), and the demo
# inventory and audit trail. The hardened settings would then run on top of that data.
#
# How: the data volumes are mounted read-only under $GUARD_CHECK_DIR (default /check); the guard
# looks for the files each service writes on its first start. The shared state volume
# ($GUARD_STATE_DIR, default /state) holds one marker file: this guard writes "hardened" when it
# approves a fresh set of volumes, and every demo start writes "demo" before any demo service
# that holds data starts (service demo-profile-mark in infra/docker-compose.yml). Outcomes:
#
#   marker "hardened"               -> volumes belong to the hardened profile, start (exit 0)
#   marker "demo"                   -> the demo started on these volumes: refuse (exit 1), even
#                                      with FENGARDE_ADOPT_VOLUMES, and say how to recover
#   no marker, no data files        -> fresh volumes: write the marker, start (exit 0)
#   no marker, data files found     -> refuse (exit 1) and name the files
#   no marker, data files found, FENGARDE_ADOPT_VOLUMES=hardened
#                                   -> the operator states these volumes come from a hardened
#                                      run made before this guard existed: write the marker,
#                                      start (exit 0). Never set it for demo volumes.
#
# The guard writes nothing into the data volumes (a file there would change the ownership Docker
# gives a new volume) and prints no data, only file names.
set -eu

CHECK="${GUARD_CHECK_DIR:-/check}"
STATE="${GUARD_STATE_DIR:-/state}"
MARK="$STATE/fengarde-profile"
TAG="FENGARDE hardened volume guard"

mark=""
if [ -f "$MARK" ]; then
  mark="$(cat "$MARK")"
fi
if [ "$mark" = "hardened" ]; then
  echo "$TAG: volumes were created by the hardened profile; starting"
  exit 0
fi
if [ "$mark" = "demo" ]; then
  echo "$TAG: refusing to start: the demo profile ('make up') started on these volumes, so they may hold demo data written with OpenSearch security off and Grafana's admin/admin" >&2
  echo "$TAG: start on fresh volumes ('make down' deletes the demo's volumes), or see docs/guides/hardened-profile.md, 'Volumes from another profile'" >&2
  exit 1
fi
if [ -f "$MARK" ]; then
  # Neither profile writes anything else: an empty or unknown marker is not taken as "no marker".
  echo "$TAG: refusing to start: unknown profile marker in hardened-profile-state (neither 'hardened' nor 'demo'); see docs/guides/hardened-profile.md, 'Volumes from another profile'" >&2
  exit 1
fi

found=""
look() {
  vol="$1"
  shift
  for name in "$@"; do
    if [ -e "$CHECK/$vol/$name" ]; then
      found="$found $vol/$name"
    fi
  done
}
# File each service writes on its first start (checked on real volumes, 2026-12-03).
look os-data nodes
look redis-data dump.rdb appendonly.aof appendonlydir
look ws3-indexer-data audit.jsonl rbac.sqlite
look inventory-data inventory.db
look grafana-data grafana.db
# WS-10: the store lock and the signing key, written at the first start (from the code, not yet
# checked on a live volume).
look seal-log .lock
look seal-key signing-key.pem
# The second copy of WS-10's records (SEAL_COPY_HOST_DIR): the mark that `--copy set-up` writes. On fresh volumes
# such a copy belongs to another store, or to this one before its volumes were lost.
look seal-copy copy.mark

if [ -n "$found" ]; then
  if [ "${FENGARDE_ADOPT_VOLUMES:-}" = "hardened" ]; then
    echo "hardened" > "$MARK"
    echo "$TAG: FENGARDE_ADOPT_VOLUMES=hardened: adopting volumes that already hold data:$found"
    exit 0
  fi
  echo "$TAG: refusing to start: these volumes already hold data and were not created by the hardened profile (a demo run, 'make up', uses the same volumes):$found" >&2
  echo "$TAG: start on fresh volumes ('docker compose ... down -v' on the demo deletes its data), or see docs/guides/hardened-profile.md, 'Volumes from another profile'" >&2
  exit 1
fi

echo "hardened" > "$MARK"
echo "$TAG: fresh volumes; marked them as hardened"
