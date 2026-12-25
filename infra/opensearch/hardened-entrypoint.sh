#!/bin/bash
# FENGARDE hardened profile (roadmap S3): OpenSearch internal users before the first boot.
#
# Mounted by infra/docker-compose.hardened.yml as the opensearch container's entrypoint. It
# replaces the image's demo internal_users.yml, whose extra users (readall, logstash, kibanaro,
# snapshotrestore, anomalyadmin) carry passwords published in the OpenSearch docs, with three
# users whose passwords come from the environment:
#
#   admin             OPENSEARCH_INITIAL_ADMIN_PASSWORD   all_access (backend role admin)
#   kibanaserver      FENGARDE_OS_DASHBOARDS_PASSWORD     Dashboards' server user (reserved role)
#   fengarde_indexer  FENGARDE_OS_INDEXER_PASSWORD        WS-3: read/write on FENGARDE indices only
#
# Passwords are hashed with the plugin's own hash.sh, reading each one from an environment
# variable (-env) so it never appears on a command line. The security plugin copies these files
# into its index ONCE, on the first boot of an empty data volume; after that, change passwords
# with `make rotate-hardened` (tools/rotate_hardened.py, docs/guides/hardened-profile.md).
#
# TLS (S3b d): the certificates are FENGARDE's own, made by hardened-certs.sh into
# config/fengarde-tls before this container starts, and opensearch.hardened.yml wires them for
# HTTP and transport. The demo installer is off (DISABLE_INSTALL_DEMO_CONFIG). This script exports
# the keystore password from that volume as FENGARDE_OS_TLS_PASSWORD for the yml, then the stock
# entrypoint starts OpenSearch.
set -euo pipefail

HOME_DIR=/usr/share/opensearch
SEC="$HOME_DIR/config/opensearch-security"
HASH="$HOME_DIR/plugins/opensearch-security/tools/hash.sh"
MARK="$SEC/.fengarde-hardened"

for var in OPENSEARCH_INITIAL_ADMIN_PASSWORD FENGARDE_OS_DASHBOARDS_PASSWORD FENGARDE_OS_INDEXER_PASSWORD; do
  if [ -z "${!var:-}" ]; then
    echo "FENGARDE hardened: $var is not set; refusing to start OpenSearch" >&2
    exit 1
  fi
done

TLS="$HOME_DIR/config/fengarde-tls"
for f in node.p12 truststore.p12 tls.pass; do
  if [ ! -s "$TLS/$f" ]; then
    echo "FENGARDE hardened: $TLS/$f is missing (the opensearch-certs service makes it); refusing to start OpenSearch" >&2
    exit 1
  fi
done
FENGARDE_OS_TLS_PASSWORD="$(cat "$TLS/tls.pass")"
export FENGARDE_OS_TLS_PASSWORD

hash_of() {
  # hash.sh prints the bcrypt hash on its last line (warnings may come first).
  OPENSEARCH_JAVA_HOME="${OPENSEARCH_JAVA_HOME:-$HOME_DIR/jdk}" bash "$HASH" -env "$1" | tail -n 1
}

if [ ! -f "$MARK" ]; then
  admin_hash=$(hash_of OPENSEARCH_INITIAL_ADMIN_PASSWORD)
  dash_hash=$(hash_of FENGARDE_OS_DASHBOARDS_PASSWORD)
  idx_hash=$(hash_of FENGARDE_OS_INDEXER_PASSWORD)
  for h in "$admin_hash" "$dash_hash" "$idx_hash"; do
    case "$h" in
      '$2'*) ;;
      *) echo "FENGARDE hardened: hash.sh did not return a bcrypt hash" >&2; exit 1 ;;
    esac
  done

  cat > "$SEC/internal_users.yml" <<EOF
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "$admin_hash"
  reserved: true
  backend_roles: ["admin"]
  description: "FENGARDE hardened: operator superuser"
kibanaserver:
  hash: "$dash_hash"
  reserved: true
  description: "FENGARDE hardened: OpenSearch Dashboards server user"
fengarde_indexer:
  hash: "$idx_hash"
  reserved: false
  description: "FENGARDE hardened: WS-3 indexer"
EOF

  cat >> "$SEC/roles.yml" <<'EOF'

fengarde_indexer:
  reserved: false
  description: "FENGARDE hardened: WS-3 reads and writes its own indices, nothing else"
  cluster_permissions:
    - "cluster_monitor"
    - "cluster_composite_ops"
    - "indices:data/read/scroll*"
  index_permissions:
    - index_patterns: ["events*", "alerts*", "incidents*", "incident-members-*", "incident-graphs*", "reports*", "entities*", "assets*", "seal-*"]
      allowed_actions: ["indices_all"]
EOF

  cat >> "$SEC/roles_mapping.yml" <<'EOF'

fengarde_indexer:
  reserved: false
  users: ["fengarde_indexer"]
EOF

  touch "$MARK"
  echo "FENGARDE hardened: wrote internal users admin, kibanaserver, fengarde_indexer (demo users dropped)"
fi

exec "$HOME_DIR/opensearch-docker-entrypoint.sh" "$@"
