#!/bin/bash
# FENGARDE hardened profile (roadmap S3b d): FENGARDE's own TLS material for OpenSearch.
#
# One-shot service `opensearch-certs` in infra/docker-compose.hardened.yml, run in the OpenSearch
# image as root before OpenSearch starts. The image has no openssl, so everything is made with the
# JDK's keytool. It replaces the demo certificates of the image's install_demo_configuration.sh,
# whose private keys are public (they ship in the plugin), for the HTTP layer and the transport
# layer alike. Three volumes keep each key with the only container that needs it:
#
#   CA_DIR   ca.p12 (CA key), ca.pass                     this container only
#   TLS_DIR  node.p12 (HTTP + transport key), admin.p12   OpenSearch only (uid 1000, read-only)
#            (super-admin client cert, used by
#            tools/rotate_hardened.py), truststore.p12,
#            tls.pass, ca.pem, not_after, set.sha256
#   PUB_DIR  ca.pem                                       every client (ws3, provision, Dashboards)
#
# ca.pass sits next to the CA key it unlocks: both live only in the CA volume, which only this
# one-shot container mounts, so the pass file adds no protection beyond that volume's.
#
# First run: a new CA (RSA 3072, 10 years) and leaf certificates (RSA 2048, 825 days). Later runs
# keep the CA and only re-issue the leaf certificates when they expire within RENEW_DAYS, so a
# restart renews them; clients keep trusting the same ca.pem. No secret is printed.
#
# The six TLS files are replaced one by one (each with an atomic rename), so a crash part-way can
# leave a mix of old and new files. set.sha256, written after the last one, records the set; a run
# that finds the files differ from it re-issues them all.
set -euo pipefail

# CERTS_* overrides exist for tools/test_check_open_surfaces.py, which runs this script with a stub
# keytool; the compose service sets none of them.
KT="${CERTS_KEYTOOL:-/usr/share/opensearch/jdk/bin/keytool}"
CA_DIR="${CERTS_CA_DIR:-/ca}"
TLS_DIR="${CERTS_TLS_DIR:-/tls}"
PUB_DIR="${CERTS_PUB_DIR:-/pub}"
OS_UID="${CERTS_OS_UID:-1000}"
OS_GID="${CERTS_OS_GID:-$OS_UID}"
SET="node.p12 admin.p12 truststore.p12 tls.pass not_after ca.pem"
CA_DAYS=3650
LEAF_DAYS=825
RENEW_DAYS=30
NODE_DN="CN=opensearch,OU=FENGARDE"
ADMIN_DN="CN=fengarde-admin,OU=FENGARDE"
umask 077

say() { echo "FENGARDE certs: $*"; }
rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }
# shellcheck disable=SC2086  # $SET is a list of plain file names
set_sum() { (cd "$TLS_DIR" && sha256sum $SET); }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# keytool's messages go to a file and are shown when it fails; they name files and aliases, and
# every password reaches keytool through a file.
kt() {
  if ! "$KT" "$@" 2>"$work/keytool.err"; then
    echo "FENGARDE certs: keytool $1 failed:" >&2
    cat "$work/keytool.err" >&2
    exit 1
  fi
}

new_ca=0
if [ ! -s "$CA_DIR/ca.p12" ] || [ ! -s "$CA_DIR/ca.pass" ]; then
  rm -f "$CA_DIR/ca.p12"
  rand > "$CA_DIR/ca.pass"
  kt -genkeypair -alias ca -keyalg RSA -keysize 3072 -validity "$CA_DAYS" \
    -dname "CN=FENGARDE OpenSearch CA,OU=FENGARDE" -ext bc:c=ca:true -ext ku:c=keyCertSign,cRLSign \
    -keystore "$CA_DIR/ca.p12" -storetype PKCS12 -storepass:file "$CA_DIR/ca.pass"
  new_ca=1
  say "created a new CA"
fi
chmod 700 "$CA_DIR"
chmod 600 "$CA_DIR/ca.p12" "$CA_DIR/ca.pass"

kt -exportcert -rfc -alias ca -keystore "$CA_DIR/ca.p12" -storepass:file "$CA_DIR/ca.pass" \
  -file "$work/ca.pem"

renew=$new_ca
for f in $SET; do
  [ -s "$TLS_DIR/$f" ] || renew=1
done
if [ "$renew" = 0 ] && [ "$(set_sum)" != "$(cat "$TLS_DIR/set.sha256" 2>/dev/null)" ]; then
  renew=1
  say "the TLS files differ from the set written last (an interrupted renewal?); re-issuing them"
fi
if [ "$renew" = 0 ] && [ "$(sha256sum < "$work/ca.pem")" != "$(sha256sum < "$TLS_DIR/ca.pem")" ]; then
  renew=1  # the CA changed under existing leaf certificates
fi
if [ "$renew" = 0 ] && [ "$(date +%s)" -ge $(( $(cat "$TLS_DIR/not_after") - RENEW_DAYS * 86400 )) ]; then
  renew=1
  say "leaf certificates expire within $RENEW_DAYS days; re-issuing them"
fi

if [ "$renew" = 1 ]; then
  rand > "$work/tls.pass"
  # leaf NAME DN EXT...: key pair in NAME.p12, signed by the CA, chain stored with the key.
  leaf() {
    local name=$1 dn=$2
    shift 2
    kt -genkeypair -alias "$name" -keyalg RSA -keysize 2048 -validity "$LEAF_DAYS" -dname "$dn" \
      -keystore "$work/$name.p12" -storetype PKCS12 -storepass:file "$work/tls.pass"
    kt -certreq -alias "$name" -keystore "$work/$name.p12" -storepass:file "$work/tls.pass" \
      -file "$work/$name.csr"
    kt -gencert -alias ca -keystore "$CA_DIR/ca.p12" -storepass:file "$CA_DIR/ca.pass" \
      -infile "$work/$name.csr" -outfile "$work/$name.crt" -rfc -validity "$LEAF_DAYS" "$@"
    kt -importcert -noprompt -alias ca -file "$work/ca.pem" \
      -keystore "$work/$name.p12" -storepass:file "$work/tls.pass"
    kt -importcert -noprompt -alias "$name" -file "$work/$name.crt" \
      -keystore "$work/$name.p12" -storepass:file "$work/tls.pass"
    # The chain now lives in the key entry; drop the separate trusted entry so the keystore
    # holds exactly one entry.
    kt -delete -alias ca -keystore "$work/$name.p12" -storepass:file "$work/tls.pass"
  }
  # Node certificate: HTTP and transport, server and client (transport TLS is mutual).
  leaf node "$NODE_DN" -ext san=dns:opensearch,dns:localhost,ip:127.0.0.1 \
    -ext ku:c=digitalSignature,keyEncipherment -ext eku=serverAuth,clientAuth
  # Super-admin client certificate (plugins.security.authcz.admin_dn).
  leaf admin "$ADMIN_DN" -ext ku:c=digitalSignature -ext eku=clientAuth
  kt -importcert -noprompt -alias ca -file "$work/ca.pem" -keystore "$work/truststore.p12" \
    -storetype PKCS12 -storepass:file "$work/tls.pass"
  date -d "+$LEAF_DAYS days" +%s > "$work/not_after"
  # shellcheck disable=SC2086
  (cd "$work" && sha256sum $SET) > "$work/set.sha256"
  for f in $SET set.sha256; do  # set.sha256 last: it marks the set complete
    cp "$work/$f" "$TLS_DIR/$f.new"
    chown "$OS_UID:$OS_GID" "$TLS_DIR/$f.new"
    chmod 400 "$TLS_DIR/$f.new"
    mv -f "$TLS_DIR/$f.new" "$TLS_DIR/$f"
  done
  say "issued node and admin certificates (valid $LEAF_DAYS days)"
fi
chown "$OS_UID:$OS_GID" "$TLS_DIR"
chmod 500 "$TLS_DIR"

# Public CA certificate for the clients: world-readable, no key next to it.
cp "$work/ca.pem" "$PUB_DIR/ca.pem.new"
chmod 644 "$PUB_DIR/ca.pem.new"
mv -f "$PUB_DIR/ca.pem.new" "$PUB_DIR/ca.pem"
chmod 755 "$PUB_DIR"
say "ready"
