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
#            tls.pass, ca.pem, not_after
#   PUB_DIR  ca.pem                                       every client (ws3, provision, Dashboards)
#
# First run: a new CA (RSA 3072, 10 years) and leaf certificates (RSA 2048, 825 days). Later runs
# keep the CA and only re-issue the leaf certificates when they expire within RENEW_DAYS, so a
# restart renews them; clients keep trusting the same ca.pem. No secret is printed.
set -euo pipefail

KT=/usr/share/opensearch/jdk/bin/keytool
CA_DIR="${CERTS_CA_DIR:-/ca}"
TLS_DIR="${CERTS_TLS_DIR:-/tls}"
PUB_DIR="${CERTS_PUB_DIR:-/pub}"
OS_UID="${CERTS_OS_UID:-1000}"
CA_DAYS=3650
LEAF_DAYS=825
RENEW_DAYS=30
NODE_DN="CN=opensearch,OU=FENGARDE"
ADMIN_DN="CN=fengarde-admin,OU=FENGARDE"
umask 077

say() { echo "FENGARDE certs: $*"; }
rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }

new_ca=0
if [ ! -s "$CA_DIR/ca.p12" ] || [ ! -s "$CA_DIR/ca.pass" ]; then
  rm -f "$CA_DIR/ca.p12"
  rand > "$CA_DIR/ca.pass"
  "$KT" -genkeypair -alias ca -keyalg RSA -keysize 3072 -validity "$CA_DAYS" \
    -dname "CN=FENGARDE OpenSearch CA,OU=FENGARDE" -ext bc:c=ca:true -ext ku:c=keyCertSign,cRLSign \
    -keystore "$CA_DIR/ca.p12" -storetype PKCS12 -storepass:file "$CA_DIR/ca.pass" 2>/dev/null
  new_ca=1
  say "created a new CA"
fi
chmod 700 "$CA_DIR"
chmod 600 "$CA_DIR/ca.p12" "$CA_DIR/ca.pass"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$KT" -exportcert -rfc -alias ca -keystore "$CA_DIR/ca.p12" -storepass:file "$CA_DIR/ca.pass" \
  -file "$work/ca.pem" 2>/dev/null

renew=$new_ca
for f in node.p12 admin.p12 truststore.p12 tls.pass ca.pem not_after; do
  [ -s "$TLS_DIR/$f" ] || renew=1
done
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
    "$KT" -genkeypair -alias "$name" -keyalg RSA -keysize 2048 -validity "$LEAF_DAYS" -dname "$dn" \
      -keystore "$work/$name.p12" -storetype PKCS12 -storepass:file "$work/tls.pass" 2>/dev/null
    "$KT" -certreq -alias "$name" -keystore "$work/$name.p12" -storepass:file "$work/tls.pass" \
      -file "$work/$name.csr" 2>/dev/null
    "$KT" -gencert -alias ca -keystore "$CA_DIR/ca.p12" -storepass:file "$CA_DIR/ca.pass" \
      -infile "$work/$name.csr" -outfile "$work/$name.crt" -rfc -validity "$LEAF_DAYS" "$@" 2>/dev/null
    "$KT" -importcert -noprompt -alias ca -file "$work/ca.pem" \
      -keystore "$work/$name.p12" -storepass:file "$work/tls.pass" 2>/dev/null
    "$KT" -importcert -noprompt -alias "$name" -file "$work/$name.crt" \
      -keystore "$work/$name.p12" -storepass:file "$work/tls.pass" 2>/dev/null
    # The chain now lives in the key entry; drop the separate trusted entry so the keystore
    # holds exactly one entry.
    "$KT" -delete -alias ca -keystore "$work/$name.p12" -storepass:file "$work/tls.pass" 2>/dev/null
  }
  # Node certificate: HTTP and transport, server and client (transport TLS is mutual).
  leaf node "$NODE_DN" -ext san=dns:opensearch,dns:localhost,ip:127.0.0.1 \
    -ext ku:c=digitalSignature,keyEncipherment -ext eku=serverAuth,clientAuth
  # Super-admin client certificate (plugins.security.authcz.admin_dn).
  leaf admin "$ADMIN_DN" -ext ku:c=digitalSignature -ext eku=clientAuth
  "$KT" -importcert -noprompt -alias ca -file "$work/ca.pem" -keystore "$work/truststore.p12" \
    -storetype PKCS12 -storepass:file "$work/tls.pass" 2>/dev/null
  date -d "+$LEAF_DAYS days" +%s > "$work/not_after"
  for f in node.p12 admin.p12 truststore.p12 tls.pass not_after ca.pem; do
    cp "$work/$f" "$TLS_DIR/$f.new"
    chown "$OS_UID:$OS_UID" "$TLS_DIR/$f.new"
    chmod 400 "$TLS_DIR/$f.new"
    mv -f "$TLS_DIR/$f.new" "$TLS_DIR/$f"
  done
  say "issued node and admin certificates (valid $LEAF_DAYS days)"
fi
chown "$OS_UID:$OS_UID" "$TLS_DIR"
chmod 500 "$TLS_DIR"

# Public CA certificate for the clients: world-readable, no key next to it.
cp "$work/ca.pem" "$PUB_DIR/ca.pem.new"
chmod 644 "$PUB_DIR/ca.pem.new"
mv -f "$PUB_DIR/ca.pem.new" "$PUB_DIR/ca.pem"
chmod 755 "$PUB_DIR"
say "ready"
