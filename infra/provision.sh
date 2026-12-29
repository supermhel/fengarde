#!/bin/sh
# Idempotent provisioning: install ISM retention policies and index templates from contracts/.
#
# M4.6: for a SCRIPTED upgrade (not first-boot compose provisioning), prefer
# `python3 tools/migrate_opensearch.py` instead of this file for the TEMPLATE
# half -- it diffs each template's mapping_version against what's installed
# and only PUTs what actually changed (auditable plan-then-apply), rather
# than this script's unconditional re-PUT-everything loop. Kept here because
# the `provision` compose service intentionally stays a minimal curl-only
# image (curlimages/curl) with no Python, so it can't invoke that tool
# directly; this script is still what `docker compose up` runs automatically.
#
# ws3-indexer starts only after this job has succeeded (`depends_on` in the compose files): an index
# that exists before its template keeps wrong field types, and evidence exports fail for that day. So
# this script must not wait forever (every curl call has a --max-time), must not give up at the first
# hiccup of a cluster that has only just started, and must say what a failure means.
set -eu
OS="${OPENSEARCH_URL:-http://opensearch:9200}"
WAIT_S="${PROVISION_WAIT_S:-300}"   # seconds to wait for OpenSearch to answer
TRIES=5                             # attempts for each policy and template, 3 s apart

fail() {
  echo "provision: FAILED: $1" >&2
  echo "provision: ws3-indexer starts only after this job has succeeded. Unless it is already running, no event" >&2
  echo "provision: or alert is stored; they wait on the bus. Fix the cause, then run the same 'up -d' again." >&2
  exit 1
}

# retry <what> <command...>: run the command until it succeeds; after TRIES attempts fail with its last output.
retry() {
  what="$1"; shift; n=1
  until out=$("$@" 2>&1); do
    [ "$n" -lt "$TRIES" ] || fail "$what: $(printf '%s' "$out" | head -c 2000)"
    n=$((n + 1))
    sleep 3
  done
}

# S3 hardened profile: with the OpenSearch security plugin on, every call carries the admin
# credential. It goes through a curl config file (mode 600, removed on exit) so the password is
# not on any command line. Unset (the demo profile) = no auth, exactly as before.
# S3b d: with OPENSEARCH_CA_FILE set (hardened profile, https), curl verifies OpenSearch's
# certificate against FENGARDE's own CA (infra/opensearch/hardened-certs.sh) and nothing else;
# it rides in the same config file.
AUTH=""
if [ -n "${OPENSEARCH_USERNAME:-}" ] || [ -n "${OPENSEARCH_CA_FILE:-}" ]; then
  CFG="$(mktemp)"
  trap 'rm -f "$CFG"' EXIT
  chmod 600 "$CFG"
  : > "$CFG"
  if [ -n "${OPENSEARCH_USERNAME:-}" ]; then
    printf 'user = "%s:%s"\n' "$OPENSEARCH_USERNAME" "${OPENSEARCH_PASSWORD:-}" >> "$CFG"
  fi
  if [ -n "${OPENSEARCH_CA_FILE:-}" ]; then
    if [ ! -s "$OPENSEARCH_CA_FILE" ]; then
      fail "OPENSEARCH_CA_FILE $OPENSEARCH_CA_FILE is missing or empty"
    fi
    printf 'cacert = "%s"\n' "$OPENSEARCH_CA_FILE" >> "$CFG"
  fi
  AUTH="-K $CFG"
fi

echo "Waiting for OpenSearch at $OS ..."
start=$(date +%s)
until out=$(curl $AUTH -sSf --max-time 10 -o /dev/null "$OS/_cluster/health" 2>&1); do
  [ $(($(date +%s) - start)) -lt "$WAIT_S" ] || fail "no answer from OpenSearch at $OS within $WAIT_S s: $out"
  sleep 2
done

echo "Installing ISM retention policies ..."
# Real ISM (Index State Management) policies in OpenSearch's own schema
# (states/transitions at _plugins/_ism/policies/<name>). Each policy body
# carries an ism_template block, so it auto-attaches to matching indices at
# index-creation time -- no template setting involved (the old
# index.lifecycle.name references were Elasticsearch-only and are removed).
# Idempotent: create-PUT first; if the policy already exists, re-PUT with
# the stored _seq_no/_primary_term (ISM's required update handshake). The
# seq/primary parse uses sed because the provision container is curl-only.
install_policy() {
  first=$(curl $AUTH -sS --max-time 60 --fail-with-body -X PUT "$OS/_plugins/_ism/policies/$1" \
    -H 'Content-Type: application/json' \
    --data-binary "@/mappings/ism-$1.json" 2>&1) && return 0
  meta=$(curl $AUTH -sf --max-time 60 "$OS/_plugins/_ism/policies/$1") || { echo "$first"; return 1; }
  seq=$(printf '%s' "$meta" | sed -n 's/.*"_seq_no":\([0-9][0-9]*\).*/\1/p')
  prim=$(printf '%s' "$meta" | sed -n 's/.*"_primary_term":\([0-9][0-9]*\).*/\1/p')
  [ -n "$seq" ] && [ -n "$prim" ] || { echo "no _seq_no/_primary_term in: $meta"; return 1; }
  curl $AUTH -sS --max-time 60 --fail-with-body -X PUT "$OS/_plugins/_ism/policies/$1?if_seq_no=$seq&if_primary_term=$prim" \
    -H 'Content-Type: application/json' \
    --data-binary "@/mappings/ism-$1.json"
}
for pol in events-common-90d events-90d events-400d-pci alerts-365d reports-365d incidents-365d incident-members-365d incident-graphs-365d entities-365d seal-400d; do
  retry "policy $pol" install_policy "$pol"
  echo " - policy $pol installed"
done

echo "Installing index templates ..."
# Gap-hunt (2026-08-26): this loop used `curl ... && echo ok || echo "(skipped)"`,
# which DEFEATS the script's `set -eu`: any rejected template (HTTP 4xx/5xx,
# body error, unreachable cluster) printed "(skipped: X)" and exited 0, so a
# broken template or a partially-down cluster "provisioned" successfully and
# left the indexer writing with no contract mappings and no error anywhere.
# Fail loudly instead: curl's exit status catches transport + HTTP >=400
# (-f), and the response BODY is additionally grepped for OpenSearch's
# "acknowledged":true so a 200-with-error-body can't slip through as success.
install_template() {
  body=$(curl $AUTH -sS --max-time 60 --fail-with-body -X PUT "$OS/_index_template/$1" \
    -H 'Content-Type: application/json' \
    --data-binary "@/mappings/$1.json") || { echo "rejected by OpenSearch at $OS: $body"; return 1; }
  printf '%s' "$body" | grep -q '"acknowledged"[[:space:]]*:[[:space:]]*true' ||
    { echo "not acknowledged by OpenSearch: $body"; return 1; }
}
for tmpl in events-common events-bank events-dc assets alerts reports incidents incident-members entities incident-graphs seal-checkpoints seal-receipts; do
  retry "template $tmpl" install_template "$tmpl"
  echo " - template $tmpl ok"
done

echo "Provisioning complete."
