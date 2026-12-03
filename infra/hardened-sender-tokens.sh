#!/bin/sh
# FENGARDE hardened profile, roadmap S3b (h): render the per-sender HTTP ingest tokens for ws1.
#
# Runs once per start as the one-shot service `ingest-sender-tokens` (busybox, root). Input:
# FENGARDE_INGEST_SENDER_TOKENS ("<id>=<token>,..." from infra/hardened.env; see
# tools/hardened_env.py --add-sender), passed to this service only. Output: /out/tokens, one
# "<id> <token>" per line (the format ws1 reads from FENGARDE_INGEST_SENDER_TOKENS_FILE), owned by
# ws1's user (10001:999) with mode 0400 in the named volume ws1 mounts read-only. An empty variable
# renders an empty file: shared-token ingest only. ws1 validates the file fully when it starts and
# exits on a bad one. Nothing here prints a token or a sender id.
set -eu
set -f            # no glob expansion of token characters
umask 077
out=/out/tokens
tmp=/out/.tokens.new
: > "$tmp"
n=0
IFS=,
for pair in ${FENGARDE_INGEST_SENDER_TOKENS:-}; do
  [ -n "$pair" ] || continue
  n=$((n + 1))
  case "$pair" in
    *=*) ;;
    *) echo "ingest-sender-tokens: pair #$n is not <id>=<token>; nothing changed" >&2; rm -f "$tmp"; exit 1 ;;
  esac
  printf '%s %s\n' "${pair%%=*}" "${pair#*=}" >> "$tmp"
done
chown 10001:999 "$tmp" /out
chmod 0400 "$tmp"
chmod 0500 /out
mv -f "$tmp" "$out"
echo "ingest-sender-tokens: wrote $n sender(s)"
