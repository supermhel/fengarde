#!/bin/sh
# FENGARDE hardened profile, roadmap S3b (h): render the per-sender HTTP ingest tokens for ws1.
#
# Runs once per start as the one-shot service `ingest-sender-tokens` (busybox, root, no network).
# Input: FENGARDE_INGEST_SENDER_TOKENS ("<id>=<token>,..." from infra/hardened.env; see
# tools/hardened_env.py --add-sender), passed to this service only. Output: /out/tokens, one
# "<id> <token>" per line (the format ws1 reads from FENGARDE_INGEST_SENDER_TOKENS_FILE), owned by
# ws1's user (10001:999) with mode 0400 in the named volume ws1 mounts read-only. An empty variable
# renders an empty file: shared-token ingest only.
#
# Every pair is checked BEFORE anything is written, with the same rules as tools/hardened_env.py
# (parse_senders), which are a subset of what ws1 accepts (http_json_collector._check_pair):
#   id     1-31 characters of A-Z a-z 0-9 . _ : @ -
#   token  32-512 characters of A-Z a-z 0-9 _ -   (ws1 takes any printable ASCII; the env file and
#          this comma-separated list cannot carry all of it, so the hardened path is narrower)
#   an id at most 4 times (ws1's limit per sender: a token rotation in progress, newest last), no token twice.
# A bad list exits 1 and leaves the existing /out/tokens as it was. compose then does not start ws1
# (on a running stack it has already stopped ws1 to restart it), so HTTP and syslog ingest stay down
# until the list is fixed; that is why `make up-hardened` runs check_open_surfaces --strict first,
# which applies the same rules and stops before compose. Messages name a pair's position, never an
# id or a token, and no value reaches a command line: only shell built-ins see them. FENGARDE_SENDER_TOKENS_OUT (default /out) exists for the
# gate test, which runs this script outside a container.
set -eu
set -f            # no glob expansion of token characters
umask 077
out=${FENGARDE_SENDER_TOKENS_OUT:-/out}
fail() { echo "ingest-sender-tokens: pair #$1: $2; nothing changed (the previous file stays)" >&2; exit 1; }
id_rule="the id must be 1-31 characters of A-Z a-z 0-9 . _ : @ -"
tok_rule="the token must be 32-512 characters of A-Z a-z 0-9 _ -"

nl='
'
ids=$nl     # newline-delimited lists of accepted ids and tokens, compared with `case` (a built-in)
toks=$nl
n=0         # pairs (tokens)
s=0         # distinct sender ids
IFS=,
for pair in ${FENGARDE_INGEST_SENDER_TOKENS:-}; do
  [ -n "$pair" ] || continue
  n=$((n + 1))
  case "$pair" in
    *=*) ;;
    *) fail "$n" "not <id>=<token>" ;;
  esac
  sid=${pair%%=*}
  tok=${pair#*=}
  case "$sid" in
    '' | *[!A-Za-z0-9._:@-]*) fail "$n" "$id_rule" ;;
  esac
  [ "${#sid}" -le 31 ] || fail "$n" "$id_rule"
  case "$tok" in
    '' | *[!A-Za-z0-9_-]*) fail "$n" "$tok_rule" ;;
  esac
  { [ "${#tok}" -ge 32 ] && [ "${#tok}" -le 512 ]; } || fail "$n" "$tok_rule"
  # How often this id is already listed: cut through each earlier whole entry "<nl><id><nl>" and put the newline
  # back, so the next match is again a whole entry (an id that only starts with this one, dc10 for dc1, never counts).
  c=0
  rest=$ids
  while :; do
    case "$rest" in
      *"$nl$sid$nl"*) c=$((c + 1)); rest=$nl${rest#*"$nl$sid$nl"} ;;
      *) break ;;
    esac
  done
  [ "$c" -lt 4 ] || fail "$n" "the id is listed more than 4 times (ws1 accepts at most 4 tokens per sender)"
  [ "$c" -gt 0 ] || s=$((s + 1))
  case "$toks" in
    *"$nl$tok$nl"*) fail "$n" "the token is listed twice (it must name exactly one sender)" ;;
  esac
  ids=$ids$sid$nl
  toks=$toks$tok$nl
done

tmp=$out/.tokens.new
: > "$tmp"
for pair in ${FENGARDE_INGEST_SENDER_TOKENS:-}; do
  [ -n "$pair" ] || continue
  printf '%s %s\n' "${pair%%=*}" "${pair#*=}" >> "$tmp"
done
chown 10001:999 "$tmp" "$out"
chmod 0400 "$tmp"
mv -f "$tmp" "$out/tokens"
# The directory goes read-only only once the file is in place (an unprivileged run could not mv into it).
chmod 0500 "$out"
echo "ingest-sender-tokens: wrote $s sender(s), $n token(s)"
