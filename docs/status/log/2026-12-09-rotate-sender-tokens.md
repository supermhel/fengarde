---
date: 2026-12-09
area: [hardened-access]
prs: []
claims: [hardened-sender-tokens]
---
# `make rotate-hardened` rotates per-sender ingest tokens (two runs, with an overlap)

Builds the path to yes that the #279 GAP row of `2026-12-08-live-checks-hardened-access` names ("Rotating sender
tokens with `make rotate-hardened`: not built"). It corrects no row of that entry: the live run that would move the
row to PROVEN comes later, in a dated live check that supersedes it.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| this PR | `make rotate-hardened ROTATE_ARGS="--rotate-sender <id>"` adds a second token for a registered sender and keeps the old one, then restarts the running stack; `--finish-sender <id>` keeps only the newest token and restarts again. Refusals (ws1 not running, an unknown or invalid id, a rotation already in progress, a container-name clash) change nothing; a failed restart exits 4; no token on a command line or in the output. `tools/hardened_env.py` has the same two options for a stopped stack | `tools/test_rotate_hardened.py` `test_sender_rotation`, `test_sender_rotation_refusals` (fake stack, gate) | PROVEN (fake stack) |
| this PR | The env list, the renderer (`infra/hardened-sender-tokens.sh`) and the strict open-surface check accept one sender id up to 4 times (ws1's `MAX_TOKENS_PER_SENDER`, pinned against ws1's constant); the renderer writes every token line and ws1's own loader reads both tokens of a rotating sender as that sender | `tools/test_sender_tokens_hardened.py` (renderer run with sh, ws1's loader, gate) | PROVEN (gate) |
| this PR | The two runs on a live hardened stack: new token 200 alongside the old during the overlap, old token 401 after `--finish-sender` | not run yet | ASSUMED |
