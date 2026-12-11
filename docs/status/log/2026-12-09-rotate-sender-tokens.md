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
| this PR | `make rotate-hardened ROTATE_ARGS="--rotate-sender <id>"` adds a second token for a registered sender and keeps the old one, then restarts the running stack; `--finish-sender <id>` keeps only the newest token and restarts again. Refusals (ws1 not running, an unknown or invalid id, a rotation already in progress, a container-name clash) change nothing, and a dry run gives the same refusal and exit code; a failed restart exits 4; no token on a command line or in the output. `tools/hardened_env.py` has the same two options for a stopped stack | `tools/test_rotate_hardened.py` `test_sender_rotation`, `test_sender_rotation_refusals`, `test_sender_dry_run_matches_the_real_run` (fake stack, gate) | PROVEN (fake stack) |
| this PR | Every run that rewrites `infra/hardened.env` (sender options of both tools, the default rotation) holds `infra/hardened.env.lock` from read to replace; while it is held another run is refused and changes nothing, a dry run is refused the same way, and the refusal names the holder's PID and start time; a run removes only its own lock (except in the instant between its check and the removal, which needs a manual delete at that moment), and a run whose PID line could not be written removes its own lock too. The default rotation refuses only when a key it rotates changed after it planned; other changes are kept | `tools/test_rotate_hardened.py` `test_env_file_lock`, `tools/test_sender_tokens_hardened.py` `test_rotate_and_finish`, `test_env_lock_releases_only_its_own` (gate) | PROVEN (gate) |
| this PR | The env list, the renderer (`infra/hardened-sender-tokens.sh`) and the strict open-surface check accept one sender id up to 4 times (ws1's `MAX_TOKENS_PER_SENDER`, pinned against ws1's constant); the renderer writes every token line and ws1's own loader reads both tokens of a rotating sender as that sender. Ids that start with another id (`dc10` for `dc1`) count as other senders: the renderer, the tool and the strict check accept `dc10,dc11,dc12,dc1,dc1` and refuse `dc1` five times after them | `tools/test_sender_tokens_hardened.py` (renderer run with sh on good and bad prefix-id lists, ws1's loader, gate) | PROVEN (gate) |
| this PR | The two runs on a live hardened stack: new token 200 alongside the old during the overlap, old token 401 after `--finish-sender` | not run yet | ASSUMED |
