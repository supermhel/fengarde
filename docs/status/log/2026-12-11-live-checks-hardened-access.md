---
date: 2026-12-11
area: [hardened-access]
prs: [307]
claims: [hardened-sender-tokens]
supersedes: 2026-12-09-rotate-sender-tokens
---
# Live checks 2026-12-11: per-sender token rotation on a running hardened stack

Recorded run: `docs/reports/live-checks-2026-12-11.md` section 2, main `5004f333`, Docker Desktop on Windows 11, one
compose project on fresh volumes, quiet host. It replaces the ASSUMED row "The two runs on a live hardened stack" of
`2026-12-09-rotate-sender-tokens`; every other row of that entry stands as written there (summarised below).

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #307 | The two runs on a live hardened stack: after `--rotate-sender lab-fw-01` (exit 0, 10 s) the old and the new token of that sender both 200; after `--finish-sender lab-fw-01` (exit 0, 11 s) the new token 200 and the old one 401; the other sender and the shared token 200 throughout | recorded run 2026-12-11, section 2 | PROVEN (recorded run, once) |

Not covered live: the refusal paths, Grafana and the rollback paths (fake stack only).

Rows of `2026-12-09-rotate-sender-tokens` that this entry does not correct stand as recorded there:

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #307 | `make rotate-hardened ROTATE_ARGS="--rotate-sender <id>"` adds a second token for a registered sender and keeps the old one, then restarts the running stack; `--finish-sender <id>` keeps only the newest token and restarts again. Refusals change nothing, and a dry run gives the same refusal and exit code; a failed restart exits 4; no token on a command line or in the output. `tools/hardened_env.py` has the same two options for a stopped stack | as in the superseded entry | PROVEN (fake stack) |
| #307 | Every run that rewrites `infra/hardened.env` holds `infra/hardened.env.lock` from read to replace; while it is held another run is refused and changes nothing, and the refusal names the holder's PID and start time | as in the superseded entry | PROVEN (gate) |
| #307 | The env list, the renderer and the strict open-surface check accept one sender id up to 4 times (ws1's `MAX_TOKENS_PER_SENDER`); ids that start with another id count as other senders | as in the superseded entry | PROVEN (gate) |
