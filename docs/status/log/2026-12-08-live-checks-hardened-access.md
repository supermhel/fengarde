---
date: 2026-12-08
area: [hardened-access]
prs: [262, 279]
claims: [hardened-profile-live, hardened-sender-tokens]
supersedes: 2026-12-04-truth-pass-hardened-access
---
# Live checks 2026-12-08: rotation and sender tokens on a running hardened stack

Recorded run: `docs/live-checks-2026-12-08.md` section 2, main `e2f87ad3`, Docker Desktop on Windows 11, one
compose project on fresh volumes. It replaces two ASSUMED rows of `2026-12-04-truth-pass-hardened-access` and
narrows a third; every other row of that entry stands as written there.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #262 | Rotation against a running hardened stack: `make rotate-hardened` (default set, Grafana not running) changed and checked the three OpenSearch passwords, replaced 5 values and recreated the containers, exit 0 after 146 s; each OpenSearch user then 200 with the new and 401 with the old password, Redis refused the old one | recorded run 2026-12-08, section 2a; the merged profile (volume guard, own TLS, sender tokens) booted by hand and passed `tools/hardened_live_check.py` | PROVEN (recorded run, once) |
| #279 | Revoking a sender, and rotating one by `--revoke-sender` + `--add-sender` + `up -d`, on a running stack: the new token 200, the old and the revoked token 401, the shared token 200 | recorded run 2026-12-08, section 2b (and the 2026-12-04 revoke run) | PROVEN (recorded runs) |
| #279 | `make rotate-hardened` does not rotate per-sender tokens: they were unchanged and still 200 after the default rotation | recorded run 2026-12-08, section 2a | PROVEN (recorded run) |
| #279 | Rotating sender tokens with `make rotate-hardened` | not built; path to yes: `--rotate-sender <id>` (`docs/hardened-profile.md`, "Known limits") | GAP |

A post-rotation `hardened_live_check.py` reported one FAIL ("shared-token events carry no sender id"); the
run's comparison helper had sent sender-token events with the hostname the check uses for shared-token events.
That is a test-harness artifact, not a product defect (section 2a). Not covered: Grafana rotation, the rollback
paths on a live stack (fake stack only).
