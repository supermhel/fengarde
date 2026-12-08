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

Rows of `2026-12-04-truth-pass-hardened-access` that this entry does not correct stand as recorded there:

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #238 (S3) | `make up-hardened`: OpenSearch security plugin on with FENGARDE's own users, console and Dashboards login on, `FENGARDE_PROFILE=prod`, Caddy TLS, Redis unpublished, every core secret `${VAR:?}`; `tools/check_open_surfaces.py --strict` gates the start | as in the superseded entry | PROVEN |
| #256 (S3b a+b) | Dashboards signs cookies with `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD`; `hardened-volume-guard` refuses data volumes it did not create (hardened -> demo -> hardened is refused) | as in the superseded entry | PROVEN |
| #258 (S3b c) | `FENGARDE_REQUIRE_ADMIN_MFA` (set by the hardened override): an admin without active TOTP gets an enrolment-only session until TOTP is verified | as in the superseded entry | PROVEN |
| #261 | Wrong TOTP codes count toward the 5-failure login lockout; `/auth/mfa/verify` clears its bucket only after a valid code | as in the superseded entry | PROVEN |
| #262 (S3b d+e) | OpenSearch TLS on certificates the one-shot `opensearch-certs` job creates (FENGARDE CA, node and admin certificates); `make rotate-hardened` rotates the OpenSearch, Grafana, Redis and Dashboards secrets and undoes a failed step | as in the superseded entry | PROVEN (TLS, rotation logic) |
| #265 (S3b f) | `infra/hardened.env` is owner-only from creation: POSIX mode 600 checked on the descriptor, the Windows access list set when the file is created | as in the superseded entry | PROVEN |
| #269 (S3b g) | CI job `hardened-boot` boots the profile on fresh volumes with generated secrets and runs `tools/hardened_live_check.py` (auth, closed ports, TLS console, ingest 401/401/200) | as in the superseded entry | PROVEN |
| #281 | No generated secret starts with `-` (Dashboards refused such a password, which failed `hardened-boot`); `check_open_surfaces --strict` reports an old env file with one as OPEN `dashboards-password-option` | as in the superseded entry | PROVEN |
| #279 (S3b h) | Per-sender HTTP ingest tokens in the hardened profile: `tools/hardened_env.py --add-sender` / `--revoke-sender`; only the networkless one-shot `ingest-sender-tokens` service receives the tokens and writes ws1's tokens file (`10001`, mode `0400`) into a volume ws1 mounts read-only; `check_open_surfaces --strict` reports a bad list as OPEN `sender-tokens` | as in the superseded entry | PROVEN |
| #283 (hardened part) | The hardened profile requires `FENGARDE_SENDER_AUTH_KEY` (`:?`) for ws1 and ws2-normalization only; `tools/hardened_env.py` generates it; `make rotate-hardened` rotates it only with `--only`; `check_open_surfaces` row `sender-auth-integrity` is OPEN for tokens without the same key in both | as in the superseded entry | PROVEN |
