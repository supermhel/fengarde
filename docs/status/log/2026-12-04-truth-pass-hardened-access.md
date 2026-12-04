---
date: 2026-12-04
area: [hardened-access]
prs: [238, 256, 258, 261, 262, 265, 269, 281]
claims: [hardened-profile-config, hardened-profile-live, cap-auth]
---
# Truth pass 2026-12-04: hardened profile and access

State on main `3664cd0c`. PROVEN names the command or CI job that shows it; "CI run 47344555255" is the CI run on
that commit, whose `full-gate` job runs the whole `run_all_tests.sh`. ASSUMED means nothing re-checked it here.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #238 (S3) | `make up-hardened`: OpenSearch security plugin on with FENGARDE's own users, console and Dashboards login on, `FENGARDE_PROFILE=prod`, Caddy TLS, Redis unpublished, every core secret `${VAR:?}`; `tools/check_open_surfaces.py --strict` gates the start | `tools/test_check_open_surfaces.py`, `services/ws3-indexer/test_opensearch_auth.py` (gate, `full-gate` in CI run 47344555255); the profile boots live in CI job `hardened-boot` (same run) | PROVEN |
| #256 (S3b a+b) | Dashboards signs cookies with `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD`; `hardened-volume-guard` refuses data volumes it did not create (hardened -> demo -> hardened is refused) | `tools/test_check_open_surfaces.py` mutations and the guard script on temp directories (gate, `full-gate`); `hardened-boot` starts through the guard on fresh volumes | PROVEN |
| #258 (S3b c) | `FENGARDE_REQUIRE_ADMIN_MFA` (set by the hardened override): an admin without active TOTP gets an enrolment-only session until TOTP is verified | `services/ws3-indexer/test_admin_mfa_required.py` (gate, `full-gate`) | PROVEN |
| #261 | Wrong TOTP codes count toward the 5-failure login lockout; `/auth/mfa/verify` clears its bucket only after a valid code | `services/ws3-indexer/test_fix_mfa.py` section 3c (gate, `full-gate`) | PROVEN |
| #262 (S3b d+e) | OpenSearch TLS on certificates the one-shot `opensearch-certs` job creates (FENGARDE CA, node and admin certificates); `make rotate-hardened` rotates the OpenSearch, Grafana, Redis and Dashboards secrets and undoes a failed step | `services/ws3-indexer/test_opensearch_tls.py`, `tools/test_rotate_hardened.py` against a fake stack (gate, `full-gate`); the TLS profile boots in `hardened-boot` | PROVEN (TLS, rotation logic) |
| #262 | Rotation against a running hardened stack | not in CI; the tests drive a fake stack | ASSUMED |
| #265 (S3b f) | `infra/hardened.env` is owner-only from creation: POSIX mode 600 checked on the descriptor, the Windows access list set when the file is created | `tools/test_hardened_env.py` (gate, `full-gate`); CI job `env-file-acl-windows` on the real Windows API (CI run 47344555255) | PROVEN |
| #269 (S3b g) | CI job `hardened-boot` boots the profile on fresh volumes with generated secrets and runs `tools/hardened_live_check.py` (auth, closed ports, TLS console, ingest 401/401/200) | job `hardened-boot` green in CI run 47344555255; `tools/test_hardened_live_check.py` (gate); a required check since 2026-12-04 (governance entry) | PROVEN |
| #281 | No generated secret starts with `-` (Dashboards refused such a password, which failed `hardened-boot`); `check_open_surfaces --strict` reports an old env file with one as OPEN `dashboards-password-option` | `tools/test_hardened_env.py` renders 2,000 env files; mutation 36 in `tools/test_check_open_surfaces.py` (gate, `full-gate`) | PROVEN |

Open, not on main: #279 (per-sender ingest tokens in the hardened profile).
