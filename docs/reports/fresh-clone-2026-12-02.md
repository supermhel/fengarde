# Fresh-clone run of "Run it in ten minutes", 2026-12-02

The project page (`docs/index.html`, "Run it in ten minutes") tells a stranger to type six commands. This record
types them exactly, in an empty folder, from a fresh `git clone` of `main` (`8a94ee1e`), and times each one. It
follows the worktree-based L1 record (`docs/reports/live-verification-2026-12-02.md`), whose timings came from an existing
checkout with images already built.

Machine: Windows 11, Git Bash, Docker Desktop 29.6.1 (WSL2), Intel i5-8365U, 15.3 GB RAM; git 2.55, node 22.14,
npm 10.9. All times UTC.

**One deviation:** the compose project was named `fengarde-fc` (`COMPOSE_PROJECT_NAME`). This machine already holds
another stack's volumes under the default project name `infra`, and they must not be touched. On a machine that never
ran FENGARDE the default name behaves the same as this run.

**Caveat on the build time:** the base images (`python`, `nginx`, `redis`, OpenSearch) were already in the local Docker
cache. On a truly new machine, add their download time to the build step.

## Timings

| Page command | What happened | Time |
|---|---|---|
| `git clone https://github.com/supermhel/fengarde.git` | OK (started 18:01:14Z) | 15 s |
| `cd fengarde && make preflight` | **`make: command not found`** (exit 127). Git for Windows and PowerShell ship no `make`. | 1 s |
| (the recipe by hand) `sh infra/preflight.sh` | PASS ("PRE-FLIGHT PASSED") | 129 s |
| `make demo`, part 0: preflight again | The Makefile has `demo: preflight`, so the page's two commands run preflight twice. The hand run skipped the repeat; it was measured afterwards on the same clone with the stack down (19:04:38Z). | 8 s |
| `make demo`, part 1: image build | `docker compose -f infra/docker-compose.yml build`, OK | 231 s |
| `make demo`, part 2: `compose up` to the first alert | First alert in `alerts-*` (SSH brute force from the devkit feeder, score 70) at 18:10:00Z, 141 s after `up`. OpenSearch healthy at 108 s, the nine `ws*` services healthy at 128 s (the default profile starts 16 containers). | 141 s |
| **Clone to first alert** | Wall clock 18:01:14Z to 18:10:00Z = 526 s. The steps add up to 517 s; the other 9 s are pauses between the timed steps in the run script. Add the repeated preflight (8 s, measured separately): | **534 s (8.9 min)** |
| `cd tools/console_e2e && npm install` | OK, 1 package (`playwright-core`); it uses the installed Chrome, so no browser download | 36 s |
| `node check.mjs` | **Fails at once**: `test-account env file not found: infra/.env.local-test` | 3 s |
| (account setup, not on the page; see snag 3) | RBAC on, first admin, two test accounts, env file written, done by script here | ~3 min (estimate for doing it by hand; the ws3 restart alone took 83 s) |
| `node check.mjs` again | **89/91**: two check bugs (snags 4 and 5); fixed in this PR → **91/91** | 97 s |
| `node tour.mjs out` | **Fails** after recording: ffmpeg looks for `out/out/frames/f00000.jpg` (snag 6); fixed in this PR → OK: 4196 frames, a 133 s `out/tour.mp4`. Frames checked by eye: sign-in, incident with evidence "Verified · 30 blocks", Overview with the live alarm from 203.0.113.99. | 181 s failed, 248 s fixed |

**91/91 is not the L1 93/93:** the two incident-panel checks run only when an incident exists, and the fresh stack had
none when `check.mjs` ran. `mfa.mjs` was not run on the fresh clone.

**Total for a stranger** who knew every fix in advance: 534 s to the first alert, about 180 s of account setup, 36 s
`npm install`, 97 s `check.mjs` and 248 s `tour.mjs` = 1095 s, **about 18 minutes**, not ten. The stack part alone
(clone to first alert, both preflights) takes 8.9 min on this machine, with the base images already cached. Typed
exactly as the page shows, the path stops at step 2 (`make`) on Windows and at `check.mjs` on every OS.

## Snags a stranger hits

1. **No `make` on Windows, and the page links no alternative.** `make preflight` and `make demo` fail with exit 127 in
   Git Bash and in PowerShell. The README does have a collapsed section "Windows without `make` (Git Bash /
   PowerShell)" (the one the preflight script points to), but the project page does not link it. That list also has
   no recipe for `make demo` (it has `make up`, which adds `-d`). The `make demo` recipe is
   `sh infra/preflight.sh && docker compose -f infra/docker-compose.yml up`.
2. **`make demo` runs in the foreground** (`compose up` without `-d`) and streams logs. The page's next line
   (`cd tools/console_e2e && npm install`) needs a second terminal, and the page doesn't say so. This holds on every
   OS.
3. **`check.mjs` cannot run after `make demo` as shown.** It signs in as three roles, so it needs sign-in (RBAC) on and
   three accounts in a gitignored `infra/.env.local-test`. `make demo` starts with RBAC off, and the page says nothing
   about it. Steps that worked here:
   - write `FENGARDE_RBAC_DB=/app/ws3-indexer/data/rbac.sqlite` and `FENGARDE_ADMIN_PASSWORD=<strong password>`
     to `infra/.env` (gitignored);
   - `docker compose -f infra/docker-compose.yml up -d ws3-indexer`, which creates the first admin, user name `admin`;
   - sign in as `admin` and create an `analyst` and a `read_only` user (Settings view, or `POST /api/triage/users`
     with the session's CSRF token);
   - write the six `FENGARDE_TEST_*` keys to `infra/.env.local-test` (see `tools/console_e2e/README.md`).

   `tools/console_e2e/README.md` names the env file but not how to create the accounts.
4. **`check.mjs` expected the author's admin name.** It asserted that Settings lists `ui-admin`, which is the author's
   local account; a stranger's first admin is `admin`. **Fixed:** the Settings cell that carries the "you" pill must
   hold exactly the admin name from the env file (a plain "page contains `admin`" test could never fail).
5. **`check.mjs` rule-switch check was timing-sensitive.** The Coverage switch works (PUT 200, the rule flips: probed
   through the API in both directions), but the label changes only when the console's post-click `refresh()` answers
   (`GET /api/rules`, about 2 s here). The check looked after a fixed 1.5 s. **Fixed:** a `GET /api/rules` must start
   within 1 s of the PUT response, and the label must flip within 4 s. Both stay under the console's 10 s background
   poll (`store.tsx` `POLL_MS`), so a broken post-click refresh passes only if a poll happens to land in that 1 s
   window (about 1 in 10). The rule-id tracking from the L1 fix is kept.
6. **`node tour.mjs out`, exactly as printed on the page, fails at the encoding step (any relative output folder does).**
   ffmpeg's concat demuxer resolves a list's relative entries against the list file's own folder, so `out/frames/...`
   became `out/out/frames/...`. **Fixed** by writing the entries relative to the list file (`frames/f00000.jpg`) in
   `tour.mjs`, and the same change in `tourlib.mjs`, which the three chapter scripts use. No absolute path goes into
   the list, so an apostrophe in a user's path cannot break it either.
7. **The first preflight took about two minutes** (129 s; the repeat took 8 s; the cause of the difference was not
   isolated). Not wrong, just slow for a first command.
8. **The project page still lists "Syslog over TCP/TLS and RFC 5424: Not implemented".** Plain TCP on 5515 ships
   (`docs/guides/syslog-tcp.md`). The page is being replaced in P1 (#232), so it was not edited here; the console's Sources
   view is fixed in #242.

What did **not** go wrong: `make demo` needed no `.env` and no token; Playwright needed no browser download; the
first alert came on its own (devkit feeder), with no manual step.

## Re-verification of the fixes

The fixes were changed after review (snags 4-6 as described above), so they were run again on a new stack with fresh
volumes (same clone, 19:04-19:17Z). `check.mjs` passed **91/91** in 102 s, including the stricter Settings check and
the refresh-tied rule-switch check. `node tour.mjs out` ran in 240 s: 5674 frames, a 135 s video, list entries
relative (`file 'frames/f00000.jpg'`). The console in that run was still built with #242's `sources.i18n.ts`, which
`check.mjs` here does not test. **The chapter scripts were not run:** their change, in `tourlib.mjs`, is checked only
with `node --check`.

## C1 live check (#242)

On the first stack, the console was rebuilt from #242's branch (`87d5d519`) and swapped in (`up -d --build --no-deps
ws7-dashboard`, healthy after 89 s). `check.mjs` with two new assertions passed 95/95 in 128 s: the Sources view shows
"TCP 5515" and "RFC 5425" in EN and in DE, and no longer says "UDP only" / "nur UDP". That run used an uncommitted
`check.mjs`: the first version of this PR's fixes plus the two assertions, and an incident from the tour by then, so
93 base checks. #242 ships the same two assertions on `main`'s `check.mjs`. The old strings on `main` contain both
phrases, so the assertions fail there.

## Not done here

- No timing on a machine without cached base images.
- No run on Linux or macOS. Prediction, not measured: snag 1 would not occur (they ship `make`), snags 2-6 would.
- `mfa.mjs` and the chapter scripts were not run on the fresh clone.
- The project page was not edited (owned by P1).
