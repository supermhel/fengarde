# Fresh-clone run of "Run it in ten minutes", 2026-12-02

The project page (`docs/index.html`, "Run it in ten minutes") tells a stranger to type six commands. This record
types them exactly, in an empty folder, from a fresh `git clone` of `main` (`8a94ee1e`), and times each one. It
follows the worktree-based L1 record (`docs/live-verification-2026-12-02.md`), whose timings came from an existing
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
| `git clone https://github.com/supermhel/fengarde.git` | OK | 15 s |
| `cd fengarde && make preflight` | **`make: command not found`** (exit 127). Git for Windows and PowerShell ship no `make`. | 1 s |
| (the recipe by hand) `sh infra/preflight.sh` | PASS ("PRE-FLIGHT PASSED") | 129 s |
| `make demo`, part 1: image build | `docker compose -f infra/docker-compose.yml build`, OK | 231 s |
| `make demo`, part 2: `compose up` to the first alert | First alert in `alerts-*` (SSH brute force from the devkit feeder, score 70) 141 s after `up`. OpenSearch healthy at 108 s, all nine services healthy at 128 s. | 141 s |
| **Clone to first alert** | | **528 s (8.8 min)** |
| `cd tools/console_e2e && npm install` | OK, 1 package (`playwright-core`); it uses the installed Chrome, so no browser download | 36 s |
| `node check.mjs` | **Fails at once**: `test-account env file not found: infra/.env.local-test` | 3 s |
| (account setup, not on the page; see snag 3) | RBAC on, first admin, two test accounts, env file written; ws3 restart included | ~3 min (ws3 healthy again after 83 s) |
| `node check.mjs` again | **89/91**: two check bugs (snags 4 and 5); fixed in this PR → **91/91** | 97 s |
| `node tour.mjs out` | **Fails** after recording: ffmpeg looks for `out/out/frames/f00000.jpg` (snag 6); fixed in this PR → OK: 4196 frames, a 133 s `out/tour.mp4`. Frames checked by eye: sign-in, incident with evidence "Verified · 30 blocks", Overview with the live alarm from 203.0.113.99. | 181 s failed, 248 s fixed |

**Total for a stranger** who knew every fix in advance: 528 s to the first alert, plus about 3 min of account setup,
36 s `npm install`, 97 s `check.mjs` and 248 s `tour.mjs`: **about 18-19 minutes**, not ten. The stack part alone
(clone to first alert) fits in ten minutes on this machine, with the base images already cached. Typed exactly as the
page shows, the path stops at step 2 (`make`) on Windows and at `check.mjs` on every OS.

## Snags a stranger hits

1. **No `make` on Windows.** `make preflight` and `make demo` fail with exit 127 in Git Bash and in PowerShell, and
   the page gives no alternative. The preflight script itself points to a README section, "Windows without make",
   which the README no longer has (CHANGELOG still mentions it). The recipes are one line each:
   `sh infra/preflight.sh` and `docker compose -f infra/docker-compose.yml up`.
2. **`make demo` runs in the foreground** (`compose up` without `-d`) and streams logs. The page's next line
   (`cd tools/console_e2e && npm install`) needs a second terminal, and the page doesn't say so.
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
   local account; a stranger's first admin is `admin`. **Fixed:** it now checks for the admin name from the env file.
5. **`check.mjs` rule-switch check was timing-sensitive.** The Coverage switch works (PUT 200, the rule flips: probed
   through the API in both directions), but the label changes only after the console re-fetches `/api/rules`. That
   took about 2 s here, and the check looked after a fixed 1.5 s. **Fixed:** it waits up to 10 s for the label. (The
   rule-id tracking from the L1 fix is kept.)
6. **`node tour.mjs out`, exactly as printed on the page, fails at the encoding step (any relative output folder does).** ffmpeg's concat list
   resolves relative paths against the list file's own folder, so `out/frames/...` became `out/out/frames/...`.
   **Fixed** in `tour.mjs` and the three `chapter_*.mjs` scripts: the output folder is resolved to an absolute path
   (default `out`).
7. **Preflight takes about two minutes** (129 s here) before it says PASS. Not wrong, just slow for a first command.
8. **The project page still lists "Syslog over TCP/TLS and RFC 5424: Not implemented".** Plain TCP on 5515 ships
   (`docs/syslog-tcp.md`). The page is being replaced in P1 (#232), so it was not edited here; the console's Sources
   view is fixed in #242.

What did **not** go wrong: `make demo` needed no `.env` and no token; Playwright needed no browser download; the
first alert came on its own (devkit feeder), with no manual step.

## C1 live check (#242)

On the same stack, the console was rebuilt from #242's branch (`87d5d519`) and swapped in (`up -d --build --no-deps
ws7-dashboard`, healthy after 89 s). `check.mjs` with two new assertions passed 95/95 in 128 s: the Sources view shows
"TCP 5515" and "RFC 5425" in EN and in DE, and no longer says "UDP only" / "nur UDP". The old strings on `main` contain
both phrases, so the assertions fail there. The two assertions ship in #242.

## Not done here

- No timing on a machine without cached base images.
- No run on Linux or macOS, where `make` exists; snags 1 and 2 would differ there, snags 3-6 would not.
- The project page was not edited (owned by P1).
