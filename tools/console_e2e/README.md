# Console end-to-end checks, screenshots, demo fixtures and recordings

Scripted-browser tooling for the rebuilt console (`services/ws7-dashboard/app`), run against a **live Docker
stack**, not mocks. It produced the screenshots, the recordings and the demo data on the project page
(`docs/index.html`), and it found real bugs while doing it (see CHANGELOG, "Fixed").

| Script | What it does |
|---|---|
| `check.mjs` | Signs in as admin, analyst and read_only and walks every view: renders, role gating (no Settings, add-device form or rule switches for non-admins), dark theme, German, 390 px width without horizontal overflow, no unexpected API errors, no uncaught page errors. As admin it creates and disables a user, adds a device, flips a rule off and on, and runs the Sources first-event flow with a real UDP syslog line. `node check.mjs [shotDir]` |
| `mfa.mjs` | Enrols a throwaway user in MFA, computes a TOTP code, and signs in **through the real form** with it (a missing code is refused). |
| `ids.mjs` | Opens incidents and alerts whose ids hold a slash, a percent sign, a dot segment or non-ASCII, with graph, evidence, report and triage. Not run by hand: `python services/ws7-dashboard/live_id_routes_check.py --console` starts its own ws3 and console, seeds the ids and calls it. |
| `demo.mjs` | Checks the static demo build (`docs/console`): quiet start, replay, incident, evidence "Hash chain intact" with its seal status, recorded NIS2 report, local-only writes, reset, German, phone width, and the ADR-012 edge/link evidence panel (an entity edge in the lab recording; key links, hashed keys and "not causal because the scope is asserted" in the keyed scenario, EN and DE, by keyboard too). Needs `python -m http.server 8099 --directory docs`. |
| `pages.mjs` | Checks the project site (`docs/`: landing, three audience pages, /claims, /reproduce, /demo, /rules): every page in EN and DE, light and dark at desktop and phone width, no overflow, no train-status words, no wording beyond the register (tamper-proof, immutable), the phone nav's scroll cue, the embedded console following the page theme, the counts and rule list generated from the repo, every claim row with its register status, the board and both replays, the evidence build flipping the board to "chain checked", four chapters play next to their claims with English and German captions, view tiles, architecture boxes that light on replay, old `demo/` links forwarding, no third-party requests. Same static server. What CI checks without a browser is `tools/build_site.py --check`. |
| `shots.mjs` | Deliberate screenshot states of each view. `node shots.mjs <outDir>` |
| `record_fixtures.mjs` | Records the demo's fixtures from the live stack (`src/demo/fixtures.json`). See `docs/guides/console-demo.md`. |
| `tour.mjs` | Records the "attack to evidence" video: a real two-stage attack over UDP 5514 while recording. `node tour.mjs <outDir>` writes `fengarde-console-tour.{mp4,jpg,en.vtt,de.vtt}`. |
| `chapter_access.mjs`, `chapter_triage.mjs`, `chapter_onboard.mjs` | The other recorded chapters: sign-in to settings, analyst triage with the NIS2 draft in German, connecting a device. `node chapter_<name>.mjs <outDir>` writes `fengarde-chapter-<name>.{mp4,jpg,en.vtt,de.vtt}`. Built on `tourlib.mjs` (frames from the browser's screencast, encoded by the system `ffmpeg` in real time; no extra binary is downloaded). |
| `close_alarms.mjs` | Closes open high alarms so a recording starts from a quiet banner. |

## Run

```sh
cd tools/console_e2e
npm install                      # playwright-core only; it drives your installed Chrome/Chromium/Edge
node check.mjs
```

Needs the stack up with RBAC on and three local test accounts in a **gitignored** env file (default
`infra/.env.local-test`):

```
FENGARDE_TEST_ADMIN_USER=...      FENGARDE_TEST_ADMIN_PASSWORD=...
FENGARDE_TEST_ANALYST_USER=...    FENGARDE_TEST_ANALYST_PASSWORD=...
FENGARDE_TEST_READONLY_USER=...   FENGARDE_TEST_READONLY_PASSWORD=...
```

`make demo` starts with RBAC off, so on a fresh clone set this up first (the steps that worked in
[`docs/reports/fresh-clone-2026-12-02.md`](../../docs/reports/fresh-clone-2026-12-02.md), snag 3):

1. Add `FENGARDE_RBAC_DB=/app/ws3-indexer/data/rbac.sqlite` and `FENGARDE_ADMIN_PASSWORD=<a strong password>` to
   `infra/.env` (gitignored).
2. `docker compose -f infra/docker-compose.yml up -d ws3-indexer`: WS-3 restarts and creates the first admin,
   user name `admin`.
3. Sign in as `admin` and create one `analyst` and one `read_only` user (Settings view).
4. Write the six keys above to `infra/.env.local-test`.

Passwords are read in-process and never printed. If `FENGARDE_TEST_ANALYST_PASSWORD` is set in the environment, all six
keys are read from there and the file is not used. Environment overrides: `FENGARDE_URL` (default
`http://127.0.0.1:8080`), `FENGARDE_ENV_FILE`, `CHROME_PATH`, `FENGARDE_E2E_OUT`, `FENGARDE_DEMO_URL`,
`FENGARDE_PAGES_URL`.

## Notes

- **Local dev stacks only.** `check.mjs`, `mfa.mjs` and the chapters create users and add devices; the traffic
  scripts send unauthenticated UDP syslog to port 5514. Never point them at a stack you do not own.
- They leave small debris: disabled `ui-e2e-*` users (the Settings view hides disabled accounts by default),
  `e2e-sensor-*` devices, a `night-shift` user from the access chapter. Remove by hand if a screenshot needs
  a clean Inventory.
- `mfa.mjs` waits up to 30 s: WS-3 refuses to reuse the TOTP code spent at enrolment within the same time step.
- The attack traffic comes from `tools/console_tour_traffic.py`.

## Recordings and captions

The four videos in `docs/video/` come from `tour.mjs` and the three chapter scripts; the site embeds them on
`/demo` and the audience pages. To re-record, run each script with an output folder and copy the four files
per video (`.mp4`, `.jpg` poster, `.en.vtt`, `.de.vtt`) into `docs/video/`.

- **Captions are generated, not hand-timed.** A script calls `cue(en, de)` when a step starts. `tourlib.mjs`
  places each cue on the video's own timeline (the screencast frame on screen at that moment) and writes an
  English and a German WebVTT file. The pages load them as `<track>` elements, English by default.
- **Caption wording follows the register (`docs/claims.yml`).** The incident join is entity-linked, not causal
  (ADR-012), the evidence package is a hash chain rebuilt and checked when it is served, and no rule count is
  spoken or shown in a caption, so a new rule never makes a video stale.
- **Use a stack of its own.** The scripts close alarms, add a user and a device. One way to keep a working stack
  untouched: `docker compose -p <name> -f infra/docker-compose.yml up -d` gives separate volumes.
- **Check on the site:** `python -m http.server 8737 --directory docs`, then
  `FENGARDE_PAGES_URL=http://127.0.0.1:8737/ node pages.mjs`, which plays each chapter and loads both caption
  tracks.
