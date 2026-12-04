---
date: 2026-12-04
area: [demo]
prs: [250, 240, 252, 255]
claims: [try-make-demo]
---
# Truth pass 2026-12-04: one-minute path and demo

State on main `f83662fd`. The live-stack runs below were recorded on 2026-12-02 and were not re-run here.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #250 (L1) | `make demo` took 78.4 s and 84.9 s from `compose up` to the first alert with images built, so "within about a minute" does not hold: `try-make-demo` is FAIL | `docs/live-verification-2026-12-02.md` (main `44254c39`, fresh volumes) | PROVEN (recorded run) |
| #255 | The one run that took about 10 minutes was the timing script, not FENGARDE: it read Compose's pipe only after Compose exited, so Compose blocked on a full pipe | same doc; `docker inspect` start times 0.6 s after the script exited | PROVEN (recorded run) |
| #252 | From a fresh clone, the project page's "Run it in ten minutes" reached the first alert in 534 s (Windows, Git Bash, base images cached); #232 fixed the three breaks found when typing the steps exactly as shown | `docs/fresh-clone-2026-12-02.md` (main `8a94ee1e`) | PROVEN (recorded run) |
| #240 | The console demo's lab scenario was re-recorded on a fresh live stack (43 alarms, 100 events, 1 incident, 3 assets) with the S10 timeline wording | `docs/console-demo.md`; `services/ws7-dashboard/app/src/demo/fixtures.json` | PROVEN (recorded run) |
