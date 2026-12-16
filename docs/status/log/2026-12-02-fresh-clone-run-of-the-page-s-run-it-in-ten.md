---
date: 2026-12-02
area: [demo, site-docs]
prs: []
migrated: true
---
# Fresh-clone run of the page's "Run it in ten minutes" (roadmap L1 follow-up, 2026-12-02, main 8a94ee1e)

Moved verbatim from `SSOT.md` section 1 (old line 23) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Fresh-clone run of the page's "Run it in ten minutes" (roadmap L1 follow-up, 2026-12-02, main `8a94ee1e`)** | Recorded in `docs/reports/fresh-clone-2026-12-02.md` (Windows/Git Bash, own compose project, base images cached). Clone to first alert 534 s: clone 15 s, preflight 129 s plus the repeat that `make demo` runs (8 s, measured separately), build 231 s, `up` to alert 141 s. As typed the path breaks three times: `make` does not exist on Windows (the README's collapsed "Windows without make" list exists but the page does not link it, and it has no `make demo` recipe); `check.mjs` needs RBAC plus three test accounts the page never mentions (about 3 min by hand); `node tour.mjs out` failed in ffmpeg on the relative folder. Fixed in the scripts: `check.mjs` (exact admin-name check instead of hard-coded `ui-admin`; rule-label wait tied to the post-click refresh, under the 10 s poll) -> 91/91 (93 minus the two incident-panel checks; no incident on the fresh stack; `mfa.mjs` not run), `tour.mjs` -> 135 s video (list entries relative to the list file; the same change in `tourlib.mjs` for the chapters, which were not run). Whole path with the fixes known: about 18 min (1095 s), not ten. #242's Sources TCP/TLS wording verified live (95/95). The project page still lists TCP syslog as not built (P1). |
