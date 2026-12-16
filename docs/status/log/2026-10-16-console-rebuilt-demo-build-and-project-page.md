---
date: 2026-10-16
area: [console, site-docs]
prs: []
migrated: true
---
# Console rebuilt, demo build and project page shipped on feat/dashboard-rebuild (2026-10-16)

Moved verbatim from `SSOT.md` section 1 (old line 81) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Console rebuilt, demo build and project page shipped on `feat/dashboard-rebuild` (2026-10-16)** | Rebuilt React console with admin features, live syslog routing, a static demo, and a departure-board project page with four recorded chapters. **Proven on the live Docker stack** by a scripted browser (`tools/console_e2e`): `check.mjs` 90/90 (admin, analyst, read-only; every view; role gating; dark, German, 390px; user and device creation; rule switch; first-event detection), `mfa.mjs` 7/7 (enrol, then sign in through the real form with a computed TOTP code), `demo.mjs` 18/18 (static build, replay, evidence, local-only writes), `pages.mjs` 57/57. **The run found and fixed real bugs**: concurrent requests invalidated sessions (UserStore reads unlocked, ~70% 401), WS-6 returned intermittent 500s (same class), WS-6 dropped sector/type, MFA accounts could not sign in on the new console, the Sources first-event check missed routed types. Each has a regression test. **Not proven**: Prometheus running (the panel's unreachable state is proven, the populated state is not), the demo against a real GitHub Pages deploy, webhooks delivering to a real receiver. Feature-by-feature state: `docs/archive/console-feature-matrix-2026-10-16.md`. |
