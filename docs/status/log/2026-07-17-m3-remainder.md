---
date: 2026-07-17
area: [console, hardened-access]
prs: []
migrated: true
---
# M3 remainder: dashboard session login + CSRF (done 2026-07-17)

Moved verbatim from `SSOT.md` section 1 (old line 147) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| M3 remainder: dashboard session login + CSRF (done 2026-07-17) | `services/ws7-dashboard/index.html` (retired 2026-10-20; the React console in `services/ws7-dashboard/app/` replaced it) gains a login form gating the app behind the M4.2 RBAC session API (`/auth/login`/`/auth/logout`/`/auth/me`, previously real and HTTP-tested but never called from the browser); new nginx proxy path `/api/auth/` (`services/ws7-dashboard/templates/default.conf.template`). **RBAC off (every existing deployment) is byte-for-byte unaffected** — `GET /auth/me` 404s, the login gate is skipped, same convention as every other opt-in auth layer. **CSRF protection** (`services/ws3-indexer/triage_api.py::_check_csrf`, `services/shared/sessions.py`'s new `csrf_token`) is a second, independent layer on top of the session cookie's existing `SameSite=Strict`: every session-authenticated POST must echo a per-login token back as `X-CSRF-Token` or get 403, a no-op when RBAC is off. **Two real bugs found and fixed via actual Playwright/Chromium browser testing, not just the static contract test**: a CSS-specificity trap (`#loginScreen`'s own ID-selector rule silently outranked the `hidden` attribute) and an inline-style `""` "unset" that fell back to a stylesheet `display:none` instead of becoming visible — the second one would have left the app permanently hidden for every RBAC-off deployment had it shipped. Both fixed by always setting an explicit `style.display` value. Verified end-to-end in a real browser: login → CSRF-protected write → reload persists; wrong token 403s; logout invalidates the session and re-locks the app; RBAC-off path confirmed to show the app immediately with no gate. |
