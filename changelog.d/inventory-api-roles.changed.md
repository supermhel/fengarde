- **Before you upgrade with `FENGARDE_PROFILE=prod` or the hardened profile:** WS-6 now refuses to start without
  `FENGARDE_SESSION_BACKEND=redis` and a `FENGARDE_SESSION_SECRET` of 32 characters or more. The hardened profile sets
  the first one itself; add the second to an existing `infra/hardened.env` (`docs/guides/hardened-profile.md`,
  "Upgrading"). Everybody signs in again once. The demo needs nothing.
- WS-3 `PATCH /users/{name}`: a new role or a disabled account now ends the user's sessions in the session store at
  once, and the answer is 503 when that failed (the change itself is saved; send it again).
