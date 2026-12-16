---
date: 2026-08-06
area: [hardened-access]
prs: []
migrated: true
---
# Proven vs. claim: RBAC (M4.2) session store at multi-replica scale

Moved verbatim from `SSOT.md` section 2 (old line 218) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| RBAC (M4.2) session store at multi-replica scale | **Redis backend proven, with signing (2026-08-06 `983efc7`)** | `services/shared/sessions.py` has `RedisSessionStore` (Redis hash per token + native `EXPIRE`) selected by `FENGARDE_SESSION_BACKEND` (`memory` default = unchanged; `redis` **requires** `FENGARDE_SESSION_SECRET` set and fails loud at construction otherwise — see `_session_secret()`/`__init__`). Since the signing pass (`983efc7`), every Redis session row is HMAC-SHA256-signed with that shared secret and `resolve()` accepts rows **only** with a valid signature (no unsigned/legacy pass-through — the review found the earlier "backward compatible no-sig" path was a forging bypass and removed it). **Live-verified 2026-08-06 against a real Redis container**: ctor refuses without the secret; an unsigned/forged row is rejected; two client instances sharing the secret agree on each other's sessions. `test_sessions.py` parametrizes both backends. A deployment changing `FENGARDE_SESSION_SECRET` invalidates all live sessions (a deliberate, documented property of signing — logins regenerate). |
