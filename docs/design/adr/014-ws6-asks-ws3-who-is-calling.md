# ADR 014: WS-6 asks WS-3 who is calling (one exception to bus-only coupling)

**Status:** Accepted (2026-12-25, owner decision). **Exception to:** ADR 004.

## Context

The inventory API (WS-6) knew API keys only. The console read it with one key of the server, so every user saw the
same devices, whatever the user's customer. To apply role and customer, WS-6 has to know who is asking, now and not
as of the last message: a blocked account must lose access at once. Only WS-3 has the users and the sessions.

## Decision

For a request without an API key, WS-6 sends the login cookie to WS-3, `GET /auth/me`, and takes the user's role,
customer and CSRF token from that answer only (`services/ws6-inventory/session_access.py`).

- The address is fixed in the configuration (`WS3_AUTH_URL`). No redirect is followed, no proxy is used, and only the
  login cookie is sent, never the browser's other cookies. No log line holds it.
- 2 seconds for the whole answer. No answer, a 5xx (also WS-3's 503 while its session store is away), a redirect, an answer that is not JSON, cut or not complete: 503, never data.
  WS-3 says "not logged in": 401.
- Nothing is cached: WS-3 is asked on every request, and before a write a second time, once the body is there. The body
  can arrive long after the headers, and the account may have been blocked in between.
  One answer counts for at most 3 seconds: a request that waited longer for the inventory's store asks again (a write)
  or answers 503 (a read).
- WS-6 decides itself what a role may do in the inventory.

**This is no opening for other calls.** Services talk only through the bus. `tools/test_bus_only_coupling.py` names
every direct call between two services and fails on a new one; another entry needs its own ADR. When that check was
written it found one older call, WS-3 to WS-6 `POST /assets/upsert` (an admin adds a device by hand, since
2026-12-02), and it names that one too.

## Rejected

- **WS-6 reads the sessions from Redis.** The rows are signed, so WS-6 would hold the signing secret, and whoever
  holds it can make a session for any user. It also needs a secret and a Redis session store in every install, and
  WS-3's check of the account on each request would not count in WS-6.
- **Users or sessions over the bus.** WS-6 would keep a copy that is late by design, and late means that a blocked
  account still reads.
- **nginx passes role and customer in headers.** WS-6 is also reachable without nginx, where anybody can send them.
- **A short cache.** It saves about a millisecond and keeps a blocked account alive for its length. It can be decided later,
  with numbers.

## Consequences

- While WS-3 is down, nobody reads the inventory with a login. API keys still work, and so do the bus consumer and `/health`.
- One more request to WS-3 per read with a login, two per write (reads in the Compose stack on 4 CPUs,
  2026-12-28: median 1.6 ms with a login, 0.8 ms with a key; `tools/test_shared_login.py` prints both).
- `GET /auth/me` now has a second reader: its fields `username`, `role`, `tenant_id`, `csrf_token` and
  `mfa_setup_required`, and the 404 `no such path` without RBAC, are a contract (`contracts/triage-api.yaml`).
- The cookie travels between two containers in plain HTTP on the Compose network, as it already does from nginx to WS-3.
  Across hosts use an `https://` address.
