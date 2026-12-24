- **Upgrade note (`FENGARDE_SESSION_BACKEND=redis`):** sessions from before the update end once, and the users sign in
  again. Update all replicas that share the Redis together: an old and a new one do not accept each other's sessions, and
  an old one keeps using the previous keys until it is updated. The default `memory` backend is not affected.
- **Upgrade note (WS-1 metrics):** `/metrics` of `ws1-collectors` no longer has `per_source`, the counters by sender
  address. Whoever reads that field sets `SYSLOG_METRICS_PER_SOURCE=1`.
- **Upgrade note (reports):** a report stored before the update keeps its text, and its AI verdict may be one of another
  tenant with the same event id. Generate the report again (`POST /alerts/{id}/report`) to replace it.
- Reports: `GET /alerts/{id}/report` answered a caller of another tenant with other words when the report existed. The
  answer is now the same as for a report that does not exist, also when a lookup fails, and takes the same lookups. Tests
  compare status, headers, body, audit entries and lookups of every route with an id
  (`services/ws3-indexer/test_rbac_api.py`; WS-6, without the lookups: `services/ws6-inventory/test_auth.py`).
- Reports: `POST /alerts/{id}/report` attached an AI verdict by event id without looking at its tenant. Only a verdict of
  the alert's own tenant is attached now, also when two tenants have one for the same event id.
- WS-1 metrics: the health port asks for no login, and its `/metrics` listed the senders' addresses. It now gives
  numbers: `syslog_senders`, `syslog_top_sender_share`, `syslog_senders_throttled`, also in `/metrics/prom`. Events that
  went to the spool count for their sender too, which they did not before. The console shows these numbers, and the table
  by address only when the setting above is on.
- Metrics of all services: when a metrics provider fails, `/metrics` names the class of the error and no longer its text;
  the text is in the log.
- Redis-backed sessions: the key of a session is a SHA-256 of its token, so Redis and its error texts no longer contain
  the token, and the signature of a row also covers its key. Tested with an in-memory stand-in for Redis
  (`services/shared/test_sessions.py`), not on a live Redis.
