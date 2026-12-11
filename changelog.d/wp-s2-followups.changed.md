- WS-2 `/metrics` now counts dropped `sender_auth` values by reason: `sender_auth_rejected` when WS-2 has a usable
  `FENGARDE_SENDER_AUTH_KEY` and the ws1 signature is missing, malformed or wrong, and the new `sender_auth_unkeyed`
  when WS-2 has no usable key. Before, both landed in `sender_auth_rejected`, so a WS-2 without a key could not be
  told apart from bad signatures. A ws1/WS-2 key mismatch still counts as `sender_auth_rejected`: if every per-sender
  event is rejected, compare the two keys first. Proven by `test_sender_stamp.py` (each reason raises only its own
  counter).
- ws1 HTTP listener: a record that the idempotency digest cannot encode (for example one nested too deep) is skipped
  and counted like a malformed record; the rest of the batch is accepted, with the same `ingest_id`s on redelivery.
  Before, such a record raised out of the batch.
- ws1 HTTP listener: a record that cannot be serialised (nested close to the parse limit) is treated as a bad
  payload: skipped and counted as malformed, with no bus-down hold and no spooling. Before, it was handled like a bus
  outage (hold, spool, counted as dropped). A payload the bus refuses is still spooled, as before.
- ws1 HTTP listener: one per-sender token gets its own per-source rate bucket for at most 64 `X-Fengarde-Source`
  labels; further labels from that sender share one overflow bucket, so rotating labels can no longer multiply the
  sender's per-source rate. Shared-token labels are unchanged. Every record routed to an overflow bucket is counted,
  accepted or rate-limited (`http_sender_label_overflow` on `/metrics`), and ws1 logs one line per sender when it
  first reaches the cap.
  Proven by `test_http_json_sender_tokens.py`.
- `/health` on a degraded worker names only the error class (`bus unreachable (ConnectionError)`), not the exception
  text; the full error stays in the worker's log. Proven by `services/shared/test_runner.py`.
