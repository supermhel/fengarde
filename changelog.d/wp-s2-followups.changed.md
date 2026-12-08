- WS-2 `/metrics` now counts dropped `sender_auth` values by reason: `sender_auth_rejected` when WS-2 has a usable
  `FENGARDE_SENDER_AUTH_KEY` and the ws1 signature is missing, malformed or wrong, and the new `sender_auth_unkeyed`
  when WS-2 has no usable key. Before, both landed in `sender_auth_rejected`, so a misconfigured WS-2 looked like a
  stream of forgery attempts. Proven by `test_sender_stamp.py` (each reason raises only its own counter).
- ws1 HTTP listener: a record that the idempotency digest cannot encode (for example one nested too deep) is skipped
  and counted like a malformed record; the rest of the batch is accepted, with the same `ingest_id`s on redelivery.
  Before, such a record raised out of the batch.
- ws1 HTTP listener: one per-sender token gets its own per-source rate bucket for at most 64 `X-Fengarde-Source`
  labels; further labels from that sender share one overflow bucket, so rotating labels can no longer multiply the
  sender's per-source rate. Shared-token labels are unchanged. Proven by `test_http_json_sender_tokens.py`.
- `/health` on a degraded worker names only the error class (`bus unreachable (ConnectionError)`), not the exception
  text; the full error stays in the worker's log. Proven by `services/shared/test_runner.py`.
