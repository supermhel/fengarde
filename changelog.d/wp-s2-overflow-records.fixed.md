- ws1 HTTP listener: `http_sender_label_overflow` on `/metrics` now counts records, as documented. Before, it went up
  by one per batch on an overflow label, however many records the batch held. Every record that reaches a sender's
  overflow bucket counts, accepted or rate-limited. Proven by `test_http_json_sender_tokens.py` (a 5-record batch adds
  5); with the old per-batch counting the test fails.
