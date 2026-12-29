- **HTTP ingest: the answer to a batch says what became of every record** (`docs/guides/ingest-http.md`, Response codes). If the bus failed in
  the middle of a batch and the spool was on, ws1 answered 200 with a smaller `accepted` and did not mention that the rest was spooled, so a
  sender could take it for lost and store the batch twice. Now `received`, `accepted`, `spooled`, `skipped`, `dropped` and `rate_limited` are always there
  and add up. The older fields are unchanged; one status code changes (429 instead of 202, its own entry).
- **The note on a partly accepted batch was wrong.** It told a sender without an `X-Fengarde-Idempotency-Key` to resend with one; that stored the
  accepted records twice (6 became 9). It now says so, and that only a key sent from the first try on helps.
