- **HTTP ingest: a batch with rate-limited records is never answered as accepted.** While the bus was down, a batch of which one part was spooled and the other
  part rate limited got a 202, so a sender forgot the records that were not taken. It now gets a **429**, like every other
  batch with rate-limited records; 503 still comes first when records were dropped. The counts in the answer are the same. Resend the whole
  batch, with the `X-Fengarde-Idempotency-Key` it had from the first try on: without one the spooled records are stored twice (`docs/guides/ingest-http.md`).
