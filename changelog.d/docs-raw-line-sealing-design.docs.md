- `docs/design/raw-line-sealing.md`: a design for sealing raw log lines as they arrive at WS-1 (proposal, nothing
  built). It compares a hash per line (ADR-013 WP-5 as planned), signed batches from the collector, and a signature on
  every line, with their cost at 10, 100 and 500 events/s. After a first outside review it recommends separate Redis
  users first, then signed batches together with the original record kept on the event and parsed again, and dropping
  WP-5. It names what this does not catch (a sender that lies, lines lost before WS-1, a changed score or alert, a
  taken-over collector) and puts eight questions to the owner, each with both sides. Pieces were measured in a
  container; no run of the full stack was made.
