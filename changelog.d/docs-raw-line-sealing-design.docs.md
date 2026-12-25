- `docs/design/raw-line-sealing.md`: a design for sealing raw log lines as they arrive at WS-1 (accepted by the
  owner on 2026-12-25, nothing built). It compares a hash per line (ADR-013 WP-5 as planned), signed batches from the collector, and a signature on
  every line, with their cost at 10, 100 and 500 events/s. After three rounds of outside review it recommends separate
  Redis users first, then signed batches together with the original record kept on the event and parsed again, and
  dropping WP-5. It names three parsers that take a time from WS-2's own clock and have to change first, keeps the
  original record away from the AI model, and says what the design does not catch (a sender that lies, lines lost
  before WS-1, a changed score or alert, a taken-over collector). Eight questions for the owner, each with both sides.
  All are decided as recommended, among them: separate Redis users first, the original record kept, off at first.
  Pieces were measured in a container; no run of the full stack was made.
