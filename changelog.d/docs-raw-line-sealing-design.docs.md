- `docs/design/raw-line-sealing.md`: a design for sealing raw log lines as they arrive at WS-1 (proposal, nothing
  built). It compares a hash per line (ADR-013 WP-5 as planned), signed batches from the collector, and a signature on
  every line, with their cost at 10, 100 and 500 events/s. It recommends signed batches, names what they do not catch (a
  sender that lies, lines lost before WS-1, a taken-over collector), and lists eight pull requests and seven questions
  for the owner. Pieces were measured in a container; no run of the full stack was made.
