- `docs/guides/shipping/docker.md`: Vector's Docker source loses lines without an outage when a container writes to stdout and
  stderr at nearly the same moment (1 to 16 of 400 in six runs, none with one stream). Repeat with
  `python tools/shipping_proof.py docker-streams`.
- The demo times now say which console page they hold for: one opened once the alert exists, or one that was already open.
