- **Going back from the TLS setup no longer uses `--remove-orphans`** (`docs/guides/tls-profile.md`, the comments in
  `infra/docker-compose.tls.yml`). The option also deletes the containers of any other Compose project whose folder is
  called `infra`. It was not needed: `down` with both files and the profile removes Caddy, also when it is run late.
  The guide also says what happens if `down` was skipped: with newer versions of Compose (2.40.3, 5.0.0, 5.1.0 and 5.8.1
  tried) log intake and console are down until both commands run in order. Tried on Docker 29.10 with Caddy and the ports
  and networks of the real files; the other containers ran a stand-in program, not the FENGARDE images.
- **The TLS guide, a comment in `infra/docker-compose.tls.yml` and `docs/guides/secure-defaults.md` no longer say that the
  console hands out the API key** through `/api/config.js`. That route was removed in WP-6.1. The warning stays: the
  console has no login by default, so TLS alone does not protect it on a LAN.
- **Checks by a separate AI session are called that.** Three dated reports and ADR-012 and ADR-013 called them
  "outside" or "external" reviews, which reads as if somebody outside the project had looked. No result changes.
