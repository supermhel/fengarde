- **Going back from the TLS setup no longer uses `--remove-orphans`** (`docs/guides/tls-profile.md`, the comments in
  `infra/docker-compose.tls.yml`). The option also deletes the containers of any other Compose project whose folder is
  called `infra`. It was not needed: `down` with both files and the profile removes Caddy, also when it is run late.
  Tried on Docker 29.10 with Caddy and Redis from the real files, not with the whole stack.
- **Checks by a separate AI session are called that.** Three dated reports and ADR-012 and ADR-013 called them
  "outside" or "external" reviews, which reads as if somebody outside the project had looked. No result changes.
