- `services/ws3-indexer/evidence_package.py`: a package with a checkpoint always carries the warning "local, not
  write-once", whatever store the checkpoint names (ADR-013 Amendment 4, answer 5). Nothing else than `local` was ever
  signed, so no existing package changes.
- `make up-hardened`: the volume guard also looks into a new volume `seal-outside`, empty unless the courier runs.
