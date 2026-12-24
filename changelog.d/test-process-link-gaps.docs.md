- `services/ws8-correlation/INTERFACE.md`, ADR-012, `contracts/ocsf-event.schema.json` (description only):
  two known gaps of the process links are now written down and pinned by
  `eval/real/test_process_link_gaps.py` on made-up records. Two alerts of one process are not linked to
  each other. Two machines under one host name (clones of one image) can be linked to each other unless
  each has its own ingest token. No behaviour change. Not checked on real clones.
