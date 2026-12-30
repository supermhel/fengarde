- **One checkpoint of the evidence sealer covers at most 10,000 new leaves** (`services/ws10-sealer`, ADR-013 Part 6). It used to
  cover everything that waited, and its memory grew with that, so after a large backlog the sealer could pass its memory limit. A
  backlog is now signed in several checkpoints, one after the other, also after a restart and while new
  leaves come in. The stored format is the same: old logs
  and every proof stay valid, and a sealer that keeps up writes the same bytes. A log that already holds one very large checkpoint
  still needs the memory for it at every full check. Test: `services/ws10-sealer/test_checkpoint_limit.py`.
