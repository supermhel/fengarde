- **The evidence sealer frees the data of a finished checkpoint at once** (`services/ws10-sealer`). It stayed in memory until
  Python's garbage collector made a full pass, so the service grew while it worked and during the full check at a start, and
  could pass the memory limit of the homelab profile. The files and messages it writes are byte for byte the same. Two
  tests in `test_tile_store.py` check it: no checkpoint leaves a reference cycle, and the start check over many
  checkpoints stays under a fixed limit. The memory for one checkpoint still grows with the leaves it
  covers; see the limit per checkpoint.
