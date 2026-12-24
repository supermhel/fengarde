- The guides' figure for the evidence sealer's verify after a start (3.5 to 5.3 s per million leaves) was
  measured on bare hashes, without the per-document map. With documents, on one Windows development laptop, it
  is about 100 s of CPU per million leaves at 10,000 leaves and 180 to 380 s at 100,000 (depending on
  checkpoint size and leaves per document), and it grows with the log. At 10 events/s that means at least 1.75 days
  without new checkpoints after a restart with a year of history (**estimate**, not measured above 100,000
  leaves). The disk figure (64 bytes per leaf) left out the map too: 544 to 894 bytes per leaf at 100,000.
  New benchmark: `test_tile_store.py --bench-docs N [--per K] [--versions V]`. No behaviour changes.
