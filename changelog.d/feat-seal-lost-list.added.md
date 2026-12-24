- `services/ws3-indexer/seal_lost.py` (ADR-013 Amendment 4, step 3): lists the sealed documents that WS-10's log
  no longer holds, from the stored receipts, after its store was put back to an earlier state. With `--upto SIZE
  ROOT` from a signed record it says whether the list below SIZE is proven complete and unchanged. It only reads.
  Proven on the memory store with the real WS-10 (`test_evidence_v2.py`); not run against a real OpenSearch.
