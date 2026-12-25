- `services/shared/raw_seal.py`: the library for sealing raw log lines, step 1 of ADR-013 Amendment 5. It holds the
  hash of a line, the signed statement for a batch of lines, the list of collector keys, and the check of each. **No
  service uses it yet, so nothing changes for an operator.** The amendment drops WP-5 (a hash per line), and
  `contracts/bus-topics.md` lists the new topic `seal.raw` as planned.
- WS-10's store can hold the two new kinds of entry. Existing stores stay byte for byte the same. Proven by
  `services/shared/test_raw_seal.py` and `services/ws10-sealer/test_raw_batch_leaf.py`; not run on the live stack.
