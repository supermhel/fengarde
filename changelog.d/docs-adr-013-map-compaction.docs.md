- ADR-013 Amendment 2 (proposed, not accepted, nothing built): how WS-10 compacts `map.bin`. A new file is computed from
  the last compacted map and the stored leaf inputs, is used only if its root equals an already signed `map_root`, and
  is switched to by the next checkpoint line. It covers crashes at each step on Linux and Windows, start-up from a
  compacted map, six options, a test plan with pass criteria, eight steps and six open owner questions.
  - Measured: the live map is 198 bytes per document (Amendment 1 said 162), so it passes 1 GB at about 5 million
    documents whatever compaction does; compaction does not shorten a checkpoint, which needs steps of its own.
  - Finding on current code: a checkpoint signs over a `map.bin` record changed on disk since the last verify (needs
    write access to the store; the next background verify notices). Step 1 of the plan closes it.
