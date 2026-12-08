- **WS-4: detection regression from 46 to 58 rules fixed (zero-infra realistic stage).**
  `shared/allowlist.py::load_allowlist` resolved its directory (a filesystem syscall) on every `not_in` check,
  cache hits included; `common_large_outbound_flow` (two `not_in` selections) reached it on every ASA event and took
  48% of WS-4 rule time. The resolved form of an absolute directory is now memoised (a relative one is still resolved
  per call). `invalidate_dir` re-resolves and drops keys under the old and the new target, so a re-pointed
  symlink/junction cannot cache one directory's entries under another's key, and it no longer iterates the live
  cache dict while consumer threads insert. Rule conditions are compiled once into short-circuiting closures that
  match selections lazily, at most once per event; the eight Windows process-launch rules share class 1002 /
  activity 1 with generic syslog and took 22% of rule time. A condition that does not compile keeps the parser path
  (same warn-once, fail closed). What a skipped selection no longer does: raise its own exception, or emit a broken
  allowlist's one-time load log before a `not_in` on it is reached. Measured on a contended host (a finding, not the
  `perf-zero-infra` result, which stays INSUFFICIENT): `Path.resolve()` calls per 20,000 realistic events 7,841 -> 1,
  selection matches 823,680 -> 408,160, stage throughput 3.7-4.1x `main` in alternated rounds, alert counts
  unchanged; the rest of the gap to the 46-rule build is the per-rule cost of the 12 new rules
  (`benchmark/loadtest.md` section 9). Proven by `services/ws4-detection/test_detect_hot_path.py` (every shipped
  condition compiles and matches the parser on every truth assignment, short-circuit, no per-event `resolve()`)
  and `services/shared/test_allowlist.py` (cache hit without `resolve()`, re-pointed link); each fails on the
  pre-fix code. The concurrent-insert test is best effort and did not reproduce the race on the old code.
