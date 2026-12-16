- `tools/generate_scorecard.py`: the scorecard's freshness check compared file times, which git does not keep (so on
  a CI checkout it judged nothing) and which `touch` defeats locally. It now compares each artifact's recorded input
  fingerprint (`eval/twin/fingerprint.py`, a sha256 over every instrument input) with the fingerprint of the tree
  being checked, and refuses an artifact with none. `oracle_consistency.py` now writes its stamp in a sidecar, as
  `fire_check.py` already did. The fingerprint now skips `node_modules` (node-gyp ships `.py` files there). Proven by
  `tools/test_generate_scorecard.py`: an input changed after stamping, with every artifact touched into the future,
  is STALE for all seven artifacts; a missing stamp is refused; and an import probe shows the fingerprint covers
  every repo module the producers load.
- `services/ws3-indexer/storage/test_opensearch_ha_failover_live.py` (CI job `ha-live`): the job failed on main
  714f6f0e because the test killed opensearch-1 0.34 s after its first write created the index. The replica was
  still recovering from that node, so the shard had no started copy and the cluster stayed RED until the node came
  back. That was a test-order defect, not a lost write and not a timeout budget. The test now waits for the index to
  be green with at least one replica before the kill (and fails, never skips, if it is not), and checks that the
  survivors still hold every document acknowledged before the kill. Zero-infra controls:
  `services/ws3-indexer/storage/test_opensearch_ha_failover_order.py` (fast tier) reports 6 failures against the
  old test and passes against the new one.
- `services/ws1-collectors/test_syslog_tcp_hardening.py`: a connection the client has already closed still holds a
  listen-backlog slot until `accept()` takes it. When the accept thread fell behind on a loaded machine, more than
  128 queued up and Windows refused the rest (`ConnectionRefusedError` 10061; Linux drops the SYN and retries). The
  burst now keeps at most 64 connections waiting to be accepted. New section 6b reruns it with the accept thread
  started 1.5 s late and checks the most connections ever waiting at once against that bound, so an unbounded
  burst fails it on every run and every OS (peaks of 129 to 134 on Windows), not only when Windows refuses.
- `tools/ci_fuzz_matrix.py`: the dynamic-import fallback was a list of call names, and these forms got around it
  (#331 review N1): `sys.modules[...]`, `getattr(importlib, ...)`, `find_spec` + `module_from_spec`, `runpy`,
  `exec`. Now the capability decides: a parser module that imports a loader module (`importlib`, `runpy`,
  `pkgutil`, `imp`, `zipimport`) or `builtins`, names `__builtins__` or `exec`/`eval`/`compile`/`__import__`,
  reads `sys.modules`, or uses `sys` other than as a plain public attribute (`getattr(sys, ...)`, `vars(sys)`,
  `sys.__dict__`) runs the full matrix. It is a wider list of names, not a proof. Not caught: a loader reached
  through an object graph, via another module (`os.sys`, `from os import sys`), through
  `globals()['__builtins__']`, or through sys import machinery (`meta_path`, `path_importer_cache`); the nightly
  `--all` run covers those within a day. The one exception is `plugins.py`'s
  `importlib.metadata` import, scoped to that file and that module.
  `tools/test_ci_fuzz_matrix.py` covers each bypass form and now pins the fuzz workflow's stop token to
  `secrets.token_hex(16)` per run (N2). Both the old filter and a fixed token fail it.
- `.github/flaky-quarantine.yml` and `tools/check_flaky_quarantine.py` (fast tier): the flake policy in
  `docs/guides/ci-gates.md`. A known-flaky job or test is listed with an owner, a symptom, evidence runs, a
  tracking PR and an expiry at most 14 days out. The check fails on an incomplete, over-long or expired entry, so
  a red job never becomes routine. The register is empty: both flakes known on 2026-12-16 are fixed above.
- `container-smoke` (`ci.yml`) and `tools/console_e2e/prom.mjs`: the expected Prometheus target count came from a
  pattern that skipped a target line with a trailing comment or quotes. A canary with one of eight targets down
  printed `7 of 7 configured` and passed the wait. A wider pattern still missed single-quoted targets and flow
  lists (reported by kubbsdev), so both now take the list from `tools/prom_targets.py`, a YAML parse that fails on
  an empty or malformed list. `tools/test_prometheus_target_count.py` (fast tier) checks the helper on each form and
  that both callers use it; the old grep and `matchAll` fail it.
- `run_all_tests.sh`: the failure summary split section headers into single words, so it could not say which stanza
  failed. It now prints each failing header whole, once; `tools/test_gate_summary.py` (fast tier) plants two
  failing headers, and the old block fails it.
- `docs/guides/ci-gates.md`: each required check and the other CI jobs, with the defect planted for it on a scratch
  branch and the job that went red, the weak spots fixed above, and the ones found but not yet fixed.
- `services/ws1-collectors/test_syslog_udp.py`: the silence-watchdog test gave the recovery between two outages
  a 40 ms wall-clock window, so a watchdog thread starved on a loaded gate could miss it and never warn again
  (red once in #333's fast gate). Every wait is now on ticks the watchdog took. A new control delays every read
  by five ticks: the old window fails it, and warn-every-tick and never-reset watchdogs fail both tests.
- `tools/gate_timing.py`: runs the gate unchanged, keeps its exit code, and lists the slowest stanzas, so a slow
  gate can be traced to the stanzas that cost the time.
